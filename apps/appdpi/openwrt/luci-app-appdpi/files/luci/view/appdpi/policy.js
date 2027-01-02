'use strict';
'require fs';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';

/* LuCI 8 里不再有全局的 cbi_update_table，cbi.js 也加载不了——它的工厂返回
 * 值已经不是 Class 子类，`require cbi` 会直接抛
 * `"cbi" factory yields invalid constructor`。而表格填充真正需要的只有
 * ui.Table 这一个类，这里自己绑定一次，语义与老实现一致：同一个 table
 * 复用同一个 Table 实例，重复刷新不会反复包装。 */

/*
 * 策略与通道。
 *
 * 数据来源是两个 JSON Lines 文件，都在 /etc/appdpi/state 下：
 *   policy.jsonl    时段、规则
 *   channels.jsonl  带宽通道
 *
 * 引擎与命令行动的是同一批文件，所以这里看到的就是当前生效的配置，不存在
 * 「配置在别处、页面显示缓存」的问题。
 *
 * 时段是独立资源（有编号有名字），规则按编号多选绑定；多个时段之间是「或」，
 * 规则不绑时段就是全天生效。早先的「策略组」概念已经移除：它把时段挂在组上，
 * 导致只有一个组时时段永远不生效、非默认组不挂时段时规则永不生效，两种都是
 * 配完看着正常、实际什么都不做的静默失效。
 *
 * 改配置走 appdpi 命令而不是直接写这两个文件：端口语法、时段引用、规则编号
 * 重复这些校验都在命令里，页面自己写文件等于把校验抄一份，两份迟早对不上。
 * 命令改完发 SIGHUP 让引擎重读，不重启进程——重启会清零统计与流表。
 *
 * 解析 JSONL 的原则：坏行跳过而不是整份失败。这两个文件由引擎原子写入，
 * 但命令行在人工编辑后也可能留下不完整的行，一行坏了不该让整页空白。
 */

/*
 * 跑一条 appdpi 命令。
 *
 * ACL 按完整命令行授权（见 acl.d/luci-app-appdpi.json），所以命令名与子命令
 * 必须拼成固定前缀，不能把用户输入拼进去当命令用。
 *
 * 失败时把 stderr 带出来：命令自己会说清楚哪里不对（组号重复、端口写错），
 * 页面再包一层笼统的「操作失败」只会把有用信息埋掉。
 */
const APPDPI = '/usr/bin/appdpi';

function run(args) {
	return fs.exec(APPDPI, args).then(res => {
		if (res.code !== 0) {
			const msg = (res.stderr || res.stdout || '').trim();
			throw new Error(msg || _('Command failed'));
		}
		return res;
	});
}

/* 限速下发参数。render 时从 UCI 读一次（读完 uci 就 unload），保存后的
 * 自动下发与状态行都用这份值；STATE_DIR 是同一个来源。 */
let QOS = { enabled: false, lan_iface: '', link_mbps: 0, wan_iface: '', wan_mbps: 0 };
let STATE_DIR = '/etc/appdpi/state';
let QOS_DEV = '';
/* 最近一次渲染读到的快照 meta（含已加载地理库数量 geoip）。规则表单是
 * 模块级函数，拿不到 render 里的局部变量，靠这份缓存判断是否显示地理条件。 */
let execMeta = null;

/* 保存后自动下发：参数没配齐就跳过，冲突时弹确认（确认才 --force）。
 * 返回 'applied' | 'forced' | 'cancel' | 'failed' | null。 */
function qosAutoApply(force) {
	const link = mbpsToKbps(QOS.link_mbps);
	if (!QOS.enabled || !QOS_DEV || !link)
		return Promise.resolve(null);
	const args = [ 'channel', 'apply', '--persist', STATE_DIR,
	               '--dev', QOS_DEV, '--link', String(link), '--json' ];
	if (force)
		args.push('--force');
	const exec = a => fs.exec(APPDPI, a);

	return exec(args).then(function (res) {
		if (res && res.code === 3) {
			let info = {};
			try { info = JSON.parse(String(res.stdout || '').trim()); }
			catch (e) { info = {}; }
			return new Promise(function (resolve) {
				ui.showModal(_('Interface already has a queue'), [
					E('p', {}, [
						_('The root queue on %s is "%s", not one of ours. Continuing replaces it, and its shaping rules stop working.')
							.replace('%s', QOS_DEV)
							.replace('%s', String(info.root || _('unknown')))
					]),
					E('div', { 'class': 'right' }, [
						E('button', {
							'class': 'btn',
							'click': function () { ui.hideModal(); resolve('cancel'); }
						}, [ _('Cancel') ]),
						E('button', {
							'class': 'btn cbi-button cbi-button-negative',
							'click': function () {
								ui.hideModal();
								const a2 = args.concat([ '--force' ]);
								exec(a2).then(function () { resolve('forced'); },
								              function () { resolve('failed'); });
							}
						}, [ _('Apply Anyway') ])
					])
				], 'appdpi-modal');
			});
		}
		if (!res || res.code !== 0) {
			aui.toast(E('p', {}, [
				_('Rate limit applied to the configuration, but pushing it to the kernel failed:') +
				' ' + ((res && (res.stderr || res.stdout)) || '').trim()
			]), 'warning');
			return 'failed';
		}
		return 'applied';
	}).catch(function () { return 'failed'; });
}

/* 改完配置让引擎重读。SIGHUP 只重读策略、对象库与通道，
 * 统计与流表不受影响 */
function applyChange() {
	/* 服务没跑时 reload 会失败，不该因此挡住配置保存——
	 * 配置已经落盘，下次启动自然生效 */
	return fs.exec('/etc/init.d/appdpi', [ 'reload' ]).catch(() => null);
}

/* 保存成功后关弹窗并重载页面，让表格显示新内容。
 * 配了自动下发时，先把新参数推到内核再刷新——页面刷新后状态行要能显示
 * 已下发；冲突确认也在这一步问，用户取消就不写内核。 */
function done() {
	return applyChange()
		.then(function () { return qosAutoApply(false); })
		.then(function () {
			ui.hideModal();
			window.location.reload();
		});
}

/* 弹窗里报错：留在原地，把命令返回的原因显示出来 */
function fail(ev) {
	aui.toast(E('p', {}, [ ev.message || String(ev) ]), 'danger');
}

function field(label, el, hint) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, [ label ]),
		E('div', { 'class': 'cbi-value-field' }, [
			el,
			hint ? E('div', { 'class': 'cbi-value-description' }, [ hint ]) : ''
		])
	]);
}

function textInput(id, value, ph, style) {
	return E('input', {
		'id': id, 'type': 'text', 'class': 'cbi-input-text',
		'value': value || '', 'placeholder': ph || '',
		'style': style || null
	});
}

/* 应用清单是构建时导出的静态文件（tools/export_apps.py）。
 * 每次开表单重读一遍没必要，模块级缓存一次。 */
const APPS_PATH = '/usr/share/appdpi/apps.json';
let APP_DOC = null;

/* 按分类树铺开的应用多选框。
 *
 * 之前这里是个纯文本框，要用户自己填应用编号——规则库里 1642 个应用，
 * 没人背得下来，等于逼人去翻另一页。改成勾选：树按规则库原有的层级展开，
 * 勾完把编号串写回文本框，文本框仍然可编辑（老用户和脚本习惯直接填）。
 *
 * 树用原生 details：折叠状态由浏览器维护。只画有应用的节点，空分类不占位置。 */
function buildAppTree(currentCsv, onChange) {
	const doc = APP_DOC || { apps: [], cats: {} };
	const picked = {};
	String(currentCsv || '').split(/[,\s]+/).forEach(function (t) {
		const n = parseInt(t, 10);
		if (n > 0)
			picked[n] = true;
	});

	const byCat = {};
	doc.apps.forEach(function (a) {
		if (!byCat[a.gid])
			byCat[a.gid] = [];
		byCat[a.gid].push(a);
	});

	const kids = {};
	Object.keys(doc.cats).forEach(function (id) {
		const par = doc.cats[id][1] || 0;
		(kids[par] = kids[par] || []).push(Number(id));
	});

	/* 节点计数要含后代，否则父分类上显示的数字对不上点开后的条目数 */
	const countCache = {};
	const countOf = function (cid) {
		if (countCache[cid] != null)
			return countCache[cid];
		let n = (byCat[cid] || []).length;
		(kids[cid] || []).forEach(function (k) { n += countOf(k); });
		return (countCache[cid] = n);
	};

	const emit = function () {
		const ids = Object.keys(picked).map(Number).sort(function (a, b) { return a - b; });
		onChange(ids.join(','));
	};

	const rows = [];    /* { el, text }，供搜索过滤 */
	const nodes = [];   /* { el, mine, kids }，子节点先入列，便于自底向上滤 */

	const rowOf = function (a) {
		const box = E('input', {
			'type': 'checkbox',
			'checked': picked[a.id] ? '' : null,
			'change': function (ev) {
				if (ev.target.checked)
					picked[a.id] = true;
				else
					delete picked[a.id];
				emit();
			}
		});
		const text = ((a.zh || '') + ' ' + (a.name || '') + ' ' + a.id).toLowerCase();
		const el = E('label', {
			'style': 'display:block; padding:.12em .2em; cursor:pointer'
		}, [
			box, ' ',
			(a.zh || a.name || ('#' + a.id)) + '（' + a.id + '）'
		]);
		rows.push({ el: el, text: text });
		return el;
	};

	const nodeOf = function (cid, depth) {
		const own = (byCat[cid] || []).slice().sort(function (x, y) { return x.id - y.id; });
		const sub = (kids[cid] || []).filter(function (k) { return countOf(k) > 0; });
		if (!own.length && !sub.length)
			return null;

		const mine = [];
		const childNodes = [];
		const body = [];
		/* 子树排在自家应用前面：分组是目录，直接挂在本层的应用是最没归属的
		 * 那几个，放最上面会把真正的分组挤到下面 */
		sub.forEach(function (k) {
			const n = nodeOf(k, depth + 1);
			if (!n)
				return;
			childNodes.push(n);
			body.push(n.el);
		});
		own.forEach(function (a) { mine.push(rowOf(a)); body.push(mine[mine.length - 1]); });
		if (!body.length)
			return null;

		const c = doc.cats[cid];
		const el = E('details', {
			
			'style': 'margin:.15em 0 .15em ' + (depth * 1.1) + 'em'
		}, [
			E('summary', {
				'style': 'cursor:pointer; font-weight:600; padding:.2em 0'
			}, [
				(c ? (c[3] || c[2]) : _('Uncategorized')) + '（' + countOf(cid) + '）'
			]),
			E('div', { 'style': 'padding-left:.8em' }, body)
		]);
		const rec = { el: el, mine: mine, kids: childNodes };
		nodes.push(rec);
		return rec;
	};

	const list = E('div', {}, []);

	/* 顶层直接是分类，不套「所有协议」那一层空壳 */
	const rootId = Object.keys(doc.cats).map(Number).find(function (cid) {
		return doc.cats[cid][2] === 'root';
	});
	const topIds = (rootId != null ? kids[rootId] : kids[0]) || [];
	topIds.slice().sort(function (x, y) { return countOf(y) - countOf(x); })
		.forEach(function (cid) {
			const n = nodeOf(cid, 0);
			if (n)
				list.appendChild(n.el);
		});
	/* 应用挂在分类表里查不到的 group_id 上时不能丢 */
	Object.keys(byCat).forEach(function (g) {
		if (doc.cats[g])
			return;
		byCat[g].forEach(function (a) { list.appendChild(rowOf(a)); });
	});

	/* 搜索时把树摊平：命中的行直接可见，不含命中行的分类整个隐藏，
	 * 否则结果会藏在折叠节点里，看着像没搜到 */
	let filterKey = '';
	const applyFilter = function (k) {
		filterKey = k || '';
		rows.forEach(function (r) {
			r.el.style.display = (!k || r.text.indexOf(k) >= 0) ? '' : 'none';
		});
		nodes.forEach(function (n) {
			let vis = false;
			n.mine.forEach(function (el) {
				if (el.style.display !== 'none')
					vis = true;
			});
			n.kids.forEach(function (c) {
				if (c.el.style.display !== 'none')
					vis = true;
			});
			n.el.style.display = vis ? '' : 'none';
		});
	};

	/* 自定义应用单独挂在树尾。它们不在规则库的分类表里，混进分类树会让
	 * 「按分类找」变成「按分类找 + 猜这一条是哪来的」。
	 *
	 * 读命令（appdpi custom list --json）在这个树被创建时才发生，
	 * 而树只在打开规则表单时创建——进页面不多跑一次 CLI。读不到就整栏
	 * 不出现：自定义应用是附赠的，不该让规则表单打不开。 */
	aui.customApps().then(function (apps) {
		if (!apps || !apps.length)
			return;
		list.appendChild(E('details', {
			'style': 'margin-top:.3em; border-top:1px solid rgba(128,128,128,.28)'
		}, [
			E('summary', { 'style': 'cursor:pointer; padding:.15em 0' },
			  [ _('Custom Applications') + '（' + apps.length + '）' ]),
			E('div', { 'style': 'padding-left:.8em' }, apps.map(function (a) {
				return rowOf({ id: a.id, name: a.name, zh: '', gid: -1 });
			}))
		]));
		/* 新追加的行要跟着当前筛选条件走，否则搜索时它们会一直露在外面 */
		applyFilter(filterKey);
	});

	const search = E('input', {
		'type': 'text',
		'class': 'cbi-input-text',
		'placeholder': _('Filter by name or ID'),
		'style': 'margin:.3em 0',
		'input': function (ev) { applyFilter(ev.target.value.trim().toLowerCase()); }
	});

	return E('div', {}, [
		search,
		E('div', {
			'style': 'max-height:14em; overflow:auto; border:1px solid '
			       + 'rgba(128,128,128,.28); border-radius:4px; padding:.3em .6em'
		}, [ list ])
	]);
}

function selectInput(id, options, value, onChange) {
	return E('select', {
		'id': id, 'class': 'cbi-input-select',
		/* LuCI 的 E() 把函数值按事件名注册成监听器，键名不带 on 前缀 */
		'change': onChange || null
	}, options.map(o => E('option', {
		'value': o[0], 'selected': String(value) === String(o[0]) ? '' : null
	}, [ o[1] ])));
}

/* 快照可能已经是 aui.loadSnapshot() 解析好的对象，也可能是旧的原始
 * JSON 文本；两种都收，读不到或解析失败一律按没有处理。 */
function parseSnapshotDoc(raw) {
	if (!raw)
		return null;
	if (typeof raw === 'object')
		return Array.isArray(raw) ? null : raw;
	try {
		const doc = JSON.parse(raw);
		return doc && typeof doc === 'object' && !Array.isArray(doc) ? doc : null;
	}
	catch (e) {
		return null;
	}
}


/* 表格统一走 aui.fillTable：分页、表头保留与空态都在那边，这里不再存副本。
 * 和 LuCI 其它页面一致。手写 <table> 的话样式与空态都得自己维护一份 */
const fillTable = aui.fillTable;

function makeTable(headers, rows, emptyText) {
	const tbl = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' },
		  headers.map(h => E('th', { 'class': 'th' }, [ h ])))
	]);
	fillTable(tbl, rows.map(r => r.map(c => E('td', { 'class': 'td' }, [ c ]))),
	                 E('em', {}, [ emptyText || _('No data') ]));
	/* 返回滚动容器而不是表格本身：窄屏上表格比视口宽，没有容器时
	 * 超出部分被裁掉。宽屏容器不产生滚动条，不影响观感。 */
	return aui.scrollX(tbl);
}

/* 节标题 + 说明文字。
 *
 * 新建入口不在标题旁，而在表格下方左侧，样式与 LuCI「挂载点」页的
 * 「添加」一致：动作属于这张表，放在表的末尾，看完内容顺手就能加。 */
function secHead(title, helpText, level) {
	/* 类名给样式表用：节标题与页头共用同一套基线（间距、与下方表格的距离），
	 * 之前这里是个没有类的空 div，样式表里的 .appdpi-sec-head 规则一直没生效 */
	const out = [ E(level === 4 ? 'h4' : 'h3', {}, [ title ]) ];
	if (helpText)
		out.push(E('p', { 'class': 'cbi-section-descr' }, [ helpText ]));
	return E('div', { 'class': 'appdpi-sec-head' }, out);
}

/* 表格下方左对齐的新建按钮，与挂载点页的「添加」同一套 class */
function secFoot(btnText, onNew) {
	if (!btnText)
		return '';
	/* 不用 cbi-page-actions：主题给它的是一整条浅灰底 + 顶边框 +
	 * 右对齐（见 cascade.css），铺在表格下面像一块补丁。这里只要
	 * 一个左对齐的按钮 */
	return E('div', { 'class': 'appdpi-add-row' }, [
		E('button', {
			'class': 'btn cbi-button cbi-button-add appdpi-add',
			'click': onNew
		}, [ btnText ])
	]);
}

function parseLines(text) {
	const out = [];
	if (!text)
		return out;
	for (const line of text.split('\n')) {
		const s = line.trim();
		if (!s)
			continue;
		try {
			out.push(JSON.parse(s));
		} catch (e) {
			/* 坏行跳过 */
		}
	}
	return out;
}

/* 面板上的带宽一律用 Mbps 输入/显示；配置文件与命令行仍是 kbps。
 * 换算只放在这一层，命令参数不改语义。 */
function fmtMbps(kbps) {
	const n = Number(kbps) || 0;
	if (n <= 0)
		return '-';
	const mbps = Math.round(n / 100) / 10;      /* 保留一位小数 */
	return (Number.isInteger(mbps) ? String(mbps) : mbps.toFixed(1)) + ' Mbps';
}

function kbpsToMbps(kbps) {
	const n = Number(kbps) || 0;
	if (n <= 0)
		return '';
	const mbps = Math.round(n / 100) / 10;
	return Number.isInteger(mbps) ? String(mbps) : mbps.toFixed(1);
}

function mbpsToKbps(mbps) {
	const n = Number(mbps);
	if (!isFinite(n) || n <= 0)
		return 0;
	return Math.round(n * 1000);
}

/* channels.jsonl 里的 pri 是字符串（"0,5000,3000,..."），命令输出可能是数组。
 * 统一解析成 16 个数的数组，下标就是级号。 */
function priArray(v) {
	const out = new Array(16).fill(0);
	let arr = [];
	if (Array.isArray(v))
		arr = v;
	else if (typeof v === 'string' && v.trim())
		arr = v.split(',');
	arr.slice(0, 16).forEach(function (x, i) { out[i] = Number(x) || 0; });
	return out;
}

const ACTION_NAME = { 0: _('Permit'), 1: _('Block'), 2: _('Rate limit') };
/* 落盘文件里动作是数字，命令与下拉框用 permit/deny/pipe 三个词。
 * 表单回填必须先把数字翻成词，否则 selectInput 按字符串比下来一个都不匹配，
 * 会静悄悄选中第一项——看起来像「原规则本来就是放行」。 */
const ACTION_KEY = { 0: 'permit', 1: 'deny', 2: 'pipe' };

function actionKey(a) {
	if (typeof a === 'string')
		return a;
	return ACTION_KEY[a] || 'permit';
}

function actionText(r) {
	const a = ACTION_NAME[r.action];
	return a || String(r.action);
}

/* 时段串：月,起日-止日,起时:起分:起秒-止时:止分:止秒
 * 第一段为 0 时起止日是星期几（与引擎的白名单一致） */
const WEEK = [ '一', '二', '三', '四', '五', '六', '日' ];

function schedText(str) {
	const m = /^(\d+),(\d+)-(\d+),(\d+):(\d+):(\d+)-(\d+):(\d+):(\d+)$/.exec(str || '');
	if (!m)
		return str || '';
	const n = m.map(Number);
	const hhmm = (h, mi) => String(h).padStart(2, '0') + ':' + String(mi).padStart(2, '0');
	const time = hhmm(n[4], n[5]) + '-' + hhmm(n[7], n[8]);
	if (n[1] === 0) {
		if (n[2] === n[3])
			return '周' + (WEEK[n[2] - 1] || n[2]) + ' ' + time;
		return '周' + (WEEK[n[2] - 1] || n[2]) + '至周' + (WEEK[n[3] - 1] || n[3]) + ' ' + time;
	}
	return n[1] + '月' + n[2] + '-' + n[3] + '日 ' + time;
}

function ruleText(r) {
	const parts = [];
	if (r.inip && r.inip !== 'any')
		parts.push('源 ' + r.inip);
	if (r.outip && r.outip !== 'any')
		parts.push('目标 ' + r.outip);
	if (r.outport && r.outport !== '0-65535')
		parts.push('端口 ' + r.outport);
	/* 地理条件写成「国家/省」，取反加「非」前缀。两者都靠对端地址判定，
	 * 地库没加载时这条规则不命中——摘要里要能看出它依赖外部资源 */
	if (r.geo || r.geop) {
		const g = (r.geo || '') + (r.geop ? (r.geo ? '/' : '') + r.geop : '');
		parts.push((r.geo_not ? '非' : '') + g);
	}
	return parts.join('，') || '任意';
}

/* 配置目录来自 UCI（persist.dir），与引擎的 --persist 同一口径。
 *
 * 例外是 init 的兜底：配置目录建不出来时它会退到 /var/run/appdpi/state，
 * 那时 UCI 里仍写着原路径。所以两个都探一下，先认 UCI 的。 */
function pickStateDir() {
	return aui.stateDir().then(function (dir) {
		const fallback = '/var/run/appdpi/state';
		if (dir === fallback)
			return dir;
		return Promise.all([
			aui.exists(dir, { fs: fs }),
			aui.exists(fallback, { fs: fs })
		]).then(function (r) {
			if (r[0])
				return dir;
			return r[1] ? fallback : dir;
		});
	});
}

/* 规则绑的时段编号。文件里写成 "1,3" 这样的串（与 app 字段同一套写法），
 * 数组也收——早期版本存过数组，读到老文件不能整片失效 */
function schedIds(v) {
	if (Array.isArray(v))
		return v.map(Number).filter(n => n > 0);
	return String(v || '').split(/[,\s]+/).map(Number).filter(n => n > 0);
}

/* 规则表里的「时段」列：写名字，多个用顿号连。一个都没绑就是全天——
 * 这不是"没配好"，是最常见的配置，所以直接写出来而不是留空 */
function schedLabel(scheds, v) {
	const ids = schedIds(v);
	if (!ids.length)
		return _('All day');
	return ids.map(function (id) {
		const s = scheds.find(o => String(o.id) === String(id));
		return s ? (s.name || ('#' + id)) : ('#' + id);
	}).join('、');
}

/* 时段多选。用复选框而不是多选下拉：多选下拉在窄屏上要先点开再按 Ctrl
 * 多选，手机上基本没法用，而这里勾的是「这条规则什么时候生效」，
 * 是规则表单里最需要一眼看清的一项。一个都不勾 = 全天。 */
function buildSchedPicker(scheds, current) {
	const picked = {};
	schedIds(current).forEach(function (n) { picked[n] = true; });

	if (!scheds.length)
		return E('p', { 'class': 'cbi-value-description' },
			[ _('No schedules yet. The rule will apply all day.') ]);

	return E('div', {
		'style': 'max-height:12em; overflow:auto; border:1px solid '
		       + 'rgba(128,128,128,.28); border-radius:4px; padding:.3em .6em'
	}, scheds.map(function (s) {
		return E('label', {
			'style': 'display:block; padding:.15em 0; cursor:pointer'
		}, [
			E('input', {
				'type': 'checkbox',
				'id': 'appdpi-r-sched-' + s.id,
				'value': String(s.id),
				'checked': picked[s.id] ? '' : null
			}),
			' ' + (s.name || ('#' + s.id)) + '（' + schedText(s.time) + '）'
		]);
	}));
}

/* preset：从别处跳过来时先填好的值（例如应用详情里点「配限速」带上
 * ?app=786）。它和 existing 的区别只在标题与"这是新建"的语义上，字段默认值
 * 走同一条路——两套预填逻辑迟早会不一致。 */
function openRuleForm(dir, scheds, existing, chans, preset) {
	const editing = !!existing;
	const e = existing || preset || {};
	/* 有 preset 时也按"已填"处理默认值，但标题仍是新建 */
	const pre = editing || !!preset;
	/* 地理条件依赖 GeoIP 库。没加载库时新建规则不画这三个控件；编辑一条
	 * 本来就配了地理条件的规则仍保留，方便用户看到并删改。 */
	const hasGeo = Boolean(execMeta && Number(execMeta.geoip) > 0);
	const showGeoRule = hasGeo ||
		(editing && Boolean(e.geo || e.geop || e.geo_not));
	/* 规则文件里的 app 是数组，URL 带过来的是逗号分隔的字符串。两种都收，
	 * 否则预填时对字符串调 .join 会直接抛错，而错误只出现在浏览器控制台。 */
	const appCsv = function (v) {
		if (Array.isArray(v))
			return v.join(',');
		return v || '';
	};
	/* 编号留空 = 自动分配。
	 *
	 * 引擎的 policy add 要求 --id 必须 > 0（见 src/main.c 的
	 * 「需要 --id 与 --action」），不会自己挑一个。所以留空时由页面
	 * 取现有最大编号 + 1 填进去——用户不用先想好一个没被占用的号。
	 *
	 * 上限 65535 是引擎的字段宽度；用满了就退回让用户自己填，报错比
	 * 悄悄覆盖一条已有规则好。 */
	const ruleId = () => {
		const v = document.getElementById('appdpi-r-id').value.trim();
		if (v)
			return v;
		/* preset.nextId 由调用方算好传进来（它持有完整规则列表） */
		const next = (preset && preset.nextId) || 0;
		return next > 0 && next <= 65535 ? String(next) : '';
	};
	/* 按 id 取值；控件不存在（例如被隐藏的地理条件）按空值处理，保存不报错 */
	const val = id => {
		const el = document.getElementById(id);
		return el && el.value != null ? String(el.value).trim() : '';
	};
	/* 勾中的时段按编号顺序拼成 "1,3"：与文件里的写法一致，空串表示全天 */
	const pickedScheds = () => scheds.map(s => s.id).filter(function (id) {
		const el = document.getElementById('appdpi-r-sched-' + id);
		return el && el.checked;
	}).join(',');
	/* 分类树勾选后要直接写回这个框，所以先留引用；id 仍要留，
	 * 保存时统一按 id 取值，手填与勾选走同一条路 */
	const appInput = textInput('appdpi-r-app',
		pre ? appCsv(e.app) : '',
		_('Application IDs, comma-separated'), 'width:100%');
	const list = chans || [];

	/* 按字段拼 policy add 的参数。
	 *
	 * 表格里只给了时段、编号、动作、地址、端口、应用、备注这几项输入框；方向、
	 * 优先级、通道、启用没有对应控件，编辑时必须从旧规则原样带回去。少带
	 * 一个，改一次备注就会把通道规则绑的通道抹成 0、把停用的规则悄悄启用。
	 * 加不回去时也用这份旧值把规则补回原位，不让人白丢一条。 */
	const mkArgs = function (src) {
		const app = Array.isArray(src.app) ? src.app.join(',') : (src.app || '');
		const args = [ 'policy', 'add', '--persist', dir ];
		/* 编号留空 = 让引擎自己分配。不能无条件传 --id：传空串时引擎
		 * 报「需要 --id 与 --action」，新建规则必然失败，而页面上什么
		 * 提示都没有（用户只看到弹窗不关）。 */
		if (src.id !== '' && src.id != null)
			args.push('--id', String(src.id));
		args.push('--action', actionKey(src.action));
		for (const [ opt, v ] of [
			/* 空串不传：不绑时段就是全天，命令的默认值也是全天 */
			[ '--sched', src.sched ],
			[ '--inip', src.inip ],
			[ '--outip', src.outip ],
			/* 0-65535 与空都是「不限」，不必传给命令 */
			[ '--inport', src.inport && String(src.inport) !== '0-65535'
				? String(src.inport) : '' ],
			[ '--outport', src.outport && String(src.outport) !== '0-65535'
				? String(src.outport) : '' ],
			[ '--app', app ],
			/* 0 是默认值，传了等于没传；只把非 0 的写进命令 */
			[ '--ttl', src.ttl && String(src.ttl) !== '0' ? String(src.ttl) : '' ],
			[ '--desc', src.desc ],
			[ '--geo', src.geo ],
			[ '--geo-prov', src.geo_prov || src.geop ]
		]) {
			/* 空值与 any 不传给命令：命令对空字符串与不传的处理不同 */
			if (v && v !== 'any')
				args.push(opt, String(v));
		}
		/* 记录日志是开关不是取值：传了就写一条，不传就是关 */
		if (src.log)
			args.push('--log');
		/* 地理取反也是开关：只在勾了时传 */
		if (src.geo_not)
			args.push('--geo-not');
		if (src.dir)
			args.push('--dir', [ 'any', 'up', 'down' ].indexOf(src.dir) >= 0
				? src.dir : ([ 'any', 'up', 'down' ][src.dir] || 'any'));
		/* 只有「限速」动作才带策略与分级。动作从限速改成放行/阻断时，
		 * 不带 --pipe 就等于把它清回 0，不会留下看不见的旧引用 */
		if (src.action === 'pipe') {
			if (src.pri)
				args.push('--pri', String(src.pri));
			if (src.pipe && String(src.pipe) !== '0')
				args.push('--pipe', String(src.pipe));
		}
		if (src.enable === 0 || src.enable === '0' || src.enable === false)
			args.push('--disable');
		return args;
	};

	/* ---- 限速策略选择 ----
	 *
	 * 规则不再面对「通道编号 + 优先级数字」：下拉里直接写策略名和它的
	 * 速率摘要，选完下面再重复一遍共用情况。优先级收进同一块，只有该
	 * 策略配了分级才出现具体级。 */
	const chnRateText = function (c) {
		let t = _('max %s').replace('%s', fmtMbps(c.max_kbps || c.total_kbps));
		if (Number(c.guaranteed_kbps) > 0)
			t += ' · ' + _('guaranteed %s').replace('%s', fmtMbps(c.guaranteed_kbps));
		return t;
	};
	/* 下拉框自己拼：要在同一个节点上挂 change 处理（切换策略时重建分级
	 * 选项）。先建节点再写 node.attrs.change 只在视图测试的桩里成立——
	 * 真 DOM 节点没有 attrs，点击会抛 TypeError，表单根本打不开。 */
	const pipeCur = pre ? String(e.pipe || 0) : '0';
	const pipeSel = E('select', {
		'id': 'appdpi-r-pipe',
		'class': 'cbi-input-select',
		'change': function () { fillLevels(); fillNote(); }
	}, [ [ '0', _('None') ] ].concat(list.map(function (c) {
		return [ String(c.id), (c.name || ('#' + c.id)) + ' — ' + chnRateText(c) ];
	})).map(function (o) {
		return E('option', {
			'value': o[0],
			'selected': o[0] === pipeCur ? '' : null
		}, [ o[1] ]);
	}));
	const priSel = E('select', { 'id': 'appdpi-r-pri', 'class': 'cbi-input-select' });
	const pipeNote = E('div', { 'class': 'cbi-value-description' });
	/* cidArg 只在首次填写时传：这段在 showModal 之前就跑到，节点还没进
	 * 文档，既读不到 select.value 也没法用 getElementById 反查 */
	const fillLevels = function (cidArg) {
		const raw = cidArg != null ? cidArg
			: (pipeSel.value != null ? pipeSel.value : val('appdpi-r-pipe'));
		const cid = Number(raw) || 0;
		const c = list.find(function (x) { return Number(x.id) === cid; });
		const cur = pre ? String(e.pri || 0) : '0';
		while (priSel.firstChild)
			priSel.removeChild(priSel.firstChild);
		priSel.appendChild(E('option', { 'value': '0',
			'selected': cur === '0' ? '' : null }, [ _('No level') ]));
		const arr = priArray(c && (c.pri || c.pri_kbps));
		arr.forEach(function (k, i) {
			if (i > 0 && k > 0)
				priSel.appendChild(E('option', { 'value': String(i),
					'selected': cur === String(i) ? '' : null },
					[ _('Level %s — guaranteed %s')
						.replace('%s', String(i)).replace('%s', fmtMbps(k)) ]));
		});
	};
	const fillNote = function (cidArg) {
		const raw = cidArg != null ? cidArg
			: (pipeSel.value != null ? pipeSel.value : val('appdpi-r-pipe'));
		const cid = Number(raw) || 0;
		const c = list.find(function (x) { return Number(x.id) === cid; });
		const n = c && Number(c.used_rules) > 0 ? Number(c.used_rules) : 0;
		while (pipeNote.firstChild)
			pipeNote.removeChild(pipeNote.firstChild);
		/* 用子文本节点而不是 textContent：LuCI 的 appendChild 接字符串，
		 * 视图测试的桩也按子节点收集文本 */
		if (n > 1)
			pipeNote.appendChild(_('Shared by %s rule(s); changing its rate affects all of them.')
				.replace('%s', String(n)));
	};
	fillLevels(pipeCur);
	fillNote(pipeCur);
	const pipeBlock = E('div', { 'id': 'appdpi-r-pipe-block' }, [
		field(_('Rate Limit Strategy'), pipeSel,
		      _('Pick a strategy. Its rate is shown right in the dropdown, so there is no need to look it up elsewhere.')),
		field(_('Priority'), priSel,
		      _('Only when the strategy defines per-level guarantees: which level this traffic uses. Leave at "No level" otherwise.')),
		pipeNote
	]);
	const syncPipeBlock = function () {
		pipeBlock.style.display = val('appdpi-r-action') === 'pipe' ? '' : 'none';
	};
	/* 初始可见性：只有「限速」动作才显示策略与分级 */
	pipeBlock.style.display =
		((pre ? actionKey(e.action) : 'permit') === 'pipe') ? '' : 'none';

	/* 地理条件依赖地库（--geoip）。库里查不到的地址不算命中，
	 * 所以规则配了不等于一定生效——说明里要讲清楚这一点 */
	const geoFields = showGeoRule ? [
		field(_('Country'), textInput('appdpi-r-geo',
			pre && e.geo ? e.geo : '', _('CN / 中国')),
		      _('Match the peer address country. Requires a geo database (--geoip); addresses the database does not know never match.')),
		field(_('Province'), textInput('appdpi-r-geo-prov',
			pre && e.geop ? e.geop : '', _('河北')),
		      _('Match the peer address province as reported by the geo database.')),
		field(_('Exclude Country'), E('input', {
			'type': 'checkbox',
			'id': 'appdpi-r-geo-not',
			'checked': (pre && e.geo_not) ? '' : null
		}), _('Invert the country/province condition: match everything except it.'))
	] : [];

	ui.showModal(editing ? _('Edit Rule') : _('New Rule'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('A rule matches traffic by address, port or application, then permits it, blocks it or limits it by a strategy. Rules run in ascending ID order and stop at the first hit.')
		]),
		/* 时段多选：勾几个就是几个，「或」关系；一个都不勾 = 全天 */
		field(_('Schedules'), buildSchedPicker(scheds, pre ? e.sched : ''),
		      _('Leave empty to apply all day. Picking several schedules means OR: the rule is active while any of them is inside its window.')),
		field(_('Rule ID'), textInput('appdpi-r-id',
			pre && e.id ? String(e.id) : '', '1-65535'),
		      _('Lower IDs match first and matching stops at the first hit.')),
		field(_('Rule action'), selectInput('appdpi-r-action', [
			[ 'permit', _('Permit') ], [ 'deny', _('Block') ], [ 'pipe', _('Rate limit') ]
		], pre ? actionKey(e.action) : undefined,
			function () { syncPipeBlock(); }),
		      _('Permit lets the traffic through and later rules still apply. Block drops it and stops matching. Rate Limit puts it into the strategy selected below.')),
		/* 日志开关放在动作下面：它修饰的是动作的结果，不是匹配条件 */
		field(_('Record log'), E('input', {
			'type': 'checkbox',
			'id': 'appdpi-r-log',
			'checked': (pre ? (e.log ? '' : null) : null)
		}), _('Write a record to the traffic log when this rule matches. Off by default; log entries are kept for 7 days.')),
		field(_('Source Address'), textInput('appdpi-r-inip',
			pre && e.inip && e.inip !== 'any' ? e.inip : '',
			_('any / 192.168.1.0/24 / @2')),
		      _('A leading @ID references an IP table; separate several entries with commas.')),
		field(_('Destination Address'), textInput('appdpi-r-outip',
			pre && e.outip !== 'any' ? e.outip : '', 'any'),
		      _('Leave empty or enter any to match every address.')),
		field(_('Destination Port'), textInput('appdpi-r-outport',
			pre && e.outport !== '0-65535' ? e.outport : '',
			_('443 or 80-8080')),
		      _('0 means any port. A single port or a range such as 80-8080 is also accepted.')),
		...geoFields,
		/* 源端口之前没有控件：只能靠命令行配。规则要区分「谁发起的」时
		 * 必须能写这一项，否则同样的目的端口只能一刀切。 */
		field(_('Source Port'), textInput('appdpi-r-inport',
			pre && e.inport !== '0-65535' ? e.inport : '',
			_('Empty for any')),
		      _('A single port or a range such as 1024-65535.')),
		field(_('Direction'), selectInput('appdpi-r-dir', [
			[ 'any', _('Any') ], [ 'up', _('Upstream Traffic') ], [ 'down', _('Downstream') ]
		], pre ? ([ 'any', 'up', 'down' ][e.dir || 0] || 'any') : undefined),
		      _('Restricts the rule to one direction; Any matches both.')),

		field(_('Application'), E('div', {}, [
			appInput,
			E('details', { 'style': 'margin-top:.4em' }, [
				E('summary', {
					'style': 'cursor:pointer; color:#2b7cd3'
				}, [ _('Pick by Category') ]),
				buildAppTree(pre ? appCsv(e.app) : '',
					function (csv) { appInput.value = csv; })
			])
		]), _('Leave empty to match every application. Picking here writes the IDs into the field above; IDs can also be typed directly.')),
		pipeBlock,
		field(_('Enabled'), E('input', {
			'type': 'checkbox',
			'id': 'appdpi-r-enable',
			/* 新建（含从详情跳过来的）默认勾上：不勾的话规则存下去就是停用
			 * 状态，用户点完「下发限速」看着弹窗保存成功，实际什么都没生效。 */
			'checked': (editing ? !!e.enable
				: (preset ? preset.enable !== false : true)) ? '' : null
		}), _('Unchecking keeps the rule but stops it from matching.')),
		field(_('Block Duration'), textInput('appdpi-r-ttl',
			pre && e.ttl ? String(e.ttl) : '', '',
			'width:8em'), _('Seconds. Empty or 0 uses the global block timeout, 600 by default.')),
		field(_('Description'), textInput('appdpi-r-desc',
			pre ? (e.desc || '') : '', '')),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': () => {
					const enBox = document.getElementById('appdpi-r-enable');
					const logBox = document.getElementById('appdpi-r-log');
					const args = mkArgs({
						sched: pickedScheds(),
						id: ruleId(),
						action: val('appdpi-r-action'),
						inip: val('appdpi-r-inip'),
						outip: val('appdpi-r-outip'),
						inport: val('appdpi-r-inport'),
						outport: val('appdpi-r-outport'),
						app: val('appdpi-r-app'),
						ttl: val('appdpi-r-ttl'),
						desc: val('appdpi-r-desc'),
						pipe: val('appdpi-r-pipe'),
						dir: val('appdpi-r-dir'),
						pri: val('appdpi-r-pri') || 0,
						geo: val('appdpi-r-geo'),
						geo_prov: val('appdpi-r-geo-prov'),
						geo_not: (function () {
							const b = document.getElementById('appdpi-r-geo-not');
							return b && b.checked ? 1 : 0;
						}()),
						enable: enBox && enBox.checked ? 1 : 0,
						log: logBox && logBox.checked ? 1 : 0
					});
					const add = () => run(args).then(done);
					if (!editing)
						return add().catch(fail);
					/* 引擎侧没有就地改规则：按旧编号删掉，再按新值加回来。
					 * 编号由 --id 指定，重建后不变。加不回去就把旧规则原样
					 * 补回原位——否则一个写错的端口就等于丢了条规则。 */
					return run([ 'policy', 'rm', '--persist', dir,
						'--id', String(e.id) ])
						.then(function () {
							return add().catch(function (err) {
								return run(mkArgs(e)).then(
									function () { fail(err); },
									function () { fail(err); });
							});
						}, fail);
				}
			}, [ _('Save') ])
		])
	], 'appdpi-modal');
}

/* 新建时段。
 *
 * 时段串是「月,起日-止日,起时:起分:起秒-止时:止分:止秒」，第一段有两种含义：
 * 0 表示起止日是星期几，1-12 表示月份。这个双义来自兼容约定：
 * schtime 字段（见 docs/architecture.md），页面把它拆成两个明确的选项，
 * 不让人去记数字。
 */
function openSchedForm(dir, existing) {
	const MONTHS = [];
	for (let i = 1; i <= 12; i++)
		MONTHS.push([ String(i), String(i) ]);

	const inp = id => document.getElementById(id).value.trim();

	/* 编辑时把旧时段串拆回各字段；拆不开就留空，让用户重填 */
	const editing = !!existing;
	const ex = existing || {};
	const m = /^(\d+),(\d+)-(\d+),(\d+):(\d+):(\d+)-(\d+):(\d+):(\d+)$/
		.exec(String(ex.time || '')) || [];
	const exMonth = m.length ? m[1] : '';
	const exFrom = m.length ? m[2] : '';
	const exTo = m.length ? m[3] : '';
	const hmOf = (h, mi) => (m.length
		? String(h) + ':' + (Number(mi) < 10 ? '0' : '') + String(mi) : '');

	/* 起止日用文本框而不是下拉：两种模式下取值域不同（1-7 与 1-31），
	 * 一个下拉装不下两套，按模式换选项又要在弹窗里重建 DOM */
	ui.showModal(editing ? _('Edit Schedule') : _('New Schedule'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('A schedule is a named time window. Rules pick one or more schedules and are active only inside them.')
		]),
		/* 名字是必填项：规则表单里靠它辨认，两个都叫「时段 1」的窗口没人分得清 */
		field(_('Schedule name'), textInput('appdpi-s-name',
			editing ? (ex.name || '') : '', _('e.g., work hours, weekend')),
		      _('Only a label. It shows up in the rule form and in the rule list.')),
		field(_('Recurrence'), selectInput('appdpi-s-mode', [
			[ 'week', _('Weekly') ], [ 'month', _('Monthly') ]
		], m.length ? (m[1] === '0' ? 'week' : 'month') : undefined),
		      _('Weekly: enter 1-7 for start and end day, Monday being 1. Monthly: enter the day of the month, 1-31.')),
		field(_('Month'), selectInput('appdpi-s-month', MONTHS),
		      _('Applies only when Recurrence is Monthly.')),
		field(_('Start Day'), textInput('appdpi-s-from', exFrom || '1', _('1-7 or 1-31'))),
		field(_('End Day'), textInput('appdpi-s-to', exTo || '5', _('1-7 or 1-31'))),
		field(_('Start Time'), textInput('appdpi-s-t1',
			m.length ? hmOf(m[4], m[5]) : '09:00', 'HH:MM')),
		field(_('End Time'), textInput('appdpi-s-t2',
			m.length ? hmOf(m[7], m[8]) : '18:00', 'HH:MM')),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': () => {
					const name = inp('appdpi-s-name');
					if (!name) {
						aui.toast(E('p', {}, [ _('Name is required.') ]), 'warning');
						return;
					}
					const mode = inp('appdpi-s-mode');
					const hm = (v, dflt) => {
						const m = /^(\d{1,2}):(\d{1,2})$/.exec(v || '');
						if (!m)
							return dflt;
						return Number(m[1]) + ':' + Number(m[2]) + ':0';
					};
					const t1 = hm(inp('appdpi-s-t1'), '9:0:0');
					const t2 = hm(inp('appdpi-s-t2'), '18:0:0');
					const month = mode === 'month' ? inp('appdpi-s-month') : '0';
					const from = inp('appdpi-s-from') || '1';
					const to = inp('appdpi-s-to') || '1';
					const tm = month + ',' + from + '-' + to + ',' + t1 + '-' + t2;
					/* 编辑走 set：编号不变，已经绑着它的规则不受影响。
					 * 删了重建会换编号，那些规则会静默变回全天生效 */
					const args = editing
						? [ 'sched', 'set', '--persist', dir,
						    '--id', String(ex.id), '--name', name, '--time', tm ]
						: [ 'sched', 'add', '--persist', dir,
						    '--name', name, '--time', tm ];
					return run(args).then(done).catch(fail);
				}
			}, [ _('Save') ])
		])
	], 'appdpi-modal');
}

/* 新建通道。
 *
 * 单位统一用 Kbps，与命令和界面统一：50000 而不是 50——
 * 换单位是最容易出错的地方，页面不做这层换算。
 * 保证带宽不得超过总带宽，这条约束命令会拦，页面先拦住省一个往返。 */
/* pri_kbps 数组 → 逗号串，去掉尾部连续的 0，避免 16 个数全是 0 的长串。
 * 首部与中间的 0 要留着：位置就是级号，删掉会整体错位 */
/* 限速策略表单。
 *
 * 面向用户只有三样：最高带宽、保底带宽、每日配额。内部的
 * total_kbps / max_kbps / guaranteed_kbps 映射成「最高」两处都写同一个值
 * （通道总带宽与最大带宽在本产品里没有分开表达的必要），保底写
 * guaranteed_kbps。
 *
 * 分级保证（16 级）是 兼容项，默认折叠在「高级」里，行式编辑器与
 * 「应用库 → 自定义应用 → 域名」同构：左下拉选级号、中间填 Mbps、右侧加减。
 * 旧配置里的逗号串在这里铺成行，保存时再拼回去。
 */
function openChannelForm(dir, existing) {
	const editing = !!existing;
	const ex = existing || {};
	const inp = id => document.getElementById(id).value.trim();

	/* ---- 分级行 ---- */
	const priBox = E('div', { 'id': 'appdpi-c-pri-rows' });
	const priRows = [];
	let priSeq = 0;

	const makePriRow = function(level, mbps) {
		const n = priSeq++;
		const lvId = 'appdpi-c-pri-lv-' + n;
		const valId = 'appdpi-c-pri-mbps-' + n;
		const lvSel = E('select', {
			'id': lvId, 'class': 'cbi-input-select',
			'style': 'flex:0 0 auto; width:8em; box-sizing:border-box'
		}, [ E('option', { 'value': '0' }, [ _('Level 0 (no level)') ]) ]
			.concat(Array.from({ length: 15 }, function (x, i) {
				return E('option', { 'value': String(i + 1) },
					[ _('Level %s').replace('%s', String(i + 1)) ]);
			})));
		lvSel.value = String(level || 0);
		const valIn = E('input', {
			'id': valId, 'type': 'number', 'step': '0.1', 'min': '0',
			'class': 'cbi-input-text',
			'style': 'flex:1 1 0; min-width:0; box-sizing:border-box',
			'value': mbps || '', 'placeholder': _('e.g., 20')
		});
		const row = { lvId: lvId, valId: valId, el: null };
		const plus = E('button', {
			'class': 'btn cbi-button', 'style': 'flex:0 0 auto; padding:0 .5em',
			'click': function () { insertRowAfter(row); }
		}, [ '+' ]);
		const minus = E('button', {
			'class': 'btn cbi-button', 'style': 'flex:0 0 auto; padding:0 .5em',
			'click': function () { removeRow(row); }
		}, [ '\u2212' ]);
		row.el = E('div', {
			'style': 'display:flex; align-items:center; gap:.3em;'
			       + ' width:100%; box-sizing:border-box; margin-bottom:.3em'
		}, [ lvSel, valIn, plus, minus ]);
		return row;
	};

	const syncRows = function() {
		while (priBox.firstChild)
			priBox.removeChild(priBox.firstChild);
		priRows.forEach(function (r) { priBox.appendChild(r.el); });
	};

	const insertRowAfter = function(after, level, mbps) {
		const r = makePriRow(level, mbps);
		const at = after ? priRows.indexOf(after) + 1 : priRows.length;
		priRows.splice(at, 0, r);
		syncRows();
	};

	const removeRow = function(row) {
		const at = priRows.indexOf(row);
		if (at < 0)
			return;
		priRows.splice(at, 1);
		syncRows();
	};

	/* 旧配置铺成行：只铺有值的级；一个都没有就留空（不分级） */
	const oldPri = priArray(ex.pri || ex.pri_kbps);
	oldPri.forEach(function (v, i) {
		if (!v)
			return;
		const want = kbpsToMbps(v);
		insertRowAfter(null, i, want);
	});

	const readPriCsv = function() {
		const arr = new Array(16).fill(0);
		const seen = {};
		for (const r of priRows) {
			const lv = Number(document.getElementById(r.lvId).value) || 0;
			const k = mbpsToKbps(document.getElementById(r.valId).value);
			if (!k)
				continue;
			if (seen[lv])
				throw new Error(_('Level %s is configured twice.').replace('%s', String(lv)));
			seen[lv] = 1;
			arr[lv] = k;
		}
		let last = arr.length - 1;
		while (last >= 0 && !arr[last])
			last--;
		return last < 0 ? '0' : arr.slice(0, last + 1).join(',');
	};

	const priAdd = E('button', {
		'class': 'btn cbi-button cbi-button-add',
		'style': 'margin-top:.2em',
		'click': function () { insertRowAfter(null, 0, ''); }
	}, [ _('+ Add level') ]);

	ui.showModal(editing ? _('Edit Rate Limit Strategy') : _('New Rate Limit Strategy'), [
		field(_('Name'), textInput('appdpi-c-name',
			editing ? (ex.name || '') : '', _('e.g., office, video'))),
		field(_('Max Bandwidth (Mbps)'), textInput('appdpi-c-max',
			editing ? kbpsToMbps(ex.max_kbps || ex.total_kbps) : '', '100',
			'width:9em'),
		      _('The hard ceiling of this pool. Everything using this strategy shares it; traffic that is not pointed at any strategy is not affected.')),
		field(_('Guaranteed Bandwidth (Mbps)'), textInput('appdpi-c-guaranteed',
			editing ? kbpsToMbps(ex.guaranteed_kbps) : '', _('Leave empty for no guarantee'),
			'width:9em'),
		      _('What this pool is guaranteed to get when the line is busy. When it is idle, others may borrow the spare capacity. Empty means no guarantee.')),
		field(_('Daily Quota (GB)'), textInput('appdpi-c-quota',
			editing && ex.daily_quota_mb
				? String(Math.round(Number(ex.daily_quota_mb) / 102.4) / 10) : '', '0',
			'width:9em'),
		      _('Total traffic allowed per day; empty or 0 means unlimited. When used up, this strategy stops until the next day.')),
		field(_('Enabled'), E('input', {
			'type': 'checkbox',
			'id': 'appdpi-c-enable',
			'checked': (!editing || !!ex.enable) ? '' : null
		}), _('Unchecking keeps the strategy and its rules but stops applying it.')),
		field(_('Description'), textInput('appdpi-c-desc',
			editing ? (ex.desc || '') : '', '')),
		/* 高级：分级保证。默认折叠，普通用户不需要展开 */
		E('details', { 'style': 'margin:.6em 0' }, [
			E('summary', {
				'style': 'cursor:pointer; color:#2b7cd3'
			}, [ _('Advanced: per-level guarantees') ]),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Splits this pool into several sub-channels, each with its own guarantee. Useful when one pool carries traffic of different importance (for example calls and downloads). A rule picks a level with its Priority. Leave empty for one tier.')
			]),
			priBox,
			priAdd
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': () => {
					const name = inp('appdpi-c-name');
					const maxK = mbpsToKbps(inp('appdpi-c-max'));
					const guarK = mbpsToKbps(inp('appdpi-c-guaranteed'));
					const enBox = document.getElementById('appdpi-c-enable');
					if (!name || !maxK) {
						aui.toast(E('p', {}, [ _('Name and max bandwidth are required.') ]), 'warning');
						return;
					}
					if (guarK > maxK) {
						aui.toast(E('p', {}, [ _('Guaranteed bandwidth cannot exceed max bandwidth.') ]), 'warning');
						return;
					}
					let priCsv;
					try {
						priCsv = readPriCsv();
					} catch (e) {
						aui.toast(E('p', {}, [ e.message ]), 'warning');
						return;
					}
					const priSum = priArray(priCsv).reduce((a, b) => a + b, 0);
					if (priSum > maxK) {
						aui.toast(E('p', {}, [
							_('The sum of level guarantees cannot exceed the max bandwidth.')
						]), 'warning');
						return;
					}
					const quotaGb = Number(inp('appdpi-c-quota')) || 0;
					/* 通道总带宽与最大带宽写同一个值：面板只问「最高」，
					 * 两个字段的分开表达是 内部结构，用户不需要知道 */
					const args = editing
						? [ 'channel', 'set', '--persist', dir,
						    '--id', String(ex.id), '--total', String(maxK),
						    '--max', String(maxK) ]
						: [ 'channel', 'add', '--persist', dir,
						    '--name', name, '--total', String(maxK),
						    '--max', String(maxK) ];
					if (guarK > 0)
						args.push('--guaranteed', String(guarK));
					if (quotaGb > 0)
						args.push('--quota', String(Math.round(quotaGb * 1024)));
					args.push('--pri', priCsv);
					args.push('--enable', enBox && enBox.checked ? '1' : '0');
					if (inp('appdpi-c-desc'))
						args.push('--desc', inp('appdpi-c-desc'));
					return run(args).then(done).catch(fail);
				}
			}, [ _('Save') ])
		])
	], 'appdpi-modal');
}

/* 删之前确认。策略删掉可能让原本被阻断的流量放行，误删的后果不对称 */
function confirmRemove(text, args) {
	ui.showModal(_('Confirm Delete'), [
		E('p', {}, [ text ]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-negative',
				'click': () => run(args).then(done).catch(fail)
			}, [ _('Delete') ])
		])
	], 'appdpi-modal');
}

/* ---- 命中测试 ----
 *
 * 规则配完最想知道的是「这条流量会不会被它拦住」。拿真实流量去试代价太大，
 * `policy check` 就是干这个的：给它五元组，它按与引擎相同的顺序走一遍规则，
 * 报出命中哪一条、什么动作。诊断用，不写任何状态。
 */
function openCheckForm(dir) {
	const src = E('input', { 'id': 'appdpi-chk-src', 'type': 'text',
		'class': 'cbi-input-text', 'style': 'width:12em',
		'placeholder': '192.168.1.100' });
	const dst = E('input', { 'id': 'appdpi-chk-dst', 'type': 'text',
		'class': 'cbi-input-text', 'style': 'width:12em',
		'placeholder': '1.1.1.1' });
	const dport = E('input', { 'id': 'appdpi-chk-dport', 'type': 'number',
		'class': 'cbi-input-text', 'style': 'width:7em', 'placeholder': '443' });
	const proto = E('select', { 'id': 'appdpi-chk-proto', 'class': 'cbi-input-select' }, [
		E('option', { 'value': '6' }, [ 'TCP' ]),
		E('option', { 'value': '17' }, [ 'UDP' ]),
		E('option', { 'value': '1' }, [ 'ICMP' ])
	]);
	const out = E('div', { 'class': 'cbi-section-descr' }, []);

	const runCheck = function () {
		const a = [ 'policy', 'check', '--persist', dir, '--json',
			'--src', src.value.trim(), '--dst', dst.value.trim() ];
		if (dport.value)
			a.push('--dport', dport.value);
		a.push('--proto', proto.value);
		while (out.firstChild)
			out.removeChild(out.firstChild);
		return run(a).then(function (res) {
			let d = null;
			try { d = JSON.parse((res.stdout || '').trim()); } catch (e) { d = null; }
			if (!d) {
				out.appendChild(E('p', {}, [ (res.stderr || '').trim() || _('No answer.') ]));
				return;
			}
			const act = d.action === 'deny' ? _('Block')
				: d.action === 'pipe' ? _('Bandwidth Channel') : _('Permit');
			/* 命中结果里的那一栏原来是策略组名；组没了，改显示命中时
			 * 规则所处的时段——「这条规则此刻到底在不在窗口内」正是
			 * 用命中测试最想确认的事 */
			out.appendChild(E('p', {}, d.matched
				? [ _('Matched rule') + ' ' + d.matched + '（' + _('Schedules') +
				    ' ' + (d.sched || _('All day')) + '）· ' + act +
				    (d.desc ? ' · ' + d.desc : '') ]
				: [ _('No rule matched. Traffic is allowed by default.') ]));
			if (d.action === 'pipe')
				out.appendChild(E('p', {}, [
					_('Bandwidth Channel') + ' ' + d.pipe + ' · ' + _('Priority') + ' ' + d.pri
				]));
		}).catch(function (e) {
			out.appendChild(E('p', {}, [ e.message || String(e) ]));
		});
	};

	ui.showModal(_('Test Matching'), [
		field(_('Source Address'), src, _('The LAN side address.')),
		field(_('Destination Address'), dst, ''),
		field(_('Destination Port'), dport, _('Leave empty to ignore the port.')),
		field(_('Protocol'), proto, ''),
		E('div', { 'class': 'cbi-value' }, [
			E('div', { 'class': 'cbi-value-field' }, [ out ])
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Close') ]),
			E('button', { 'class': 'btn cbi-button cbi-button-action',
				'click': runCheck }, [ _('Test') ])
		])
	], 'appdpi-modal');
}

/* ---- 把通道配置变成真正的限速 ----
 *
 * 通道只是数据：不生成 tc 脚本并执行，网卡上什么都不会变。之前面板能配
 * 通道却没有任何下发入口，用户以为配了就生效，实际一点带宽都没限住。
 *
 * 表单只收几个参数，脚本由 `appdpi channel script` 生成——那是唯一一份
 * 知道 mark 基址、prio 上限与叶子队列写法的地方，页面不重复实现。
 * 预览与执行用同一份输出，避免"看到的"和"跑起来的"不是一份东西。
 */
function openApplyForm(dir, chans, data) {
	if (!chans.length) {
		aui.toast(E('p', {}, [
			_('Create a channel with a bandwidth first.')
		]), 'warning');
		return;
	}

	/* 不预填接口名，只把它放进 placeholder。写死 br-lan 在 LAN 口是 eth0 的
	 * 机器（本机就是）上一定失败；直接预填抓包口又等于替用户做了"对这个口
	 * 下发 tc"的决定——这个决定在 dae 共存时要谨慎（它的 clsact 与入向限速
	 * 抢同一个 ffff: 句柄）。所以：给建议，不给默认动作。 */
	const dev = E('input', { 'id': 'appdpi-apply-dev',
		'type': 'text', 'class': 'cbi-input-text',
		'style': 'width:14em', 'value': '',
		'placeholder': (data && data.iface) || 'br-lan' });
	const link = E('input', { 'id': 'appdpi-apply-link',
		'type': 'number', 'class': 'cbi-input-text', 'step': '0.1', 'min': '0',
		'style': 'width:10em', 'placeholder': '1000' });
	const inDev = E('input', { 'id': 'appdpi-apply-in',
		'type': 'text', 'class': 'cbi-input-text',
		'style': 'width:14em', 'placeholder': _('leave empty for egress only') });
	const out = E('pre', {
		'style': 'max-height:18em; overflow:auto; background:rgba(128,128,128,.12);'
		       + ' padding:.6em; font-size:.85em; white-space:pre-wrap'
	}, [ _('Fill in the top fields, then preview.') ]);

	const argsOf = function () {
		const a = [ 'channel', 'script', '--persist', dir, '--dev', dev.value.trim(),
			/* 界面按 Mbps 输入，命令仍要 kbps */
			'--link', String(mbpsToKbps(link.value)) ];
		const inIf = inDev.value.trim();
		if (inIf) {
			a.push('--in-dev', inIf);
			a.push('--in-ifb', 'ifb0');
		}
		return a;
	};

	let scriptText = '';

	const preview = function () {
		return run(argsOf()).then(function (res) {
			scriptText = res.stdout || '';
			out.textContent = scriptText;
			return scriptText;
		}).catch(function (e) {
			out.textContent = e.message || String(e);
			scriptText = '';
		});
	};

	/* 下发交给 `channel apply`，不要再把生成的脚本直接 sh 掉：
	 * apply 会先查根队列归属，别人的队列（SQM/CAKE）默认拒绝并返回 3，
	 * 用户确认后才带 --force；还会记下发状态，面板才能显示实际生效情况。
	 * 直接跑脚本等于绕过了这层保护——预览里看不出网卡上原来有什么。 */
	const runApply = function (force) {
		const ifname = dev.value.trim();
		const rate = mbpsToKbps(link.value);
		const a = [ 'channel', 'apply', '--persist', dir, '--dev', ifname,
		            '--link', String(rate), '--json' ];
		const inIf = inDev.value.trim();
		if (inIf) {
			a.push('--in-dev', inIf);
			a.push('--in-ifb', 'ifb0');
		}
		if (force)
			a.push('--force');
		return fs.exec(APPDPI, a).then(function (res) {
			if (res && res.code === 3) {
				let info = {};
				try { info = JSON.parse(String(res.stdout || '').trim()); }
				catch (e) { info = {}; }
				return new Promise(function (resolve) {
					ui.showModal(_('Interface already has a queue'), [
						E('p', {}, [
							_('The root queue on %s is "%s", not one of ours. Continuing replaces it, and its shaping rules stop working.')
								.replace('%s', ifname)
								.replace('%s', String(info.root || _('unknown')))
						]),
						E('div', { 'class': 'right' }, [
							E('button', { 'class': 'btn',
								'click': function () { ui.hideModal(); resolve(false); }
							}, [ _('Cancel') ]),
							E('button', {
								'class': 'btn cbi-button cbi-button-negative',
								'click': function () { ui.hideModal(); resolve(true); }
							}, [ _('Apply Anyway') ])
						])
					], 'appdpi-modal');
				}).then(function (yes) {
					return yes ? runApply(true) : false;
				});
			}
			if (!res || res.code !== 0) {
				aui.toast(E('p', {}, [
					_('Running the script failed:') + ' ' +
					((res && (res.stderr || res.stdout)) || '').trim()
				]), 'danger');
				return false;
			}
			aui.toast(E('p', {}, [
				_('Rate limiting applied. It stays until you clear it or reboot.')
			]));
			return true;
		}).catch(function (e) {
			aui.toast(E('p', {}, [ e.message || String(e) ]), 'danger');
			return false;
		});
	};

	const apply = function () {
		if (!dev.value.trim()) {
			aui.toast(E('p', {}, [
				_('Fill in the interface first.')
			]), 'warning');
			return;
		}
		return runApply(false);
	};

	/* 清除：调引擎的精确清理，只删本插件自己建的 htb 1: 树。
	 *
	 * 以前这里手写 tc 命令，其中 `tc qdisc del dev X root` 不判断根队列是
	 * 谁的——用户装了 SQM/CAKE 会被一起删掉；`handle ffff: ingress` 在
	 * 6.6 上直接报 "Invalid qdisc name"；还会无条件删 ifb0 的 root。
	 * 现在走 `channel clear --keep-bpf`：
	 *   - 只在根队列确实是 `htb 1:` 时才删；
	 *   - 保留 clsact 上的 bpf 过滤器——它同时承担地址级阻断判据，运行时
	 *     删掉会把首包阻断一起关掉；
	 *   - 不动 pin、nft 表与别人的队列。
	 * 清除是破坏性动作（流量恢复不限速），所以要二次确认。 */
	const doClear = function (ifname) {
		return fs.exec(APPDPI, [ 'channel', 'clear', '--dev', ifname, '--keep-bpf' ])
			.then(function (res) {
				if (res.code !== 0) {
					aui.toast(E('p', {}, [
						_('Clearing failed:') + ' ' +
						(res.stderr || res.stdout || '').trim()
					]), 'danger');
					return;
				}
				aui.toast(E('p', {}, [
					_('Rate limiting cleared. Traffic is unlimited again; channels and rules are kept.')
				]));
				ui.hideModal();
				window.location.reload();
			}).catch(function (e) {
				aui.toast(E('p', {}, [ e.message || String(e) ]), 'danger');
			});
	};

	const clear = function () {
		const d = dev.value.trim();
		if (!d) {
			aui.toast(E('p', {}, [
				_('Fill in the interface first: clearing only needs the interface, not the link rate.')
			]), 'warning');
			return;
		}
		ui.showModal(_('Clear Rate Limiting'), [
			E('p', {}, [
				_('Traffic on this interface will be unlimited again. Channels and rules are kept and can be applied again at any time.')
			]),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Only the queue built by this plugin is removed. Other queues (SQM/CAKE) and the proxy tools\' filters are left untouched, and blocking keeps working.')
			]),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Note: if applying replaced SQM earlier, clearing does not restore it. Re-enable SQM on its own page.')
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
				E('button', {
					'class': 'btn cbi-button cbi-button-negative',
					'click': function () { return doClear(d); }
				}, [ _('Clear Now') ])
			])
		], 'appdpi-modal');
	};

	ui.showModal(_('Apply Rate Limiting Rules'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Saving a strategy only writes the configuration; the kernel still has no queue to put traffic in. This form turns the strategies into tc queues and runs them on the interface. Apply again after changing any bandwidth.')
		]),
		field(_('Interface'), dev, _('The interface traffic leaves from. Use the LAN bridge (for example br-lan) to limit download; use the WAN interface to limit upload. Apply once per direction.')),
		field(_('Link Rate (Mbps)'), link, _('Total bandwidth of that line in Mbps, for example 1000 for 1 Gbps. Too low a value caps all traffic on the interface.')),
		field(_('Inbound Interface'), inDev, _('Only for whole-interface download limiting: the WAN interface whose traffic is mirrored to ifb0 before queuing. Needs kmod-ifb. Leave empty for normal per-strategy limiting.')),
		E('div', { 'class': 'cbi-value' }, [
			E('div', { 'class': 'cbi-value-field' }, [ out ])
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Close') ]),
			E('button', { 'class': 'btn cbi-button', 'click': preview }, [ _('Preview') ]),
			E('button', { 'class': 'btn cbi-button cbi-button-reset', 'click': clear },
				[ _('Clear') ]),
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': apply },
				[ _('Apply') ])
		])
	], 'appdpi-modal');
}

/* ---- 地址表 / 域名表 ----
 *
 * 规则里用 @编号 引用。库里没有条目时 @编号 就是一条永不命中的条件，
 * 规则看着配好了、实际没生效，所以列表要显示条目数，0 条要有提示。
 */
function openObjectForm(dir, type, existing) {
	const editing = !!existing;
	const ex = existing || {};
	const inp = id => document.getElementById(id).value.trim();
	const label = type === 'ip' ? _('IP Table') : _('Domain Table');

	const title = type === 'ip' ? _('IP Table') : _('Domain Table');
	ui.showModal(editing ? _('Rename entry') + ' ' + title
	                     : (type === 'ip' ? _('New IP Table') : _('New Domain Table')), [
		field(_('Name'), textInput('appdpi-o-name',
			editing ? (ex.name || '') : '', _('e.g., servers, blocked-domains'))),
		field(_('Note'), textInput('appdpi-o-note',
			editing ? (ex.note || '') : '', '')),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': () => {
					const name = inp('appdpi-o-name');
					const note = inp('appdpi-o-note');
					if (!name) {
						aui.toast(E('p', {}, [ _('Name is required.') ]), 'warning');
						return;
					}
					const args = editing
						? [ 'object', 'rename', '--persist', dir, '--type', type,
						    '--id', String(ex.id), '--name', name ]
						: [ 'object', 'add', '--persist', dir, '--type', type,
						    '--name', name ];
					if (note)
						args.push('--note', note);
					return run(args).then(done).catch(fail);
				}
			}, [ _('Save') ])
		])
	], 'appdpi-modal');
}

/* 条目管理：列出现有条目、可删、可加。一次加一条——命令一次只收一个值，
 * 批量导入走 --file，页面上不做多行粘贴解析（会把逗号与空格规则搞混）。 */
function openObjectItems(dir, type, obj) {
	const label = type === 'ip' ? _('IP Table') : _('Domain Table');
	/* 列表与输入行分开放：redraw 只重画列表，输入框和「添加」按钮是固定的。
	 * 之前两样都挂在同一个容器上，redraw 一清空就把输入框也删了——弹窗里
	 * 只剩一句「还没有条目」，没有任何加条目的入口。 */
	const listWrap = E('div', {});
	const body = E('div', {}, [ listWrap ]);

	const redraw = function () {
		return run([ 'object', 'show', '--persist', dir, '--type', type,
		            '--id', String(obj.id), '--json' ]).then(function (res) {
			let rows = [];
			try { rows = JSON.parse((res.stdout || '').trim() || '[]'); }
			catch (e) { rows = []; }

			while (listWrap.firstChild)
				listWrap.removeChild(listWrap.firstChild);
			/* 条目数按刚取到的实际条数显示：obj.count 是页面加载那一刻的
			 * 快照，加一条之后不刷新就是旧的 */
			listWrap.appendChild(E('p', {}, [
				_(label) + ' ' + obj.id + '（' + (obj.name || '') + '）· ' +
				_('Entries') + ': ' + String(rows.length)
			]));
			const list = E('div', { 'style': 'max-height:16em; overflow:auto' }, []);
			listWrap.appendChild(list);
			if (!rows.length) {
				list.appendChild(E('p', { 'class': 'cbi-section-descr' },
					[ _('No entries yet. A rule referencing this table will never match.') ]));
				return;
			}
			rows.forEach(function (r) {
				list.appendChild(E('div', {
					'style': 'display:flex; gap:.5em; align-items:center; padding:.15em 0'
				}, [
					E('code', {}, [ r.value ]),
					E('span', { 'class': 'cbi-section-descr',
					            'style': 'flex:1' }, [ r.note || '' ]),
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'click': () => run([ 'object', 'rmvip', '--persist', dir,
							'--type', type, '--id', String(obj.id),
							'--value', r.value ]).then(redraw).catch(fail)
					}, [ _('Delete') ])
				]));
			});
		}).catch(function (e) {
			/* 命令失败时 list 可能还没建出来，直接挂到外层容器上 */
			listWrap.appendChild(E('p', {}, [ e.message || String(e) ]));
		});
	};

	const input = E('input', {
		'type': 'text', 'class': 'cbi-input-text', 'style': 'width:20em',
		'placeholder': type === 'ip' ? '192.168.1.0/24' : 'example.com'
	});
	/* 输入行放 inputRow 容器，redraw 不碰它 */
	const inputRow = E('div', { 'style': 'margin:.5em 0' }, [
		input, ' ',
		E('button', {
			'class': 'btn cbi-button cbi-button-add',
			'click': function () {
				const v = input.value.trim();
				if (!v)
					return;
				return run([ 'object', 'addip', '--persist', dir, '--type', type,
					'--id', String(obj.id), '--value', v ])
					.then(function () { input.value = ''; return redraw(); })
					.catch(fail);
			}
		}, [ _('Add') ])
	]);
	body.appendChild(inputRow);

	ui.showModal(_('Manage') + ' ' + label, [
		body,
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Close') ])
		])
	], 'appdpi-modal');

	redraw();
}

return view.extend({
	load: function () {
		const readOr = f => aui.readText(f, { fs: fs }).then(t => t || '');
		/* 对象表走命令而不是读文件：编号分配、类型校验都在命令里，
		 * 页面自己解析 objects.jsonl 等于把规则抄一份 */
		const objects = function (dir) {
			const one = t => aui.execJson([ '/usr/bin/appdpi', 'object', 'list',
				'--persist', dir, '--type', t, '--json' ], { fs: fs })
				.then(arr => (Array.isArray(arr) ? arr : [])
					.map(o => Object.assign({ type: t }, o)))
				.catch(() => []);
			/* 两个库要分别列：命令按 --type 读，一次只读一个 */
			return Promise.all([ one('ip'), one('domain') ])
				.then(r => r[0].concat(r[1]));
		};
		return pickStateDir().then(dir => Promise.all([
			readOr(dir + '/policy.jsonl'),
			readOr(dir + '/channels.jsonl'),
			aui.loadUci(),
			dir,
			readOr(APPS_PATH),
			objects(dir),
			/* 执行层的真实状态：mark_mode 与 flow_offloading 的组合决定了
			 * 限速到底会不会生效，面板不该让用户自己猜 */
			aui.loadSnapshot(fs)
		]).then(function (r) {
			/* 限速下发参数与当前内核状态。uci 只在这里读：render 结束后
			 * 就 unload 了，保存后的自动下发还得用 */
			const qos = {
				enabled: (uci.get('appdpi', 'qos', 'enabled') || '1') === '1',
				lan_iface: uci.get('appdpi', 'qos', 'lan_iface') || '',
				link_mbps: Number(uci.get('appdpi', 'qos', 'link_mbps')) || 0,
				wan_iface: uci.get('appdpi', 'qos', 'wan_iface') || '',
				wan_mbps: Number(uci.get('appdpi', 'qos', 'wan_mbps')) || 0
			};
			const statusDoc = parseSnapshotDoc(r[6]);
			const iface = (statusDoc && (statusDoc.iface ||
				(statusDoc.meta && statusDoc.meta.iface))) || '';
			const dev = qos.lan_iface || iface || '';
			const st = (dev && dev !== 'auto')
				? aui.execText([ '/usr/bin/appdpi', 'channel', 'status',
				                 '--persist', dir, '--dev', dev, '--json' ],
				               { fs: fs, timeout: 5000 }).catch(() => null)
				: Promise.resolve(null);
			return st.then(function (txt) { return r.concat([ qos, txt ]); });
		}));
	},

	render: function (data) {
		const pol = parseLines(data[0]);
		const chn = parseLines(data[1]);
		const objs = Array.isArray(data[5]) ? data[5] : [];
		execMeta = null;
		/* 通道的实时读数（当前速率）来自快照的 channels.items，
		 * 与 channels.jsonl 里的配置按 id 合并。没有流量的通道后端不写条目，
		 * 所以缺条目是正常状态，不是错误。 */
		let chnLive = {};
		try {
			const st = parseSnapshotDoc(data[6]);
			execMeta = st ? (st.meta || null) : null;
			const items = st && st.channels && Array.isArray(st.channels.items)
				? st.channels.items : [];
			items.forEach(function (it) {
				if (it && it.id != null)
					chnLive[String(it.id)] = it;
			});
		}
		catch (e) { execMeta = null; chnLive = {}; }
		/* 目录必须有值：空字符串拼进命令会变成 `--persist --name x`，
		 * 参数解析会把 --name 当成目录名，配置写到想不到的地方去 */
		const stateDir = data[3] || '/etc/appdpi/state';
		/* 限速表单要默认填这个：写死 br-lan 在 LAN 口是 eth0 的机器上一定失败 */
		const iface = uci.get('appdpi', 'main', 'iface') || '';
		/* 允许每次保存都自动下发；具体参数在 load 里读过了 */
		QOS = data[7] || QOS;
		STATE_DIR = stateDir;
		let execIface = '';
		try {
			const st = parseSnapshotDoc(data[6]);
			execIface = (st && (st.iface ||
				(st.meta && st.meta.iface))) || '';
		} catch (e) { execIface = ''; }
		QOS_DEV = QOS.lan_iface || execIface || '';
		uci.unload('appdpi');

		/* 应用清单解析一次挂起来：规则表单里要按分类树铺开，每次开表单
		 * 重新解析这几百 KB 没必要。解析失败就退化成空清单，规则照旧可手填。 */
		try {
			const doc = data[4] ? JSON.parse(data[4]) : null;
			const cats = {};
			(doc && doc.cats ? doc.cats : []).forEach(function (c) { cats[c[0]] = c; });
			/* apps.json 里两个数组都是按列存的行：[id, name, zh, gid, rules]。
			 * 早先直接当对象用，选择树整片显示成 #undefined（undefined）。 */
			const apps = (doc && doc.apps ? doc.apps : []).map(function (a) {
				return { id: a[0], name: a[1], zh: a[2], gid: a[3], rules: a[4] };
			});
			APP_DOC = { apps: apps, cats: cats };
		}
		catch (e) {
			APP_DOC = { apps: [], cats: {} };
		}

		const rules = pol.filter(o => o.kind === 'rule');
		const scheds = pol.filter(o => o.kind === 'sched');

		const cname = id => {
			const c = chn.find(o => o.id === id);
			return c ? c.name : '策略 ' + id;
		};
		/* 动作是「通道」时只写个编号看不出走哪条通道，补上名字 */
		const actionCell = r => r.action === 2
			? _('Rate limit: %s').replace('%s', cname(r.pipe || 0))
			: actionText(r);

		const tables = [];

		/* 标题、说明与下面两条提示凑成页头那一张卡片；标题最后统一 unshift 进去 */
		const header = [
			aui.head(_('Policy and Channels'), null),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Policies define how traffic is handled; rate limit strategies define rate limits. A rule picks a strategy by name, and its rate is shown right there. Rules are matched in ascending id order and stop at the first match.')
			])
		];


		/* ---- 规则 ---- */
		/* 规则配了不等于命中过。命中计数是"这套规则到底有没有在干活"的唯一
		 * 证据：规则写了、模式也是 nft，但一次都没命中，与规则条件写错了在
		 * 页面上长得一模一样。只在非零时显示，免得从没配过规则的人看到一行
		 * 无意义的「0 次」。 */
		const polDenied = execMeta && typeof execMeta.pol_denied === 'number'
			? execMeta.pol_denied : null;
		if (polDenied > 0) {
			header.push(E('p', { 'class': 'cbi-section-descr' }, [
				_('Since the capture process started, policy rules have matched %s time(s).')
					.replace('%s', String(polDenied))
			]));
		}

		/* 带地理条件的规则依赖地库：引擎在库没加载时让它们一条都不命中
		 * （fail-closed，否则一条 --geo-not 就能在库没下载时掐掉出口）。
		 * 代价是失效静默——规则照列、流量照走，只有 stderr 一行 W。两个
		 * 计数由引擎写进快照的 meta，这里把话说到页面上。 */
		const geoRules = execMeta && typeof execMeta.geo_rules === 'number'
			? execMeta.geo_rules : 0;
		const geoDbs = execMeta && typeof execMeta.geoip === 'number'
			? execMeta.geoip : 0;
		if (geoRules > 0 && geoDbs === 0) {
			header.push(E('div', {
				'class': 'alert-message warning',
				'style': 'margin-bottom:1em'
			}, [ _('%s rule(s) match on country or province, but no geo database is loaded, so they never match. Enable one under GeoIP databases.')
				.replace('%s', String(geoRules)) ]));
		}

		/* 四组内容各占一张卡片。分组用「先攒进数组、最后一次包」的写法：
		 * 每组里的元素是分几处 push 进来的（小节标题、表、表下按钮），
		 * 直接往 .children 里 push 在浏览器里不成立（那是只读集合）。 */
		const groups = [];
		let grp = null;
		const startGroup = function () {
			grp = [];
			groups.push(grp);
		};

		startGroup();
		grp.push(secHead(_('Rule List'),
			_('Rules are matched in ascending ID order and stop at the first hit. A rule can permit, block or rate-limit traffic, and optionally write a log record.')));
		{
			const sorted = rules.slice().sort((a, b) => (a.id || 0) - (b.id || 0));
			grp.push(makeTable([
				_('Schedules'), _('ID'), _('Rule action'), _('Match'),
				_('Description'), _('Record log'), _('Enabled'), _('Actions')
			], sorted.map(r => [
				schedLabel(scheds, r.sched), String(r.id), actionCell(r), ruleText(r),
				r.desc || '', r.log ? _('Yes') : '-', r.enable ? _('Yes') : _('No'),
				E('div', {}, [
					E('button', {
						'class': 'btn cbi-button',
						'click': () => openRuleForm(stateDir, scheds, r, chn)
					}, [ _('Edit') ]),
					' ',
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'click': () => confirmRemove(
							_('Delete rule') + ' ' + r.id + ' ?',
							[ 'policy', 'rm', '--persist', stateDir,
							  '--id', String(r.id) ])
					}, [ _('Delete') ])
				])
			]), _('No rules yet. Create one with the button below.')));
			/* 新建时把「下一个可用编号」算好传进去：引擎要求 --id > 0，
			 * 留空会直接报错。取现有最大编号 + 1。 */
			const nextId = sorted.reduce(function (m, r) {
				return Math.max(m, Number(r.id) || 0);
			}, 0) + 1;
			grp.push(secFoot(_('New Rule'),
				() => openRuleForm(stateDir, scheds, null, chn, { nextId: nextId })));
		}

		/* ---- 限速策略 ---- */
		startGroup();
		/* 下发状态行：策略保存后到底有没有真的在内核里生效，看这一行。
		 * 状态来自 channel status（内核现状 + 上次下发的参数签名），
		 * 不是"我刚才点了保存"这种主观判断。 */
		const qosStat = (function () {
			try { return data[8] ? JSON.parse(data[8]) : null; }
			catch (e) { return null; }
		})();
		const qosStatusText = function () {
			if (!QOS.enabled)
				return _('Automatic apply is off: saving only writes the configuration. Turn it on under Settings → Rate Limiting and Blocking.');
			if (!QOS_DEV)
				return _('No interface configured for rate limiting (Settings → Rate Limiting and Blocking).');
			if (!mbpsToKbps(QOS.link_mbps))
				return _('No link rate configured (Settings → Rate Limiting and Blocking); saving will not push it to the kernel.');
			if (!qosStat)
				return _('Applied state unknown (the interface may not exist yet).');
			if (!qosStat.applied && !qosStat.ours_htb)
				return _('Rate limiting is not applied to the kernel yet.');
			if (qosStat.applied && !qosStat.ours_htb)
				return _('The queue is gone from the kernel (reboot or interface re-created); apply it again.');
			if (qosStat.changed)
				return _('Parameters changed since the last apply; apply again to make them effective.');
			return _('Rate limiting is applied: %s · %s · %s')
				.replace('%s', qosStat.dev || QOS_DEV)
				.replace('%s', fmtMbps(qosStat.link_kbps || mbpsToKbps(QOS.link_mbps)))
				.replace('%s', qosStat.ts ? new Date(qosStat.ts * 1000).toLocaleString() : '-');
		};
		const qosClear = function () {
			ui.showModal(_('Clear Rate Limiting'), [
				E('p', {}, [
					_('Traffic on this interface will be unlimited again. Strategies and rules are kept and can be applied again at any time.')
				]),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Only the queue built by this plugin is removed. Other queues (SQM/CAKE) and the proxy tools\' filters are left untouched, and blocking keeps working.')
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
					E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function () {
							ui.hideModal();
							return fs.exec(APPDPI, [ 'channel', 'clear',
							                         '--dev', QOS_DEV, '--keep-bpf' ])
								.then(function (res) {
									if (res.code !== 0) {
										aui.toast(E('p', {}, [
											_('Clearing failed:') + ' ' +
											(res.stderr || res.stdout || '').trim()
										]), 'danger');
										return;
									}
									window.location.reload();
								});
						}
					}, [ _('Clear Now') ])
				])
			], 'appdpi-modal');
		};
		const qosRow = E('div', {
			'class': 'appdpi-sec-foot',
			'id': 'appdpi-qos-status',
			'style': 'display:flex; align-items:center; flex-wrap:wrap; gap:.5em'
		}, [
			E('span', { 'class': 'cbi-section-descr' }, [ qosStatusText() ]),
			E('span', { 'style': 'flex:1' }),
			/* 链路速率没配就没什么可「重新下发」的：状态行会说明原因，
			 * 按钮点了也只会空转 */
			(QOS.enabled && QOS_DEV && mbpsToKbps(QOS.link_mbps))
				? E('button', {
					'class': 'btn cbi-button',
					'click': function () {
						return qosAutoApply(true).then(function () {
							window.location.reload();
						});
					}
				}, [ _('Re-apply') ])
				: '',
			/* 手填接口/链路的入口：自动下发没配置或想临时对另一个口下发时
			 * 用它。挪到状态行是因为它和「重新下发」是同一件事的两种入口，
			 * 留在表格下方会被当成"新建策略"的邻居 */
			E('button', {
				'class': 'btn cbi-button',
				'click': function () { return openApplyForm(stateDir, chn, { iface: iface }); }
			}, [ _('Apply Rate Limiting Rules') ]),
			(qosStat && (qosStat.ours_htb || qosStat.applied))
				? E('button', {
					'class': 'btn cbi-button cbi-button-negative',
					'click': qosClear
				}, [ _('Clear Rate Limiting') ])
				: ''
		]);

		grp.push(secHead(_('Rate Limit Strategies'),
			_('A strategy is a named bandwidth pool: how fast its traffic may go, and what it is guaranteed when the line is busy. Set Max Bandwidth to the real limit; traffic not pointed at any strategy is not affected. A strategy follows each connection by its source address and port: devices behind another NAT share one entry, so their traffic shares the same pool.')));
		/* flowtable 把已建立的连接卸载走之后 nft 就看它们了：nft 打标对已卸载
		 * 的连接静默失效，而面板上通道、规则、类树一切正常。这是最难查的一类
		 * 故障，所以在通道表上方直接写出结论，不留给人去猜。 */
		const offloadRisk = !!(execMeta && execMeta.offload_risk);
		if (offloadRisk) {
			grp.push(E('div', {
				'class': 'alert-message warning',
				'style': 'margin-bottom:1em'
			}, [ _('Flow offloading is on, and marking still goes through nft. Established connections bypass netfilter, so the rate limit silently does nothing. Install kmod-sched-bpf so the engine can mark in the qdisc path.') ]));
		}
		/* 下发状态与操作放在策略表上方：先看"有没有真的生效"，再看策略 */
		grp.push(qosRow);
		{
			/* 规则引用数：删策略/改速率前唯一能看出影响面的信息。
			 * 在渲染前算一次挂到对象上，规则表单也用它写「被 N 条规则共用」 */
			rules.forEach(function (r) {
				if (r.action !== 2)
					return;
				const c = chn.find(function (x) { return x.id === (r.pipe || 0); });
				if (c)
					c.used_rules = (Number(c.used_rules) || 0) + 1;
			});
			grp.push(makeTable([
				_('Name'), _('Current Rate'), _('Rate limit setting'), _('Daily Quota'),
				_('Rules Using'), _('Enabled'), _('Actions')
			], chn.map(c => [
				c.name || '-',
				/* 配置值是"允许跑多快"，这一列是"现在实际跑多快"。
				 * 后者是最近一个采样窗的平均值（见快照的
				 * sample.interval_ms），不是瞬时值，也不能当限速值用。 */
				chnLive[String(c.id)]
					? aui.fmtRate(chnLive[String(c.id)].rate_bps || 0)
					: '-',
				/* 上限与保底放一列：它们是同一个池子的两个数，
				 * 拆成两列会让表格更挤，也让人以为要分别对两个值 */
				fmtMbps(c.max_kbps || c.total_kbps) +
					(Number(c.guaranteed_kbps) > 0
						? ' · ' + _('guaranteed %s').replace('%s', fmtMbps(c.guaranteed_kbps))
						: ''),
				c.daily_quota_mb
					? ui.fmtBytes(Number(c.used_bytes) || 0) + ' / ' +
					  ui.fmtBytes(Number(c.daily_quota_mb) * 1048576) +
					  (c.over_quota ? ' ' + _('(used up)') : '')
					: '-',
				String(Number(c.used_rules) || 0),
				c.enable ? _('Yes') : _('No'),
				E('div', {}, [
					E('button', {
						'class': 'btn cbi-button',
						'click': () => openChannelForm(stateDir, c)
					}, [ _('Edit') ]),
					' ',
					E('button', {
					'class': 'btn cbi-button cbi-button-remove',
					'click': () => confirmRemove(
						_('Delete strategy "') + (c.name || c.id) +
						_('"? Rules using it will lose their rate limit.'),
						[ 'channel', 'rm', '--persist', stateDir, '--id', String(c.id) ])
					}, [ _('Delete') ])
				])
			]), _('No rate limit strategies yet. Create one with the button below.')));

			/* 表下一行：左边新建，右边应用。
			 *
			 * 光配通道不会限速：要让 tc 真的建起类树，得把生成出来的脚本
			 * 在网卡上执行一遍。这个动作改通道之后必须重做，所以按钮跟着
			 * 通道表走；放右侧用负向色，与左边的"新建"区分开——它是这张
			 * 表的结果，不是页面的主要操作 */
			grp.push(E('div', { 'class': 'appdpi-sec-foot' }, [
				E('div', { 'class': 'appdpi-add-row' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-add appdpi-add',
						'click': () => openChannelForm(stateDir)
					}, [ _('New Strategy') ])
				])
			]));
		}

		/* ---- 时段 ---- */
		/* 时段是独立资源：规则按编号引用，多个之间是「或」。
		 * 引用数是这张表最有用的一列——删时段前要知道会影响哪些规则，
		 * 也能一眼看出哪些时段建了却没人用 */
		startGroup();
		grp.push(secHead(_('Schedules'),
			_('A schedule is a named time window. A rule picks one or more schedules and is active while any of them is inside its window. A rule without a schedule always applies.')));
		{
			const refCount = s => rules.filter(function (r) {
				return schedIds(r.sched).indexOf(s.id) >= 0;
			}).length;
			grp.push(makeTable([
				_('Name'), _('Schedule'), _('Referenced rules'), _('Actions')
			], scheds.map(s => [
				s.name || '-',
				schedText(s.time),
				String(refCount(s)),
				E('div', {}, [
					E('button', {
						'class': 'btn cbi-button',
						'click': () => openSchedForm(stateDir, s)
					}, [ _('Edit') ]),
					' ',
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'click': () => confirmRemove(
							_('Delete schedule "') + (s.name || s.id) + _('"? Rules using it will apply all day.'),
							[ 'sched', 'rm', '--persist', stateDir,
							  '--id', String(s.id) ])
					}, [ _('Delete') ])
				])
			]), _('No schedules yet. Create one with the button below.')));
			grp.push(secFoot(_('New Schedule'), () => openSchedForm(stateDir)));
		}

		/* ---- 地址表 / 域名表 ---- */
		startGroup();
		grp.push(secHead(_('Address and Domain Tables'),
			_('Rules reference these tables as @ID in the source or destination address. A table with no entries never matches, so check the entry count before relying on it.')));
		[ [ 'ip', _('IP Table') ], [ 'domain', _('Domain Table') ] ].forEach(function (t) {
			const mine = objs.filter(o => o.type === t[0]);
			grp.push(secHead(t[1], null, 4));
			grp.push(makeTable([
				_('ID'), _('Name'), _('Entries'), _('Note'), _('Actions')
			], mine.map(function (o) {
				return [
					String(o.id), o.name || '-', String(o.count || 0), o.note || '',
					E('div', {}, [
						E('button', {
							'class': 'btn cbi-button',
							'click': () => openObjectItems(stateDir, t[0], o)
						}, [ _('Manage') ]),
						' ',
						E('button', {
							'class': 'btn cbi-button',
							'click': () => openObjectForm(stateDir, t[0], o)
						}, [ _('Rename entry') ]),
						' ',
						E('button', {
							'class': 'btn cbi-button cbi-button-remove',
							'click': () => confirmRemove(
								_('Delete table "') + (o.name || o.id) + _('"?'),
								[ 'object', 'del', '--persist', stateDir,
								  '--type', t[0], '--id', String(o.id) ])
						}, [ _('Delete') ])
					])
				];
			}), t[0] === 'ip'
				? _('No IP tables yet. Create one with the button below.')
				: _('No domain tables yet. Create one with the button below.')));
			grp.push(secFoot(
				t[0] === 'ip' ? _('New IP Table') : _('New Domain Table'),
				() => openObjectForm(stateDir, t[0])));
		});

		/* 每组一张卡片：Footstrap 下卡片有边框与底色，四组内容平铺在页面上时
		 * 「哪张表属于哪个标题」要靠间距去猜 */
		groups.forEach(function (g) {
			tables.push(E('div', { 'class': 'cbi-section' }, g));
		});

		/* 样式表挂在页面根上，页头（标题 + 说明 + 提示）作为第一张卡片 */
		tables.unshift(aui.styleLink(), E('div', { 'class': 'cbi-section' }, header));

		/* 从应用详情、设备详情跳过来时会带 ?app=<id> / ?dev=<ip>：直接把新建
		 * 规则的弹窗打开并预填。应用库有一千六百多个应用，让人自己在里面找
		 * 到刚才点的那个不现实。
		 *
		 * 延到下一拍再开：render 的返回值还没挂进 DOM，此时 showModal 虽然能
		 * 弹出来，关闭后页面状态会与弹窗里的写入时机错开。
		 */
		try {
			const q = new URLSearchParams(window.location.search || '');
			const qApp = q.get('app');
			const qDev = q.get('dev');
			const qId = q.get('id');
			if (qId) {
				/* 从流量日志的规则列跳过来：按编号打开那条规则。
				 * 规则可能刚被删掉/改号，找不到就明确提示，不静默停在本页。 */
				const want = Number(qId);
				const hit = rules.find(function (r) {
					return Number(r.id) === want;
				});
				setTimeout(function () {
					if (hit)
						openRuleForm(stateDir, scheds, hit, chn);
					else
						aui.toast(E('p', {}, [
							_('Rule %s does not exist any more.').replace('%s', String(want))
						]), 'warning');
				}, 50);
			}
			if (qApp || qDev) {
				const preset = {
					app: qApp || '',
					inip: qDev || '',
					action: q.get('action') || '',
					desc: q.get('desc') || ''
				};
				setTimeout(function () {
					openRuleForm(stateDir, scheds, null, chn, preset);
				}, 50);
			}
		}
		catch (e) {
			/* 老浏览器没有 URLSearchParams：不预填，但页面照常可用 */
		}

		return aui.page(tables);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
