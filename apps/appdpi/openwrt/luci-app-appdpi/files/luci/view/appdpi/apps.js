'use strict';
'require fs';
'require ui';
'require view';
'require appdpi.ui as aui';

/* 规则库页：三个子标签——应用库（规则库的静态清单）、域名库（可选的
 * urlpack）与自定义特征（用户自己定义的那几条）。
 *
 * 应用清单来自构建时导出的 /usr/share/appdpi/apps.json（tools/export_apps.py），
 * 不在浏览器里解析 rulepack——那是 300 KB 的分段 TSV，为看一眼应用列表
 * 写一个解析器不划算，而且每次打开页面都要重来一遍。域名库则相反：库文件
 * 303 KB，超过 ubus file.read 的 262144 字节上限，必须让引擎用
 * `appdpi urlpack list` 解析并归并好，页面只负责按类别分组与展示。
 *
 * 外键是 apps 的 group_id → cats 的 cat_id。apps 里那个 cat_id 是 1–9 的
 * 旧口径，在分类表里查不到，用它会把全部应用归到一个不存在的分类下。
 */

const APPS_PATH = '/usr/share/appdpi/apps.json';
/* 域名库是可选数据：文件不存在时整页不出现「域名库」这个标签，设置页也
 * 不出现对应开关（见 settings.js）。 */
const URLPACK_PATH = '/etc/appdpi/appdpi.urlpack';
/* 引擎命令：域名库内容与自定义特征的增删改都走它 */
const APPDPI_BIN = '/usr/bin/appdpi';

/* 子标签。域名库只有数据包装着、`urlpack list` 也给得出内容时才插在中间：
 * 应用库 / 域名库 / 自定义特征。应用库是规则库的静态清单，域名库是另一份
 * 可选数据，自定义特征则是用户自己定义的那几条——三者来源与刷新时机都不
 * 一样，摊在同一个滚屏里只会互相挡路。写法照连接详情页的标签条
 * （见 top.js 的 TABS / bar）。 */
const TAB_APPS = [ 'apps', _('Application Library') ];
const TAB_DOMAIN = [ 'domain', _('Domain Library') ];
const TAB_CUSTOM = [ 'custom', _('Custom Signatures') ];

/* 点开一个应用要的是"谁在用、访问了哪"。这些从事实集按 flow_id 聚合；
 * 这一页本来不读状态文档（应用列表是静态的），所以点的时候再读一次：
 * 打开页面不做无用的 IO，点谁读谁。
 */
function openAppDetail(appId) {
	return aui.loadSnapshot(fs).then(function(raw) {
		let doc = null;
		try { doc = raw ? (typeof raw === 'object' ? raw : JSON.parse(raw)) : null; }
		catch (e) { doc = null; }
		if (!doc) {
			aui.toast(E('p', {}, [
				_('Cannot read the status file yet; the engine may still be starting.')
			]), 'warning');
			return;
		}
		aui.trafficAppDetailModal(doc, appId);
	});
}

/* 表格填充。保留 tr.table-titles 表头行，替换数据行，空态用一行 colspan 占位。 */

/* 表格统一走 aui.fillTable：分页、空态、表头保留都在那边，
 * 这里再存一份副本只会有两份不一致的行为 */
const fillTable = aui.fillTable;

/* ---- 域名库 ----------------------------------------------------------
 *
 * 内容来自 `appdpi urlpack list`：库文件是 303 KB，超过 ubus file.read 的
 * 262144 字节上限，用 fs.read 读必然被截断；整份命令输出 351 KB 又超过
 * ubus file.exec 的同一上限，所以还得先取元信息、再分页取名字行（见下面的
 * urlpackMeta / urlpackPage）。命令让引擎用自己的解析器把库读一遍，输出
 * 按 name 归并好的 JSON；下面是分页响应里一行的形状：
 *
 *   { "version": "20261117", "cats": { "2123": "新闻门户" },
 *     "urls": [ [ "网易", 2123, [ "163.com", "netease.im" ] ] ] }
 *
 * urls 已按 name 排好、类别取该 name 下条目最多的 cat_id（并列取小），页面
 * 不再解析 TSV，只按类别分组展示。同名的多个域名算同一个「应用」：库里按
 * 主域名存，一个站点常常有多个主域名（163.com 与 netease.im 都归网易）。
 */
/* ubus file.exec 单次也有 262144 字节上限：整份 `urlpack list` 是 351 KB，
 * 经 rpcd 调用会直接报 Operation not supported。所以先取 1.5 KB 的元信息，
 * 再按固定页大小分页取名字行。页大小按「名称组」计，而每个名称可能带几十个
 * 域名（v2fly 集合平均 40+）：3000 个名称的 JSON 实测 278 KB，超过 ubus
 * `file.exec` 的 262144 字节上限，整页取不回来、界面就当作没有域名库。
 * 取 200 个名称约 77 KB，留足余量。
 *
 * 设备上的 rpcd 要重启才会加载新 ACL（部署脚本不重启 rpcd）：真机上
 * 「域名库」标签不出现时，先在设备上执行 /etc/init.d/rpcd restart 再刷新。
 */
const URLPACK_PAGE = 200;

/* 只取元信息：版本、name 总数、类别表。失败或形状不对都返回 null，
 * 调用方按「没有域名库」处理（不渲染标签）。 */
function urlpackMeta() {
	return fs.exec(APPDPI_BIN, [ 'urlpack', 'list', '--meta' ])
		.then(function(res) {
			if (!res || res.code !== 0)
				return null;
			let doc = null;
			try { doc = JSON.parse(res.stdout || 'null'); } catch (e) { return null; }
			if (!doc || !doc.cats || doc.names == null)
				return null;
			return doc;
		}, function() { return null; });
}

/* 一页名字行。offset 是跳过的 name 数。 */
function urlpackPage(offset) {
	return fs.exec(APPDPI_BIN, [ 'urlpack', 'list',
		'--offset', String(offset), '--limit', String(URLPACK_PAGE) ])
		.then(function(res) {
			if (!res || res.code !== 0)
				return null;
			let doc = null;
			try { doc = JSON.parse(res.stdout || 'null'); } catch (e) { return null; }
			if (!doc || !Array.isArray(doc.urls))
				return null;
			return doc;
		}, function() { return null; });
}

/* 拼出全量库：累计到 names 条为止；某页失败或返回空就停，已取到的照样
 * 能用。一页都没取到则当作没有域名库——不渲染一个空树，也不留死标签。 */
function urlpackList() {
	return urlpackMeta().then(function(meta) {
		if (!meta)
			return null;
		const total = Number(meta.names) || 0;
		const urls = [];
		let offset = 0;

		const finish = function() {
			if (!urls.length)
				return null;
			return {
				version: meta.version || '',
				cats: meta.cats || {},
				names: total,
				entries: meta.entries,
				urls: urls
			};
		};

		const step = function() {
			if (urls.length >= total)
				return Promise.resolve(finish());
			return urlpackPage(offset).then(function(page) {
				if (!page || !page.urls.length)
					return finish();
				urls.push.apply(urls, page.urls);
				/* 按实际返回条数推进 offset：命令若自行截短某一页，
				 * 也不会漏掉后面的行 */
				offset += page.urls.length;
				return step();
			});
		};

		return step();
	});
}

/* 命令行的一行 → 页面上的一行。类别名从顶层的 cats 表取；某个 cat_id 在
 * 表里没有名字（库与命令行的版本对不上）时退回「未分类」，不让整页空掉。 */
function urlEntries(lib) {
	const cats = (lib && lib.cats) || {};
	return ((lib && lib.urls) || []).map(function(row) {
		if (!Array.isArray(row))
			return null;
		const catId = Number(row[1]);
		return {
			name: String(row[0] == null ? '' : row[0]),
			cat_id: isNaN(catId) ? 0 : catId,
			cat: cats[catId] || _('Uncategorized'),
			domains: Array.isArray(row[2]) ? row[2].map(String) : []
		};
	}).filter(function(e) { return e && e.name; });
}

/* 类别 → 该类别下的名称行。类别按 name 数降序；并列按 cat_id 升序，
 * 只为结果稳定（换一份库也不会整页跳序）。 */
function urlByCategory(entries) {
	const by = {};
	entries.forEach(function(e) {
		const key = (e.cat_id == null) ? 0 : e.cat_id;
		(by[key] = by[key] || []).push(e);
	});
	return Object.keys(by).map(Number).sort(function(x, y) {
		return (by[y].length - by[x].length) || (x - y);
	}).map(function(id) {
		return { id: id, cat: by[id][0].cat, rows: by[id] };
	});
}

/* 流量详情累计的 traffic_urls 段：name → 一行。引擎没开域名库时整段
 * 不存在，这里得到空表，页面上流量列一律显示 -。 */
function urlStatusIndex(doc) {
	const out = {};
	const list = (doc && Array.isArray(doc.traffic_urls)) ? doc.traffic_urls : [];
	list.forEach(function(r) {
		if (r && r.name != null)
			out[String(r.name)] = r;
	});
	return out;
}

/* 域名示例列：最多 5 个，其余折成 +N；悬停的 title 里给完整清单。 */
const URL_DOMAIN_SHOWN = 5;

function urlDomainText(domains) {
	const list = domains || [];
	const head = list.slice(0, URL_DOMAIN_SHOWN).join(', ');
	return list.length > URL_DOMAIN_SHOWN
		? head + ' +' + (list.length - URL_DOMAIN_SHOWN)
		: head;
}

/* 分类节点的外框与 summary 的内联样式：应用库与域名库共用一套，
 * 两个树看起来才是同一个东西。 */
function categoryNodeStyle(depth) {
	return 'margin-bottom:.4em; margin-left:' + (depth * 1.1) + 'em;'
	     + ' border:1px solid rgba(128,128,128,.28); border-radius:4px;'
	     + ' padding:.3em .8em; background:rgba(128,128,128,.06)';
}

const CATEGORY_SUMMARY_STYLE = 'cursor:pointer; font-weight:600; padding:.35em 0;'
                             + ' outline:none';

/* 弹窗里的表格：与事实弹窗同一套写法——
 * 一次性快照，不分页，保留列排序与横向滚动。opts.num 指定哪几列是数字，
 * 挂上 appdpi-num 才不会被窄列折断。 */
function detailTable(heads, list, cells, opts) {
	opts = opts || {};
	const numeric = opts.num || [];
	const tbl = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' },
			heads.map(function(h) { return E('th', { 'class': 'th' }, [ h ]); }))
	]);

	if (!list || !list.length) {
		tbl.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'colspan': String(heads.length) },
				[ E('em', {}, [ opts.empty || _('No data') ]) ])
		]));
		return aui.scrollX(aui.sortableTable(tbl));
	}

	list.forEach(function(it) {
		tbl.appendChild(E('tr', { 'class': 'tr' }, cells(it).map(function(c, i) {
			return E('td', {
				'class': 'td' + (numeric.indexOf(i) >= 0 ? ' appdpi-num' : '')
			}, [ c ]);
		})));
	});

	return aui.scrollX(aui.sortableTable(tbl));
}

/* 点开域名库里的一个名称。
 *
 * 不按 app_id 查累计应用：域名库条目没有 app_id。弹窗由 ui.js 的
 * urlNameModal 统一用 traffic_urls + 事实集聚合。
 *
 * 域名表列库里该 name 的**全部**主域名，有流量就把 bytes/flows 标在对应
 * 行上，没有流量就留 -——不要因为当前没数据就把域名藏起来，用户要看的是
 * 这个名称到底覆盖了哪些域名。设备表只来自状态文档，没有流量就不渲染。
 */
function urlDetailModal(entry, doc, opts) {
	/* 弹窗统一在 ui.js 里实现（与应用弹窗同构：设备 / 域名 / 对端三张表，
	 * 标题是「名称 + 灰色类别」）。这一页只负责把条目传进去——两处各写一份
	 * 渲染，弹窗内容迟早会漂。opts 见 ui.js 的 urlNameModal：
	 * { allDomains, rawDomains } 用于「域名数」点开的规则详情。 */
	aui.urlNameModal(doc, entry, opts);
}

/* ---- 自定义应用 ------------------------------------------------------
 *
 * 用户自己定义的应用与它的特征存在独立文件里（/etc/appdpi/user.rulepack），
 * 由 `appdpi custom` 维护。这一页只做两件事：把它读出来显示、调命令改。
 * 文件格式（legacy 行语法）是引擎的输入，不在这里解析——页面再写一份解析器，
 * 与引擎的校验迟早对不上，而加载期校验是唯一说话算数的那份。
 *
 * 为什么改完必须重启：新应用与它的判据只在启动加载用户包时进内存。SIGHUP
 * 重载的是策略/通道/对象，不含规则库（见 policy.js 的 applyChange），
 * 所以不能像策略那样 reload。保存/删除成功后由 restartEngine 自动重启，
 * 不再让人自己去找重启入口。
 */
/* 用户包路径只在 ui.js 里写一份：init 脚本、引擎默认值与面板三处必须一致，
 * 面板内部再抄一遍就是第三个可以漂的字面量 */
const USERPACK_PATH = aui.USERPACK;

/* 五类特征固定按这个顺序显示：与文档 docs/configuration.md 的顺序一致，
 * 也与表单里的分组顺序一致，三处不能各排各的 */
const CUSTOM_DIMS = [
	[ 'domain', _('Domain') ],
	[ 'url', 'URL' ],
	[ 'ua', 'UA' ],
	[ 'port', _('Port') ],
	[ 'ip', 'IP' ]
];

function customSummary(rules) {
	const n = {};
	(rules || []).forEach(function(r) { n[r.type] = (n[r.type] || 0) + 1; });
	const parts = [];
	CUSTOM_DIMS.forEach(function(d) {
		if (n[d[0]])
			parts.push(d[1] + '×' + n[d[0]]);
	});
	return parts.length ? parts.join(' ') : _('No features');
}

/* 一条特征的写法，与 `appdpi custom show` 的回显同一套：
 * suffix:x.com / url-contains:/live/ / tcp:8080 / ip:1.2.3.0/24（IPv6 写成
 * ip:[2001:db8::]/32，带端口时方括号不能省） */
function customRuleText(r) {
	switch (r.type) {
	case 'domain':  return r.match + ':' + r.pattern;
	case 'url':     return 'url-contains:' + r.pattern;
	case 'ua':      return 'ua-contains:' + r.pattern;
	case 'port':    return r.match + ':' + r.pattern;
	case 'ip':      return 'ip:' + r.pattern;
	}
	return r.pattern || '';
}

/* 改完自定义应用后自动重启引擎，等它返回再报结果。
 *
 * 以前这里只是弹一个「重启引擎」按钮：保存本身不生效，用户不点就以为自定义
 * 应用没起作用。现在保存/删除成功就直接重启，重启完成才提示。
 *
 * 重启期间把发起这次改动的按钮 disabled：重启要几秒，连点会并发起两次
 * init restart，后一次把前一次启动到一半的进程再杀一遍。
 */
function restartEngine(btn, okText) {
	const lock = function(on) {
		if (btn)
			btn.disabled = !!on;
	};
	lock(true);

	/* 失败时留一个手动重试：错误可能是一次性的（比如 init 正在别处跑），
	 * 让人再点一次比让人自己去设置页找重启入口靠谱 */
	const retry = E('button', {
		'class': 'btn cbi-button cbi-button-apply',
		'style': 'margin-left:.8em',
		'click': function() {
			retry.disabled = true;
			restartEngine(btn, okText);
		}
	}, [ _('Restart Engine') ]);

	/* 必须直接执行 init 脚本本身，不能拿 /bin/sh 去包裹它：脚本首行是
	 * `#!/bin/sh /etc/rc.common`，显式用 sh 执行时那行只是注释，rc.common
	 * 根本没被加载，restart 变成一条没人认领的参数——返回 0、什么都不做。 */
	return fs.exec('/etc/init.d/appdpi', [ 'restart' ])
		.then(function(res) {
			if (!res || res.code !== 0)
				throw new Error((res && (res.stderr || res.stdout)) ||
					_('Failed to restart the engine'));
			aui.toast(E('p', {}, [ okText ]));
		})
		.catch(function(e) {
			/* 不吞错误：说明「已保存但未生效」，否则用户会以为改动丢了 */
			aui.toast(E('p', {}, [
				_('The change is saved but the engine restart failed, so it is not active yet:') + ' ' +
				customFailText(e),
				retry
			]), 'warning');
		})
		.then(function() {
			lock(false);
		});
}

function customFailText(e) {
	return e && e.message ? e.message : String(e);
}

/* 删之前确认。删掉之后原本归到这个应用的流量会退回规则库判定
 * ——不一定变成「未知」，所以不能只说「删了就没了」。 */
function confirmCustomRemove(app, reload) {
	const delBtn = E('button', {
		'class': 'btn cbi-button cbi-button-remove',
		'click': function() {
			/* 命令 + 重启是一条链：期间按钮 disabled，成功才关弹窗，
			 * 免得连点两次删同一个应用、并发起两次重启 */
			delBtn.disabled = true;
			return fs.exec(APPDPI_BIN, [ 'custom', 'rm',
				'--userpack', USERPACK_PATH, '--id', String(app.id) ])
				.then(function(res) {
					if (!res || res.code !== 0)
						throw new Error((res && res.stderr) ||
							_('Failed to delete the custom application'));
					return restartEngine(delBtn,
						_('Deleted. The engine has been restarted, so the removed features no longer match.'));
				})
				.then(function() {
					ui.hideModal();
					reload();
				})
				.catch(function(e) {
					delBtn.disabled = false;
					aui.toast(E('p', {}, [
						_('Failed to delete the custom application:') + ' ' +
						customFailText(e)
					]), 'danger');
				});
		}
	}, [ _('Delete') ]);

	ui.showModal(_('Delete Custom Application'), [
		E('p', {}, [
			_('Delete %s? Its features are removed with it, and the traffic it matched falls back to the signature library.')
				.replace('%s', app.name + ' (' + app.id + ')')
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			' ',
			delBtn
		])
	]);
}

/* 新建/编辑表单。
 *
 * 域名特征是一组「方式 + 域名」的行，方式在最左。同一个应用允许几种方式
 * 混着（suffix 与 exact 很常见），做成每行自带一个下拉，改一条不用动别的；
 * 以前是一个文本域 + 一个「默认方式」下拉，靠行内写 `exact:` 前缀来混用
 * 方式，那种写法看不出这一行到底按什么匹配。行序就是规则顺序：`custom add`
 * 的 `--domain 方式:域名` 按行序发出去，页面重开也按同一个顺序铺回来。
 */
const DOMAIN_KINDS = [ 'suffix', 'exact', 'contains', 'prefix' ];

/* 四个方式在界面上的文案。顺序与 DOMAIN_KINDS 一致，两处不能各排各的 */
const KIND_LABEL = {
	suffix: _('Suffix'),
	exact: _('Exact'),
	contains: _('Contains'),
	prefix: _('Prefix')
};

function customForm(app, reload) {
	const editing = !!app;
	const rules = (app && app.rules) || [];

	const lines = function(dim) {
		return rules.filter(function(r) { return r.type === dim; })
			.map(function(r) { return r.pattern; });
	};
	/* 表单里读值一律走 getElementById：与策略页同一套写法，离线回归也靠
	 * document.getElementById 的桩喂值（见 tools/viewtest.js） */
	const val = function(id) {
		const el = document.getElementById(id);
		return el && el.value != null ? String(el.value) : '';
	};

	const nameIn = E('input', {
		'id': 'appdpi-cu-name', 'type': 'text', 'class': 'cbi-input-text',
		'value': (app && app.name) || '',
		'placeholder': _('For example: My Backend Console')
	});
	const idIn = E('input', {
		'id': 'appdpi-cu-id', 'type': 'text', 'class': 'cbi-input-text',
		'style': 'width:9em',
		'value': (app && String(app.id)) || '',
		'placeholder': _('Auto-assigned')
	});

	/* ---- 域名行列表 ----
	 *
	 * 行对象按显示顺序排在 domRows 里，保存时也按这个顺序取；结构一变就
	 * 照 domRows 重排一遍 DOM。容器与行都是这次打开弹窗时才构造的，
	 * 所以连续开关弹窗不会残留旧行，也没有跨表单的全局状态。
	 */
	const domBox = E('div', { 'id': 'appdpi-cu-domains' });
	const domRows = [];
	/* 行里控件的 id 后缀只增不减：删掉一行后编号不复用，
	 * 免得两行同名、getElementById 读到别人的值 */
	let domSeq = 0;

	const makeDomRow = function(kind, pattern) {
		const n = domSeq++;
		const want = DOMAIN_KINDS.indexOf(kind) >= 0 ? kind : 'suffix';
		const row = {
			kindId: 'appdpi-cu-dom-kind-' + n,
			patId: 'appdpi-cu-dom-pat-' + n,
			el: null,
			del: null
		};
		/* 下拉只放「包含/后缀/精确/前缀」这类短词，给固定窄宽；不固定的话
		 * 浏览器按最长选项撑开，域名框就被挤到只剩一小截 */
		const kindSel = E('select', {
			'id': row.kindId, 'class': 'cbi-input-select',
			'style': 'flex:0 0 auto; width:7em; box-sizing:border-box'
		}, DOMAIN_KINDS.map(function(k) {
			return E('option', {
				'value': k, 'selected': (k === want) ? '' : null
			}, [ KIND_LABEL[k] ]);
		}));
		/* 域名框吃掉剩余宽度。min-width:0 是 flex 里的老坑：不写的话
		 * 输入框的默认最小宽度（按 size 属性算）会顶住收缩，整行比下面的
		 * 输入框宽出一截 */
		const patIn = E('input', {
			'id': row.patId, 'type': 'text', 'class': 'cbi-input-text',
			'style': 'flex:1 1 0; min-width:0; box-sizing:border-box',
			'value': pattern || '',
			'placeholder': 'myapp.example.com'
		});
		const plus = E('button', {
			'class': 'btn cbi-button',
			'style': 'flex:0 0 auto; padding:0 .5em',
			'click': function() { insertDomRow(row); }
		}, [ '+' ]);
		const minus = E('button', {
			'class': 'btn cbi-button',
			'style': 'flex:0 0 auto; padding:0 .5em',
			'click': function() { removeDomRow(row); }
		}, [ '\u2212' ]);
		row.del = minus;
		/* 行内排版用内联样式：本页样式表不归这一单改，写死在这里才不会
		 * 因为别人改 appdpi.css 而变成一列堆着的控件 */
		/* width:100% + 子项 flex 分配：下拉（固定 7em）+ 域名框（吃掉剩余）
		 * + 两个按钮的总宽 == 下面 URL/UA/端口/地址那几个 width:100% 的
		 * 输入框的宽度，左右边缘对齐 */
		row.el = E('div', {
			'class': 'appdpi-domrow',
			'style': 'display:flex; align-items:center; gap:.3em;'
			       + ' width:100%; box-sizing:border-box; margin-bottom:.3em'
		}, [ kindSel, patIn, plus, minus ]);
		return row;
	};

	/* 结构变化后照 domRows 重排：新行 appendChild 会落到末尾，
	 * 而 + 的含义是「插在本行下面」，中间插入后行序不能错 */
	const syncDomRows = function() {
		while (domBox.firstChild)
			domBox.removeChild(domBox.firstChild);
		domRows.forEach(function(r) { domBox.appendChild(r.el); });
	};

	/* 只剩一行时不能删：没有域名行就没地方输，表单会变成一张不能用的表 */
	const applyMinus = function() {
		domRows.forEach(function(r) { r.del.disabled = (domRows.length <= 1); });
	};

	const insertDomRow = function(after, kind, pattern) {
		const r = makeDomRow(kind, pattern);
		const at = after ? domRows.indexOf(after) + 1 : domRows.length;
		domRows.splice(at, 0, r);
		syncDomRows();
		applyMinus();
	};

	const removeDomRow = function(row) {
		const at = domRows.indexOf(row);
		if (at < 0 || domRows.length <= 1)
			return;
		domRows.splice(at, 1);
		domBox.removeChild(row.el);
		applyMinus();
	};

	/* 编辑时把这个应用的域名特征按原顺序铺成行；新建时给一行空行，
	 * 方式默认 suffix（`custom add` 的默认方式也是它） */
	rules.filter(function(r) { return r.type === 'domain'; })
		.forEach(function(r) { insertDomRow(null, r.match, r.pattern); });
	if (!domRows.length)
		insertDomRow(null);

	/* 按行序取域名特征。空行忽略（末尾或中间的空行不该变成一条空特征），
	 * 但一行没填且没有其它特征时，下面仍然按「至少填一条」报错 */
	const readDomRows = function() {
		const out = [];
		domRows.forEach(function(r) {
			const pat = val(r.patId).trim();
			if (!pat)
				return;
			const k = val(r.kindId);
			out.push({
				kind: DOMAIN_KINDS.indexOf(k) >= 0 ? k : 'suffix',
				pattern: pat
			});
		});
		return out;
	};

	const urlIn = E('textarea', {
		'id': 'appdpi-cu-url', 'class': 'cbi-input-text', 'rows': 3,
		'style': 'width:100%', 'placeholder': '/live/'
	});
	urlIn.value = lines('url').join('\n');
	const uaIn = E('textarea', {
		'id': 'appdpi-cu-ua', 'class': 'cbi-input-text', 'rows': 3,
		'style': 'width:100%', 'placeholder': 'MyApp/1.0'
	});
	uaIn.value = lines('ua').join('\n');
	const portIn = E('textarea', {
		'id': 'appdpi-cu-port', 'class': 'cbi-input-text', 'rows': 3,
		'style': 'width:100%', 'placeholder': 'tcp:8080\nudp:5000-5010'
	});
	/* 端口行在表单里是 `协议:端口`（与 --port 的写法一致），列表里的
	 * pattern 只存端口，协议在 match 里，所以铺开时要拼回去 */
	portIn.value = rules.filter(function(r) { return r.type === 'port'; })
		.map(function(r) { return r.match + ':' + r.pattern; }).join('\n');
	const ipIn = E('textarea', {
		'id': 'appdpi-cu-ip', 'class': 'cbi-input-text', 'rows': 2,
		'style': 'width:100%', 'placeholder': '1.2.3.0/24\n2001:db8::/32'
	});
	ipIn.value = lines('ip').join('\n');

	const sub = function(text) {
		return E('div', { 'class': 'cbi-value-description' }, [ text ]);
	};

	const save = function() {
		const name = val('appdpi-cu-name').trim();
		const idv = val('appdpi-cu-id').trim();

		const bad = function(msg) {
			aui.toast(E('p', {}, [ msg ]), 'danger');
		};
		if (!name)
			return bad(_('The application name is required.'));
		if (/\s/.test(name))
			return bad(_('The application name cannot contain spaces.'));
		if (idv && (!/^[0-9]+$/.test(idv) || +idv < 3000 || +idv > 3999))
			return bad(_('The application ID must be between 3000 and 3999, or left empty to assign one automatically.'));

		const args = [ 'custom', 'add', '--userpack', USERPACK_PATH ];
		if (idv)
			args.push('--id', idv);
		args.push('--name', name);

		const all = [];
		/* 域名按行序发出去：`--domain 方式:域名` 的先后就是规则先后，
		 * 按方式分组重排会让命令行回显与页面上的行对不上 */
		readDomRows().forEach(function(d) {
			all.push(d.pattern);
			args.push('--domain', d.kind + ':' + d.pattern);
		});
		splitLines(val('appdpi-cu-url')).forEach(function(pat) {
			all.push(pat);
			args.push('--url-contains', pat);
		});
		splitLines(val('appdpi-cu-ua')).forEach(function(pat) {
			all.push(pat);
			args.push('--ua-contains', pat);
		});
		splitLines(val('appdpi-cu-port')).forEach(function(pat) {
			all.push(pat);
			args.push('--port', pat);
		});
		splitLines(val('appdpi-cu-ip')).forEach(function(pat) {
			all.push(pat);
			args.push('--ip', pat);
		});
		if (!all.length)
			return bad(_('Fill in at least one matching feature, otherwise this application never matches anything.'));
		/* 特征里带空格会把用户包的一行拆成两行（文件按空白分词），
		 * 命令会拒，但错误信息不如这里直白 */
		const spaced = all.filter(function(x) { return /\s/.test(x); });
		if (spaced.length)
			return bad(_('Matching features cannot contain spaces:') + ' ' + spaced[0]);
		/* 编辑走 --replace：一次写完整份特征，不留半份旧的。
		 * 不加的话改动只是往后追加，删掉的特征永远去不掉 */
		if (editing)
			args.push('--replace');

		/* 命令与重启是一条链：期间保存按钮 disabled，重启有结果了才关弹窗，
		 * 免得连点两次保存、并发起两次重启 */
		saveBtn.disabled = true;
		return fs.exec(APPDPI_BIN, args).then(function(res) {
			if (!res || res.code !== 0)
				throw new Error((res && (res.stderr || res.stdout)) ||
					_('Failed to save the custom application'));
			return restartEngine(saveBtn,
				_('Saved. The engine has been restarted, so the new application takes effect from now on.'));
		}).then(function() {
			ui.hideModal();
			reload();
		}).catch(function(e) {
			saveBtn.disabled = false;
			aui.toast(E('p', {}, [
				_('Failed to save the custom application:') + ' ' + customFailText(e)
			]), 'danger');
		});
	};

	const saveBtn = E('button', {
		'class': 'btn cbi-button cbi-button-action', 'click': save
	}, [ _('Save') ]);

	/* 表单行。类名只给样式用：默认的标签列是 theme 的固定 180px，把输入框
	 * 推到弹窗右半边，整张表看着往右歪；插件样式表里把这一列收窄，
	 * 标签与输入框一起往左靠。 */
	const row = function(label, field) {
		return E('div', { 'class': 'cbi-value appdpi-cu-row' }, [
			E('label', { 'class': 'cbi-value-title' }, [ label ]),
			E('div', { 'class': 'cbi-value-field' }, field)
		]);
	};

	ui.showModal(editing ? _('Edit Custom Application') : _('Add Custom Application'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Any matching feature attributes the traffic to this application. Features are OR-ed. Saving restarts the engine, so the change takes effect immediately.')
		]),
		row(_('Name'), [ nameIn ]),
		row(_('Application ID'), [
			idIn,
			sub(_('3000-3999. Leave empty to assign the first free ID.'))
		]),
		row(_('Domain'), [
			domBox,
			sub(_('One domain per row. The dropdown on the left picks how it matches; suffix covers whole labels, so example.com also covers www.example.com. Use the buttons on the right to add or remove rows.'))
		]),
		row(_('URL Keyword'), [
			urlIn,
			sub(_('One per line, matched anywhere in the URL.'))
		]),
		row(_('User-Agent Keyword'), [
			uaIn,
			sub(_('One per line, matched anywhere in the User-Agent.'))
		]),
		row(_('Protocol and Port'), [
			portIn,
			sub(_('One per line: tcp:8080 or udp:5000-5010.'))
		]),
		row(_('Target address'), [
			ipIn,
			sub(_('One per line: 1.2.3.0/24 or 1.2.3.4/32:8080 for IPv4; 2001:db8::/32 or [2001:db8::]/32:443 for IPv6 (brackets are required when a port is given).'))
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			' ',
			saveBtn
		])
	]);
}

/* 文本域按行拆：去空行与首尾空白。空行不该变成一条空特征——引擎会把
 * 空 pattern 的规则跳过，用户看到的是「填了却没生效」 */
function splitLines(text) {
	return String(text || '').split('\n').map(function(s) {
		return s.trim();
	}).filter(function(s) { return s !== ''; });
}

/* ---- 自定义应用导入导出 ----------------------------------------------
 *
 * 导出文件是 `custom list --json` 的 apps 原样加一层版本信封：规则字段的
 * 口径只有引擎这一份，页面不再另造一种可移植格式。应用号是设备本地的，
 * 导入时忽略它——新应用由命令行自动分配；同名覆盖时才复用目标设备上那个
 * 应用的号（--id）。导入逐条走 `custom add`，一条失败不影响下一条。
 */
const CUSTOM_EXPORT_FORMAT = 'appdpi-custom-v1';
const CUSTOM_EXPORT_NAME = 'appdpi-custom-apps.json';
/* 与命令行 custom add 的 CUSTOM_MAX_APPS 一致：超过这个数的文件一定导入不完，
 * 一次读完再逐条跑上千次命令只会把页面卡住 */
const CUSTOM_IMPORT_MAX_APPS = 1024;

function customExportDoc(apps) {
	return {
		format: CUSTOM_EXPORT_FORMAT,
		exported_at: new Date().toISOString(),
		apps: (apps || []).map(function(a) {
			return {
				id: a.id,
				name: a.name,
				cat: a.cat,
				rules: (a.rules || []).map(function(r) {
					return {
						type: r.type,
						match: r.match,
						pattern: r.pattern
					};
				})
			};
		})
	};
}

/* 浏览器里生成 JSON 并触发下载。非浏览器环境（离线回归）直接返回 false，
 * 调用方据此给出提示；写法与 ui.js 的 csvDownload 一致，避免引入第二套
 * 下载方式。JSON 不加 BOM：它会被编辑器与 `JSON.parse` 直接读。 */
function customDownloadJson(filename, doc) {
	if (typeof document === 'undefined' || !document ||
	    typeof Blob === 'undefined' || typeof URL === 'undefined' ||
	    typeof URL.createObjectURL !== 'function' ||
	    typeof document.createElement !== 'function')
		return false;
	const blob = new Blob([ JSON.stringify(doc, null, 2) + '\n' ],
		{ type: 'application/json;charset=utf-8' });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	a.style.display = 'none';
	if (document.body && document.body.appendChild)
		document.body.appendChild(a);
	if (typeof a.click === 'function')
		a.click();
	if (a.parentNode && a.parentNode.removeChild)
		a.parentNode.removeChild(a);
	setTimeout(function() {
		if (typeof URL.revokeObjectURL === 'function')
			URL.revokeObjectURL(url);
	}, 0);
	return true;
}

function exportCustomApps(btn) {
	btn.disabled = true;
	return aui.customApps(true).then(function(apps) {
		if (apps === null) {
			aui.toast(E('p', {}, [
				_('Could not read the custom application list. The service may be stopped, or the command is not permitted.')
			]), 'danger');
			return;
		}
		if (!apps.length) {
			aui.toast(E('p', {}, [
				_('No custom applications to export.')
			]), 'warning');
			return;
		}
		if (!customDownloadJson(CUSTOM_EXPORT_NAME, customExportDoc(apps))) {
			aui.toast(E('p', {}, [
				_('This browser cannot download files.')
			]), 'danger');
			return;
		}
		aui.toast(E('p', {}, [
			_('Exported %d custom applications.')
				.replace('%d', String(apps.length))
		]));
	}).catch(function(e) {
		aui.toast(E('p', {}, [
			_('Could not read the custom application list. The service may be stopped, or the command is not permitted.') + ' ' +
			customFailText(e)
		]), 'danger');
	}).then(function() {
		btn.disabled = false;
	});
}

/* 文件内容 → 导出格式。只认带 apps 数组的对象；format 缺省时按当前格式
 * 处理（手写的精简文件方便），写了别的版本号就拒绝——不同版本的字段含义
 * 可能已经变了，硬导只会写进半份错误的规则。 */
function customImportDoc(text) {
	let doc = null;
	try {
		doc = JSON.parse(String(text == null ? '' : text));
	} catch (e) {
		throw new Error(_('Import failed: the content is not valid JSON.'));
	}
	if (!doc || typeof doc !== 'object' || Array.isArray(doc) ||
	    !Array.isArray(doc.apps))
		throw new Error(_('Import failed: the JSON does not contain an apps array.'));
	if (doc.format != null && doc.format !== CUSTOM_EXPORT_FORMAT)
		throw new Error(_('Import failed: the format is not appdpi-custom-v1.'));
	if (!doc.apps.length)
		throw new Error(_('Import failed: no applications in the JSON.'));
	if (doc.apps.length > CUSTOM_IMPORT_MAX_APPS) {
		throw new Error(
			_('Import failed: more than %d applications.')
				.replace('%d', String(CUSTOM_IMPORT_MAX_APPS)));
	}
	return doc.apps;
}

/* 一条导入记录 → custom add 的参数。应用的 id 不在这里用：新应用号由
 * 命令行分配，同名覆盖用目标设备上已有的号（见 customImportForm）。 */
function customImportSpec(app) {
	if (!app || typeof app !== 'object' || Array.isArray(app))
		throw new Error(_('Not an application object.'));
	const name = app.name == null ? '' : String(app.name).trim();
	if (!name)
		throw new Error(_('The application name is required.'));
	if (/\s/.test(name))
		throw new Error(_('The application name cannot contain spaces.'));
	const cat = app.cat == null ? '' : String(app.cat).trim();
	if (cat && /\s/.test(cat))
		throw new Error(_('The category name cannot contain spaces.'));
	if (!Array.isArray(app.rules) || !app.rules.length)
		throw new Error(_('The application has no matching features.'));

	const args = [];
	app.rules.forEach(function(r) {
		if (!r || typeof r !== 'object' || Array.isArray(r))
			throw new Error(_('The matching feature is not an object.'));
		const type = String(r.type == null ? '' : r.type).toLowerCase();
		const match = r.match == null ? '' : String(r.match);
		const pattern = r.pattern == null ? '' : String(r.pattern);
		if (!pattern)
			throw new Error(_('The matching feature has no pattern.'));
		/* 用户包按空白分词，带空格的模式会被命令拒；先在页面上拦住，
		 * 免得把一条坏规则当成失败留给命令行解释 */
		if (/\s/.test(pattern))
			throw new Error(_('Matching features cannot contain spaces:') + ' ' + pattern);
		if (type === 'domain') {
			if (!match)
				throw new Error(_('The domain feature is missing its match mode.'));
			args.push('--domain', match + ':' + pattern);
		} else if (type === 'url') {
			args.push('--url-contains', pattern);
		} else if (type === 'ua') {
			args.push('--ua-contains', pattern);
		} else if (type === 'port') {
			if (!match)
				throw new Error(_('The port feature is missing its protocol.'));
			args.push('--port', match + ':' + pattern);
		} else if (type === 'ip') {
			/* IPv4/IPv6 都走 --ip：命令行按地址写法自己认，IPv6 的方括号
			 * 写法已经在 pattern 里，原样传回去即可 */
			args.push('--ip', pattern);
		} else {
			throw new Error(_('Unsupported matching feature type:') + ' ' +
				(type || '?'));
		}
	});
	return { name: name, cat: cat, args: args };
}

/* 同名覆盖按应用号最小的那条：引擎允许同名的多个应用（界面不管），
 * 挑一个确定的而不是看命令输出顺序。 */
function customNameIndex(apps) {
	const byName = {};
	(apps || []).forEach(function(a) {
		if (!a || a.name == null)
			return;
		const name = String(a.name).trim();
		const id = Number(a.id);
		if (!name || !isFinite(id))
			return;
		if (byName[name] == null || id < byName[name])
			byName[name] = id;
	});
	return byName;
}

function customImportSummary(result) {
	let msg = _('Import finished: %d succeeded, %d skipped, %d failed')
		.replace('%d', String(result.ok))
		.replace('%d', String(result.skipped))
		.replace('%d', String(result.failed));
	if (result.firstError)
		msg += ' ' + _('First failure:') + ' ' + result.firstError;
	return msg;
}

function readCustomFile(file) {
	return new Promise(function(resolve, reject) {
		if (typeof FileReader !== 'undefined') {
			const r = new FileReader();
			r.onload = function() {
				resolve(String(r.result == null ? '' : r.result));
			};
			r.onerror = function() {
				reject(r.error || new Error(_('Failed to read the selected file:')));
			};
			r.readAsText(file);
			return;
		}
		if (file && typeof file.text === 'function') {
			file.text().then(function(t) { resolve(String(t)); }, reject);
			return;
		}
		reject(new Error(_('This browser cannot read local files.')));
	});
}

function customImportForm(reload) {
	const status = E('p', {
		'class': 'cbi-section-descr',
		'style': 'min-height:1.2em; margin-top:.6em'
	});
	const textIn = E('textarea', {
		'id': 'appdpi-cu-import-text',
		'class': 'cbi-input-text',
		'rows': 8,
		'style': 'width:100%',
		'placeholder': '{"format":"appdpi-custom-v1","apps":[...]}',
		'input': function() { status.textContent = ''; }
	});
	const fileIn = E('input', {
		'id': 'appdpi-cu-import-file',
		'type': 'file',
		'accept': '.json,application/json',
		'change': function(ev) {
			const input = (ev && ev.target) || fileIn;
			const f = input.files && input.files.length ? input.files[0] : null;
			if (!f)
				return;
			readCustomFile(f).then(function(text) {
				textIn.value = text;
				status.textContent = '';
			}).catch(function(e) {
				aui.toast(E('p', {}, [
					_('Failed to read the selected file:') + ' ' +
					customFailText(e)
				]), 'danger');
			});
		}
	});
	const overwriteIn = E('input', {
		'id': 'appdpi-cu-import-overwrite',
		'type': 'checkbox'
	});

	/* 表单值从 document.getElementById 读：与 customForm 同一套写法，
	 * 离线回归也靠 document.getElementById 的桩喂值（见 tools/viewtest.js）。
	 * 真实 DOM 里返回的就是上面那个节点；桩返回另一个对象时优先取它，
	 * 这样测试填的 docFields 与代码直接改节点两种方式都成立。 */
	const fieldText = function(id, node) {
		const el = (typeof document !== 'undefined' && document &&
		            typeof document.getElementById === 'function')
			? document.getElementById(id) : null;
		if (el && el !== node && el.value != null && String(el.value) !== '')
			return String(el.value);
		return node && node.value != null ? String(node.value) : '';
	};
	const fieldChecked = function(id, node) {
		const el = (typeof document !== 'undefined' && document &&
		            typeof document.getElementById === 'function')
			? document.getElementById(id) : null;
		return !!(el && el !== node && el.checked) || !!(node && node.checked);
	};

	const runImport = function() {
		const text = fieldText('appdpi-cu-import-text', textIn);
		const overwrite = fieldChecked('appdpi-cu-import-overwrite', overwriteIn);
		let apps;
		try {
			apps = customImportDoc(text);
		} catch (e) {
			const msg = customFailText(e);
			status.textContent = msg;
			aui.toast(E('p', {}, [ msg ]), 'danger');
			return Promise.resolve();
		}

		importBtn.disabled = true;
		status.textContent = '';
		return aui.customApps(true).then(function(existing) {
			if (existing === null)
				throw new Error(
					_('Could not read the custom application list, so nothing was imported.'));
			const byName = customNameIndex(existing);
			const seen = {};
			const result = { ok: 0, skipped: 0, failed: 0, firstError: '' };
			const fail = function(label, reason) {
				result.failed++;
				if (!result.firstError)
					result.firstError = label + ': ' + reason;
			};
			let chain = Promise.resolve();
			apps.forEach(function(raw, i) {
				chain = chain.then(function() {
					const label = (raw && typeof raw === 'object' &&
					               raw.name != null &&
					               String(raw.name).trim() !== '')
						? String(raw.name).trim() : '#' + (i + 1);
					let spec;
					try {
						spec = customImportSpec(raw);
						if (seen[spec.name])
							throw new Error(
								_('The same name appears more than once in the file.'));
						seen[spec.name] = 1;
					} catch (e) {
						fail(label, customFailText(e));
						return;
					}

					/* 覆盖按目标设备上已有的号走 --replace：既清掉旧特征，
					 * 又不会因为导入文件里的号与别的应用撞号而失败 */
					const dupId = byName[spec.name];
					if (dupId != null && !overwrite) {
						result.skipped++;
						return;
					}
					const args = [ 'custom', 'add',
						'--userpack', USERPACK_PATH ];
					if (dupId != null)
						args.push('--id', String(dupId));
					args.push('--name', spec.name);
					if (spec.cat)
						args.push('--cat', spec.cat);
					args.push.apply(args, spec.args);
					if (dupId != null)
						args.push('--replace');

					return fs.exec(APPDPI_BIN, args).then(function(res) {
						if (!res || res.code !== 0)
							throw new Error((res && (res.stderr || res.stdout)) ||
								_('Failed to save the custom application'));
						result.ok++;
					}).catch(function(e) {
						fail(spec.name, customFailText(e));
					});
				});
			});

			return chain.then(function() {
				const msg = customImportSummary(result);
				status.textContent = msg;
				/* 一条都没写进去就不重启：重启是为了让新用户包生效，
				 * 全跳过/全失败时用户包没变 */
				if (!result.ok) {
					importBtn.disabled = false;
					aui.toast(E('p', {}, [ msg ]),
						result.failed ? 'danger' : 'warning');
					return;
				}
				return restartEngine(importBtn, msg).then(function() {
					ui.hideModal();
					return reload();
				});
			});
		}).catch(function(e) {
			importBtn.disabled = false;
			const msg = customFailText(e);
			status.textContent = msg;
			aui.toast(E('p', {}, [ msg ]), 'danger');
		});
	};

	const importBtn = E('button', {
		'class': 'btn cbi-button cbi-button-apply',
		'click': runImport
	}, [ _('Import') ]);

	ui.showModal(_('Import Custom Applications'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Choose a .json file, or paste the exported JSON below.')
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ _('Select file') ]),
			E('div', { 'class': 'cbi-value-field' }, [ fileIn ])
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ _('JSON content') ]),
			E('div', { 'class': 'cbi-value-field' }, [ textIn ])
		]),
		E('p', {}, [
			overwriteIn,
			' ',
			_('Overwrite applications with the same name')
		]),
		E('p', { 'class': 'cbi-value-description' }, [
			_('Leave unchecked to skip applications whose name already exists.')
		]),
		status,
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
			' ',
			importBtn
		])
	]);
}

/* 自定义应用一节。读不到（null）与一条都没有要分开说：前者是命令没跑成，
 * 后者是正常起点，引导语完全不同。 */
function customSection(list, redraw) {
	const box = E('div', {});
	const addBtn = E('button', {
		'class': 'btn cbi-button cbi-button-add appdpi-add',
		'click': function() { customForm(null, redraw); }
	}, [ _('Add Custom Application') ]);
	/* 导出/导入与新建放在同一行：三者都是整张自定义应用表的动作。
	 * 导出自己重读一次清单（不拿当前渲染的那份），因为页面开着的时候
	 * 用户包可能已经被别处改过。 */
	const exportBtn = E('button', {
		'class': 'btn cbi-button',
		'click': function() { return exportCustomApps(exportBtn); }
	}, [ _('Export') ]);
	const importBtn = E('button', {
		'class': 'btn cbi-button',
		'click': function() { customImportForm(redraw); }
	}, [ _('Import') ]);
	/* 新建入口放在表格下方左侧：动作属于这张表，看完内容顺手就能加
	 * （位置与 class 照政策与通道页的 secFoot） */
	const addFoot = E('div', { 'class': 'appdpi-add-row' }, [
		addBtn, ' ', exportBtn, ' ', importBtn
	]);

	box.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
		_('Applications you define yourself. Fill in the features that identify them, and the engine attributes matching traffic to them. Stored separately from the signature library, so library updates never overwrite them.')
	]));

	if (list === null) {
		box.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
			_('Could not read the custom application list. The service may be stopped, or the command is not permitted.')
		]));
		return box;
	}

	/* 这次渲染没带清单（离线回归直接传应用表）：既不能当空态也不能当读失败，
	 * 只留入口 */
	if (list === undefined) {
		box.appendChild(addFoot);
		return box;
	}

	/* 表头在有数据、没数据时都渲染：空表时它告诉用户「这里本来就该有一张表」，
	 * 整块消失反而像功能没做 */
	const tbl = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('Application') ]),
			E('th', { 'class': 'th' }, [ _('ID') ]),
			E('th', { 'class': 'th' }, [ _('Features') ]),
			E('th', { 'class': 'th' }, [ _('Actions') ])
		])
	]);

	if (!list.length) {
		/* 空态自己铺一行而不是交给 fillTable：它的占位行靠 appdpi.css 的
		 * .appdpi-empty 居中，这里要的是与样式表无关的居中，所以内联写死，
		 * colspan 覆盖全部四列，提示不挤在表头第一列底下 */
		tbl.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'colspan': '4',
				'style': 'text-align:center' }, [
				_('No custom application rules yet. Click the button below to create one.')
			])
		]));
		box.appendChild(aui.scrollX(tbl));
		box.appendChild(addFoot);
		return box;
	}

	fillTable(tbl, list.map(function(a) {
		return [
			E('td', { 'class': 'td' }, [ a.name || '-' ]),
			E('td', { 'class': 'td' }, [ String(a.id) ]),
			/* 摘要下面列出前几条特征的写法：光有「域名×2」看不出是哪些域名，
			 * 而删错应用通常就是没认出来它匹配了什么 */
			E('td', { 'class': 'td' }, [
				E('div', {}, [ customSummary(a.rules) ]),
				E('div', { 'class': 'cbi-value-description' },
				  (a.rules || []).slice(0, 4).map(function(r) {
					  return E('div', {}, [ customRuleText(r) ]);
				  }))
			]),
			E('td', { 'class': 'td' }, [
				E('button', {
					'class': 'btn cbi-button',
					'click': function() { customForm(a, redraw); }
				}, [ _('Edit') ]),
				' ',
				E('button', {
					'class': 'btn cbi-button cbi-button-remove',
					'click': function() { confirmCustomRemove(a, redraw); }
				}, [ _('Delete') ])
			])
		];
	}), E('em', {}, [ _('No custom applications yet') ]));

	box.appendChild(aui.scrollX(tbl));
	box.appendChild(addFoot);
	return box;
}

function appTable(apps, limit) {
	const tbl = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('ID') ]),
			E('th', { 'class': 'th' }, [ _('Application') ]),
			E('th', { 'class': 'th' }, [ _('English Name') ]),
			E('th', { 'class': 'th' }, [ _('Rules') ]),
			E('th', { 'class': 'th' }, [ _('Criteria Source') ])
		])
	]);

	/* coverage 是规则库自己标的识别来源。显示成中文，未知取值原样透出——
	 * 换版后可能出现新取值，不能因为不认识就显示成空 */
	const SOURCE = {
		rules: _('Rule table'),
		hooker: _('Code signature'),
		hooker_medium: _('Medium-confidence signature'),
		magic: _('Content magic'),
		engine: _('Built-in'),
		exts: _('URL suffix'),
		rfcports: _('Port'),
		ja3: _('JA3 fingerprint'),
		detector: _('First byte'),
		/* 不写「无」：517 个应用里绝大多数不是"没有识别依据"，而是
		 * 依据不在静态规则库里——协议栈伪应用由内核直接赋值，长尾应用
		 * 靠行为特征，还有一批判据是中等置信度、未纳入规则包。
		 * 写「无」会让用户以为提取漏了。 */
		none: _('Not covered by static rules')
	};
	/* coverage 可能是多值（逗号分隔）：一个应用常常同时靠域名、端口与
	 * JA3 识别。逐个翻译再用斜杠连接，未知取值原样透出。 */
	const sourceOf = function(v) {
		if (!v)
			return _('Not covered by static rules');
		return String(v).split(',').map(function (k) {
			const key = k.trim();
			return SOURCE[key] || key;
		}).join(' / ');
	};

	const shown = limit ? apps.slice(0, limit) : apps;
	fillTable(tbl, shown.map(function(a) {
		/* ID 与条数是数字，挂原始值：按字符串比会得出 "100" < "99" */
		const idTd = E('td', { 'class': 'td' }, [ String(a.id) ]);
		idTd.dataset.sort = String(a.id);
		const rulesTd = E('td', { 'class': 'td' }, [
			a.rules > 0 ? E('a', {
				'href': '#',
				'click': function (ev) {
					ev.preventDefault();
					aui.appCriteriaModal(a.id, a.zh || a.name);
				}
			}, [ String(a.rules) ]) : '-'
		]);
		rulesTd.dataset.sort = String(a.rules || 0);
		return [
			idTd,
			E('td', { 'class': 'td' }, [
				E('a', {
					'href': '#',
					'click': function(ev) {
						ev.preventDefault();
						openAppDetail(a.id);
					}
				}, [ a.zh || a.name || '-' ])
			]),
			E('td', { 'class': 'td' }, [ a.name || '-' ]),
			/* 条数点开是判据本身：判据才是"复用了 规则库"的实际内容，
			 * 光看条数没法判断某个应用是靠域名、URL 还是代码特征认出来的 */
			rulesTd,
			/* 悬停说明「静态规则未覆盖」是什么意思：不解释的话用户会以为
			 * 这个应用识别不了，而实际上它可能靠协议栈或行为特征识别。 */
			E('td', {
				'class': 'td',
				'title': (a.cov === 'none' || !a.cov)
					? _('This application has no static signature in the library. It may still be identified by the protocol stack (e.g. ARP, OSPF, GRE) or by behavioural patterns (e.g. games), which are not expressible as static rules.')
					: null
			}, [ sourceOf(a.cov) ])
		];
	}), E('em', {}, [ _('No applications') ]), { noPager: true });

	/* 返回滚动容器：窄屏上表格比视口宽，没有容器时超出部分被裁掉 */
	return aui.scrollX(tbl);
}

return view.extend({
	load: function() {
		/* 三个数据源一起取：规则库的应用表（静态文件）、用户自定义应用
		 * （命令行）与可选的域名库。自定义应用走命令是因为文件格式是引擎的
		 * 输入，页面不该再解析一份；三者互不依赖，并发取。
		 *
		 * 域名库先 stat 再跑 `urlpack list`：没有这份数据的机器既不多读文件
		 * 也不多跑命令。状态读不到就当作没有实时数据，页面照常渲染，流量
		 * 列显示 -。 */
		return Promise.all([
			aui.readText(APPS_PATH, { fs: fs }).then(function(text) {
				if (!text)
					return null;
				try {
					return JSON.parse(text);
				} catch (e) {
					return null;
				}
			}),
			/* 这一页要的是"现在是什么"：缓存是给策略页反复开规则表单
			 * 用的，页面加载时强制重读，避免刚在别处改过却显示旧的 */
			aui.customApps(true),
			/* 先 stat 判数据包在不在：不存在时 stat 自己会 reject，直接当作
			 * 没有域名库，连命令都不跑。在则让引擎解析并归并成 JSON；
			 * 命令失败（ACL 未放开、库坏）同样按没有处理，页面照常渲染。 */
			fs.stat(URLPACK_PATH).then(function() {
				return urlpackList().then(function(lib) {
					if (!lib)
						return null;
					return aui.loadSnapshot(fs).then(function(raw) {
						let status = null;
						try {
							status = raw
								? (typeof raw === 'object' ? raw : JSON.parse(raw))
								: null;
						}
						catch (e) { status = null; }
						return { lib: lib, status: status };
					});
				});
			}, function() { return null; })
		]);
	},

	render: function(data) {
		/* load() 返回 [规则库应用表, 自定义应用, 域名库]；离线回归直接传
		 * 应用表，两种形状都要认（传进来的不是数组就是应用表本身） */
		const doc = Array.isArray(data) ? data[0] : data;
		const custom = Array.isArray(data) ? data[1] : null;
		const domain = (Array.isArray(data) && data.length > 2) ? data[2] : null;
		if (!doc || !doc.apps)
			return aui.page([
				aui.styleLink(),
				aui.head(_('Signature Library'), null),
				E('p', {}, [ _('Failed to read the application list. Check that the plugin package is complete:') + ' ' + APPS_PATH ])
			]);

		const cats = {};
		(doc.cats || []).forEach(function(c) { cats[c[0]] = c; });

		/* [app_id, name, name_zh, group_id, rule_count] */
		const all = (doc.apps || []).map(function(a) {
			const c = cats[a[3]];
			return {
				id: a[0],
				name: a[1],
				zh: a[2],
				gid: a[3],
				rules: a[4],
				cov: a[5],
				cat: c ? (c[3] || c[2] || '未分类') : '未分类'
			};
		});

		const total = all.length;
		const withRules = all.filter(function(a) { return a.rules > 0; }).length;
		/* 「有应用的分类」按分类树算，不按 group_id 直接归属算。
		 * 这一页上出现过两个互相打架的数：头部原先数「直接被应用引用的
		 * group_id」（118），尾部数「树上渲染出来的节点」（122）——差的那 4 个
		 * 是只挂着子分类、自己没有直属应用的父分类，但它们确实在页面上、
		 * 也确实"含有应用"。同一个页面同一句话给出两个数，用户只会认为界面
		 * 算错了，所以统一成树口径，两处共用这一个变量。 */
		const rootCat = Object.keys(cats).map(Number).find(function(cid) {
			return cats[cid][2] === 'root';
		});
		const treeCats = (function() {
			const parent = {};
			Object.keys(cats).forEach(function(id) { parent[id] = cats[id][1] || 0; });
			const used = {};
			all.forEach(function(a) {
				let id = a.gid;
				const seen = {};
				while (id && !seen[id]) {
					seen[id] = 1;
					used[id] = 1;
					id = parent[id];
				}
			});
			/* 根节点「所有协议」不渲染（下面直接铺它的子节点），所以不计入
			 * 可看到的分类数——否则这个数会比页面上真实出现的节点多 1。 */
			if (rootCat != null)
				delete used[rootCat];
			return Object.keys(used).length;
		})();

		const root = E('div', {});
		let keyword = '';

		const draw = function() {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const k = keyword.trim().toLowerCase();
			if (k) {
				const hit = all.filter(function(a) {
					return (a.name || '').toLowerCase().indexOf(k) >= 0
					    || (a.zh || '').toLowerCase().indexOf(k) >= 0;
				});
				root.appendChild(E('p', {}, [
					_('Found') + ' ' + hit.length + ' ' + _('matching applications')
				]));
				root.appendChild(appTable(hit, 300));
				if (hit.length > 300)
					root.appendChild(E('p', {}, [
						_('Only the first 300 are listed. Narrow the keyword for more precise results.')
					]));
				return;
			}

			/* 分类是一棵树：cats 第 2 列是 parent_id，0 表示根的子节点。
			 * 规则库最深三层，之前按 group_id 平铺等于把树拍平了——父分类
			 * 下面直接列出所有叶子应用，层级信息全丢。 */
			const byCat = {};
			all.forEach(function(a) {
				if (!byCat[a.gid])
					byCat[a.gid] = [];
				byCat[a.gid].push(a);
			});

			const kids = {};
			Object.keys(cats).forEach(function(id) {
				const p = cats[id][1] || 0;
				(kids[p] = kids[p] || []).push(Number(id));
			});

			const labelOf = function(cid) {
				const c = cats[cid];
				return c ? (c[3] || c[2] || ('#' + cid)) : _('Uncategorized');
			};

			/* 节点应用数含全部后代，父分类那一行才有意义 */
			const countCache = {};
			const countOf = function(cid) {
				if (countCache[cid] != null)
					return countCache[cid];
				let n = (byCat[cid] || []).length;
				(kids[cid] || []).forEach(function(k) { n += countOf(k); });
				return (countCache[cid] = n);
			};


			/* 用原生 details：折叠状态由浏览器维护，不需要自己记。
			 * 顶层分类初始折叠；子分类直接带 open，父节点展开时整棵子树
			 * 自动全部展开，不用逐层再点一次（应用表也在父层完整渲染）。 */
			const renderNode = function(cid, depth) {
				const own = (byCat[cid] || []).slice().sort(function(x, y) {
					return x.id - y.id;
				});
				const sub = (kids[cid] || []).slice().filter(function(k) {
					return countOf(k) > 0;
				}).sort(function(x, y) {
					return countOf(y) - countOf(x);
				});
				if (!own.length && !sub.length)
					return null;

				/* 先列子树再列自己的应用：分组是这一层的目录，直接挂在本层
				 * 下的应用往往是最没归属的那几个，压在最上面会挡路。 */
				const body = [];
				sub.forEach(function(k) {
					const node = renderNode(k, depth + 1);
					if (node)
						body.push(node);
				});
				/* 本层的应用表跟子分类左右对齐：子分类的缩进是
				 * (depth + 1) * 1.1em（renderNode 里按层数给），表外面套一层
				 * 同样缩进的容器就能落在同一个左边缘；右边两者都不缩进，
				 * 于是右边缘也齐。没有子分类的分组照样缩进，留出那个位置。 */
				if (own.length)
					body.push(E('div', {
						'class': 'appdpi-node-table',
						'style': 'margin-left:' + ((depth + 1) * 1.1) + 'em'
					}, [ appTable(own, 0) ]));
				if (!body.length)
					return null;


				return E('details', {
					'class': 'appdpi-appcat',
					/* 子分类默认带 open：父分类一展开，应用与子分类都完整
					 * 可见。顶层不带，避免打开页面就铺开整棵树。 */
					'open': depth > 0 ? '' : null,
					'style': categoryNodeStyle(depth)
				}, [
					E('summary', { 'style': CATEGORY_SUMMARY_STYLE }, [
						labelOf(cid) + ' ' + _('(') + countOf(cid) + ' ' + _('applications)')
					]),
					E('div', { 'class': 'cbi-section' }, body)
				]);
			};

			/* 直接铺分类，不套一层「所有协议」：那层只有一个节点、不携带
			 * 任何信息，却把整棵树整体右移一级，看起来像多了一次点击。 */
			const rootId = rootCat;
			const topIds = (rootId != null ? kids[rootId] : kids[0]) || [];
			const roots = topIds.slice().sort(function(x, y) {
				return countOf(y) - countOf(x);
			});
			roots.forEach(function(cid) {
				const node = renderNode(cid, 0);
				if (node)
					root.appendChild(node);
			});

			/* 应用挂在分类表里查不到的 group_id 上时不能丢：单独归成一节 */
			const orphans = Object.keys(byCat).filter(function(g) {
				return byCat[g].length && !cats[g];
			});
			if (orphans.length) {
				const rows = [];
				orphans.forEach(function(g) { rows.push.apply(rows, byCat[g]); });
				rows.sort(function(x, y) { return x.id - y.id; });
				root.appendChild(E('details', {
					'class': 'appdpi-appcat',
					'open': '',
					'style': categoryNodeStyle(0)
				}, [
					E('summary', { 'style': CATEGORY_SUMMARY_STYLE }, [
						_('Uncategorized') + ' ' + _('(') + rows.length + ' ' + _('applications)')
					]),
					E('div', { 'class': 'cbi-section' }, [
						E('div', { 'class': 'appdpi-node-table', 'style': 'margin-left:1.1em' },
						  [ appTable(rows, 0) ])
					])
				]));
			}

		};

		draw();

		const search = E('input', {
			'type': 'text',
			'class': 'cbi-input-text appdpi-search',
			'placeholder': _('Search by Chinese or English name'),
			/* 行内元素才吃父级 text-align:right，靠右的排法见 appdpi.css */
			'style': 'display: inline-block',
			'input': function(ev) {
				keyword = ev.target.value || '';
				draw();
			}
		});

		/* 自定义应用一节。读不出来时也要占位，否则会以为自己的应用没了 */
		const customBox = E('div', {});
		const drawCustom = function(list) {
			while (customBox.firstChild)
				customBox.removeChild(customBox.firstChild);
			customBox.appendChild(customSection(list, reloadCustom));
		};
		/* 增删改之后重读：缓存的是上一次的结果，用户包已经变了 */
		const reloadCustom = function() {
			return aui.customApps(true).then(drawCustom);
		};
		/* custom 为 undefined 表示这次渲染没带清单（离线回归直接传应用表）：
		 * 那时既不能当空态也不能当读失败，只留入口 */
		drawCustom(custom);

		/* ---- 域名库 ----
		 *
		 * domain 为 null 表示设备上没有 urlpack（或命令行取不到内容）：
		 * 标签、搜索框与任何相关提示都不渲染。归并与分组在模块级函数里做，
		 * 这里只负责铺节点。
		 */
		let domainView = null;
		if (domain) {
			const entries = urlEntries(domain.lib);
			const statusBy = urlStatusIndex(domain.status);
			const meta = (domain.status && domain.status.meta) || {};
			/* url_lib=absent 表示引擎没挂域名库（设置页关掉，或库没装）：
			 * 标签保留、库内容可浏览，但要说明流量不会按域名补判。 */
			const libOff = (meta.url_lib === 'absent');
			const libVer = meta.url_version || domain.lib.version || '';
			const dRoot = E('div', {});
			let dKeyword = '';

			/* 表列：名称 / 域名示例 / 流量 / 域名数。名称与域名数都能点开
			 * 弹窗：名称看这次识别到的流量（与应用弹窗同构），域名数看这条
			 * 规则本身覆盖的全部域名（原文，带 full:/keyword: 前缀）。
			 * 流量与域名数是数字列，走 aui.num 挂 appdpi-num（不折行、
			 * 右对齐、按原始数值排序）。 */
			const urlTable = function(rows) {
				const tbl = E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ _('Name') ]),
						E('th', { 'class': 'th' }, [ _('Domains') ]),
						E('th', { 'class': 'th' }, [ _('Traffic') ]),
						E('th', { 'class': 'th' }, [ _('Domain Count') ])
					])
				]);

				fillTable(tbl, rows.map(function(e) {
					const live = statusBy[e.name];
					const count = e.domains.length;
					return [
						E('td', { 'class': 'td' }, [
							E('a', {
								'href': '#',
								'click': function(ev) {
									ev.preventDefault();
									urlDetailModal(e, domain.status);
								}
							}, [ e.name ])
						]),
						/* 域名示例列不再挂 title：域名库相关的悬停提示统一去掉，
						 * 示例末尾已经有「+N」表示还有更多，点开弹窗能看全部 */
						E('td', { 'class': 'td' }, [ urlDomainText(e.domains) ]),
						(live && live.bytes != null)
							? aui.num(aui.fmtBytes(live.bytes), live.bytes)
							: aui.num('-'),
						aui.num(E('a', {
							'href': '#',
							'click': function(ev) {
								ev.preventDefault();
								/* allDomains：这条规则的全部域名，不按本次流量
								 * 过滤；rawDomains：保留 full:/keyword: 前缀，
								 * 与 v2fly 原项目的写法一致。 */
								urlDetailModal(e, domain.status,
									{ allDomains: true, rawDomains: true });
							}
						}, [ String(count) ]), count)
					];
				}), E('em', {}, [ _('No matching entries') ]));

				return aui.scrollX(tbl);
			};

			const dDraw = function() {
				while (dRoot.firstChild)
					dRoot.removeChild(dRoot.firstChild);

				const k = dKeyword.trim().toLowerCase();
				if (k) {
					/* 搜索时平铺：分类对「找某个域名」没有帮助，反而会把
					 * 命中项藏在折叠节点里 */
					const hit = entries.filter(function(e) {
						if (e.name.toLowerCase().indexOf(k) >= 0)
							return true;
						return e.domains.some(function(d) {
							return d.toLowerCase().indexOf(k) >= 0;
						});
					});
					dRoot.appendChild(E('p', {}, [
						_('Found') + ' ' + hit.length + ' ' + _('matching entries')
					]));
					dRoot.appendChild(urlTable(hit));
					return;
				}

				const groups = urlByCategory(entries);
				if (!groups.length) {
					dRoot.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
						_('No domain library entries.')
					]));
					return;
				}

				/* 折叠状态与「应用库」那棵树一致：默认收起，标题上的条目数
				 * 说明这一组里有多少个名称，点开才铺表格。几十个类别全展开
				 * 会一次性往 DOM 里塞上千行，手机上翻页都卡。 */
				groups.forEach(function(g) {
					g.rows.sort(function(x, y) {
						return x.name.localeCompare(y.name, 'zh');
					});
					dRoot.appendChild(E('details', {
						'class': 'appdpi-appcat',
						'style': categoryNodeStyle(0)
					}, [
						E('summary', { 'style': CATEGORY_SUMMARY_STYLE }, [
							g.cat + ' ' + _('(') + g.rows.length + ' '
							+ _('entries)')
						]),
						E('div', { 'class': 'cbi-section' }, [
							E('div', { 'class': 'appdpi-node-table',
							           'style': 'margin-left:1.1em' },
							  [ urlTable(g.rows) ])
						])
					]));
				});
			};

			const dSearch = E('input', {
				'type': 'text',
				'class': 'cbi-input-text appdpi-search',
				'placeholder': _('Search by name or domain'),
				/* 行内元素才吃父级 text-align:right，靠右的排法见 appdpi.css */
				'style': 'display: inline-block',
				'input': function(ev) {
					dKeyword = ev.target.value || '';
					dDraw();
				}
			});

			dDraw();

			/* 库版本取状态文档的 meta.url_version（引擎实际加载的那份），
			 * 引擎没跑时退回命令行读到的文件版本 */
			const intro = [
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Domains from the domain library, grouped by name. Several domains under the same name are one entry. Traffic comes from the current snapshot; it shows - until the engine reports data.')
				])
			];
			if (libOff) {
				intro.push(E('p', { 'class': 'cbi-section-descr appdpi-urloff' }, [
					_('The domain library is installed but disabled in Settings, so traffic is not attributed by domain. The entries below are only the library content.')
				]));
			}
			if (libVer) {
				intro.push(E('p', { 'class': 'cbi-section-descr' }, [
					_('Domain library version:') + ' ' + libVer
				]));
			}

			domainView = E('div', { 'class': 'cbi-section appdpi-domain' },
				intro.concat([
					E('div', { 'class': 'appdpi-search-row' }, [ dSearch ]),
					dRoot
				]));
		}

		/* ---- 子标签 ----
		 *
		 * 初始标签可由 ?tab= 指定（?tab=custom 直接进自定义特征），写法与
		 * 连接详情页一致：老浏览器没有 URLSearchParams 时停在应用库即可。
		 * 域名库不存在时 ?tab=domain 同样落回应用库。 */
		const tabs = [ TAB_APPS ];
		if (domainView)
			tabs.push(TAB_DOMAIN);
		tabs.push(TAB_CUSTOM);

		let cur = 'apps';
		(function() {
			try {
				const t = new URLSearchParams(window.location.search || '').get('tab');
				if (t && tabs.some(function(x) { return x[0] === t; }))
					cur = t;
			}
			catch (e) { /* 老浏览器没有 URLSearchParams：停在默认标签 */ }
		})();

		/* 三块内容切换只改 display，不重建：数据都已经在手上，重建会把树、
		 * 搜索关键字和表格分页状态一起丢掉 */
		/* 两行统计小字、搜索框与应用树同一张卡片：它们是一件事（这一库里有
		 * 什么、怎么找），分成三个盒子时中间隔着两条边框看 */
		const libView = E('div', {}, [
			E('div', { 'class': 'cbi-section' }, [
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Applications, categories and groups provided by the signature library. The library ships with the plugin and is not edited here.')
				]),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('There are') + ' ' + total + ' ' + _('applications, of which') + ' ' + withRules
					+ ' ' + _('have matching rules, spread across') + ' ' + treeCats + ' ' + _('categories.')
					+ ' ' + _('Applications with a rule count of - are identified by port, domain, or fingerprint rather than by rules.')
				]),
				/* 搜索框靠右：它不是主内容，只是过滤树的手段 */
				E('div', { 'class': 'appdpi-search-row' }, [ search ]),
				root
			])
		]);
		const customView = E('div', { 'class': 'cbi-section appdpi-custom' }, [ customBox ]);

		/* 切到自定义特征时重读一次清单：用户可能在别的页面里改过用户包，
		 * 缓存里的那份已经不是「现在是什么」。留在应用库/域名库时不重读
		 * ——它们读的是静态文件，页面上没有会变的东西 */
		const views = { apps: libView, custom: customView };
		if (domainView)
			views.domain = domainView;

		const show = function(refresh) {
			Object.keys(views).forEach(function(k) {
				views[k].style.display = (k === cur) ? '' : 'none';
			});
			if (cur === 'custom' && refresh)
				reloadCustom();
		};

		const bar = E('div', { 'class': 'cbi-section appdpi-tabs' },
			tabs.map(function(t) {
				return E('button', {
					'class': 'btn cbi-button' +
						(t[0] === cur ? ' cbi-button-action' : ''),
					'style': 'margin-right:.5em' +
						(t[0] === cur ? '' : '; opacity:.75'),
					'click': function() {
						if (cur === t[0])
							return;
						cur = t[0];
						Array.prototype.forEach.call(bar.children, function(b, k) {
							const on = (tabs[k][0] === cur);
							b.className = 'btn cbi-button' + (on ? ' cbi-button-action' : '');
							b.style.opacity = on ? '1' : '.75';
						});
						show(true);
					}
				}, [ t[1] ]);
			}));

		/* 首次渲染不再 force 读一遍：load() 已经强制读过，再读就是两次命令 */
		show(false);

		return aui.page([
			/* 这一页的样式全靠 appdpi.css：漏掉这行的话，搜索框靠右、
			 * 表格行距、空态居中全部失效，页面看着像没做过样式的一次性页面 */
			aui.styleLink(),
			/* 标题 + 一句「规则库是什么」：这一页以前只有标题，进来的人得
			 * 自己从标签名去猜几种规则来源的关系 */
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Signature Library'), null),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('The signature library holds the rules used to identify applications and domains. It comes from the library shipped with the plugin, which is read-only and updated with the package; custom applications you define yourself are added on top. Both take part in matching.')
				])
			]),
			bar,
			libView,
			domainView || '',
			customView
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
