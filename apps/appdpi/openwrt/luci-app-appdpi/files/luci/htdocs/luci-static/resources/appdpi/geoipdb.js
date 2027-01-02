'require baseclass';
'require fs';
'require uci';
'require ui';
'require appdpi.ui as aui';

/*
 * IP 地理库的配置块，供「设置」页调用（load / render）。
 *
 * 引擎的地理库是「文件 + 查询」两件事：库文件由软件包（appdpi-geoip-*）
 * 提供与升级，引擎只负责打开它并在识别时附上位置。页面不再提供下载或
 * 更新，只负责启用哪些库、按什么顺序查。
 *
 * 覆盖表（override）排在库前面：同一个 IP 在覆盖表里命中就不再查库，
 * 用来纠正库里错的归属，或者给内网段起名字。
 *
 * 单独放模块而不是继续做一页：设置项散在好几个页面里，用户找不到也就改不了。
 */

/* 库清单直接内置在模块里，打开设置页不再 fork update-geoip.sh -l。
 * 字段与脚本里的 db_file()/db_size()/db_what() 一一对应，
 * 脚本里加库时要同步改这里。 */
const BUILTIN_DBS = [
	{ key: 'ip2region_v4', size: '约 11MB',
	  desc: '全球 IPv4，中英混合，Apache-2.0' },
	{ key: 'ip2region_v6', size: '约 37MB',
	  desc: '全球 IPv6，中英混合，Apache-2.0' },
	{ key: 'ip2region_lite', size: '约 2.7MB',
	  desc: '全球 IPv4+IPv6 精简版（国内省+运营商，海外国家），Apache-2.0' },
	{ key: 'qqwry', size: '约 27MB',
	  desc: '国内 IPv4 更细，GBK，免费' },
	{ key: 'zxipv6wry', size: '约 2.6MB',
	  desc: 'ZX IPv6 库，IPv6 归属最细' }
];

/* 库名 → 文件名。与 update-geoip.sh 的 db_file() 一一对应，
 * 脚本里加库时要同步改这里，否则清单里那行显示不出路径。 */
const DB_FILES = {
	ip2region_v4: 'ip2region_v4.xdb',
	ip2region_v6: 'ip2region_v6.xdb',
	ip2region_lite: 'ip2region_lite.aglt',
	qqwry: 'qqwry.dat',
	zxipv6wry: 'zxipv6wry.db'
};
const DB_DIR = '/etc/appdpi/geoip';

function load() {
	/* 所有库文件并发 stat：装没装得看盘上；2.5 秒内没回来就不拖死设置页 */
	const dbs = BUILTIN_DBS.map(function (b) {
		return {
			key: b.key,
			size: b.size,
			desc: b.desc,
			path: DB_DIR + '/' + (DB_FILES[b.key] || (b.key + '.xdb')),
			installed: false,
			bytes: 0
		};
	});

	return Promise.race([
		Promise.all([
			L.resolveDefault(uci.load('appdpi'), null),
			Promise.all(dbs.map(function (d) {
				return L.resolveDefault(fs.stat(d.path), null)
					.then(function (st) {
						d.installed = !!st;
						d.bytes = st ? st.size : 0;
						return d;
					});
			}))
		]).then(function (r) {
			return { uci: r[0], dbs: dbs };
		}),
		new Promise(function (res) {
			setTimeout(function () { res({ dbs: [], uci: null }); }, 2500);
		})
	]);
}

function get(name, dflt) {
	const v = uci.get('appdpi', 'geoip', name);
	return (v === null || v === undefined || v === '')
		? dflt : v;
}

/* 库文件列表：db 允许写多个路径（空格分隔），逐个查在不在。
 *
 * 总开关关掉时直接返回空：uci 把空值写成「选项不存在」，读回来是 null，
 * 会落到 get() 的默认值上，于是全部禁用之后每一行看起来又都是启用的。 */
function dbs() {
	if (get('enabled', '0') !== '1')
		return [];
	const raw = get('db', '/etc/appdpi/geoip/ip2region_v4.xdb');
	return raw.split(/\s+/).filter(function (s) { return s !== ''; });
}

function render(data) {
	const out = [];

	/* 哪些库参与查询由 geoip.db 的路径列表决定：在列表里就是启用。
	 * 引擎本身就是按书写顺序逐个打开这份列表，所以启停一个库不需要
	 * 额外的开关字段，改列表即可。 */
	const pathOn = function (p) {
		return dbs().indexOf(p) >= 0;
	};

	const applyDb = function (paths, msg) {
		const uniq = [];
		paths.forEach(function (p) {
			if (p && uniq.indexOf(p) < 0)
				uniq.push(p);
		});
		uci.set('appdpi', 'geoip', 'db', uniq.join(' '));
		/* 一个库都没启用就把总开关也关掉，免得引擎白开一遍文件 */
		uci.set('appdpi', 'geoip', 'enabled', uniq.length ? '1' : '0');
		return uci.save().then(function () {
			/* 不调 uci.apply()：它内部固定 rollback=true，落盘后要靠 1 秒内的
			 * confirm 保住，confirm 没成功就整体回滚——表现是点了按钮当时
			 * 看着生效，稍后配置又变回原样。直接调 RPC 并明确关闭回滚。 */
			return uci.callApply(30, false);
		}).then(function () {
			/* 同 logexport：apply 不刷新顶栏，补一次查询 */
			return uci.changes().then(function (ch) {
				ui.changes.renderChangeIndicator(ch);
			});
		}).then(function () {
			return fs.exec('/etc/init.d/appdpi', [ 'restart' ]);
		}).then(function () {
			aui.toast(E('p', {}, [ msg ]));
		}).catch(function (e) {
			aui.toast(E('p', {}, [
				_('Failed to save:') + ' ' + (e && e.message ? e.message : e)
			]), 'error');
		});
	};

	/* 新增库的插入位置：按建议级别找第一个比它更靠后的库，插到那里。
	 * 只看扩展名——覆盖表 .txt 最前，纯真/zxinc 的 .dat/.db 次之，
	 * ip2region 的 .xdb/.aglt 最后。这样「启用 qqwry」不会默默排到 ip2region
	 * 后面去，用户不动箭头时就还是以前那个权威次序。 */
	const dbRank = function (path) {
		if (/\.txt$/i.test(path))
			return 0;
		if (/\.(xdb|aglt)$/i.test(path))
			return 2;
		return 1;
	};
	const insertByRank = function (list, path) {
		const r = dbRank(path);
		for (let i = 0; i < list.length; i++) {
			if (dbRank(list[i]) > r) {
				const next = list.slice();
				next.splice(i, 0, path);
				return next;
			}
		}
		return list.concat([ path ]);
	};

	const toggleDb = function (d) {
		const cur = dbs();
		if (pathOn(d.path)) {
			return applyDb(cur.filter(function (x) {
				return x !== d.path;
			}), _('Disabled:') + ' ' + d.key).then(drawRows);
		}
		return applyDb(insertByRank(cur, d.path), _('Enabled:') + ' ' + d.key)
			.then(drawRows);
	};

	/* ---- 地理库清单 ---- */
	/* 每行只有启用/禁用与排序：库文件由软件包提供，页面不碰下载。 */
	/* 上下箭头直接改启用列表的顺序：引擎按这个顺序逐个查，命中即止，
	 * 所以「谁在谁前面」就是权威顺序，不需要额外的优先级字段。 */
	const moveDb = function (p, delta) {
		const list = dbs();
		const i = list.indexOf(p);
		const j = i + delta;
		if (i < 0 || j < 0 || j >= list.length)
			return;
		const next = list.slice();
		next.splice(i, 1);
		next.splice(j, 0, p);
		/* 落盘之后重画一次：只写配置不重画的话，行还停在原处，用户看到的是
		 * 「点了没反应」——顺序其实已经变了，只是没人告诉他。 */
		return applyDb(next, _('Query priority updated: the lists are now queried top to bottom.'))
			.then(drawRows);
	};

	/* 行次序跟着当前查询次序走：启用的库按 db 列表的次序排前面，没启用的按
	 * 清单原次序接在后面。点箭头之后行要真的换位置，否则「改优先级」这件事
	 * 在界面上完全看不出来。 */
	const orderedDbs = function () {
		const list = dbs();
		const on = [];
		const off = [];
		(data.dbs || []).forEach(function (d) {
			(list.indexOf(d.path) >= 0 ? on : off).push(d);
		});
		on.sort(function (a, b) {
			return list.indexOf(a.path) - list.indexOf(b.path);
		});
		return on.concat(off);
	};

	const dbRow = function (d) {
		const on = pathOn(d.path);
		const list = dbs();
		const pos = list.indexOf(d.path);
		/* 没启用的库不参与查询，也就没有优先级可言，留一个空位对齐 */
		const priCell = !on ? E('td', { 'class': 'td' }, [ '-' ]) : E('td',
			{ 'class': 'td', 'style': 'white-space:nowrap' }, [
			E('button', {
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': pos <= 0 ? '' : null,
				'title': _('Query first (higher priority)'),
				'click': function (ev) {
					ev.preventDefault();
					return moveDb(d.path, -1);
				}
			}, [ '▲' ]),
			' ',
			E('button', {
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': pos < 0 || pos >= list.length - 1 ? '' : null,
				'title': _('Query later (lower priority)'),
				'click': function (ev) {
					ev.preventDefault();
					return moveDb(d.path, 1);
				}
			}, [ '▼' ])
		]);

		const status = d.installed
			? _('Installed') + (d.bytes
				? '（' + aui.fmtBytes(d.bytes) + '）' : '')
			: _('Not installed');

		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ d.key ]),
			/* 路径的字号与不换行交给样式表；字体跟着正文，不再单独用等宽 */
			E('td', { 'class': 'td appdpi-path' }, [ d.path ]),
			E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, [
				status
			]),
			E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, [ d.size ]),
			E('td', { 'class': 'td' }, [ d.desc ]),
			priCell,
			E('td', { 'class': 'td',
				'style': 'white-space:nowrap; text-align:right' },
				/* 库文件随软件包升级，页面不再给下载/更新入口；盘上还没有
				 * 这个库说明对应软件包没装，由包管理器负责 */
				[ d.installed
					? E('button', {
						'class': 'btn cbi-button cbi-button-' +
							(on ? 'reset' : 'apply'),
						'click': function (ev) {
							ev.preventDefault();
							return toggleDb(d);
						}
					}, [ on ? _('Disable') : _('Enable') ])
					: '-' ])
		]);
	};

	/* 数据行单独放 tbody：重画时整段换掉，表头那一行不动。LuCI 的表格是用
	 * tr/th 拼的，没有真正的 thead，所以表头直接挂在 table 下。 */
	const tbody = E('tbody', {}, []);
	const drawRows = function () {
		/* replaceChildren 是标准 DOM；测试桩只有 children 数组 */
		if (typeof tbody.replaceChildren === 'function')
			tbody.replaceChildren();
		else
			while (tbody.children && tbody.children.length)
				tbody.removeChild(tbody.children[0]);
		const list = orderedDbs();
		/* 一个库文件都没有时，表格里每行都只能显示「未安装」，
		 * 保留表头并给一行说明，比十来行重复的提示更好读。 */
		const hasInstalled = list.some(function (d) { return d.installed; });
		if (!hasInstalled) {
			tbody.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', {
					'class': 'td',
					'colspan': '7',
					'style': 'text-align:center; padding:1.2em 0; opacity:.75'
				}, [ _('No IP geolocation database installed yet.') ])
			]));
			return;
		}
		list.forEach(function (d) {
			tbody.appendChild(dbRow(d));
		});
	};

	/* 路径列不折行：折过之后 「qqwry.d / at」那种断法比横向滚动更难读。
	 * 滚动宽度交给样式表里的 .appdpi-scroll-x：表头的吸顶补偿必须和容器写在
	 * 一起（容器本身就是最近的可滚动祖先），内联在这里会被主题样式改不回来。 */
	const dbTable = E('div', { 'class': 'appdpi-scroll-x' }, [ E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('Name') ]),
			E('th', { 'class': 'th' }, [ _('File Path') ]),
			E('th', { 'class': 'th' }, [ _('Status') ]),
			E('th', { 'class': 'th' }, [ _('Size') ]),
			E('th', { 'class': 'th' }, [ _('Description') ]),
			E('th', { 'class': 'th' }, [ _('Priority') ]),
			E('th', { 'class': 'th' }, [ _('Actions') ])
		]),
		tbody
	]) ]);

	drawRows();

	/* ---- 自动更新 + 地址查询：合成一行放在表格上方 ---- */
	const qIp = E('input', {
		'type': 'text', 'class': 'cbi-input-text', 'style': 'width:14em',
		'placeholder': '8.8.8.8'
	});
	const qOut = E('div', {});

	const doQuery = function (ev) {
		ev.preventDefault();
		const ip = qIp.value.trim();
		while (qOut.firstChild)
			qOut.removeChild(qOut.firstChild);
		if (!ip) {
			qOut.appendChild(E('p', { 'class': 'cbi-section-descr' },
				[ _('Enter an IP address first.') ]));
			return;
		}
		const list = dbs();
		const args = [ 'geoip' ];
		list.forEach(function (p) { args.push('--db', p); });
		args.push('--query', ip);
		return L.resolveDefault(fs.exec('/usr/bin/appdpi', args), null)
			.then(function (res) {
				while (qOut.firstChild)
					qOut.removeChild(qOut.firstChild);
				if (!res || res.code !== 0) {
					qOut.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
						_('Query failed:') + ' ' +
						((res && res.stderr) || _('The command did not return normally'))
					]));
					return;
				}
				qOut.appendChild(E('pre', {
					'style': 'background:rgba(128,128,128,.08); padding:.6em .8em;'
					       + ' border-radius:4px; overflow:auto; font-size:.85em'
				}, [ (res.stdout || '').trim() || _('No results') ]));
			});
	};

	/* 地址查询单独一行放在表格下方：查出来的结果就在它正下方展开，
	 * 不用回头找。自动更新已随软件包化移除，不再占位。 */
	const topRow = E('div', {
		'style': 'display:flex; flex-wrap:wrap; align-items:center;'
		       + ' gap:.5em 2em; margin:.4em 0 .8em'
	}, [
		E('div', { 'style': 'display:flex; align-items:center; gap:.4em' }, [
			_('IP Address'),
			qIp,
			E('button', { 'class': 'btn cbi-button', 'click': doQuery },
			  [ _('Query') ])
		])
	]);

	/* 整块收进一个 cbi-section：设置页里其余分组都是「标题 + 一块」，
	 * 这里散成几个平级块会看不出它们属于同一件事 */
	out.push(E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, [ _('IP Geolocation') ]),
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Peers and connections get a location attached when a database covers their address.'),
			_('Databases are queried in the order below; the first hit wins.')
		]),
		dbTable,
		/* 查询行放在表格下面：查出来的结果就在它正下方展开，不用回头找 */
		topRow,
		qOut
	]));

return out;
}

/* 必须是 baseclass 派生的类：LuCI 的 require 会检查模块返回值能不能构造，
 * 直接返回普通对象会报 "factory yields invalid constructor"。 */
return baseclass.extend({
	load: load,
	render: render
});
