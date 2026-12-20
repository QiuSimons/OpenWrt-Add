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

const UPD = '/usr/lib/appdpi/update-geoip.sh';

/* 一律用 /bin/sh 包裹脚本，不要直接 exec 脚本文件。
 *
 * rpcd 直接执行带 shebang 的脚本要比显式 sh 慢近 4 秒（实测 update-geoip.sh
 * 的 -s/-l 为 3.8s vs 0.00s），期间 rpcd 的工作线程一直被这个子进程占着，
 * 其它页面的 ubus 调用全部排队——表现是整个 LuCI 切换菜单要等一两秒。
 * ELF 没有这个问题，所以 /usr/bin/appdpi 仍然直呼。 */
function runUpd(args) {
	return fs.exec('/bin/sh', [ UPD ].concat(args));
}

/* 库名 → 文件名。与 update-geoip.sh 的 db_file() 一一对应，
 * 脚本里加库时要同步改这里，否则清单里那行显示不出路径。 */
const DB_FILES = {
	ip2region_v4: 'ip2region_v4.xdb',
	ip2region_v6: 'ip2region_v6.xdb',
	qqwry: 'qqwry.dat',
	zxipv6wry: 'zxipv6wry.db'
};
const DB_DIR = '/etc/appdpi/geoip';

/* 解析 `update-geoip.sh -l` 的输出。
 *
 * 脚本用 **TAB** 分列，不是空格对齐。早先按「两段以上空白」切列，碰上体积栏
 * 里有空格就切错：zxipv6wry 的体积是「约 2.6MB（下载 570KB）」，带一个空格，
 * 按空白切会把这一栏拆成两截，体积列变空、说明列吃掉前半段。宽度对齐本身也
 * 不可靠——printf 的 %-10s 按字符补位，汉字和括号一多就对不上。
 *
 * 老脚本（空格对齐那批）留一条兜底分支，免得升级面板后不升脚本就看不到库。
 *
 * 空行之后是「默认只装 ip2region_v4…」这类说明，不是库；表头也过不了
 * 「小写标识符」这一关。 */
function parseDbList(stdout) {
	const out = [];
	const lines = (stdout || '').split('\n');
	for (let i = 0; i < lines.length; i++) {
		const raw = lines[i];
		if (!raw.trim())
			break;
		const f = raw.split('\t');
		let key, size, desc;
		if (f.length >= 3) {
			key = f[0].trim();
			size = f[1].trim();
			desc = f[2].trim();
		} else {
			const m = /^(\S+)\s{2,}(.+?)\s{2,}(.+)$/.exec(raw);
			if (!m)
				continue;
			key = m[1];
			size = m[2].trim();
			desc = m[3].trim();
		}
		/* 库名是脚本里的小写标识符；表头与说明行都过不了这一关 */
		if (!/^[a-z][a-z0-9_]*$/.test(key))
			continue;
		out.push({ key: key, size: size, desc: desc });
	}
	return out;
}

function load() {
	/* 清单要跑一次脚本、再逐个 stat 库文件。任何一步在个别固件上卡住都
	 * 不该把整个设置页拖死——2.5 秒拿不到就按"没有地理库"渲染 */
	return Promise.race([load_( ), new Promise(function (res) {
		setTimeout(function () { res({ dbs: [] }); }, 2500);
	})]);
}

function load_() {
	return Promise.all([
		L.resolveDefault(uci.load('appdpi'), null),
		L.resolveDefault(runUpd([ '-l' ]), null)
	]).then(function (r) {
		const dbs = parseDbList(r[1] && r[1].stdout);
		/* 逐个查文件在不在：清单只说明有哪些库可下载，
		 * 装没装得看盘上。 */
		return Promise.all(dbs.map(function (d) {
			const file = DB_FILES[d.key] || (d.key + '.xdb');
			d.path = DB_DIR + '/' + file;
			return L.resolveDefault(fs.stat(d.path), null)
				.then(function (st) {
					d.installed = !!st;
					d.bytes = st ? st.size : 0;
					/* 库的新鲜度看文件的 mtime：它等于下载或替换的时刻。
					 * 地理库是按月乃至按季更新的，只看大小看不出新旧。 */
					d.mtime = (st && st.mtime) ? st.mtime : 0;
					return d;
				});
		})).then(function () {
			return { uci: r[0], dbs: dbs };
		});
	});
}

/* fs.stat 给的 mtime 是 epoch 秒；这里只显示日期，时区用浏览器本地的，
 * 与页面上其它时间列的取法一致 */
function fmtDay(sec) {
	const d = new Date(sec * 1000);
	const p = function (n) { return (n < 10 ? '0' : '') + n; };
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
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
	 * ip2region 的 .xdb 最后。这样「启用 qqwry」不会默默排到 ip2region
	 * 后面去，用户不动箭头时就还是以前那个权威次序。 */
	const dbRank = function (path) {
		if (/\.txt$/i.test(path))
			return 0;
		if (/\.xdb$/i.test(path))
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

		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ d.key ]),
			/* 路径的字号与不换行交给样式表；字体跟着正文，不再单独用等宽 */
			E('td', { 'class': 'td appdpi-path' }, [ d.path ]),
			E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, [
				d.installed
					? _('Installed') + (d.bytes
						? '（' + aui.fmtBytes(d.bytes) + '）' : '') +
					  (d.mtime ? ' · ' + fmtDay(d.mtime) : '')
					: _('Not installed')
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
		orderedDbs().forEach(function (d) {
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
