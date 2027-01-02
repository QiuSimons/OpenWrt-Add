'use strict';
'require baseclass';
'require fs';
'require rpc';
'require uci';
'require ui';

/* 面板公共件：数字格式化、表格填充、刷新控制。
 *
 * 六个视图共用这一份。原先每个页面各抄一份 fillTable，数字格式化也各写各的，
 * 改一处要改六遍；刷新间隔更是硬编码在每个文件的常量里，用户想调只能改代码。
 *
 * 刷新状态存浏览器本地：开关与间隔是使用者的偏好，不该写进设备的 UCI——
 * 换台电脑看同一个路由，偏好本来就该各是各的。
 */

const LS_ON = 'appdpi.refresh.on';
const LS_ROWS = 'appdpi.overview.rows';
const LS_MS = 'appdpi.refresh.ms';
const DEFAULT_MS = 5000;
const MIN_MS = 1000;
const MAX_MS = 300000;

/* 静态资源版本号：打包安装时由 openwrt/luci-app-appdpi/Makefile 按
 * $(PKG_VERSION)-$(PKG_RELEASE) 改写。改用"发版即换 URL"而不是每次
 * 加载换时间戳：同一版本内静态文件不变，浏览器可以正常复用缓存。 */
const ASSET_VER = '20270102f';

/* ---------- 快照读取 ---------- */

/* 路径全部来自 UCI：状态快照可被改到别处，配置目录与趋势/流量目录也都能
 * 单独指定。这里不再写死任何路径——写死的话，用户在设置页把目录改走之后，
 * 面板还在读老地方，页面上看着正常、数据永远是旧的。 */
const NS = 'appdpi';
const DEF_STATUS = '/var/run/appdpi/status.json';
const DEF_PERSIST = '/etc/appdpi/state';

/* ---------- 数据通道 ---------- */

/* 状态快照、趋势、日志、应用清单这类"数据面"走 HTTP：fs.read_direct 打
 * /cgi-bin/cgi-download，fs.exec_direct 打 /cgi-bin/cgi-exec，二者都是
 * cgi-io，由 uhttpd 直接流式输出。走 ubus 的 fs.read 受 rpcd 限制
 * （file.read 上限 256 KiB，ubus 单条消息 1 MiB），而状态文档现在已经有
 * 160 KB 出头，再长一点就顶到上限。
 *
 * 配置读写（uci.*）与有副作用的命令仍然走 ubus：它们要的是退出码和事务
 * 语义，HTTP 端点只回 stdout，给不了这两样。
 *
 * 这两个接口是 LuCI 的公开 API，24.10 与 25.x 都提供；万一某个固件把它
 * 裁掉了，退回原来的 fs.read / fs.exec，行为不变，不会因为少一个接口就
 * 整页没有数据。
 */
/* 每个视图注入自己的 fs 模块：生产环境里各视图拿到的本来就是同一个实例，
 * 测试里则能按页替换。没给就用本模块的 fs。 */
function channelOf(opts) {
	return (opts && opts.fs) || fs;
}

/* 2.5 秒：读不到就当没有。这台设备上 rpc 会永久挂起，跟着等整页打不开 */
const DOC_TIMEOUT = 2500;

/* 读一个数据文件。成功 { ok: true, text }，失败 { ok: false, reason }，
 * reason 取 timeout | denied | missing | error——页面要能分清"文件还没
 * 生成"和"面板没权限"，这两种给人的回应不一样。 */
function fetchDoc(path, opts) {
	opts = opts || {};
	const F = channelOf(opts);
	const ms = opts.timeout || DOC_TIMEOUT;
	/* HTTP 端点在个别固件上会被 ACL 拒掉（cgi-io 的执行权限是按会话给的），
	 * 这时退回 ubus 的 fs.read：小文件照样读得到，大文件会撞 256 KiB 上限，
	 * 但"读不到"比"退一步"更糟 */
	const viaUbus = function () { return L.resolveDefault(F.read(path), null); };
	let p;
	if (typeof F.read_direct === 'function')
		p = F.read_direct(path, opts.type || 'text')
			.catch(function () { return viaUbus(); });
	else
		p = viaUbus();
	return Promise.race([
		Promise.resolve(p).then(function (t) {
			if (t == null)
				return { ok: false, reason: 'missing' };
			return { ok: true, text: t };
		}, function (e) {
			const m = String((e && (e.message || e)) || '');
			/* cgi-io 拒绝时是 "Download permission denied"，
			 * rpcd 是 "Access denied"——都不是"文件不存在" */
			return { ok: false, reason: /denied|permission/i.test(m) ? 'denied' : 'error', message: m };
		}),
		new Promise(function (r) {
			setTimeout(function () { r({ ok: false, reason: 'timeout' }); }, ms);
		})
	]);
}

/* 只要文本的写法：失败一律 null，调用方按"没有这份数据"处理 */
function readText(path, opts) {
	return fetchDoc(path, opts).then(function (r) { return r.ok ? r.text : null; });
}

/* 跑一条只读命令，返回 stdout 文本；失败或超时给 null。
 * 只用于不产生副作用、也不需要退出码的命令（series、policy list、
 * storage check…）：有副作用的命令仍然用 fs.exec，那要的是退出码。 */
function execText(argv, opts) {
	opts = opts || {};
	const F = channelOf(opts);
	const ms = opts.timeout || 4000;
	const bin = argv[0], args = argv.slice(1);
	const viaUbus = function () {
		return L.resolveDefault(F.exec(bin, args), null).then(function (r) {
			return r && r.code === 0 ? r.stdout : null;
		});
	};
	let p;
	if (typeof F.exec_direct === 'function')
		/* 同 fetchDoc：cgi-exec 被拒时退回 ubus。读命令的输出通常很小，
		 * 走 ubus 一样能拿到；有副作用的命令本来就不走这条路 */
		p = F.exec_direct(bin, args, 'text').catch(function () { return viaUbus(); });
	else
		p = viaUbus();
	return Promise.race([
		Promise.resolve(p).then(function (t) { return t == null ? null : String(t); },
		                       function () { return null; }),
		new Promise(function (r) { setTimeout(function () { r(null); }, ms); })
	]);
}

/* 只读命令 + JSON。解析失败同样是 null */
function execJson(argv, opts) {
	return execText(argv, opts).then(function (t) {
		if (t == null)
			return null;
		try {
			return JSON.parse(t.trim() || 'null');
		} catch (e) {
			return null;
		}
	});
}

/* 目录/文件是否存在。stat 走 ubus（消息只有几十字节），但同样加超时：
 * 它挂住一样会把整页拖死 */
function exists(path, opts) {
	opts = opts || {};
	const F = channelOf(opts);
	const ms = opts.timeout || DOC_TIMEOUT;
	/* assumeOnTimeout：stat 走 ubus，个别固件上会挂住。这种时候"探不出来"
	 * 不等于"不存在"——当成存在继续往下走，让真正取数据的那一步去报错，
	 * 否则页面会在一个健康的环境里说"没有这个目录" */
	return Promise.race([
		L.resolveDefault(F.stat(path), null).then(function (s) { return s || null; },
		                                            function () { return null; }),
		new Promise(function (r) {
			setTimeout(function () { r(opts.assumeOnTimeout ? { assumed: true } : null); }, ms);
		})
	]);
}

let pathCache = null;

function dirOf(path) {
	const i = String(path || '').lastIndexOf('/');
	return i > 0 ? String(path).slice(0, i) : '/';
}

/* 返回 { dir, status, devices, ips, persist, series, traffic, log }。
 * series/traffic 留空时回落到配置目录下的同名子目录，与引擎的
 * --series-dir/--traffic-dir 默认值一致。 */
function paths() {
	if (pathCache)
		return Promise.resolve(pathCache);

	const read = function () {
		const get = function (sect, name, dflt) {
			const v = uci.get(NS, sect, name);
			return (v === null || v === undefined || v === '') ? dflt : v;
		};
		const out = get('main', 'output', DEF_STATUS);
		const dir = dirOf(out);
		const persist = get('persist', 'dir', DEF_PERSIST);
		return {
			dir: dir,
			status: dir + '/status.json',
			devices: dir + '/devices.json',
			ips: dir + '/ips.json',
			persist: persist,
			series: get('persist', 'series_dir', persist + '/series'),
			traffic: get('persist', 'traffic_dir', persist + '/traffic'),
			log: get('log', 'dir', '')
		};
	};

	/* uci.load 是特权 RPC。某些固件的 ACL 没放开 uci.state（LuCI 较新、
	 * ACL 较旧时就是这样），这个调用会一直挂着不 resolve——整页就停在
	 * 「正在载入视图」。路径解析等不起它：先用手上能拿到的值（未加载时
	 * 就是默认值）渲染，RPC 回来之后再把缓存换成真值。 */
	return Promise.race([
		L.resolveDefault(uci.load(NS), null).then(function () {
			pathCache = read();
			return pathCache;
		}),
		new Promise(function (res) {
			setTimeout(function () { res(read()); }, 1500);
		})
	]).then(function (p) {
		pathCache = p;
		/* 超时先给了默认值的话，等 RPC 落地再刷新一次缓存 */
		L.resolveDefault(uci.load(NS), null).then(function () {
			const fresh = read();
			if (fresh.persist !== pathCache.persist ||
			    fresh.series !== pathCache.series ||
			    fresh.traffic !== pathCache.traffic ||
			    fresh.status !== pathCache.status)
				pathCache = fresh;
		});
		return p;
	});
}

/* ---------- 设备自定义备注名 ---------- */

/* 备注名存在 UCI 的 alias 段：option key 是绑定的 MAC 或 IP（小写），
 * option name 是显示名。页面里只保留一份内存映射，loadUci 后同步一次、
 * 编辑后立即改缓存，不必为了一个名字重跑整页的 RPC。 */
const _aliases = {};

/* LuCI 的 uci 模块只封装了 save()/apply()，没有单独的 commit。这里只提交
 * appdpi 一个配置文件，绝不能走 apply：apply 会触发各服务的 reload 触发器，
 * 改个备注名把采集进程重启、统计清零，代价完全不成比例。 */
const callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ],
	expect: { }
});

function aliasKey(v) {
	return String(v == null ? '' : v).trim().toLowerCase();
}

function aliasText(v) {
	return String(v == null ? '' : v).trim();
}

/* 把 uci.sections('appdpi', 'alias') 同步进内存表。先清空再填，删掉的
 * 备注名不会因为旧缓存还在而继续显示。 */
function syncAliases() {
	Object.keys(_aliases).forEach(function (k) { delete _aliases[k]; });
	let secs = [];
	try {
		secs = uci.sections(NS, 'alias') || [];
	}
	catch (e) {
		secs = [];
	}
	secs.forEach(function (s) {
		if (!s)
			return;
		const key = aliasKey(s.key);
		const name = aliasText(s.name);
		if (key && name)
			_aliases[key] = name;
	});
}

/* 备注名优先按 MAC 找，MAC 不在（或没有 MAC）时再用 IP 兜底。key 与
 * 写入时一致都取小写，MAC 大小写不同也能命中同一条。 */
function getAlias(mac, ip) {
	const mk = aliasKey(mac);
	if (mk && _aliases[mk])
		return _aliases[mk];
	const ik = aliasKey(ip);
	if (ik && _aliases[ik])
		return _aliases[ik];
	return '';
}

function setAliasCache(key, name) {
	const k = aliasKey(key);
	if (!k)
		return;
	const n = aliasText(name);
	if (n)
		_aliases[k] = n;
	else
		delete _aliases[k];
}

/* 保存备注名：name 非空时更新已有 alias 段或新建一个，留空则删除匹配的
 * 段；只 save + commit 当前配置文件，不重启引擎。search 到的段按 key 严格
 * 比较（trim + 小写），同一 key 若有多条历史残留也一并收敛。 */
function saveAlias(key, name) {
	const k = aliasKey(key);
	const n = aliasText(name);
	if (!k)
		return Promise.reject(new Error('missing alias key'));

	return uci.load(NS).then(function () {
		const hits = (uci.sections(NS, 'alias') || []).filter(function (s) {
			return s && aliasKey(s.key) === k;
		});
		if (n) {
			if (hits.length) {
				hits.forEach(function (s) {
					uci.set(NS, s['.name'], 'key', k);
					uci.set(NS, s['.name'], 'name', n);
				});
			}
			else {
				const sid = uci.add(NS, 'alias');
				uci.set(NS, sid, 'key', k);
				uci.set(NS, sid, 'name', n);
			}
		}
		else {
			hits.forEach(function (s) { uci.remove(NS, s['.name']); });
		}
		return uci.save();
	}).then(function () {
		return callUciCommit(NS);
	}).then(function () {
		setAliasCache(k, n);
		return true;
	});
}

/* 读 UCI，但最多等 1.5 秒。
 *
 * 正常情况下 uci.load 几十毫秒就回来了；可在 ACL 与 LuCI 版本不匹配的固件
 * 上它会一直挂着（uci 的 state 方法被 ACL 拒掉，客户端还在等），整页就停在
 * 「正在载入视图」。超时后按"读不到配置"继续走：页面用默认值渲染出来，
 * 至少能看到哪里不对，而不是一片空白。 */
function loadUci() {
	const loaded = L.resolveDefault(uci.load(NS), null).then(function (r) {
		if (r != null)
			syncAliases();
		return r;
	});
	return Promise.race([
		loaded,
		new Promise(function (res) { setTimeout(res, 1500); })
	]);
}

/* 改完设置页之后路径就变了，下一片页面要重新读 */
function invalidatePaths() {
	pathCache = null;
}

/* 读一份快照，最多等 2.5 秒。
 *
 * 快照是路过的数据：读不到就当没有，页面照常渲染并显示「服务未运行」。
 * 但 LuCI 的 rpc 在个别固件上会一直挂着不 resolve（本仓库实测过一台：
 * 原生页面也停在「正在载入视图」），跟着等下去的结果是整页打不开——连
 * "哪一项没数据"都看不到。超时返回 null 是这里最合理的结果。 */
function readDoc(io, path) {
	const F = io || fs;
	/* 快照走 HTTP（cgi-io）：devices.json 与状态文档合起来会顶到 rpcd
	 * file.read 的 262144 字节上限，而 cgi-download 没有这个限制 */
	const p = (typeof F.read_direct === 'function')
		? F.read_direct(path, 'text')
		: L.resolveDefault(F.read(path), null);
	return Promise.race([
		Promise.resolve(p).catch(function () { return null; }),
		new Promise(function (res) { setTimeout(function () { res(null); }, 2500); })
	]);
}

/* 一次读齐整份快照。
 *
 * 状态文档改由 `appdpi snapshot` 按需从引擎内存（经 ctl.sock）生成：面板
 * 不再读 status.json / devices.json / ips.json 三个文件，也不会读到跨一次
 * 报告的半套数据。默认路径由引擎自己决定，只有 UCI 把输出改到别处时才
 * 显式把 --output 传过去。
 *
 * 失败（命令报错、超时、解析不出对象、服务未运行导致引擎回空对象）一律
 * 返回 null，调用方按「没有数据」处理。 */
function loadSnapshot(fsmod) {
	/* 读哪一份文件系统由调用方给：视图各自注入 fs（测试里是桩），ui.js 里
	 * 的模块级 fs 在测试环境里读不到任何东西。生产环境两者是同一个模块。 */
	const io = fsmod || fs;
	return paths().then(function (p) {
		const argv = [ '/usr/bin/appdpi', 'snapshot' ];
		if (p.status !== DEF_STATUS)
			argv.push('--output', p.status);
		return execJson(argv, { fs: io });
	}).then(function (doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc) ||
		    !Object.keys(doc).length)
			return null;
		if (!Array.isArray(doc.devices))
			doc.devices = [];
		if (!Array.isArray(doc.ips))
			doc.ips = [];
		return doc;
	});
}

/* 只取 meta 段，给只关心引擎状态（lite/规则库/域名库版本等）的页面用。
 * 返回已解析的 `{ meta: ... }` 对象；失败或空对象返回 null。 */
function loadMeta(fsmod) {
	const io = fsmod || fs;
	return paths().then(function (p) {
		const argv = [ '/usr/bin/appdpi', 'snapshot', '--section', 'meta' ];
		if (p.status !== DEF_STATUS)
			argv.push('--output', p.status);
		return execJson(argv, { fs: io });
	}).then(function (doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc) ||
		    !Object.keys(doc).length)
			return null;
		return doc;
	});
}

/* ---------- 事实集：流量详情弹窗 ---------- */

/* 事实集是最近流关系的运行期镜像，只存在于引擎内存；明细查询统一经
 * ctl.sock 按需获取，不在页面里读取或缓存整份事实快照。 */

/* ---------- 事实查询：关系明细统一按需查询 ---------- */

/* 关系明细只存在于引擎内存，经 ctl.sock 由 appdpi facts query 返回。
 * 命令失败、旧引擎没有子命令或查询服务没开时，严格查询返回 null
 * （与"查到 0 条"的 [] 区分）；调用方据此显示明细不可用，不能把弹窗
 * 卡住或报错，也不再退回任何快照文件。 */
const COLD_FACT_LIMIT = 512;

function buildFactsQueryArgv(filter, statusPath) {
	const argv = [ '/usr/bin/appdpi', 'facts', 'query', '--output', statusPath ];
	filter = filter || {};
	if (filter.app != null && filter.app !== '' && Number(filter.app) > 0)
		argv.push('--app', String(filter.app));
	if (filter.domain)
		argv.push('--domain', String(filter.domain));
	if (filter.peer)
		argv.push('--peer', String(filter.peer));
	if (filter.dev)
		argv.push('--dev', String(filter.dev));
	if (filter.port)
		argv.push('--port', String(filter.port));
	if (filter.proto != null)
		argv.push('--proto', String(filter.proto));
	if (filter.url)
		argv.push('--url', String(filter.url));
	if (filter.region)
		argv.push('--region', String(filter.region));
	if (filter.isp)
		argv.push('--isp', String(filter.isp));
	const limit = Number(filter.limit);
	argv.push('--limit', String(limit > 0 ? limit : COLD_FACT_LIMIT));
	return argv;
}

function parseFactJsonl(text) {
	const rows = [];
	String(text || '').split(/\r?\n/).forEach(function(line) {
		const t = line.trim();
		if (!t)
			return;
		try {
			const o = JSON.parse(t);
			if (!o || typeof o !== 'object' || Array.isArray(o))
				return;
			/* 查询服务只回记录行，元信息行防御性排除 */
			if (o.flow_id == null && o.seq != null)
				return;
			rows.push(o);
		} catch (e) {
			/* 单行损坏不影响其余记录 */
		}
	});
	return rows;
}

function queryFactsStrict(filter) {
	filter = filter || {};
	/* 与 loadSnapshot 同源：状态文件路径从当前 UCI 配置解析，不写死 */
	return paths().then(function(p) {
		return execText(buildFactsQueryArgv(filter, p.status), { timeout: 8000 });
	}).then(function(text) {
		if (text == null)
			return null;
		return parseFactJsonl(text);
	}).catch(function() {
		return null;
	});
}

/* 兼容旧调用方：只要数据、不区分"查询不可用"与"没有命中" */
function queryColdFacts(filter) {
	return queryFactsStrict(filter).then(function(rows) {
		return rows == null ? [] : rows;
	});
}

function factBytes(f) {
	return (Number(f.up) || 0) + (Number(f.down) || 0);
}

function factLimit(doc) {
	const v = Number(doc && doc.meta && doc.meta.detail_max);
	return (v > 0) ? v : 32;
}

/* 弹窗子表最多显示 detail_max 行；一次多取几倍，让按实体聚合后的
 * 每张子表不至于只拿到 detail_max 条原始事实。上限与 appdpi facts
 * query 的 --limit 上限一致。 */
function factQueryLimit(doc) {
	return Math.min(2048, Math.max(factLimit(doc) * 4, 512));
}

function factSort(list) {
	return list.sort(function(a, b) {
		if ((Number(b.last) || 0) !== (Number(a.last) || 0))
			return (Number(b.last) || 0) - (Number(a.last) || 0);
		if ((Number(b.bytes) || 0) !== (Number(a.bytes) || 0))
			return (Number(b.bytes) || 0) - (Number(a.bytes) || 0);
		return String(a.key || '').localeCompare(String(b.key || ''));
	});
}

/* 弹窗的应用聚合键：域名库补判出来的行没有 app_id，只有 url_name；
 * 若只按 app_id 聚合会把所有这类站点混成一行，也无法保持可点击。 */
function factAppKey(f) {
	if (f && f.url_name)
		return 'url:' + f.url_name;
	return 'app:' + String((f && f.app_id) || 0);
}

/* 事实 → 关系行。keyFn 决定"同一张表里算哪一类实体"；extra 可补 loc/cc 等。
 * flows 是命中的事实条数，bytes 是上下行合计，last 取最大值。 */
function factAgg(rows, keyFn, extra) {
	const map = {};
	(rows || []).forEach(function(f) {
		if (!f)
			return;
		const k = keyFn(f);
		if (k == null || k === '')
			return;
		let e = map[String(k)];
		if (!e) {
			e = map[String(k)] = {
				key: String(k), flows: 0, bytes: 0, up: 0, down: 0,
				last: 0, dev: f.dev || '', peer: f.peer || '',
				domain: f.domain || '', app_id: Number(f.app_id) || 0,
				url_name: f.url_name || '',
				port: Number(f.dport) || 0, loc: '', isp: '', cc: '', cp: '',
				mac: f.mac || ''
			};
		}
		e.flows += 1;
		e.bytes += factBytes(f);
		e.up += Number(f.up) || 0;
		e.down += Number(f.down) || 0;
		e.last = Math.max(e.last, Number(f.last) || 0);
		if (!e.loc && f.loc)
			e.loc = f.loc;
		if (!e.isp && f.isp)
			e.isp = f.isp;
		if (!e.cc && f.cc)
			e.cc = f.cc;
		if (!e.cp && f.cp)
			e.cp = f.cp;
		if ((!e.mac || e.mac === '-') && f.mac)
			e.mac = f.mac;
		if (extra)
			extra(e, f);
	});
	return factSort(Object.keys(map).map(function(k) { return map[k]; }));
}

function factHost(doc, ip) {
	return ip ? (dhcpHostByIp(doc, ip) || '') : '';
}

/* 弹窗设备表的表头与行共用一套列定义：是否带「制造商」列只由 ouiLoaded
 * 决定，表头与数据行同步多一列，排序的下标才跟着对齐。 */
function factDeviceHeaders(doc) {
	const heads = [ _('Device'), _('Hostname') ];
	if (ouiLoaded(doc))
		heads.push(_('Manufacturer'));
	heads.push(_('Total Downstream Traffic'),
	           _('Total Upstream Traffic'), _('Last Activity'));
	return heads;
}

function factDeviceCells(doc, u) {
	/* 弹窗里只有地址（有些行还带 MAC），先反查设备行拿到真实身份，再套
	 * 与列表页完全一致的「备注名 > 主机名」优先级；查不到设备行时仍按
	 * MAC/IP 直接查备注名，再退回原来的主机名解析。 */
	const d = findDevice(doc, u.dev, u.mac);
	const alias = (d ? devAlias(d) : '') || getAlias(u.mac, u.dev);
	const raw = (d ? devRawHost(d) : '') || factHost(doc, u.dev);
	const host = alias || raw;
	const attrs = { 'class': 'appdpi-ellipsis' };
	if (alias && raw && alias !== raw)
		attrs.title = _('Original hostname') + '：' + raw;
	const row = [
		deviceLink(u.dev),
		E('span', attrs, [ host || '-' ])
	];
	if (ouiLoaded(doc))
		row.push(mfgNode(findDevice(doc, u.dev, u.mac)));
	row.push(
		num(fmtBytes(u.down), Number(u.down) || 0),
		num(fmtBytes(u.up), Number(u.up) || 0),
		num(fmtAgo(u.last), Number(u.last) || 0)
	);
	return row;
}

/* CSV 字段转义：一律加双引号，内部双引号翻倍，逗号与换行就不会截断列。
 * 表头也走同一套，避免标题里带逗号时列数对不上。 */
function csvCell(v) {
	return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
}

/* 浏览器里生成 CSV 并触发下载。文件头加 UTF-8 BOM，否则 Excel 会把
 * 中文按本地编码打开，显示成乱码。非浏览器环境（离线测试）直接跳过。 */
function csvDownload(filename, rows) {
	if (typeof document === 'undefined' || !document ||
	    typeof Blob === 'undefined' || typeof URL === 'undefined' ||
	    typeof URL.createObjectURL !== 'function')
		return;
	const text = '\uFEFF' + rows.map(function(r) {
		return r.map(csvCell).join(',');
	}).join('\r\n') + '\r\n';
	const blob = new Blob([ text ], { type: 'text/csv;charset=utf-8' });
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
	setTimeout(function () {
		if (typeof URL.revokeObjectURL === 'function')
			URL.revokeObjectURL(url);
	}, 0);
}

/* 导出文件名保留弹窗标题便于区分，只去掉文件系统不接受或 URL 敏感的字符。 */
function csvFilename(label) {
	const base = String(label || 'table')
		.replace(/[\\/:*?"<>|]+/g, '_')
		.replace(/\s+/g, '_');
	return 'appdpi-' + base + '.csv';
}

function factTable(doc, label, headers, list, cells, limit) {
	const total = list.length;
	const shown = list.slice(0, limit);
	/* 每个单元格必须自己变成 <td>，直接把字符串数组塞进 <tr> 会让浏览器
	 * 把整行文字挤进第一列。已经由 num() 等做成 <td> 的单元格原样保留：
	 * 再包一层会丢掉 dataset.sort 与 appdpi-num 类，排序又退回按显示文本比较。 */
	const rows = shown.map(function(row) {
		return (cells(row) || []).map(function(c) {
			if (c && c.nodeName === 'TD')
				return c;
			return E('td', { 'class': 'td' }, [ c ]);
		});
	});
	/* 没有数据时保持原来的说明行：搜索与导出都没有对象，不挂工具栏。 */
	if (!rows.length) {
		return [ E('h4', {}, [ label ]), E('p', {}, [ _('No data') ]) ];
	}

	/* miniTable 那层包装拆开写：过滤与导出的按钮要能拿到实时表格与当前
	 * 行集合。表头行必须直接挂在 <table> 下——fillTable 只认这一层的
	 * .table-titles，套进 thead 会被当成普通行整行删掉。 */
	const table = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' },
			headers.map(function (h) { return E('th', { 'class': 'th' }, [ h ]); }))
	]);
	let visible = rows;
	const redraw = function() {
		fillTable(table, visible, E('em', {}, [ _('No data') ]));
	};
	redraw();

	/* 总下行 / 总上行 / 最后活动时间这三列是纯数值，筛选这些列既没有
	 * 意义也容易误命中（流量和时间的数字只是碰巧包含关键词）。按表头
	 * 建排除集合，只对剩下的标识列做匹配。 */
	const skipHeads = {};
	[ _('Total Downstream Traffic'), _('Total Upstream Traffic'),
	  _('Last Activity') ].forEach(function(h) {
		skipHeads[String(h)] = true;
	});
	const searchCols = [];
	headers.forEach(function(h, i) {
		if (!skipHeads[String(h)])
			searchCols.push(i);
	});

	/* 输入即过滤：对可筛选列的纯文本做大小写不敏感的子串匹配。
	 * 过滤后的行仍然交给 fillTable，排序与分页沿用原有实现；排序重画
	 * 用的是传入的 visible，因此不会把过滤结果冲掉。 */
	const filterIn = E('input', {
		'type': 'search',
		'class': 'cbi-input-text appdpi-fact-filter',
		'placeholder': _('Filter...'),
		'input': function() {
			const q = String(filterIn.value || '').trim().toLowerCase();
			visible = q ? rows.filter(function(r) {
				return searchCols.some(function(i) {
					const td = r[i];
					return String((td && td.textContent) || '')
						.toLowerCase().indexOf(q) >= 0;
				});
			}) : rows;
			/* 过滤后回到第一页：停在旧页码时结果可能落在页外，看起来像
			 * 过滤没生效。页码按表头文字记，与 fillTable 同一套。 */
			PAGE_STATE[tableKey(table)] = 1;
			redraw();
		}
	});
	const toolbar = E('div', {
		'class': 'right appdpi-fact-toolbar'
	}, [
		filterIn,
		E('button', {
			'class': 'btn appdpi-fact-csv',
			'click': function() {
				/* 导出当前过滤结果，按表头当前排序状态排列且跨分页取全量，
				 * 与用户看到的表格（只是分成多页）保持一致。 */
				const ordered = applySort(table, visible);
				const data = [ headers.map(function(h) { return String(h == null ? '' : h); }) ]
					.concat(ordered.map(function(r) {
						return r.map(function(td) { return String(td.textContent || ''); });
					}));
				csvDownload(csvFilename(label), data);
			}
		}, [ _('Export CSV') ])
	]);
	const out = [
		E('div', { 'class': 'appdpi-fact-head' }, [
			E('h4', {}, [ label ]),
			toolbar
		])
	];
	if (total > shown.length) {
		out.push(E('p', { 'class': 'cbi-section-descr' }, [
			_('Showing the newest') + ' ' + String(shown.length) + ' / ' + String(total) + ' ' + _('rows')
		]));
	}
	out.push(scrollX(table));
	return out;
}

function factSummary(rows) {
	let total = 0, down = 0, up = 0, last = 0;
	(rows || []).forEach(function(f) {
		total += factBytes(f);
		down += Number(f.down) || 0;
		up += Number(f.up) || 0;
		last = Math.max(last, Number(f.last) || 0);
	});
	return _('Flows') + ': ' + String((rows || []).length) + ' · ' +
		_('Downstream') + ' ' + fmtBytes(down) + ' · ' +
		_('Upstream Traffic') + ' ' + fmtBytes(up) + ' · ' +
		_('Last Activity') + ' ' + fmtAgo(last);
}

function factCloseRow() {
	return E('div', { 'class': 'right' }, [
		E('button', { 'class': 'btn', 'click': function() { ui.hideModal(); } }, [ _('Close') ])
	]);
}

function factModalOpen(title, blocks) {
	const dlg = ui.showModal(title, (blocks || []).concat([ factCloseRow() ]),
		'appdpi-modal');
	return { dlg: dlg || null, title: title };
}

/* 原地替换弹窗内容区：保留同一个对话框，只重画正文与关闭按钮。
 * 拿不到 LuCI 返回的对话框节点时退回 showModal（它本来也复用同一个
 * 弹窗），避免在测试桩或精简实现上直接报错。 */
function factModalReplace(handle, title, blocks) {
	const kids = (blocks || []).concat([ factCloseRow() ]);
	const dlg = handle && handle.dlg;
	if (dlg && 'firstChild' in dlg &&
	    typeof dlg.removeChild === 'function' &&
	    typeof dlg.appendChild === 'function') {
		while (dlg.firstChild)
			dlg.removeChild(dlg.firstChild);
		dlg.appendChild(E('h4', {}, [ title ]));
		kids.forEach(function(k) { dlg.appendChild(k); });
		handle.title = title;
		return handle;
	}
	const next = ui.showModal(title, kids, 'appdpi-modal');
	return { dlg: next || null, title: title };
}

function factLoadingBlock() {
	return E('p', { 'class': 'cbi-section-descr' }, [
		_('Querying historical records...')
	]);
}

/* 冷查询拿到的事实补进临时文档，交给同一套 factTable 渲染：主机名、
 * 厂商与排序都沿用快照里的设备信息和现有实现，不另写一份。 */
function factColdDoc(doc, rows) {
	const cold = Object.assign({}, doc || {});
	cold.traffic_facts = rows || [];
	return cold;
}

/* 弹窗事实加载：一律向引擎查完整事实集。严格查询返回 null 才代表
 * 不可用，空数组是正常的"没有命中"；不可用时直接返回 unavailable，
 * 不退回任何快照文件。 */
function loadModalFacts(doc, filter, matchFn) {
	filter = filter || {};
	matchFn = matchFn || function() { return true; };
	return queryFactsStrict(filter).then(function(rows) {
		if (rows == null)
			return { unavailable: true };
		const list = rows.filter(matchFn);
		return { rows: rows, list: list, doc: factColdDoc(doc, rows) };
	});
}

function factAppBlocks(doc, list) {
	const limit = factLimit(doc);
	const devs = factAgg(list, function(f) { return f.mac || f.dev; });
	const domains = factAgg(list, function(f) { return f.domain; });
	const peers = factAgg(list, function(f) { return f.peer; });
	const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
	const showGeo = geoLoaded(doc);
	blocks.push.apply(blocks, factTable(doc, _('Devices in use'),
		factDeviceHeaders(doc),
		devs, function(u) { return factDeviceCells(doc, u); }, limit));
	blocks.push.apply(blocks, factTable(doc, _('Domains'),
		[ _('Domain'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
		domains, function(x) {
			return [ domainCell(doc, x.domain), num(fmtBytes(x.down), Number(x.down) || 0), num(fmtBytes(x.up), Number(x.up) || 0), num(fmtAgo(x.last), Number(x.last) || 0) ];
		}, limit));
	blocks.push.apply(blocks, factTable(doc, _('Peers'),
		[ _('Peer') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
		peers, function(p) {
			const row = [ peerCell(doc, p.peer) ];
			if (showGeo)
				row.push(p.loc || '-');
			row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
			return row;
		}, limit));
	return blocks;
}

/* traffic_dev_apps 只有累计口径：应用/域名/对端明细过期后，退而给出
 * 用过该应用的设备列表。字段映射到 factDeviceCells 的通用行形状，
 * 主机名、厂商列与其它弹窗保持一致。 */
function factDevAppRows(doc, appId, filter) {
	return (doc && Array.isArray(doc.traffic_dev_apps) ? doc.traffic_dev_apps : [])
		.filter(function(a) {
			if (!a || Number(a.app_id) !== Number(appId))
				return false;
			return !filter || filter(a);
		}).map(function(a) {
			return {
				dev: a.dev,
				mac: a.mac,
				down: Number(a.in_bytes != null ? a.in_bytes : a.down) || 0,
				up: Number(a.out_bytes != null ? a.out_bytes : a.up) || 0,
				last: Number(a.last) || 0
			};
		});
}

function factDeviceAppBlocks(doc, rows) {
	if (!rows.length)
		return [];
	const blocks = [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Detailed peer/domain records have expired; showing cumulative device summary.')
		])
	];
	blocks.push.apply(blocks, factTable(doc, _('Devices that used this application'),
		factDeviceHeaders(doc),
		rows, function(u) { return factDeviceCells(doc, u); }, factLimit(doc)));
	return blocks;
}

function factClose() {
	ui.hideModal();
}

function factUnavailableBlocks() {
	return [
		E('p', {}, [ _('The detail snapshot is unavailable. Refresh the page.') ])
	];
}

function factUnavailable() {
	factModalOpen(_('Traffic details'), factUnavailableBlocks());
}

/* 流量详情与各页共用的弹窗：明细一律来自事实集。 */
function trafficAppDetailModal(doc, appId, urlName, opts) {
	doc = doc || {};
	opts = opts || {};
	const names = buildAppNames(doc);
	/* appId 与 urlName 同时给出时取并集：应用行合并了同名域名库
	 * 条目，弹窗也必须覆盖两边，不能在总表有值、弹窗只剩一半。 */
	const extraMatch = (typeof opts.filter === 'function') ? opts.filter : null;
	const match = function(f) {
		const appHit = appId && (Number(f.app_id) || 0) === Number(appId);
		const urlHit = urlName && f.url_name === urlName;
		return (appHit || urlHit || (!urlName && !appId && !Number(f.app_id))) &&
		       (!extraMatch || extraMatch(f));
	};
	const title = urlName ? urlName
		: (((opts.url && opts.url.name) || appLabel(names, appId)) ||
		   _('Unknown'));
	const limit = factQueryLimit(doc);
	const modal = factModalOpen(title, [ factLoadingBlock() ]);
	const apply = function(res) {
		if (res.unavailable) {
			factModalReplace(modal, title, factUnavailableBlocks());
			return;
		}
		if (res.list.length) {
			factModalReplace(modal, title, factAppBlocks(res.doc, res.list));
			return;
		}
		/* 完整事实集里也没有逐条明细：设备累计表仍在 status 中，
		 * 给出还能回答的汇总，并说明这不是逐条历史。 */
		const devs = appId > 0 ? factDevAppRows(doc, appId, extraMatch) : [];
		if (devs.length) {
			factModalReplace(modal, title,
				factDeviceAppBlocks(res.doc, devs));
			return;
		}
		factModalReplace(modal, title, [
			E('p', {}, [ _('No data for this application in the current snapshot.') ])
		]);
	};

	/* 应用行可能同时按 app_id 与 url_name 命中两边；并行向引擎各查一次，
	 * 按 flow_id 去重合并，避免两条查询返回同一批记录时重复统计。 */
	if (appId && urlName) {
		return Promise.all([
			queryFactsStrict({ app: appId, limit: limit }),
			queryFactsStrict({ url: urlName, limit: limit })
		]).then(function(parts) {
			if (parts[0] == null && parts[1] == null)
				return { unavailable: true };
			const seen = {};
			const rows = [];
			parts.forEach(function(part) {
				(part || []).forEach(function(f) {
					if (!f)
						return;
					if (f.flow_id != null) {
						const key = String(f.flow_id);
						if (seen[key])
							return;
						seen[key] = true;
					}
					rows.push(f);
				});
			});
			return { rows: rows,
			         list: rows.filter(match),
			         doc: factColdDoc(doc, rows) };
		}).then(apply);
	}

	const filter = { limit: limit };
	if (appId)
		filter.app = appId;
	else if (urlName)
		filter.url = urlName;
	return loadModalFacts(doc, filter, match).then(apply);
}

function trafficUrlDetailModal(doc, name) {
	return trafficAppDetailModal(doc, 0, name);
}

function factDomainBlocks(doc, list) {
	const limit = factLimit(doc);
	const devs = factAgg(list, function(f) { return f.mac || f.dev; });
	const peers = factAgg(list, function(f) { return f.peer; });
	const apps = factAgg(list, factAppKey);
	const names = buildAppNames(doc);
	const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
	const showGeo = geoLoaded(doc);
	blocks.push.apply(blocks, factTable(doc, _('Peers for this domain'),
		[ _('Peer') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
		peers, function(p) {
			const row = [ peerCell(doc, p.peer) ];
			if (showGeo)
				row.push(p.loc || '-');
			row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
			return row;
		}, limit));
	blocks.push.apply(blocks, factTable(doc, _('Devices that used this domain'),
		factDeviceHeaders(doc),
		devs, function(u) { return factDeviceCells(doc, u); }, limit));
	blocks.push.apply(blocks, factTable(doc, _('Applications'),
		[ _('Application'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
		apps, function(a) {
			return [ trafficAppCell(doc, names, a.app_id,
			                        a.url_name || null),
			         num(fmtBytes(a.down), Number(a.down) || 0), num(fmtBytes(a.up), Number(a.up) || 0), num(fmtAgo(a.last), Number(a.last) || 0) ];
		}, limit));
	return blocks;
}

function trafficDomainDetailModal(doc, domain) {
	doc = doc || {};
	const title = _('Domain') + ' ' + domain;
	const modal = factModalOpen(title, [ factLoadingBlock() ]);
	return loadModalFacts(doc, { domain: domain, limit: factQueryLimit(doc) },
		function(f) { return f.domain === domain; })
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, title, factUnavailableBlocks());
				return;
			}
			if (res.list.length) {
				factModalReplace(modal, title,
					factDomainBlocks(res.doc, res.list));
				return;
			}
			factModalReplace(modal, title, [
				E('p', {}, [ _('No data for this domain in the current snapshot.') ])
			]);
		});
}

function factPeerBlocks(doc, list) {
	const limit = factLimit(doc);
	const devs = factAgg(list, function(f) { return f.mac || f.dev; });
	const apps = factAgg(list, factAppKey);
	const doms = factAgg(list, function(f) { return f.domain; });
	const names = buildAppNames(doc);
	const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
	blocks.push.apply(blocks, factTable(doc, _('Devices in use'),
		factDeviceHeaders(doc),
		devs, function(u) { return factDeviceCells(doc, u); }, limit));
	blocks.push.apply(blocks, factTable(doc, _('Applications'),
		[ _('Application'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
		apps, function(a) {
			return [ trafficAppCell(doc, names, a.app_id,
			                        a.url_name || null),
			         num(fmtBytes(a.down), Number(a.down) || 0), num(fmtBytes(a.up), Number(a.up) || 0), num(fmtAgo(a.last), Number(a.last) || 0) ];
		}, limit));
	blocks.push.apply(blocks, factTable(doc, _('Domains'),
		[ _('Domain'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
		doms, function(x) {
			return [ domainCell(doc, x.domain), num(fmtBytes(x.down), Number(x.down) || 0), num(fmtBytes(x.up), Number(x.up) || 0), num(fmtAgo(x.last), Number(x.last) || 0) ];
		}, limit));
	return blocks;
}

function trafficPeerDetailModal(doc, ip) {
	doc = doc || {};
	const title = _('Peer') + ' ' + ip;
	const modal = factModalOpen(title, [ factLoadingBlock() ]);
	return loadModalFacts(doc, { peer: ip, limit: factQueryLimit(doc) },
		function(f) { return f.peer === ip; })
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, title, factUnavailableBlocks());
				return;
			}
			if (res.list.length) {
				factModalReplace(modal, title,
					factPeerBlocks(res.doc, res.list));
				return;
			}
			factModalReplace(modal, title, [
				E('p', {}, [ _('No data for this peer in the current snapshot.') ])
			]);
		});
}

function trafficPortDetailModal(doc, port) {
	doc = doc || {};
	const p = Number(port) || 0;
	const title = _('Port') + ' ' + p;
	const modal = factModalOpen(title, [ factLoadingBlock() ]);
	return loadModalFacts(doc, { port: p, limit: factQueryLimit(doc) },
		function(f) { return (Number(f.dport) || 0) === p; })
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, title, factUnavailableBlocks());
				return;
			}
			if (!res.list.length) {
				factModalReplace(modal, title, [
					E('p', {}, [ _('No data for this port in the current snapshot.') ])
				]);
				return;
			}
			const list = res.list;
			const tableDoc = res.doc;
			const limit = factLimit(tableDoc);
			const showGeo = geoLoaded(doc);
			const apps = factAgg(list, factAppKey);
			const peers = factAgg(list, function(f) { return f.peer; });
			const devs = factAgg(list, function(f) { return f.mac || f.dev; });
			const names = buildAppNames(tableDoc);
			const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
			blocks.push.apply(blocks, factTable(tableDoc, _('Applications'),
				[ _('Application'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
				apps, function(a) {
					return [ trafficAppCell(tableDoc, names, a.app_id,
					                        a.url_name || null),
					         num(fmtBytes(a.down), Number(a.down) || 0), num(fmtBytes(a.up), Number(a.up) || 0), num(fmtAgo(a.last), Number(a.last) || 0) ];
				}, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Peers'),
				[ _('Peer') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
				peers, function(p) {
					const row = [ peerCell(tableDoc, p.peer) ];
					if (showGeo)
						row.push(p.loc || '-');
					row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
					return row;
				}, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Devices in use'),
				factDeviceHeaders(tableDoc),
				devs, function(u) { return factDeviceCells(tableDoc, u); }, limit));
			factModalReplace(modal, title, blocks);
		});
}

/* 协议详情：设备页的协议列点进来；按事实集过滤协议并给同样的三张表。 */
function trafficProtoDetailModal(doc, proto, label) {
	doc = doc || {};
	const p = Number(proto) || 0;
	const title = _('Protocol') + ' ' + (label || String(p));
	const modal = factModalOpen(title, [ factLoadingBlock() ]);
	return loadModalFacts(doc, { proto: proto, limit: factQueryLimit(doc) },
		function(f) { return (Number(f.proto) || 0) === p; })
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, title, factUnavailableBlocks());
				return;
			}
			if (!res.list.length) {
				factModalReplace(modal, title, [
					E('p', {}, [ _('No data for this protocol in the current snapshot.') ])
				]);
				return;
			}
			const list = res.list;
			const tableDoc = res.doc;
			const limit = factLimit(tableDoc);
			const showGeo = geoLoaded(doc);
			const names = buildAppNames(tableDoc);
			const apps = factAgg(list, factAppKey);
			const peers = factAgg(list, function(f) { return f.peer; });
			const devs = factAgg(list, function(f) { return f.mac || f.dev; });
			const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
			blocks.push.apply(blocks, factTable(tableDoc, _('Applications'),
				[ _('Application'), _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ],
				apps, function(a) {
					return [ trafficAppCell(tableDoc, names, a.app_id,
					                        a.url_name || null),
					         num(fmtBytes(a.down), Number(a.down) || 0), num(fmtBytes(a.up), Number(a.up) || 0), num(fmtAgo(a.last), Number(a.last) || 0) ];
				}, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Peers'),
				[ _('Peer') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
				peers, function(p) {
					const row = [ peerCell(tableDoc, p.peer) ];
					if (showGeo)
						row.push(p.loc || '-');
					row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
					return row;
				}, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Devices in use'),
				factDeviceHeaders(tableDoc),
				devs, function(u) { return factDeviceCells(tableDoc, u); }, limit));
			factModalReplace(modal, title, blocks);
		});
}

/* 区域/归属分组：组的统计行仍是累计口径；明细用事实集过滤同样的组键。 */
function factGroupKey(f, kind) {
	if (kind === 'isp')
		return (f.isp && String(f.isp).trim()) || _('Unknown');
	const cc = String(f.cc || '').trim();
	const cp = String(f.cp || '').trim();
	if (cc)
		return (cp && cc.indexOf('IANA') !== 0) ? cc + ' ' + cp : cc;
	const parts = String(f.loc || '').trim()
		.split(/[\s\u2013\u2014|]+/).filter(Boolean);
	if (!parts.length)
		return _('Unknown');
	let key = parts[0];
	if (parts.length > 1 && parts[1].length <= 10)
		key += ' ' + parts[1];
	return key;
}

function trafficGroupDetailModal(doc, label, kind) {
	doc = doc || {};
	const modal = factModalOpen(label, [ factLoadingBlock() ]);
	const filter = kind === 'isp'
		? { isp: label, limit: factQueryLimit(doc) }
		: { region: label, limit: factQueryLimit(doc) };
	return loadModalFacts(doc, filter,
		function(f) { return factGroupKey(f, kind) === label; })
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, label, factUnavailableBlocks());
				return;
			}
			if (!res.list.length) {
				factModalReplace(modal, label, [
					E('p', {}, [ _('No data for this group in the current snapshot.') ])
				]);
				return;
			}
			const list = res.list;
			const tableDoc = res.doc;
			const limit = factLimit(tableDoc);
			const showGeo = geoLoaded(doc);
			const peers = factAgg(list, function(f) { return f.peer; });
			const blocks = [ E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]) ];
			blocks.push.apply(blocks, factTable(tableDoc, _('Peers'),
				[ _('Peer address') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
				peers, function(p) {
					const row = [ peerCell(tableDoc, p.peer) ];
					if (showGeo)
						row.push(p.loc || '-');
					row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
					return row;
				}, limit));
			factModalReplace(modal, label, blocks);
		});
}

function trafficAppCell(doc, names, appId, urlName) {
	const label = urlName ? urlName : appLabel(names, appId);
	if (!label || label === '-')
		return E('span', {}, [ '-' ]);
	return appLinkNode(label, function() {
		if (urlName && appId)
			trafficAppDetailModal(doc, appId, urlName);
		else if (urlName)
			trafficUrlDetailModal(doc, urlName);
		else
			trafficAppDetailModal(doc, appId);
	});
}

function trafficDomainCell(doc, domain) {
	if (!domain || domain === '-')
		return E('span', {}, [ '-' ]);
	return E('a', { 'href': '#', 'click': function(ev) {
		ev.preventDefault();
		trafficDomainDetailModal(doc, domain);
	} }, [ domain ]);
}

function trafficPeerCell(doc, ip) {
	if (!ip || ip === '-')
		return E('span', {}, [ '-' ]);
	return E('a', { 'href': '#', 'click': function(ev) {
		ev.preventDefault();
		trafficPeerDetailModal(doc, ip);
	} }, [ addrEl(ip) ]);
}

function trafficPortCell(doc, port) {
	const p = Number(port) || 0;
	if (!p)
		return E('span', {}, [ '-' ]);
	return E('a', { 'href': '#', 'click': function(ev) {
		ev.preventDefault();
		trafficPortDetailModal(doc, p);
	} }, [ String(p) ]);
}

function trafficGroupCell(doc, label, kind) {
	if (!label || label === '-')
		return E('span', {}, [ '-' ]);
	return E('a', { 'href': '#', 'click': function(ev) {
		ev.preventDefault();
		trafficGroupDetailModal(doc, label, kind);
	} }, [ label ]);
}

/* ---------- 格式化 ---------- */

function fmtBytes(n) {
	n = Number(n) || 0;
	if (n < 1024) return n + ' B';
	const u = [ 'K', 'M', 'G', 'T' ];
	let i = -1;
	do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
	return n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2) + ' ' + u[i] + 'B';
}

function fmtRate(bps) {
	const units = [ 'bps', 'Kbps', 'Mbps', 'Gbps' ];
	let v = Number(bps) || 0;
	let i = 0;
	while (v >= 1000 && i < units.length - 1) {
		v /= 1000;
		i++;
	}
	/* 不换算单位时是原始 bps，可能是均值算出来的长小数，
	 * 直接 String 会印出 30.722222222222222 bps 这种东西 */
	return (i === 0 ? String(Math.round(v)) : v.toFixed(2)) + ' ' + units[i];
}

function fmtDuration(ms) {
	ms = Number(ms) || 0;
	const s = Math.floor(ms / 1000);
	if (s < 60) return s + 's';
	const m = Math.floor(s / 60);
	if (m < 60) return m + 'm ' + (s % 60) + 's';
	const h = Math.floor(m / 60);
	if (h < 24) return h + 'h ' + (m % 60) + 'm';
	return Math.floor(h / 24) + 'd ' + (h % 24) + 'h';
}

/* 引擎写入快照的时间，秒级 Unix 时间戳。快照里带着它，所以不需要去
 * stat 文件——文件系统时间会被读到时的访问改变，快照时间是引擎自报的。 */
function fmtStamp(ts) {
	ts = Number(ts) || 0;
	if (!ts) return '-';
	const d = new Date(ts * 1000);
	const pad = function(v) { return (v < 10 ? '0' : '') + v; };
	return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

/* 同一个格式化，但跨天时带上日期。
 *
 * 快照类页面的"数据时间"永远是几秒前，只写 HH:MM:SS 就够；流量日志页的
 * 时间取的是**最新一条记录**，那是多久以前完全取决于有没有命中——真机上
 * 出现过写着「数据时间 16:26:29」而记录是三天前的，看着像实时。跨天时补
 * `MM-DD`，同一天仍然只写时分秒。 */
function fmtStampDay(ts) {
	ts = Number(ts) || 0;
	if (!ts) return '-';
	const d = new Date(ts * 1000);
	const now = new Date();
	const sameDay = d.getFullYear() === now.getFullYear() &&
		d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
	if (sameDay)
		return fmtStamp(ts);
	const pad = function(v) { return (v < 10 ? '0' : '') + v; };
	return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + fmtStamp(ts);
}

/* ---------- 表格 ---------- */

/* 短内容格子：计数、流量、速率、时长、端口、最近活动。
 *
 * 列多了之后浏览器会把非首列压到最小内容宽度，`11.4 MB` 就在空格处断成
 * 两行——数字断开读起来是错的，一眼分不清是 114 还是 11.4。这类格子统一
 * 走这里，由样式表给 white-space:nowrap（appdpi-num，见 appdpi.css）。
 *
 * 长文本列（域名、地址、设备名、主机名、位置、应用名）不要用它：那些列
 * 本来就该折行，nowrap 会把一个 253 字符的域名顶出屏幕。 */
/* 数值单元格。第二个参数是**排序用的原始值**：
 * 显示的是格式化后的 "1.00 GB"，排序必须按 1073741824 比——
 * 按字符串比会得出 "1.00 GB" < "500 KB" 的错误结果。
 * 不传时退回文本内容（纯数字列如连接数不需要传）。 */
function num(content, sortVal) {
	const td = E('td', { 'class': 'td appdpi-num' }, [ content ]);
	if (sortVal != null)
		td.dataset.sort = String(sortVal);
	return td;
}

/* ---------- 分页 ---------- */

/* 每页条数记在浏览器本地：换一页、刷新一次都还要用同一个值，
 * 不能每次渲染都回到默认的 20。 */
const PAGE_KEY = 'appdpi.pagesize';
const PAGE_CHOICES = [ 20, 50, 100, 200 ];
const PAGE_DEFAULT = 20;

function pageSize() {
	const v = parseInt(storeGet(PAGE_KEY), 10);
	return PAGE_CHOICES.indexOf(v) >= 0 ? v : PAGE_DEFAULT;
}

/* 当前页码按「表头文字」记：列表页每几秒重画一次，表格元素是新建的，
 * 页码只挂在元素上就会被弹回第一页。表头在同一张表里是稳定的。 */
const PAGE_STATE = {};

function tableKey(tbl) {
	const tr = tbl.children && tbl.children[0];
	if (!tr || !tr.children)
		return '';
	const parts = [];
	for (let i = 0; i < tr.children.length; i++) {
		/* 去掉排序箭头：attachSort 会往表头里塞 ▲▼，而 tableKey 在
		 * 加箭头之前（fillTable 开头）与之后（attachSort 里）都会被调用。
		 * 不剥掉的话两次算出的 key 不同，排序状态写到另一个 key 上，
		 * 表现为「点了箭头没反应、刷新后又恢复」。 */
		const el = tr.children[i];
		/* 遍历 childNodes 而不是 children：箭头是 <span class="appdpi-sort-mark">
		 * 里的文本节点，用 children 拿不到它的文字，最后 el.textContent 兜底
		 * 又会把 ▲▼ 加回来——key 于是随排序状态变化，状态写到另一个 key 上。 */
		let txt = '';
		const nodes = el.childNodes || el.children || [];
		for (let k = 0; k < nodes.length; k++) {
			const c = nodes[k];
			if (c.nodeType === 3) {          /* 文本节点 */
				txt += c.nodeValue || '';
				continue;
			}
			if (c.classList && c.classList.contains('appdpi-sort-mark'))
				continue;
			txt += c.textContent || '';
		}
		parts.push(txt);
	}
	return parts.join('|');
}

/* 翻页条的显示阈值：数据行超过 20 才出翻页条，与"每页条数"无关。
 * 选 50/页、表里 25 行 → 出（只有一页）；15 行 → 不出。
 * 固定 20 而不是跟着每页条数走：用户要的是"这一屏看起来长不长"，
 * 不是"能不能翻页"——两页数据却因为每页设成 200 而不出翻页条，反而更怪。 */
const PAGER_MIN = 20;

/* ---------- 排序 ---------- */

/* 排序状态按表记忆（与页码同一套 tableKey），存浏览器本地：
 * 用户对某张表选了「按流量降序」，刷新后还要是这个顺序。
 *
 * 三态循环：默认 → 升序 → 降序 → 默认。默认 = 后端给的顺序（通常是
 * 流量降序），不重排。 */
const SORT_KEY = 'appdpi.sort';
const SORT_STATE = {};
let SORT_LOADED = false;

/* 首次用到排序时从本地存储灌一次。放在函数里而不是模块顶层：
 * ui.js 在页面加载早期就被 require，那时 localStorage 可能还不可用
 * （隐私模式会抛），顶层读会让整页打不开。 */
function sortStateEnsure() {
	if (SORT_LOADED)
		return;
	SORT_LOADED = true;
	const o = sortStateLoad();
	for (const k in o)
		if (Object.prototype.hasOwnProperty.call(o, k))
			SORT_STATE[k] = o[k];
}

function sortStateLoad() {
	try {
		const raw = storeGet(SORT_KEY);
		if (!raw)
			return {};
		const o = JSON.parse(raw);
		return (o && typeof o === 'object') ? o : {};
	} catch (e) {
		return {};
	}
}

function sortStateSave() {
	try {
		storeSet(SORT_KEY, JSON.stringify(SORT_STATE));
	} catch (e) {
		/* 存不下就只在本次会话生效，不该让整页报错 */
	}
}

/* 取单元格的排序值。
 *
 * 优先用 dataset.sort（调用方挂的原始数值），否则退回文本内容。
 * 为什么必须支持 dataset.sort：格式化后的字符串不能直接比大小——
 * "1.00 GB" 与 "500 KB" 按字符串比会得出 1G < 500K 的错误结果。
 *
 * 复合单元格（IPv4/IPv6 同格、握手时延带多个数）取**第一个元素**：
 * 调用方在 dataset.sort 里只放第一个值即可。 */
function cellSortValue(td) {
	if (!td)
		return '';
	if (td.dataset && td.dataset.sort != null)
		return td.dataset.sort;
	return (td.textContent || '').trim();
}

/* 判断一个排序值是不是数字（含小数与负号）。 */
function looksNumeric(v) {
	return v !== '' && /^-?\d+(\.\d+)?$/.test(v);
}

/* 把排序值里常见的数值文本解析成有限数；解析不出返回 NaN。
 *
 * 调用方多数已用 num(content, sortVal) 挂上原始值，这里是兜底：
 * 未挂 dataset.sort 的格式化流量（"1.00 GB"、"500 KB"）、
 * 复合文本（"12.3 MB / 1.00 GB"）仍要按真实大小排。优先级：
 *   1. 纯数字（含小数与负号）
 *   2. 配额/斜杠形式「已用 / 总额」：取斜杠前半段递归解析
 *   3. 字节大小：B/KB/MB/GB/TB/PB/KiB/MiB/GiB/TiB，1024 进制
 *   4. 速率：B/s…TB/s 1024 进制；bps…Tbps 1000 进制
 * 单位大小写不敏感。 */
const SORT_BYTE_UNITS = {
	'b': 1, 'kb': 1024, 'kib': 1024,
	'mb': 1024 * 1024, 'mib': 1024 * 1024,
	'gb': 1024 * 1024 * 1024, 'gib': 1024 * 1024 * 1024,
	'tb': 1024 * 1024 * 1024 * 1024, 'tib': 1024 * 1024 * 1024 * 1024,
	'pb': 1024 * 1024 * 1024 * 1024 * 1024,
	'pib': 1024 * 1024 * 1024 * 1024 * 1024
};
const SORT_RATE_UNITS = {
	'b/s': 1, 'kb/s': 1024, 'kib/s': 1024,
	'mb/s': 1024 * 1024, 'mib/s': 1024 * 1024,
	'gb/s': 1024 * 1024 * 1024, 'gib/s': 1024 * 1024 * 1024,
	'tb/s': 1024 * 1024 * 1024 * 1024, 'tib/s': 1024 * 1024 * 1024 * 1024,
	'pb/s': 1024 * 1024 * 1024 * 1024 * 1024,
	'bps': 1, 'kbps': 1000, 'mbps': 1000 * 1000,
	'gbps': 1000 * 1000 * 1000, 'tbps': 1000 * 1000 * 1000 * 1000
};

function parseSortNumber(v) {
	const s = String(v == null ? '' : v).trim();
	if (!s)
		return NaN;
	if (looksNumeric(s)) {
		const n = Number(s);
		return Number.isFinite(n) ? n : NaN;
	}
	/* 速率的斜杠后面只有单位字母（"KB/s"），不能把它当配额拆。 */
	const slash = s.indexOf('/');
	if (slash > 0 && !/^[A-Za-z]+$/.test(s.slice(slash + 1).trim())) {
		const head = s.slice(0, slash).trim();
		if (head && head !== s)
			return parseSortNumber(head);
	}
	const m = /^(-?\d+(?:\.\d+)?)\s*([A-Za-z]+(?:\/[A-Za-z]+)?)$/.exec(s);
	if (!m)
		return NaN;
	const n = Number(m[1]);
	const unit = m[2].toLowerCase();
	const mul = SORT_BYTE_UNITS[unit] != null
		? SORT_BYTE_UNITS[unit]
		: SORT_RATE_UNITS[unit];
	if (mul == null)
		return NaN;
	const out = n * mul;
	return Number.isFinite(out) ? out : NaN;
}

/* 比较两个排序值：能解析成数就按数值比，否则按中文 localeCompare。
 * 只有一方是数值时数值排前面（"有值"比"-"更该靠前）。 */
function cmpSortValue(a, b) {
	const na = parseSortNumber(a), nb = parseSortNumber(b);
	const fa = Number.isFinite(na), fb = Number.isFinite(nb);
	if (fa && fb)
		return na - nb;
	if (fa !== fb)
		return fa ? -1 : 1;
	return String(a).localeCompare(String(b), 'zh');
}

/* 给表头加排序箭头与点击处理。
 *
 * 箭头三态：默认时所有列都显示弱化的双向箭头；升序该列上箭头着重；
 * 降序该列下箭头着重。用 CSS 类控制，样式在 appdpi.css。 */
function attachSort(tbl, heads, all, redraw) {
	if (!heads.length)
		return;
	sortStateEnsure();
	const key = tableKey(tbl);
	const st = SORT_STATE[key] || { col: -1, dir: 0 };
	const head = heads[0];
	for (let i = 0; i < head.children.length; i++) {
		const th = head.children[i];
		if (!th || th.nodeName !== 'TH')
			continue;
		/* 最后一列常是操作按钮（详情/删除），不参与排序 */
		if (th.querySelector && th.querySelector('button'))
			continue;
		const active = (st.col === i && st.dir !== 0);
		th.classList.add('appdpi-sortable');
		th.classList.toggle('appdpi-sort-asc', active && st.dir > 0);
		th.classList.toggle('appdpi-sort-desc', active && st.dir < 0);
		if (!th.querySelector('.appdpi-sort-mark')) {
			/* 两个箭头各自可点：点哪个就应用哪个方向，再点同一个还原默认。
			 * 比"整列循环三态"更直接——用户想升序就点上箭头，不用先猜
			 * 当前处在哪一态。 */
			const apply = function (want) {
				const cur = SORT_STATE[key] || { col: -1, dir: 0 };
				/* 同一列同一方向再点一次 → 还原默认 */
				const same = (cur.col === i && cur.dir === want);
				SORT_STATE[key] = same
					? { col: -1, dir: 0 }
					: { col: i, dir: want };
				sortStateSave();
				redraw();
			};
			/* 箭头是纯装饰：排序状态由表头的 aria-sort 表达，屏幕阅读器
			 * 不需要念出两个三角。更重要的是超宽表格在窄屏退化成卡片时，
			 * 主题会把表头文字抄进每个单元格的 data-title 当作行内标签，
			 * 而 data-title 取的是 textContent——不标 aria-hidden 的话
			 * 每张卡片都会带上「名称▴▾」这样的尾巴。 */
			const up = E('span', { 'class': 'appdpi-sort-up', 'aria-hidden': 'true' }, [ '\u25b4' ]);
			const down = E('span', { 'class': 'appdpi-sort-down', 'aria-hidden': 'true' }, [ '\u25be' ]);
			up.addEventListener('click', function (ev) {
				ev.preventDefault();
				ev.stopPropagation();   /* 别让表头的点击处理再跑一遍 */
				apply(1);
			});
			down.addEventListener('click', function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				apply(-1);
			});
			th.appendChild(E('span', { 'class': 'appdpi-sort-mark' }, [ up, down ]));
			th.style.cursor = 'pointer';
			/* 点表头空白处仍按"升序 → 降序 → 默认"循环，与点箭头互补 */
			th.addEventListener('click', function (ev) {
				ev.preventDefault();
				const cur = SORT_STATE[key] || { col: -1, dir: 0 };
				let dir;
				if (cur.col !== i)
					dir = 1;
				else if (cur.dir === 0)
					dir = 1;
				else if (cur.dir > 0)
					dir = -1;
				else
					dir = 0;
				SORT_STATE[key] = { col: dir === 0 ? -1 : i, dir: dir };
				sortStateSave();
				redraw();
			});
		}
	}
}

/* 给弹窗里的表格挂排序。
 *
 * 弹窗表格不走 fillTable（它们是一次性快照，不需要分页与空态），所以
 * attachSort 那套用不上——它要求调用方持有 rows 数组并能重画整张表。
 * 这里直接操作 DOM：把数据行读出来、排序、按新顺序重新 append。
 *
 * 与主表同一套箭头样式与三态循环（升序 → 降序 → 默认），排序状态也按
 * 表记忆（tableKey 用表头文字算，弹窗关掉再开还是同一个顺序）。
 *
 * 键值对表（两列、每行一个字段）不挂：那种表排序没有意义，加了箭头反而
 * 让人以为能按值排。判据是数据行是否超过 2 行——两行的键值表排了也白排。 */
function sortableTable(tbl) {
	if (!tbl)
		return tbl;
	const head = tbl.querySelector('.tr.table-titles');
	if (!head)
		return tbl;
	const dataRows = function () {
		return Array.prototype.slice.call(tbl.children).filter(function (r) {
			return r !== head && r.classList && r.classList.contains('tr') &&
				r.querySelector('.td');
		});
	};
	const rows = dataRows();
	/* 少于 3 行不挂：两行的表排了也看不出效果，箭头只是噪音 */
	if (rows.length < 3)
		return tbl;
	/* 排序只基于初始顺序：若每次从当前 DOM 读行再排，切回默认时
	 * 恢复的是上一次的排序结果，回不到后端给的原始顺序。 */
	const origRows = rows.slice();
	const redraw = function () {
		sortStateEnsure();
		const key = tableKey(tbl);
		const st = SORT_STATE[key] || { col: -1, dir: 0 };
		const cellsOf = function (r) {
			return Array.prototype.slice.call(r.querySelectorAll('.td'));
		};
		const ordered = (st.col >= 0 && st.dir)
			? applySort(tbl, origRows.map(cellsOf))
			: origRows.map(cellsOf);
		/* 按排好的顺序把行重新 append：appendChild 会移动已有节点，
		 * 不需要先摘下来 */
		ordered.forEach(function (cells) {
			if (cells.length && cells[0].parentNode)
				tbl.appendChild(cells[0].parentNode);
		});
		/* 这张表重画后不会再调 attachSort，箭头状态得自己同步；
		 * 否则点击后箭头还停在旧列/旧方向。 */
		for (let i = 0; i < head.children.length; i++) {
			const th = head.children[i];
			if (!th || th.nodeName !== 'TH')
				continue;
			if (th.querySelector && th.querySelector('button'))
				continue;
			const active = (st.col === i && st.dir !== 0);
			th.classList.toggle('appdpi-sort-asc', active && st.dir > 0);
			th.classList.toggle('appdpi-sort-desc', active && st.dir < 0);
		}
	};
	attachSort(tbl, [ head ], rows, redraw);
	/* 弹窗打开时若本地已记住排序，立即按箭头状态排好，不等用户再点。 */
	sortStateEnsure();
	const key = tableKey(tbl);
	const st = SORT_STATE[key];
	if (st && st.col >= 0 && st.dir)
		redraw();
	return tbl;
}

/* 按当前排序状态重排 rows（rows 是 DOM 行数组，每行是 td 数组）。 */
function applySort(tbl, rows) {
	sortStateEnsure();
	const key = tableKey(tbl);
	const st = SORT_STATE[key];
	if (!st || st.col < 0 || !st.dir)
		return rows;
	const col = st.col, dir = st.dir;
	/* 复制一份再排：调用方可能还持有原数组（比如分页要拿全量） */
	return rows.slice().sort(function (ra, rb) {
		const va = cellSortValue(ra[col]);
		const vb = cellSortValue(rb[col]);
		return cmpSortValue(va, vb) * dir;
	});
}

/* 填充表格：保留 tr.table-titles 表头行，替换数据行，空态用一行 colspan 占位。
 * 不用 cbi_update_table（LuCI 8 里 cbi 加载不了），也不用 ui.Table
 * （没有表头行时它内部会读到 undefined，整页停止渲染）。
 *
 * 行数超过每页条数时在表尾追加一行翻页控制条。控制条放进 table 内部而不是
 * 挂在 table 后面：调用方都在把表格插进 DOM 之前就填数据，那时还没有父节点，
 * 往外插入的节点会直接丢掉。 */
/* 把表格包进一个可横向滚动的容器。
 *
 * 窄屏上表格比视口宽（地址列是 nowrap，IPv6 从中间断开就拼不回去），
 * 没有滚动容器时超出部分被直接裁掉。不能给 <table> 自己设 overflow：
 * table 的 display 是 table，overflow 对它不生效；改成 display:block
 * 又会让表格失去表格布局——实测 <th> 宽度全变成 0，列被压扁、文字被
 * 拦腰砍断。
 *
 * 所以包一层 div，表格保持 display:table。宽屏不包：宽屏上表格放得下，
 * 加 overflow 会让表头的 sticky 定位失效（overflow 容器成为新的滚动
 * 上下文）。
 *
 * 返回容器（调用方若要把表格插进 DOM，插这个容器）。表格已经在 DOM 里
 * 时原地替换，调用方持有的 tbl 引用仍然有效。 */
/* 横向滚动位置要跨刷新保留。
 *
 * 每次刷新都会重建整张表，滚动容器也是新的，scrollLeft 自然归零——手机上
 * 表格比屏幕宽，用户正看着右边几列，一到刷新就跳回最左边，怎么滚都是白滚。
 * 跟主题无关：容器是面板自己重建的。
 *
 * 不能等 scroll 事件再记：事件是异步派发的，刷新紧跟着滚动时容器已经没了；
 * 元素一旦离开文档，scrollLeft 也读回 0。所以必须在清空 DOM 之前抓一次快照，
 * 重画之后再按表头文字（同一张表刷新前后不变）补回去。 */
function scrollKeyOf(node) {
	const isTable = function (n) {
		return n && String((n.tagName || n.tag) || '').toLowerCase() === 'table';
	};
	/* 传进来的可能是容器，也可能是表格本身 */
	let tbl = isTable(node) ? node : null;
	if (!tbl && node && node.children) {
		for (let i = 0; i < node.children.length; i++) {
			if (isTable(node.children[i])) { tbl = node.children[i]; break; }
		}
	}
	if (!tbl || !tbl.children)
		return '';
	const path = (typeof location !== 'undefined' && location && location.pathname)
		? location.pathname : '';
	for (let i = 0; i < tbl.children.length; i++) {
		const tr = tbl.children[i];
		if (!tr.classList || !tr.classList.contains('table-titles'))
			continue;
		const cols = [];
		for (let j = 0; j < tr.children.length; j++)
			cols.push(String(tr.children[j].textContent || '').trim());
		return path + '#' + cols.join('|');
	}
	return '';
}

/* 取 root 下所有横向滚动容器的位置。返回的数组交给 scrollRestore 用 */
function scrollSnapshot(root) {
	const out = [];
	if (!root || !root.querySelectorAll)
		return out;
	const boxes = root.querySelectorAll('.appdpi-scroll-x');
	for (let i = 0; i < boxes.length; i++) {
		const b = boxes[i];
		if (b.scrollLeft > 0)
			out.push({ key: scrollKeyOf(b), idx: i, x: b.scrollLeft });
	}
	return out;
}

/* 重画之后把位置补回去：先按表头键匹配（同一张表），键对不上再按顺序
 * （空态与非空态切换时顺序会变）。等一帧：新容器插进 DOM 之前设
 * scrollLeft 不生效。 */
function scrollRestore(root, snap) {
	if (!root || !root.querySelectorAll || !snap || !snap.length)
		return;
	const apply = function () {
		const boxes = root.querySelectorAll('.appdpi-scroll-x');
		snap.forEach(function (s) {
			let box = null;
			for (let i = 0; i < boxes.length; i++) {
				if (s.key && scrollKeyOf(boxes[i]) === s.key) { box = boxes[i]; break; }
			}
			/* 没有表头的容器（极少见）只能按顺序认，有表头的一律按表头：
			 * 顺序在空态切换时会变，认错了比不恢复更糟 */
			if (!box && !s.key && boxes[s.idx])
				box = boxes[s.idx];
			if (box && box.scrollLeft !== s.x)
				box.scrollLeft = s.x;
		});
	};
	/* 立刻设一次：调用方（repaint / poll）拿到控制权时 DOM 已经建好。
	 * 不能只等 requestAnimationFrame——后台标签页与无头浏览器根本不派发帧，
	 * 依赖它等于什么都没做。60 毫秒后再补一次：列宽与字体落定后表格宽度
	 * 可能变，第一次设的值会被截断。 */
	apply();
	setTimeout(apply, 60);
}

/* 手动刷新也走这条路：先抓快照，跑完重画再把位置补回去 */
function repaint(root, fn) {
	const snap = scrollSnapshot(root);
	return Promise.resolve().then(fn).then(function (v) {
		scrollRestore(root, snap);
		return v;
	});
}

/* 把表格包进一个可横向滚动的容器。
 *
 * 窄屏上表格比视口宽（地址列是 nowrap，IPv6 从中间断开就拼不回去），
 * 没有滚动容器时超出部分被直接裁掉。不能给 <table> 自己设 overflow：
 * table 的 display 是 table，overflow 对它不生效；改成 display:block
 * 又会让表格失去表格布局——实测 <th> 宽度全变成 0，列被压扁、文字被
 * 拦腰砍断。
 *
 * 所以包一层 div，表格保持 display:table。宽屏不包：宽屏上表格放得下，
 * 加 overflow 会让表头的 sticky 定位失效（overflow 容器成为新的滚动
 * 上下文）。
 *
 * 返回容器（调用方若要把表格插进 DOM，插这个容器）。表格已经在 DOM 里
 * 时原地替换，调用方持有的 tbl 引用仍然有效。 */
function scrollX(tbl) {
	if (!tbl)
		return tbl;
	const par = tbl.parentNode;
	/* 已经在容器里：直接返回容器，重复调用是幂等的 */
	if (par && par.classList && par.classList.contains('appdpi-scroll-x'))
		return par;
	const box = E('div', { 'class': 'appdpi-scroll-x' }, [ tbl ]);
	if (par)
		par.replaceChild(box, tbl);
	return box;
}

function fillTable(tbl, rows, placeholder, opts) {
	const noPager = !!(opts && opts.noPager);
	const heads = [];
	for (let i = 0; i < tbl.children.length; i++) {
		const tr = tbl.children[i];
		if (tr.classList && tr.classList.contains('table-titles'))
			heads.push(tr);
	}
	const raw = rows || [];
	const key = tableKey(tbl);
	/* 排序在分页之前：先对全量排序，再切当前页。
	 * 反过来（先切页再排）只会排当前页那 20 条，翻页后顺序又变。 */
	const all = applySort(tbl, raw);
	const ps = pageSize();
	const pages = Math.max(1, Math.ceil(all.length / ps));
	let pg = PAGE_STATE[key] || 1;
	if (pg > pages)
		pg = pages;
	if (pg < 1)
		pg = 1;
	PAGE_STATE[key] = pg;

	while (tbl.firstChild)
		tbl.removeChild(tbl.firstChild);
	heads.forEach(function(tr) { tbl.appendChild(tr); });

	const cols = (heads.length && heads[0].children.length)
		? heads[0].children.length : 1;

	/* 数字列的表头跟着右对齐。
	 *
	 * 数据格挂 .appdpi-num 时是 text-align:right（一列数字右对齐才好比
	 * 大小），但表头默认靠左——于是「连接」「流量」这些表头文字贴在格子
	 * 左边、下面的数字贴在右边，看起来像表头与列错位。单元格边界其实
	 * 是对齐的，错的是格内文字的对齐方式。
	 *
	 * 判据取第一行数据：同一列的数据格类名一致（都是 num() 或都不是），
	 * 拿第一行代表整列。空表没有数据行，表头保持默认。 */
	if (all.length && heads.length) {
		const first = all[0];
		const head = heads[0];
		for (let i = 0; i < first.length && i < head.children.length; i++) {
			const td = first[i];
			const th = head.children[i];
			if (!td || !th || th.nodeName !== 'TH')
				continue;
			if (td.classList && td.classList.contains('appdpi-num'))
				th.classList.add('appdpi-num-head');
		}
	}

	if (all.length === 0) {
		/* 空表的提示行加个类：样式上要把这句话居中，否则它挤在表头第一列
		 * 底下，看着像那条数据本身就是空字符串 */
		tbl.appendChild(E('tr', { 'class': 'tr appdpi-empty' }, [
			E('td', { 'class': 'td', 'colspan': String(cols) },
			  [ placeholder || E('em', {}, [ _('No data') ]) ])
		]));
		/* 空表也挂排序：表头仍可点，用户可以先选好顺序再看数据 */
		attachSort(tbl, heads, all, function () {
			fillTable(tbl, raw, placeholder, opts);
		});
		return;
	}

	const slice = noPager ? all : all.slice((pg - 1) * ps, pg * ps);
	slice.forEach(function(r) { tbl.appendChild(E('tr', { 'class': 'tr' }, r)); });

	/* 排序重画要拿**原始** rows（未排序的），否则每次重画都在上一次的
	 * 排序结果上再排一遍，切回默认时回不到后端顺序。 */
	const redraw = function () {
		fillTable(tbl, raw, placeholder, opts);
	};
	attachSort(tbl, heads, all, redraw);

	/* 概览的截断表不参与分页（noPager）；其余表按固定阈值 20 判断 */
	if (noPager || all.length <= PAGER_MIN)
		return;
	const jump = function (n) {
		PAGE_STATE[key] = n;
		redraw();
	};

	const sel = E('select', {
		'class': 'cbi-input-select',
		'style': 'width:auto; margin-left:.3em',
		'change': function (ev) {
			const v = parseInt(ev.target.value, 10);
			storeSet(PAGE_KEY, String(v));
			/* 换每页条数之后停留的页码含义变了，回到第一页最不容易看错 */
			PAGE_STATE[key] = 1;
			redraw();
		}
	}, PAGE_CHOICES.map(function (n) {
		return E('option', { 'value': String(n),
			'selected': n === ps ? '' : null }, [ _('%d per page').replace('%d', n) ]);
	}));

	tbl.appendChild(E('tr', { 'class': 'tr appdpi-pager' }, [
		E('td', { 'class': 'td', 'colspan': String(cols) }, [
			E('div', { 'style': 'display:flex; align-items:center; gap:.5em;'
			                 + ' justify-content:flex-end; flex-wrap:wrap' }, [
				E('span', { 'class': 'cbi-section-descr' }, [
					_('Page %d of %d, %d entries in total')
						.replace('%d', pg).replace('%d', pages)
						.replace('%d', all.length)
				]),
				E('button', {
					'class': 'btn cbi-button',
					'disabled': pg <= 1 ? '' : null,
					'click': function (ev) { ev.preventDefault(); jump(pg - 1); }
				}, [ _('Previous') ]),
				E('button', {
					'class': 'btn cbi-button',
					'disabled': pg >= pages ? '' : null,
					'click': function (ev) { ev.preventDefault(); jump(pg + 1); }
				}, [ _('Next') ]),
				sel
			])
		])
	]));

}

/* ---------- 刷新设置 ---------- */

/* 浏览器本地存储。LuCI 8 里没有 L.storage，直接用 window.localStorage；
 * 隐私模式或存储被禁时读写都会抛，这里兜住——读不到就按默认值走，
 * 写不进就只在本次会话里生效，不该因此让整页打不开。 */
function storeGet(k) {
	try { return window.localStorage.getItem(k); } catch (e) { return null; }
}

function storeSet(k, v) {
	try { window.localStorage.setItem(k, v); } catch (e) { /* 存不进去就算了 */ }
}

function refreshEnabled() {
	const v = storeGet(LS_ON);
	return v === null || v === undefined ? true : v !== '0';
}

function refreshInterval() {
	const v = parseInt(storeGet(LS_MS), 10);
	if (!(v >= MIN_MS && v <= MAX_MS)) return DEFAULT_MS;
	return v;
}

function setRefreshEnabled(on) {
	storeSet(LS_ON, on ? '1' : '0');
}

function setRefreshInterval(ms) {
	storeSet(LS_MS, String(ms));
}

/* 刷新控制条：开关与间隔合成一个下拉框，数据时间跟在左边，整体右对齐。
 *
 * 「关闭」做成下拉框的一个选项，不再单独放复选框——两个控件表达同一件事，
 * 状态得分两处读，容易对不上（关掉开关但间隔框还亮着就是这种情形）。
 * 选中即生效，不需要再点保存。 */
const REFRESH_CHOICES = [5, 15, 30, 60];

function control(getStamp, onChange, actions) {
	const stamp = E('span', { 'class': 'appdpi-stamp' }, [ _('Data time:') + ' ' + '-' ]);

	const apply = function(sec) {
		if (sec > 0) {
			setRefreshEnabled(true);
			setRefreshInterval(sec * 1000);
		}
		else {
			setRefreshEnabled(false);
		}
		if (onChange)
			onChange();
	};

	/* 旧设置可能落在选项之外（比如手填过 7 秒），退回默认值，
	 * 否则 select.value 会设不上、框里显示空白。 */
	let cur = refreshEnabled() ? Math.round(refreshInterval() / 1000) : 0;
	if (cur !== 0 && REFRESH_CHOICES.indexOf(cur) < 0) {
		cur = Math.round(DEFAULT_MS / 1000);
		setRefreshInterval(DEFAULT_MS);
	}

	/* 尺寸统一在样式表里给（.appdpi-refresh 下的 select/button）：多数页面是
	 * 自己把刷新按钮 append 到 ctl.el 的，内联样式覆盖不到它们 */
	const sel = E('select', {
		'class': 'cbi-input-select',
		'style': 'width:auto',
		'change': function(ev) { apply(parseInt(ev.target.value, 10)); }
	}, [ E('option', { 'value': '0' }, [ _('Off') ]) ].concat(
		REFRESH_CHOICES.map(function(s) {
			return E('option', { 'value': String(s) },
				[ s >= 60 ? _('1 minute') : s + ' ' + _('seconds') ]);
		})
	));
	sel.value = String(cur);

	/* 手动刷新按钮挂在间隔下拉框右边：它和自动刷新是同一件事的两种触发
	 * 方式，拆成两行会让人以为下面那行是另一个功能。页面把自己的按钮传进来，
	 * 样式统一在这里给，不各页复制。 */
	const tail = (actions || []).map(function(a) {
		a.style.marginLeft = '.45em';
		return a;
	});

	const el = E('div', {
		'class': 'appdpi-refresh',
		'style': 'display:flex; justify-content:flex-end; align-items:center;'
		       + ' gap:.45em; font-size:.88em; opacity:.9;'
		       + ' margin:-.2em 0 .5em'
	}, [
		stamp,
		E('span', { 'style': 'margin-left:.8em' }, [ _('Auto refresh') ]),
		sel
	].concat(tail));

	return {
		el: el,
		/* opts.label 换掉「数据时间」这个说法（流量日志页取的是最新一条
		 * 记录的时刻，不是快照时刻）；opts.withDay 跨天时带日期。 */
		setStamp: function(ts, opts) {
			const o = opts || {};
			const label = o.label || _('Data time:');
			stamp.textContent = label + ' ' +
				(o.withDay ? fmtStampDay(ts) : fmtStamp(ts));
		}
	};
}
/* 轮询。按当前设置递归调度，页面离开（DOM 断开）或关掉开关就停。
 *
 * 不用 L.Poll：它的间隔在注册时就定死，改设置得反注册再注册，而开关、
 * 间隔、页面生命周期三件事都由本函数管，集中在一处更好查。
 * 用 setTimeout 递归而不是 setInterval：异步读取可能比间隔慢，
 * 固定周期会叠出并发请求。 */
/* 刷新期间锁住内容高度。
 *
 * 各页的重绘都是"先把 root 的子节点删干净、再一块块填"：删到空的那一帧
 * 页面高度为 0，浏览器会把 scrollY 钳到 0，等内容填回来时人已经被弹到顶部，
 * 于是看起来像"自动刷新不断跳回顶部"。谁先测出来取决于主题——把内容放进
 * 自己的滚动容器、或对 section 做高度过渡的主题更容易踩到。
 *
 * 与其改九个页面的重绘写法，不如让中间那一帧的高度不塌：重绘前记下高度、
 * 用 min-height 顶住，重绘完撤掉。锁定只在同步的一次重绘期间存在，用户
 * 手动滚动不受影响；内容真的变少了（比如在线终端从 26 个掉到 2 个），
 * 撤掉之后高度仍然会变小，那是数据变了，不该强行留住。
 */
function lockHeight(el) {
	if (!el || !el.style || typeof el.offsetHeight !== 'number')
		return function () {};
	const h = el.offsetHeight;
	if (!h || h <= 0 || h === Infinity)
		return function () {};
	const prev = el.style.minHeight;
	el.style.minHeight = h + 'px';
	return function () {
		/* 原本没有 min-height 时要还原成空串：直接赋 undefined 在真 DOM 上
		 * 会变成字符串 "undefined"，把样式表里的 min-height 盖掉 */
		el.style.minHeight = (prev == null) ? '' : prev;
	};
}

/* 原生 <select> 展开时，document.activeElement 就是它。此时重建 DOM 会把
 * 弹层一起收掉（分页下拉正在选就被自动刷新合上）。自动刷新让开这一拍，
 * 等用户选完或点到别处再刷；手动刷新不受影响。 */
function refreshDeferred(root) {
	const a = (typeof document !== 'undefined' && document)
		? document.activeElement : null;
	if (!a || a.tagName !== 'SELECT')
		return false;
	return !!root && typeof root.contains === 'function' && root.contains(a);
}

function poll(fn, root) {
	let timer = null;
	let busy = false;
	let stopped = false;
	let listening = false;

	/* 标签页切到后台时定时器照跑没有意义：既耗设备的 CPU/IO，切回来
	 * 还得先看一堆刚刷过的旧数据。隐藏时停表，回到前台立即刷新一次
	 * 再恢复节奏；停止或 root 脱离 DOM 时连同 visibilitychange 监听
	 * 一起解除，避免页面走了还留着订阅。 */
	const hasDoc = (typeof document !== 'undefined' && document &&
		typeof document.addEventListener === 'function');
	const isHidden = function() {
		return hasDoc && document.visibilityState === 'hidden';
	};
	const clearTimer = function() {
		if (timer) { clearTimeout(timer); timer = null; }
	};
	const detach = function() {
		if (!hasDoc || !listening) return;
		if (typeof document.removeEventListener === 'function')
			document.removeEventListener('visibilitychange', onVis);
		listening = false;
	};
	function onVis() {
		/* 已停止，或页面挂载过又被摘掉：解除订阅，不再恢复轮询 */
		if (stopped || (mounted && root && root.isConnected === false)) {
			clearTimer();
			detach();
			return;
		}
		if (isHidden()) {
			clearTimer();
			return;
		}
		if (!refreshEnabled())
			return;
		clearTimer();
		/* 还没插入 DOM 时不能直接 tick（fn 会把数据画进未挂载的节点），
		 * 交给 schedule 继续原来的短间隔挂载重试 */
		if (root && root.isConnected === false) {
			schedule();
			return;
		}
		/* 刷新进行中：它完成后会自己 schedule，不叠并发请求 */
		if (busy)
			return;
		tick();
	}
	const attach = function() {
		if (!hasDoc || listening) return;
		document.addEventListener('visibilitychange', onVis);
		listening = true;
	};

	/* root 在 poll() 被调用时还没插进 DOM——页面是先建好节点、最后由
	 * aui.page() 组装的。原来的写法在未连接时直接 return，定时器再也
	 * 起不来，只有手动改一次间隔（onChange → restart）才开始刷新。
	 * 现在未连接时短间隔重试，连上就转入正题；连上过又断开说明页面走了，
	 * 那时才真的停。 */
	let mounted = false;
	const schedule = function() {
		if (stopped || !refreshEnabled() || isHidden()) return;
		if (root) {
			if (root.isConnected === false) {
				if (mounted) {
					detach();
					return;
				}
				timer = setTimeout(schedule, 100);
				return;
			}
			mounted = true;
		}
		clearTimer();
		timer = setTimeout(tick, refreshInterval());
	};

	const tick = function() {
		timer = null;
		if (stopped) return;
		/* 标签页在定时器到点前切到后台：不要再发这次请求 */
		if (isHidden()) return;
		/* 页面已卸载：不重启定时器，并解除订阅 */
		if (root && root.isConnected === false) {
			if (mounted)
				detach();
			return;
		}
		if (busy) { schedule(); return; }
		/* 下拉框展开时先不刷：重建表格会把正在选的分页下拉合上 */
		if (refreshDeferred(root)) { schedule(); return; }
		const unlock = lockHeight(root);
		busy = true;
		/* 重画之前抓一次横向滚动位置，画完补回去：手机上表格比屏幕宽，
		 * 每次自动刷新都跳回最左边，用户没法看右边的列 */
		const snapX = scrollSnapshot(root);
		/* 用微任务起头：fn 同步抛错时也走同一个 release 路径 */
		Promise.resolve().then(fn).then(function() {
			scrollRestore(root, snapX);
			unlock();
			busy = false;
			schedule();
		}, function() {
			unlock();
			busy = false;
			schedule();
		});
	};

	attach();
	schedule();

	return {
		/* 设置变了：停掉当前定时，按新设置重新排 */
		restart: function() {
			clearTimer();
			stopped = false;
			attach();
			schedule();
		},
		stop: function() {
			stopped = true;
			clearTimer();
			detach();
		}
	};
}

/* 应用名映射：新总表与累计设备应用表都带名字；top_app 之类的字段只存 id，
 * 所以先从这两处建映射，查不到再退回 id——不要自己编一个假名字。 */
function buildAppNames(doc) {
	const map = {};
	(doc.traffic_apps || []).forEach(function(a) {
		if (a.app_id != null && a.name)
			map[a.app_id] = a.name;
	});
	(doc.traffic_dev_apps || []).forEach(function(a) {
		if (a.app_id != null && a.name && !map[a.app_id])
			map[a.app_id] = a.name;
	});
	return map;
}

function appLabel(names, id) {
	if (!id)
		return '-';
	return (names && names[id]) || ('#' + id);
}

/* SVG 元素必须用 createElementNS 造。用 E() 造出来的是 HTML 命名空间下的
 * 同名标签，浏览器不会当成图形渲染；把整串 SVG 源码当子节点塞进去更糟——
 * 它会被当成文本节点，页面上直接显示成一堆标签。 */
const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs) {
	const el = document.createElementNS(SVG_NS, tag);
	Object.keys(attrs).forEach(function(k) {
		el.setAttribute(k, String(attrs[k]));
	});
	return el;
}

/* 细长条形图。series 形如
 *   [{ points: [{x,y}, ...], color: '#06b6d4', label: '下行' }, ...]，
 * x 是 Unix 秒、y 是数值。
 *
 * 每个采样点占一个槽位，同一点上多条序列并排成一组细条。条宽由槽位算出并
 * 封顶，点多的时候自然变细，不会挤成一片色块；单点或极稀的序列也能看清。
 * 仍然不引图表库：一个两条序列的趋势图不值得打包几百 KB。
 *
 * 鼠标移上去要能读数（opts.fmt 决定单位如何显示）：一整屏的柱子只能看出
 * 形状，看的人真正想知道的往往是"刚才那一下到多少"。所以返回的是包一层
 * 定位容器的 div，跟着鼠标走一个浮层 + 一条竖线；竖线落在最近的那个采样
 * 槽位上，同一时刻的几条序列一起列出来。 */


/* 给柱状图套一层悬停读数。单独拿出来是因为坐标换算与浮层定位跟画柱子是
 * 两件事：换图表的画法时这一层不用跟着改。
 *
 * 定位用 svg 的 getBoundingClientRect 换算，而不是 offsetX：viewBox 配
 * preserveAspectRatio:none 时实际像素和 viewBox 坐标不是 1:1，用 offsetX
 * 会在窄屏上偏出去。 */
/* 纵轴上限：把最大值抬到"好看的刻度"上，让数据占满纵轴的大部分。
 *
 * 趋势图就是这么定纵轴的——最大值 45 时轴顶 50、最大值 7 时轴顶 8、
 * 最大值 63 时轴顶 70，数据永远落在 80%~95% 之间，不会出现"贴着天花板"或
 * "只占底下三分之一"两种难看情形。做法是先按 5 段算出每段的理想步长，再把
 * 步长归到 1/2/2.5/5×10ⁿ，最后向上取整到步长的整数倍。
 *
 * 减 1e-9 是为了让"最大值正好等于刻度"时不再多跳一格（50 不该变成 60）。
 */
/* 纵轴刻度：给出轴顶与该用多大步长画刻度。
 *
 * 早先只算轴顶，刻度固定按四等分画，于是 25 的轴顶会印出 6.3、13、19
 * 这种数字——看着像 bug。改成同时给出步长，刻度就永远是步长的整数倍。
 *
 * 步长从 1/2/2.5/5/10 这几档里选，目标是分 4~6 段：段数太少读不出细节，
 * 太多刻度会挤在一起。 */
function niceScale(max) {
	if (!(max > 0))
		return { top: 1, step: 0.25 };
	const raw = max / 5;
	const mag = Math.pow(10, Math.floor(Math.log10(raw)));
	const n = raw / mag;
	const mult = n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10;
	const step = mult * mag;
	const k = Math.max(1, Math.ceil(max / step - 1e-9));
	return { top: k * step, step: step };
}

/* 只要轴顶的老接口，测试与别处还在用 */
/* 带可点图例的面积图。历史趋势页的「流量构成」、以及概览页和趋势页的普通
 * 曲线图都用它画，外观一致。
 *
 * 图例交互分两套，按 chartOpts.defaultOffCats 是否给出来区分：
 *
 *   - 给了（「流量构成」这种带特殊分类的图）：走 chartWithLegend 里的分层
 *     状态机 mode / picked / saved + 纵轴值 A，语义见下；
 *   - 没给（上下行、SYN/SYN-ACK 这类普通多曲线图）：沿用原来的可叠加开关
 *     ——点亮着的关掉它、点暗着的加回来、只剩一个时回默认，双击还原。
 *
 * legendDefs 与 ser 分开传：概览页的序列没有 label，图例文案另给；
 * 不传时按 ser 自己的 label 生成。 */
/* ---------------------------------------------------------------- 主机名
 *
 * 设备的主机名只有一个可靠来源：dnsmasq 写下的租约文件。引擎自己那份
 * hostname 字段来自 DNS 反查，内网设备多数没有 PTR，于是常年是空的——
 * 面板上「主机名」一列基本等于没内容。
 *
 * 租约文件一行是「到期时间 MAC IP 主机名 clientid」，MAC 与设备一一对应，
 * 从 MAC 换主机名不会出现一对多。这里同时建 IP 索引：一些弹窗只有 IP
 * （比如应用详情里的「在用的设备」），要靠状态文档里的 ip→mac 反查。 */
/* 图例状态：标题 → { tiered, mode, picked, saved }。
 * 页面整体重画（概览每 5 秒一拍）时靠它把用户的选择带过来，否则点了图例、
 * 下一拍就自己亮回去，看着像点了没反应。
 * picked 是"亮着哪些标签"的映射；普通图的 null 表示全亮，tiered 图恒为映射。 */
const LEGEND_STATE = {};

const DHCP_PATH = '/etc/dhcp.leases';
/* 最近一次读到的租约。**不是**永久缓存：设备随时可能新接入，主机名不能
 * 停在插件启动那一刻。每次刷新都会重读一遍这个文件（它只有几十行，
 * dnsmasq 每写一条租约就整体重写一次，读它比走 ubus 还便宜）。 */
let DHCP = { byMac: {}, byIp: {} };

function loadDhcp() {
	return readText(DHCP_PATH).then(function (raw) {
		const byMac = {}, byIp = {};
		String(raw || '').split('\n').forEach(function (line) {
			const f = line.trim().split(/\s+/);
			if (f.length < 4)
				return;
			const mac = String(f[1] || '').toLowerCase();
			const ip = f[2];
			const host = f[3];
			/* 没报主机名的客户端 dnsmasq 写的是 *，那不算名字 */
			if (!mac || !ip || !host || host === '*')
				return;
			byMac[mac] = host;
			byIp[ip] = host;
		});
		DHCP = { byMac: byMac, byIp: byIp };
		return DHCP;
	}, function () {
		/* 读失败保留上一次的结果：文件一时读不到不代表设备都没有名字 */
		return DHCP;
	});
}

function dhcpHostByMac(mac) {
	if (!DHCP || !mac)
		return '';
	return DHCP.byMac[String(mac).toLowerCase()] || '';
}

/* 从状态文档里找这个 IP 的 MAC，再查租约。找不到就返回空串，调用方回落
 * 到 IP 或 '-'。 */
function dhcpHostByIp(doc, ip) {
	if (!DHCP || !ip)
		return '';
	if (DHCP.byIp[ip])
		return DHCP.byIp[ip];
	const devs = (doc && doc.devices) || [];
	for (let i = 0; i < devs.length; i++) {
		const d = devs[i];
		if (!d)
			continue;
		if (d.ip === ip || (Array.isArray(d.addrs) && d.addrs.indexOf(ip) >= 0)) {
			/* 与 devLabel 同一套回落：租约里的名字优先，其次引擎给的主机名。
			 * 只查租约时，引擎认出来的设备名在弹窗里会显示成 "-"，同一个
			 * 地址在设备列表里却有名字。 */
			const h = dhcpHostByMac(d.mac) || String(d.hostname || '').trim();
			if (h)
				return h;
		}
	}
	return '';
}

/* 按地址或 MAC 在状态文档的设备表里反查设备行。弹窗里的事实集、流量
 * 详情里的对端/连接行只有地址（有的还带 MAC），厂商与主机名都在设备
 * 行上。先按 MAC 匹配（同一台设备的 MAC 是硬身份），没有再按主地址
 * 与 addrs 回退。两边都没有时返回 null，调用方显示 '-'。 */
function findDevice(doc, ip, mac) {
	const devs = (doc && doc.devices) || [];
	const wantMac = mac && mac !== '-' ? String(mac).toLowerCase() : '';
	const wantIp = ip && ip !== '-' ? String(ip) : '';
	let byIp = null;
	for (let i = 0; i < devs.length; i++) {
		const d = devs[i];
		if (!d)
			continue;
		if (wantMac && d.mac && String(d.mac).toLowerCase() === wantMac)
			return d;
		if (!byIp && wantIp &&
		    (d.ip === wantIp || (Array.isArray(d.addrs) && d.addrs.indexOf(wantIp) >= 0)))
			byIp = d;
	}
	return byIp;
}

/* 原始主机名：租约里的名字优先，其次引擎给的主机名。备注名是覆盖层，
 * 这条链始终保留设备的真实名字，弹窗的 title 里还要用它。 */
function devRawHost(dev) {
	if (!dev)
		return '';
	return dhcpHostByMac(dev.mac) || String(dev.hostname || '').trim();
}

/* 设备自己的备注名：绑定键 MAC 优先、IP 兜底；设备有多个地址时主地址
 * 没命中再按 addrs 找，避免同一个名字在详情页与列表页显示不一致。 */
function devAlias(dev) {
	if (!dev)
		return '';
	let alias = getAlias(dev.mac, dev.ip);
	if (!alias && Array.isArray(dev.addrs)) {
		for (let i = 0; i < dev.addrs.length; i++) {
			alias = getAlias(dev.mac, dev.addrs[i]);
			if (alias)
				break;
		}
	}
	return alias;
}

/* 备注名覆盖了原始主机名时，title 里留一份原标题；两者相同或没有原名
 * 时不显示，空 tooltip 只会闪一下。 */
function devLabelTip(dev) {
	const alias = devAlias(dev);
	const raw = devRawHost(dev);
	if (!alias || !raw || alias === raw)
		return '';
	return _('Original hostname') + '：' + raw;
}

/* 设备在表格里显示的名字：自定义备注名 → 租约里的主机名 → 引擎给的主机名
 * → MAC。最后一档保证这一列永远不会空着——空列等于没有这一列。 */
function devLabel(dev) {
	if (!dev)
		return '-';
	const h = devAlias(dev) || devRawHost(dev);
	if (h)
		return h;
	return dev.mac || '-';
}

/* 表格里那一列「主机名 / MAC」：有名字就把名字放上面、MAC 放下面，
 * 没名字就只写 MAC。MAC 是设备的硬身份，随时要能抄下来；主机名是可读的
 * 那一层，两者并排会挤成两列，上下两行才都看得清。备注名覆盖原名时
 * 原名留在 title 里，鼠标悬停仍能查到这台设备本来叫什么。 */
function devLabelCell(dev) {
	if (!dev)
		return '-';
	const alias = devAlias(dev);
	const raw = devRawHost(dev);
	const host = alias || raw;
	const mac = dev.mac || '';
	const hostNode = host
		? (alias && raw && alias !== raw
			? E('span', { 'title': _('Original hostname') + '：' + raw }, [ host ])
			: host)
		: null;
	const bits = [ hostNode, mac ? E('div', { 'class': 'appdpi-addr-v6' }, [ mac ]) : null ]
		.filter(function (x) { return x !== null; });
	if (!bits.length)
		return '-';
	return E('div', {}, bits);
}

/* 是否加载了 MAC 厂商库（OUI）。未加载时所有「制造商」列、磁贴与弹窗
 * 行都不画：没有库时设备行上根本没有 mfg 字段，画一列全是 '-' 只会
 * 让宽表更宽。 */
function ouiLoaded(doc) {
	return !!(doc && doc.meta && doc.meta.oui_lib === 'ok');
}

/* 是否加载了 CDN 域名库（cdn_lib）。未加载时所有「CDN」列都不画：
 * 没有库时引擎不会给出 cdn 字段，画一列全是 '-' 只会让宽表更宽。 */
function cdnLoaded(doc) {
	return !!(doc && doc.meta && doc.meta.cdn_lib === 'ok');
}

/* 是否加载了 IP 地理位置库（geoip）。geoip 是已加载库的数量，
 * 0 或缺失表示一个都没装，所有「Location」列都不画。 */
function geoLoaded(doc) {
	return !!(doc && doc.meta && Number(doc.meta.geoip) > 0);
}

/* 厂商的 title 文本。正常命中给「制造商 / 全名」两行；随机 MAC 只解释
 * 它不是真实厂商；查不到时返回空串，调用方据此不设置 title。 */
function mfgTooltip(mfg, raw, isLaa) {
	if (isLaa || mfg === 'Randomized MAC')
		return _('Locally administered address (randomized MAC), not a real hardware manufacturer');
	if (!mfg)
		return '';
	return _('Manufacturer') + '：' + mfg + '\n' +
		_('Full Name') + '：' + (raw || mfg);
}

/* 厂商的显示节点：正常命中显示简称（全名放 title）；随机 MAC 显示
 * Randomized MAC；非随机且查不到显示 '-'，且不带 title（没有可解释的
 * 东西，空 tooltip 只会闪一下）。 */
function mfgNode(dev) {
	const mfg = (dev && dev.mfg) ? String(dev.mfg) : '';
	const isLaa = !!(dev && (dev.mfg_laa === 1 || dev.mfg_laa === true ||
		dev.mfg_laa === '1' || mfg === 'Randomized MAC'));
	if (!mfg && !isLaa)
		return '-';
	const text = isLaa ? 'Randomized MAC' : mfg;
	const tip = mfgTooltip(text, dev && dev.mfg_raw ? String(dev.mfg_raw) : '', isLaa);
	const attrs = { 'class': 'appdpi-ellipsis appdpi-mfg' };
	if (tip)
		attrs.title = tip;
	return E('span', attrs, [ text ]);
}

/* 表格里的厂商单元格。截断样式挂在 span 上，宽表里长厂商名不撑宽整张表。 */
function mfgCell(dev) {
	return E('td', { 'class': 'td' }, [ mfgNode(dev) ]);
}

function chartWithLegend(title, ser, chartOpts, legendDefs, titleExtra) {
	const defs = legendDefs || ser;
	/* 特殊分类：默认关着的那些（未知流量，按 ser 项的 cat 字段认）。它比
	 * 全部已识别流量加起来还大一截，默认画进来会把其余分类全压成贴底的
	 * 一条线；默认关掉、留在图例里等用户点开，两个用途都不丢。
	 *
	 * 传了它说明这张图要按下面的分层状态机走；没传就是普通多曲线图，
	 * 保持原来的开关语义（需求 8：其它一切保持现状）。 */
	const offCats = chartOpts.defaultOffCats || [];
	const tiered = offCats.length > 0;

	/* 纵轴值 A：默认状态（未知之外的全部顶层分类）下的纵轴最大值。
	 *
	 * 由调用方按**当前数据窗口**算好传进来（trend.js 的 appBlocks：已识别
	 * 分类里单条最大值 × 1.05）。同一份数据里 A 只认这一次，切图例不重算
	 * ——每切一次都按当前显示的那几条重算的话，单条曲线会撑满整幅图，
	 * 读者再也没法拿它和刚才看到的总体规模比高低（需求 2 / 3 / 6）。
	 *
	 * 窗口变了（切范围、概览每 5 秒刷新）时调用方算出的 topHint 自然跟着
	 * 变，A 随之更新：这里不自己判窗口，也就没有"旧 A 套在新数据上"的机会。 */
	const axisA = chartOpts.topHint > 0 ? chartOpts.topHint : 0;

	/* 默认视图（需求 1）：除 defaultOffCats 之外全部选中；没有
	 * defaultOffCats 时返回 null（= 全亮）。"回默认"这条路径必须用它，
	 * 不能读 LEGEND_STATE——那里存的是用户当前的选择，读出来就是原地踏步。 */
	const defaultPicked = function () {
		const off = chartOpts.defaultOffCats;
		if (!off || !off.length)
			return null;
		const p = {};
		ser.forEach(function (x) {
			if (off.indexOf(x.cat) < 0)
				p[x.label] = 1;
		});
		return p;
	};
	/* 分层状态机的位置（只对 tiered 图有意义）：
	 *   'default' — 需求 1：未知之外的全部顶层分类
	 *   'picked'  — 需求 2 / 3 / 6：只显示 picked 里那几个顶层分类
	 *   'unknown' — 需求 5：只显示特殊分类（未知流量）
	 * saved：进未知模式之前记下的 { mode, picked }，需求 5 的"恢复记忆"。 */
	let mode = 'default';
	let picked = defaultPicked();
	let saved = null;
	/* 恢复上次的选择。tiered 与普通图的 picked 形状不同，混用会让两套
	 * 语义互相污染，所以只在 tiered 一致时恢复。 */
	const st = LEGEND_STATE[title];
	if (st && st.tiered === tiered) {
		if (tiered) {
			mode = st.mode || 'default';
			picked = st.picked || defaultPicked();
			saved = st.saved || null;
		} else {
			picked = st.picked === undefined ? defaultPicked() : st.picked;
		}
	}
	const persist = function () {
		LEGEND_STATE[title] = {
			tiered: tiered, mode: mode, picked: picked, saved: saved
		};
	};
	const shownOf = function (sel) {
		if (sel === null)
			return ser;
		return ser.filter(function (x) { return !!sel[x.label]; });
	};
	/* 亮着的图例条数：图例与序列一一对应，从 defs 数最稳 */
	const litCount = function () {
		if (picked === null)
			return defs.length;
		return defs.filter(function (x) { return !!picked[x.label]; }).length;
	};
	/* 回默认视图（需求 4 的落点、双击、以及"选中的分类整块消失"的兜底） */
	const backToDefault = function () {
		mode = 'default';
		picked = defaultPicked();
		saved = null;
	};
	/* 需求 5 后半：从未知模式退回来，恢复点未知之前显示/隐藏的那一组 */
	const restoreSaved = function () {
		if (saved) {
			mode = saved.mode;
			picked = saved.picked;
			saved = null;
		} else {
			backToDefault();
		}
	};
	const plot = E('div', { 'class': 'appdpi-chart-plot' });

	const draw = function () {
		let shown = shownOf(picked);
		/* 选中的那几块在新数据里一个都没有了（应用停掉了、标签变了）：
		 * 回到默认视图，否则图例全暗、图上却是全量，两处说法打架。
		 * 状态一起改，不只改这一次的局部变量。 */
		if (picked !== null && !shown.length) {
			backToDefault();
			shown = shownOf(picked);
			persist();
		}
		while (plot.firstChild)
			plot.removeChild(plot.firstChild);
		/* 纵轴（需求 1 / 5 / 6）：
		 *   - 未知模式：topHint 清零，由 areaChart 按**未知自己**的最大值
		 *     定量程——它比全部已识别流量加起来还大，钉在 A 上会整条冲出
		 *     绘图区（需求 5："重绘纵轴最大值使未知流量不溢出"）；
		 *   - 其它模式（默认、只显示某个顶层分类）：钉在 A 上，不随图例变
		 *     （需求 6：从未知点回分类时精确回到 A，不是按当前曲线重算）。
		 * A 为 0（调用方没给 topHint）时退回"按当前显示的那几条自动算"。 */
		const paintOpts = (tiered && mode === 'unknown')
			? Object.assign({}, chartOpts, { topHint: 0 })
			: (tiered && axisA > 0
				? Object.assign({}, chartOpts, { topHint: axisA })
				: chartOpts);
		/* 兜底：真的一块都不剩时 areaChart 会画出一张空图，看上去像坏了 */
		plot.appendChild(areaChart(shown.length ? shown : ser, paintOpts));
		keys.forEach(function (k) {
			const dim = picked !== null && !picked[k.appdpiKeyLabel];
			k.classList.toggle('appdpi-key-dim', dim);
		});
	};

	const keys = defs.map(function (d) {
		const key = E('span', { 'class': 'appdpi-chart-key appdpi-key-toggle' }, [
			E('span', {
				'class': 'appdpi-chart-dot',
				'style': 'background:' + d.color
			}),
			E('span', {}, [ d.label ])
		]);
		key.appdpiKeyLabel = d.label;
		key.addEventListener('click', function () {
			const special = offCats.indexOf(d.cat) >= 0;
			if (!tiered) {
				/* 普通多曲线图（上下行、SYN/SYN-ACK…）：沿用原来的可叠加
				 * 开关，行为与外观都不变（需求 8）。
				 *   - 点亮着的、且亮着的不止一个 → 关掉它，其余不动；
				 *   - 点的是亮着的、且只剩它一个 → 回默认视图；
				 *   - 点的是暗的 → 加进来，亮着的全部保留。 */
				const lit = defs.filter(function (x) {
					return picked === null || !!picked[x.label];
				});
				const on = picked === null || !!picked[d.label];
				if (on && lit.length >= 2) {
					const next = {};
					lit.forEach(function (x) {
						if (x.label !== d.label)
							next[x.label] = 1;
					});
					picked = next;
				} else if (on) {
					backToDefault();
				} else {
					const next = {};
					lit.forEach(function (x) { next[x.label] = 1; });
					next[d.label] = 1;
					picked = next;
				}
				persist();
				draw();
				return;
			}
			if (special) {
				if (mode === 'unknown') {
					/* 需求 5 后半：再点一次未知流量 → 回到记忆之前的状态
					 * （之前是默认视图就回默认，之前只显示某两条就回那两条）。 */
					restoreSaved();
				} else {
					/* 需求 5 前半：先记住"当前显示/隐藏了哪些图例"，再只显示
					 * 未知、隐藏其余全部。纵轴在 draw 里按未知自己的量程重算，
					 * 不必也不能沿用 A（未知比已识别流量大一个量级）。 */
					saved = { mode: mode, picked: picked };
					mode = 'unknown';
					picked = {};
					picked[d.label] = 1;
				}
			} else if (mode === 'unknown') {
				/* 需求 6：正在显示未知时点任一顶层分类 → 隐藏未知、只显示刚点的
				 * 那个，纵轴回到 A（draw 里不再走 topHint: 0）。 */
				mode = 'picked';
				picked = {};
				picked[d.label] = 1;
			} else if (mode === 'default') {
				/* 需求 2：默认状态下点顶层分类 → 只显示该分类，隐藏其他所有曲线 */
				mode = 'picked';
				picked = {};
				picked[d.label] = 1;
			} else if (picked[d.label] && litCount() <= 1) {
				/* 需求 4：只显示唯一一个顶层图例时再点同一个 → 回默认视图
				 * （未知之外的全部顶层分类）。 */
				backToDefault();
			} else if (picked[d.label]) {
				/* 需求 3 的反向操作：亮着不止一个时点其中一个是关掉它，
				 * 与"点一下加一块"同一个开关 */
				delete picked[d.label];
			} else {
				/* 需求 3：只显示状态下点另一个顶层分类 → 叠加显示，
				 * 再点第三个就三条，依次类推。 */
				picked[d.label] = 1;
			}
			persist();
			draw();
		});
		key.addEventListener('dblclick', function () {
			/* 双击随时回默认视图（需求 4 的快捷方式）。有 defaultOffCats 时
			 * 不是全亮，否则双击一下未知流量又冒出来把图压扁 */
			backToDefault();
			persist();
			draw();
		});
		return key;
	});

	draw();
	/* 标题与图例各占一个盒子（h3 是两列 flex，见 appdpi.css 的
	 * .appdpi-chart-head）。图例需要**自己**成为折行的边界：折行发生在
	 * 图例容器内部时，每一行都从容器左边缘起排，第二行第一个图例就与
	 * 第一行第一个图例对齐；两者原来在同一个行内流里，第二行会退回 h3 的
	 * 左边缘，看上去贴到图表最左边。
	 *
	 * 标题包一层 span 是为了能对它单独设 flex（标题不许被图例挤压）——
	 * 裸文本是匿名 flex 项，CSS 选不中它。单行时位置不变：图例项仍是
	 * h3 里的行内盒子，vertical-align: middle 那套定位没有改。 */
	const head = [ title ];
	if (titleExtra)
		head.push(titleExtra);
	return E('div', { 'class': 'appdpi-chart-block' }, [
		E('h3', { 'class': 'appdpi-chart-head' }, [
			E('span', { 'class': 'appdpi-chart-title' }, head),
			E('span', { 'class': 'appdpi-chart-legend' }, keys)
		]),
		plot
	]);
}

function niceMax(max) {
	return niceScale(max).top;
}

/* 坐标轴上的数字：1.2K / 3.4M，别让"1234567"把左边挤掉一半 */
function axisNum(v, unit) {
	const a = Math.abs(v);
	let t;
	if (a >= 1e9)
		t = (v / 1e9).toFixed(1).replace(/\.0$/, '') + 'G';
	else if (a >= 1e6)
		t = (v / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
	else if (a >= 1e3)
		t = (v / 1e3).toFixed(1).replace(/\.0$/, '') + 'K';
	else if (a >= 10)
		t = String(Math.round(v));
	else if (a >= 1)
		t = v.toFixed(1).replace(/\.0$/, '');
	else
		t = v ? v.toFixed(2).replace(/0+$/, '').replace(/\.$/, '') : '0';
	return unit ? t + unit : t;
}

/* 直线折线：采样点之间直接连线，不做插值。
 *
 * 平滑曲线在两个采样点之间会画出采样时并不存在的形状（弧线、拐点），
 * 看趋势时容易读成"流量在缓慢爬升"。数据本身就是离散的采样，画成折线
 * 才是它的真实形状；需要平滑的地方（概览缩略图）另有开关。 */
function polylinePath(pts) {
	const n = pts.length;
	if (!n)
		return '';
	let d = 'M' + pts[0][0].toFixed(2) + ',' + pts[0][1].toFixed(2);
	for (let i = 1; i < n; i++)
		d += 'L' + pts[i][0].toFixed(2) + ',' + pts[i][1].toFixed(2);
	return d;
}

/* 单调三次插值（Fritsch–Carlson）生成平滑曲线。
 *
 * 5 分钟一个点在 1 小时视图里只有十几个点，直连折线看着是一个个尖角。
 * 普通的 Catmull-Rom 会过冲——峰值处冲出图外、谷值处穿到 0 以下，在一个
 * "在线用户数"的图上凭空画出 47 个用户是错的。单调插值保证曲线在每两个
 * 采样点之间不越过两端的值，既顺滑又不编造数据。
 */
function smoothPath(pts) {
	const n = pts.length;
	if (n < 2)
		return '';
	if (n === 2)
		return 'M' + pts[0][0] + ',' + pts[0][1] +
		       'L' + pts[1][0] + ',' + pts[1][1];

	const dx = [], m = [], t = [];
	for (let i = 0; i < n - 1; i++) {
		dx[i] = pts[i + 1][0] - pts[i][0];
		m[i] = dx[i] ? (pts[i + 1][1] - pts[i][1]) / dx[i] : 0;
	}
	t[0] = m[0];
	t[n - 1] = m[n - 2];
	for (let i = 1; i < n - 1; i++)
		t[i] = (m[i - 1] * m[i] <= 0) ? 0 : (m[i - 1] + m[i]) / 2;

	for (let i = 0; i < n - 1; i++) {
		if (m[i] === 0) {
			t[i] = 0;
			t[i + 1] = 0;
			continue;
		}
		const a = t[i] / m[i], b = t[i + 1] / m[i];
		const s = a * a + b * b;
		if (s > 9) {
			const tau = 3 / Math.sqrt(s);
			t[i] = tau * a * m[i];
			t[i + 1] = tau * b * m[i];
		}
	}

	let d = 'M' + pts[0][0].toFixed(2) + ',' + pts[0][1].toFixed(2);
	for (let i = 0; i < n - 1; i++) {
		const x0 = pts[i][0], y0 = pts[i][1];
		const x1 = pts[i + 1][0], y1 = pts[i + 1][1];
		const h = (x1 - x0) / 3;
		d += 'C' + (x0 + h).toFixed(2) + ',' + (y0 + t[i] * h).toFixed(2) +
		     ' ' + (x1 - h).toFixed(2) + ',' + (y1 - t[i + 1] * h).toFixed(2) +
		     ' ' + x1.toFixed(2) + ',' + y1.toFixed(2);
	}
	return d;
}

/* 面积趋势图：一条平滑曲线 + 半透明填充，带纵轴刻度与横轴时间。
 *
 * 调用方给共用时间轴（几张图对齐同一段横轴），悬停读数沿用同一套，形状换成
 * 引擎那种面积图。柱子的问题是数据一多就没法看——288 个采样点在
 * 1000px 宽里每根只有 3px，再加上分组间距，看起来是一排抖动的小竖线而
 * 不是趋势；面积图在这个密度下反而更清楚，轮廓就是趋势本身。
 *
 * 纵轴由 niceMax 定，数据落在 80%~95%；横轴刻度按跨度选时间格式。
 * viewBox 不拉伸（preserveAspectRatio 交给默认值），否则轴上的数字会被
 * 横向拉扁。
 */
/* 窄屏判定。图表高度要按屏宽调整：viewBox 固定 1000×190、width:100%，
 * 在 400px 的屏上等比缩放后实际高度只有 76px，趋势线挤成一条细带。
 *
 * 不能靠 CSS 给 svg 设 height：preserveAspectRatio 是默认的 xMidYMid
 * meet，图形会等比缩放到容器内、上下留白——容器高了，图形本身不变高。
 * 要真的变高只能改 viewBox 的高度，让图形按新的宽高比绘制。
 *
 * 用 matchMedia 而不是 window.innerWidth：前者在旋转屏幕、分屏时自动
 * 跟随，且与 CSS 的断点用同一个值（768px），两处不会漂移。 */
function narrowScreen() {
	try {
		return window.matchMedia('(max-width: 768px)').matches;
	}
	catch (e) {
		return false;
	}
}

function areaChart(series, opts) {
	opts = opts || {};
	const w = opts.width || 1000;
	/* 窄屏把 viewBox 高度翻倍：1000×380 在 400px 屏上缩放后是 152px，
	 * 与桌面端 190px 的观感接近。宽屏保持原值。 */
	const h = opts.height || (narrowScreen() ? 380 : 190);
	/* bare：概览页的缩略图用。不画网格与刻度——小图里那几条线和数字只会
	 * 把几十像素高的图形挤没，轮廓本身就是全部信息。 */
	const bare = !!opts.bare;
	const padL = bare ? 2 : (opts.padL || 52);
	const padR = bare ? 2 : 12;
	const padT = bare ? 4 : 10;
	const padB = bare ? 4 : 22;
	const plotW = w - padL - padR;
	const plotH = h - padT - padB;

	const live = (series || []).filter(function(s) {
		return (s.points || []).length > 0;
	});

	let xmin = Infinity, xmax = -Infinity, ymax = 0;
	live.forEach(function(s) {
		s.points.forEach(function(p) {
			if (p.x < xmin) xmin = p.x;
			if (p.x > xmax) xmax = p.x;
		});
	});
	if (opts.topHint > 0) {
		/* 轴顶已钉死，不再按当前显示的那几条重算 */
	}
	else if (opts.stack) {
		/* 堆叠时画的是"到这一层为止的累计"，轴顶必须按累计最大值算。
		 * 按单条最大值算的话，上面几层会顶出绘图区——在线用户图里
		 * IPv4 + IPv6 的合计明显高于 IPv4 单条，就是这么溢出的。
		 *
		 * noStack 的序列不进这层累计：它是一条独立的参照线，跟堆叠块
		 * 比高低才有意义（未知流量比全部已识别流量大一个数量级，混进
		 * 累计就把其余分类压成一条贴底的线）。 */
		const accM = {};
		live.forEach(function(s) {
			if (s.noStack) {
				s.points.forEach(function(p) {
					const v = Number(p.y) || 0;
					if (v > ymax)
						ymax = v;
				});
				return;
			}
			s.points.forEach(function(p) {
				accM[p.x] = (accM[p.x] || 0) + (Number(p.y) || 0);
				if (accM[p.x] > ymax)
					ymax = accM[p.x];
			});
		});
	}
	else {
		live.forEach(function(s) {
			s.points.forEach(function(p) {
				if (p.y > ymax) ymax = p.y;
			});
		});
	}
	if (opts.xmin !== undefined && opts.xmin < xmin) xmin = opts.xmin;
	if (opts.xmax !== undefined && opts.xmax > xmax) xmax = opts.xmax;

	const svg = svgEl('svg', {
		'viewBox': '0 0 ' + w + ' ' + h,
		'width': '100%',
		'role': 'img',
		'style': 'display:block; max-width:100%'
	});

	/* 空图不交一块空白：新装或刚清空 series 时，那看起来就是页面没加载出来。
	 * 画一行灰字说明"还没采到数据"。缩略图只有几十像素高，只放短句。 */
	if (!live.length || !(xmax > xmin)) {
		const txt = svgEl('text', {
			'x': w / 2,
			'y': h / 2,
			'text-anchor': 'middle',
			'dominant-baseline': 'middle',
			'fill': '#8a94a6',
			'font-size': bare ? 12 : 14
		});
		txt.textContent = bare ? _('Collecting…')
		                       : _('No history data yet, collecting data…');
		svg.appendChild(txt);
		return svg;
	}

	/* 轴顶按"最大值占 95%"反推。刻度步长仍用 niceScale 挑（1/2/2.5/5 这类，
	 * 标签才是整数），但轴顶不再必须是步长的整数倍——只收到 1/4 步长：
	 * 峰值 20、步长 5 时轴顶是 21.25 而不是 25，曲线占了 94% 而不是 80%。
	 * 顶端那条网格线落在轴顶下面一点点，标签只画到步长的整数倍，不会有
	 * "21.25 个用户"这种刻度。
	 *
	 * topHint 是**已经算好的轴顶**（调用方自己留余量）：图例切到单个分类时
	 * 若按它自己的最大值重算，曲线会撑满整幅图，再也没法和刚才看到的总体
	 * 比高低——归一化到每一块自己的量程，正是"单看都对、放在一起没法比"
	 * 的来源。给了它就不再乘 0.95 的余量，只按 1/4 步长向上收一点。 */
	const target = opts.topHint > 0 ? opts.topHint : ymax / 0.95;
	const scale = niceScale(target);
	const fineStep = scale.step / 4;
	const top = fineStep > 0
		? Math.ceil(target / fineStep - 1e-9) * fineStep
		: scale.top;
	const xOf = function(p) {
		return padL + ((p.x - xmin) / (xmax - xmin)) * plotW;
	};
	const yOf = function(v) {
		return padT + plotH - (Math.max(0, v) / top) * plotH;
	};

	/* 网格与纵轴刻度。刻度标签用左侧留白，不再往轴上叠半个字。
	 * 按步长的整数倍画：四等分会在轴顶 25 时印出 6.3/13/19 这种数字。 */
	/* 轴顶不再是步长的整数倍，最后一个刻度可能压在轴顶下面：向下取整，
	 * 否则 g*step 会大于 top，网格线跑到绘图区外面去 */
	const nTick = Math.floor(top / scale.step + 1e-9);
	for (let g = 0; g <= nTick && !bare; g++) {
		const v = g * scale.step;
		const y = yOf(v);
		svg.appendChild(svgEl('line', {
			'x1': padL, 'y1': y.toFixed(1), 'x2': w - padR, 'y2': y.toFixed(1),
			'stroke': 'rgba(148,163,184,0.18)', 'stroke-width': '1',
			'vector-effect': 'non-scaling-stroke'
		}));
		const t = svgEl('text', {
			'x': padL - 6, 'y': (y + 3.5).toFixed(1), 'text-anchor': 'end',
			'font-size': '10', 'fill': 'rgba(100,116,139,0.95)'
		});
		t.textContent = opts.fmtAxis ? opts.fmtAxis(v) : axisNum(v);
		svg.appendChild(t);
	}

	/* 横轴时间刻度。首尾两个标签贴边对齐，否则会被裁掉一半。
	 *
	 * 窗口跨天时（最近 24 小时就是这么画的）只写 HH:MM 会让两端看起来
	 * 像时间倒流：起点 19:08、终点 19:07，中间那 24 小时被藏起来了。
	 * 跨天时在当天第一个刻度上补 `MM-DD`，其余刻度保持 HH:MM。 */
	const span = xmax - xmin;
	const ticks = w >= 700 ? 6 : 4;
	const timeOf = opts.timeAxis || function(sec) {
		const d = new Date(sec * 1000);
		return String(d.getHours()).padStart(2, '0') + ':' +
		       String(d.getMinutes()).padStart(2, '0');
	};
	const dayKey = function(sec) {
		const d = new Date(sec * 1000);
		return (d.getFullYear() * 10000) + ((d.getMonth() + 1) * 100) + d.getDate();
	};
	const dayLabel = function(sec) {
		const d = new Date(sec * 1000);
		return String(d.getMonth() + 1).padStart(2, '0') + '-' +
		       String(d.getDate()).padStart(2, '0');
	};
	const multiDay = dayKey(xmin) !== dayKey(xmax);
	let prevDay = null;
	for (let i = 0; i <= ticks && !bare; i++) {
		const px = padL + (plotW * i) / ticks;
		const sec = xmin + (span * i) / ticks;
		const t = svgEl('text', {
			'x': px.toFixed(1), 'y': h - 6,
			'text-anchor': i === 0 ? 'start' : (i === ticks ? 'end' : 'middle'),
			'font-size': '10', 'fill': 'rgba(100,116,139,0.95)'
		});
		const key = dayKey(sec);
		let label = timeOf(sec);
		if (multiDay && prevDay !== key)
			label = dayLabel(sec) + ' ' + label;
		prevDay = key;
		t.textContent = label;
		svg.appendChild(t);
	}

	/* 先铺完所有填充再画线：后画的填充会盖住先画的线，多条线交叠时
	 * 就要分两轮画。
	 *
	 * stack：像 引擎那样把分量摞起来（IPv6 压在 IPv4 之上），这样图的
	 * 顶部轮廓就是总数，和标题里的"现在 25"对得上；各自从 0 起画的话，
	 * 两条曲线会互相盖住，读者还得自己做加法。上下行流量、SYN/SYN-ACK
	 * 这类并列关系的曲线不能用堆叠。 */
	const baseY = padT + plotH;
	/* 默认走平滑曲线；smooth: false 时退成折线。当前没有调用方这么传——
	 * 趋势页的流量构成图也改成平滑了，同一页几张图必须一个画法。 */
	const pathOf = function (pts) {
		return opts.smooth === false ? polylinePath(pts) : smoothPath(pts);
	};
	const acc = {};
	live.forEach(function(s) {
		let lowAll = true;
		const top = [], low = [];
		const stacked = opts.stack && !s.noStack;
		s.points.forEach(function(p) {
			const b = stacked ? (acc[p.x] || 0) : 0;
			if (stacked)
				acc[p.x] = b + p.y;
			top.push([ xOf(p), yOf(b + p.y) ]);
			low.push([ xOf(p), yOf(b) ]);
			if (b)
				lowAll = false;
		});
		const line = pathOf(top);
		if (!line)
			return;
		let d;
		if (lowAll) {
			d = line +
			    ' L' + top[top.length - 1][0].toFixed(2) + ',' + baseY.toFixed(2) +
			    ' L' + top[0][0].toFixed(2) + ',' + baseY.toFixed(2) + ' Z';
		}
		else {
			const rev = pathOf(low.slice().reverse());
			d = line + rev.replace(/^M/, 'L') + ' Z';
		}
		svg.appendChild(svgEl('path', {
			'd': d,
			'fill': s.color || '#06b6d4',
			'fill-opacity': s.noStack ? '0.08' : '0.20',
			'stroke': 'none'
		}));
	});
	const acc2 = {};
	live.forEach(function(s) {
		const stacked = opts.stack && !s.noStack;
		const pts = s.points.map(function(p) {
			const b = stacked ? (acc2[p.x] || 0) : 0;
			if (stacked)
				acc2[p.x] = b + p.y;
			return [ xOf(p), yOf(b + p.y) ];
		});
		const lineAttrs = {
			'd': pathOf(pts),
			'fill': 'none',
			'stroke': s.color || '#06b6d4',
			'stroke-width': '1.6',
			'stroke-linejoin': 'round',
			'stroke-linecap': 'round',
			'vector-effect': 'non-scaling-stroke'
		};
		/* 虚线只用于参考线（未知流量）：实线会被当成堆叠里的一层 */
		if (s.noStack) {
			lineAttrs['stroke-width'] = '1.4';
			lineAttrs['stroke-dasharray'] = '5 3';
		}
		svg.appendChild(svgEl('path', lineAttrs));
	});

	return withHover(svg, {
		w: w, h: h, xOf: xOf, live: live, xmin: xmin, xmax: xmax,
		stack: !!opts.stack, fmt: opts.fmt, timeFmt: opts.timeFmt
	});
}

function withHover(svg, ctx) {
	const wrap = E('div', { 'style': 'position:relative' });
	wrap.appendChild(svg);

	const tip = E('div', { 'class': 'appdpi-tip', 'style': 'display:none' });
	wrap.appendChild(tip);

	const marker = svgEl('rect', {
		'x': 0, 'y': 0, 'width': 1, 'height': ctx.h,
		'fill': 'rgba(148,163,184,0.55)',
		'style': 'display:none'
	});
	svg.appendChild(marker);

	/* 采样点的 x 集合：几条序列通常等长同 x，但仍按并集算，
	 * 缺点的序列在该槽位显示 '-' 而不是错误地取到邻居的值 */
	const xs = [];
	const seen = {};
	ctx.live.forEach(function(s) {
		(s.points || []).forEach(function(p) {
			if (!seen[p.x]) {
				seen[p.x] = 1;
				xs.push(p.x);
			}
		});
	});
	xs.sort(function(a, b) { return a - b; });

	const fmt = ctx.fmt || function(v) { return String(Math.round(v)); };
	const timeFmt = ctx.timeFmt || function(x) {
		const d = new Date(x * 1000);
		return d.toLocaleString();
	};

	const hide = function() {
		tip.style.display = 'none';
		marker.style.display = 'none';
	};

	const show = function(ev) {
		if (!xs.length)
			return;
		const r = svg.getBoundingClientRect();
		if (!r.width)
			return;
		const sx = (ev.clientX - r.left) / r.width * ctx.w;

		let best = 0, bestd = Infinity;
		for (let i = 0; i < xs.length; i++) {
			const d = Math.abs(ctx.xOf({ x: xs[i] }) - sx);
			if (d < bestd) {
				bestd = d;
				best = i;
			}
		}
		const x = xs[best];

		const lines = [ E('div', { 'class': 'appdpi-tip-time' }, [ timeFmt(x) ]) ];
		/* 堆叠图上画的是累计值，读数也必须给累计值：给原始值的话，
		 * 鼠标停在紫线（IPv4+IPv6 的合计）上，浮层却显示 IPv6 单独的
		 * 数，两者对不上，看着就像"提示数字和曲线高度不一致"。
		 * 累计顺序必须与绘制时完全一致，否则同一个 x 上算出来的位置不同。 */
		let accv = 0;
		ctx.live.forEach(function(s) {
			let v = null;
			(s.points || []).forEach(function(p) {
				if (p.x === x)
					v = p.y;
			});
			const base = accv;
			if (v !== null)
				accv += v;
			const shown = (v === null) ? null
				: (ctx.stack ? base + v : v);
			lines.push(E('div', { 'class': 'appdpi-tip-row' }, [
				E('span', {
					'class': 'appdpi-tip-dot',
					'style': 'background:' + (s.color || '#06b6d4')
				}),
				E('span', { 'class': 'appdpi-tip-name' }, [ s.label || '' ]),
				E('span', { 'class': 'appdpi-tip-val' },
					[ shown === null ? '-' : fmt(shown) ])
			]));
		});
		while (tip.firstChild)
			tip.removeChild(tip.firstChild);
		lines.forEach(function(l) { tip.appendChild(l); });
		tip.style.display = 'block';

		const px = ctx.xOf({ x: x }) / ctx.w * r.width;
		/* 靠右时把浮层翻到左边，否则会顶出容器被裁掉 */
		const nearRight = px > r.width * 0.62;
		tip.style.left = nearRight ? 'auto' : (px + 10) + 'px';
		tip.style.right = nearRight ? (r.width - px + 10) + 'px' : 'auto';
		tip.style.top = '4px';

		marker.setAttribute('x', (ctx.xOf({ x: x }) - 0.5).toFixed(1));
		marker.setAttribute('width', '1');
		marker.style.display = '';
	};

	svg.addEventListener('mousemove', show);
	svg.addEventListener('mouseleave', hide);
	return wrap;
}

/* 插件自己的样式表。只在用到它的页面加载，不会改到 LuCI 的其它页面——
 * 顶部标签那几条规则是全局选择器，注入到别的页面会把整站的标签栏一起改掉。 */
function styleLink() {
	/* 带版本参数。LuCI 的静态资源没有内容哈希，uhttpd 只发 ETag，
	 * 浏览器会按启发式缓存直接用旧的 CSS——样式改完、包也重装了、文件
	 * mtime 也更新了，页面还是老样子，排查时极容易误判成选择器写错。
	 * 用发版时注入的 ASSET_VER：升级包后 URL 变化，浏览器立刻取新样式，
	 * 同一版本内又能命中缓存，不必每次整页加载都重复下载。 */
	if (!window.__appdpiCssHref)
		window.__appdpiCssHref = L.resource('appdpi/appdpi.css') + '?v=' + ASSET_VER;
	return E('link', {
		'rel': 'stylesheet',
		'href': window.__appdpiCssHref
	});
}

/* 配置目录：策略、通道、对象库与时段都在这里。取自 UCI 而不是探测固定
 * 路径——目录可以改，探测的话改了之后面板往老地方写、引擎读新地方，
 * 两边各写各的，页面上看着正常但规则不生效。 */
function stateDir() {
	return paths().then(function (p) { return p.persist; });
}

/* 趋势采样点与流量日志的目录（可与配置目录不同） */
function seriesDir() {
	return paths().then(function (p) { return p.series; });
}

function trafficDir() {
	return paths().then(function (p) { return p.traffic; });
}

/* ---------- 历史序列（appdpi series） ---------- */

const SERIES_BIN = '/usr/bin/appdpi';

/* 一次 exec 的回复装得下多少秒的序列。
 *
 * 上限不在我们这边：LuCI 的 fs.exec 走 rpcd 的 file.exec，回复经 ubus
 * 传输，消息长度上限 256 KiB。超了不让读一半——ubus 直接回
 * UBUS_STATUS_NOT_SUPPORTED，LuCI 的 rpc 层抛出，页面只看到"命令没有
 * 正常返回"。实测（设备 5947b11，/ubus JSON-RPC）：
 *   窗口 6 小时 → 回复 92 KB，code 0
 *   窗口 24 小时 → 序列 299 KB，result [8]（NOT_SUPPORTED）
 * 同一个阈值换成 /bin/cat 也一样（262000 字节通过、262144 字节失败），
 * 与 appdpi 无关，是传输层的硬限。
 *
 * 6 小时一份：九条曲线、采样间隔最小 60 秒时是 360 点/条，约 80 KB，
 * 留三倍余量给将来的曲线与更密的采样。 */
const SERIES_CHUNK_SEC = 6 * 3600;

/* 窗口切成 [from, to] 片，按时间升序返回。切绝对时刻而不是用 --hours：
 * --hours 的右端永远是"现在"，切不出已经过去的那几段。 */
function seriesChunks(hours, now) {
	const begin = now - hours * 3600;
	const out = [];
	for (let t = now; t > begin; t -= SERIES_CHUNK_SEC)
		out.push({ from: Math.max(begin, t - SERIES_CHUNK_SEC), to: t });
	return out.reverse();
}

/* 多片结果并成一份：同名曲线的 data 按 x 去重后升序拼起来。
 *
 * 接缝处的那个点两片都会返回（series 的窗口两端都算在内），不去重会在
 * 图上多一个重复的 x。 */
function mergeSeries(parts) {
	const byName = {};
	const order = [];
	parts.forEach(function (arr) {
		(arr || []).forEach(function (c) {
			const name = c && c.name;
			if (!name)
				return;
			let one = byName[name];
			if (!one) {
				one = byName[name] = { name: name, data: [], seen: {} };
				order.push(name);
			}
			(Array.isArray(c.data) ? c.data : []).forEach(function (p) {
				if (!p || one.seen[p.x])
					return;
				one.seen[p.x] = 1;
				one.data.push({ x: p.x, y: p.y });
			});
		});
	});
	return order.map(function (name) {
		const one = byName[name];
		one.data.sort(function (a, b) { return a.x - b.x; });
		return { name: one.name, data: one.data };
	});
}

/* 相邻两点的最小间隔：同一份序列共用一条时间轴，取各曲线里最小的正间隔
 * 就是采样间隔。只有一条曲线、两个点隔着整段停机时，这个间隔等于缺口，
 * 此时不补点——没有旁证说明间隔是多少，猜一个只会画错。 */
function gapStep(series) {
	let step = 0;
	(series || []).forEach(function (s) {
		const pts = s.data || [];
		for (let i = 1; i < pts.length; i++) {
			const d = pts[i].x - pts[i - 1].x;
			if (d > 0 && (!step || d < step))
				step = d;
		}
	});
	return step;
}

/* 停机/未运行期间没有采样点，趋势图会把缺口两侧的点用平滑曲线连起来，
 * 看上去像那段时间一直有流量（建连趋势图最明显）。这里按采样间隔把缺口
 * 补成 0：没运行就是没流量。
 *
 * 只在两个真实点之间补，不往首尾之外延伸——首尾之外是"还没开始采集/已经
 * 不采集了"，硬补 0 会把未知说成已知。每条曲线只补自己的缺口：后加的指标
 * 在旧数据里可能没有字段，不能替别的指标补点。
 *
 * 引擎在启动时也会补点（series_fill_gap），但它只补当次停机、且旧版本
 * 漏了 SYN 这类后加通道；面板这层兜住已经落盘的历史缺口。 */
function fillSeriesGaps(series) {
	const step = gapStep(series);
	if (!(step >= 60 && step <= 3600))
		return series;
	(series || []).forEach(function (s) {
		const pts = s.data || [];
		if (pts.length < 2)
			return;
		const out = [ pts[0] ];
		for (let i = 1; i < pts.length; i++) {
			const prev = out[out.length - 1];
			const cur = pts[i];
			for (let x = prev.x + step; x < cur.x; x += step)
				out.push({ x: x, y: 0 });
			out.push(cur);
		}
		s.data = out;
	});
	return series;
}

/* 读一个窗口的历史序列，形状与单次 `appdpi series --json` 一致
 * （[{ name, data: [{x,y}] }]）。opts.apps 为真时取按应用的曲线。
 *
 * 返回 { series, error, chunks }：error 是 null | 'nodir' | 'exec' | 'json'。
 * 任何一片失败都整份报错，不拿部分数据画图——半个窗口的曲线看着和
 * "那段时间没流量"一模一样，比报错更误导。 */
function fetchSeries(dir, hours, opts) {
	opts = opts || {};
	if (!dir)
		return Promise.resolve({ error: 'nodir' });
	const now = opts.now || Math.floor(Date.now() / 1000);
	const chunks = seriesChunks(hours, now);

	const one = function (c) {
		const args = [ 'series', '--series-dir', dir,
		               '--from', String(c.from), '--to', String(c.to), '--json' ];
		if (opts.apps)
			args.push('--apps');
		/* 命令跑失败（非 0）与请求本身失败（拒绝、超时）都落到 null：
		 * 对页面来说都是"没拿到数据" */
		/* 分片取数在慢设备上要几百毫秒，给到 8 秒 */
		return execText([ SERIES_BIN ].concat(args), { timeout: 8000 });
	};

	return Promise.all(chunks.map(one)).then(function (rs) {
		const parts = [];
		for (let i = 0; i < rs.length; i++) {
			const r = rs[i];
			if (r == null)
				return { error: 'exec', chunks: chunks.length };
			try {
				const arr = JSON.parse(String(r).trim() || '[]');
				parts.push(Array.isArray(arr) ? arr : []);
			} catch (e) {
				return { error: 'json', chunks: chunks.length };
			}
		}
		return { series: fillSeriesGaps(mergeSeries(parts)),
		         error: null, chunks: chunks.length };
	});
}

/* 概览每类最多显示几行。和刷新间隔一样存浏览器本地：这是"我想看多少"的
 * 偏好，不是设备参数——写进 uci 会让每台电脑互相覆盖，还要为改个显示条数
 * 重启采集进程，代价完全不成比例。 */
/* 每张表显示多少行。首选 UCI 里的 panel_rows（随配置备份走，换设备不用
 * 重设）；页面没读到配置时退回 localStorage 里的旧值，再退回 10。
 *
 * 早先只有 localStorage：换个浏览器、换台设备就又回到默认值，而"我习惯看
 * 多少行"恰恰是最想带走的偏好之一。 */
const ROWS_DEFAULT = 10;
let cfgRows = 0;

function overviewRows() {
	if (cfgRows > 0)
		return cfgRows;
	try {
		const v = parseInt(window.localStorage.getItem(LS_ROWS) || '', 10);
		return (v > 0 && v <= 200) ? v : ROWS_DEFAULT;
	}
	catch (e) {
		return ROWS_DEFAULT;
	}
}

/* 页面 load() 读到 uci 后调它。传 0/空表示配置里没有这一项，
 * 继续用 localStorage 或默认值。 */
function setConfigRows(n) {
	const v = parseInt(n, 10);
	cfgRows = (v > 0 && v <= 200) ? v : 0;
	return overviewRows();
}

function setOverviewRows(n) {
	const v = parseInt(n, 10);
	try {
		if (v > 0 && v <= 200)
			window.localStorage.setItem(LS_ROWS, String(v));
		else
			window.localStorage.removeItem(LS_ROWS);
	}
	catch (e) {
		/* 隐私模式下 localStorage 不可写：用默认值即可，不影响页面 */
	}
	cfgRows = 0;
	return overviewRows();
}

/* 本插件各页面的基路径，形如 /cgi-bin/luci/admin/status/appdpi。
 *
 * 不能简单地"去掉路径最后一段"：概览页的路径就以 appdpi 结尾
 * （…/status/appdpi），去掉它会把链接指到 …/status/top，打开是 403。
 */
function baseUrl() {
	const m = window.location.pathname.match(/^(.*\/appdpi)(\/|$)/);
	if (m)
		return m[1];
	return window.location.pathname.replace(/\/[^/]+$/, '');
}

/* 设备页的返回目标：只接受本站 appdpi 内部路径，避免把 from 当开放重定向。
 * 进入设备页时把来源页（含 ?tab=...）放在 from 参数里；在设备页内继续点
 * 其它设备时沿用原有的 from，不把设备页本身当来源。 */
function safeSourceRoute(from) {
	if (typeof from !== 'string' || !from || from.charAt(0) !== '/')
		return '';
	const base = baseUrl();
	if (from !== base && from.indexOf(base + '/') !== 0)
		return '';
	return from;
}

function sourceRoute() {
	try {
		const q = new URLSearchParams(window.location.search || '');
		const from = safeSourceRoute(q.get('from'));
		if (from)
			return from;
		const base = baseUrl();
		const rel = window.location.pathname.slice(base.length);
		if (/^\/device(\/|$)/.test(rel))
			return base;
		return window.location.pathname + (window.location.search || '');
	}
	catch (e) {
		return '';
	}
}

function deviceUrl(opts) {
	opts = opts || {};
	const q = [];
	if (opts.ip)
		q.push('ip=' + encodeURIComponent(opts.ip));
	else if (opts.mac)
		q.push('mac=' + encodeURIComponent(opts.mac));
	if (opts.ip && opts.mac)
		q.push('mac=' + encodeURIComponent(opts.mac));
	if (opts.fam)
		q.push('fam=' + encodeURIComponent(opts.fam));
	const from = safeSourceRoute(opts.from) || sourceRoute();
	if (from)
		q.push('from=' + encodeURIComponent(from));
	return baseUrl() + '/device' + (q.length ? '?' + q.join('&') : '');
}

/* 设备 IP 一律链到设备详情页：那里有限速、阻断与在线时长，对端弹窗里再抄
 * 一份等于同一件事有两个入口。 */
/* "最近活动"：把时间戳说成"3 分钟前"而不是一串数字。
 *
 * 超出一周就退回绝对时间——"11 天前"这种说法对人没有意义，要查具体时刻
 * 还是得看日期。时钟不一致算出来是负数时按"刚刚"处理，不显示"-3 分钟前"。
 */
function fmtAgo(sec) {
	const t = Number(sec) || 0;
	if (!t)
		return '-';
	const now = Math.floor(Date.now() / 1000);
	let d = now - t;
	if (d < 0)
		d = 0;
	if (d < 60)
		return _('just now');
	if (d < 3600)
		return Math.floor(d / 60) + ' ' + _('min ago');
	if (d < 86400)
		return Math.floor(d / 3600) + ' ' + _('hours ago');
	if (d < 604800)
		return Math.floor(d / 86400) + ' ' + _('days ago');
	const dt = new Date(t * 1000);
	return dt.getFullYear() + '-' +
		String(dt.getMonth() + 1).padStart(2, '0') + '-' +
		String(dt.getDate()).padStart(2, '0') + ' ' +
		String(dt.getHours()).padStart(2, '0') + ':' +
		String(dt.getMinutes()).padStart(2, '0');
}

/* 包一层带 title 的单元格内容：悬停能看到精确时刻，列表里只有相对时间。 */
function ago(sec) {
	const label = fmtAgo(sec);
	const t = Number(sec) || 0;
	if (!t)
		return label;
	const dt = new Date(t * 1000);
	return E('span', {
		/* 窄列里 "刚刚" 会被逐字换行成两行，比不显示还难看。
		 * 单元格自己另有 appdpi-num（见 num()），这里再留一层：调用方
		 * 漏挂类时这一格仍然不会断。 */
		'style': 'white-space:nowrap',
		'title': dt.getFullYear() + '-' +
			String(dt.getMonth() + 1).padStart(2, '0') + '-' +
			String(dt.getDate()).padStart(2, '0') + ' ' +
			String(dt.getHours()).padStart(2, '0') + ':' +
			String(dt.getMinutes()).padStart(2, '0') + ':' +
			String(dt.getSeconds()).padStart(2, '0')
	}, [ label ]);
}

/* 地址原样返回，不插断行点。
 *
 * 完整 IPv6 有 39 个字符，以前会在冒号后面插断行点拆成 2–3 行；真机上
 * 读的人拼不回同一个地址，用户明确要求恢复单行显示。单行由
 * .appdpi-addr-v6 的 white-space:nowrap 保证：表格宁可占宽，也不拆地址。
 *
 * 保留这个函数是因为调用点很多（deviceLink、各详情页），签名不变；
 * IPv4 的行为与以前一致。 */
function addrEl(ip) {
	return String(ip == null ? '' : ip);
}

/* 一台设备的完整地址清单：addrs 去重，主地址（devices[].ip）排在最前，
 * v4 在 v6 之前。引擎按 MAC 合并行时可能把主地址从 addrs 里删掉，
 * 只渲染 addrs 会让主地址整条看不见——「概览」页就因此只显示了 v6。
 *
 * 输入 d 可能没有 addrs、没有 ip；返回字符串数组，不含空元素。去重按
 * 字符串完全相等，v4（不含冒号）与 v6 各自保持原有相对顺序。 */
function addrList(d) {
	const dev = d || {};
	const all = [];
	const add = function (a) {
		if (a == null)
			return;
		const s = String(a);
		if (!s || all.indexOf(s) >= 0)
			return;
		all.push(s);
	};
	/* 主地址先入列：它可能已经被引擎从 addrs 里删掉了 */
	add(dev.ip);
	if (Array.isArray(dev.addrs))
		dev.addrs.forEach(add);
	const v4 = [];
	const v6 = [];
	all.forEach(function (a) {
		if (a.indexOf(':') < 0)
			v4.push(a);
		else
			v6.push(a);
	});
	return v4.concat(v6);
}

/* 地址列：默认每族只画第一个地址，其余折叠。
 *
 * 需求（2026-11-20 核对）：设备有多个 v4/v6 时，默认只显示第一个活跃的
 * v4 与第一个 v6；该族还有隐藏地址就在最后一行的地址后加一个可点击的
 * " +"，点开后隐藏地址从该行下面依次展开，加号变 " −" 落在该族最末一行
 * 之后；点减号恢复折叠。每族只有一个地址时不出加号。
 *
 * engine 交上来的 addrs 是**全部在用地址**（详见 src/devrow.c），这里只
 * 决定画哪几行。展开状态只存内存：刷新页面回到折叠态，不写 UCI/localStorage
 * ——它是"看一眼"的临时操作，不是使用偏好。
 */
const ADDR_OPEN = {};

function addrGroups(d) {
	const dev = d || {};
	const list = Array.isArray(dev.addrs) ? dev.addrs.slice() : [];
	return {
		v4: list.filter(function (a) { return a.indexOf(':') < 0; }),
		v6: list.filter(function (a) { return a.indexOf(':') >= 0; })
	};
}

/* 设备在展开状态表里的键：优先 MAC（同一台机器换地址后仍是同一份状态），
 * 没有 MAC 时退回主地址。 */
function addrKey(d) {
	return (d && (d.mac || d.ip)) || '';
}

/* 画一整格地址（<td>）。makeLink(addr) 由调用方给：有的页面要跳详情、
 * 有的页面只显示纯文本。 */
function addrCell(d, makeLink) {
	const cell = E('td', { 'class': 'td' }, []);
	const key = addrKey(d);
	const groups = addrGroups(d);
	const link = makeLink || function (a) { return E('span', {}, [ addrEl(a) ]); };

	const draw = function () {
		while (cell.children.length)
			cell.removeChild(cell.children[0]);
		const open = ADDR_OPEN[key] || {};
		let lines = 0;

		/* 离线设备只写一行「离线设备」，不再把历史地址列在下面。
		 *
		 * 原来这里是「离线设备」标记 + 地址链接两行：地址仍在 --addr-hold
		 * 窗口内（默认 300 秒）时引擎还会把它交出来，面板就照画了。可这台
		 * 设备已经离线，列地址唯一的作用是让人以为它还在线；点开地址进的
		 * 还是"这个地址"的详情，而不是"这台机器最后一次长什么样"。
		 * 现在整行交给 makeLink(null)，由调用方画成指向设备详情页的链接，
		 * 历史 IP 在那一页里（引擎的 last_addrs，每族一个）。 */
		if (d && d.live === 0) {
			cell.appendChild(link(null));
			return;
		}

		['v4', 'v6'].forEach(function (fam) {
			const list = groups[fam];
			if (!list.length)
				return;
			const expanded = !!open[fam];
			const show = expanded ? list : list.slice(0, 1);
			show.forEach(function (a) {
				const row = E('div', fam === 'v6' ? {
					'class': 'appdpi-addr-v6',
					'style': 'opacity:.72; font-size:.92em'
				} : {}, [ link(a) ]);
				cell.appendChild(row);
				lines++;
			});
			/* 该族还有隐藏地址才出加减号；只有一条时什么都不加 */
			if (list.length <= 1)
				return;
			const last = cell.children[cell.children.length - 1];
			const btn = E('a', {
				'href': 'javascript:void(0)',
				'class': 'appdpi-addr-toggle',
				'title': expanded
					? _('Collapse the hidden IP addresses')
					: _('Expand the hidden IP addresses'),
				'click': function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					open[fam] = !expanded;
					ADDR_OPEN[key] = open;
					draw();
				}
			/* 两侧各留一个空格：既是点击区域，也让悬停时的下划线不贴着
			 * 地址末尾（部分主题会给链接画下划线） */
			}, [ expanded ? ' − ' : ' + ' ]);
			last.appendChild(btn);
		});

		/* 一个在用地址都没有 = 设备已离线（引擎在 dev_row_display 里把 ip
		 * 清空，不拿已回收的地址充数）。这里不能只画一个「-」：用户看不出
		 * 这台设备是"没有地址"还是"已经离线"，而两者的处置完全不同。
		 *
		 * 显示「离线设备」而不是历史 IP：地址是会被 DHCP 重新分配的，把
		 * 一台离线设备的历史地址显示出来，很可能与另一台在线设备的当前
		 * 地址相同——两行长得一样，用户点错是必然的。历史地址放在
		 * last_addrs 里，只在详情页用。 */
		if (!lines) {
			const label = _('Offline device');
			/* makeLink 由调用方给，签名是 makeLink(addr)。离线时没有地址
			 * 可传，但调用方可能不认第二个参数（概览页那个只接一个），
			 * 所以先试 link(null, label)，拿不到链接就退回纯文本——
			 * 宁可不可点，也不要抛异常让整页打不开。 */
			let node = null;
			if (makeLink) {
				try {
					node = link(null, label);
				}
				catch (e) {
					node = null;
				}
			}
			cell.appendChild(E('div', {}, [
				node || E('span', {}, [ label ])
			]));
		}
	};

	draw();
	return cell;
}

/* 「还在用」的判据：**以引擎的 live 为准**。
 *
 * 引擎那边是「最近 60 秒内有过流量，且（邻居表里有它 或 还有活跃连接）」，
 * 连续 180 秒没有流量才转离线（两门迟滞，避免间隔 61 秒的设备每分钟
 * 上下线）。它掌握连接表、邻居表与流量时间，判断比面板能看到的字段更全。
 * 面板原来自己算一套（还有连接或还有速率），于是同一个时刻两页能给出两个
 * 人数：设备详情按引擎的 live 说它离线，概览与在线用户按自己那套说它在线
 * ——后者数的是引擎已经不再更新的残留计数。
 *
 * 旧快照没有 live 字段时才回退到 conns/速率那套：只看 conns 会漏掉 UDP
 * （DNS 没有连接概念但速率不为零），只看速率会漏掉刚建好、还没跑满一个
 * 采样周期的连接。 */
function isOnline(d) {
	if (!d)
		return false;
	if (d.live !== undefined && d.live !== null)
		return !!d.live;
	return (d.conns || 0) > 0 || (d.in_bps || 0) > 0 || (d.out_bps || 0) > 0;
}

/* 设备有没有可显示的地址。
 *
 * 引擎偶尔会交出一行 ip 为空、addrs 也为空的设备：它靠 MAC 聚合出来的
 * 一行，有连接数或速率（所以 isOnline 判它在线），但一个地址都没有。
 * 这种行在表格里画不出地址，addrCell 会退回「离线设备」——于是「在线
 * 用户」页里冒出一行写着「离线设备」，自相矛盾。
 *
 * 判据与 addrCell 一致：主地址或 addrs 里至少有一个非空串。 */
function hasAddr(d) {
	if (!d)
		return false;
	if (d.ip && String(d.ip).trim())
		return true;
	return Array.isArray(d.addrs) && d.addrs.some(function (a) {
		return a && String(a).trim();
	});
}

/* 当前在线的设备。三个页面（概览的计数、概览的设备表、在线用户）必须用
 * 同一个判据，否则同一时刻两页会给出两个人数。
 *
 * 除了 isOnline 还要求有地址：没有地址的行画出来就是「离线设备」，放在
 * 「在线用户」页里自相矛盾。这类行是引擎按 MAC 聚合出的空壳（有连接数
 * 但地址还没解析出来），等地址解析出来自然会出现。 */
function onlineDevices(doc) {
	return ((doc && doc.devices) || []).filter(function (d) {
		return isOnline(d) && hasAddr(d);
	});
}


/* 累计上下行。优先用引擎写好的 `in_h`/`out_h`：同一台设备在任何页面拿到
 * 的是同一个串；各自拿字节数去格式化，会出现一边「1.18 MB」一边「1.2 MB」
 * 的情况。没有 h 字段（旧快照）时才自己格式化。 */
/* 快照多久没更新就算"停摆"。引擎默认 5 秒一份，60 秒足够判断——给这么宽
 * 是因为设备忙时一次写盘可能拖到十几秒，别把正常抖动报成故障。 */
const SNAPSHOT_STALE_S = 60;

/* 三个页面共用的健康判断。返回一组横幅（可能空）：
 *   down    读不到快照（服务没跑，或者根本没启用）
 *   stale   有快照但很久没更新
 *   partial 两份快照不是同一版（正在写新的一份，读到的是错开的中间态）
 *   geo     策略里有地理条件规则，但没加载地理库——这些规则永远不会命中
 *
 * now 可传：测试要构造"刚好过期"这类边界，靠真实时间不好写。 */
function health(doc, nowSec) {
	const out = [];
	const meta = (doc && doc.meta) || null;
	/* 从来没写过快照 = 还没采到数据；有快照但很久没更新 = 服务停了。
	 * 两者要分开说：前者是"等一下就有"，后者是"去看服务" */
	if (!meta || !Number(meta.ts)) {
		out.push({ 'kind': 'nodata',
			'text': _('No data collected yet. Refresh in a moment; if it stays empty, check whether the service is running.') });
		return out;
	}
	const now = Number(nowSec) || Math.floor(Date.now() / 1000);
	if (now - Number(meta.ts) > SNAPSHOT_STALE_S) {
		out.push({ 'kind': 'down',
			'text': _('The capture service is not running. Enable it under Settings → Engine, or check the system log.') });
	}
	/* 三份文件分三次 rename：读到一半时可能出现"一份新、两份旧"。只比
	 * devices 会漏掉 ips 那一份——按地址的明细与设备行对不上时，详情页的
	 * 数字看着就是错的，比缺一个横幅难查得多。 */
	const staleSeq = [ doc.devices_meta, doc.ips_meta ].filter(function (m) {
		return m && m.seq != null && meta.seq != null &&
			String(m.seq) !== String(meta.seq);
	});
	if (staleSeq.length) {
		out.push({ 'kind': 'partial',
			'text': _('Status files come from different snapshots (one of them is being rewritten). Refresh to resync.') });
	}
	if (!meta.lite && Number(meta.geo_rules) > 0 && !Number(meta.geoip)) {
		out.push({ 'kind': 'geo',
			'text': _('Some policy rules match on location, but no geo database is loaded, so they never match. Install and enable one under Settings.') });
	}
	return out;
}

/* 把 health() 的结果画成横幅。没有内容时返回 null，调用方直接 append 也不会
 * 多出一个空节点。 */
function banners(list) {
	if (!list || !list.length)
		return null;
	return E('div', { 'class': 'appdpi-banners' }, list.map(function (b) {
		return E('p', { 'class': 'appdpi-banner appdpi-banner-' + b.kind }, [ b.text ]);
	}));
}

function ioText(d) {
	const i = Number(d && d.in_bytes) || 0;
	const o = Number(d && d.out_bytes) || 0;
	return {
		down: (d && d.in_h) || fmtBytes(i),
		up: (d && d.out_h) || fmtBytes(o)
	};
}

/* 分族累计。不变式 v4 + v6 == 总流量（引擎保证），合计直接用两者相加，
 * 不另外取 in_bytes + out_bytes——两个来源各算一次，总有一个会对不上。 */
function famBytes(d) {
	const v4 = Number(d && d.v4_bytes) || 0;
	const v6 = Number(d && d.v6_bytes) || 0;
	return { v4: v4, v6: v6, total: v4 + v6 };
}

function deviceLink(ip) {
	if (!ip)
		return '-';
	return E('a', {
		'href': deviceUrl({ ip: ip })
	}, [ addrEl(ip) ]);
}

/* 域名做成可点：事实弹窗回答它属于哪个应用、哪些设备在用、连到哪些对端。 */
function domainCell(doc, domain) {
	return trafficDomainCell(doc, domain);
}

/* 对端 IP 做成可点：点开看这个地址上有哪些设备、跑什么应用。
 * 列表里同一个 IP 会出现在多行（每台设备一行），点哪一行都是同一个弹窗。 */
/* 应用判据查询。
 *
 * 应用库页只给出"这个应用有几条判据"，看不到判据本身——而判据才是复用
 * 规则库这件事的实际内容。
 *
 * 走引擎的 `appdpi rules` 而不是让前端读文件：rulepack 977 KB，超过 rpcd
 * 的 file.read 上限（实测 100 KB 能读、300 KB 就 Operation not supported），
 * 前端直接 fs.read 会拿到空串。引擎顺序扫一遍全文只要几毫秒。
 */
const RULEPACK_PATH = '/etc/appdpi/appdpi.rulepack';

/* ---- 用户自定义应用 ---------------------------------------------------
 *
 * 两个页面都要这份清单：应用库页列出来（增删改），策略页把自定义应用并进
 * 应用选择树（不然规则选不到自己定义的应用）。返回值的形状与「读不到」
 * 的语义只能有一份实现，所以放在这里。
 *
 * 走命令行 `custom list --json` 而不是读文件：文件是引擎的输入（legacy 行
 * 语法，含校验），页面再解析一遍就会有两份口径。返回 Promise：
 *   数组  读到了（空数组 = 还没有自定义应用）
 *   null  读不到（命令没授权 / 服务没起 / 输出不是合法 JSON）
 * 两者必须分开：「一条都没有」和「读不出来」在页面上是两件事，
 * 给出同一个空态时用户会以为自己的应用丢了。
 */
const USERPACK_PATH = '/etc/appdpi/user.rulepack';
let customAppsCache = null;

/* force：改过用户包之后要重新读。缓存的是 Promise 而不是结果——同时有
 * 两个人问只跑一次命令（策略页打开规则表单时容易触发） */
function customApps(force) {
	if (force)
		customAppsCache = null;
	if (!customAppsCache) {
		customAppsCache = execJson([ '/usr/bin/appdpi',
			'custom', 'list', '--userpack', USERPACK_PATH, '--json'
		]).then(function(doc) {
			return doc && Array.isArray(doc.apps) ? doc.apps : null;
		});
	}
	return customAppsCache;
}

function loadCriteria(appId) {
	return execJson([ '/usr/bin/appdpi',
		'rules', '--rulepack', RULEPACK_PATH, '--app', String(appId), '--json'
	]).then(function(doc) {
		return doc && Array.isArray(doc.rows) ? doc.rows : null;
	});
}

/* 每段挑出"看了就知道是什么"的列；其余列（段内下标、原始十六进制、
 * 注释）对读者没有意义，全摆出来反而看不清 */
const CRIT_FIELDS = {
	rules: [ 'type', 'match', 'pattern' ],
	hookers: [ 'trigger', 'trigger_value', 'cond1_offset', 'cond1_value',
	           'cond2_offset', 'cond2_value' ],
	ja3: [ 'fingerprint' ],
	exts: [ 'ext' ],
	rfcports: [ 'port' ],
	protocols: [ 'proto', 'signature', 'port' ],
	detectors: [ 'key_hex', 'first_byte_char' ],
	subkeys: [ 'main_domain', 'pattern', 'match' ]
};

const SEG_NAMES = {
	rules: _('Match rules'),
	hookers: _('Code signatures'),
	ja3: _('TLS fingerprints'),
	exts: _('URL suffixes'),
	rfcports: _('Well-known ports'),
	protocols: _('Protocol signatures'),
	detectors: _('First-byte tables'),
	subkeys: _('Sub-domain keys')
};

function appCriteriaModal(appId, appName) {
	const close = E('div', { 'class': 'right' }, [
		E('button', { 'class': 'btn', 'click': function () { ui.hideModal(); } }, [ _('Close') ])
	]);

	loadCriteria(appId).then(function(rows) {
		if (!rows || !rows.length) {
			ui.showModal(appName || ('#' + appId), [
				E('p', {}, [
					rows ? _('No rules for this application in the loaded rule pack. It may be identified by a built-in matcher instead.')
					     : _('Could not read the rule pack through the engine. The service may be stopped.')
				]),
				close
			], 'appdpi-modal');
			return;
		}

		const bySeg = {};
		rows.forEach(function (r) {
			(bySeg[r.s] || (bySeg[r.s] = [])).push(r);
		});

		const blocks = Object.keys(bySeg).map(function (seg) {
			const cols = bySeg[seg][0].f || [];
			const fields = (CRIT_FIELDS[seg] || []).filter(function (f) {
				return cols.indexOf(f) >= 0;
			});
			/* 不认识的段原样铺开前六列：换版后可能出现新段，
			 * 完全没有列名会渲染成空表 */
			const use = fields.length ? fields : cols.slice(0, 6);
			const tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, use.map(function (f) {
					return E('th', { 'class': 'th' }, [ f ]);
				}))
			]);
			bySeg[seg].forEach(function (r) {
				tbl.appendChild(E('tr', { 'class': 'tr' }, use.map(function (f) {
					const v = (r.v || [])[cols.indexOf(f)] || '';
					return E('td', { 'class': 'td' }, [ v || '-' ]);
				})));
			});
			return E('div', {}, [
				E('h4', {}, [ (SEG_NAMES[seg] || seg) + ' (' + bySeg[seg].length + ')' ]),
				scrollX(sortableTable(tbl))
			]);
		});

		ui.showModal((appName || ('#' + appId)) + ' · ' + _('Match criteria'),
			blocks.concat([ close ]), 'appdpi-modal');
	});
}

function peerCell(doc, ip) {
	return trafficPeerCell(doc, ip);
}

/* 应用列。第 4 个参数是域名库信息：字符串是名称，对象是 { name }。 */
function appCell(doc, names, appId, urlInfo) {
	const urlName = (typeof urlInfo === 'string')
		? urlInfo : (urlInfo && urlInfo.name);
	return trafficAppCell(doc, names, appId, urlName || null);
}

/* 活跃应用单元格：设备×应用的累计表里，属于该设备的非零 app_id 记录
 * 按 MAC 合并（没有 MAC 时退回 IP / addrs）。每个应用汇总最近活动时间与
 * 累计字节数，按最近活跃排在最前、同一时刻按字节数兜底，最多取 limit 个
 * （默认 5）。应用名可点开流量详情弹窗，以「、」分隔；没有活跃应用时显示
 * '-'。返回完整的 <td>，供「在线用户」与「在线设备」两张表共用。 */
function activeAppsCell(doc, dev, names, limit) {
	const ip = (dev && dev.ip) || '';
	const mac = (dev && dev.mac) || '';
	const addrs = (dev && Array.isArray(dev.addrs)) ? dev.addrs : [];
	const mine = function (x) {
		if (!x)
			return false;
		if (mac && x.mac)
			return x.mac === mac;
		return x.dev === ip || addrs.indexOf(x.dev) >= 0;
	};
	const max = (limit === undefined || limit === null) ? 5 : limit;

	const seen = {};
	((doc && doc.traffic_dev_apps) || []).forEach(function (a) {
		if (!mine(a) || !a.app_id)
			return;
		const e = seen[a.app_id] ||
			(seen[a.app_id] = { id: a.app_id, bytes: 0, last: 0 });
		e.bytes += Number(a.bytes) || 0;
		e.last = Math.max(e.last, Number(a.last) || 0);
	});

	const list = Object.keys(seen).map(function (k) { return seen[k]; });
	if (!list.length)
		return E('td', { 'class': 'td' }, [ '-' ]);

	/* 最近活跃的排最前；同一时刻按累计字节数，避免刷新时行序来回跳 */
	list.sort(function (a, b) {
		return (b.last - a.last) || (b.bytes - a.bytes);
	});

	/* 应用名做成可点：点开就能看到它连了哪些对端、访问了哪些域名 */
	const out = [];
	list.slice(0, max).forEach(function (e, i) {
		if (i)
			out.push('、');
		out.push(appLinkNode(appLabel(names, e.id), function () {
			trafficAppDetailModal(doc, e.id);
		}));
	});
	return E('td', { 'class': 'td' }, out);
}

/* 应用名与域名库名共用同一种链接节点。 */
function appLinkNode(label, onClick) {
	const attrs = { 'href': 'javascript:void(0)' };
	if (onClick)
		attrs.click = function (ev) {
			if (ev && ev.preventDefault)
				ev.preventDefault();
			return onClick();
		};
	return E('a', attrs, [ String(label) ]);
}

function urlAppCell(name, cat, onClick) {
	return appLinkNode(name, onClick);
}

/* 域名库是否在这次快照里真正生效。来源列、同名合并都只看这一个判据：
 * 没装数据包或设置里关掉时，traffic_urls 为空，页面不该多出任何“域名库”
 * 痕迹（文档 docs/architecture.md）。 */
function urlLibOn(doc) {
	return !!(doc && doc.meta && doc.meta.url_lib === 'ok');
}

/* ---------- 域名库条目：与应用完全对标 ----------
 *
 * 域名库补判出来的名称（如「飞塔」）没有应用号，进不了规则库的应用清单，
 * 但它确实是一个「应用」维度的东西：有流量、有设备、有域名、有对端。
 * 所以它的入口、链接样式、弹窗结构都向规则库应用看齐：
 *   - 应用表里同名条目合并成一个（「小米」不会出现两行）；
 *   - 弹窗标题是「名称 + 灰色类别」，没有 #编号（条目没有应用号）；
 *   - 正文三张表（在用的设备 / 域名 / 对端），内容可点；
 *   - 域名表有「来源」列，区分这条域名是规则库判出来的还是域名库补判的。
 *
 * 域名列表按需取：域名库整份 351 KB，超过 ubus file.exec 的 262144 字节
 * 上限，所以点开某个名称时只 exec `urlpack list --name`（输出约 1.5 KB）。 */
function urlLiveRow(doc, name) {
	const rows = (doc && doc.traffic_urls) || [];
	for (let i = 0; i < rows.length; i++)
		if (rows[i] && rows[i].name === name)
			return rows[i];
	return null;
}

function urlpackName(name, opts) {
	return execJson([ '/usr/bin/appdpi', 'urlpack', 'list', '--name', String(name) ], opts)
		.then(function(doc) {
			if (!doc || !Array.isArray(doc.urls) || !doc.urls.length)
				return null;
			const row = doc.urls[0];
			const cats = doc.cats || {};
			const cid = Number(row[1]) || 0;
			return {
				name: String(row[0]),
				cat_id: cid,
				cat: cats[cid] || '',
				domains: (row[2] || []).map(String)
			};
		}, function() { return null; });
}

/* 流量详情/概览/设备页共用的应用行：累计 traffic_apps + 累计 traffic_urls；
 * 同名按名称合并，设备/域名计数取累计关系表给出的下界。 */
function trafficAppItems(doc) {
	const names = buildAppNames(doc);
	const items = (doc.traffic_apps || []).map(function(a) {
		return {
			app_id: a.app_id,
			label: appLabel(names, a.app_id),
			devs: Number(a.devs) || 0,
			domains: Number(a.domains) || 0,
			flows: Number(a.flows) || 0,
			conns: Number(a.live) || 0,
			bytes: Number(a.bytes) || 0,
			down: Number(a.in_bytes) || 0,
			up: Number(a.out_bytes) || 0,
			last: Number(a.last) || 0
		};
	});
	const byLabel = {};
	items.forEach(function(it) { byLabel[it.label] = it; });
	(doc.traffic_urls || []).forEach(function(r) {
		const flows = Number(r.flows) || 0;
		const conns = Number(r.live) || 0;
		const bytes = Number(r.bytes) || 0;
		const down = Number(r.in_bytes) || 0;
		const up = Number(r.out_bytes) || 0;
		const last = Number(r.last) || 0;
		const devs = Number(r.devs) || 0;
		const domains = Number(r.domain_count) || 0;
		const hit = byLabel[r.name];
		if (hit) {
			hit.url = r;
			hit.flows += flows;
			hit.conns += conns;
			hit.bytes += bytes;
			hit.down += down;
			hit.up += up;
			if (last > (Number(hit.last) || 0))
				hit.last = last;
			hit.devs = Math.max(Number(hit.devs) || 0, devs);
			hit.domains = Math.max(Number(hit.domains) || 0, domains);
			return;
		}
		const it = {
			url_name: r.name,
			url: r,
			label: r.name,
			devs: devs,
			domains: domains,
			flows: flows,
			conns: conns,
			bytes: bytes,
			down: down,
			up: up,
			last: last
		};
		items.push(it);
		byLabel[r.name] = it;
	});
	items.sort(function(x, y) {
		if ((Number(y.last) || 0) !== (Number(x.last) || 0))
			return (Number(y.last) || 0) - (Number(x.last) || 0);
		return (Number(y.bytes) || 0) - (Number(x.bytes) || 0);
	});
	return items;
}

/* 库里的域名可能带规则类型前缀（full: 精确、keyword: 子串），来自
 * v2fly 语法。界面显示与流量聚合都只认域名本身，前缀在这里剥掉。 */
function bareRule(s) {
	const t = String(s == null ? '' : s);
	if (t.slice(0, 5) === 'full:')
		return t.slice(5);
	if (t.slice(0, 8) === 'keyword:')
		return t.slice(8);
	return t;
}

/* 域名属于某个库里主域名：相等，或以「.」结尾的后缀（www.fortinet.com 与
 * fortinet.com 是同一条目；nottiktokv.com 不算）。 */
function domainUnder(domain, libDomain) {
	if (!domain || !libDomain)
		return false;
	if (domain === libDomain)
		return true;
	return domain.length > libDomain.length &&
		domain.slice(-(libDomain.length + 1)) === '.' + libDomain;
}

/* 某个域名在域名库里对应的中文名；不认识返回 null。 */
function urlNameForDomain(doc, domain) {
	if (!domain || !urlLibOn(doc))
		return null;
	const rows = (doc && doc.traffic_urls) || [];
	for (let i = 0; i < rows.length; i++) {
		const ds = (rows[i] && rows[i].domains) || [];
		for (let k = 0; k < ds.length; k++)
			if (ds[k] && domainUnder(String(domain), String(ds[k].domain)))
				return rows[i].name;
	}
	return null;
}

/* 库里一条主域名在本次快照里的合计流量：按后缀汇总域名行。 */
function urlTrafficFor(doc, live, libDomain) {
	const out = { bytes: 0, flows: 0, down: 0, up: 0 };
	const ds = (live && Array.isArray(live.domains)) ? live.domains : [];
	ds.forEach(function(x) {
		if (x && x.domain && domainUnder(String(x.domain), bareRule(libDomain))) {
			out.bytes += Number(x.bytes) || 0;
			out.flows += Number(x.flows) || 0;
			out.down += Number(x.in_bytes) || 0;
			out.up += Number(x.out_bytes) || 0;
		}
	});
	return out;
}

/* 流量详情的区域/归属清单：直接取引擎累计的 traffic_regions / traffic_isps。 */
function trafficGroupItems(doc, kind) {
	const sec = kind === 'isp'
		? (doc && doc.traffic_isps)
		: (doc && doc.traffic_regions);
	if (!Array.isArray(sec))
		return null;
	return sec.map(function(r) {
		return {
			name: (r && r.name) ? String(r.name) : _('Unknown'),
			devCount: Number(r && r.devs) || 0,
			conns: Number(r && r.conns) || 0,
			peers: Number(r && r.peers) || 0,
			flows: Number(r && r.flows) || 0,
			bytes: Number(r && r.bytes) || 0,
			down: Number(r && r.in_bytes) || 0,
			up: Number(r && r.out_bytes) || 0,
			last: Number(r && r.last) || 0
		};
	});
}

function trafficDomainItems(doc) {
	return ((doc && doc.traffic_domains) || []).map(function(d) {
		return {
			domain: d.domain,
			app_id: Number(d.app_id) || 0,
			url_name: d.url_name || null,
			conns: Number(d.live) || 0,
			hits: Number(d.hits) || 0,
			bytes: Number(d.bytes) || 0,
			down: Number(d.in_bytes) || 0,
			up: Number(d.out_bytes) || 0,
			last: Number(d.last) || 0,
			cdn: d.cdn || '',
			devs: Number(d.devs) || 0
		};
	});
}

function trafficPeerItems(doc) {
	return ((doc && doc.traffic_peers) || []).slice();
}

function trafficPortItems(doc) {
	return ((doc && doc.traffic_ports) || []).map(function(p) {
		return {
			port: Number(p.port) || 0,
			conns: Number(p.conns) || 0,
			flows: Number(p.flows) || 0,
			devs: Number(p.devs) || 0,
			bytes: Number(p.bytes) || 0,
			down: Number(p.in_bytes) || 0,
			up: Number(p.out_bytes) || 0,
			last: Number(p.last) || 0,
			appId: Number(p.app_id) || 0,
			app: p.name || ''
		};
	});
}

/* 域名库条目的详情弹窗：累计域名行来自 traffic_urls，设备/对端明细来自事实集。 */
function urlNameModal(doc, entry, opts) {
	opts = opts || {};
	const name = entry && entry.name ? String(entry.name) : '';
	const live = urlLiveRow(doc, name);
	const allDomains = !!opts.allDomains;
	const rawDomains = !!opts.rawDomains;
	const libDomains = (entry && entry.domains) || [];
	const inLib = function(domain) {
		return libDomains.some(function(d) {
			return domainUnder(String(domain), bareRule(d));
		});
	};
	const match = function(f) {
		return f.url_name === name ||
			(Number(f.app_id) === 0 && f.domain && inLib(f.domain));
	};
	const modal = factModalOpen(name, [ factLoadingBlock() ]);
	return loadModalFacts(doc, { url: name, limit: factQueryLimit(doc) }, match)
		.then(function(res) {
			if (res.unavailable) {
				factModalReplace(modal, name, factUnavailableBlocks());
				return;
			}
			const list = res.list;
			const tableDoc = res.doc;
			const limit = factLimit(tableDoc);
			const showGeo = geoLoaded(doc);
			const domRows = [];
			libDomains.forEach(function(d) {
				const t = urlTrafficFor(tableDoc, live, d);
				if (!allDomains && !(t.bytes > 0 || t.flows > 0))
					return;
				domRows.push({
					label: rawDomains ? String(d) : bareRule(d),
					raw: rawDomains,
					bytes: t.bytes,
					down: t.down,
					up: t.up,
					flows: t.flows
				});
			});
			const devs = factAgg(list, function(f) { return f.mac || f.dev; });
			const peers = factAgg(list, function(f) { return f.peer; });
			const blocks = [];
			if (entry && entry.cat)
				blocks.push(E('p', { 'class': 'cbi-section-descr' }, [
					_('Category') + ': ' + entry.cat
				]));
			blocks.push(E('p', { 'class': 'cbi-section-descr' }, [ factSummary(list) ]));
			blocks.push.apply(blocks, factTable(tableDoc, _('Domains'),
				[ _('Domain'), _('Total Downstream Traffic'), _('Total Upstream Traffic') ],
				domRows, function(x) {
					return [ x.raw ? x.label : domainCell(tableDoc, x.label),
					         num(fmtBytes(x.down), Number(x.down) || 0), num(fmtBytes(x.up), Number(x.up) || 0) ];
				}, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Devices in use'),
				factDeviceHeaders(tableDoc),
				devs, function(u) { return factDeviceCells(tableDoc, u); }, limit));
			blocks.push.apply(blocks, factTable(tableDoc, _('Peers'),
				[ _('Peer') ].concat(showGeo ? [ _('Location') ] : [], [ _('Total Downstream Traffic'), _('Total Upstream Traffic'), _('Last Activity') ]),
				peers, function(p) {
					const row = [ peerCell(tableDoc, p.peer) ];
					if (showGeo)
						row.push(p.loc || '-');
					row.push(num(fmtBytes(p.down), Number(p.down) || 0), num(fmtBytes(p.up), Number(p.up) || 0), num(fmtAgo(p.last), Number(p.last) || 0));
					return row;
				}, limit));
			factModalReplace(modal, name, blocks);
		});
}

function head(title, ctlEl) {
	const kids = [ E('h2', {}, [ title ]) ];
	if (ctlEl)
		kids.push(E('div', { 'class': 'appdpi-head-ctl' }, [ ctlEl ]));
	return E('div', { 'class': 'appdpi-head' }, kids);
}

function page(children) {
	return E('div', { 'class': 'appdpi-page' }, children);
}

/* ---------- 提示条（Toast） ---------- */

/* 插件自己的提示条：钉在浏览器窗口底部，不随页面滚动，也不吃 LuCI 主题的
 * 样式（颜色、圆角、阴影全部内联）。原来用的是 ui.addNotification，它把
 * 提示插在网页最上方——页面一长，保存完设置得滚回顶部才看得见，等于没有。
 *
 * 堆叠按「屏幕」而不是「文档」算：容器固定在窗口底部，flex 方向取
 * column-reverse（第一项贴底、后加的排在上面），新提示 append 到末尾就出现
 * 在上一条的上方；旧提示消失时剩下的自然往下补位。
 */
const TOAST_MS = 5000;
const TOAST_FADE_MS = 250;

let toastBox = null;
let toastList = [];

function later(fn, ms) {
	/* 浏览器里 window.setTimeout 就是全局那个；测试把 window 换成桩，
	 * 这里跟着用，才能在不真等 5 秒的情况下断言"到点会收"。 */
	if (typeof window !== 'undefined' && window && window.setTimeout)
		return window.setTimeout(fn, ms);
	return setTimeout(fn, ms);
}

function toastRoot() {
	if (toastBox)
		return toastBox;
	toastBox = E('div', { 'class': 'appdpi-toasts' });
	toastBox.style.position = 'fixed';
	toastBox.style.left = '50%';
	toastBox.style.bottom = '24px';
	toastBox.style.transform = 'translateX(-50%)';
	toastBox.style.display = 'flex';
	toastBox.style.flexDirection = 'column-reverse';
	toastBox.style.alignItems = 'center';
	toastBox.style.gap = '8px';
	toastBox.style.zIndex = '21000';
	toastBox.style.pointerEvents = 'none';
	toastBox.style.maxWidth = '92vw';
	if (typeof document !== 'undefined' && document && document.body)
		document.body.appendChild(toastBox);
	return toastBox;
}

/* 一条提示。msg 可以是字符串，也可以是已经造好的节点（视图里都是
 * E('p', ...)）；kind 只影响左侧色条与类名。 */
function toast(msg, kind) {
	const k = (kind === 'warning' || kind === 'danger' || kind === 'error')
		? kind : 'info';
	const tone = (k === 'danger' || k === 'error') ? 'danger'
		: (k === 'warning' ? 'warning' : 'info');
	const node = (typeof msg === 'string') ? E('p', {}, [ msg ]) : msg;
	const box = E('div', { 'class': 'appdpi-toast appdpi-toast-' + tone }, [ node ]);
	box.style.background = 'rgba(20, 20, 20, 0.92)';
	box.style.color = '#fff';
	box.style.borderRadius = '4px';
	box.style.padding = '10px 18px';
	box.style.fontSize = '14px';
	box.style.lineHeight = '1.45';
	box.style.boxShadow = '0 6px 24px rgba(0, 0, 0, 0.35)';
	box.style.borderLeft = '3px solid ' + (tone === 'danger' ? '#ff6b6b'
		: tone === 'warning' ? '#ffc107' : 'transparent');
	box.style.maxWidth = 'min(560px, 92vw)';
	box.style.wordBreak = 'break-word';
	box.style.pointerEvents = 'auto';
	box.style.opacity = '1';
	box.style.transition = 'opacity ' + TOAST_FADE_MS + 'ms ease';
	if (node && node.style)
		node.style.margin = '0';
	toastRoot().appendChild(box);
	const rec = { el: box, kind: k, dismiss: function () { dismissToast(rec); } };
	toastList.push(rec);
	rec.timer = later(function () { dismissToast(rec); }, TOAST_MS);
	return rec;
}

function dismissToast(rec) {
	if (!rec || toastList.indexOf(rec) < 0)
		return;
	toastList.splice(toastList.indexOf(rec), 1);
	if (rec.el)
		rec.el.style.opacity = '0';
	later(function () {
		const el = rec.el;
		if (!el)
			return;
		if (el.parentNode && el.parentNode.removeChild)
			el.parentNode.removeChild(el);
		else if (toastBox && toastBox.removeChild)
			toastBox.removeChild(el);
		/* 容器空了就收掉，别在页面上留一层看不见的固定定位 */
		if (toastBox && !toastBox.children.length && toastBox.parentNode &&
		    toastBox.parentNode.removeChild) {
			toastBox.parentNode.removeChild(toastBox);
			toastBox = null;
		}
	}, TOAST_FADE_MS);
}

return baseclass.extend({
	page: page,
	head: head,
	styleLink: styleLink,
	toast: toast,
	toastMs: TOAST_MS,
	fmtBytes: fmtBytes,
	fmtRate: fmtRate,
	fmtDuration: fmtDuration,
	fmtStamp: fmtStamp,
	svgEl: svgEl,
	buildAppNames: buildAppNames,
	appLabel: appLabel,
	baseUrl: baseUrl,
	deviceUrl: deviceUrl,
	safeSourceRoute: safeSourceRoute,
	sourceRoute: sourceRoute,
	appCell: appCell,
	activeAppsCell: activeAppsCell,
	urlAppCell: urlAppCell,
	trafficAppItems: trafficAppItems,
	trafficDomainItems: trafficDomainItems,
	trafficGroupItems: trafficGroupItems,
	trafficPeerItems: trafficPeerItems,
	trafficPortItems: trafficPortItems,
	fillSeriesGaps: fillSeriesGaps,
	urlLibOn: urlLibOn,
	urlNameForDomain: urlNameForDomain,
	urlTrafficFor: urlTrafficFor,
	urlpackName: urlpackName,
	urlNameModal: urlNameModal,
	areaChart: areaChart,
	chartWithLegend: chartWithLegend,
	loadDhcp: loadDhcp,
	dhcpHostByMac: dhcpHostByMac,
	dhcpHostByIp: dhcpHostByIp,
	findDevice: findDevice,
	ouiLoaded: ouiLoaded,
	cdnLoaded: cdnLoaded,
	geoLoaded: geoLoaded,
	mfgTooltip: mfgTooltip,
	mfgNode: mfgNode,
	mfgCell: mfgCell,
	getAlias: getAlias,
	setAliasCache: setAliasCache,
	saveAlias: saveAlias,
	devAlias: devAlias,
	devRawHost: devRawHost,
	devLabelTip: devLabelTip,
	devLabel: devLabel,
	devLabelCell: devLabelCell,
	niceMax: niceMax,
	axisNum: axisNum,
	peerCell: peerCell,
	appCriteriaModal: appCriteriaModal,
	customApps: customApps,
	USERPACK: USERPACK_PATH,
	domainCell: domainCell,
	deviceLink: deviceLink,
	addrEl: addrEl,
	addrList: addrList,
	addrCell: addrCell,
	addrGroups: addrGroups,
	isOnline: isOnline,
	health: health,
	banners: banners,
	onlineDevices: onlineDevices,
	ioText: ioText,
	famBytes: famBytes,
	buildFactsQueryArgv: buildFactsQueryArgv,
	factQueryLimit: factQueryLimit,
	queryFactsStrict: queryFactsStrict,
	queryColdFacts: queryColdFacts,
	loadModalFacts: loadModalFacts,
	trafficAppDetailModal: trafficAppDetailModal,
	trafficUrlDetailModal: trafficUrlDetailModal,
	trafficDomainDetailModal: trafficDomainDetailModal,
	trafficPeerDetailModal: trafficPeerDetailModal,
	trafficPortDetailModal: trafficPortDetailModal,
	trafficGroupDetailModal: trafficGroupDetailModal,
	trafficProtoDetailModal: trafficProtoDetailModal,
	trafficAppCell: trafficAppCell,
	trafficDomainCell: trafficDomainCell,
	trafficPeerCell: trafficPeerCell,
	trafficPortCell: trafficPortCell,
	trafficGroupCell: trafficGroupCell,
	fmtAgo: fmtAgo,
	ago: ago,
	num: num,
	loadSnapshot: loadSnapshot,
	loadMeta: loadMeta,
	/* 两个判据要跨页面共用：设备选择表靠 hasAddr 丢掉没有身份的行，
	 * 在线用户/概览靠 isOnline 决定谁算在线 */
	isOnline: isOnline,
	hasAddr: hasAddr,
	fillTable: fillTable,
	scrollX: scrollX,
	repaint: repaint,
	scrollSnapshot: scrollSnapshot,
	scrollKeyOf: scrollKeyOf,
	scrollRestore: scrollRestore,
	sortableTable: sortableTable,
	pageSize: pageSize,
	refreshDeferred: refreshDeferred,
	stateDir: stateDir,
	seriesDir: seriesDir,
	trafficDir: trafficDir,
	paths: paths,
	loadUci: loadUci,
	readFile: function (path, opts) {
		return readDoc(fs, path, opts);
	},
	fetchDoc: fetchDoc,
	readText: readText,
	execText: execText,
	execJson: execJson,
	exists: exists,
	hasHttpApi: function (f) { const F = f || fs; return typeof F.read_direct === 'function' && typeof F.exec_direct === 'function'; },
	invalidatePaths: invalidatePaths,
	seriesChunks: seriesChunks,
	fetchSeries: fetchSeries,
	overviewRows: overviewRows,
	setConfigRows: setConfigRows,
	setOverviewRows: setOverviewRows,
	lockHeight: lockHeight,
	refreshEnabled: refreshEnabled,
	refreshInterval: refreshInterval,
	setRefreshEnabled: setRefreshEnabled,
	setRefreshInterval: setRefreshInterval,
	control: control,
	poll: poll
});
