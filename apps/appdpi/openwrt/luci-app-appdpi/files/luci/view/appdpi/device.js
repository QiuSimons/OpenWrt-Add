'use strict';
'require fs';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';


/*
 * 单台设备详情：流量概况、连接信息、对端概况、应用分布。
 *
 * 与全局页读同一份状态文档，只是按 ip 过滤。过滤放在面板侧是因为引擎已经在
 * 一份文档里给出了带设备维度的数据（devices / traffic_dev_apps / 事实集），
 * 再让引擎为每台设备各写一份文件，会变成设备数份的写放大，没有必要。
 *
 * 本页的格式化函数与 overview.js 是同一套实现的副本：LuCI 的自定义模块
 * require 路径没有官方范本可对照，不凭猜测写，宁可重复这几行。
 */


/* 返回按钮：回到**上一页**，不是固定回概览。
 *
 * 进这一页的入口不止一个——概览的应用/域名/区域表、在线用户列表、设备
 * 详情里的地址、流量详情里的设备列，点哪都能到这儿。固定跳概览会把用户
 * 从他来的地方拽走，还得再点回去。history.back() 与浏览器后退键等价；
 * 没有上一页时（直接粘链接打开）退化成概览页。 */
function backLink() {
	/* 来源页由设备链接带过来（含 ?tab=...）。不用 history.back()：它可能
	 * 恢复会话过期前缓存下的页面，旧的 LuCI session ID 会把「返回」变成
	 * 会话过期提示；显式跳转会让页面重新加载，拿到当前会话。 */
	let from = '';
	try {
		from = aui.safeSourceRoute(new URLSearchParams(
			window.location.search || '').get('from'));
	}
	catch (e) { from = ''; }
	return E('a', {
		'href': from || L.url('admin/status/appdpi'),
		'class': 'appdpi-backlink'
	}, [ _('← Back') ]);
}

/* 协议名要能点开详情时得先有名字。这里只在少数几个常见协议上做链接，
 * 认不出的照旧显示数字——点开一个只有一行"没有数据"的弹窗没有意义。 */
const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6' };

/* policy.jsonl / channels.jsonl 是一行一个对象的追加日志，坏行跳过而不是
 * 让整页报错：文件正在被写的时候读到半行是正常现象。 */
function parseLines(raw) {
	if (!raw)
		return [];
	const out = [];
	String(raw).split('\n').forEach(function (line) {
		const l = line.trim();
		if (!l)
			return;
		try {
			out.push(JSON.parse(l));
		} catch (e) {
			/* 半行：下次刷新就正常了 */
		}
	});
	return out;
}

/* lite 版没有策略与执行层，状态文档里会带 meta.lite:true。 */
function isLiteDoc(doc) {
	return Boolean(doc && doc.meta && doc.meta.lite);
}

/* 状态文档读不到或没有 meta 时，用 version 输出兜底：lite 引擎输出
 * "appdpi <版本> (lite)"。命令失败/超时都按完整版处理，避免把功能藏起来。 */
function probeLite() {
	return Promise.race([
		Promise.resolve().then(function () {
			return fs.exec('/usr/bin/appdpi', [ 'version' ]);
		}),
		new Promise(function (r) { setTimeout(function () { r(null); }, 2000); })
	]).then(function (res) {
		return Boolean(res && typeof res.stdout === 'string' &&
			res.stdout.indexOf('(lite)') >= 0);
	}).catch(function () {
		return false;
	});
}



function cell(content, cls) {
	return E('td', { 'class': cls || 'td' }, [ content ]);
}

function queryArg(name) {
	const m = new RegExp('[?&]' + name + '=([^&]*)').exec(window.location.search);
	return m ? decodeURIComponent(m[1]) : null;
}

/* 一条明细行是否属于当前视图。
 * 主路径是从某个 IP 点进来：明细只算**这个地址自己**的流量——同一台机器的
 * v4 与 v6 是两个地址、两条流量账，合在一起看不出点的是谁。
 * 只有 ?mac=（设备详情页的设备列表）才按整台设备聚合，fam 再筛一层族。 */
function rowMatches(ctx, row) {
	const dev = row && row.dev;
	if (!dev)
		return false;
	if (ctx.ip)
		return dev === ctx.ip;
	const fam = String(dev).indexOf(':') >= 0 ? '6' : '4';
	if (ctx.fam && fam !== ctx.fam)
		return false;
	if (ctx.mac && row.mac)
		return row.mac === ctx.mac;
	return false;
}

/* 设备页域名库应用行要用的关系明细按地址向引擎查：有 ip 参数只查这个
 * 地址；按 mac 进入时从 devices 段找出同一台设备（同 MAC、符合 fam）的
 * 全部地址并行查询，再按 flow_id 去重合并。 */
function deviceFactIps(doc, ip, mac, fam) {
	if (ip)
		return [ ip ];
	const out = [];
	if (!mac || !doc)
		return out;
	(doc.devices || []).forEach(function (d) {
		if (!d || d.mac !== mac)
			return;
		const addrs = [ d.ip ]
			.concat(Array.isArray(d.addrs) ? d.addrs : [])
			.concat(Array.isArray(d.last_addrs) ? d.last_addrs : []);
		addrs.forEach(function (a) {
			if (!a)
				return;
			const af = String(a).indexOf(':') >= 0 ? '6' : '4';
			if (fam && af !== fam)
				return;
			if (out.indexOf(a) < 0)
				out.push(a);
		});
	});
	return out;
}

function loadDeviceFacts(doc, ip, mac, fam) {
	const ips = deviceFactIps(doc, ip, mac, fam);
	if (!ips.length)
		return Promise.resolve([]);
	return Promise.all(ips.map(function (addr) {
		return aui.queryColdFacts({ dev: addr, limit: 512 });
	})).then(function (parts) {
		const seen = {};
		const rows = [];
		parts.forEach(function (part) {
			(part || []).forEach(function (f) {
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
		return rows;
	}).catch(function () { return []; });
}

/* 备注名编辑弹窗：绑定键优先用当前设备的 MAC，没有有效 MAC 时退回
 * 页面打开时的 IP；输入框预填已生效的备注名，留空保存就删除。保存只
 * commit UCI，不重启引擎，成功后交给调用方重画当前页。 */
function openAliasModal(view, dev, onSaved) {
	const rawMac = (dev && dev.mac) || (view && view.mac) || '';
	const mac = String(rawMac).trim();
	const hasMac = !!mac && mac !== '-';
	const ip = String((view && view.ip) || (dev && dev.ip) || '').trim();
	const bindKey = hasMac ? mac : ip;
	if (!bindKey) {
		aui.toast(E('p', {}, [
			_('Cannot set an alias: this page has neither a MAC nor an IP address.')
		]), 'warning');
		return;
	}
	const bindType = hasMac ? 'MAC' : 'IP';
	const current = aui.getAlias(hasMac ? mac : '', ip || bindKey);

	const input = E('input', {
		'type': 'text',
		'class': 'cbi-input-text',
		'value': current,
		'placeholder': _('Leave empty to clear the custom alias.'),
		'style': 'width:100%'
	});
	const saveBtn = E('button', {
		'class': 'btn cbi-button cbi-button-action',
		'click': function (ev) {
			if (ev && ev.preventDefault)
				ev.preventDefault();
			const val = String(input.value || '').trim();
			saveBtn.disabled = true;
			return aui.saveAlias(bindKey, val).then(function () {
				ui.hideModal();
				aui.toast(E('p', {}, [ _('Alias saved.') ]));
				if (typeof onSaved === 'function')
					return onSaved();
			}).catch(function (e) {
				saveBtn.disabled = false;
				aui.toast(E('p', {}, [
					_('Save failed:') + ' ' + (e && e.message ? e.message : e)
				]), 'error');
			});
		}
	}, [ _('Save') ]);

	ui.showModal(_('Device Alias'), [
		E('p', { 'class': 'cbi-section-descr' }, [
			_('Bind to') + '：' + bindType + ' ' + bindKey
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ _('Alias') ]),
			E('div', { 'class': 'cbi-value-field' }, [
				input,
				E('div', { 'class': 'cbi-value-description' }, [
					_('Leave empty to clear the custom alias.')
				])
			])
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': function () { ui.hideModal(); } },
				[ _('Cancel') ]),
			' ',
			saveBtn
		])
	], 'appdpi-modal');
}

return view.extend({
	load() {
		/* 入口参数：mac + fam 是主路径（一台设备的 v4 与 v6 是两个地址，
		 * 按地址过滤在双栈设备上会把另一族也算进来）；ip 保留给旧链接与
		 * 查不到 MAC 的设备。 */
		const self = this;
		this.ip = queryArg('ip');
		this.mac = queryArg('mac');
		this.fam = queryArg('fam');
		return Promise.all([
			aui.loadSnapshot(fs),
			aui.loadUci(),
			aui.stateDir(),
			aui.loadDhcp()
		]).then(function (r) {
			const dir = r[2];
			const doc = (r[0] && typeof r[0] === 'object') ? r[0] : null;
			/* 只有域名库应用行还需要关系明细；未装/未开域名库时不为这一页
			 * 发起查询。明细统一经 ctl.sock 按需查询，不再读取事实快照。 */
			const needFacts = (self.ip || self.mac) && doc &&
				doc.traffic_urls && doc.traffic_urls.length;
			const factsP = needFacts
				? loadDeviceFacts(doc, self.ip, self.mac, self.fam)
				: Promise.resolve([]);
			/* lite 版没有策略与通道，也不装对应页面；不读这两份文件，
			 * 免得 ACL 精简后出现无意义的权限拒绝。
			 *
			 * 状态文档有 meta 时直接采用其中的 lite 标记；停服或快照缺失
			 * （没有 meta）时靠 version 输出兜底，不能默认按完整版渲染，
			 * 否则 lite 用户会看到用不了的策略入口。 */
			const liteP = (doc && doc.meta)
				? Promise.resolve(isLiteDoc(doc))
				: probeLite();
			return liteP.then(function (lite) {
				return Promise.all([
					lite ? Promise.resolve(null)
					     : aui.readText(dir + '/policy.jsonl', { fs: fs }),
					lite ? Promise.resolve(null)
					     : aui.readText(dir + '/channels.jsonl', { fs: fs }),
					factsP
				]).then(function (x) {
				uci.unload('appdpi');
				return { raw: r[0], uci: r[1], dir: dir, pol: x[0], chn: x[1],
				         facts: x[2] || [], lite: lite };
				});
			});
		});
	},

	parse(raw) {
		if (!raw)
			return null;
		/* loadSnapshot 已经解析成对象；旧引擎的回退路径仍给字符串 */
		if (typeof raw === 'object')
			return raw;
		try {
			return JSON.parse(raw);
		}
		catch (e) {
			return null;
		}
	},

	notFound(msg) {
		return E('div', { 'class': 'cbi-section' }, [
			E('em', {}, [ msg ]),
			E('p', {}, [ backLink() ])
		]);
	},

	/* 概况磁贴。这一页是按**单个地址**打开的：速率、时延、MSS、重传、
	 * 在线时长都取该地址自己的那份（引擎的 ips 段）；只有「IPv4/IPv6 累计」
	 * 是该设备的 MAC 口径——它回答的是"这台机器这一族一共跑了多少"。
	 * 旧引擎没有 ips 段时整块退回设备行，页面不至于空掉。 */
	profileSection(dev, ip, doc) {
		const self = this;
		const src = ip || dev;
		/* 入口没带 fam 时按**打开的那个地址**判断族：设备行的 ip 恒为主地址
		 * （v4），拿它判断会把 v6 页面判成 v4。 */
		const opened = self.ip || (ip && ip.ip) || dev.ip;
		const fam = self.fam || (String(opened).indexOf(':') >= 0 ? '6' : '4');
		/* hi：从哪个族点进来，就把那一行的底色标出来——同一台设备的 v4 与
		 * v6 是两个数，用户需要知道自己正在看哪一半 */
		/* title 放整串原文：等宽磁贴里长值会被省略号截断（一条 39 字符的
		 * IPv6 在 150px 的格子里放不下），悬停时还能看到完整值。 */
		const box = function(label, value, tip) {
			const text = (value == null) ? '' : String(value);
			return E('div', { 'class': 'ifacebox' }, [
				E('div', { 'class': 'ifacebox-head' }, [ label ]),
				E('div', { 'class': 'ifacebox-body',
				           'title': (tip !== undefined) ? tip : text }, [ value ])
			]);
		};

		/* 只有装了 OUI 库、且这台设备正常命中厂商时才用「制造商」磁贴
		 * 替换 MSS：总磁贴数保持不变，两行布局才不会被挤散。随机 MAC 与
		 * 查不到厂商的设备照旧显示 MSS。 */
		const showMfgTile = aui.ouiLoaded(doc) &&
			!!(dev.mfg && !dev.mfg_laa && dev.mfg !== 'Randomized MAC');

		/* 「历史 IP」磁贴：离线设备不在 ips 段里（那段只含活跃地址），
		 * 拿 opened 会得到空值——真机上点离线设备进去，这个磁贴是空的。
		 *
		 * 引擎的 last_addrs 是设备最后一次在线时的地址，每族各一个
		 * （v4 一个、v6 一个）。只显示这两个：一台设备历史上可能攒下
		 * 十几个临时 v6 地址，全列出来既占地方也没人看。
		 *
		 * 在线设备没有 last_addrs（引擎只给离线设备填），退回 opened。 */
		/* 离线设备用 last_addrs（引擎记的最后一刻地址，每族一个）；
		 * 在线设备没有 last_addrs，用 addrs（当前在用地址，也是每族至少
		 * 一个）。退回 opened 只兜住"连 addrs 都没有"的旧快照。 */
		const histAddrs = (Array.isArray(dev.last_addrs) && dev.last_addrs.length)
			? dev.last_addrs
			: (Array.isArray(dev.addrs) && dev.addrs.length
				? dev.addrs
				: (opened ? [ opened ] : []));
		/* 按族拆开：v4 与 v6 各占一个磁贴。
		 *
		 * 原来两个地址挤在同一个磁贴里，v6 是 nowrap 的，v4 跟在后面就
		 * 连成一行「192.168.123.2022408:8226:...」，读不出是两个地址。
		 * 拆成两个磁贴后各占一行，也才能给 v6 单独标「IPv6」。
		 *
		 * 在线设备只显示**当前打开那一族**：从 v4 地址点进来，页面上出现
		 * 一个 IPv6 磁贴会让人以为自己在看 v6 的账，而这一页的速率、时延、
		 * 连接数全是那个 v4 地址自己的。离线设备两族都显示——它已经不在
		 * 线，这一页是"这台机器最后一次长什么样"，两族一起看才有意义。 */
		const online = !!dev.live;
		const histV4 = histAddrs.filter(function (a) { return a.indexOf(':') < 0; });
		const histV6 = histAddrs.filter(function (a) { return a.indexOf(':') >= 0; });
		const showV4 = !online || fam === '4';
		const showV6 = !online || fam === '6';
		const addrTile = function (label, list, nowrap) {
			return E('div', { 'class': 'ifacebox' }, [
				E('div', { 'class': 'ifacebox-head' }, [ label ]),
				E('div', { 'class': 'ifacebox-body',
				           'title': list.join('\n') },
				  list.length
					? list.map(function (a) {
						return E('div', { 'class': nowrap ? 'appdpi-addr-v6' : '' }, [ a ]);
					  })
					: [ '-' ])
			]);
		};
		/* 标题按在线状态分：在线设备的地址是**当前**地址，叫「历史 IPv4」
		 * 会让人以为它已经不用了；离线设备的才是历史地址。
		 *
		 * 没有该族地址时整块不出现：一个写着「-」的 IPv6 磁贴只会让人
		 * 以为 v6 数据丢了，而这台设备本来就没用过 v6。 */
		const ipTiles = [];
		if (showV4 && histV4.length)
			ipTiles.push(addrTile(online ? _('IPv4') : _('Historical IPv4'),
			                      histV4, false));
		if (showV6 && histV6.length)
			ipTiles.push(addrTile(online ? _('IPv6') : _('Historical IPv6'),
			                      histV6, true));

		/* 分族累计只画**打开的那一族**。
		 *
		 * 地址磁贴离线设备两族都列（它最后一次在线时的 v4 与 v6），但累计
		 * 是"这一族一共跑了多少"：从 v6 地址点进来却并排放一个 IPv4 累计，
		 * 那个数跟这一页的速率、连接数不是同一族，读起来要来回确认。离线
		 * 设备也照同一规则，只留打开那一族——另一族的累计在它自己的页面里。
		 * v6 累计为 0 时同样不画：空磁贴像数据丢了。 */
		const famB = aui.famBytes(dev);
		/* 从地址点进来的（?ip=...&fam=N，或在线设备那一行）只画那一族；
		 * 离线设备按 MAC 进来时没有 fam——这时按它**历史地址有哪几族**
		 * 决定，只有 v6 历史的机器不会冒出一个 0 的 IPv4 累计。 */
		const famGiven = !!(self.fam || (ip && ip.ip) || (online && self.ip));
		let totalFams;
		if (famGiven) {
			totalFams = [ fam ];
		}
		else {
			totalFams = [];
			if (histV4.length)
				totalFams.push('4');
			if (histV6.length)
				totalFams.push('6');
		}
		const totalTiles = [];
		totalFams.forEach(function (f) {
			if (f === '4')
				totalTiles.push(box(_('IPv4 Total'), aui.fmtBytes(famB.v4)));
			else if (famB.v6 > 0)
				totalTiles.push(box(_('IPv6 Total'), aui.fmtBytes(famB.v6)));
		});

		/* 三个实时量只在设备在线时出现。
		 *
		 * 离线设备的速率与连接数恒为 0——那是"没有数据"，不是"零流量"。
		 * 画一个 0 Kbps 的磁贴会让人以为这台设备此刻真的没在传，而它其实
		 * 已经下线了。在线时才画，并加「实时」前缀：它们随每次刷新变，
		 * 而相邻的累计、在线时长是历史值，不标出来会以为速率也是累计的
		 * 一部分。 */
		const liveTiles = dev.live ? [
			box(_('Live Download Rate'), aui.fmtRate(src.in_bps)),
			box(_('Live Upload Rate'), aui.fmtRate(src.out_bps)),
			box(_('Live Connections'),
			    String(src.conns != null ? src.conns : 0))
		] : [];

		/* 会话质量只画在线设备。这两段时延与 MSS/重传是排查期的诊断量：
		 * 在线时它们说明"此刻握手快不快、有没有在重传"；设备一下线，这
		 * 些数就停在最后一次样本上，还并排显示就成了历史残留——看着像
		 * 这台机器现在还在重传 47 次。 */
		const qualityTiles = online ? [
			/* 时延拆两段：Handshake RTT 是服务端段（SYN → SYN+ACK），
			 * Client Delay 是客户端段（SYN+ACK → ACK），两段之和是
			 * 完整三次握手。没有样本时写 "-"，不写 0 ms——「没测到」
			 * 与「零延迟」是两件不同的事。 */
			box(_('Handshake RTT'), (src.rtt_ms != null)
				? (src.rtt_ms.toFixed(1) + ' ms') : '-'),
			box(_('Client Delay'), (src.clnt_ms != null)
				? (src.clnt_ms.toFixed(1) + ' ms') : '-'),
			/* MSS 是客户端 SYN 声明的值：同一台设备可能同时有以太网与
			 * 隧道连接，引擎按流取平均，这里原样显示整数。厂家磁贴出现
			 * 时让出这一格，保持总磁贴数不变。 */
			showMfgTile ? null : box(_('MSS'), (src.mss != null)
				? (String(src.mss) + ' B') : '-'),
			box(_('Retransmissions'), String(src.retrans || 0))
		].filter(Boolean) : [];

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Traffic Overview') ]),
			E('div', { 'class': 'ifacebox-grid' }, ipTiles.concat([
				box(_('Hostname'), aui.devLabel(dev), aui.devLabelTip(dev) || undefined),
				box(_('MAC'), dev.mac || '-'),
				showMfgTile
					? box(_('Manufacturer'), dev.mfg,
					      aui.mfgTooltip(dev.mfg, dev.mfg_raw, false))
					: null,
				box(_('Total Download'), aui.ioText(src).down),
				box(_('Total Upload'), aui.ioText(src).up)
			].filter(Boolean), totalTiles, liveTiles.concat([
				box(_('Online Time'), aui.fmtDuration(src.online_ms))
			], qualityTiles)))
		]);
	},

	appsSection(doc, names, facts) {
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, [ _('Application') ]),
				E('th', { 'class': 'th' }, [ _('Active Connection Count') ]),
				E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
			])
		]);

		/* 应用分布的清单 = 规则库的设备应用 + 域名库识别到这台设备的条目。
		 * 同名（小米）合并成一行，只显示一个，与应用分布页同一口径。 */
		const list = [];
		const byName = {};
		(doc.traffic_dev_apps || []).forEach(function(a) {
			if (!rowMatches(this, a))
				return;
			const nm = aui.appLabel(names || {}, a.app_id);
			const row = { app_id: a.app_id, name: nm, url_name: null,
			              flows: a.flows != null ? a.flows : 0,
			              conns: a.conns != null ? a.conns : 0,
			              bytes: a.bytes || 0,
			              down: a.in_bytes || 0, up: a.out_bytes || 0,
			              last: a.last };
			if (nm && byName[nm]) {
				byName[nm].flows += row.flows;
				byName[nm].conns += row.conns;
				byName[nm].bytes += row.bytes;
				byName[nm].down += row.down;
				byName[nm].up += row.up;
				return;
			}
			if (nm)
				byName[nm] = row;
			list.push(row);
		}, this);
		if (aui.urlLibOn(doc)) {
			/* 域名库条目没有累计设备表：按事实集（本机最近关系）归并，
			 * 与弹窗同一来源；连接列仍只数当前活跃事实。 */
			const urlMap = {};
			(facts || []).forEach(function(f) {
				if (!f || !f.url_name || !rowMatches(this, f))
					return;
				const e = urlMap[f.url_name] || (urlMap[f.url_name] = {
					flows: 0, conns: 0, bytes: 0, down: 0, up: 0, last: 0
				});
				e.flows++;
				if (f.active)
					e.conns++;
				e.bytes += Number(f.bytes) || 0;
				e.down += Number(f.down) || 0;
				e.up += Number(f.up) || 0;
				e.last = Math.max(e.last, Number(f.last) || 0);
			}, this);
			Object.keys(urlMap).forEach(function(name) {
				const u = urlMap[name];
				if (byName[name]) {
					byName[name].bytes += u.bytes || 0;
					byName[name].down += u.down || 0;
					byName[name].up += u.up || 0;
					return;
				}
				const row = { app_id: 0, name: name, url_name: name,
				              flows: u.flows, conns: u.conns,
				              bytes: u.bytes, down: u.down, up: u.up,
				              last: u.last };
				byName[name] = row;
				list.push(row);
			});
		}
		const rows = list.map(function(a) {
			return [
				cell(a.url_name
					? aui.urlAppCell(a.url_name, null, function() {
						return aui.trafficUrlDetailModal(doc, a.url_name);
					})
					: aui.appCell(doc, names || {}, a.app_id)),
				aui.num(String(a.conns || 0)),
				aui.num(aui.fmtBytes(a.down), a.down),
				aui.num(aui.fmtBytes(a.up), a.up),
				aui.num(aui.ago(a.last), a.last)
			];
		});

		aui.fillTable(tbl, rows, E('em', {}, [ _('No application data') ]));

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Application Distribution') ]),
			aui.scrollX(tbl)
		]);
	},

	peersSection(doc, names) {
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, [ _('Peer') ]),
				E('th', { 'class': 'th' }, [ _('Application') ]),
				E('th', { 'class': 'th' }, [ _('Active Connection Count') ]),
				E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Location') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
			])
		]);

		const rows = (doc.traffic_peers || []).filter(function(p) {
			return rowMatches(this, p);
		}, this).map(function(p) {
			return [
				cell(aui.trafficPeerCell(doc, p.peer)),
				cell(aui.appCell(doc, names, p.app_id)),
				aui.num(String(p.conns || 0)),
				aui.num(aui.fmtBytes(p.in_bytes), p.in_bytes),
				aui.num(aui.fmtBytes(p.out_bytes), p.out_bytes),
				cell(p.loc || '-'),
				aui.num(aui.ago(p.last), p.last)
			];
		});

		aui.fillTable(tbl, rows, E('em', {}, [ _('No peer data') ]));

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Peer Overview') ]),
			aui.scrollX(tbl)
		]);
	},

	flowsSection(doc, names, lite) {
		const protoName = function(n) {
			switch (Number(n)) {
			case 6: return 'TCP';
			case 17: return 'UDP';
			case 1: return 'ICMP';
			case 58: return 'ICMPv6';
			default: return String(n);
			}
		};

		lite = Boolean(lite || isLiteDoc(doc));
		const heads = [
			E('th', { 'class': 'th' }, [ _('Peer') ]),
			E('th', { 'class': 'th' }, [ _('Protocol') ]),
			E('th', { 'class': 'th' }, [ _('Port') ]),
			E('th', { 'class': 'th' }, [ _('Application') ]),
			E('th', { 'class': 'th' }, [ _('Domain') ]),
			E('th', { 'class': 'th' }, [ _('Location') ]),
			E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
			E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
			E('th', { 'class': 'th' }, [ _('Duration') ])
		];
		if (!lite)
			heads.push(E('th', { 'class': 'th' }, [ _('Rule action') ]));
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, heads)
		]);

		/* 断开一条连接：删 conntrack 表项。这是破坏性操作，先确认——
		 * 用户点错一次可能正好断掉自己正在传的文件 */
		const dropFlow = function(dev, f) {
			const args = [ 'flow', 'remove', '--ip', dev, '--peer', f.peer ];
			if (f.dport)
				args.push('--dport', String(f.dport));
			ui.showModal(_('Disconnect'), [
				E('p', {}, [ _('Disconnect this connection? The device will have to reconnect.') ]),
				E('p', { 'class': 'cbi-value-description' },
					[ dev + ' → ' + f.peer + ':' + f.dport ]),
				E('div', { 'class': 'right' }, [
					E('button', {
						'class': 'btn',
						'click': ui.hideModal
					}, [ _('Cancel') ]),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-negative',
						'click': function () {
							ui.hideModal();
							fs.exec('/usr/bin/appdpi', args).then(function (res) {
								if (res.code !== 0) {
									aui.toast(E('p', {}, [
										(res.stderr || res.stdout || '').trim() || _('Command failed')
									]), 'danger');
									return;
								}
								aui.toast(E('p', {}, [
									_('Connection closed') ]));
								window.setTimeout(function () {
									window.location.reload();
								}, 400);
							}).catch(function (e) {
								aui.toast(E('p', {}, [
									e.message || String(e) ]), 'danger');
							});
						}
					}, [ _('Disconnect') ])
				])
			]);
		};
		const self = this;

		const rows = (doc.traffic_live_flows || []).filter(function(f) {
			return rowMatches(this, f);
		}, this).map(function(f) {
			const cols = [
				cell(aui.trafficPeerCell(doc, f.peer)),
				aui.num(PROTO[f.proto] ? E('a', {
					'href': 'javascript:void(0)',
					'click': function () {
						aui.trafficProtoDetailModal(doc, f.proto, PROTO[f.proto]);
					}
				}, [ PROTO[f.proto] ]) : protoName(f.proto)),
				aui.num(f.sport + ' → ' + f.dport),
				/* 应用列：域名库补判出来的站点没有 app_id，用域名反查中文名，
				 * 否则这里只有「-」，用户看不到「飞塔」这类识别结果。 */
				cell(aui.appCell(doc, names, f.app_id,
					f.url_name || aui.urlNameForDomain(doc, f.domain) || undefined)),
				cell(aui.domainCell(doc, f.domain)),
				/* 位置：对端地址的地理归属；没有 GeoIP 库或查不到时印 "-" */
				cell(f.loc || '-'),
				aui.num(aui.fmtBytes(f.in_bytes), f.in_bytes),
				aui.num(aui.fmtBytes(f.out_bytes), f.out_bytes),
				aui.num(aui.fmtDuration(f.dur_ms), f.dur_ms)
			];
			/* 动作列只在完整版存在：表头在 544-545 行同样按 !lite 决定
			 * 是否追加。Lite 版少一列，数据行也必须少一列，否则整张表
			 * 从行动作开始错位到别的列。 */
			if (!lite) {
				/* 表里这一列窄，用「断开」两个字。不能直接复用 Disconnect 的
				 * 译法：base 词库里它译成「断开连接」，四个字在 60px 宽的按钮里
				 * 会被裁掉一半，页面上看到的是「断开」加一截溢出的痕迹 */
				/* 只有 TCP/UDP 有 conntrack 会话可删；ICMP 这类流原来也挂
				 * 着「断开」，点了什么都不会发生，看着像按钮坏了。这类行给
				 * 一个 "-"，表格列数不变。 */
				cols.push(cell((f.proto === 6 || f.proto === 17)
					? E('button', {
						'class': 'cbi-button cbi-button-negative',
						'click': function () { dropFlow(self.ip, f); }
					}, [ _('Drop connection') ])
					: '-'));
			}
			return cols;
		});

		aui.fillTable(tbl, rows, E('em', {}, [ _('No connections') ]));

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Connection Details') ]),
			/* 这张表列最多（对端/协议/端口/应用/流量/时长/动作），窄屏上
			 * 比视口宽出一大截——不包容器时右侧几列直接被裁掉。 */
			aui.scrollX(tbl)
		]);
	},

	/* 侧边菜单里的"设备详情"入口不带 ip 参数，而这一页是按 ip 过滤的。
	 * 没参数时列一张设备表让用户挑：报一句"缺少 ip 参数"看起来像是页面
	 * 坏了，其实只是入口没有上下文。 */
	renderPicker(raw) {
		const root = E('div', {});
		/* 设备多的时候翻表格找一台很难：列表按流量排序，找"192.168.123.100"
		 * 得一行一行看。搜索框与「在线用户」页同款、同位置（表格右上、居右），
		 * 输入即过滤，不需要点按钮。 */
		let keyword = '';
		let last = raw;

		const draw = function(data) {
			last = data;
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const doc = this.parse(data);
			const bn = aui.banners(aui.health(doc));
			if (bn)
				root.appendChild(bn);

			if (!doc) {
				root.appendChild(this.notFound(
					_('Failed to read the status file. Make sure the service is running: /etc/init.d/appdpi status')));
				return;
			}

			/* 未加载 MAC 厂商库时整列不画：设备行上没有 mfg 字段 */
			const showMfg = aui.ouiLoaded(doc);

			/* 在线优先，其次按累计流量降序。
			 *
			 * 引擎已经按这个顺序输出（cmp_dev），但这里又排了一次、只按
			 * 流量——离线设备只要历史流量大就会插到在线设备前面，看起来
			 * 像排序坏了。面板不能假设引擎的顺序，所以自己排一遍，规则
			 * 与 cmp_dev 保持一致。 */
			/* 没有任何身份的行不进选择表：既没有 MAC，也没有在用地址。
			 * 引擎新版本已经不再产出这种行（残留地址的统计行），但升级
			 * 过程中面板可能读到旧快照；这种行画出来就是一行点不开的
			 * 「离线设备」，认不出是谁、也进不去详情页，直接跳过。 */
			const devs = (doc.devices || []).filter(function(d) {
				return d.mac || aui.hasAddr(d);
			}).sort(function(a, b) {
				const la = a.live ? 1 : 0;
				const lb = b.live ? 1 : 0;
				if (la !== lb)
					return lb - la;
				const sa = (Number(a.in_bytes) || 0) + (Number(a.out_bytes) || 0);
				const sb = (Number(b.in_bytes) || 0) + (Number(b.out_bytes) || 0);
				if (sa !== sb)
					return sb - sa;
				return String(a.ip || '').localeCompare(String(b.ip || ''));
			}).filter(function (d) {
				if (!keyword)
					return true;
				const hay = [ d.ip, d.mac, d.hostname, d.mfg, d.mfg_raw ]
					.concat(Array.isArray(d.addrs) ? d.addrs : [])
					.join(' ').toLowerCase();
				return hay.indexOf(keyword.toLowerCase()) >= 0;
			});

			if (!devs.length) {
				root.appendChild(this.notFound(keyword
					? _('No matching device.')
					: _('No device data yet.')));
				return;
			}

			const heads = [
				E('th', { 'class': 'th' }, [ _('Device') ]),
				E('th', { 'class': 'th' }, [ _('Hostname / MAC') ])
			];
			if (showMfg)
				heads.push(E('th', { 'class': 'th' }, [ _('Manufacturer') ]));
			heads.push(
				E('th', { 'class': 'th' }, [ _('Active Connection Count') ]),
				E('th', { 'class': 'th' }, [ _('Handshake RTT') ]),
				E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Online Time') ]),
				E('th', { 'class': 'th' }, [ _('Last Activity') ])
			);
			const tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, heads)
			]);

			/* 设备选择表的「握手时延」格：两行固定形态。
			 * 第一行 RTT 与客户端段（两段拼一起才是一次完整握手）；
			 * 第二行 MSS 与重传，用同一档淡色。整格两行是刻意的：
			 * 挤一行会把这一列顶到 277 px，表宽超过视口就多一条横向
			 * 滚动条；交给自动折行又会把分隔符甩到行尾。 */
			const buildRttCell = function(d) {
				const dim = { 'class': 'appdpi-nowrap', 'style': 'opacity:.7' };
				const line1 = [ E('span', { 'class': 'appdpi-nowrap' },
					[ (d.rtt_ms != null) ? (d.rtt_ms.toFixed(1) + ' ms') : '-' ]) ];
				if (d.clnt_ms != null)
					line1.push(E('span', dim, [ ' + ' + d.clnt_ms.toFixed(1) + ' ms' ]));
				const line2 = [];
				if (d.mss != null)
					line2.push(E('span', dim, [ 'MSS ' + String(d.mss) ]));
				if (d.retrans > 0) {
					if (line2.length)
						line2.push(E('span', dim, [ ' · ' ]));
					line2.push(E('span', dim, [ _('Retransmissions') + ' ' + String(d.retrans) ]));
				}
				/* SYN TTL 多数投票：客户端 SYN 的 IP TTL 均值，对照 OS
				 * 家族（Linux 64 / Windows 128 / 嵌入式 255）。诊断列。 */
				if (d.syn_ttl != null && d.syn_ttl > 0) {
					if (line2.length)
						line2.push(E('span', dim, [ ' · ' ]));
					line2.push(E('span', dim, [ 'TTL ' + String(d.syn_ttl) ]));
				}
				const kids = line1.slice();
				/* 逐个 push：把数组整个当成子节点会被 E() 拼成
				 * `[object HTMLSpanElement]` 写进格子（真机上出现过）。 */
				if (line2.length) {
					kids.push(E('br'));
					line2.forEach(function(k) { kids.push(k); });
				}
				return E('td', { 'class': 'td' }, kids);
			};

			const rows = devs.map(function(d) {
				/* 一台设备一行：引擎按 MAC 把 v4/v6 与换过的地址并到 addrs，
				 * 这里照「在线用户」的样子分上下两行显示——只看主地址的话，
				 * 一条 v6 记录的设备会像是"只有 v6"。 */
				/* 主地址可能不在 addrs 里：引擎按 MAC 合并 v4/v6 行时，
				 * 若这一行的主地址是 v6 而并进了一个 v4，它会把 v4 提成
				 * ip、并把它从 addrs 里删掉（避免同一条地址显示两遍）。
				 * 只渲染 addrs 的话主地址就整个看不见了，面板却还在说
				 * "另有 1 个地址未列出"——少的那个就是它。这里补回去。 */
				/* 离线设备没有在用地址（引擎把 ip 清空），但详情页仍要能
				 * 打开：按 MAC 进，明细按 MAC 过滤。a 为 null 时用 label
				 * 当链接文字，不带 ip 参数。 */
				const link = function(a, label) {
					if (a === null || a === undefined) {
						if (!d.mac)
							return E('span', {}, [ label || _('Offline device') ]);
						return E('a', {
							'href': aui.deviceUrl({ mac: d.mac })
						}, [ label || _('Offline device') ]);
					}
					return E('a', {
						'href': aui.deviceUrl({
							ip: a,
							mac: d.mac,
							fam: a.indexOf(':') >= 0 ? '6' : '4'
						})
					}, [ aui.addrEl(a) ]);
				};
				/* 地址格统一由 aui.addrCell 画（每族默认一个，其余折叠在「 +」后） */
				const addrCell = aui.addrCell(d, link);
				/* 离线设备的速率、连接数、握手样本都停在最后一次在线时的
				 * 数值上——把它们照原样列出来，看着像这台机器此刻还连着
				 * 几十条、时延还是 31 ms。那是历史残留，不是现状：连接数
				 * 与握手时延两列对离线设备写「-」，与「在线用户」页只列
				 * 在线设备的口径对上。 */
				const offline = !d.live;
				const row = [
					addrCell,
					/* 名称在上、MAC 在下；认不出来只写 MAC——这一列不能空着。 */
					E('td', { 'class': 'td' }, [ aui.devLabelCell(d) ])
				];
				if (showMfg)
					row.push(aui.mfgCell(d));
				row.push(
					offline ? aui.num('-') : aui.num(String(d.conns != null ? d.conns : 0)),
					/* 时延与重传挤在一格：设备表已经 7 列，再加两列在窄屏上
					 * 会把地址列压成竖排。没有样本只写 "-" */
					/* 两行：上面握手两段时延，下面 MSS 与重传。
					 * 挤成一行时这一列要 277 px（四段加起来 `31.9 ms + 2.0 ms
					 * · MSS 1446 · 重传 47`），表宽被推过视口、页面多一条横向
					 * 滚动条；靠自动折行又会把分隔符甩到行尾。固定两行既不
					 * 顶宽，断点也确定。没有样本时只写 `-`。 */
					offline ? E('td', { 'class': 'td' }, [ '-' ]) : buildRttCell(d),
					aui.num(d.in_h || aui.fmtBytes(d.in_bytes), d.in_bytes),
					aui.num(d.out_h || aui.fmtBytes(d.out_bytes), d.out_bytes),
					aui.num(aui.fmtDuration(d.online_ms), d.online_ms),
					aui.num(aui.ago(d.last), d.last)
				);
				return row;
			});

			aui.fillTable(tbl, rows, E('em', {}, [ _('No devices') ]));
			root.appendChild(aui.scrollX(tbl));
		}.bind(this);

		const ctl = aui.control(null, function() { timer.restart(); });

				/* 手动刷新也保留横向滚动位置：与自动刷新同一条路径 */
		/* 视图实例先存下来：repaint 里是直接调用 fn()，没有接收者，
		 * 靠 .bind(this) 拿不到 view（早先自动刷新每跳一次就在这里抛
		 * TypeError，只是抛在 draw 之后，页面看着还在刷新） */
		const view = this;
		const refresh = function() { return aui.repaint(root, refreshBody); };
		const refreshBody = function() {
			return aui.loadSnapshot(fs).then(function(d) {
				draw(d);
				const doc = view.parse(d);
				if (doc && doc.meta && doc.meta.ts)
					ctl.setStamp(doc.meta.ts);
			}.bind(this));
		};

		/* 刷新按钮交给 control 排在间隔下拉框右边，不再独占一行 */
		ctl.el.appendChild(E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:.45em',
			'click': ui.createHandlerFn(this, refresh)
		}, [ _('Refresh') ]));

		const timer = aui.poll(refresh, root);

		/* 与「在线用户」页同一个位置：表格右上、居右。两页的搜索框做同一件事，
		 * 位置一样就不用在两个页面上找两遍。 */
		const search = E('input', {
			'type': 'text',
			'class': 'cbi-input-text appdpi-search',
			'placeholder': aui.ouiLoaded(this.parse(raw))
				? _('Filter by IP, hostname, MAC or manufacturer')
				: _('Filter by IP, hostname or MAC'),
			'input': function (ev) {
				keyword = ev.target.value.trim();
				draw(last);
			},
			'keyup': function (ev) {
				if (ev.key === 'Escape') {
					ev.target.value = '';
					keyword = '';
					draw(last);
				}
			}
		});

		draw(raw);

		const first = this.parse(raw);
		if (first && first.meta && first.meta.ts)
			ctl.setStamp(first.meta.ts);

		return aui.page([
			aui.styleLink(),
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Device Details'), ctl.el),
				E('p', { 'class': 'cbi-section-descr' },
					[ _('Every device seen since the service started, ordered by total traffic. Click an address for its own applications, peers and connections.') ])
			]),
			/* 搜索框进主体那张卡片：它过滤的就是这张表，单独的盒子在
			 * Footstrap 下会多出一条边框 */
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'appdpi-search-row' }, [ search ]),
				root
			])
		]);
	},

	/* 设备级限速与阻断：都写进策略，不另开一套 tc 命令。
	 *
	 * 原来这里走 `appdpi rate --dev <ip>`，直接给自己建 tc 类树。问题是同一件
	 * 事有两个入口、两套状态：策略页看不到这条限速；改策略时也不会有人想起
	 * 设备页还压着一条；服务一重启 tc 就没了，而策略是持久化的。设备整体
	 * 限速本来就是"源地址 = 这台设备"的通道规则，用现成的规则表达就够了。
	 */
	policySection(data) {
		const self = this;
		const dir = data.dir;
		const pol = parseLines(data.pol);
		const rules = pol.filter(function (o) { return o.kind === 'rule'; });
		const chans = pol.filter(function (o) { return o.kind === 'channel'; });
		/* 只按源地址字面匹配列：CIDR 与 @IP 表引用的规则也算命中这台设备，
		 * 但"这条是不是专为它建的"只有字面相等才说得准，删除也按这个口径 */
		const mine = rules.filter(function (r) { return r.inip === self.ip; });

		const chName = function (id) {
			const c = chans.filter(function (o) { return o.id === id; })[0];
			return c ? c.name : '通道 ' + id;
		};
		const actText = function (r) {
			if (r.action === 1 || r.action === '1')
				return _('Block');
			if (r.action === 2 || r.action === '2')
				return _('Bandwidth Channel') + '（' + chName(r.pipe || 0) + '）';
			return _('Permit');
		};

		/* 这一段的入口收成表头右上角的一个按钮：原来下面那排"动作 + 通道 +
		 * 应用到本机"是另一条并行的建规则路径，它只会建两种规则、也不带
		 * 日志开关，和策略页的行为对不上。现在统一跳到策略页的新建规则
		 * 弹窗，把它预填成这台设备的源地址——同一条规则只有一个入口。 */
		/* 与策略页同一套版式：新建按钮在表格下方左侧 */
		const newBtn = E('div', { 'class': 'appdpi-add-row' }, [
			E('button', {
				'class': 'btn cbi-button cbi-button-add appdpi-add',
				'click': function () {
					window.location.href = L.url('admin/status/appdpi/policy')
						+ '?dev=' + encodeURIComponent(self.ip);
				}
			}, [ _('New Rule') ])
		]);

		const head = E('div', { 'class': 'appdpi-sec-head' }, [
			E('h3', {}, [ _('Policy and Channels') ])
		]);

		const rows = mine.map(function (r) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ String(r.id) ]),
				E('td', { 'class': 'td' }, [ actText(r) ]),
				E('td', { 'class': 'td' }, [ r.desc || '-' ]),
				E('td', { 'class': 'td' }, [ r.log ? _('Yes') : '-' ]),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'click': function () {
							return run([ 'policy', 'rm', '--persist', dir,
								'--group', String(r.group),
								'--id', String(r.id) ],
								_('Rule removed.'));
						}
					}, [ _('Delete') ])
				])
			]);
		});

		if (rows.length === 0) {
			/* 空表也把表头画出来：不画的话这一块看起来像"没有这个功能"，
			 * 而实际上只是这台设备还没有专属规则 */
			rows.push(E('tr', { 'class': 'tr appdpi-empty' }, [
				E('td', { 'class': 'td', 'colspan': '5' }, [
					_('No rules for this IP yet. Create one with the button below.')
				])
			]));
		}

		return E('div', { 'class': 'cbi-section' }, [
			head,
			/* 包滚动容器：这张表五列，窄屏上比视口宽 */
			aui.scrollX(E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('ID') ]),
					E('th', { 'class': 'th' }, [ _('Rule action') ]),
					E('th', { 'class': 'th' }, [ _('Description') ]),
					E('th', { 'class': 'th' }, [ _('Log') ]),
					E('th', { 'class': 'th' }, [ _('Actions') ])
				])
			].concat(rows))),
			newBtn
		]);
	},

	render(data) {
		/* load() 同时给了快照与 uci：限速要用 uci 里的 LAN 接口名 */
		const raw = (data && data.raw !== undefined) ? data.raw : data;
		if (!this.ip && !this.mac)
			return this.renderPicker(raw);

		const first = this.parse(raw);
		const lite = Boolean((data && data.lite) || isLiteDoc(first));
		const self = this;
		const facts = (data && data.facts) || [];
		const root = E('div', {});

		const draw = function(data) {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const doc = this.parse(data);
			const bn = aui.banners(aui.health(doc));
			if (bn)
				root.appendChild(bn);

			if (!doc) {
				root.appendChild(this.notFound(
					_('Failed to read the status file. Make sure the service is running: /etc/init.d/appdpi status')));
				return;
			}

			/* 找设备行：有 ip 就按地址找（面板的地址链接都带 ip），
			 * 只有 mac 时按整台设备找（设备列表那条路径）。设备行的分族
			 * 累计是 MAC 口径——两个磁贴要的正是整台机器的 v4/v6 总量。 */
			const self2 = this;
			const dev = (doc.devices || []).filter(function(d) {
				if (!self2.ip)
					return d.mac === self2.mac;
				/* 打开的可能不是这台设备的主地址（主地址恒为 v4）：
				 * 先比 ip，再在这一行的地址表里找，最后退回 mac。 */
				if (d.ip === self2.ip)
					return true;
				return (d.addrs || []).indexOf(self2.ip) >= 0;
			})[0] || (self2.ip ? (doc.devices || []).filter(function(d) {
				return self2.mac && d.mac === self2.mac;
			})[0] : null);

			if (dev && !this.mac && dev.mac)
				this.mac = dev.mac;

			if (!dev) {
				root.appendChild(this.notFound(
					_('No data for device:') + ' ' +
					(this.mac || this.ip)));
				return;
			}

			/* 按地址的明细（引擎 ips 段）：这一页以 IP 为单位，磁贴里的
			 * 速率/时延/MSS/重传/在线时长都取它自己的那份 */
			const iprow = (doc.ips || []).filter(function (r) {
				return self2.ip && r.ip === self2.ip;
			})[0] || null;

			const names = aui.buildAppNames(doc);
			root.appendChild(this.profileSection(dev, iprow, doc));
			root.appendChild(this.appsSection(doc, names, facts));
			root.appendChild(this.peersSection(doc, names));
			root.appendChild(this.flowsSection(doc, names, lite));
		}.bind(this);

		const ctl = aui.control(null, function() { timer.restart(); });

				/* 手动刷新也保留横向滚动位置：与自动刷新同一条路径 */
		/* 视图实例先存下来：repaint 里是直接调用 fn()，没有接收者，
		 * 靠 .bind(this) 拿不到 view（早先自动刷新每跳一次就在这里抛
		 * TypeError，只是抛在 draw 之后，页面看着还在刷新） */
		const view = this;
		const refresh = function() { return aui.repaint(root, refreshBody); };
		const refreshBody = function() {
			return aui.loadSnapshot(fs).then(function(d) {
				draw(d);
				const doc = view.parse(d);
				if (doc && doc.meta && doc.meta.ts)
					ctl.setStamp(doc.meta.ts);
			}.bind(this));
		};

		/* 刷新按钮进控制条（间隔下拉框右边），返回链接留在下面一行 */
		ctl.el.appendChild(E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:.45em',
			'click': ui.createHandlerFn(this, refresh)
		}, [ _('Refresh') ]));

		/* 备注名入口放同一个控制条：完整版与 Lite 版都有设备页，也都该能
		 * 改名；改了只刷新页面数据，不重启引擎。 */
		ctl.el.appendChild(E('button', {
			'class': 'btn',
			'style': 'margin-left:.45em',
			'click': function () { openAliasModal(view, null, refresh); }
		}, [ _('Set Alias') ]));

		const timer = aui.poll(refresh, root);

		draw(raw);

		if (first && first.meta && first.meta.ts)
			ctl.setStamp(first.meta.ts);

		/* 策略放在最后：这一段是配置入口，不是这台机器当下的用量。
		 * 以前它排在磁贴之前，进页面第一屏先看到「还没有专属规则」和
		 * 一个新建按钮，流量反倒要往下翻。 */
		/* 这个分支原来直接返回数组，漏了 aui.page() 与 aui.styleLink()：
		 * 进到单个 IP 的详情后整张样式表都没加载——磁贴按内容宽窄不齐、
		 * 返回链接是一行纯文字、表格的 nowrap 与内边距全丢。真机上截图
		 * 才发现，DOM 桩看不出"少了样式表"这件事。 */
		const page = [
			aui.styleLink(),
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('IP Details') + ' ' + (this.ip || this.mac || ''), ctl.el),
				backLink()
			]),
			root
		];
		/* Lite 版没有策略与通道页，不能渲染这一段入口：下面的「新建规则」
		 * 与策略链接在 lite 包里都是 404。 */
		if (!lite)
			page.push(this.policySection(data));
		return aui.page(page);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
