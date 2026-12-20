'use strict';
'require fs';
'require ui';
'require view';
'require appdpi.ui as aui';

/* 流量详情：应用 / 域名 / 对端 / 区域 / 连接五张排名，同一页切换。
 *
 * 数据全部来自 status.json，不需要额外查询——引擎每次快照都会把前 N 名
 * 写进去（--top，默认 50）。这一页不向引擎提要求，只换一种排法呈现。
 *
 * 为什么要独立成页：概览页把应用、域名、对端三张表挤在下面，既排不了序，
 * 又看不全。排名是排障时最常看的东西，值得给它一整页。
 */


const TABS = [
	[ 'apps',    _('Applications') ],
	[ 'domains', _('Domains') ],
	[ 'peers',   _('Peers') ],
	[ 'regions', _('Regions') ],
	[ 'isps',    _('Ownership') ],
	[ 'ports',   _('Ports') ],
	[ 'flows',   _('Connections') ]
];

/* 端口聚合：连接表里每条连接都带目的端口，按端口分组就是"这台设备往哪些
 * 端口上跑流量"。排障时最常问的两个问题——"这个端口是什么应用在打"、
 * "哪个端口的流量异常"——都能在这里看出来，不用再逐条翻连接表。
 *
 * 只按目的端口聚：源端口是客户端随机选的，聚起来一片散点。 */
/* 归属聚合：按引擎给出的 isp 字段分组。
 *
 * 这个字段对纯真库是从「国家–省–市 空格 运营商」里拆出来的，对 ip2region
 * 是它自带的 ISP 字段。标签叫「归属」不叫「运营商」，是因为纯真库里那一段
 * 不一定是运营商——`美国 Microsoft`、`澳大利亚 APNIC` 这种是机构。 */
function ispRows(peers, names, stat) {
	const map = {};
	(peers || []).forEach(function(p) {
		const key = p.isp || _('Unknown');
		const e = map[key] || (map[key] = {
			name: key, peers: 0, bytes: 0, apps: {}, list: [], last: 0,
			devs: {}, conns: 0
		});
		e.peers += 1;
		e.list.push(p);
		e.bytes += (Number(p.in_bytes) || 0) + (Number(p.out_bytes) || 0);
		/* 组内「最近活动」取最晚的那条对端：聚合行没有自己的时间戳，
		 * 用最大值才不会被组内最老的一条拖回几小时前 */
		e.last = Math.max(e.last, Number(p.last) || 0);
		if (p.app_id)
			e.apps[p.app_id] = (e.apps[p.app_id] || 0) + 1;
		/* 设备数与连接数：peers 是远端 IP 数，回答不了"这一组里有几台
		 * 本地机器、开了多少条连接"。按 MAC 去重——同一台机器的 v4 与
		 * v6 是两行，但 MAC 相同。 */
		const dk = p.mac || p.dev || '';
		if (dk)
			e.devs[dk] = 1;
		e.conns += Number(p.flows) || 0;
	});
	return Object.keys(map).map(function (k) {
		const e = map[k];
		let top = 0, hits = 0;
		Object.keys(e.apps).forEach(function (id) {
			if (e.apps[id] > hits) { hits = e.apps[id]; top = Number(id); }
		});
		/* 设备数/连接数/流量以引擎的全量统计为准：peers 只留前 topn 条，
		 * 从它里面数出来的只会是窗口内的那部分。 */
		const full = stat && stat[e.name];
		return {
			name: e.name, peers: e.peers, bytes: full ? full.bytes : e.bytes,
			app: top ? appLabel(names, top) : '',
			appId: top,
			devCount: full ? full.devs : Object.keys(e.devs).length,
			conns: full ? full.conns : e.conns,
			list: e.list, last: full ? full.last : e.last
		};
	}).sort(function (a, b) { return b.bytes - a.bytes; });
}

function portRows(flows, names, stat) {
	const map = {};
	(flows || []).forEach(function(f) {
		const port = Number(f.dport) || 0;
		if (!port)
			return;
		const e = map[port] || (map[port] = {
			port: port, conns: 0, bytes: 0, devs: {}, apps: {}, last: 0
		});
		e.conns += 1;
		e.bytes += Number(f.bytes) || 0;
		/* 端口聚合只有连接表这一个来源，最近活动取该端口下最新的连接 */
		e.last = Math.max(e.last, Number(f.last) || 0);
		/* 按 MAC 去重：同一台设备的 v4 与 v6 是两条流，按 dev 去重会
		 * 把一台双栈机器算成两台。 */
		const dk = f.mac || f.dev || '';
		if (dk)
			e.devs[dk] = 1;
		if (f.app_id)
			e.apps[f.app_id] = (e.apps[f.app_id] || 0) + 1;
	});
	return Object.keys(map).map(function (k) {
		const e = map[k];
		/* 主要应用取该端口下出现次数最多的那个；全是未识别时给空串，
		 * 由调用方显示成 - */
		let top = 0, hits = 0;
		Object.keys(e.apps).forEach(function (id) {
			if (e.apps[id] > hits) { hits = e.apps[id]; top = Number(id); }
		});
		/* 端口的设备数/连接数/流量同样以引擎的全量统计为准 */
		const full = stat && stat[String(e.port)];
		return {
			port: e.port,
			conns: full ? full.conns : e.conns,
			bytes: full ? full.bytes : e.bytes,
			devs: full ? full.devs : Object.keys(e.devs).length,
			app: top ? appLabel(names, top) : '',
			appId: top,
			last: full ? full.last : e.last
		};
	}).sort(function (a, b) { return b.bytes - a.bytes; });
}

/* 区域聚合：取「国家 + 省」两段分组——市太细，排名会碎成几十行；国家加省
 * 正好能看出流量去向。
 *
 * 分段不能只按空格切：qqwry 那条记录里的地区串本身带分隔符，实测输出是
 * 「中国–广东–深圳 联通」（省份之间是 –，运营商前是空格），ip2region 的原始
 * 字段又是 `|`。所以三类分隔符都当边界，再取前两段。
 *
 * 第二段不一定真是省：库对境外地址常给「澳大利亚 APNIC/CloudFlare公共DNS服务器」
 * 这种，运营商挤在第二段。第二段明显过长时只按国家聚合，别把运营商当省。
 * 没挂地理库时 loc 是空串，统一归到一行「未知」，不藏着。 */
function regionRows(peers, stat) {
	const map = {};
	(peers || []).forEach(function(p) {
		/* 引擎给了结构化字段就直接用（cc = 国家、cp = 省）。从 loc 里切是
		 * 下策：分隔符随库变，境外地址还会把运营商塞进第二段，切出来会把
		 * 「阿里云」当省。只有老快照（没有这两个字段）才回退解析。 */
		let key = '';
		if (p.cc)
			/* IANA 那几段（局域网、多播、保留）是库给的分类值，省字段
			 * 往往是同一个意思的补充（IANA特殊地址 + 多播地址），拼起来
			 * 像两行重复，只留前者 */
			key = (p.cp && p.cc.indexOf('IANA') !== 0) ? p.cc + ' ' + p.cp : p.cc;
		else {
			const parts = String(p.loc || '').trim()
				.split(/[\s\u2013\u2014|]+/).filter(Boolean);
			if (parts.length) {
				key = parts[0];
				if (parts.length > 1 && parts[1].length <= 10)
					key += ' ' + parts[1];
			}
		}
		if (!key)
			key = _('Unknown');
		const e = map[key] || (map[key] = { name: key, peers: 0, bytes: 0,
		                                     list: [], last: 0,
		                                     devs: {}, conns: 0 });
		e.peers += 1;
		e.list.push(p);
		e.bytes += (Number(p.in_bytes) || 0) + (Number(p.out_bytes) || 0);
		e.last = Math.max(e.last, Number(p.last) || 0);
		/* 设备数与连接数：peers 是远端 IP 数，回答不了"这一组里有几台
		 * 本地机器、开了多少条连接"。按 MAC 去重——同一台机器的 v4 与
		 * v6 是两行，但 MAC 相同。 */
		const dk = p.mac || p.dev || '';
		if (dk)
			e.devs[dk] = 1;
		e.conns += Number(p.flows) || 0;
	});
	return Object.keys(map).map(function(k) {
		const e = map[k];
		/* 同上：全量统计优先，老快照才退回从 peers 里数 */
		const full = stat && stat[e.name];
		e.devCount = full ? full.devs : Object.keys(e.devs).length;
		if (full) {
			e.conns = full.conns;
			e.bytes = full.bytes;
			e.last = full.last;
		}
		return e;
	}).sort(function(a, b) { return b.bytes - a.bytes; });
}

const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6' };

function buildAppNames(doc) {
	const map = {};
	(doc.apps || []).forEach(function(a) {
		if (a.app_id != null && a.name) map[a.app_id] = a.name;
	});
	(doc.dev_apps || []).forEach(function(a) {
		if (a.app_id != null && a.name && !map[a.app_id]) map[a.app_id] = a.name;
	});
	return map;
}

function appLabel(names, id) {
	if (!id) return '-';
	return names[id] || ('#' + id);
}


/* 设备 IP 直接链到设备详情页：限速、阻断、在线时长都在那边，
 * 在这里弹窗再抄一份等于同一件事两个入口。 */
function devCell(ip) {
	if (!ip || ip === '-')
		return E('span', {}, [ '-' ]);
	return E('a', {
		'href': aui.baseUrl() + '/device?ip=' + encodeURIComponent(ip)
	}, [ aui.addrEl(ip) ]);
}

/* 对端 IP 可点：点开看这个地址上有哪些设备、跑什么应用。
 * 列表里同一个 IP 会出现在多行（每台设备一行），点哪一行都是同一个弹窗。 */
function peerCell(doc, ip) {
	if (!ip)
		return E('span', {}, [ '-' ]);
	return E('a', {
		'href': '#',
		'click': function (ev) {
			ev.preventDefault();
			aui.peerDetailModal(doc, ip);
		}
	}, [ aui.addrEl(ip) ]);
}

/* 端口可点：看这个端口上到底是哪些应用在跑。 */
function portCell(doc, port) {
	const p = Number(port) || 0;
	if (!p)
		return E('span', {}, [ '-' ]);
	return E('a', {
		'href': '#',
		'click': function (ev) {
			ev.preventDefault();
			aui.portDetailModal(doc, p);
		}
	}, [ String(p) ]);
}

return view.extend({
	load: function() {
		return aui.loadSnapshot(fs);
	},

	render: function(raw) {
		const root = E('div', {});
		let cur = 'apps';
		let doc = null;

		const draw = function() {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const bn = aui.banners(aui.health(doc));
			if (bn)
				root.appendChild(bn);
			if (!doc) {
				root.appendChild(E('p', {}, [
					_('Failed to read the status file. Check that the service is running:') + ' /etc/init.d/appdpi status'
				]));
				return;
			}

			const names = buildAppNames(doc);
			const tbl = E('table', { 'class': 'table' });

			if (cur === 'apps') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					/* 设备数与域名数：回答"这个应用影响面多大" */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Domains') ]),
					E('th', { 'class': 'th' }, [ _('Flows') ]),
					E('th', { 'class': 'th' }, [ _('Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				/* 规则库应用与域名库条目已按名称合并（同名只留一行），
				 * 二者渲染成同一种链接：样式一致、都能点，点开同一个详情
				 * 弹窗。合并行的设备/域名/对端在各表里合并展示。 */
				const items = aui.appUrlItems(doc);
				aui.fillTable(tbl, items.map(function(it) {
					const open = function() {
						if (it.app_id)
							return aui.openAppDetail(doc, it.app_id,
								it.url_name || (it.url && it.url.name));
						return aui.openUrlName(doc, it.url_name || it.label);
					};
					/* 数字、流量、时长与「最近活动」走 aui.num：列数变多之后
					 * 不换行的类必须自己挂上，否则 `11.4 MB` 会在空格处断成
					 * 两行。长文本列仍用普通 td（可折行）。 */
					return [
						E('td', { 'class': 'td' }, [
							aui.urlAppCell(it.label, null, open)
						]),
						aui.num(String(it.devs)),
						aui.num(String(it.domains)),
						aui.num(String(it.conns != null ? it.conns : it.flows)),
						aui.num(aui.fmtBytes(it.bytes), it.bytes),
						aui.num(aui.ago(it.last), it.last)
					];
				}), E('em', {}, [ _('No application statistics yet.') ]));
			}
			else if (cur === 'domains') {
				/* 域名列不给固定宽度：与这一页其它表、以及其它页面的表一致，
				 * 由浏览器按内容自适应。长域名仍在自己那一格内折行（见
				 * .appdpi-domain 的样式），不会把表撑出横向滚动条。 */
				const showSrc = aui.urlLibOn(doc);
				const heads = [ E('th', { 'class': 'th' }, [ _('Domains') ]) ];
				/* 来源列放在「CDN」左边：两者都是域名的归属信息，挨着读 */
				if (showSrc)
					heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
						[ _('Source') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('CDN') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Applications') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Devices') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Hits') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Traffic') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Last Activity') ]));
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, heads));
				/* 清单 = domains 段的前 N 名 + 域名库 url 段里识别到的域名：
				 * 域名库补判的域名往往是小流量，进不了 domains 段的前 100，
				 * 不并进来，这一页的「来源」列就永远只有规则库。 */
				const list = aui.domainItems(doc);
				const domDevs = aui.domainDevices(doc);
				aui.fillTable(tbl, list.map(function(d) {
					return [
						E('td', { 'class': 'td appdpi-domain' }, [ aui.domainCell(doc, d.domain) ]),
						/* 来源：域名被规则库判出应用 / 由域名库补判。列只在域名库
						 * 启用时存在，所以单元格也只在那个时候拼进这一行 */
						showSrc
							? E('td', { 'class': 'td' }, [
								d.url_name ? _('Domain Library')
									: (d.app_id ? _('Signature Library') : '-')
							  ])
							: null,
						/* CDN 归属来自引擎的 URL/域名库；库没装、或域名不属于
						 * 任何 CDN 时没有这个字段，印 "-" 而不是空着 */
						E('td', { 'class': 'td' }, [ d.cdn || '-' ]),
						E('td', { 'class': 'td' }, [
							d.url_name
								? aui.urlAppCell(d.url_name, '', function() {
									return aui.openUrlName(doc, d.url_name);
								  })
								: aui.appCell(doc, names, d.app_id)
						]),
						aui.num(String(domDevs[d.domain] || 0)),
						aui.num(String(d.hits || 0)),
						aui.num(aui.fmtBytes(d.bytes), d.bytes),
						aui.num(aui.ago(d.last), d.last)
					].filter(function(x) { return x !== null; });
				}), E('em', {}, [
					_('No domain data yet. Domain statistics come from DNS and TLS SNI,') + ' '
					+ _('and only such traffic passing through this device appears here.')
				]));
			}
			else if (cur === 'peers') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Device') ]),
					E('th', { 'class': 'th' }, [ _('Peers') ]),
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					E('th', { 'class': 'th' }, [ _('Flows') ]),
					E('th', { 'class': 'th' }, [ _('Downstream') ]),
					E('th', { 'class': 'th' }, [ _('Upstream Traffic') ]),
					E('th', { 'class': 'th' }, [ _('Location') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const list = (doc.peers || []).slice().sort(function(a, b) {
					return ((Number(b.in_bytes) || 0) + (Number(b.out_bytes) || 0)) -
					       ((Number(a.in_bytes) || 0) + (Number(a.out_bytes) || 0));
				});
				aui.fillTable(tbl, list.map(function(p) {
					return [
						E('td', { 'class': 'td' }, [ devCell(p.dev) ]),
						E('td', { 'class': 'td' }, [ peerCell(doc, p.peer) ]),
						E('td', { 'class': 'td' }, [ aui.appCell(doc, names, p.app_id) ]),
						aui.num(String(p.conns != null ? p.conns : (p.flows || 0))),
						aui.num(aui.fmtBytes(p.in_bytes), p.in_bytes),
						aui.num(aui.fmtBytes(p.out_bytes), p.out_bytes),
						E('td', { 'class': 'td' }, [ p.loc || '-' ]),
						aui.num(aui.ago(p.last), p.last)
					];
				}), E('em', {}, [ _('No peer data yet.') ]));
			}
			else if (cur === 'regions') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Region') ]),
					/* 设备数与连接数：Peers 是远端 IP 数，回答不了"这一组里
					 * 有几台本地机器、开了多少条连接"。设备按 MAC 去重。 */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Connections') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Peers') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const list = regionRows(doc.peers, aui.groupStat(doc, 'cc'));
				aui.fillTable(tbl, list.map(function(r) {
					return [
						E('td', { 'class': 'td' }, [
							aui.groupCell(doc, r.name, r.list, _('Region'))
						]),
						aui.num(String(r.devCount || 0)),
						aui.num(String(r.conns || 0)),
						aui.num(String(r.peers)),
						aui.num(aui.fmtBytes(r.bytes), r.bytes),
						aui.num(aui.ago(r.last), r.last)
					];
				}), E('em', {}, [ _('No peer data yet.') ]));
				/* 只有一行「未知」= 引擎没挂地理库，说清楚怎么开，
				 * 否则用户会以为这一页坏了 */
				if (list.length === 1 && list[0].name === _('Unknown'))
					tbl.appendChild(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td', 'colspan': 4 }, [
							_('No location data. Attach a geolocation database in the GeoIP page and restart the engine.')
						])
					]));
			}
			else if (cur === 'isps') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Ownership') ]),
					/* 设备数与连接数：Peers 是远端 IP 数，回答不了"这一组里
					 * 有几台本地机器、开了多少条连接"。设备按 MAC 去重。 */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Connections') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Peers') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Applications') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const rows = ispRows(doc.peers, names, aui.groupStat(doc, 'isp'));
				aui.fillTable(tbl, rows.map(function (r) {
					return [
						E('td', { 'class': 'td' }, [
							aui.groupCell(doc, r.name, r.list, _('Ownership'))
						]),
						aui.num(String(r.devCount || 0)),
						aui.num(String(r.conns || 0)),
						aui.num(String(r.peers)),
						/* 应用名可点：与其它页的应用列一致，点开看这个应用
						 * 的匹配条件。原来这里是一段纯文本，同一列在别的
						 * 页面能点、在这一页不能点，用户会以为坏了。 */
						E('td', { 'class': 'td' }, [
							r.appId ? aui.appCell(doc, names, r.appId) : '-'
						]),
						aui.num(aui.fmtBytes(r.bytes), r.bytes),
						aui.num(aui.ago(r.last), r.last)
					];
				}), E('em', {}, [
					_('No location data. Attach a geolocation database in the GeoIP page and restart the engine.')
				]));
			}
			else if (cur === 'ports') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Port') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Connections') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Applications') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				aui.fillTable(tbl, portRows(aui.flowList(doc), names, aui.groupStat(doc, 'port')).map(function (r) {
					return [
						/* 端口是标识不是数量：左对齐，与其它表的首列一致。
						 * 走 aui.num 会右对齐，一列端口号右对齐后与表头
						 * 错开，看着像另一张表。 */
						E('td', { 'class': 'td' }, [ portCell(doc, r.port) ]),
						aui.num(String(r.conns)),
						aui.num(String(r.devs)),
						/* 应用名可点：与其它页的应用列一致，点开看这个应用
						 * 的匹配条件。原来这里是一段纯文本。 */
						E('td', { 'class': 'td' }, [
							r.appId ? aui.appCell(doc, names, r.appId) : '-'
						]),
						aui.num(aui.fmtBytes(r.bytes), r.bytes),
						aui.num(aui.ago(r.last), r.last)
					];
				}), E('em', {}, [
					_('No active connections yet.')
				]));
			}
			else {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Device') ]),
					E('th', { 'class': 'th' }, [ _('Peers') ]),
					E('th', { 'class': 'th' }, [ _('Protocol') ]),
					E('th', { 'class': 'th' }, [ _('Port') ]),
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					E('th', { 'class': 'th' }, [ _('Domains') ]),
					E('th', { 'class': 'th' }, [ _('CDN') ]),
					E('th', { 'class': 'th' }, [ _('Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Duration') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const list = (doc.live_flows || doc.flows || []).slice().sort(function(a, b) {
					return (Number(b.bytes) || 0) - (Number(a.bytes) || 0);
				});
				aui.fillTable(tbl, list.map(function(f) {
					return [
						E('td', { 'class': 'td' }, [ devCell(f.dev) ]),
						E('td', { 'class': 'td' }, [ peerCell(doc, f.peer) ]),
						aui.num(
							/* 协议名做成可点：点开能看到这个协议上的应用、
							 * 对端与设备。"UDP 占了多少"这类问题只有按协议
							 * 切开才看得出来。 */
							(f.proto && f.proto > 0)
								? E('a', {
									'href': 'javascript:void(0)',
									'click': function () {
										aui.protoDetailModal(doc, f.proto,
											PROTO[f.proto] || String(f.proto));
									}
								}, [ PROTO[f.proto] || String(f.proto) ])
								: '-'
						),
						aui.num(E('span', {}, [
							String(f.sport || 0) + ' → ',
							portCell(doc, f.dport)
						])),
						E('td', { 'class': 'td' }, [ aui.appCell(doc, names, f.app_id) ]),
						E('td', { 'class': 'td' }, [ aui.domainCell(doc, f.domain) ]),
						E('td', { 'class': 'td' }, [ f.cdn || '-' ]),
						aui.num(aui.fmtBytes(f.bytes), f.bytes),
						aui.num(aui.fmtDuration(f.dur_ms), f.dur_ms),
						aui.num(aui.ago(f.last), f.last)
					];
				}), E('em', {}, [ _('No active connections yet.') ]));
			}

			root.appendChild(aui.scrollX(tbl));
		};

		/* 初始标签可由 ?tab= 指定：概览页各分类标题右边的 » 就是靠它跳进来的，
		 * 否则点「域名分布 »」进来还停在应用页，等于白点。 */
		(function () {
			try {
				const t = new URLSearchParams(window.location.search || '').get('tab');
				if (t && TABS.some(function (x) { return x[0] === t; }))
					cur = t;
			}
			catch (e) { /* 老浏览器没有 URLSearchParams：停在默认页即可 */ }
		})();

		const bar = E('div', { 'class': 'cbi-section appdpi-tabs' },
			TABS.map(function(t, i) {
				return E('button', {
					'class': 'btn cbi-button' +
						(t[0] === cur ? ' cbi-button-action' : ''),
					'style': 'margin-right:.5em' +
						(t[0] === cur ? '' : '; opacity:.75'),
					'click': function(ev) {
						ev.preventDefault();
						cur = t[0];
						Array.prototype.forEach.call(bar.children, function(b, k) {
							const on = (TABS[k][0] === cur);
							b.className = 'btn cbi-button' + (on ? ' cbi-button-action' : '');
							b.style.opacity = on ? '1' : '.75';
						});
						draw();
					}
				}, [ t[1] ]);
			}));

		const parse = function(data) {
			if (!data) return null;
			/* aui.loadSnapshot 给的是对象，旧路径给字符串 */
			if (typeof data === 'object') return data;
			try {
				return JSON.parse(data);
			} catch (e) {
				return null;
			}
		};

		doc = parse(raw);
		draw();

				/* 手动刷新也保留横向滚动位置：与自动刷新同一条路径 */
		const refresh = function() { return aui.repaint(root, refreshBody); };
		const refreshBody = function() {
			/* 租约每次重读：应用弹窗里的设备主机名要跟着新接入的设备变 */
			return Promise.all([
				aui.loadSnapshot(fs),
				aui.loadDhcp()
			]).then(function(r) {
				const d = r[0];
				if (!d) return;
				doc = parse(d);
				draw();
				if (doc && doc.meta && doc.meta.ts)
					ctl.setStamp(doc.meta.ts);
			});
		};

		const ctl = aui.control(null, function() { timer.restart(); });

		/* 刷新按钮进控制条，和间隔下拉框同一行 */
		ctl.el.appendChild(E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:.45em',
			'click': function() { refresh(); }
		}, [ _('Refresh') ]));

		const timer = aui.poll(refresh, root);

		if (doc && doc.meta && doc.meta.ts)
			ctl.setStamp(doc.meta.ts);

		return aui.page([
			aui.styleLink(),
			/* 标题、说明、快照行与刷新条合成一张卡片：快照那行讲的是「下面这些
			 * 表怎么来的」，和标题属于同一块；单独占一张卡片时，页面顶部会
			 * 出现两张内容都很少的卡 */
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Traffic Details'), ctl.el),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Current traffic by application, domain, peer, region, ownership, port and session.')
				]),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Snapshot sorted by traffic, at most') + ' ' +
					((doc && doc.meta && doc.meta.top)
						? String(doc.meta.top) : 'N') +
					' ' + _('entries per list. Raise the limit with "Detail Data Entries" under Settings → Engine.')
				])
			]),
			bar,
			E('div', { 'class': 'cbi-section' }, [ root ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
