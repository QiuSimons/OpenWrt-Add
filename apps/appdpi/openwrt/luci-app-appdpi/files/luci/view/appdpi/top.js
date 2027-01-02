'use strict';
'require fs';
'require ui';
'require view';
'require appdpi.ui as aui';

/* 流量详情：应用 / 域名 / 对端 / 区域 / 连接五张排名，同一页切换。
 *
 * 数据全部来自 status.json 的累计 traffic_* 小节与事实集弹窗，不需要额外查询；
 * 总表行数由 total_max 控制。这一页只换一种排法呈现。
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
const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6' };

/* 搜索框的占位提示跟着当前标签与已装库变：同一页七张表能筛的列不同，
 * 固定写一句「筛选」会让人不知道这里认哪些字段。 */
function placeholderFor(tab) {
	switch (tab) {
	case 'apps':
		return _('Filter in Application Details');
	case 'domains':
		return _('Filter in Domain Details');
	case 'peers':
		return _('Filter in Peer Details');
	case 'regions':
		return _('Filter in Region Details');
	case 'isps':
		return _('Filter in Ownership Details');
	case 'ports':
		return _('Filter in Port Details');
	case 'flows':
		return _('Filter in Connection Details');
	}
	return '';
}

/* 设备 IP 直接链到设备详情页：限速、阻断、在线时长都在那边，
 * 在这里弹窗再抄一份等于同一件事两个入口。 */
function devCell(ip) {
	if (!ip || ip === '-')
		return E('span', {}, [ '-' ]);
	return E('a', {
		'href': aui.deviceUrl({ ip: ip })
	}, [ aui.addrEl(ip) ]);
}

/* 「主机名」列：自定义备注名优先，其次租约、再其次设备行上的主机名
 * （dhcpHostByIp 里已经兜过设备行），都没有就显示 '-'。备注名覆盖原名时
 * 原名放进 title；长名字用省略号截断，title 里仍能看全。 */
function hostCell(doc, ip) {
	const d = aui.findDevice(doc, ip);
	const alias = (d ? aui.devAlias(d) : '') || aui.getAlias('', ip);
	const raw = (d ? aui.devRawHost(d) : '') || aui.dhcpHostByIp(doc, ip);
	const host = alias || raw;
	const attrs = { 'class': 'appdpi-ellipsis' };
	if (alias && raw && alias !== raw)
		attrs.title = _('Original hostname') + '：' + raw;
	return E('td', { 'class': 'td' }, [
		E('span', attrs, [ host || '-' ])
	]);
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
			aui.trafficPeerDetailModal(doc, ip);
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
			aui.trafficPortDetailModal(doc, p);
		}
	}, [ String(p) ]);
}

return view.extend({
	load: function() {
		/* 租约与 UCI 一起读：对端/连接表的「主机名」列首屏就要有名字，
		 * 自定义备注名也靠 UCI 的 alias 段加载进内存 */
		return Promise.all([
			aui.loadSnapshot(fs),
			aui.loadUci(),
			aui.loadDhcp()
		]).then(function(r) { return r[0]; });
	},

	render: function(raw) {
		const root = E('div', {});
		let cur = 'apps';
		let doc = null;
		let keyword = '';

		const draw = function() {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const bn = aui.banners(aui.health(doc));
			if (bn)
				root.appendChild(bn);

			const showGeo = aui.geoLoaded(doc);
			const showCdn = aui.cdnLoaded(doc);

			/* 没有地理库时区域/归属两个子标签没有内容：隐藏它们；
			 * 当前选中的正是被隐藏的页（旧书签或刷新后库被移除）时回退到应用页。 */
			const tabHidden = function(t) {
				return !showGeo && (t === 'regions' || t === 'isps');
			};
			if (tabHidden(cur)) {
				cur = 'apps';
				keyword = '';
				search.value = '';
				try {
					const u = new URL(window.location.href);
					u.searchParams.set('tab', cur);
					window.history.replaceState(null, '', u.pathname + u.search + u.hash);
				}
				catch (e) { /* 老浏览器不支持就只影响返回定位 */ }
			}
			search.placeholder = placeholderFor(cur);
			tabBtns.forEach(function(b, k) {
				const t = TABS[k];
				const visible = !tabHidden(t[0]);
				b.style.display = visible ? '' : 'none';
				const on = visible && t[0] === cur;
				b.className = 'btn cbi-button' + (on ? ' cbi-button-action' : '');
				b.style.opacity = on ? '1' : '.75';
			});
			if (!doc) {
				root.appendChild(E('p', {}, [
					_('Failed to read the status file. Check that the service is running:') + ' /etc/init.d/appdpi status'
				]));
				return;
			}

			const names = aui.buildAppNames(doc);
			const totalCap = Number(doc.meta && doc.meta.total_max) || 200;
			const counts = (doc && doc.traffic_counts) || {};
			const kw = keyword.toLowerCase();
			const match = function(parts) {
				if (!kw)
					return true;
				return parts.join(' ').toLowerCase().indexOf(kw) >= 0;
			};
			const empty = function(msg) {
				return E('em', {}, [
					keyword
						? _('No entries matching "') + keyword + _('".')
						: msg
				]);
			};
			const foot = function(count, shown) {
				/* 筛选后显示的是子集，拿它和总数比会误报「截断」 */
				if (keyword)
					return null;
				if (!(Number(count) > Number(shown)))
					return null;
				return E('p', { 'class': 'cbi-section-descr' }, [
					_('Showing the newest') + ' ' + String(shown) + ' / ' +
					String(count) + ' ' + _('rows')
				]);
			};
			let tableFoot = null;
			const tbl = E('table', { 'class': 'table' });

			if (cur === 'apps') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					/* 设备数与域名数：回答"这个应用影响面多大" */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Domains') ]),
					E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				/* 规则库应用与域名库条目已按名称合并（同名只留一行），
				 * 二者渲染成同一种链接：样式一致、都能点，点开同一个详情
				 * 弹窗。合并行的设备/域名/对端在各表里合并展示。 */
				const items = aui.trafficAppItems(doc).slice(0, totalCap)
					.filter(function(it) {
						return match([
							it.label, it.url_name, names[it.app_id], it.app_id
						]);
					});
				aui.fillTable(tbl, items.map(function(it) {
					const open = function() {
						if (it.app_id)
							return aui.trafficAppDetailModal(doc, it.app_id,
								it.url_name || (it.url && it.url.name));
						return aui.trafficUrlDetailModal(doc, it.url_name || it.label);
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
						aui.num(aui.fmtBytes(it.down), it.down),
						aui.num(aui.fmtBytes(it.up), it.up),
						aui.num(aui.ago(it.last), it.last)
					];
				}), empty(_('No application statistics yet.')));
				tableFoot = foot(counts.apps, items.length);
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
				/* CDN 列只在 CDN 库加载成功时存在 */
				if (showCdn)
					heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
						[ _('CDN') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Applications') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Devices') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Hits') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Total Downstream Traffic') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Total Upstream Traffic') ]));
				heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' },
					[ _('Last Activity') ]));
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, heads));
				/* 清单 = traffic_domains（累计域名 + 域名库归属 url_name）。 */
				const list = aui.trafficDomainItems(doc).filter(function(d) {
					const parts = [ d.domain, d.url_name, names[d.app_id] ];
					if (showCdn)
						parts.push(d.cdn);
					return match(parts);
				});
				aui.fillTable(tbl, list.map(function(d) {
					return [
						E('td', { 'class': 'td appdpi-domain' }, [ aui.trafficDomainCell(doc, d.domain) ]),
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
						showCdn
							? E('td', { 'class': 'td' }, [ d.cdn || '-' ])
							: null,
						E('td', { 'class': 'td' }, [
							d.url_name
								? aui.trafficAppCell(doc, names, 0, d.url_name)
								: aui.trafficAppCell(doc, names, d.app_id)
						]),
						aui.num(String(d.devs || 0)),
						aui.num(String(d.hits || 0)),
						aui.num(aui.fmtBytes(d.down), d.down),
						aui.num(aui.fmtBytes(d.up), d.up),
						aui.num(aui.ago(d.last), d.last)
					].filter(function(x) { return x !== null; });
				}), empty(
					_('No domain data yet. Domain statistics come from DNS and TLS SNI,') + ' '
					+ _('and only such traffic passing through this device appears here.')
				));
				tableFoot = foot(counts.domains, list.length);
			}
			else if (cur === 'peers') {
				const heads = [
					E('th', { 'class': 'th' }, [ _('Device') ]),
					E('th', { 'class': 'th' }, [ _('Hostname') ])
				];
				heads.push(
					E('th', { 'class': 'th' }, [ _('Peers') ]),
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ])
				);
				if (showGeo)
					heads.push(E('th', { 'class': 'th' }, [ _('Location') ]));
				heads.push(
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				);
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, heads));
				const list = aui.trafficPeerItems(doc).slice(0, totalCap)
					.filter(function(p) {
						const d = aui.findDevice(doc, p.dev);
						const parts = [
							p.peer,
							p.dev,
							d ? aui.devAlias(d) : '',
							aui.getAlias('', p.dev),
							d ? aui.devRawHost(d) : '',
							aui.dhcpHostByIp(doc, p.dev),
							names[p.app_id],
							p.url_name
						];
						if (showGeo)
							parts.push(p.loc, p.cc, p.cp, p.isp);
						return match(parts);
					});
				aui.fillTable(tbl, list.map(function(p) {
					const row = [
						E('td', { 'class': 'td' }, [ devCell(p.dev) ]),
						hostCell(doc, p.dev)
					];
					row.push(
						E('td', { 'class': 'td' }, [ peerCell(doc, p.peer) ]),
						E('td', { 'class': 'td' }, [ aui.trafficAppCell(doc, names, p.app_id) ]),
						aui.num(aui.fmtBytes(p.in_bytes), p.in_bytes),
						aui.num(aui.fmtBytes(p.out_bytes), p.out_bytes)
					);
					if (showGeo)
						row.push(E('td', { 'class': 'td' }, [ p.loc || '-' ]));
					row.push(aui.num(aui.ago(p.last), p.last));
					return row;
				}), empty(_('No peer data yet.')));
				tableFoot = foot(counts.peers, list.length);
			}
			else if (cur === 'regions') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Region') ]),
					/* 设备数与连接数：Peers 是远端 IP 数，回答不了"这一组里
					 * 有几台本地机器、开了多少条连接"。设备按 MAC 去重。 */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Peers') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Upstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const list = (aui.trafficGroupItems(doc, 'region') || [])
					.filter(function(r) {
						return match([ r.name ]);
					});
				aui.fillTable(tbl, list.map(function(r) {
					return [
						E('td', { 'class': 'td' }, [
							aui.trafficGroupCell(doc, r.name, 'cc')
						]),
						aui.num(String(r.devCount || 0)),
						aui.num(String(r.peers)),
						aui.num(aui.fmtBytes(r.down), r.down),
						aui.num(aui.fmtBytes(r.up), r.up),
						aui.num(aui.ago(r.last), r.last)
					];
				}), empty(_('No peer data yet.')));
				/* 只有一行「未知」= 引擎没挂地理库，说清楚怎么开，
				 * 否则用户会以为这一页坏了 */
				if (list.length === 1 && list[0].name === _('Unknown'))
					tbl.appendChild(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td', 'colspan': 4 }, [
							_('No location data. Attach a geolocation database in the GeoIP page and restart the engine.')
						])
					]));
				tableFoot = foot(counts.regions, list.length);
			}
			else if (cur === 'isps') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Ownership') ]),
					/* 设备数与连接数：Peers 是远端 IP 数，回答不了"这一组里
					 * 有几台本地机器、开了多少条连接"。设备按 MAC 去重。 */
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Peers') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Upstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const rows = (aui.trafficGroupItems(doc, 'isp') || [])
					.filter(function (r) {
						return match([ r.name ]);
					});
				aui.fillTable(tbl, rows.map(function (r) {
					return [
						E('td', { 'class': 'td' }, [
							aui.trafficGroupCell(doc, r.name, 'isp')
						]),
						aui.num(String(r.devCount || 0)),
						aui.num(String(r.peers)),
						aui.num(aui.fmtBytes(r.down), r.down),
						aui.num(aui.fmtBytes(r.up), r.up),
						aui.num(aui.ago(r.last), r.last)
					];
				}), empty(
					_('No location data. Attach a geolocation database in the GeoIP page and restart the engine.')
				));
				tableFoot = foot(counts.isps, rows.length);
			}
			else if (cur === 'ports') {
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, [ _('Port') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Upstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				]));
				const plist = aui.trafficPortItems(doc).filter(function (r) {
					return match([ String(r.port) ]);
				});
				aui.fillTable(tbl, plist.map(function (r) {
					return [
						/* 端口是标识不是数量：左对齐，与其它表的首列一致。
						 * 走 aui.num 会右对齐，一列端口号右对齐后与表头
						 * 错开，看着像另一张表。 */
						E('td', { 'class': 'td' }, [ portCell(doc, r.port) ]),
						aui.num(String(r.devs)),
						aui.num(aui.fmtBytes(r.down), r.down),
						aui.num(aui.fmtBytes(r.up), r.up),
						aui.num(aui.ago(r.last), r.last)
					];
				}), empty(_('No active connections yet.')));
				tableFoot = foot(counts.ports, plist.length);
			}
			else {
				const heads = [
					E('th', { 'class': 'th' }, [ _('Device') ]),
					E('th', { 'class': 'th' }, [ _('Hostname') ])
				];
				heads.push(
					E('th', { 'class': 'th' }, [ _('Peers') ]),
					E('th', { 'class': 'th' }, [ _('Protocol') ]),
					E('th', { 'class': 'th' }, [ _('Port') ]),
					E('th', { 'class': 'th' }, [ _('Applications') ]),
					E('th', { 'class': 'th' }, [ _('Domains') ])
				);
				if (showCdn)
					heads.push(E('th', { 'class': 'th' }, [ _('CDN') ]));
				heads.push(
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Downstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Total Upstream Traffic') ]),
					E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
				);
				tbl.appendChild(E('tr', { 'class': 'tr table-titles' }, heads));
				const list = (doc.traffic_live_flows || []).slice(0, totalCap)
					.filter(function(f) {
						const d = aui.findDevice(doc, f.dev);
						const parts = [
							f.dev,
							d ? aui.devAlias(d) : '',
							aui.getAlias('', f.dev),
							d ? aui.devRawHost(d) : '',
							aui.dhcpHostByIp(doc, f.dev),
							f.peer,
							String(f.dport || ''),
							PROTO[f.proto],
							names[f.app_id],
							f.url_name,
							f.domain
						];
						if (showCdn)
							parts.push(f.cdn);
						return match(parts);
					});
				aui.fillTable(tbl, list.map(function(f) {
					const row = [
						E('td', { 'class': 'td' }, [ devCell(f.dev) ]),
						hostCell(doc, f.dev)
					];
					row.push(
						E('td', { 'class': 'td' }, [ peerCell(doc, f.peer) ]),
						E('td', { 'class': 'td' }, [
							(f.proto && f.proto > 0)
								? (PROTO[f.proto] || String(f.proto))
								: '-'
						]),
						aui.num(E('span', {}, [
							String(f.sport || 0) + ' → ',
							portCell(doc, f.dport)
						])),
						E('td', { 'class': 'td' }, [ aui.trafficAppCell(doc, names, f.app_id, f.url_name) ]),
						E('td', { 'class': 'td' }, [ aui.trafficDomainCell(doc, f.domain) ])
					);
					if (showCdn)
						row.push(E('td', { 'class': 'td' }, [ f.cdn || '-' ]));
					row.push(
						aui.num(aui.fmtBytes(f.in_bytes), f.in_bytes),
						aui.num(aui.fmtBytes(f.out_bytes), f.out_bytes),
						aui.num(aui.ago(f.last), f.last)
					);
					return row;
				}), empty(_('No active connections yet.')));
			}

			root.appendChild(aui.scrollX(tbl));
			if (tableFoot)
				root.appendChild(tableFoot);
		};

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

		/* 先解析快照再决定初始标签：区域/归属页只在装了地理库时才存在。 */
		doc = parse(raw);

		/* 初始标签可由 ?tab= 指定：概览页各分类标题右边的 » 就是靠它跳进来的，
		 * 否则点「域名分布 »」进来还停在应用页，等于白点。 */
		(function () {
			try {
				const t = new URLSearchParams(window.location.search || '').get('tab');
				if (t && TABS.some(function (x) { return x[0] === t; }) &&
				    (aui.geoLoaded(doc) || (t !== 'regions' && t !== 'isps')))
					cur = t;
			}
			catch (e) { /* 老浏览器没有 URLSearchParams：停在默认页即可 */ }
		})();

		/* 默认页也把 tab 写进地址栏：从「应用」直接点设备时，返回地址
		 * 要明确带回 ?tab=apps，而不是依赖「/top 的默认页也是应用」。 */
		try {
			const u = new URL(window.location.href);
			if (u.searchParams.get('tab') !== cur) {
				u.searchParams.set('tab', cur);
				window.history.replaceState(null, '', u.pathname + u.search + u.hash);
			}
		}
		catch (e) { /* 老浏览器不支持就只影响返回定位 */ }

		const search = E('input', {
			'type': 'text',
			'class': 'cbi-input-text appdpi-search',
			'placeholder': placeholderFor(cur),
			'input': function(ev) {
				keyword = ev.target.value.trim();
				draw();
			},
			'keyup': function(ev) {
				if (ev.key === 'Escape') {
					ev.target.value = '';
					keyword = '';
					draw();
				}
			}
		});

		const tabBtns = TABS.map(function(t, i) {
			return E('button', {
				'class': 'btn cbi-button' +
					(t[0] === cur ? ' cbi-button-action' : ''),
				'style': t[0] === cur ? '' : 'opacity:.75',
				'click': function(ev) {
					ev.preventDefault();
					cur = t[0];
					keyword = '';
					search.value = '';
					/* 设备页返回要靠当前 URL 记录来源；切 tab 时同步到
					 * 地址栏，否则从「应用」点进设备页再返回会丢掉 tab。 */
					try {
						const u = new URL(window.location.href);
						u.searchParams.set('tab', cur);
						window.history.replaceState(null, '', u.pathname + u.search + u.hash);
					}
					catch (e) { /* 老浏览器不支持就只影响返回定位 */ }
					tabBtns.forEach(function(b, k) {
						const on = (TABS[k][0] === cur);
						b.className = 'btn cbi-button' + (on ? ' cbi-button-action' : '');
						b.style.opacity = on ? '1' : '.75';
					});
					draw();
				}
			}, [ t[1] ]);
		});
		const btnsWrap = E('div', { 'class': 'appdpi-tabs-btns' }, tabBtns);
		const bar = E('div', {
			'class': 'cbi-section appdpi-tabs appdpi-tabs-bar'
		}, [ btnsWrap, search ]);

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
					_('Snapshot sorted by recent activity, at most') + ' ' +
					((doc && doc.meta && doc.meta.total_max)
						? String(doc.meta.total_max) : '200') +
					' ' + _('entries per list; detail popups show at most') + ' ' +
					((doc && doc.meta && doc.meta.detail_max)
						? String(doc.meta.detail_max) : '32') + ' ' + _('entries.')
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
