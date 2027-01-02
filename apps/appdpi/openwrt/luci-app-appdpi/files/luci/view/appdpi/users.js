'require fs';
'require ui';
'require view';
'require appdpi.ui as aui';

/*
 * 在线用户。
 *
 * 与概览里的「在线设备」是两种视角：那边是汇总表，回答「谁在用、用了多少」；
 * 这一页按终端展开，回答「这个终端此刻在做什么」——实时速率、活跃应用、
 * 在线时长，并且只列真正在线的终端，离线的留在概览里。
 *
 * 数据全部来自引擎的现成快照，不额外读文件、不额外起进程。
 */


/* 表头要先有 .table-titles 那一行，aui.fillTable 靠它识别列标题 */
/* nowrap 只给列里指定的几个：中文短表头（"最近活动"）在窄列里会被逐字
 * 竖排，但全都不换行会把整张表撑出横向滚动条，「活跃应用」那种本来就长的
 * 列反而被挤到屏幕外。 */
function makeTable(heads, nowrap) {
	const keep = {};
	(nowrap || []).forEach(function (i) { keep[i] = 1; });
	return E('table', { 'class': 'table' }, [
		/* 'tr table-titles'：LuCI 的灰底规则挂在 tr 类上，只写 table-titles
		 * 时表头与数据行一个颜色（其他页都是 'tr table-titles'） */
		E('tr', { 'class': 'tr table-titles' }, heads.map(function (h, i) {
			return E('th', keep[i] ? { 'class': 'th', 'style': 'white-space:nowrap' }
			                        : { 'class': 'th' }, [ h ]);
		}))
	]);
}

/* 「握手时延」格：两行固定形态。
 * 第一行 RTT 与客户端段（两段拼一起才是一次完整握手）；
 * 第二行 MSS 与重传、TTL，用同一档淡色。整格两行是刻意的：
 * 挤一行会把这一列顶宽，表宽超过视口就多一条横向滚动条；
 * 交给自动折行又会把分隔符甩到行尾。没有样本时只写 "-"。 */
function buildRttCell(d) {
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
		line2.forEach(function (k) { kids.push(k); });
	}
	const td = E('td', { 'class': 'td' }, kids);
	td.dataset.sort = (d.rtt_ms != null) ? String(d.rtt_ms) : '-1';
	return td;
}

return view.extend({
	load: function () {
		/* 一起把 DHCP 租约与 UCI 读进来：主机名一列靠租约、自定义备注名
		 * 靠 UCI（loadUci 顺手把 alias 段同步进内存表） */
		return Promise.all([
			aui.loadSnapshot(fs),
			aui.loadUci(),
			aui.loadDhcp()
		]).then(function (r) {
			return r[0];
		});
	},

	/* 快照解析：坏掉或缺字段时返回空壳，页面给提示而不是白屏 */
	parse: function (raw) {
		if (!raw)
			return {};
		try {
			const d = typeof raw === 'string' ? JSON.parse(raw) : raw;
			return (d && typeof d === 'object') ? d : {};
		} catch (e) {
			return {};
		}
	},

	/* 「在线」的判据：还有活动连接，或最近一次采样仍有速率。
	 * 只看 conns 会漏掉 UDP——DNS 这类请求没有连接概念，但速率不为零；
	 * 只看速率会漏掉刚建好、还没跑满一个采样周期的连接。 */

	render: function (data) {
		const self = this;
		const root = E('div', {});
		/* 最近一次拿到的快照。搜索框重绘时用它，否则筛完一次就把
		 * 刷新来的新数据冲掉了 */
		let latest = data;
		let keyword = '';
		/* 视图模式只对当前浏览器生效；没存过或值不是 '1' 一律按简洁模式。 */
		let detailMode = false;
		try {
			detailMode = (localStorage.getItem('appdpi.users.detail') === '1');
		} catch (e) {
			detailMode = false;
		}

		const draw = function (raw) {
			if (raw !== undefined)
				latest = raw;
			const doc = self.parse(latest);
			const names = aui.buildAppNames(doc);
			/* 未加载 MAC 厂商库时整列不画：设备行上也没有 mfg 字段 */
			const showMfg = aui.ouiLoaded(doc);

			/* 本机（local=1）也列出来：用户要知道路由器自己占了多少流量。
			 * 早先把它排掉，是因为它的各个地址单独成行、fe80 那行只有零星
			 * NDP/MLD 控制流量，5 秒平均速率在 0 上下抖，页面里表现为"本机
			 * 时有时无"。现在引擎按网卡 MAC 把本机地址并成一行，主地址是
			 * v4，判据稳定，排除它反而让人以为路由器不在网上。 */
			/* 判据与概览页共用：多一个"必须有地址"的条件，两页的人数就会
			 * 对不上（只有 MAC、还没分配地址的那几台） */
			const users = aui.onlineDevices(doc);

			while (root.firstChild)
				root.removeChild(root.firstChild);

			/* 健康横幅：这一页原来在读不到快照时直接留一片空白，
			 * 看不出是"没人上网"还是"服务没跑" */
			const bn = aui.banners(aui.health(doc));
			if (bn)
				root.appendChild(bn);

			/* 这一页不放汇总卡片：人数、连接数、上下行速率在概览页已经
			 * 有了，同一批数字在两页各画一次，改口径时就要改两处。
			 * 这里直接进表格，回答「谁在干什么」 */

			if (!users.length) {
				root.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
					_('No online clients right now. They will be listed here one by one once traffic passes the capture interface.')
				]));
				return;
			}

			/* 默认按总速率排：谁最活跃谁在最上面，与人查看时的直觉一致 */
			users.sort(function (a, b) {
				return ((b.in_bps || 0) + (b.out_bps || 0))
					- ((a.in_bps || 0) + (a.out_bps || 0));
			});

			const shown = keyword
				? users.filter(function (d) {
					/* 地址列表也要参与匹配：双栈设备的 v6 地址不在 ip
					 * 字段里（那是主地址，恒为 v4），只比 ip 会让用户
					 * 拿 v6 地址搜不到这台设备。 */
					const hay = [ d.ip, d.hostname, d.mac, d.mfg, d.mfg_raw ]
						.concat(Array.isArray(d.addrs) ? d.addrs : [])
						.join(' ').toLowerCase();
					return hay.indexOf(keyword.toLowerCase()) >= 0;
				})
				: users;

			if (!shown.length) {
				root.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
					_('No clients matching "') + keyword + _('".')
				]));
				return;
			}

			const rows = shown.map(function (d) {
				const cell = function (c) {
					return E('td', { 'class': 'td' }, [ c ]);
				};
				/* L.url 只接受字符串段，传对象会被它的路径正则静默丢进
				 * 查询串的空白里，链接就没有 ?ip= 了。自己拼并转义
				 * （IPv6 地址里有冒号）。 */
				const addrLink = function (a) {
					/* 带上 mac 与族：详情页按 MAC + 族聚合，双栈设备只算
					 * 点进来的那一族 */
					return E('a', {
						'href': aui.deviceUrl({
							ip: a,
							mac: d.mac,
							fam: a.indexOf(':') >= 0 ? '6' : '4'
						})
					}, [ aui.addrEl(a) ]);
				};
				/* 一台设备一行：引擎按 MAC 把 v4/v6（以及换过的地址）并到了
				 * 同一个 addrs 列表里，这里分上下两行显示——v4 在上面，
				 * v6 在下面。链路上只有 v6 的机器就只显示 v6。 */
				/* 地址格统一由 aui.addrCell 画：每族默认只显示第一个，其余折叠
				 * 在可点击的「 +」后面（点开变「 −」）。 */
				const addrCell = aui.addrCell(d, addrLink);
				const row = [
					addrCell,
					/* 主机名与 MAC 合成一列，上下两行：名称在上、MAC 在下，
					 * 认不出名字就只写 MAC。两列并排时其中一列常年是空的，
					 * 空列比少一列更占地方 */
					cell(aui.devLabelCell(d))
				];
				if (showMfg)
					row.push(aui.mfgCell(d));
				const io = aui.ioText(d);
				row.push(
					/* 数字格必须自己挂不换行的类：
					 * `8.39 Mbps`、`1.00 MB / 512.00 KB` 在窄列里都会被
					 * 断成两行，读数时得先拼回去 */
					aui.num(String(d.conns || 0))
				);
				if (detailMode)
					row.push(buildRttCell(d));
				row.push(
					/* 上下行速率拆成独立两列，各自按原始 bps 排序 */
					aui.num(aui.fmtRate(d.in_bps || 0), d.in_bps || 0),
					aui.num(aui.fmtRate(d.out_bps || 0), d.out_bps || 0)
				);
				if (detailMode) {
					row.push(
						/* 累计上下行同样独立成列，按原始字节数排序 */
						aui.num(io.down, d.in_bytes || 0),
						aui.num(io.up, d.out_bytes || 0),
						aui.num(aui.fmtDuration(d.online_ms || 0), d.online_ms || 0)
					);
				}
				row.push(
					/* 最近活动：最后一次看到它发包的时刻。在线时长说明
					 * "开了多久"，这一列说明"刚才还在不在动"——两者一起看
					 * 才分得清一台挂着长连接却不干活的机器 */
					aui.num(aui.ago(d.last), d.last),
					/* 活跃应用与概览「在线设备」共用 aui.activeAppsCell：
					 * 按最近活动时间排序，最多 5 个，应用名可点开详情 */
					aui.activeAppsCell(doc, d, names, 5)
				);
				return row;
			});

			const heads = [ _('Client'), _('Hostname / MAC') ];
			if (showMfg)
				heads.push(_('Manufacturer'));
			heads.push(_('Active Connection Count'));
			if (detailMode) {
				heads.push(
					_('Handshake RTT'), _('Download Rate'), _('Upload Rate'),
					_('Total Downstream Traffic'), _('Total Upstream Traffic'),
					_('Online Time')
				);
			} else {
				heads.push(_('Download Rate'), _('Upload Rate'));
			}
			heads.push(_('Last Activity'), _('Active Applications'));
			/* 主机名/供应商/握手时延/实时速率/累计/在线时长/最近活动这几列
			 * 的表头都是短词，在窄列里会被逐字竖排；「活跃应用」本来就长，
			 * 允许它换行。插入「制造商」列后，nowrap 的列下标整体后移一格。
			 * 简洁模式 8 列：Client, Hostname, [Mfg], Conns, Down, Up, Last, Apps；
			 * 详细模式 12 列：Client, Hostname, [Mfg], Conns, RTT, Down, Up,
			 * TotalDown, TotalUp, Online, Last, Apps。 */
			let nowrap;
			if (detailMode) {
				nowrap = showMfg ? [ 1, 2, 4, 5, 6, 7, 8, 9, 10 ]
					: [ 1, 3, 4, 5, 6, 7, 8, 9 ];
			} else {
				nowrap = showMfg ? [ 1, 2, 4, 5, 6 ] : [ 1, 3, 4, 5 ];
			}
			const tbl = makeTable(heads, nowrap);
			aui.fillTable(tbl, rows, E('em', {}, [ _('No online clients') ]));
			root.appendChild(aui.scrollX(tbl));

		};

		const ctl = aui.control(null, function () { timer.restart(); });

		const refresh = function () {
			/* 每次刷新都重读租约：新设备接进来之后，主机名要立刻出现，
			 * 不能等下一次重启 */
			return Promise.all([
				aui.loadSnapshot(fs),
				aui.loadDhcp()
			]).then(function (r) {
				draw(r[0]);
				const doc = self.parse(r[0]);
				if (doc && doc.meta && doc.meta.ts)
					ctl.setStamp(doc.meta.ts);
			});
		};

		/* 刷新按钮进控制条：它和搜索框做的是不同的事，混在一行会误点 */
		ctl.el.appendChild(E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:.45em',
			'click': function (ev) {
				ev.preventDefault();
				return refresh();
			}
		}, [ _('Refresh') ]));

		const timer = aui.poll(refresh, root);

		draw(data);
		const first = this.parse(data);
		if (first && first.meta && first.meta.ts)
			ctl.setStamp(first.meta.ts);

		/* 搜索框自己触发重绘，不走 uci 表单：这一页是只读的，
		 * 套一层表单会把「输入即筛选」变成「点保存才筛选」 */
		const search = E('input', {
			'type': 'text',
			'class': 'cbi-input-text appdpi-search',
			'placeholder': aui.ouiLoaded(first)
				? _('Filter by IP, hostname, MAC or manufacturer')
				: _('Filter by IP, hostname or MAC'),
			'input': function (ev) {
				keyword = ev.target.value.trim();
				draw();
			},
			'keyup': function (ev) {
				if (ev.key === 'Escape') {
					ev.target.value = '';
					keyword = '';
					draw();
				}
			}
		});

		const detailToggle = E('input', { 'type': 'checkbox' });
		detailToggle.checked = detailMode;
		detailToggle.addEventListener('change', function () {
			detailMode = !!detailToggle.checked;
			try {
				localStorage.setItem('appdpi.users.detail', detailMode ? '1' : '0');
			} catch (e) {
				/* 隐私模式等场景下 localStorage 不可用，仅本次会话生效 */
			}
			draw();
		});
		const detailLabel = E('label', {
			'class': 'appdpi-detail-toggle'
		}, [ detailToggle, _('Detailed view') ]);

		return aui.page([
			aui.styleLink(),
			/* 刷新条跟标题同一行，搜索框单独一行、靠右：它管的是下面那张
			 * 表，摆在表的右上角，眼睛从表格往上扫第一眼就落在它上面 */
			/* 页头一张卡片；搜索框与表格同一张卡片（搜索框管的是下面那张表，
			 * 分成两个盒子时框像是全页的过滤器，和表格的关系看不出来） */
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Users Online'), ctl.el),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Only devices that are online right now, ordered by current up/down rate from high to low. Click an address for that address own statistics.')
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'appdpi-search-row' }, [ search, detailLabel ]),
				root
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
