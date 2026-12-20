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

return view.extend({
	load: function () {
		/* 一起把 DHCP 租约读进来：主机名一列靠它才有内容 */
		return Promise.all([
			aui.loadSnapshot(fs),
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


	/* 某终端此刻在跑哪些应用。按流量从大到小——连接多但全是小包的噪声
	 * 不该排在前面。
	 *
	 * 数据源用 dev_apps，不是 flows：flows 段被引擎按流量截到 top-N
	 * （真机上是 50 条），低流量设备整台都不在里面，列出来就是「-」，
	 * 看着像没识别，其实只是没进采样窗口。dev_apps 是**按设备×应用**
	 * 的汇总表，不随 top-N 丢行。
	 *
	 * 匹配用 MAC，不是主地址：dev_apps 与 flows 都按地址记账，双栈设备
	 * 的 v4 与 v6 各占一行，只比主地址（恒为 v4）会把 v6 上的应用全漏掉。
	 * 没有 MAC 时退回按地址列表比——老快照可能没有 mac 字段。 */
	activeApps: function (doc, dev, names) {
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

		const seen = {};
		((doc && doc.dev_apps) || []).forEach(function (a) {
			if (!mine(a) || !a.app_id)
				return;
			const e = seen[a.app_id] ||
				(seen[a.app_id] = { id: a.app_id, bytes: 0, n: 0 });
			e.bytes += a.bytes || 0;
			/* dev_apps 的 flows 是这台设备上该应用的连接条数，
			 * 累加 v4/v6 两行才是整机的数 */
			e.n += a.flows || 0;
		});

		/* 未识别只存在于 flows 里（dev_apps 不记 app_id=0 的行），
		 * 所以它是采样下的**下限**，不是精确值。 */
		let unknown = 0;
		((doc && (doc.live_flows || doc.flows)) || []).forEach(function (f) {
			if (mine(f) && !f.app_id)
				unknown++;
		});

		const list = Object.keys(seen).map(function (k) { return seen[k]; });
		if (!list.length && !unknown)
			return '';

		list.sort(function (a, b) { return b.bytes - a.bytes; });
		/* 应用名做成可点：这里是"这台设备此刻在跑什么"，点开就能看到它连了
		 * 哪些对端、访问了哪些域名，比只给一个名字有用得多。 */
		const parts = list.slice(0, 4).map(function (e) {
			return E('a', {
				'href': 'javascript:void(0)',
				'click': function () { aui.appDetailModal(doc, e.id); }
			}, [ aui.appLabel(names, e.id) + '(' + e.n + ')' ]);
		});

		/* 有流但没认出来，与「没有活跃流」是两件事：
		 * 前者说明识别没覆盖到（比如直接按 IP 访问、没有域名可匹配），
		 * 后者只是这终端此刻闲着。混成一个「-」会让人以为没有问题。 */
		if (unknown && !parts.length)
			return _('Unidentified') + '(' + unknown + ')';
		if (unknown)
			parts.push(_('Unidentified') + '(' + unknown + ')');

		/* 逗号拼回一行：原来 join 成字符串，现在元素之间要自己插分隔符 */
		const out = [];
		parts.forEach(function (el, i) {
			if (i)
				out.push('、');
			out.push(el);
		});
		return out;
	},

	render: function (data) {
		const self = this;
		const root = E('div', {});
		/* 最近一次拿到的快照。搜索框重绘时用它，否则筛完一次就把
		 * 刷新来的新数据冲掉了 */
		let latest = data;
		let keyword = '';

		const draw = function (raw) {
			if (raw !== undefined)
				latest = raw;
			const doc = self.parse(latest);
			const names = aui.buildAppNames(doc);
			const flows = doc.live_flows || doc.flows || [];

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
					const hay = [ d.ip, d.hostname, d.mac ]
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
						'href': L.url('admin/status/appdpi/device',
							'?ip=' + encodeURIComponent(a) +
							(d.mac ? '&mac=' + encodeURIComponent(d.mac) : '') +
							'&fam=' + (a.indexOf(':') >= 0 ? '6' : '4'))
					}, [ aui.addrEl(a) ]);
				};
				/* 一台设备一行：引擎按 MAC 把 v4/v6（以及换过的地址）并到了
				 * 同一个 addrs 列表里，这里分上下两行显示——v4 在上面，
				 * v6 在下面。链路上只有 v6 的机器就只显示 v6。 */
				/* 地址格统一由 aui.addrCell 画：每族默认只显示第一个，其余折叠
				 * 在可点击的「 +」后面（点开变「 −」）。 */
				const addrCell = aui.addrCell(d, addrLink);
				return [
					addrCell,
					/* 主机名与 MAC 合成一列，上下两行：名称在上、MAC 在下，
					 * 认不出名字就只写 MAC。两列并排时其中一列常年是空的，
					 * 空列比少一列更占地方 */
					cell(aui.devLabelCell(d)),
					/* 这一页列最多（九个），数字格必须自己挂不换行的类：
					 * `8.39 Mbps`、`1.00 MB / 512.00 KB` 在窄列里都会被
					 * 断成两行，读数时得先拼回去 */
					aui.num(String(d.conns || 0)),
					aui.num(aui.fmtRate(d.in_bps || 0), d.in_bps || 0),
					aui.num(aui.fmtRate(d.out_bps || 0), d.out_bps || 0),
					aui.num((function (io) {
						return io.down + ' / ' + io.up;
					})(aui.ioText(d))),
					aui.num(aui.fmtDuration(d.online_ms || 0), d.online_ms || 0),
					/* 最近活动：最后一次看到它发包的时刻。在线时长说明
					 * "开了多久"，这一列说明"刚才还在不在动"——两者一起看
					 * 才分得清一台挂着长连接却不干活的机器 */
					aui.num(aui.ago(d.last), d.last),
					/* 有活跃应用时返回的是元素数组（应用名可点），
					 * 没有时是空串——别把空数组塞进 td，那会是一个空单元格
					 * 而不是一个 "-" */
					cell((function (ap) {
						if (!ap || (Array.isArray(ap) && !ap.length))
							return '-';
						return Array.isArray(ap) ? E('span', {}, ap) : ap;
					})(self.activeApps(doc, d, names)))
				];
			});

			const tbl = makeTable([
				_('Client'), _('Hostname / MAC'), _('Connections'),
				_('Download Rate'), _('Upload Rate'), _('Total Download / Upload'),
				_('Online Time'), _('Last Activity'), _('Active Applications')
			/* 主机名/供应商/累计/在线时长/最近活动这几列的表头都是短词，
			 * 在窄列里会被逐字竖排；「活跃应用」本来就长，允许它换行 */
			], [ 1, 5, 6, 7 ]);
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
			'placeholder': _('Filter by IP, hostname or MAC'),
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
				E('div', { 'class': 'appdpi-search-row' }, [ search ]),
				root
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
