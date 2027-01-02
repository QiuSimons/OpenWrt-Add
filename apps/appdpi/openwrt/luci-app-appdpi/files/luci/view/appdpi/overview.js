'use strict';
'require fs';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';


/*
 * appdpi 全局概览。
 *
 * 数据只有一个来源：引擎周期写出的状态文档。它由引擎自己「临时文件 + rename」
 * 原子替换，因此任何时刻读到的都是完整 JSON，不存在读到半截的情况。
 * 页面不调用 ubus、不 exec 命令，权限面只有这一个文件的读。
 */




/* 24 小时流量趋势。数据取自 --persist 目录下的历史点：和历史趋势页读
 * 同一份文件、走同一个 series 命令。
 *
 * 早先这里读的是状态文档里的 series 节，那是引擎内存里的另一份数据。
 * 于是设置页「清空历史趋势」把文件删掉之后，概览还在画删掉的那些点，两页
 * 对不上——同一件事有两个来源，迟早会分叉。一个来源：文件。
 *
 * 图和历史趋势页的「流量趋势」是同一张：同样的两条曲线、同一组颜色、
 * 同一个数值格式和悬停浮层。早先这里是个 130px 高的缩略图，没有坐标轴
 * 也没有悬停，只能看个轮廓。 */
const TREND_HOURS = 24;
/* 默认 5 分钟一个采样点，缓存一分钟足够：概览每 5 秒刷新一次，没必要每次
 * 都 exec 一遍命令去读同样几个文件 */
const TREND_TTL_MS = 60000;
let trendCache = null;

/* series 的输出是「每条曲线一个对象」，name 形如 eth0.bpsin。一个点同时带
 * 上行与下行，所以按 x 合并成两列 */
function pickCurve(arr, metric) {
	for (let i = 0; i < (arr || []).length; i++) {
		const n = arr[i].name || '';
		if (n === metric || n.endsWith('.' + metric))
			return (arr[i].data || []).slice();
	}
	return [];
}

function fetchTrend() {
	if (trendCache && Date.now() - trendCache.at < TREND_TTL_MS)
		return Promise.resolve(trendCache);

	/* 序列交给 aui.fetchSeries 按 6 小时切片取：一次读 24 小时的九条曲线
	 * 序列化出来近 300 KB，超过 ubus 的 256 KiB 回复上限，rpcd 只能回
	 * UBUS_STATUS_NOT_SUPPORTED，页面就只剩「命令没有正常返回」——这张
	 * 24 小时图一直加载失败就是这个原因。 */
	return aui.seriesDir().then(function (dir) {
		return aui.fetchSeries(dir, TREND_HOURS);
	}).then(function (res) {
		let points = [], error = (res && res.error) || null;
		if (!error) {
			try {
				const arr = res.series || [];
				const byX = {};
				pickCurve(arr, 'bpsin').forEach(function (p) {
					(byX[p.x] = byX[p.x] || { x: p.x }).bpsin = p.y;
				});
				pickCurve(arr, 'bpsout').forEach(function (p) {
					(byX[p.x] = byX[p.x] || { x: p.x }).bpsout = p.y;
				});
				points = Object.keys(byX).map(function (k) { return byX[k]; })
					.sort(function (a, b) { return a.x - b.x; });
			}
			catch (e) {
				error = 'json';
			}
		}
		trendCache = { at: Date.now(), points: points, error: error };
		return trendCache;
	});
}

function trendSection(trend) {
	const pts = (trend && trend.points) || [];
	if (!pts.length)
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Trend') ]),
			E('em', {}, [
				(trend && trend.error)
					? _('Failed to read the history; the command did not return successfully.')
					: _('No records in this period.')
			])
		]);

	/* 两条曲线共用同一批 x：状态文档里一个采样点同时带 bpsin 与 bpsout，
	 * 不会出现某条线缺某个时刻的情况。缺字段时按 0 画，不是跳过——
	 * 跳过会让曲线在那一格断开，看着像"引擎没工作"。 */
	const series = [
		{
			points: pts.map(function (p) { return { x: p.x, y: Number(p.bpsin) || 0 }; }),
			color: '#06b6d4', label: _('Downstream')
		},
		{
			points: pts.map(function (p) { return { x: p.x, y: Number(p.bpsout) || 0 }; }),
			color: '#f97316', label: _('Upstream Traffic')
		}
	];

	const timeAxis = function (sec) {
		const d = new Date(sec * 1000);
		return String(d.getHours()).padStart(2, '0') + ':' +
			String(d.getMinutes()).padStart(2, '0');
	};

	/* 和历史趋势页的「流量趋势」用同一套图：图例可点（点一个只看它、
	 * 再点别的就一起看、双击还原），无数据处按 0 画。两处数据源不同
	 * （这里是内存里的最近点，那里读持久化文件），但读者眼里是同一件事，
	 * 交互不一样反而像两个功能。 */
	return E('div', { 'class': 'cbi-section' }, [
		aui.chartWithLegend(
			moreLink('trend', null, _('24-Hour Traffic Trend')),
			series,
			/* 不传 height：areaChart 按屏宽决定（窄屏翻倍），
			 * 这里写死会让移动端又变回 76px 高的细带 */
			{ width: 1000, fmt: aui.fmtRate, timeAxis: timeAxis }
		)
	]);
}

function cell(content, cls) {
	return E('td', { 'class': cls || 'td' }, [ content ]);
}

/* 概览里的应用名统一从这里出。点开的是同一个详情弹窗，和流量详情页一致——
 * 同一件事在两个页面上点出不同结果，比不能点更糟。 */
/* 分类标题末尾的 »：跳到流量详情页对应的标签，或设备详情页。
 *
 * 概览只放前几名，想看全量就得去详情页；不给入口，用户得自己从菜单点
 * 「流量详情」再找标签——多两步，而且不知道点哪个。
 *
 * 整串（标题文字 + »）都是链接：只让 » 可点的话，标题看起来根本不像入口，
 * 用户得先猜到那个符号能点。颜色与下划线由 .appdpi-more 统一压掉，静止时
 * 与普通标题没有区别，只有悬停才变色——显示样式和以前一致。
 */
function moreLink(page, tab, label) {
	const base = aui.baseUrl();
	const href = tab ? (base + '/top?tab=' + encodeURIComponent(tab))
	                 : (base + '/' + page);
	return E('a', {
		'href': href,
		'class': 'appdpi-more',
		'title': label
	}, [
		label,
		/* 箭头右边留宽一点、左边用负外边距抵掉：点击范围比一个字符宽，
		 * 但 » 看起来是紧贴标题的，中间不会空出一个空格的位置。 */
		E('span', { 'style': 'padding:0 .45em 0 .1em; margin-left:-.05em' }, [ '\u00bb' ])
	]);
}

/* 概览每张表只显示前 N 行（默认 20，可在设置里改）。被截掉的那些如果不
 * 说一声，用户看到的就是"某个设备/应用时有时无"——它只是在第 N 名边界上
 * 浮动。排名靠后的条目流量差得很少，进出榜单很频繁。
 *
 * 提示挂在标题右侧、一句话说完。标题本身就是去完整列表的入口（带 »），
 * 表格下面再来一整句解释加一个链接，是同一件事说了两遍；而且那行字比
 * 表格还显眼，反倒盖过了"还有没显示完的"这个信息本身。 */
function truncatedHint(total, lim) {
	/* 放在标题右边、只用一句话：标题本身就是去完整列表的入口（带 »），
	 * 表格下面再来一整句解释加一个链接，是同一件事说了两遍。
	 *
	 * 没截断时返回空 span 而不是 null——null 作为子节点会被渲染成 "null"，
	 * 之前表不满 20 行时页面上就真的印着这四个字母。 */
	const text = (total && total > lim)
		? [ _('Top N only').replace('N', String(lim)) ]
		: [];
	return E('span', { 'class': 'appdpi-hint' }, text);
}

/* lite 版没有执行层与控制面，状态文档里会带 meta.lite:true。 */
function isLiteDoc(doc) {
	return Boolean(doc && doc.meta && doc.meta.lite);
}

/* 状态文档可能是已解析对象，也可能是旧引擎路径给的字符串。 */
function isLiteRaw(raw) {
	if (!raw)
		return false;
	let doc = raw;
	if (typeof raw === 'string') {
		try {
			doc = JSON.parse(raw);
		}
		catch (e) {
			return false;
		}
	}
	return isLiteDoc(doc);
}

/* 服务停用、没有状态文档 meta 时，用 version 输出的 (lite) 兜底判断版本。
 * 命令失败或超时都按完整版处理，避免把完整版文案误换成 lite 版。 */
function probeLite() {
	return Promise.race([
		Promise.resolve().then(function () {
			return fs.exec('/usr/bin/appdpi', [ 'version' ]);
		}),
		new Promise(function (r) { setTimeout(function () { r(null); }, 2500); })
	]).then(function (res) {
		return Boolean(res && typeof res.stdout === 'string' &&
			res.stdout.indexOf('(lite)') >= 0);
	}).catch(function () {
		return false;
	});
}

/* lite 版没有策略，也就不会出现「策略用了地理条件却没加载库」的提示。 */
function healthBanners(doc) {
	const list = aui.health(doc);
	if (!isLiteDoc(doc))
		return aui.banners(list);
	return aui.banners(list.filter(function (b) { return b.kind !== 'geo'; }));
}

/* 执行层状态：阻断与限速实际走通了哪条路。
 *
 * mark_mode 由引擎判定（src/main.c 的 doc_meta）：bpf 表示 eBPF 分类器能把
 * mark 写进 skb，nft 表示退回 nft 打标，none 表示两条路都没通。但光看
 * mark_mode 不够——bpf_attached 为 0 时程序根本没挂上，mark_mode 却仍可能
 * 报 bpf（引擎按"能不能加载"判定，不是"挂没挂上"）。所以两者要一起看。
 *
 * 返回空串表示字段缺失，调用方会跳过这一项，不留空格子。 */
function enforcementText(meta) {
	const mode = meta && meta.mark_mode ? String(meta.mark_mode) : '';
	if (!mode || mode === 'none')
		return mode === 'none' ? _('none') : '';
	if (mode === 'bpf')
		return Number(meta.bpf_attached) ? 'bpf' : 'bpf (not attached)';
	return mode;
}

/* 上行打标器：bpf_up_attached 为 0 说明上行限速没有入口；挂上了再看挂法，
 * tcx 排在其他 ebpf 程序之前、clsact 是降级（设备上 dae/honk 在跑时可能
 * 一次都不执行）。这几个字段引擎早就在写，面板此前一处都没显示。 */
function upstreamMarkingText(meta) {
	if (!Number(meta.bpf_up_attached))
		return _('Not attached');
	const mode = meta.bpf_up_mode ? String(meta.bpf_up_mode) : '';
	const ifs = meta.bpf_up_ifaces ? String(meta.bpf_up_ifaces) : '';
	if (!mode)
		return _('Attached');
	return ifs ? mode + ' ' + ifs : mode;
}

return view.extend({
	load() {
		/* 每张表的行数来自 UCI（option panel_rows，默认 10）。读不到就退回
		 * 默认值，不因为一个显示偏好让整页打不开。 */
		return Promise.all([
			aui.loadSnapshot(fs),
			aui.loadUci(),
			/* 租约文件：设备那一列的「主机名 · MAC」靠它才有名字 */
			aui.loadDhcp(),
			/* 趋势图和历史趋势页同源，首屏就要有，不能先用空图占位：
			 * 空图与"这段时间真的没有记录"在页面上长得一模一样 */
			fetchTrend()
		]).then(function (r) {
			aui.setConfigRows(uci.get('appdpi', 'main', 'panel_rows'));
			/* 服务被停用时引擎根本不跑，状态文档是上一轮留下的旧文件。
			 * 不先看这个值，页面会把旧快照当成实时数据——看着像在跑，
			 * 其实一个包都没在识别。UCI 里没有这项的老安装按启用算。 */
			const en = uci.get('appdpi', 'main', 'enabled');
			const enabled = !(en === '0' || en === 0 || en === false);
			/* 服务停用时状态文档可能还是停用前留下的旧快照，用二进制
			 * 版本输出兜底判断 lite，避免停用卡片继续沿用完整版口径。 */
			const liteP = enabled ? Promise.resolve(isLiteRaw(r[0])) : probeLite();
			return liteP.then(function (lite) {
				return {
					raw: r[0],
					trend: r[3],
					enabled: enabled,
					lite: lite
				};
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

	summary(doc) {
		const devs = doc.devices || [];
		/* 「识别应用数」数全部有流量的应用：traffic_counts 是累计总表
		 * 的完整行数。 */
		const appCount = (doc.traffic_counts && doc.traffic_counts.apps != null)
			? Number(doc.traffic_counts.apps) || 0 : 0;
		let conns = 0, up = 0, down = 0, upRate = 0, downRate = 0;
		devs.forEach(function(d) {
			/* 「活动连接」只算在线设备的：离线设备的连接数虽然会随时间
			 * 衰减，但收尾之前还挂着一批，算进去会让这个数虚高（实测
			 * 全部设备合计 348、只算在线设备 270）。累计流量照旧算全部，
			 * 那是历史总量，与此刻在不在线无关。 */
			if (d.live)
				conns += Number(d.conns) || 0;
			down += Number(d.in_bytes) || 0;
			up += Number(d.out_bytes) || 0;
			downRate += Number(d.in_bps) || 0;
			upRate += Number(d.out_bps) || 0;
		});

		const item = function(label, value) {
			return E('div', { 'class': 'ifacebox' }, [
				E('div', { 'class': 'ifacebox-head' }, [ label ]),
				E('div', { 'class': 'ifacebox-body' }, [ value ])
			]);
		};

		/* 卡片下面原来还有一行「接口：eth0　规则数：…　运行时长：…　构建：…」。
		 * 它把四件只在排障时才有用的事摊在首屏，读者日常要看的五个数字反而
		 * 被这行字压住了。这些先挪到设置页摘要，又挪回这里单独成一节：排障时
		 * 最先要看的几个数，不该跳到另一个页面去找。 */
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Overview') ]),
			E('div', { 'class': 'ifacebox-grid' }, [
				/* 「在线设备」是当前在线条数，不是"设备表里有几行"：
				 * 引擎的设备表只增不减（设备详情要列启动以来的全部设备），
				 * 直接数 devs 会把早就离线的一起算进去。判据与在线用户页
				 * 共用 aui.isOnline。 */
				item(_('Online Devices'), String(aui.onlineDevices(doc).length)),
				item(_('Active Connection Count'), String(conns)),
				item(_('Detected Applications'), String(appCount)),
				/* 速率紧跟应用数：前三项是"现在什么样"，后两项是"到现在
				 * 一共用了多少"，中间插两个瞬时值才对得上读者的顺序 */
				item(_('Download Rate'), aui.fmtRate(downRate)),
				item(_('Upload Rate'), aui.fmtRate(upRate)),
				item(_('Total Downstream'), aui.fmtBytes(down)),
				item(_('Total Upstream'), aui.fmtBytes(up))
			])
		]);
	},

	/* 引擎自己的几个数：跑了多久、规则库是哪一版、数据是哪一刻的、规则有没有
	 * 加载、处理多快、占多少内存、抓的哪个网卡。原先挤在概览首屏的一行小字里，
	 * 后来挪去设置页摘要——排障时最先要看的恰恰是这几个数，却要先跳到另一个
	 * 页面。
	 *
	 * 设置页那边只剩设备数与流表淘汰次数。同一件事不在两页各说一遍：两边都写，
	 * 迟早一处跟着改、另一处不动，用户看到两个数对不上（AGENTS.md 里那条）。
	 *
	 * 「数据时间」在这一行和页头刷新条上各有一份（后者是 aui.control 的全局
	 * 刷新提示，每页都有）。同页两处是有意留的：排障要看的是"这份快照是哪一
	 * 刻的"，得能和下面那张表的数放在一起读，不该让眼睛在页头与表格间来回找。 */
	engineSection(doc) {
		const meta = (doc && doc.meta) || {};
		const items = [];
		/* 值缺失就整项不画。meta 里没有的字段是 undefined，塞进 td 会被渲染成
		 * 字面的 "undefined"——不满 20 行时印出 "null" 是同一个坑。 */
		const add = function (label, value) {
			if (value === null || value === undefined || value === '')
				return;
			items.push({ 'label': label, 'value': value });
		};

		add(_('Uptime'), meta.uptime_ms ? aui.fmtDuration(meta.uptime_ms) : '');
		add(_('Rulepack Version'), meta.rule_version || '');
		/* 数据时间用引擎写入快照的时刻（meta.ts），不是文件的 mtime：
		 * 读文件这个动作本身会刷新 mtime，那不代表数据是哪一刻的 */
		add(_('Data time'), meta.ts ? aui.fmtStamp(meta.ts) : '');
		/* 采集模式：完整版挂上 eBPF 旁路后显示「eBPF 旁路」，其余情况
		 * （含 Lite 版与自动回退）显示 libpcap。规则数不再在这栏显示，
		 * 规则库没加载的告警仍在设置页摘要里。 */
		add(_('Capture Mode'), meta.acct_mode === 'ebpf'
			? _('eBPF Bypass') : 'libpcap');
		/* 构建标识：排查「设备上跑的是哪一版」时只有它说了算，版本号与文件
		 * 时间戳都不可靠。字段缺失时写「未知」，不留空格子 */
		add(_('Build'), meta.build ? String(meta.build) : _('Unknown'));
		add(_('Packets Processed'), (meta.pkts === undefined || meta.pkts === null)
			? '' : String(meta.pkts));
		add(_('Average Packet Rate'), (meta.pps === undefined || meta.pps === null)
			? '' : String(meta.pps) + ' pps');
		add(_('Resident Memory'), meta.mem_rss_kb
			? aui.fmtBytes(meta.mem_rss_kb * 1024) : '');
		add(_('Capture Interface'), meta.iface || '');
		/* 执行层只存在于完整版：lite 版不加载 eBPF/nft/tc，也不显示
		 * 打标状态、子键判定与上行挂载情况。 */
		if (!isLiteDoc(doc)) {
			/* 执行层：阻断与限速到底走通了哪条路。mark_mode 是引擎自己判定的
			 * 实际打标路径（bpf / nft / none），bpf_attached 说明 eBPF 程序有没有
			 * 真的挂上。两者要一起看：mark_mode=bpf 但没挂上，等于什么都没做。
			 * 这一项在面板别处都没有，而它恰恰决定阻断与限速是否生效。 */
			add(_('Enforcement'), enforcementText(meta));
			/* 子键判定与上行打标是一对：都是 eBPF 里"可能静默缺失"的子能力，
			 * 与 Enforcement 同一类，而 Enforcement 只回答打标走的是哪条路。
			 * 两项**成对出现、成对省略**：只加一项会把两列从 6/6 排成 6/5
			 * （用户明确说过"加一个不整齐不如不加"）。老引擎没有 bpf_subkeys
			 * 字段，两项都不画，仍是 5/5；nft/none 模式下画"子键判定：降级"
			 * 会让人以为 eBPF 在用而子键坏了，所以也只跟 bpf 模式一起出。 */
			if (meta.mark_mode === 'bpf' && meta.bpf_subkeys !== undefined &&
			    meta.bpf_up_attached !== undefined) {
				add(_('Upstream Marking'), upstreamMarkingText(meta));
				add(_('Subkey Gating'), Number(meta.bpf_subkeys)
					? _('Enabled') : _('Degraded'));
			}
		}

		/* 两列排布：10 项排成单列时右侧空一大片，而每项的值都很短。
		 * 左列取前一半、右列取后一半，读起来是「运行状态 | 处理量」两组，
		 * 不是把相关项拆散。
		 *
		 * 用 div + flex 而不是 <table>：表格在窄屏上要靠主题的响应式规则
		 * 才能用，而 bootstrap 主题没有那套规则——9 列的表格在 400px 屏上
		 * 每列被压到 40px，内容溢出后整行错位（真机截图确认）。键值对本来
		 * 就不是二维数据，用 flex 表达更直接：每项一行、标签靠左、值靠右，
		 * 两个容器在宽屏并排、窄屏上下堆叠，不依赖任何主题的表格规则。 */
		const half = Math.ceil(items.length / 2);
		const mkList = function (list) {
			const rows = list.map(function (it) {
				return E('div', { 'class': 'appdpi-kv-row' }, [
					E('span', { 'class': 'appdpi-kv-k' }, [ it.label ]),
					/* 值都是短内容（1h 2m / 4321 pps / 20.0 MB），不换行 */
					E('span', { 'class': 'appdpi-kv-v' }, [ it.value ])
				]);
			});
			return E('div', { 'class': 'appdpi-kv-list' }, rows);
		};

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Engine') ]),
			E('div', { 'class': 'appdpi-kv2-wrap' }, [
				mkList(items.slice(0, half)),
				mkList(items.slice(half))
			])
		]);
	},

	devicesSection(doc, names) {
		/* 未加载 MAC 厂商库时整列不画；表头与数据行共用这一个判据 */
		const showMfg = aui.ouiLoaded(doc);
		const heads = [
			E('th', { 'class': 'th' }, [ _('Device') ])
		];
		if (showMfg)
			heads.push(E('th', { 'class': 'th' }, [ _('Manufacturer') ]));
		heads.push(
			E('th', { 'class': 'th' }, [ _('Active Connection Count') ]),
			E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
			E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
			E('th', { 'class': 'th' }, [ _('Downstream Rate') ]),
			E('th', { 'class': 'th' }, [ _('Upstream Rate') ]),
			E('th', { 'class': 'th' }, [ _('Active Applications') ]),
			E('th', { 'class': 'th' }, [ _('Online Time') ]),
			E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
		);
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, heads)
		]);

		/* 设备表 = 在线设备（前 x 条由后面的 slice 截）：与「在线用户」页
		 * 同一份清单，否则两页的设备集合与顺序都不一样 */
		const rows = aui.onlineDevices(doc).map(function(d) {
			/* L.url 只接受字符串段，传对象会被它的路径正则静默丢掉，
			 * 结果就是链接上没有 ?ip=。查询串自己拼并转义（IPv6 含冒号）。 */
			/* 地址格统一由 aui.addrCell 画（每族默认一个，其余折叠在「 +」后） */
			const ident = aui.addrCell(d, function (a) {
				/* a 为 null：离线设备只画一个入口（见 aui.addrCell）。
				 * 概览这张表只列在线设备，理论上走不到，但 addrCell 的
				 * 契约是"离线就传 null"，这里兜住，免得以后放宽筛选时
				 * 在 a.indexOf 上炸掉。 */
				if (a === null || a === undefined) {
					if (!d.mac)
						return E('span', {}, [ _('Offline device') ]);
					return E('a', {
						'href': aui.deviceUrl({ mac: d.mac })
					}, [ _('Offline device') ]);
				}
				/* 与在线用户页一致：带 mac 与族进详情 */
				return E('a', {
					'href': aui.deviceUrl({
						ip: a,
						mac: d.mac,
						fam: a.indexOf(':') >= 0 ? '6' : '4'
					})
				}, [ aui.addrEl(a) ]);
			});

			/* 主机名与 MAC 是设备身份的两条独立线：有主机名就把 MAC 放下面，
			 * 没有就只显示 MAC。都不编造。名字优先级与设备页一致：自定义
			 * 备注名 → DHCP 租约 → 引擎主机名；备注名覆盖原名时把原名放进
			 * title，避免原始信息被一个别名彻底盖掉。 */
			const host = aui.devAlias(d) || aui.devRawHost(d);
			if (host) {
				const attrs = { 'class': 'cbi-section-descr' };
				const tip = aui.devLabelTip(d);
				if (tip)
					attrs.title = tip;
				ident.appendChild(E('div', attrs, [
					host + ' · ' + (d.mac || '-')
				]));
			}
			else if (d.mac)
				ident.appendChild(E('div', { 'class': 'cbi-section-descr' }, [ d.mac ]));

			const io = aui.ioText(d);
			const row = [ ident ];
			if (showMfg)
				row.push(aui.mfgCell(d));
			row.push(
				aui.num(String(d.conns != null ? d.conns : 0)),
				aui.num(io.down, d.in_bytes),
				aui.num(io.up, d.out_bytes),
				aui.num(aui.fmtRate(d.in_bps), d.in_bps),
				aui.num(aui.fmtRate(d.out_bps), d.out_bps),
				/* 与「在线用户」同一口径：按最近活动时间排序，最多 5 个 */
				aui.activeAppsCell(doc, d, names, 5),
				aui.num(aui.fmtDuration(d.online_ms), d.online_ms),
				/* 与流量详情页同一套相对时间（自己是不是刚被写过，
				 * 比"在线时长"更能看出这台设备还在不在） */
				aui.num(aui.ago(d.last), d.last)
			);
			return row;
		});

		aui.fillTable(tbl, rows.slice(0, aui.overviewRows()),
			E('em', {}, [ _('No devices.') ]), { noPager: true });

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', { 'class': 'appdpi-h3-split' }, [
				moreLink('users', null, _('Online Devices')),
				truncatedHint(rows.length, aui.overviewRows())
			]),
			aui.scrollX(tbl)
		]);
	},

	appsSection(doc, names) {
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Application') ]),
				/* 设备数与域名数：回答"这个应用影响面多大"。一个跑了 10 MB
				 * 的应用可能只来自一台机器，另一个跑了 1 MB 的来自二十台。 */
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Domains') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Active Connection Count') ]),
				E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
			])
		]);

		/* 累计应用 + 域名库同名合并；两类条目都用事实集弹窗。 */
		const items = aui.trafficAppItems(doc);
		const rows = items.map(function(it) {
			const open = function() {
				if (it.app_id)
					return aui.trafficAppDetailModal(doc, it.app_id,
						it.url_name || (it.url && it.url.name));
				return aui.trafficUrlDetailModal(doc, it.url_name || it.label);
			};
			return [
				cell(aui.urlAppCell(it.label, null, open)),
				aui.num(String(it.devs)),
				aui.num(String(it.domains)),
				aui.num(String(it.conns || 0)),
				aui.num(aui.fmtBytes(it.down), it.down),
				aui.num(aui.fmtBytes(it.up), it.up),
				aui.num(aui.ago(it.last), it.last)
			];
		});

		aui.fillTable(tbl, rows.slice(0, aui.overviewRows()),
			E('em', {}, [ _('No data.') ]), { noPager: true });

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', { 'class': 'appdpi-h3-split' }, [
				moreLink('top', 'apps', _('Application Distribution')),
				truncatedHint(rows.length, aui.overviewRows())
			]),
			aui.scrollX(tbl)
		]);
	},

	domainsSection(doc) {
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, [ _('Domain') ]),
				E('th', { 'class': 'th' }, [ _('Application') ]),
				/* 设备数：这个域名被几台机器在用。一个被二十台机器访问的
				 * 域名和一个只被一台机器刷了一万次的域名，处置方式不同。 */
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Devices') ]),
				E('th', { 'class': 'th' }, [ _('Hits') ]),
				E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
				E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ]),
				E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ])
			])
		]);

		const domList = aui.trafficDomainItems(doc);
		const rows = domList.map(function(d) {
			return [
				cell(aui.trafficDomainCell(doc, d.domain)),
				cell(d.url_name
					? aui.urlAppCell(d.url_name, '', function() {
						return aui.trafficUrlDetailModal(doc, d.url_name);
					  })
					: aui.trafficAppCell(doc, aui.buildAppNames(doc), d.app_id)),
				aui.num(String(d.devs || 0)),
				aui.num(String(d.hits != null ? d.hits : 0)),
				aui.num(aui.fmtBytes(d.down), d.down),
				aui.num(aui.fmtBytes(d.up), d.up),
				/* 域名表的 last 引擎还没输出（另一条分支在加）：没有就显示
				 * '-'，不能因为字段缺失让整页渲染崩掉。aui.ago 对 0/缺失
				 * 返回的正是 '-'，与其它表走同一条路 */
				aui.num(aui.ago(d.last), d.last)
			];
		});

		aui.fillTable(tbl, rows.slice(0, aui.overviewRows()),
			E('em', {}, [ _('No domain data.') ]), { noPager: true });

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', { 'class': 'appdpi-h3-split' }, [
				moreLink('top', 'domains', _('Domain Distribution')),
				truncatedHint(rows.length, aui.overviewRows())
			]),
			aui.scrollX(tbl)
		]);
	},

	peersSection(doc, names) {
		const showGeo = aui.geoLoaded(doc);
		const heads = [
			E('th', { 'class': 'th' }, [ _('Device') ]),
			E('th', { 'class': 'th' }, [ _('Peer') ]),
			E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Application') ]),
			E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Active Connection Count') ]),
			E('th', { 'class': 'th' }, [ _('Total Downstream Traffic') ]),
			E('th', { 'class': 'th' }, [ _('Total Upstream Traffic') ])
		];
		if (showGeo)
			heads.push(E('th', { 'class': 'th' }, [ _('Location') ]));
		heads.push(E('th', { 'class': 'th', 'style': 'white-space:nowrap' }, [ _('Last Activity') ]));
		const tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, heads)
		]);

		const peers = aui.trafficPeerItems(doc);
		const rows = peers.map(function(p) {
			const row = [
				cell(aui.deviceLink(p.dev)),
				cell(aui.trafficPeerCell(doc, p.peer)),
				/* 窄列里"腾讯"会被拆成上下两行，应用列表头也会竖排 */
				cell(E('span', { 'style': 'white-space:nowrap' }, [
					aui.trafficAppCell(doc, names, p.app_id) ])),
				aui.num(String(p.conns || 0)),
				aui.num(aui.fmtBytes(p.in_bytes), p.in_bytes),
				aui.num(aui.fmtBytes(p.out_bytes), p.out_bytes)
			];
			if (showGeo)
				row.push(cell(p.loc || '-'));
			row.push(aui.num(aui.ago(p.last), p.last));
			return row;
		});

		aui.fillTable(tbl, rows.slice(0, aui.overviewRows()),
			E('em', {}, [ _('No peer data.') ]), { noPager: true });

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', { 'class': 'appdpi-h3-split' }, [
				moreLink('top', 'peers', _('Peer Distribution')),
				truncatedHint(rows.length, aui.overviewRows())
			]),
			aui.scrollX(tbl)
		]);
	},

	render(data) {
		/* load() 交上来的是 { raw, trend }：状态文档与趋势数据来自两个地方
		 * （后者要跑一次命令），不能被当成同一个字符串 */
		const raw = (data && data.raw !== undefined) ? data.raw : data;
		let trend = (data && data.trend) || null;

		/* 服务停用：不画任何表，也不起轮询定时器。留着旧表的后果是
		 * 用户以为还在跑——状态文档是停用前最后一次写的。 */
		if (data && data.enabled === false) {
			return aui.page([
				aui.styleLink(),
				E('div', { 'class': 'cbi-section' }, [
					aui.head(_('Application Identification'), null)
				]),
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, [ _('Service Disabled') ]),
					E('p', { 'class': 'cbi-section-descr' }, [
						data.lite
							? _('The capture process is not running because the service is disabled, so nothing is identified or counted. Statistics start over once it is enabled again.')
							: _('The capture process is not running because the service is disabled, so nothing is identified, blocked or counted. Statistics start over once it is enabled again.')
					]),
					E('p', {}, [
						E('a', {
							'href': L.url('admin/status/appdpi/settings')
						}, [ _('Enable it under Settings') ])
					])
				])
			]);
		}

		/* 加类名是为了让样式只管这一页：区块间距统一只在概览做，
		 * 别的页面各有各的节奏，不跟着一起动。 */
		const root = E('div', { 'class': 'appdpi-overview' });

		const draw = function(data, trend) {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			const doc = this.parse(data);
			/* 健康横幅随每次刷新重画：服务停了要给提示，恢复后要自动消失 */
			const bn = healthBanners(doc);
			if (bn)
				root.appendChild(bn);
			if (!doc) {
				root.appendChild(E('div', { 'class': 'cbi-section' }, [
					E('em', {}, [
						_('Failed to read the status file. Verify that the service is running: /etc/init.d/appdpi status')
					])
				]));
				return null;
			}

			const names = aui.buildAppNames(doc);
			root.appendChild(this.summary(doc));
			root.appendChild(this.engineSection(doc));
			root.appendChild(trendSection(trend));
			root.appendChild(this.devicesSection(doc, names));
			root.appendChild(this.appsSection(doc, names));
			root.appendChild(this.domainsSection(doc));
			root.appendChild(this.peersSection(doc, names));

			/* 快照里带着引擎写入的时刻，用它当「数据时间」；
			 * 文件系统时间会被读取动作本身刷新，不能代表数据是哪一刻的 */
			return doc.meta && doc.meta.ts ? doc.meta.ts : 0;
		}.bind(this);

				/* 手动刷新也保留横向滚动位置：与自动刷新同一条路径 */
		const refresh = function() { return aui.repaint(root, refreshBody); };
		const refreshBody = function() {
			/* 租约每次重读：新设备接入后，设备列的名字要立刻更新。
			 * 趋势数据也重取，但 fetchTrend 内部有缓存——采样间隔是分钟级，
			 * 每 5 秒 exec 一次命令读同样几个文件没有意义 */
			return Promise.all([
				aui.loadSnapshot(fs),
				aui.loadDhcp(),
				fetchTrend()
			]).then(function(r) {
				const ts = draw(r[0], r[2]);
				if (ts) ctl.setStamp(ts);
			});
		};

		/* 手动刷新按钮交给 control 排在间隔下拉框右边 */
		const btn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': ui.createHandlerFn(this, refresh)
		}, [ _('Refresh') ]);

		const ctl = aui.control(null, function() { timer.restart(); }, [ btn ]);

		const timer = aui.poll(refresh, root);

		/* 首屏用 load() 已经拿到的数据同步渲染：异步再读一次会让页面先空一拍，
		 * 而这段时间里测试与用户看到的都是一张空表 */
		const ts0 = draw(raw, trend);
		if (ts0)
			ctl.setStamp(ts0);

		return aui.page([
			aui.styleLink(),
			/* 页头 + 说明也包一张卡片：下面「引擎」等每节都是卡片，页头裸在
			 * 卡片外时，换主题后标题像悬在页面上（Footstrap 的卡片有明显边框
			 * 与底色，对比尤其明显） */
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Application Identification'), ctl.el),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Live summary of online devices, active connections and detected applications. Data is re-read from the capture process every few seconds; click a device or an application for details.')
				])
			]),
			root
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
