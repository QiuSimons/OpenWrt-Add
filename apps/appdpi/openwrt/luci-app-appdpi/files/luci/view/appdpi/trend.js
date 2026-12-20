'require fs';
'require ui';
'require view';
'require appdpi.ui as aui';

/*
 * 历史趋势。
 *
 * 概览里那张 24 小时小图只够看个大概形状：没有刻度、不能换范围、拿不到具体
 * 某一刻的数值。这一页把持久化里的时间序列完整展示出来——可切范围、能给峰值
 * 与均值、能逐点查表。
 *
 * 数据来自 `appdpi series`，它读的是 --persist 目录下按天切分的文件。
 * 没开持久化时命令会返回空，页面要说清楚是「没开」而不是「没数据」。
 *
 * 序列由 aui.fetchSeries 按 6 小时切片取：一次取整窗会撞上 ubus 的
 * 256 KiB 回复上限（24 小时 / 九条曲线近 300 KB），拿到的只有一句
 * 「命令没有正常返回」。
 */

const APPS_PATH = '/usr/share/appdpi/apps.json';
/* 应用名单的缓存。趋势页每 5 秒重绘一次，每次都读 300 KB 的文件不合理 */
let APP_NAMES = null;
/* 规则库的 HTTP协议 分类 id。它是个协议族桶（抖音/腾讯视频/虎牙都挂在
 * 下面），归并时要再下钻一层取业务分类。
 *
 * 写模块级常量而不是往 view 上挂属性：归并是在 fs.read 的回调里做的，
 * 那个函数里的 `this` 不是视图实例，取 `this.HTTPGROUP` 会抛 TypeError，
 * 被 catch 吞掉后映射为空，整张图只剩一块「未知流量」 */
const HTTPGROUP_CAT = 1035;

const RANGES = [
	[ 1, '最近 1 小时' ],
	[ 6, '最近 6 小时' ],
	[ 24, '最近 24 小时' ],
	[ 72, '最近 3 天' ]
];

return view.extend({
	load: function () {
		return { hours: 24 };
	},

	/* 采样点目录取自 UCI（persist.series_dir，留空则是 <配置目录>/series），
	 * 与引擎的 --series-dir 同一口径。再确认目录真的在：series 命令对不存在
	 * 的目录会报错，先探一遍比在页面上抛一堆 stderr 干净 */
	pickDir: function () {
		return aui.seriesDir().then(function (dir) {
			if (!dir)
				return null;
			/* stat 探测超时不代表目录不存在：交给取数那一步去报错 */
			return aui.exists(dir, { fs: fs, assumeOnTimeout: true }).then(function (s) {
				return s ? dir : null;
			});
		});
	},

	fetch: function (hours) {
		const self = this;
		return this.pickDir().then(function (dir) {
			if (!dir)
				return { error: 'nodir' };
			/* 两份序列各自按 6 小时切片取（见 aui.fetchSeries）：整窗一次
			 * 取的话，24 小时的九条曲线近 300 KB，超过 ubus 的 256 KiB
			 * 回复上限，拿到的只是 UBUS_STATUS_NOT_SUPPORTED。 --apps
			 * 走两次调用而不是一次拿全：它要遍历每个点的应用列表，而
			 * 大部分时候没人看那张图。并行发出去，慢的不拖另一张。
			 *
			 * 分片后每片按自己的窗口取前 16 个应用再合并，所以长尾应用
			 * 只会比单次调用出现得更多，不会更少。 */
			return Promise.all([
				aui.fetchSeries(dir, hours),
				aui.fetchSeries(dir, hours, { apps: true })
			]).then(function (r) {
				const res = r[0], appRes = r[1];
				if (res.error)
					return { error: res.error };
				/* 应用序列失败不影响主图：读不到就画空，与原来一致 */
				return self.loadNames().then(function (names) {
					return {
						series: res.series || [],
						apps: (!appRes.error && appRes.series) || [],
						names: names,
						dir: dir
					};
				});
			});
		});
	},

	/* 应用 id → { name, cat }。趋势页不读状态文档，所以自己读一次应用清单；
	 * 读不到就退回 #id，图还是能看，只是读不出是谁。
	 *
	 * cat 是「一级分类」——从应用的 group_id 沿 parent 上溯到根（1044）的
	 * 下一级。流量构成图按分类堆叠，和 口径一致：读者关心的是
	 * "网络电视占了多大一块"，不是"第 47 号应用占了多少"。 */
	loadNames: function () {
		if (APP_NAMES)
			return Promise.resolve(APP_NAMES);
		return aui.readText(APPS_PATH, { fs: fs }).then(function (raw) {
			/* 读不到清单（文件还没生成、权限不对）时不缓存空映射：
			 * 缓存了空对象，一次失败就永久生效，之后每次重绘都拿空映射
			 * 归并，图上只剩一块「未知流量」 */
			if (raw == null)
				return {};
			const map = {};
			try {
				const doc = JSON.parse(raw || '{}');
				const roots = {};
				(doc.roots || []).forEach(function (r) { roots[r] = 1; });
				/* cats 按列存行：[id, parent, name, zh, app_count, ...] */
				const parent = {}, catZh = {};
				(doc.cats || []).forEach(function (c) {
					if (!c || c[0] == null)
						return;
					parent[c[0]] = c[1];
					catZh[c[0]] = (c[3] && String(c[3]).trim()) || c[2] || ('#' + c[0]);
				});
				/* 一级分类，但 HTTP协议 那一支要下钻一层。
				 *
				 * 规则库里 httpgroup 是个协议族桶：抖音、腾讯视频、虎牙、
				 * 天翼视讯这些全挂在它下面，归到一级的话一张图里 90% 的
				 * 色块都是「HTTP协议」，读者看不出网络电视占多少。引擎
				 * 的流量构成图也是按业务分的（Web视频 / 云服务 / 在线教育
				 * / 网页游戏……），所以这一支取它的直接子分类。其它一级
				 * 分类（网络游戏、常用协议…）本身已经是业务口径，不再下钻。 */
				const topOf = function (cid) {
					const chain = [];
					let cur = cid, guard = 0;
					while (cur != null && guard++ < 10) {
						chain.push(cur);
						const p = parent[cur];
						if (p == null || roots[p])
							break;
						cur = p;
					}
					const first = chain[chain.length - 1];
					if (first === HTTPGROUP_CAT && chain.length >= 2)
						return chain[chain.length - 2];
					return first;
				};
				/* apps 按列存行：[id, name, zh, gid, rules] */
				(doc.apps || []).forEach(function (a) {
					if (!a || a[0] == null)
						return;
					const cat = topOf(a[3]);
					map[a[0]] = {
						name: (a[2] && String(a[2]).trim()) || a[1] || ('#' + a[0]),
						cat: cat,
						catZh: catZh[cat] || ('#' + cat)
					};
				});
			} catch (e) {
				/* 解析失败同样返回空映射但不写缓存，下次刷新重试 */
				return {};
			}
			APP_NAMES = map;
			return map;
		}, function () {
			return {};
		});
	},

	/* 每个一级分类一个固定颜色。固定的意义在于同一台设备上刷新几次、
	 * 换台设备看，同一块颜色始终代表同一个分类；按出现顺序取色会让
	 * 颜色随流量变化而漂移，读者没法建立"绿色=流媒体"这种印象。
	 * 未知流量固定用灰：它是"没认出来"的部分，不该和真实分类抢注意力。 */
	CAT_COLORS: {
		/* 一级分类用浅一档的色 */
		1024: '#9ca3af', 1025: '#64748b', 1026: '#8b5cf6',
		1027: '#ec4899', 1028: '#f59e0b', 1029: '#14b8a6',
		1030: '#3b82f6', 1031: '#84cc16', 1032: '#eab308',
		1033: '#06b6d4', 1034: '#a3a3a3', 1035: '#6366f1',
		1036: '#f43f5e', 1037: '#22c55e',
		/* httpgroup 下钻出来的业务分类，同色系取深一档，与上级能对上 */
		1050: '#db2777', 1062: '#7c3aed', 1077: '#0891b2',
		1085: '#475569', 1098: '#e11d48', 1102: '#a78bfa',
		1109: '#65a30d', 1112: '#0284c7', 1115: '#ea580c',
		1119: '#2563eb', 1123: '#059669', 1125: '#737373',
		1126: '#ca8a04', 1135: '#9333ea', 1136: '#4f46e5'
	},
	/* 规则库里「未知流量」那个分类的 id。应用清单读不到时，全部流量
	 * 都归到它名下——宁可显示成一大块未知，也不要画一张标着 #47 的图 */
	UNKNOWN_CAT: 1024,

	/* series 命令的输出是「每条曲线一个对象」，name 形如 br-lan.bpsin。
	 * 拆出指标名做颜色映射：下行蓝、上行红，其余按序取灰阶。 */
	pick: function (arr, metric) {
		for (let i = 0; i < (arr || []).length; i++) {
			const n = arr[i].name || '';
			if (n === metric || n.endsWith('.' + metric))
				return (arr[i].data || []).slice();
		}
		return [];
	},

	stats: function (pts) {
		if (!pts.length)
			return { n: 0, max: 0, avg: 0, last: 0 };
		let max = 0, sum = 0;
		pts.forEach(function (p) {
			if (p.y > max) max = p.y;
			sum += p.y;
		});
		return {
			n: pts.length,
			max: max,
			avg: sum / pts.length,
			last: pts[pts.length - 1].y
		};
	},

	render: function (data) {
		const self = this;
		const root = E('div', {});
		/* 磁贴的数据在 draw() 里才有，容器先建好放进页头卡片 */
		const tilesBox = E('div', {});
		let hours = (data && data.hours) || 24;

		const draw = function (res) {
			while (root.firstChild)
				root.removeChild(root.firstChild);

			if (res.error) {
				const why = {
					nodir: _('No persisted time-series directory found. Records are kept only when capture is started with --persist.'),
					exec: _('Failed to read the time series; the command did not return successfully.'),
					json: _('The time-series output could not be parsed.')
				}[res.error] || _('Read failed.');
				root.appendChild(E('p', { 'class': 'cbi-section-descr' }, [ why ]));
				return;
			}

			const down = self.pick(res.series, 'bpsin');
			const up = self.pick(res.series, 'bpsout');
			const pps = self.pick(res.series, 'pps');

			if (!down.length && !up.length) {
				root.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
					_('No records in this period. Right after capture starts the series may not have enough points yet; check again in a moment.')
				]));
				return;
			}

			const ds = self.stats(down);
			const us = self.stats(up);
			const ps = self.stats(pps);

			/* 磁贴画在页头那张卡片里的容器：标题、说明、范围按钮与这几个
			 * 数字是同一块（都是在回答"现在看的是哪段时间、这段怎么样"），
			 * 分成两处时中间还隔着一条卡片边框 */
			while (tilesBox.firstChild)
				tilesBox.removeChild(tilesBox.firstChild);
			tilesBox.appendChild(E('div', {
				'class': 'ifacebox-grid appdpi-trend-cards'
			}, [
				card(_('Peak Download'), aui.fmtRate(ds.max)),
				card(_('Average Download'), aui.fmtRate(ds.avg)),
				card(_('Peak Upload'), aui.fmtRate(us.max)),
				card(_('Average Upload'), aui.fmtRate(us.avg)),
				card(_('Peak Packet Rate'), String(Math.round(ps.max)) + ' pps'),
				card(_('Samples'), String(ds.n))
			]));

			/* 四类曲线各占一张图。原来只有一张流量图 + 一张逐点表，表的每一行
			 * 就是一个时间点，看了也记不住形状；改成图上悬停读数之后，表就多余了。
			 *
			 * 顺序按"越上层越关心"排：谁在线 → 流量多大 → 多少连接 → 多少包 →
			 * 建连是否健康。单位不同的曲线不放进同一张图，否则量纲差几个数量级，
			 * 小道消息会被压成一条贴底的线。 */
		/* 图例就是开关：点一个只看它，再点别的就两个一起看，双击还原。
		 *
		 * 为什么要做：一张图里摞了十几块分类时，想看清"社交那一段到底什么样"
		 * 得在脑子里先把别的块减掉。点一下把它单独拎出来，比调色板管用。
		 *
		 * 交互本身（需求 1–6）在 aui.chartWithLegend 里，与概览页共用一份
		 * 实现：默认显示除未知外的全部顶层分类（需求 1）；默认状态下点一个
		 * = 只看它（需求 2），再点别的 = 叠加（需求 3），只剩一个时再点它
		 * = 回默认（需求 4）；未知流量是特殊的一条（需求 5），从未知模式点
		 * 回分类时纵轴回到 A（需求 6）。这里只负责备好数据与纵轴值 A。 */
		const plotWithLegend = function (title, ser, chartOpts, legendDefs) {
			return aui.chartWithLegend(title, ser, chartOpts, legendDefs);
		};

		const chart = function (title, defs, fmt, opts) {
				opts = opts || {};
				const ser = [];
				defs.forEach(function (d) {
					const pts = self.pick(res.series, d.key);
					if (pts.length)
						ser.push({ points: pts, color: d.color, label: d.label });
				});

				/* 标题后面跟一串色标。只靠悬停才知道哪根柱是什么颜色的话，
				 * 不移动鼠标就完全读不出这张图画了几条线——尤其在线用户那张，
				 * 紫和青分别代表 IPv6 与 IPv4，猜不出来。 */
				const legs = defs.map(function (d) {
					return E('span', { 'class': 'appdpi-chart-key' }, [
						E('span', {
							'class': 'appdpi-chart-dot',
							'style': 'background:' + d.color
						}),
						E('span', {}, [ d.label ])
					]);
				});

				if (!ser.length) {
					return E('div', { 'class': 'appdpi-chart-block' }, [
						E('h3', {}, [ title ].concat(legs)),
						E('p', { 'class': 'cbi-section-descr' }, [
							_('No samples yet for this metric; a new point appears once per sampling interval.')
						])
					]);
				}

				return plotWithLegend(title, ser, {
					width: 1000, fmt: fmt,
					timeAxis: timeAxis, stack: !!opts.stack,
					xmin: axis.xmin, xmax: axis.xmax
				}, defs);
			};

			/* 应用流量构成：series --apps 给的是「每个应用一条曲线」，
			 * 这里先按规则库的一级分类归并再画。与 口径一致，
			 * 也是这一页唯一"堆叠才有意义"的图。
			 *
			 * 归并而不是直接画应用，是因为一眼能读的是十来块分类，不是几十条
			 * 应用曲线；具体是哪个应用，去「应用」页看。
			 *
			 * app.0 是引擎单独给的「未识别流量」（总速率减全部已识别应用），
			 * 不参与归并，直接归到「未知流量」那一类里。
			 *
			 * 放在最后：前面几张回答"网络整体什么状态"，这张回答"是谁造成的"，
			 * 是下钻而不是概览。 */
			function appBlocks(axis) {
				const list = (res.apps || []).slice();
				if (!list.length)
					return null;
				const meta = res.names || {};
				/* cat_id -> { zh, points: {x -> y} } */
				const byCat = {};
				list.forEach(function (c) {
					const id = Number(String(c.name || '').replace(/^app\./, ''));
					const m = meta[id] || null;
					/* app.0 是引擎算出来的未识别流量；清单读不到时也归到未知，
					 * 免得画出一堆 #123 的图例 */
					const cat = (id === 0 || !m || m.cat == null) ? self.UNKNOWN_CAT : m.cat;
					const box = byCat[cat] || (byCat[cat] = {
						zh: (m && m.catZh) || _('Unknown traffic'),
						points: {}
					});
					(c.data || []).forEach(function (p) {
						box.points[p.x] = (box.points[p.x] || 0) + (Number(p.y) || 0);
					});
				});
				/* 采样时刻：**按采样间隔把整条时间轴铺满**，缺数据的时刻一律为 0。
				 *
				 * 为什么要铺满：series --apps 只为有流量的应用输出点，采集没跑的
				 * 时段连一个点都没有。早先只按"这张图里出现过的 x"（并集）铺点，
				 * 13:30 与 15:03 之间那两个多小时没有采样，折线便把这两点直接连成
				 * 一条斜线——看上去像流量在空档里平稳爬升，比没有数据更误导。
				 *
				 * 按步长铺满之后，每块分类在每个时刻都有点：没流量的那一段贴着 0，
				 * 曲线会先落到底再抬起来，读起来才是真实形状。早先的注释写着"设备
				 * 停机那几段不该凭空画出零流量"，这个判断已被推翻：停机就是没有
				 * 流量，图上掉到 0 比连一条假斜线更接近事实。引擎落盘那一侧本来
				 * 就是这么做的（series_fill_gap 按采样间隔把停机空缺补成 0，见
				 * docs/install.md「进程没运行的时段按 0 记录」），这里只是把同一
				 * 口径补齐到应用序列上。
				 *
				 * 步长取**这张图自己的采样间隔**（相邻采样时刻的最小间隔——空档
				 * 只会把间隔拉大，不会让它变小），取不到时退回查询窗口步长（整页
				 * 共用轴的平均间隔）。起止也取共用轴：几张图看的是同一个查询窗口，
				 * 横轴要能对得齐，且不因为补零把 x 轴拉长到窗口之外。
				 *
				 * 未知流量与顶层分类走的是**同一份 slots**（都在下面的 ser 映射里
				 * 按 slots 取点），不存在"只给分类补零、未知那条还是断的"——
				 * 需求 7 要的是两条路径一致。用户看不到补零代码本身，但两张
				 * 曲线在图上贴底的那一段就是它。 */
				const appSlot = {};
				const appX = [];
				list.forEach(function (c) {
					(c.data || []).forEach(function (p) {
						if (!appSlot[p.x]) {
							appSlot[p.x] = 1;
							appX.push(p.x);
						}
					});
				});
				appX.sort(function (a, b) { return a - b; });
				/* 相邻采样时刻的最小间隔 */
				const stepOf = function (xs) {
					let s = 0;
					for (let i = 1; i < xs.length; i++) {
						const d = xs[i] - xs[i - 1];
						if (d > 0 && (!s || d < s))
							s = d;
					}
					return s;
				};
				let step = stepOf(appX);
				if (!step && axis && axis.count > 1)
					step = Math.round((axis.xmax - axis.xmin) / (axis.count - 1));
				/* 兜底 60：引擎的最小采样间隔（SERIES_INTERVAL_MIN）。
				 * 走到这里说明每条序列都只有一个点，但循环仍要能推进 */
				if (!(step > 0))
					step = 60;

				let t0 = axis && axis.xmin;
				let t1 = axis && axis.xmax;
				if (t0 === undefined || t1 === undefined || !(t1 > t0)) {
					t0 = appX[0];
					t1 = appX[appX.length - 1];
				}
				const slots = [];
				for (let x = t0; x <= t1; x += step)
					slots.push(x);
				/* 共用轴的右端不一定落在步长的格点上：补上，否则最后那段
				 * 空档会被当成"没有这个时刻"，线又去连前一个点 */
				if (slots.length && slots[slots.length - 1] !== t1)
					slots.push(t1);

				const ser = Object.keys(byCat).map(function (cid) {
					const box = byCat[cid];
					const points = slots.map(function (x) {
						return { x: x, y: box.points[x] || 0 };
					});
					const cat = Number(cid);
					return {
						cat: cat,
						points: points,
						color: self.CAT_COLORS[cid] || '#94a3b8',
						label: box.zh,
						/* 未知流量是"没认出来"的部分，量级通常碾压全部
						 * 已识别流量。它单独画一条虚线作参照，不并进堆叠：
						 * 并进去的话其余分类全被压成贴底的一条线，整个图
						 * 只剩"大部分没识别"一个信息。 */
						noStack: cat === self.UNKNOWN_CAT
					};
				}).filter(function (x) { return x.points.length; });
				if (!ser.length)
					return null;
				/* 未知流量压在最底层，其余按总量从大到小。堆叠图里顺序
				 * 就是图例顺序，也是从上往下读的顺序，稳定的次序比"按当刻
				 * 流量排"更好认 */
				ser.sort(function (a, b) {
					/* 未知流量排最后：虚线画在最上层才看得见，压在底下会
					 * 被堆叠块盖住 */
					if (a.cat === self.UNKNOWN_CAT)
						return 1;
					if (b.cat === self.UNKNOWN_CAT)
						return -1;
					const sum = function (x) {
						return x.points.reduce(function (t, p) { return t + p.y; }, 0);
					};
					return sum(b) - sum(a);
				});
				/* 纵轴值 A（需求 1）：按"已识别分类里单条最高的那一个"算，
				 * 留 5% 余量，保证默认视图里全部顶层分类都不溢出。
				 *
				 * A 传给 chartWithLegend 之后在同一份数据里钉死，切图例不重算
				 * （需求 2/3/6）：所有分类都从 0 起画，同一把尺子，单看某一条
				 * 时的高度和叠加时完全一致，能直接比；从未知模式点回分类时也
				 * 精确回到它。窗口变了（切范围）时 draw 会重新取数、重算 A，
				 * 这是"旧 A 失效"的唯一入口，不需要额外判失效。 */
				let baseMax = 0;
				ser.forEach(function (s) {
					if (s.noStack)
						return;
					s.points.forEach(function (p) {
						if (p.y > baseMax)
							baseMax = p.y;
					});
				});

				return plotWithLegend(_('Traffic Composition'), ser, {
					width: 1000, fmt: aui.fmtRate,
					timeAxis: timeAxis,
					/* 不堆叠：各分类各自从 0 起、半透明叠在一起。
					 *
					 * 堆叠（每个分类画在其余分类的累计之上）看起来是"总
					 * 量轮廓"好看，但读不出一条分类自己走了多高——真机上
					 * 未知流量占九成，其余分类的累计曲线全挤在轴顶附近，
					 * 读者看到的是"所有线都拟合在一起"。而且同一时刻各条
					 * 的累计值几乎相同，悬停读数一片一样的数字。
					 *
					 * 各自从 0 起画就没有这个问题：谁高谁低一眼可比，读数
					 * 也是各自的真实流量。代价是重叠处颜色会加深，那正好
					 * 表示"这几类同时有流量"。 */
					stack: false,
					/* 曲线过渡和其他几张图一致：单调三次插值，弧线只在两个
					 * 采样点之间走，不越过两端的值，所以不会凭空画出采样
					 * 时刻之外的峰谷。这里原先用折线，1 小时视图里一分钟
					 * 一个点，直连出来是一串硬拐角，和同页其余几张图放在
					 * 一起看像是两种画法。 */
					/* 未知流量默认关着（需求 1）：它比全部已识别流量加起来
					 * 还大，默认画进来其余分类全被压到底部。点它的图例 = 只
					 * 看未知、纵轴按它的量程重画（需求 5），再点一次回到点
					 * 之前的显示/隐藏状态。 */
					defaultOffCats: [ self.UNKNOWN_CAT ],
					/* 只留 5% 余量：轴顶再高，曲线就只剩下面一大截，
					 * 和"看起来都对"是同一类问题——空白太多反而读不出
					 * 高低差 */
					topHint: baseMax * 1.05,
					xmin: axis.xmin, xmax: axis.xmax
				}, ser);
			}

			/* 整页共用一条时间轴：横轴范围与槽位按所有序列的并集算。
			 * 各图自己算的话，刚上线的新指标（只有两三个点）会把两根柱子
			 * 拉到左右边缘，看着像"一整天就这两个采样"。 */
			const allX = [];
			const seenX = {};
			[ 'bpsin', 'bpsout', 'pps', 'flow', 'devs', 'devs4', 'devs6',
			  'syn', 'synack' ].forEach(function (k) {
				self.pick(res.series, k).forEach(function (p) {
					if (!seenX[p.x]) {
						seenX[p.x] = 1;
						allX.push(p.x);
					}
				});
			});
			allX.sort(function (a, b) { return a - b; });
			const axis = {
				xmin: allX.length ? allX[0] : undefined,
				xmax: allX.length ? allX[allX.length - 1] : undefined,
				count: allX.length
			};

			/* 跨度决定横轴标签：一天内看时分，跨天再看日期才有意义 */
			const axisSpan = axis.xmax - axis.xmin;
			const timeAxis = function (sec) {
				const d = new Date(sec * 1000);
				const mm = String(d.getMonth() + 1).padStart(2, '0');
				const dd = String(d.getDate()).padStart(2, '0');
				if (axisSpan > 86400 * 1.5)
					return mm + '-' + dd;
				return String(d.getHours()).padStart(2, '0') + ':' +
					String(d.getMinutes()).padStart(2, '0');
			};

			const plain = function (v) { return String(Math.round(v)); };
			const rps = function (v) { return String(Math.round(v)) + ' /s'; };

			[
				/* IPv4 与 IPv6 是两种终端的个数，不是"总量由两部分构成"，
				 * 所以不堆叠：堆叠会让 IPv6 那条画在 IPv4 上面，看起来像
				 * "IPv6 比 IPv4 多"，而实际上常常反着。各自从 0 起画，
				 * 谁高谁低一眼就能看出来。 */
				/* IPv6 用户全为 0 时整条系列都不出现：图例不显示、悬停浮框
				 * 也不显示「IPv6 用户 0」。引擎侧已把链路本地与唯一本地地址
				 * 排除在 IPv6 用户之外，所以这里的 0 是"真的没有公网 v6 用户"，
				 * 不是数据缺失。 */
				(function () {
					const v6 = self.pick(res.series, 'devs6');
					const hasV6 = v6.some(function (p) {
						return (Number(p.y) || 0) > 0;
					});
					const defs = [
						{ key: 'devs4', color: '#06b6d4',
						  label: _('IPv4 Clients') }
					];
					if (hasV6)
						defs.push({ key: 'devs6', color: '#a855f7',
						            label: _('IPv6 Clients') });
					return chart(_('Users Trend'), defs,
						function (v) { return String(Math.round(v)); },
						{ statKey: hasV6 ? [ 'devs4', 'devs6' ] : 'devs4' });
				})(),
				chart(_('Traffic Trend'), [
					{ key: 'bpsin', color: '#06b6d4', label: _('Downstream') },
					{ key: 'bpsout', color: '#f97316', label: _('Upstream Traffic') }
				], aui.fmtRate),
				chart(_('Connection Trend'), [
					{ key: 'flow', color: '#22c55e', label: _('Connections') }
				], plain, { statKey: 'flow' }),
				chart(_('PPS Trend'), [
					{ key: 'pps', color: '#eab308', label: _('Packets/s') }
				], function (v) { return String(Math.round(v)) + ' pps'; },
				   { statKey: 'pps' }),
				/* SYN 与 SYN-ACK 分两条：只画 SYN 的话，重传的 SYN 也会被算进去，
				 * 分不清"发起多"还是"建连失败多"。两条线一起看，缺口就是没建成的连接。
				 * 这两个计数器与 PPS 同源，采样的代价只是两个自增。 */
				chart(_('Handshake Trend'), [
					{ key: 'syn', color: '#38bdf8', label: 'SYN' },
					{ key: 'synack', color: '#f472b6', label: 'SYN-ACK' }
				], rps, { statKey: 'syn' }),
				appBlocks(axis)
			].forEach(function (node) {
				/* 每张图各占一张卡片：Footstrap 下卡片有边框与底色，图与图
				 * 之间靠 1.4em 的间距分不开，六张图看下来像一整块 */
				if (node)
					root.appendChild(E('div', { 'class': 'cbi-section' }, [ node ]));
			});

		};

		/* 用主题自带的 ifacebox，与概览页那几个数字同一套外观 */
		const card = function (label, value) {
			return E('div', { 'class': 'ifacebox' }, [
				E('div', { 'class': 'ifacebox-head' }, [ label ]),
				E('div', { 'class': 'ifacebox-body' }, [ value ])
			]);
		};

		/* 范围切换按钮组。历史数据变化慢，这里不挂自动轮询——
		 * 每 5 秒重读一遍 3 天的序列文件只会浪费 IO */
		const bar = E('div', { 'style': 'margin:.5em 0' },
			RANGES.map(function (r) {
				const on = (r[0] === hours);
				return E('button', {
					'class': 'btn cbi-button' + (on ? ' cbi-button-action' : ''),
					'style': 'margin-right:.5em' + (on ? '' : '; opacity:.75'),
					'click': function (ev) {
						ev.preventDefault();
						hours = r[0];
						Array.prototype.forEach.call(bar.children, function (b, k) {
							const sel = (RANGES[k][0] === hours);
							b.className = 'btn cbi-button' + (sel ? ' cbi-button-action' : '');
							b.style.opacity = sel ? '1' : '.75';
						});
						busy();
						return self.fetch(hours).then(draw);
					}
				}, [ r[1] ]);
			}));

		const busy = function () {
			while (root.firstChild)
				root.removeChild(root.firstChild);
			root.appendChild(E('p', { 'class': 'cbi-section-descr' }, [ _('Loading…') ]));
		};

		busy();
		this.fetch(hours).then(draw);

		return aui.page([
			aui.styleLink(),
			/* 标题、说明、范围按钮与峰值磁贴同一张卡片：它们一起回答"看的
			 * 是哪段时间、这段整体如何"，下面的图才是主体 */
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Historical Trends'), null),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Time series are taken from the persistent records of the capture process and stored one file per day.')
				]),
				bar,
				tilesBox
			]),
			root
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
