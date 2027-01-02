'require fs';
'require rpc';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';
'require appdpi.geoipdb as gdb';

/*
 * 引擎设置。
 *
 * 这一页补的是 /etc/config/appdpi 里那些原本只能 ssh 上去改的项：抓包网卡、
 * 规则库、流表容量、截断长度、阻断生效方式、CDN 库。之前这些
 * 只写在配置文件注释里，面板上没有任何入口——系统状态页却写着「改配置请到
 * 策略与通道」，而策略与通道管的是策略、时段与带宽通道，两回事。
 *
 * 分三块：引擎（必须重启才生效）、限速与阻断（可 reload）、存储与数据（多数
 * 重启生效）。底部的保存按钮一次性写完并重启采集进程，页面上明确说明这会
 * 清零已累积的统计——参数是启动参数，不 restart 就用不上新值。
 *
 * 地理库整块也在这里：库清单、下载、启用与查询原本单独占一页，页面上只用
 * 一次的两三个开关不值得多一个菜单项，搬进来按「引擎 → 地理库 → 限速与阻断」排。
 * 日志外发有独立页面（logexport.js），不重复。
 */

const NS = 'appdpi';
/* 域名库是可选数据包：文件不在时「启用域名库」这一项整项不渲染——
 * 禁用一个不存在的库没有任何意义。 */
const URLPACK_PATH = '/etc/appdpi/appdpi.urlpack';

/* LuCI 的 uci 模块只封装了 save()/apply()，没有单独的 commit。而保存这里
 * 恰恰不能走 apply：apply 是全局的，会把所有服务的 reload 触发器挨个过一遍，
 * 这台机器上 dae、HomeProxy 都在里面，整条调用超过 ubus 等待上限就回
 * 「uci/apply failed with ubus code 5」，用户看到保存失败、配置其实已落盘。
 *
 * 也不能用命令行 uci commit：前端 uci.set() 把变更存在 rpcd 的会话里，
 * 命令行是另一个进程、读的是 /tmp/.uci，两个地方对不上——命令返回 0，
 * 磁盘上的配置一个字没变，顶栏那条「未保存的配置」还挂着，刷新也不消。
 * 必须用 rpcd 的 commit，它提交的正是当前会话里那份变更。
 */
const callCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ],
	expect: { }
});

/* 兜底用：提交完若当前会话里还剩 appdpi 的条目（别的标签页写的），撤掉 */
const callRevert = rpc.declare({
	object: 'uci',
	method: 'revert',
	params: [ 'config' ],
	expect: { }
});

/* 引擎参数：uci 段、键、默认值、说明、是否数值 */
/* 每一项：[段, 键, 默认值, 帮助文字, 是否数值]。
 *
 * 帮助文字写三件事：这一项管什么、推荐怎么填、填错了会怎样。不写实现
 * 细节——调参数的人要知道的是"该不该动"，不是引擎内部怎么算的。建议值
 * 直接给在句子里，写完默认值用户就不用再猜。 */
const LOG_LEVELS = [
	[ '0', _('0: Errors only') ],
	[ '1', _('1: Warnings') ],
	[ '2', _('2: Information') ],
	[ '3', _('3: Debug') ]
];

const ENGINE = [
	/* 总开关放最前面：它决定这一节其余项有没有意义。关掉时引擎不启动，
	 * 面板概览页显示「已停用」，识别、阻断与统计都不再产生。 */
	[ 'main', 'enabled', '1', _('Uncheck to stop the capture process: nothing is identified, blocked or counted, and the overview page shows the service as disabled. Enabling it again restarts the process and all counters start from zero.'), false, null, 'bool' ],
	/* 与总开关同属"服务怎么跑"这一组：打开服务、要不要显示 fe80:: 都是
	 * 服务本身的行为，其余几项才是采集参数。紧跟总开关放，用户找开关时
	 * 不用在引擎参数里翻。 */
	[ 'main', 'linklocal', '0', _('Show fe80:: addresses too. Off by default: a link-local address never leaves the local link, so it says little about which device this is. When on, they are listed after the device global and ULA addresses. It has no effect on traffic accounting.'), false, null, 'bool' ],
	/* 中置信判据开关：默认关。帮助文字必须把收益与代价都写清——打开后
	 * 能多认一些应用，但低置信判据可能归错应用，按应用的阻断/限速会
	 * 波及正常流量，部分原本计入 PCDN 行为检测的流量也会被命名而移出
	 * 该统计。保存/重载（服务重启）后生效。 */
	[ 'main', 'medium_hookers', '0', _('Enable medium-confidence signatures from the rule pack. Off by default: only high-confidence signatures are loaded. When on, more applications can be recognized, but these signatures were extracted with lower confidence and may attribute traffic to the wrong application. If you use per-application blocking or rate limiting, such a misattribution can affect normal traffic. Some traffic currently counted under PCDN behaviour detection may also be named and drop out of that statistic. Takes effect after saving/reloading.'), false, null, 'bool' ],
	/* 中置信特征多流共识门控：只在中置信特征开启时有意义，因此默认隐藏，
	 * 由下方绑定 medium_hookers 的 change 事件实时显隐（完整版与 lite 版一致）。 */
	[ 'main', 'medium_consensus', '1', _('Require multiple flows to the same peer and port within 120 s to match the same medium-confidence signature before attributing traffic, reducing false positives.'), false, null, 'bool' ],
	/* eBPF 旁路计量：完整版专属，Lite 版在下方 engineSpec 里过滤掉。 */
	[ 'main', 'ebpf_acct', '1', _('Use read-only TCX eBPF accounting bypass for classified flows to reduce CPU usage at high throughput. Automatically falls back to libpcap if unsupported; turn off to force libpcap.'), false, null, 'bool' ],
	/* 域名库补判：只在库文件存在时才出现（渲染前按 fs.stat 过滤）。
	 * 默认开着——装了域名库就是想用它补判，关掉是例外而不是常态。 */
	[ 'main', 'url_lib', '1', _('When on, the domain library supplements the signature library when no application is identified, raising the recognition rate. Matching is by main-domain suffix, so accuracy is limited and traffic may be attributed incorrectly.'), false, null, 'bool' ],
	[ 'main', 'log_level', '0', _('Console/syslog log level. 0 (recommended) records errors only; 1 adds warnings, 2 adds informational messages and 3 adds debug details. Raise it only while troubleshooting: higher levels write much more to syslog and cost some CPU.'), false, null, 'select' ],
	[ 'main', 'iface', 'auto', _('Network interface to capture on. auto (default) follows the router LAN interface: the LAN bridge on bridge setups, or the LAN port itself when the LAN is bound to a single port. It sees both directions and tells which device each flow belongs to; capturing only on the WAN side cannot attribute traffic to devices. Fill in an interface name only to capture one specific port.'), false ],
	[ 'main', 'snaplen', '2048', _('Maximum bytes read from each packet for inspection. The default 2048 fits almost every network. With jumbo frames (MTU 9000) raise it above 9000, otherwise packets are truncated and cannot be identified.'), true ],
	[ 'main', 'max_flows', '0', _('Maximum number of connections tracked at once. Leave 0 (recommended) to size it from available memory, about 1/8 of RAM within 16384-262144. Raise it only if the flow-table eviction count on the overview page keeps growing.'), true ],
	[ 'main', 'idle', '0', _('How long an idle connection stays in the flow table, in seconds. Leave 0 (recommended) for per-protocol values: TCP 1200, UDP 200. A number here applies to both protocols.'), true ],
	[ 'main', 'total_max', '200', _('Maximum rows on each traffic detail total table. Sorted by recent activity; default 200, allowed 1-1000. This is a display limit, not the fact-store capacity.'), true ],
	[ 'main', 'detail_max', '32', _('Maximum rows in each popup sub-table of the traffic detail page, and also the per-application retention limit in the in-memory fact store (oldest records of that application are evicted first). Default 32, allowed 1-1000.'), true ],
	[ 'main', 'fact_cap', '4096', _('Upper limit of historical flow relationships aggregated in memory (range 256-65536). Detail records are queried from the engine on demand and are not written to a snapshot file.'), true ],
	[ 'main', 'memory_max', '0', _('Soft RSS ceiling in MB; 0 = off. When exceeded, the engine drops reclaimable GeoIP file-page cache and idle reassembly blocks, and uses the budget to size the automatic flow table (1/8 of budget within 16384-262144). It does not drop active flows or rules; if the live working set itself is above the ceiling, the process may still exceed it and logs a warning.'), true ],
	[ 'main', 'report', '5', _('How often the engine updates its statistics, in seconds. Default 5. The pages show whatever was written last, so a larger value makes the numbers lag behind; a smaller value is more current but costs more CPU.'), true ],
];

/* 限速与阻断。
 *
 * 保存限速策略只是写配置，要把配置变成内核队列得生成并执行 tc 脚本。
 * 这里填一次接口与线路速率，之后改策略/规则保存就自动下发，开机也会
 * 自动恢复。带宽用 Mbps 输入（引擎与配置仍是 kbps），避免用户填
 * 200000 这种数字。接口上已有别人的队列时不会自动顶掉，面板会提示确认。 */
const QOS = [
	[ 'qos', 'enabled', '1', _('Apply automatically when a strategy or rule is saved, and restore it on boot. When off, use the Apply Rate Limiting Rules button on the policy page.'), false, null, 'bool' ],
	[ 'qos', 'lan_iface', '', _('Default: follow the capture interface (usually the LAN bridge). Traffic leaving this interface is shaped; on the LAN bridge that limits download.'), false ],
	[ 'qos', 'link_mbps', '0', _('Default: 0 (not applied). Total bandwidth of that interface in Mbps, for example 1000 for 1 Gbps. Too low a value caps all traffic on the interface.'), true ],
	[ 'qos', 'wan_iface', '', _('Optional. WAN interface for the upload direction. Leave empty to limit download only.'), false ],
	[ 'qos', 'wan_mbps', '0', _('Optional. Upload bandwidth of the WAN interface in Mbps. Only used when the WAN interface above is set.'), true ],
	/* 阻断保持时间原在「阻断」小节；nft 表名不面向普通用户，界面上隐藏，
	 * 这项是用户仍需要调的阻断参数，移到这里并保留原标签。 */
	[ 'block', 'timeout', '60', _('How long a blocked peer stays blocked, in seconds. Default 60.'), true ]
];

/* 存储与数据。
 *
 * 四类数据分开存：配置必须持久，趋势与流量日志可以放到 /tmp（重启即失，
 * 但不写闪存）。后两项的 UCI 键留空表示"跟随配置目录"，界面上把解析出来
 * 的默认路径做成占位符——写死绝对路径的话，用户改了配置目录之后，趋势和
 * 日志还留在老地方，数据就分家了。 */
const STORE = [
	[ 'persist', 'dir', '/etc/appdpi/state', _('Default: /etc/appdpi/state. Policies, bandwidth channels, the object library and schedules are all written here. It must be on persistent storage.'), false ],
	[ 'persist', 'series_dir', '', _('Default: series under the configuration directory. Where the trend samples are stored. Move it to /tmp if the chart history does not need to survive a reboot: all trend charts then start from zero. Existing samples are moved when it is changed.'), false ],
	[ 'persist', 'series_keep', '5', _('Default: 5. How many days of history to keep, about 1.5 MB. Reduce it when storage is tight; the trend chart covers exactly what is kept.'), true ],
	[ 'persist', 'series_interval', '60', _('Default: 60. Sampling interval for history, in seconds, minimum 60. 60 s is about 290 KB per day, 120 s about 145 KB per day, 300 s about 60 KB per day. Existing points are kept as they are.'), true ],
	[ 'persist', 'traffic_dir', '', _('Default: traffic under the configuration directory. Where rule hits and blocking records are stored. Move it to /tmp if the logs do not need to survive a reboot: they are cleared on reboot. Existing files are moved when it is changed.'), false ],
	[ 'persist', 'traffic_keep', '7', _('Default: 7. How many days of traffic log to keep. Older files are deleted.'), true ],
	[ 'persist', 'traffic_max', '20000', _('Default: 20000. Maximum number of traffic log records across all days; the oldest are deleted first. 0 means unlimited. Applies after the capture process restarts.'), true ],
	[ 'persist', 'traffic_panel_lines', '500', _('Default: 500. How many records the traffic log page loads at once for online viewing (100-5000). Lower it on slow devices; it does not change what is kept on disk. Takes effect on the next page load.'), true ]
];

/* 状态文档可能是原始 JSON 文本，也可能是 ui.js 刚解析出来的对象
 * （`snapshot --section meta` 返回 { meta: ... }）。两种都认。 */
function parseStatusDoc(raw) {
	if (!raw)
		return null;
	if (typeof raw === 'object')
		return raw;
	try {
		return JSON.parse(raw);
	}
	catch (e) {
		return null;
	}
}

/* lite 版引擎在状态文档的 meta 里标记 lite:true。设置页拿到的是 meta
 * 对象或状态原文，先解析出这个标记；状态文档还没就绪时按完整版渲染。 */
function isLiteStatus(raw) {
	const doc = parseStatusDoc(raw);
	return Boolean(doc && doc.meta && doc.meta.lite);
}

/* 状态文档能否解析出 meta。服务停用或从未启动时没有快照，此时靠
 * `appdpi version` 的输出区分 lite 与完整版。 */
function hasStatusMeta(raw) {
	const doc = parseStatusDoc(raw);
	return Boolean(doc && doc.meta);
}

/* 状态文档读不到或没有 meta 时，用 version 输出兜底：lite 引擎输出
 * "appdpi <版本> (lite)"。命令失败/超时都按完整版处理，避免把功能藏起来。 */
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

function field(label, el, hint) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, [ label ]),
		E('div', { 'class': 'cbi-value-field' }, [
			el,
			hint ? E('div', { 'class': 'cbi-value-description' }, [ hint ]) : ''
		])
	]);
}


/* 人类可读的字节数。面板上只用来判断量级，不追求精确到小数两位 */
function humanBytes(n) {
	n = Number(n) || 0;
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1024 * 1024 * 1024)
		return (n / (1024 * 1024)).toFixed(1) + ' MiB';
	return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
}

/* 持久目录占用。数值由 appdpi storage 算，前端只做格式化。
 *
 * 三个子目录都是按天切的流水数据，能按保留天数清理，也能手动清空：保留
 * 天数管的是"自动过期"，可有时候用户就是要立刻清掉——比如流量日志里记了
 * 一批误判，留着占地方也没人再看。点删除走 `storage --clear`，删完就地
 * 重算一次占用，不用刷新整页（这页上面还有一堆没保存的输入框）。
 *
 * 配置部分（策略、通道与 IP 组）不按天清理、也不给删除按钮，单独列一行只会
 * 让人以为漏了按钮，所以不列；表上方的「全部」汇总仍然把配置算进去。 */
function storageBlock(st, dir, baseArgs, lite) {
	const body = E('tbody', {});
	const total = E('span', {});
	/* 统计、重算与清空必须查同一组目录：三份数据可以各自在不同位置，
	 * 只传 --persist 会让重算/清空回到配置目录下的老地方 */
	const args = (baseArgs && baseArgs.length)
		? baseArgs.slice() : [ 'storage', '--persist', dir ];

	const fill = function (s) {
		while (body.firstChild)
			body.removeChild(body.firstChild);

		const parts = (s.parts || []).filter(function (p) {
			/* lite 版不产生流量日志，磁盘占用里也不再列这一行 */
			return !lite || p.name !== 'traffic';
		});
		parts.forEach(function (p) {
			body.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ p.label || p.name ]),
				E('td', { 'class': 'td' }, [ humanBytes(p.bytes) ]),
				E('td', { 'class': 'td' }, [ String(p.files) ]),
				E('td', { 'class': 'td' }, [
					p.oldest ? p.oldest + ' ~ ' + (p.newest || p.oldest) : '-'
				]),
				E('td', { 'class': 'td' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'disabled': p.files ? null : '',
						'click': ui.createHandlerFn(this, function () {
							return confirmClear(p);
						})
					}, [ _('Delete') ])
				])
			]));
		});

		/* 总量与列出的行保持同一口径：lite 过滤掉流量日志后，
		 * 从后端总量里减掉那一份，避免出现「看不到行但总数更大」。 */
		let totalBytes = Number(s.total_bytes) || 0;
		let totalFiles = Number(s.total_files) || 0;
		if (lite) {
			((s.parts || []).filter(function (p) { return p.name === 'traffic'; }))
				.forEach(function (p) {
					totalBytes -= Number(p.bytes) || 0;
					totalFiles -= Number(p.files) || 0;
				});
		}
		total.textContent = _('Total') + ': ' + humanBytes(totalBytes) +
			' / ' + totalFiles + ' ' + _('files') + ' ';
	};

	/* 重新跑一次 storage：删除是外部动作，只有重新统计才知道结果 */
	const reload = function () {
		return aui.execJson([ '/usr/bin/appdpi' ].concat(args).concat([ '--json' ]), { fs: fs })
			.then(function (st) {
				if (!st)
					return;
				fill(st);
			});
	};

	/* 删之前问一句：清空是不可逆的，日志删了就真没了。按钮上写明是哪一类、
	 * 有多少个文件，避免点错行。 */
	const confirmClear = function (p) {
		const name = p.label || p.name;
		const go = function () {
			return fs.exec('/usr/bin/appdpi', args.concat([ '--clear', p.name ]))
				.then(function (res) {
					if (!res || res.code !== 0)
						throw new Error((res && res.stderr) || _('Delete failed'));
					aui.toast(E('p', {}, [
						_('Cleared') + ' ' + name + '：' +
						String(p.files) + ' ' + _('files')
					]));
					return reload();
				})
				.catch(function (e) {
					aui.toast(E('p', {}, [
						_('Delete failed:') + ' ' + (e && e.message ? e.message : e)
					]), 'error');
				});
		};

		ui.showModal(_('Delete Data'), [
			E('p', {}, [
				/* 一句话说完"删什么 + 不可恢复"：拆成两句时中文会变成
				 * "要删除的文件都在 流量日志 里？"，读着像病句 */
				_('Delete all files under %s? This cannot be undone; the files are removed, not archived.')
					.replace('%s', name)
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
				' ',
				E('button', {
					'class': 'btn cbi-button cbi-button-remove',
					'click': ui.createHandlerFn(this, function () {
						ui.hideModal();
						return go();
					})
				}, [ _('Delete') ])
			])
		]);
	};

	fill(st);

	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, [ _('Disk Usage') ]),
		E('div', { 'class': 'cbi-section-descr' }, [
			_('First date column shows the oldest file still kept; compare it with the retention above to check the setting took effect.'),
			' ',
			total,
			E('code', {}, [ st.dir || '' ])
		]),
		E('div', { 'class': 'appdpi-scroll-x' }, [ E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				/* 列宽按内容给定，不靠浏览器平均分：日期范围与数据名各占
				 * 一段，大小/文件数很短，操作列只要放得下按钮。合计 100%。 */
				E('th', { 'class': 'th', 'style': 'width:26%' }, [ _('Data') ]),
				E('th', { 'class': 'th', 'style': 'width:14%' }, [ _('Size') ]),
				E('th', { 'class': 'th', 'style': 'width:12%' }, [ _('Files') ]),
				E('th', { 'class': 'th', 'style': 'width:30%' }, [ _('Date Range') ]),
				/* 操作列的表头跟着右对齐：数据格是按钮，主题给 .td 的
				 * text-align 是 right（按钮靠右），表头默认靠左，看起来
				 * 像表头与列错位。 */
				E('th', { 'class': 'th',
				         'style': 'width:18%; text-align:right' }, [ _('Actions') ])
			]),
			body
		]) ])
	]);
}

return view.extend({
	load: function () {
		return Promise.all([
			aui.loadUci(),
			L.resolveDefault(gdb.load(), { dbs: [] }),
			/* 快照读不到就当没有：LuCI 的 rpc 在个别固件上会一直挂着，
			 * 跟着等会让整页打不开，连告警都看不到 */
			Promise.race([
				aui.loadMeta(fs),
				new Promise(function (r) { setTimeout(function () { r(null); }, 2500); })
			]),
			/* 域名库在不在决定「启用域名库」这一项渲不渲染。用 stat 判存在，
			 * 不去读 300 KB 的库内容——这一页只关心有没有。 */
			aui.exists(URLPACK_PATH, { fs: fs })
		]).then(function (r) {
			/* 占用统计要单独跑一次：它读的是目录，不是状态文档。取不到
			 * 就当没有，页面上少一块，不能因此让整页打不开。 */
			const dir = uci.get(NS, 'persist', 'dir') || '/etc/appdpi/state';
			const sdir = uci.get(NS, 'persist', 'series_dir') || (dir + '/series');
			const tdir = uci.get(NS, 'persist', 'traffic_dir') || (dir + '/traffic');
			const largs = [ 'storage', '--persist', dir,
			                '--series-dir', sdir, '--traffic-dir', tdir ];
			const ldir = uci.get(NS, 'log', 'dir') || '';
			if (ldir)
				largs.push('--log-dir', ldir);
			largs.push('--json');
			/* 占用统计是"锦上添花"：命令在个别固件上会挂着，2.5 秒拿不到
			 * 就当作没有，页面其余部分照常渲染 */
			const storageP = Promise.race([
				aui.execJson([ '/usr/bin/appdpi' ].concat(largs), { fs: fs }),
				new Promise(function (r) { setTimeout(function () { r(null); }, 2500); })
			]).then(function (storage) {
				return storage;
			}, function () {
				return null;
			});
			/* 状态文档有 meta 时直接采用其中的 lite 标记；停用或无快照
			 * （r[2] 读不到 / 没有 meta）时靠 version 输出兜底，不能默认
			 * 按完整版渲染，否则 lite 用户会看到一套用不了的设置。 */
			const liteP = hasStatusMeta(r[2])
				? Promise.resolve(isLiteStatus(r[2]))
				: probeLite();
			return Promise.all([ storageP, liteP ]).then(function (res) {
				return { geo: r[1], raw: r[2], lite: res[1],
				         storage: res[0], dir: dir,
				         storageArgs: largs, urlLib: !!r[3] };
			});
		});
	},

	get: function (sect, name, dflt) {
		const v = uci.get(NS, sect, name);
		return (v === null || v === undefined || v === '') ? dflt : v;
	},

	render: function (data) {
		const self = this;
		const out = [];
		/* 状态文档里带 lite:true 时隐藏限速、阻断与流量日志相关设置；
		 * 文档尚未就绪时按完整版渲染，避免把完整版功能误藏起来。 */
		const lite = Boolean(data && (data.lite || isLiteStatus(data.raw)));

		out.push(aui.styleLink());
		/* 标题与说明同一张卡片，与其它页一致 */
		out.push(E('div', { 'class': 'cbi-section' }, [
			aui.head(_('Settings'), null),
			E('p', { 'class': 'cbi-section-descr' }, [
				lite
					? _('Engine parameters, geolocation libraries, storage and disk usage. Saving the engine parameters restarts the capture process and clears the statistics collected so far.')
					: _('Engine parameters, geolocation libraries, blocking, storage and disk usage. Saving the engine parameters restarts the capture process and clears the statistics collected so far.')
			])
		]));

		/* 原来有一页「系统状态」专门看运行情况。它没有自己的配置项，
		 * 独占一个菜单项不值当，这里用一行摘要顶上：设备数、流表淘汰次数。
		 * 运行时间、规则库版本、规则数、构建标识、包量、吞吐与内存占用都
		 * 在概览页的「引擎」一节——那些是排障时最先要看的数，跟概览的
		 * 七块磁贴放在一起才对路；两页各写一份迟早一处改一处漏。
		 * 下面四条告警是这里真正要看的，正常时一个字都不显示。 */
		const sum = [];
		const doc = parseStatusDoc(data && data.raw) || {};
		const meta = doc.meta || {};
		if (!data || !data.raw) {
			sum.push(E('p', {}, [ _('Cannot read the status snapshot yet. The capture process may not be running.') ]));
		} else {
			/* 排障时这里只剩「规则库有没有加载」这一条要看：规则数本身在
			 * 概览页，但 0 条意味着什么都识别不出来，得当场提醒 */
			if ((meta.rules || 0) === 0)
				sum.push(E('p', {}, [ _('The rulepack did not load, so nothing will be identified. Check the rulepack path above.') ]));
			if (meta.dev_overflow > 0)
				sum.push(E('p', {}, [ _('There are') + ' ' + meta.dev_overflow + ' ' +
					_('devices beyond the device table capacity, so they are not counted.') ]));
			if (meta.flow_full > 0)
				sum.push(E('p', {}, [ _('There are') + ' ' + meta.flow_full + ' ' +
					_('new flows dropped because the flow table was full; raise Max Flows.') ]));
			if (meta.dev_app_overflow > 0)
				sum.push(E('p', {}, [ _('There are') + ' ' + meta.dev_app_overflow + ' ' +
					_('device application records beyond capacity.') ]));
		}

		/* 设备数/流表淘汰这两行与它们的说明文字已经去掉：数都在概览页，
		 * 这里只留"真出问题时才出现"的那四条告警，全都没有时整段不渲染 */
		if (sum.length)
			out.push(E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'cbi-section-node' }, sum)
			]));

		/* 输入框都记在 inputs 里，保存时按 [段, 键, 是否数值] 统一提交 */
		const inputs = [];

		const build = function (title, descr, spec, extraRows) {
			const rows = [];
			/* 键 → 这一行的 DOM 节点。给「概览行数」这种不在 spec 里、
			 * 但要插到某一项前面的行留一个锚点：插位置只能用 insertBefore
			 * 找参照节点，不能去改 children（真 DOM 的 children 是只读的
			 * HTMLCollection，测试桩里却是数组，见文件末尾那条注释）。 */
			const byName = {};
			spec.forEach(function (it) {
				let cur = String(self.get(it[0], it[1], it[2]));
				const pdirNow = uci.get(NS, 'persist', 'dir') || '/etc/appdpi/state';
				/* 趋势/流量目录留空表示跟随配置目录，占位符显示解析出来的
				 * 实际路径，用户能看出"不填会落在哪" */
				const phDefault = it[1] === 'series_dir' ? pdirNow + '/series'
				                : it[1] === 'traffic_dir' ? pdirNow + '/traffic'
				                : it[2];
				/* 第 7 个元素是控件类型：给了 'bool' 就渲染成复选框，其余
				 * 仍是文本框。目前只有服务总开关用它——文本框里填 0/1
				 * 也能改，但没人知道那是布尔值。 */
				const isBool = it[6] === 'bool';
				const isSelect = it[6] === 'select';
				const el = isBool
					? E('input', {
						'type': 'checkbox',
						'class': 'cbi-input-checkbox',
						/* name 是给测试与自动化定位用的标记：页面上
						 * 还有地理库那几行的复选框，靠"第几个"找会在
						 * 控件增删时错位 */
						'name': 'appdpi-' + (it[0] === 'qos' && it[1] === 'enabled'
							? 'qos-enabled' : it[1])
					})
					: isSelect
					? E('select', {
						'class': 'cbi-input-select',
						'style': 'width:22em',
						'name': 'appdpi-' + it[1]
					}, LOG_LEVELS.map(function (lv) {
						return E('option', {
							'value': lv[0],
							'selected': String(lv[0]) === cur ? '' : null
						}, [ lv[1] ]);
					}))
					: E('input', {
						'type': it[4] ? 'number' : 'text',
						'class': 'cbi-input-text',
						'style': 'width:22em',
						/* name 同样给测试与自动化定位用：按标签顺序取控件
						 * 在增删字段时会错位 */
						'name': 'appdpi-' + it[1],
						'value': cur,
						'placeholder': phDefault
					});
				/* 用属性而不是 setAttribute('checked', ...)：勾选状态是
				 * 实时属性，有些浏览器里改 attribute 不反映到界面上 */
				if (isBool)
					el.checked = (cur !== '0');
				inputs.push({ el: el, sect: it[0], name: it[1],
				              num: it[4], bool: isBool });
				const label = (it[0] === 'qos')
					? (it[1] === 'enabled' ? _('Apply Automatically')
						: it[1] === 'lan_iface' ? _('LAN Interface')
						: it[1] === 'link_mbps' ? _('LAN Link Rate (Mbps)')
						: it[1] === 'wan_iface' ? _('WAN Interface (optional)')
						: it[1] === 'wan_mbps' ? _('WAN Link Rate (Mbps)')
						: it[1])
					: it[1] === 'enabled' ? _('Enable Service')
					: it[1] === 'table' ? _('nft Table')
					: it[1] === 'dir' ? _('Configuration Directory')
					: it[1] === 'series_dir' ? _('History Sample Directory')
					: it[1] === 'traffic_dir' ? _('Traffic Log Directory')
					: it[1] === 'file' ? _('CDN Library File Path')
					: it[1] === 'traffic_keep' ? _('Traffic Log Retention (days)')
					: it[1] === 'traffic_max' ? _('Traffic Log Max Records')
					: it[1] === 'traffic_panel_lines' ? _('Traffic Log Page Rows')
					: it[1] === 'series_keep' ? _('History Retention (days)')
					: it[1] === 'series_interval' ? _('History Sample Interval (seconds)')
					: it[1] === 'log_level' ? _('Log Level')
					: it[1] === 'max_flows' ? _('Max Flows')
					: it[1] === 'snaplen' ? _('Capture Snap Length')
					: it[1] === 'idle' ? _('Flow Idle Timeout (seconds)')
					: it[1] === 'total_max' ? _('Traffic Detail Total Rows')
					: it[1] === 'detail_max' ? _('Popup Detail Rows')
					: it[1] === 'fact_cap' ? _('Historical Detail Retention Limit')
					: it[1] === 'memory_max' ? _('Memory Limit (MB)')
					: it[1] === 'report' ? _('Statistics Update Interval (seconds)')
					: it[1] === 'rulepack' ? _('Rulepack Path')
					: it[1] === 'linklocal' ? _('Show fe80:: Addresses')
					: it[1] === 'medium_hookers' ? _('Enable Medium-Confidence Signatures')
					: it[1] === 'medium_consensus' ? _('Multi-Flow Consensus Guard')
					: it[1] === 'ebpf_acct' ? _('eBPF Accounting Bypass')
					: it[1] === 'url_lib' ? _('Enable Domain Library')
					: it[1] === 'iface' ? _('Capture Interface')
					: it[1] === 'timeout' ? _('Block Timeout (seconds)')
					: it[1];
				/* lite 版没有阻断、限速、策略、对象库与时段，相关说明换成
				 * 只描述识别与统计的口径；完整版文字保持原样。 */
				const hint = (lite && it[0] === 'main' && it[1] === 'enabled')
					? _('Uncheck to stop the capture process: nothing is identified or counted, and the overview page shows the service as disabled. Enabling it again restarts the process and all counters start from zero.')
					: (lite && it[0] === 'main' && it[1] === 'medium_hookers')
					? _('Enable medium-confidence signatures from the rule pack. Off by default: only high-confidence signatures are loaded. When on, more applications can be recognized, but these signatures were extracted with lower confidence and may attribute traffic to the wrong application. Some traffic currently counted under PCDN behaviour detection may also be named and drop out of that statistic. Takes effect after saving/reloading.')
					: (lite && it[0] === 'persist' && it[1] === 'dir')
					? _('Default: /etc/appdpi/state. History samples and other persistent data are written here. It must be on persistent storage.')
					: it[3];
				const row = field(label, el, hint);
				byName[it[1]] = row;
				rows.push(row);
			});
			const body = E('div', { 'class': 'cbi-section-node' },
			                rows.concat(extraRows || []));
			const node = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ title ]),
				descr ? E('p', { 'class': 'cbi-section-descr' }, [ descr ]) : '',
				body
			]);
			out.push(node);
			return { node: node, body: body, byName: byName };
		};

		/* 域名库不存在时这一项整项不渲染：禁用一个没装的库没有意义，
		 * 而「文件在、开关关」是有意义的状态，那一种照常显示。 */
		/* 只隐藏流表容量与空闲老化：两项已由内存自动策略接管，普通用户
		 * 不需要再手调；配置与命令行仍保留它们。 */
		const engineSpec = ENGINE.filter(function (it) {
			if (it[1] === 'max_flows' || it[1] === 'idle')
				return false;
			/* eBPF 旁路只有完整版有，Lite 版不渲染这一项。 */
			if (lite && it[1] === 'ebpf_acct')
				return false;
			return it[1] !== 'url_lib' || !!(data && data.urlLib);
		});
		const engSection = build(_('Engine'), null, engineSpec);

		/* 中置信特征未开启时「多流共识门控」整行没有意义：默认隐藏，勾选
		 * medium_hookers 立即显示，取消勾选立即隐藏。绑定 change 事件，
		 * 不依赖保存/重载；完整版与 lite 版走同一段渲染逻辑。 */
		{
			const mhEl = inputs.find(function (it) {
				return it.sect === 'main' && it.name === 'medium_hookers';
			});
			const mcRow = engSection.byName.medium_consensus;
			if (mhEl && mcRow) {
				const syncMediumConsensus = function () {
					mcRow.style.display = mhEl.el.checked ? '' : 'none';
				};
				mhEl.el.addEventListener('change', syncMediumConsensus);
				syncMediumConsensus();
			}
		}

		/* 地理库整块来自 appdpi.geoipdb：库清单里每一行有自己的启用与更新
		 * 动作，改完立即落盘并重启采集进程，与通用保存按钮不共用一条路径。 */
		if (data && data.geo)
			out.push.apply(out, gdb.render(data.geo));

		if (!lite) {
			build(_('Rate Limiting and Blocking'),
				_('Applies rate limit strategies to the kernel queue on one interface. Fill in the interface and the real line rate once; saving a strategy or rule then takes effect immediately, and it is restored on boot. Existing queues from other tools (SQM/CAKE) are never replaced without asking.') + ' ' +
				_('Blocking is set per rule: choose Block as the action in a rule. Log entries come from the Log tick, not from the action. Only traffic that actually passes through this device can be blocked; flows taken over by a proxy or accelerator (dae, honk, kdae) never reach the classifier and are therefore out of scope. Rules that match on an application only affect traffic the engine could attribute to an application; traffic with no application attribution has to be matched by IP, port or address objects instead.'),
				QOS);
		}

		build(_('Storage and Data'),
		      lite ? _('History samples are best kept on persistent storage. In a memory-backed temporary directory such as /tmp they are lost on reboot.')
		           : _('State and logs are best kept on persistent storage. In a memory-backed temporary directory such as /tmp they are lost on reboot.'),
		      STORE.filter(function (it) {
			      /* lite 版没有流量日志，对应保留期、条数、目录与页面行数
			       * 都不再渲染，避免留下面向已移除页面的空设置。 */
			      if (!lite)
				      return true;
			      return it[1] !== 'traffic_keep' &&
			             it[1] !== 'traffic_max' &&
			             it[1] !== 'traffic_dir' &&
			             it[1] !== 'traffic_panel_lines';
		      }));

		/* 保留天数是可以调的，但调之前得知道现在占了多大——2 MB 和
		 * 800 MB 差两个数量级，不看数字就只能盲调。日期范围这一列是
		 * 保留期有没有真生效的直接证据：最老那天应该落在保留天数附近。 */
		if (data.storage)
			out.push(storageBlock(data.storage,
				data.dir || '/etc/appdpi/state', data.storageArgs, lite));

		/* 面板显示：行数存在 UCI（option panel_rows，默认 10），随配置备份
		 * 一起走。改它立刻落盘，但不重启采集进程——为改个显示条数重启引擎
		 * 完全不成比例，所以它不走下面那个「保存并重启」按钮。 */
		const rowsEl = E('input', {
			'type': 'number',
			'class': 'cbi-input-text',
			'style': 'width:22em',
			'value': String(self.get('main', 'panel_rows', '10')),
			'min': '1',
			'max': '200'
		});
		rowsEl.addEventListener('change', function () {
			const n = parseInt(rowsEl.value, 10);
			const v = (n > 0) ? n : 10;
			rowsEl.value = String(v);
			aui.setConfigRows(v);
			/* 不走 apply：apply 会触发 procd 的 reload 触发器（init 里注册了
			 * appdpi），为改个显示行数重启采集进程、把统计清零，代价完全不
			 * 成比例。只 commit 这一个配置文件。
			 *
			 * 也不能用命令行 uci：它是另一个进程，提交不到前端存在会话里的
			 * 那份变更，命令返回 0、磁盘没变（保存按钮那边踩过同一个坑）。
			 * 所以走 rpcd 的 set + commit。 */
			uci.set('appdpi', 'main', 'panel_rows', String(v));
			return uci.save().then(function () {
				return callCommit('appdpi');
			}).then(function () {
					aui.toast(E('p', {}, [
						_('Saved. The overview page now shows at most') + ' ' + v + ' ' +
						_('rows per section.')
					]));
				})
				.catch(function (e) {
					aui.toast(E('p', {}, [
						_('Save failed:') + ' ' + (e && e.message ? e.message : e)
					]), 'error');
				});
		});
		/* 归到引擎那一节里：它和上面的"流量详情条目数""快照刷新间隔"是
		 * 同一类旋钮——都是"面板上显示多少/多久刷一次"。单独占一个只放
		 * 一行输入框的小节，读的人还得先猜它跟引擎参数有没有关系。 */
		/* 用 appendChild / insertBefore 而不是 children.push：真 DOM 的
		 * children 是只读 HTMLCollection，测试桩里却是数组——写成 push
		 * 单测全绿、真机直接 TypeError。 */
		const rowsRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [
				_('Overview Rows per Section')
			]),
			E('div', { 'class': 'cbi-value-field' }, [
				rowsEl,
				E('div', { 'class': 'cbi-value-description' }, [
					_('Rows shown in each overview table. Default 10; a larger value shows more, but do not exceed 200: an oversized response makes the page render slower and can even make the data request be refused.')
				])
			])
		]);
		/* 排在"详情数据项目数"前面：两者都是"面板上显示多少"，
		 * 而它更常调——先看到它，不用滚过引擎那一整节。找不到参照行
		 * （spec 改过）时退回末尾，不至于把它丢掉。 */
		if (engSection.byName.total_max)
			engSection.body.insertBefore(rowsRow, engSection.byName.total_max);
		else
			engSection.body.appendChild(rowsRow);

		/* ---- 保存 ---- */
		const save = function (ev) {
			ev.preventDefault();

			/* 先校验再写：路径类必须绝对路径，数值类必须是非负整数。
			 * uci 不会替我们挡这些，写进去之后引擎启动失败，页面只会显示
			 * 「没有数据」，原因要翻 logread 才看得到。 */
			for (const it of inputs) {
				/* 复选框没有文本值，按「非负整数」校验会被判失败 */
				if (it.bool)
					continue;
				const v = String(it.el.value || '').trim();
				if (it.num) {
					if (!/^\d+$/.test(v)) {
						aui.toast(E('p', {}, [
							_('These fields must be non-negative integers:') + ' ' +
							_(it.name) + ' = ' + (v || '(empty)')
						]), 'warning');
						return;
					}
					continue;
				}
				const isPath = (it.name === 'dir' ||
				                it.name === 'file' || it.name === 'rulepack' ||
				                it.name === 'series_dir' || it.name === 'traffic_dir');
				if (isPath && v && v.charAt(0) !== '/') {
					aui.toast(E('p', {}, [
						_('Paths must be absolute:') + ' ' + it.name + ' = ' + v
					]), 'warning');
					return;
				}
			}

			/* 目录类配置改动的顺序：先检查目标、再搬数据、最后才落 UCI。
			 * 反过来写的话，搬移失败会留下"配置指向新目录、数据还在老目录"
			 * 的状态，页面上看不到任何数据，也没人知道该往哪找 */
			storageMoves().then(function () {
				writeAndCommit();
			}).catch(function (e) {
				aui.toast(E('p', {}, [
					_('Not saved:') + ' ' + (e && e.message ? e.message : e)
				]), 'error');
			});

			/* 三份数据各自可能与配置目录不同：计算"现在生效的旧路径"与
			 * "保存后生效的新路径"，不一样就搬 */
			function storageMoves() {
				const val = function (name) {
					for (const it of inputs)
						if (it.name === name)
							return String(it.el.value || '').trim();
					return '';
				};
				const oldDir = uci.get(NS, 'persist', 'dir') || '/etc/appdpi/state';
				const newDir = val('dir') || '/etc/appdpi/state';
				const keepSeries = parseInt(val('series_keep'), 10) || 5;
				const keepTraffic = parseInt(val('traffic_keep'), 10) || 7;

				const jobs = [
					{ kind: 'config', need: 1024 * 1024,
					  from: oldDir, to: newDir,
					  label: _('Configuration Directory') },
					{ kind: 'series', need: keepSeries * 300 * 1024,
					  from: uci.get(NS, 'persist', 'series_dir') || (oldDir + '/series'),
					  to: val('series_dir') || (newDir + '/series'),
					  label: _('History Sample Directory') }
				].filter(function (j) { return j.from !== j.to; });
				/* lite 版没有流量日志：路径变了也不搬那一份，避免在
				 * 已隐藏该设置时还弹迁移提示。 */
				if (!lite) {
					const traffic = { kind: 'traffic', need: keepTraffic * 200 * 1024,
					                  from: uci.get(NS, 'persist', 'traffic_dir') || (oldDir + '/traffic'),
					                  to: val('traffic_dir') || (newDir + '/traffic'),
					                  label: _('Traffic Log Directory') };
					if (traffic.from !== traffic.to)
						jobs.push(traffic);
				}

				let chain = Promise.resolve();
				jobs.forEach(function (j) {
					chain = chain.then(function () { return oneMove(j); });
				});
				return chain;
			}

			function oneMove(j) {
				return aui.execJson([ '/usr/bin/appdpi',
					'storage', 'check', '--path', j.to,
					'--need', String(j.need), '--json'
				], { fs: fs }).then(function (ck) {
					if (!ck || !ck.ok) {
						throw new Error(j.label + '：' +
							((ck && ck.reason) || _('check failed')));
					}
					/* 配置是"必须持久"的那一份：放到内存文件系统上等于把
					 * 策略和通道交给一次重启去清空，直接拒绝，不给"我以为
					 * 它是临时目录"的机会 */
					if (j.kind === 'config' && ck.tmpfs) {
						throw new Error(j.label + '：' +
							_('a memory-backed directory such as /tmp loses the configuration on reboot; choose a persistent path'));
					}
					if (ck.tmpfs) {
						aui.toast(E('p', {}, [
							j.label + '：' + _('memory-backed, cleared on reboot')
						]), 'warning');
					}
					return fs.exec('/usr/bin/appdpi', [
						'storage', 'migrate', '--from', j.from, '--to', j.to,
						'--kind', j.kind, '--json'
					]).then(function (mv) {
						let m = null;
						try { m = JSON.parse((mv && mv.stdout || '').trim()); }
						catch (e) { m = null; }
						if (mv && mv.code !== 0) {
							throw new Error(j.label + '：' +
								((m && m.error) || (mv && mv.stderr) || _('migration failed')));
						}
						if (m && (m.moved || m.skipped)) {
							aui.toast(E('p', {}, [
								j.label + '：' + _('moved') + ' ' + String(m.moved) +
									' ' + _('files') +
									(m.skipped ? '，' + _('skipped') + ' ' + String(m.skipped) : '')
							]));
						}
						return null;
					});
				});
			}

			function writeAndCommit() {
			for (const it of inputs) {
				if (it.bool) {
					uci.set(NS, it.sect, it.name, it.el.checked ? '1' : '0');
					continue;
				}
				let v = String(it.el.value || '').trim();
				/* 两个条数项有硬范围：面板一次读太多会卡，条数上限填 0
				 * 以外的负数/超大值没有意义。钳住而不是报错：保存按钮
				 * 点下去就该生效，旁边有说明写着范围。 */
				if (it.name === 'traffic_panel_lines') {
					let n = parseInt(v, 10);
					if (!n || n < 100)
						n = 500;
					if (n > 5000)
						n = 5000;
					v = String(n);
				} else if (it.name === 'link_mbps' || it.name === 'wan_mbps') {
					let n = parseFloat(v);
					if (isNaN(n) || n < 0)
						n = 0;
					if (n > 1000000)
						n = 1000000;
					v = String(n);
				} else if (it.name === 'traffic_max') {
					let n = parseInt(v, 10);
					if (isNaN(n) || n < 0)
						n = 20000;
					if (n > 1000000)
						n = 1000000;
					v = String(n);
				}
				uci.set(NS, it.sect, it.name, v);
			}

			return uci.save().then(function () {
				/* 只提交我们自己这个配置文件，重启采集进程在下一步单独做。
				 * 为什么不能用 apply、也不能用命令行 uci commit，见文件头
				 * callCommit 上面的注释。 */
				return callCommit(NS);
			}).then(function () {
				return uci.changes().then(function (ch) {
					/* 提交完 appdpi 若还有残留条目，说明别处（另一个标签页、
					 * 地理库那块）往会话里写过东西；它们和磁盘上的配置对不
					 * 上，留着只会让顶栏一直挂着一条「未保存的配置」。撤掉
					 * 再查一次，让指示器和磁盘一致。 */
					if (ch && ch.appdpi && ch.appdpi.length)
						return callRevert(NS).then(function () { return uci.changes(); });

					return ch;
				}).then(function (ch) {
					ui.changes.renderChangeIndicator(ch);
				});
			}).then(function () {
				return fs.exec('/etc/init.d/appdpi', [ 'restart' ]);
			}).then(function (res) {
				if (res && res.code !== 0) {
					aui.toast(E('p', {}, [
						_('Saved, but restarting the capture process failed:') + ' ' +
						(res.stderr || '')
					]), 'warning');
					return;
				}
				aui.toast(E('p', {}, [
					_('Saved and the capture process restarted. Statistics accumulate again from now on.')
				]));
			}).catch(function (e) {
				aui.toast(E('p', {}, [
					_('Save failed:') + ' ' + (e && e.message ? e.message : e)
				]), 'error');
			});
			}
		};

		/* 动作栏与系统页「保存 / 复位」那条同构：直接挂在页面下、不在卡片里，
		 * 主题给的 8px 内边距与右对齐才占满整行；塞在卡片的字段列里会缩进一截 */
		out.push(E('div', { 'class': 'cbi-page-actions' }, [
			E('button', {
				'class': 'cbi-button cbi-button-save',
				'click': save
			}, [ _('Save and Apply') ])
		]));

		return aui.page(out);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
