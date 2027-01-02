'use strict';
'require fs';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';


/*
 * 流量日志。
 *
 * 记录的是"规则命中"，不是"被阻断"：任意动作的规则只要勾了「记录日志」
 * 都会写一条，type 区分是哪一种（permit / pktdrop / ratelimit / seslimit）。
 * 一条请求有两条记录：phase=hit（命中瞬间）与 phase=end（流老化时补全
 * 域名、字节数、时延），用 hit_ts 关联。
 *
 * 日志按天一个文件，落在 <持久目录>/traffic/traffic-YYYYMMDD.jsonl。
 *
 * 页面有两种取数方式：
 *   - 默认：只读最新一份文件的尾部 N 行（N 来自 UCI persist.traffic_panel_lines，
 *     默认 500、上限 5000）。分页与排序都在前端，行数直接决定低性能设备上
 *     卡不卡，所以默认值给得保守。
 *   - 选了时间范围：调引擎的 trafficlog range，返回范围内最新 N 条，并在
 *     表头上方说明"范围内共 X 条、显示最新 N 条"。
 *
 * 导出走 trafficlog export：引擎把文件写到 /tmp，页面用 cgi-download POST
 * 下载。不在浏览器里拼几十 MB 的 Blob——低性能设备会直接卡死。
 */

/* 协议号：日志里存的是数字，弹框里印数字没意义 */
function protoName(n) {
	switch (Number(n)) {
	case 6: return 'TCP';
	case 17: return 'UDP';
	case 1: return 'ICMP';
	case 58: return 'ICMPv6';
	default: return n === undefined || n === null || n === '' ? '-' : String(n);
	}
}

function fmtTime(ts) {
	if (!ts)
		return '-';
	const d = new Date(ts * 1000);
	const p = x => String(x).padStart(2, '0');
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
		' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

/* datetime-local 输入值（浏览器本地时区）→ epoch 秒 */
function inputToEpoch(v) {
	if (!v)
		return 0;
	const t = new Date(v).getTime();
	return isNaN(t) ? 0 : Math.floor(t / 1000);
}

/* epoch 秒 → datetime-local 的 value */
function epochToInput(ts) {
	if (!ts)
		return '';
	const d = new Date(ts * 1000);
	const p = x => String(x).padStart(2, '0');
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
		'T' + p(d.getHours()) + ':' + p(d.getMinutes());
}

/* 阻断类型的名字沿用日志记录的 denylog 字段，八种 */
const TYPE_NAME = {
	seslimit: _('Connection Limit'),
	pktdrop: _('Packet Drop'),
	ratelimit: _('Rate Limit Drop'),
	urldeny: _('URL Deny'),
	dnsdrop: _('DNS Drop'),
	malcdrop: _('Malicious Domain Drop'),
	urllib: _('URL Library Block'),
	acldrop: _('ACL Drop'),
	/* 放行规则也能勾日志：这条记录说明规则命中过，不代表被拦了 */
	permit: _('Permitted')
};

const MODE_NAME = { dryrun: _('Log Only'), enforce: _('Packets Dropped') };

const PHASE_NAME = { hit: _('Hit'), end: _('End') };

/* 在线查看的硬上限：再多前端排序就要卡了 */
const TAIL_LIMIT_MAX = 5000;
const TAIL_LIMIT_DEF = 500;

/* 流量日志目录来自 UCI（persist.traffic_dir，留空则是 <配置目录>/traffic），
 * 与引擎的 --traffic-dir 同一口径 */
function pickTrafficDir() {
	return aui.trafficDir();
}

/* 当前页面一次读多少条。钳在 100..5000：填 0 会把页面变成空表，填太大
 * 低性能设备光排序就要一两秒。 */
function pickPanelLines() {
	const v = parseInt(uci.get('appdpi', 'persist', 'traffic_panel_lines') || '', 10);
	if (!v || v < 100)
		return TAIL_LIMIT_DEF;
	return Math.min(v, TAIL_LIMIT_MAX);
}

function parseLines(text) {
	const out = [];
	if (!text)
		return out;
	for (const line of String(text).split('\n')) {
		const s = line.trim();
		if (!s)
			continue;
		try {
			out.push(JSON.parse(s));
		} catch (e) {
			/* 坏行跳过：日志是追加写的，最后一行可能正在写 */
		}
	}
	return out;
}

function tail(text, n) {
	const lines = (text || '').split('\n');
	const keep = lines.slice(Math.max(0, lines.length - n));
	return keep.join('\n');
}

/* 老引擎没有 `trafficlog tail` 动作（web 包比引擎新的时候会碰到）：
 * 退回"列目录 + 整份读 + 浏览器里截尾"。整份读要走 cgi-download，
 * rpcd 的 file read 对几百 KB 的日志会直接回 UnsupportedError，前端看到
 * 的就是"这一天还没有记录"，而文件里明明记了一整天 */
function loadWhole(dir) {
	return L.resolveDefault(fs.list(dir), []).then(list => {
		const files = (list || [])
			.filter(f => f && f.type === 'file' && /^traffic-\d{8}\.jsonl$/.test(f.name))
			.map(f => f.name)
			.sort()
			.reverse();

		const pick = function (i) {
			if (i >= files.length)
				return { file: null, text: '', dir: dir };
			return fs.read_direct(dir + '/' + files[i], 'text')
				.catch(() => '')
				.then(function (text) {
					if (parseLines(tail(text, TAIL_LIMIT_DEF)).length > 0)
						return { file: files[i], text: text, dir: dir };
					return pick(i + 1);
				});
		};

		return pick(0);
	});
}

/* 现存日志的规模：引擎只读最旧文件首行与最新文件末行，不扫全量。
 * 老引擎没有 range 动作时返回 null，页面据此隐藏范围/导出控件。 */
function loadInfo(dir) {
	return aui.execText([ '/usr/bin/appdpi', 'trafficlog', 'range',
	                      '--traffic-dir', dir, '--json' ],
	                    { fs: fs, timeout: 8000 }).then(function (txt) {
		const s = String(txt || '').trim();
		if (!s)
			return null;
		try {
			return JSON.parse(s);
		} catch (e) {
			return null;
		}
	}).catch(function () { return null; });
}

function fmtSize(n) {
	n = Number(n) || 0;
	if (n >= 1024 * 1024 * 1024)
		return (n / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
	if (n >= 1024 * 1024)
		return (n / (1024 * 1024)).toFixed(1) + ' MB';
	if (n >= 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return n + ' B';
}

/* 状态快照：应用/域名/对端详情弹窗要用。点开时再读，不拖慢页面本身。
 * 读不到时相关项退回纯文本，不报错。 */
let snapshotP = null;
function snapshot() {
	if (!snapshotP)
		snapshotP = aui.loadSnapshot(fs).catch(function () { return null; });
	return snapshotP;
}

/* 内网地址：点 IP 跳到设备详情页；公网对端弹对端详情 */
function isPrivateIP(ip) {
	if (!ip)
		return false;
	if (ip.indexOf(':') >= 0)
		return /^(fe80|fc|fd)/i.test(ip);
	const p = ip.split('.').map(Number);
	if (p.length !== 4)
		return false;
	return p[0] === 10 || p[0] === 127 ||
		(p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
		(p[0] === 192 && p[1] === 168) ||
		(p[0] === 169 && p[1] === 254);
}

function deviceHref(ip) {
	return aui.deviceUrl({ ip: ip });
}

/* 应用：有 app_id 才有详情可看；老快照里没有 id 时退回文本 */
function appNode(r, doc) {
	const zh = r.app_name_zh || r.appcname;
	const en = r.app_name || r.appname;
	const label = (zh && zh !== 'Unknown')
		? zh
		: ((en && en !== 'Unknown') ? en : _('Unidentified'));
	const id = Number(r.app_id) || 0;
	if (!id || !doc)
		return E('span', {}, [ label ]);
	return E('a', {
		'href': 'javascript:void(0)',
		'click': function (ev) {
			if (ev && ev.stopPropagation)
				ev.stopPropagation();
			if (ev && ev.preventDefault)
				ev.preventDefault();
			aui.trafficAppDetailModal(doc, id);
		}
	}, [ label ]);
}

function domainNode(domain, doc) {
	if (!domain || domain === '-')
		return E('span', {}, [ '-' ]);
	if (!doc)
		return E('span', {}, [ domain ]);
	return E('a', {
		'href': 'javascript:void(0)',
		'click': function (ev) {
			if (ev && ev.stopPropagation)
				ev.stopPropagation();
			if (ev && ev.preventDefault)
				ev.preventDefault();
			aui.trafficDomainDetailModal(doc, domain);
		}
	}, [ domain ]);
}

/* 源/目的地址：内网跳设备页，公网对端弹对端详情。
 * 端口拼进同一个节点：拆成两个节点时中间会多一个空格（"1.2.3.4 :80"），
 * 复制出来对不上日志里的原文。 */
function addrNode(ip, doc, suffix) {
	const label = (ip || '-') + (suffix || '');
	if (!ip || ip === '-')
		return E('span', {}, [ label ]);
	if (isPrivateIP(ip))
		return E('a', { 'href': deviceHref(ip) }, [ label ]);
	if (!doc)
		return E('span', {}, [ label ]);
	return E('a', {
		'href': 'javascript:void(0)',
		'click': function (ev) {
			if (ev && ev.stopPropagation)
				ev.stopPropagation();
			if (ev && ev.preventDefault)
				ev.preventDefault();
			aui.trafficPeerDetailModal(doc, ip);
		}
	}, [ label ]);
}

/* 规则：跳策略页并打开该规则。规则被删/改号时策略页会提示不存在 */
function ruleNode(r) {
	const id = Number(r.policy_id) || 0;
	if (!id)
		return E('span', {}, [ r.desc || '-' ]);
	return E('a', {
		'href': L.url('admin/status/appdpi/policy', '?id=' + encodeURIComponent(id))
	}, [ r.desc || ('#' + id) ]);
}

/* 旧 IPv6 日志的 country 是「中国\t省\t市\t区」整串；详情只做展示
 * 归一化，不改 raw JSON，保证「原始记录」仍与文件逐字一致。 */
function displayGeo(r) {
	const g = {};
	Object.keys(r || {}).forEach(function (k) { g[k] = r[k]; });
	if (typeof g.country === 'string' && g.country.indexOf('\t') >= 0) {
		const p = g.country.split('\t');
		if (p[0])
			g.country = p[0];
		if (p[1] && !g.province)
			g.province = p[1];
		if (p[2] && !g.city)
			g.city = p[2];
		if (p[3] && !g.district)
			g.district = p[3];
	}
	return g;
}

/* 单条记录的详情弹框。
 *
 * 字段与日志文件里的键一一对应，不做二次加工——这一页的用途是排查
 * "刚才那条为什么被拦/被限"，看到的值必须和文件里写的一致。
 * 应用、域名、地址、规则都能点开详情；底部附原始 JSON。 */
function trafficModal(r) {
	const g = displayGeo(r);
	const line = function (label, value) {
		return E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th', 'style': 'text-align:left; width:9em' }, [ label ]),
			E('td', { 'class': 'td' }, [ value ])
		]);
	};
	const text = v => (v === undefined || v === null || v === '') ? '-' : String(v);
	/* 详情里的「全部字段」按 JSON 原始键值展示：新字段加进 body 后不需要
	 * 再同步维护第二份字段表，排查时也能看到与文件完全一致的值。 */
	const rawText = function (v) {
		if (v === undefined || v === null)
			return 'null';
		if (typeof v === 'object')
			return JSON.stringify(v);
		return String(v);
	};
	const bytes = function (a, b) {
		return text(aui.fmtBytes(a)) + ' / ' + text(aui.fmtBytes(b));
	};

	const rows = [
		line(_('Time'), fmtTime(r.ts)),
		/* 旧记录没有 phase：按 hit 处理（与表格列一致），不要显示成 '-' */
		line(_('Phase'), PHASE_NAME[r.phase] || (r.phase ? text(r.phase) : _('Hit'))),
		line(_('Type'), TYPE_NAME[r.type] || text(r.type)),
		line(_('Source'), addrNode(r.dev || r.src, lastDoc,
			r.sport ? ':' + r.sport : '')),
		line(_('Destination'), addrNode(r.dst, lastDoc,
			r.dport ? ':' + r.dport : '')),
		line(_('Protocol'), protoName(r.proto)),
		line(_('Application'), appNode(r, lastDoc)),
		line(_('Domain'), domainNode(r.domain, lastDoc)),
		line(_('Device MAC'), text(r.src_mac)),
		line(_('Hostname'), text(r.src_host))
	];
	/* 厂商行只在记录带了厂商字段时出现（未加载 OUI 库时引擎不写这些
	 * 字段）；随机 MAC 与正常命中走同一套 tooltip 规则。 */
	const srcMfg = r.src_mfg || r.manufacturer || '';
	if (srcMfg) {
		rows.push(line(_('Manufacturer'), aui.mfgNode({
			mfg: srcMfg,
			mfg_raw: r.src_mfg_raw || '',
			mfg_laa: srcMfg === 'Randomized MAC' ? 1 : 0
		})));
	}
	/* 地理字段只在该条记录带地理信息或当前快照已加载地理库时显示；
	 * 没装库时不再铺 6 行 '-'。弹窗本身不接收 doc 参数，但 lastDoc
	 * 存的就是打开详情前页面持有的那份快照。 */
	const hasAnyGeo = Boolean(g.country || g.geo_country || g.province ||
		g.geo_province || g.city || g.geo_city || g.district ||
		g.geo_district || g.isp || g.geo_isp || r.geo_iso);
	const showGeo = hasAnyGeo || aui.geoLoaded(lastDoc);
	if (showGeo) {
		rows.push(
			line(_('Country'), text(g.country || g.geo_country)),
			line(_('Province'), text(g.province || g.geo_province)),
			line(_('City'), text(g.city || g.geo_city)),
			line(_('District'), text(g.district || g.geo_district)),
			line(_('ISP'), text(g.isp || g.geo_isp)),
			line(_('ISO'), text(r.geo_iso))
		);
	}
	rows.push(
		line(_('Rule'), ruleNode(r)),
		line(_('Action'), text(r.action || r.rule_action)),
		line(_('Schedule'), text(r.sched)),
		line(_('Channel'), r.pipe ? (text(r.pipe_name) + ' (#' + r.pipe + ')') : '-'),
		line(_('Mode'), r.type === 'permit' ? '-' : text(MODE_NAME[r.mode] || r.mode)),
		line(_('Duration'), r.duration_ms ? aui.fmtDuration(r.duration_ms) : '-'),
		line(_('Downstream'), text(aui.fmtBytes(r.bytes_s2c))),
		line(_('Upstream'), text(aui.fmtBytes(r.bytes_c2s))),
		line(_('Packets'), text(r.pkts_c2s) + ' / ' + text(r.pkts_s2c)),
		line(_('Handshake RTT'), r.rtt_us ? (r.rtt_us / 1000).toFixed(1) + ' ms' : '-'),
		line(_('Client RTT'), r.clnt_us ? (r.clnt_us / 1000).toFixed(1) + ' ms' : '-'),
		line(_('MSS'), text(r.mss)),
		line(_('Retransmissions'), text((Number(r.retrans_c2s) || 0) + (Number(r.retrans_s2c) || 0))),
		line(_('JA3 known'), r.ja3_known ? _('Yes') : '-'),
		line(_('First seen'), r.first_seen_ms ? fmtTime(r.first_seen_ms / 1000) : '-'),
		line(_('Last seen'), r.last_seen_ms ? fmtTime(r.last_seen_ms / 1000) : '-'),
		line(_('Interface'), text(r.ifname || r.iface)),
		E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'colspan': 2 }, [
				E('details', {}, [
					E('summary', {}, [ _('All fields (raw JSON keys)') ]),
					E('table', { 'class': 'table' },
					  Object.keys(r).map(function (k) {
						  return line(k, rawText(r[k]));
					  }))
				])
			])
		]),
		E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'colspan': 2 }, [
				E('details', {}, [
					E('summary', {}, [ _('Raw record') ]),
					E('pre', { 'style': 'white-space:pre-wrap; word-break:break-all; font-size:.85em; margin:.4em 0 0' },
						[ JSON.stringify(r) ])
				])
			])
		])
	);
	const tbl = E('table', { 'class': 'table' }, rows);

	ui.showModal(_('Log entry'), [
		tbl,
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal },
				[ _('Close') ])
		])
	]);
}

/* trafficModal 用到的快照（点开详情前会先准备好） */
let lastDoc = null;

function makeTable(cells, emptyText) {
	const tbl = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, [ _('Time') ]),
			E('th', { 'class': 'th' }, [ _('Phase') ]),
			E('th', { 'class': 'th' }, [ _('Type') ]),
			E('th', { 'class': 'th' }, [ _('Source') ]),
			E('th', { 'class': 'th' }, [ _('Destination') ]),
			E('th', { 'class': 'th' }, [ _('Application') ]),
			E('th', { 'class': 'th' }, [ _('Mode') ]),
			E('th', { 'class': 'th' }, [ _('Rule') ]),
			E('th', { 'class': 'th', 'style': 'width:11em' }, [ _('Actions') ])
		])
	]);
	aui.fillTable(tbl, cells,
	              E('em', {}, [ emptyText || _('No data') ]));
	/* 返回滚动容器：窄屏上表格比视口宽，没有容器时超出部分被裁掉 */
	return aui.scrollX(tbl);
}

/* 行内小按钮：主题给 .btn 的上下内边距会把行撑高，这里压回一行的高度。
 * 两个动作都 stopPropagation——整行本身可点开详情，点按钮不该再触发一次。 */
function rowBtn(cls, text, onclick) {
	return E('button', {
		'class': 'btn cbi-button ' + cls,
		'style': 'padding:0 .5em; margin-right:.3em',
		'click': function (ev) {
			ev.stopPropagation();
			onclick();
		}
	}, [ text ]);
}

/* 行单元格。排序值挂在 dataset 上：时间列用原始 ts（格式化后的字符串
 * 按字典序排会跨月错序），其余列用文本本身。 */
function makeRow(r, doc, opts) {
	const vals = [
		fmtTime(r.ts),
		PHASE_NAME[r.phase] || _('Hit'),
		TYPE_NAME[r.type] || r.type || '-',
		(r.dev || r.src || '-') + (r.sport ? ':' + r.sport : ''),
		(r.dst || '-') + (r.dport ? ':' + r.dport : ''),
		appNode(r, doc),
		r.type === 'permit' ? '-' : (MODE_NAME[r.mode] || r.mode || '-'),
		ruleNode(r)
	];
	const sortVals = [
		String(r.ts || 0), vals[1], vals[2], vals[3], vals[4],
		String(r.app_name_zh || r.appcname || r.app_name || r.appname || ''), vals[6], String(r.policy_id || 0)
	];
	const row = vals.map(function (c, i) {
		const td = E('td', {
			'class': 'td', 'style': 'cursor:pointer',
			'click': function () { opts.detail(r); }
		}, [ c ]);
		if (sortVals[i] != null)
			td.dataset.sort = String(sortVals[i]);
		return td;
	});
	row.push(E('td', { 'class': 'td', 'style': 'white-space:nowrap' }, [
		rowBtn('cbi-button-add appdpi-btn-view', _('View details'),
		       function () { opts.detail(r); }),
		rowBtn('cbi-button-remove', _('Delete'),
		       function () { opts.remove(r); })
	]));
	return row;
}

/* cgi-download 的 POST 表单：系统备份页同款。浏览器直接流式下载，
 * 不在内存里拼 Blob——几十 MB 的日志会把低性能设备卡死。 */
function downloadForm(path) {
	/* L.env 在 LuCI 里一定有；单测/降级环境没有时给一个安全默认，
	 * 不能因为一个前缀把导出功能整个抛异常。 */
	const env = L.env || {};
	const form = E('form', {
		'method': 'post',
		'action': (env.cgi_base || '/cgi-bin') + '/cgi-download'
	}, [
		E('input', { 'type': 'hidden', 'name': 'sessionid',
		             'value': env.sessionid || '' }),
		E('input', { 'type': 'hidden', 'name': 'path', 'value': path })
	]);
	return form;
}

return view.extend({
	load: function () {
		return aui.loadUci().then(function () {
			return pickTrafficDir().then(function (dir) {
				const lines = pickPanelLines();
				return Promise.all([
					aui.execText([ '/usr/bin/appdpi', 'trafficlog', 'tail',
					               '--traffic-dir', dir,
					               '--lines', String(lines), '--json' ],
					             { fs: fs, timeout: 8000 })
						.then(function (txt) {
							if (txt && parseLines(txt).length > 0)
								return { file: 'tail', text: txt, dir: dir };
							return loadWhole(dir);
						})
						.catch(function () { return loadWhole(dir); }),
					loadInfo(dir)
				]).then(function (r) {
					return {
						file: r[0] && r[0].file,
						text: (r[0] && r[0].text) || '',
						dir: dir,
						lines: lines,
						info: r[1]
					};
				}).then(function (d) {
					/* 快照是详情弹窗里应用/域名/对端的点击目标。取不到就
					 * 退化成纯文本，不因为一个附加数据把整页拖住 */
					return snapshot().then(function (doc) {
						d.doc = doc;
						return d;
					});
				});
			});
		});
	},

	render: function (data) {
		const self = this;
		const root = E('div', {});
		let curDir = String((data && data.dir) || '');
		let mode = 'tail';         /* tail = 最新 N 条；range = 时间范围 */
		let rangeInfo = null;      /* {total, returned, records} */
		let rangeFrom = 0, rangeTo = 0;

		/* 删一条：先确认，再调 CLI。CLI 就地重写当天文件（不换 inode），
		 * 采集进程握着的句柄继续有效，删除之后的新记录照常写进去。 */
		const removeOne = function (rec) {
			const doIt = ui.createHandlerFn(self, function () {
				ui.hideModal();
				return fs.exec('/usr/bin/appdpi', [
					'trafficlog', 'rm', '--traffic-dir', curDir,
					'--ts', String(rec.ts || 0),
					'--type', String(rec.type || ''),
					'--src', String(rec.dev || rec.src || ''),
					'--sport', String(rec.sport || 0),
					'--dst', String(rec.dst || ''),
					'--dport', String(rec.dport || 0),
					'--json'
				]).then(function (res) {
					if (res && res.code !== 0 && /没找到/.test(res.stdout || ''))
						return refresh();
					if (!res || res.code !== 0) {
						aui.toast(E('p', {}, [
							_('Delete failed:') + ' ' + ((res && (res.stderr || res.stdout)) || '')
						]), 'error');
						return;
					}
					aui.toast(E('p', {}, [ _('Record deleted.') ]));
					return refresh();
				});
			});

			ui.showModal(_('Delete Log Entry'), [
				E('p', {}, [
					_('Delete this record from the log file? This cannot be undone.')
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
					' ',
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': doIt },
					  [ _('Delete') ])
				])
			]);
		};

		/* 删全部：表格右下角的红按钮。CLI 会把当天那份就地截断、其余整天
		 * 文件删掉——同样是为了不打断引擎的常开句柄。 */
		const delAll = function () {
			/* 外观与原先一致（浅粉复位配色），但不再靠外层 .cbi-page-actions
			 * 容器实现——那个容器会把整条动作栏变成右对齐的灰底条，而这个
			 * 按钮现在跟在时间范围的导出按钮后面。标记类在样式表里补色。 */
			return E('button', {
				'class': 'cbi-button cbi-button-reset appdpi-log-delall',
				'click': ui.createHandlerFn(self, function () {
					const doIt = ui.createHandlerFn(self, function () {
						ui.hideModal();
						return fs.exec('/usr/bin/appdpi', [
							'trafficlog', 'clear', '--traffic-dir', curDir, '--json'
						]).then(function (res) {
							if (!res || res.code !== 0) {
								aui.toast(E('p', {}, [
									_('Delete failed:') + ' ' +
									((res && (res.stderr || res.stdout)) || '')
								]), 'error');
								return;
							}
							aui.toast(E('p', {}, [ _('All log records deleted.') ]));
							return refresh();
						});
					});
					ui.showModal(_('Delete All Traffic Logs'), [
						E('p', {}, [
							_('Delete every traffic log file, including earlier days? This cannot be undone.')
						]),
						E('div', { 'class': 'right' }, [
							E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
							' ',
							E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': doIt },
							  [ _('Delete All') ])
						])
					]);
				})
			}, [ _('Delete All Traffic Logs') ]);
		};

		/* 详情：弹窗同步打开（表格行点击不该等网络）。快照在 load 时已经
		 * 取过；万一还没到，先按无快照打开，应用/域名显示为纯文本。 */
		let pageDoc = (data && data.doc) || null;
		if (!pageDoc)
			snapshot().then(function (doc) { pageDoc = doc; });
		const detail = function (r) {
			lastDoc = pageDoc;
			trafficModal(r);
		};

		/* 时间范围查询：走 trafficlog range，返回范围内最新 N 条。
		 * 引擎报 total，页面据此提示"共 X 条、显示最新 N 条"。 */
		const viewRange = function (from, to) {
			rangeFrom = from;
			rangeTo = to;
			mode = 'range';
			return aui.execText([ '/usr/bin/appdpi', 'trafficlog', 'range',
			                      '--traffic-dir', curDir,
			                      '--from', String(from), '--to', String(to),
			                      '--limit', String(pickPanelLines()),
			                      '--json' ],
			                    { fs: fs, timeout: 15000 }).then(function (txt) {
				const s = String(txt || '').trim();
				let d = null;
				try {
					d = JSON.parse(s);
				} catch (e) {
					d = null;
				}
				if (!d) {
					aui.toast(E('p', {}, [
						_('Could not read the selected time range.')
					]), 'error');
					return refresh();
				}
				rangeInfo = d;
				return refreshBody();
			});
		};

		/* 导出：引擎写文件，页面弹下载表单。范围为空时导出全部现存日志。 */
		const exportLogs = function (fmt) {
			const from = Math.max(0, rangeFrom || 0);
			const to = rangeTo || Math.floor(Date.now() / 1000);
			const btn = null;
			return aui.execText([ '/usr/bin/appdpi', 'trafficlog', 'export',
			                      '--traffic-dir', curDir,
			                      '--from', String(from), '--to', String(to),
			                      '--format', fmt, '--json' ],
			                    { fs: fs, timeout: 60000 }).then(function (txt) {
				const s = String(txt || '').trim();
				let d = null;
				try {
					d = JSON.parse(s);
				} catch (e) {
					d = null;
				}
				if (!d || !d.path) {
					aui.toast(E('p', {}, [
						_('Export failed:') + ' ' + (s || _('no output from the engine'))
					]), 'error');
					return;
				}
				ui.showModal(_('Export Traffic Logs'), [
					E('p', {}, [
						_('Records:') + ' ' + String(d.records || 0) + ' · ' +
						_('Size:') + ' ' + fmtSize(d.bytes)
					]),
					E('p', {}, [
						_('The file is ready. Download it now; it is removed the next time you export.')
					]),
					downloadForm(d.path),
					E('div', { 'class': 'right' }, [
						E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Close') ]),
						' ',
						E('button', {
							'class': 'btn cbi-button cbi-button-action',
							'click': function () {
								const form = this.parentNode.parentNode.querySelector('form');
								if (form)
									form.submit();
							}
						}, [ _('Download') ])
					])
				]);
			});
		};

		/* 说明块：现存日志的时间范围、体积、在线查看条数与硬上限。
		 * info 为空说明引擎不支持 range（老版本），退化成只看尾部。 */
		const buildHint = function (d) {
			const info = d && d.info;
			const lines = (d && d.lines) || TAIL_LIMIT_DEF;
			const parts = [];
			if (!info) {
				parts.push(E('span', {}, [
					_('Showing the newest %s records. Time-range view and export need a newer engine.')
						.replace('%s', String(lines))
				]));
			} else if (!info.files) {
				parts.push(E('span', {}, [ _('No log records yet.') ]));
			} else {
				const range = info.first_ts
					? (fmtTime(info.first_ts) + ' ~ ' + fmtTime(info.last_ts))
					: _('empty');
				parts.push(E('span', {}, [
					_('Existing logs:') + ' ' + range + ' · ' +
					String(info.files) + ' ' + _('file(s)') + ' · ' +
					fmtSize(info.bytes) + ' · ' +
					_('online view shows at most %s').replace('%s', String(TAIL_LIMIT_MAX)) +
					' ' + _('(currently %s)').replace('%s', String(lines))
				]));
			}
			return E('p', { 'class': 'cbi-section-descr' }, parts);
		};

		/* 时间范围控件：不填就是"最新 N 条"；填了按范围查。 */
		const buildRangeCtl = function () {
			const fromIn = E('input', {
				'type': 'datetime-local', 'class': 'cbi-input-text',
				'style': 'width:12.5em'
			});
			const toIn = E('input', {
				'type': 'datetime-local', 'class': 'cbi-input-text',
				'style': 'width:12.5em'
			});
			/* 直接挂函数而不是 createHandlerFn：后者在测试桩里是空实现，
			 * 而这两个动作没有副作用、错误已经自己加了提示 */
			const doView = function () {
				const from = inputToEpoch(fromIn.value);
				const to = inputToEpoch(toIn.value) || Math.floor(Date.now() / 1000);
				if (!from) {
					aui.toast(E('p', {}, [
						_('Pick a start time first, or leave both empty to show the newest records.')
					]), 'warning');
					return;
				}
				if (from > to) {
					aui.toast(E('p', {}, [
						_('The start time must be earlier than the end time.')
					]), 'warning');
					return;
				}
				return viewRange(from, to);
			};
			const reset = function () {
				mode = 'tail';
				rangeInfo = null;
				rangeFrom = rangeTo = 0;
				fromIn.value = '';
				toIn.value = '';
				return refresh();
			};
			const expJsonl = function () { return exportLogs('jsonl'); };
			const expCsv = function () { return exportLogs('csv'); };

			/* 整行从卡片左边缘起排：标签、日期框、按钮同一行，不用
			 * cbi-value 的「标签列 + 右对齐字段」布局——那样按钮会被推到
			 * 卡片右侧，与下面的说明行也接不上 */
			return E('div', { 'class': 'appdpi-log-range' }, [
				E('div', { 'class': 'appdpi-log-range-row' }, [
					E('span', { 'class': 'cbi-value-title',
					            'style': 'white-space:nowrap' }, [ _('Time range') ]),
					fromIn, E('span', {}, [ '~' ]), toIn,
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': doView },
					  [ _('View') ]),
					E('button', { 'class': 'btn', 'click': reset }, [ _('Latest') ]),
					E('button', { 'class': 'btn', 'click': expJsonl }, [ _('Export JSONL') ]),
					E('button', { 'class': 'btn', 'click': expCsv }, [ _('Export CSV') ]),
					delAll()
				])
			]);
		};

		const control = aui.control(null, function () { timer.restart(); });

		/* 说明、时间范围、表格分成三块：自动刷新只重画说明与表格，
		 * 时间范围控件始终是同一批 DOM 节点。
		 * 以前每次 draw() 都重建整个 root，刷新正好发生时浏览器的原生
		 * 日期选择器会随着输入框被替换而关掉，填到一半的时间也丢了。 */
		const hintBox = E('div', {});
		const bodyBox = E('div', {});
		const rangeCtl = buildRangeCtl();
		/* 主体（时间范围、说明、表格）收进一张卡片，与其它页一致：
		 * 顺序是 时间范围行 → 说明行 → 现有日志行 → 表格 */
		root.appendChild(E('div', { 'class': 'cbi-section' }, [
			rangeCtl,
			hintBox,
			bodyBox
		]));

		const draw = function (d) {
			curDir = String((d && d.dir) || curDir);
			let recs;
			let hint = null;
			if (mode === 'range' && rangeInfo) {
				recs = (rangeInfo.records || []).slice().reverse();
				if (rangeInfo.total > recs.length)
					hint = E('p', { 'class': 'cbi-section-descr' }, [
						_('Matches in range: %s, showing the newest %s. Narrow the range to see older ones.')
							.replace('%s', String(rangeInfo.total))
							.replace('%s', String(recs.length))
					]);
			} else {
				const need = (d && d.lines) || TAIL_LIMIT_DEF;
				recs = parseLines(tail(d && d.text, need)).reverse();
			}

			while (hintBox.firstChild)
				hintBox.removeChild(hintBox.firstChild);
			while (bodyBox.firstChild)
				bodyBox.removeChild(bodyBox.firstChild);
			hintBox.appendChild(buildHint(d));
			if (hint)
				bodyBox.appendChild(hint);

			if (!recs.length) {
				bodyBox.appendChild(makeTable([],
					mode === 'range' ? _('No records in this time range.')
					                 : _('No log records yet.')));
				if (mode !== 'range')
					bodyBox.appendChild(E('p', { 'class': 'cbi-section-descr' }, [
						_('Entries appear only after a rule with Log ticked matches traffic; tick it in the rule form under Policies.')
					]));
				return;
			}

			const cells = recs.map(function (r) {
				return makeRow(r, d && d.doc, { detail: detail, remove: removeOne });
			});
			bodyBox.appendChild(makeTable(cells, null));
		};

		/* 「数据时间」在别的页是快照时刻（几秒前）；这里是最新一条日志的
		 * 时刻，可能好几天没动。换个说法并带日期，免得看成实时。 */
		const LOG_STAMP = { withDay: true, label: _('Latest log record:') };

		const refreshBody = function () {
			return self.load().then(function (d) {
				pageDoc = d.doc || pageDoc;
				draw(d);
				let newest = 0;
				if (mode === 'range' && rangeInfo && rangeInfo.records &&
				    rangeInfo.records.length)
					newest = rangeInfo.records[rangeInfo.records.length - 1].ts;
				else {
					const recs = parseLines(tail(d && d.text,
					                             (d && d.lines) || TAIL_LIMIT_DEF));
					newest = recs.length ? recs[recs.length - 1].ts : 0;
				}
				if (newest)
					control.setStamp(newest, LOG_STAMP);
				return d;
			});
		};

		/* 手动刷新也保留横向滚动位置：与自动刷新同一条路径 */
		const refresh = function () { return aui.repaint(root, refreshBody); };

		control.el.appendChild(E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:.45em',
			'click': refresh
		}, [ _('Refresh') ]));

		const timer = aui.poll(refresh, root);

		draw(data);

		const init = parseLines(tail(data && data.text,
		                             (data && data.lines) || TAIL_LIMIT_DEF));
		if (init.length && init[init.length - 1].ts)
			control.setStamp(init[init.length - 1].ts, LOG_STAMP);

		/* 标题、刷新条与说明同一张卡片：刷新条在标题右侧，拆开就成了两张卡 */
		return aui.page([
			aui.styleLink(),
			E('div', { 'class': 'cbi-section' }, [
				aui.head(_('Traffic Log'), control.el),
				E('p', { 'class': 'cbi-section-descr' }, [
					_('Hits of rules that have Log ticked. One request writes two records: Hit at match time and End when the flow ages out with domain, bytes and latency filled in. A rule without the tick writes nothing, whatever its action.')
				])
			]),
			root
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
