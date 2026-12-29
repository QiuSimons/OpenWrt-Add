'use strict';
'require baseclass';
'require ecmp.ui as widgets';
'require ecmp.stats as stats';
'require ecmp.charts as charts';

const { tr } = widgets;
const { h, title, button, tabs, toggle, select, check, pairs, table, cell, gain, diff, pct, fmt, size,
	stamp, modal, notice } = widgets;
const analysisNames = [tr('收益总览', 'Summary'), tr('线路对比', 'WANs'), tr('延迟分布', 'Distribution'), tr('质量衰减', 'Aging'), tr('收益排行', 'Ranking')];
const monitorNames = [tr('资源监测', 'Resources'), tr('探测开销', 'Probe cost'), tr('运行健康', 'Health'), tr('事件记录', 'Events')];
const weights = [[0, tr('连接加权', 'By traffic')], [1, tr('目标等权', 'Equal targets')]];
const eventNames = {
	anchor_check: tr('映射自检', 'Mapping check'),
	reload: tr('配置重载', 'Reload'), pause: tr('保护暂停', 'Paused'), resume: tr('恢复运行', 'Resumed'), probe_limit: tr('探测限速', 'Rate limit'),
	conflict: tr('端口冲突', 'Port conflicts'), empty: tr('库存用尽', 'Empty pools'), recheck: tr('复测', 'Retest'), relearn: tr('重新学习', 'Relearn'),
	restart: tr('服务重启', 'Restart'), clear: tr('清空历史', 'Clear history'), start: tr('开始运行', 'Started'), stop: tr('停止运行', 'Stopped'),
	dns: tr('地址检查', 'DNS checks'), apply: tr('配置应用', 'Applied'), history_error: tr('历史记录保存失败', 'History write failed'), incomplete_accounting: tr('流量统计不完整', 'Partial accounting'),
	invalid_config: tr('配置异常', 'Invalid config'), detach: tr('出口变更', 'WAN changed')
};

function summaryCard(app, total, probe) {
	const key = probe ? 'probeEqual' : 'businessEqual';
	const label = probe ? tr('探测收益', 'Probe gain') : tr('业务收益', 'Traffic gain');
	const pair = probe ? total.probe : total.business;
	const count = probe ? total.recheckN : total.optimizedN;
	return h('section', 'panel pad stack',
		h('div', 'head', h('h2', null, label),
			select(label + tr('权重', ' weighting'), weights, +app.prefs[key], v => app.preference(key, !!+v))),
		h('div', 'report-gain', gain(pair.pct), pair.delta != null && h('small', null, ' ', diff(pair.delta))),
		!probe && h('div', 'tools', tr('中位收益', 'Median gain'), gain(total.typical.pct),
			total.typical.n > 0 && h('small', 'muted', fmt(total.typical.n), tr(' 次配对', ' matched samples'))),
		h('div', 'head muted',
			h('span', pair.n === 1 ? 'warn' : '', pair.n
				? [pair.n === 1 && tr('仅 ', 'Only '), fmt(pair.n), ' / ', fmt(count), probe ? tr(' 次复测', ' retests') : tr(' 次握手', ' handshakes')] : tr('样本不足', 'Too few samples')),
			h('span', null, tr('覆盖 ', 'WANs · '), pair.coverage, ' / ', total.count, tr(' 个目标', ' targets'))));
}

function distribution(app, stations) {
	const index = app.distribution || 0;
	const station = stations[0];
	if (!app.snapshot.features?.distribution) return notice(tr('当前版本缺少分布数据', 'Distribution unavailable on this version'), 'info');
	if (!station) return notice(tr('暂无目标', 'No targets'), 'info');
	const data = app.data('distribution', { target: station.t.name });
	const rows = data.rows.filter(r => stats.matches(r, station.t));
	const active = rows.find(r => r.Address === app.distributionAddress) || rows[0];
	const controls = [
		h('div', 'head', toggle([tr('直方图', 'Histogram'), tr('累计分布', 'CDF'), tr('箱线图', 'Box plot')], index, i => {
			app.distribution = i;
			app.drawData(true);
		}), rows.length > 1 && select(tr('出口地址', 'WAN address'), rows.map(r => r.Address), active.Address, address => {
			app.distributionAddress = address;
			app.drawData(true);
		}), h('small', null, 'RTT · ms')),
		stations.length > 1 && notice(tr('单目标分布 · ', 'Distribution · ') + station.title, 'info'),
		data.error && notice(data.error, 'err')
	];
	if (!active) return [...controls, h('div', 'empty', data.loading ? tr('正在读取', 'Loading') : tr('暂无分布样本', 'No distribution data'))];
	const sources = stats.kinds.map(key => active[key]);
	const box = index === 2;
	const labels = [tr('最低', 'Min'), 'P25', tr('中位数', 'Median'), 'P75', tr('最高', 'Max')];
	const quantiles = ['Min', 'P25', 'Median', 'P75', 'Max'];
	const bins = sources.map(s => new Map(s?.Covered === s?.N ? s?.Bins || [] : []));
	const x = Array.from(new Set(bins.flatMap(b => [...b.keys()]))).filter(Number.isFinite).sort((a, b) => a - b);
	// Group adjacent bins for narrow screens without recalculating the server's quantiles.
	const stride = Math.max(1, Math.ceil(x.length / (app.mobile.matches ? 18 : 48)));
	const groups = [];
	for (let i = 0; i < x.length; i += stride) groups.push(x.slice(i, i + stride));
	const series = sources.map((sample, i) => {
		if (box) return charts.series(stats.groups[i],
			quantiles.map(q => bins[i].size && sample.N ? sample[q] : null), 'ms');
		let cumulative = 0;
		const values = groups.map(group => {
			if (!sample?.N || !bins[i].size) return null;
			const count = group.reduce((n, value) => n + (bins[i].get(value) || 0), 0);
			cumulative += count;
			return stats.ratio(index === 1 ? cumulative : count, sample.N);
		});
		return charts.series(stats.groups[i], values, '%', index === 1 ? 'line' : 'bar');
	});
	const spec = { title: [tr('延迟分布', 'Distribution'), tr('累计分布', 'CDF'), tr('箱线分布', 'Box plot')][index], box, data: series,
		xTitle: box ? tr('指标', 'Metric') : 'RTT (ms)', labels: box ? labels : groups.map(g => fmt(g[g.length - 1], 2)) };
	const rowsForTable = sources.map((sample, i) => [stats.groups[i],
		...['Min', 'P25', 'Median', 'P75', 'P95', 'Max'].map(q => sample?.N ? fmt(sample[q], 2) : '—'),
		fmt(sample?.N)]);
	return [...controls, app.chart(spec), h('div', 'panel tablebox', table(
		[tr('样本', 'Samples'), tr('最低', 'Min'), 'P25', tr('中位数', 'Median'), 'P75', 'P95', tr('最高', 'Max'), tr('有效数', 'Valid')], rowsForTable))];
}

function decay(app, stations) {
	if (!app.snapshot.features?.decay) return notice(tr('当前版本缺少衰减数据', 'Aging unavailable on this version'), 'info');
	const by = app.ageBy || 'verified';
	const filters = {};
	if (app.target) filters.target = app.target;
	if (app.line) filters.wan = app.line;
	const source = app.data('decay', filters);
	const rows = stats.decay(source.rows.filter(row => stations.some(s => stats.matches(row, s.t))), by, app.prefs);
	return [
		toggle([tr('距上次验证', 'Since verification'), tr('距上次使用', 'Since use')], +(by === 'used'), i => {
			app.ageBy = i ? 'used' : 'verified';
			app.drawData(true);
		}),
		source.error && notice(source.error, 'err'),
		app.chart({ title: tr('质量衰减', 'Aging'), labels: rows.map(r => r.label), xTitle: tr('间隔（分钟）', 'Age (min)'),
			data: [charts.series(tr('业务收益', 'Traffic gain'), rows.map(r => r.business.pct)), charts.series(tr('探测收益', 'Probe gain'), rows.map(r => r.probe.pct))] }),
		h('div', 'panel tablebox', table([tr('间隔（分钟）', 'Age (min)'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('复测通过率', 'Retest pass rate'), tr('RTT 漂移', 'RTT drift'), tr('复测数', 'Retests')],
			rows.map(r => [r.label, gain(r.business.pct), gain(r.probe.pct), pct(r.pass),
				fmt(r.drift, 2, ' ms'), fmt(r.checked)])))
	];
}

function ranking(app, stations) {
	const key = app.rank || 'business';
	const min = app.minN || 0;
	const rows = stations.filter(s => s[key].pct != null && s[key].n >= min).sort((a, b) => b[key].pct - a[key].pct);
	return h('section', 'panel tablebox',
		h('div', 'head',
			select(tr('排行依据', 'Rank by'), [['business', tr('业务收益', 'Traffic gain')], ['probe', tr('探测收益', 'Probe gain')]], key, v => {
				app.rank = v;
				app.drawData(true);
			}),
			h('label', 'pair', tr('最少样本', 'Min samples'), h('input', {
				type: 'number', min: 0, step: 1, value: min, class: 'min-samples', 'aria-label': tr('最少样本', 'Min samples'),
				change(e) { app.minN = Math.max(0, Math.floor(+e.target.value) || 0); app.drawData(true); }
			}))),
		table([tr('排名', 'Rank'), tr('目标', 'Target'), tr('线路', 'WAN'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('业务样本', 'Traffic samples'), tr('复测样本', 'Retest samples')], rows.map((s, i) => [
			i + 1, button(s.title, () => app.openTarget(s.t), 'link'), s.line, gain(s.business.pct),
			gain(s.probe.pct), fmt(s.business.n), fmt(s.probe.n)
		]), tr('样本不足', 'Too few samples')));
}

function anomalies(app, stations) {
	const report = stats.handshakeReport(stations, app.prefs.businessEqual);
	return h('section', 'panel tablebox',
		h('div', 'head', h('h2', null, tr('业务握手异常', 'Live handshake anomalies')),
			report.covered > 0 && h('small', null, fmt(report.count), ' / ', fmt(report.attempts),
				tr(' · 已统计 ', ' · Targets covered '), report.covered, ' / ', stations.length)),
		table([tr('目标', 'Target'), tr('线路', 'WAN'), tr('异常占比', 'Share of anomalies'), tr('目标异常率', 'Target rate'),
			tr('异常 / 尝试', 'Anomalies / Attempts'), tr('成功 > 1 秒', 'Success > 1 s'), tr('观测重传', 'Observed retransmissions'), tr('超时', 'Timeouts')],
			report.rows.map(r => [
				button((r.station.t.label || r.station.title) + ':' + r.station.t.port, () => app.openTarget(r.station.t), 'link'), r.station.line,
				pct(stats.ratio(r.abnormal, report.count), 1), pct(r.rate), fmt(r.abnormal) + ' / ' + fmt(r.attempts),
				fmt(r.slow), fmt(r.retransmit), fmt(r.timeout)
			]), report.covered ? tr('已统计目标暂无异常', 'No anomalies in covered targets') : tr('暂无握手统计', 'No handshake statistics')));
}

function analytics(app) {
	const stations = app.stations();
	const options = app.snapshot.config.targets.filter(t => !app.line || t.wan === app.line).map(t => [t.name, title(t)]);
	const tools = h('div', 'head',
		h('div', 'tools', app.chooseLine(), select(tr('选择目标', 'Select target'), [['', tr('全部目标', 'All targets')], ...options], app.target,
			v => { app.target = v; app.drawData(true); }, { class: 'target-choice' }), app.measure()),
		h('div', 'tools mobileFull', app.timePick(true), app.exportButton()));
	let body;
	if (app.analytic === 0) {
		const total = stats.total(stations, app.prefs);
		const points = app.history(stations);
		body = [h('div', 'grid2', summaryCard(app, total, false), summaryCard(app, total, true)),
			h('div', 'grid2 chartGrid', app.chart(charts.trend(0, points)), app.chart(charts.trend(1, points))),
			anomalies(app, stations), app.chart(charts.trend(5, points))];
	} else if (app.analytic === 1) {
		const lines = app.lines(stations);
		body = [app.chart({ ...charts.trend(2, [], lines), xTitle: tr('线路', 'WAN') }),
			h('div', 'panel tablebox', table([tr('线路', 'WAN'), tr('目标', 'Target'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('业务样本', 'Traffic samples'), tr('独立复测', 'Retests'), tr('回退', 'Fallback')],
				lines.map(r => [r.label, r.count, gain(r.business.pct), gain(r.probe.pct),
					fmt(r.business.n), fmt(r.probe.n), fmt(r.fallback)])))];
	} else if (app.analytic === 2) body = distribution(app, stations);
	else if (app.analytic === 3) body = decay(app, stations);
	else body = ranking(app, stations);
	const error = app.data('target').error;
	return [tabs(analysisNames, app.analytic, i => { app.analytic = i; app.drawData(true); }), tools,
		error && notice(tr('历史数据读取失败：', 'History unavailable: ') + error, 'err'), ...[body].flat()];
}

function bars(entries) {
	return h('div', null, entries.map(([name, n, value]) => {
		const bar = h('i');
		bar.style.width = (Number.isFinite(n) ? Math.max(0, Math.min(n, 100)) : 0) + '%';
		return h('div', 'barrow', h('span', null, name), h('div', 'track', bar), h('span', null, value || pct(n, 1)));
	}));
}

function storage(snapshot) {
	const items = [[tr('系统与业务', 'System and traffic'), snapshot.storage?.system], [tr('端口历史', 'Port history'), snapshot.storage?.ports]];
	const labels = { resource: tr('系统资源', 'System'), target: tr('收益与库存', 'Gains and ports'), daily: tr('每日汇总', 'Daily summary'), event: tr('事件', 'Event'),
		ports: tr('端口明细', 'Port records'), summary: tr('端口汇总', 'Port summary') };
	const coverage = items.flatMap(([name, item]) => {
		if (!item) return [];
		if (!item.series) return [[name, item]];
		return Object.entries(item.series).map(([key, interval]) => [labels[key] || key, interval]);
	});
	return h('div', 'stack',
		bars(items.map(([label, x]) => [label, stats.ratio(x?.used, x?.cap), x ? size(x.used) + ' / ' + size(x.cap) : '—'])),
		coverage.length > 0 && h('section', 'archive', h('h3', null, tr('归档范围', 'Retention')),
			pairs(coverage.map(([label, x]) => [label, x?.since && x?.until
				? [h('span', null, stamp(x.since)), ' 至 ', h('span', null, stamp(x.until))] : '—']))));
}

function resources(app) {
	const snapshot = app.snapshot;
	const sys = snapshot.status?.system || {};
	const conn = stats.ratio(sys.Conntrack, sys.Limit);
	const history = app.resources();
	const error = app.data('resource').error;
	const load = [
		[tr('整机 CPU', 'System CPU'), stats.average((sys.CoreCPU || []).map(n => ({ n })), 'n')],
		...(sys.SoftIRQ || []).map((n, i) => [tr('核 ', 'Core ') + i + tr(' 软中断', ' soft IRQ'), n]),
		[tr('连接跟踪', 'Conntrack'), conn]
	];
	if (sys.TotalKiB) load.push([tr('内存占用', 'Memory'), stats.ratio(sys.TotalKiB - sys.AvailableKiB, sys.TotalKiB)]);
	return [
		h('div', 'grid4',
			cell(tr('服务单核 CPU', 'Service CPU'), pct(sys.ServiceCPU)),
			cell(tr('服务内存占用', 'Service memory'), size(sys.ServiceRSSKiB * 1024)),
			cell(tr('系统可用内存', 'Available memory'), size(sys.AvailableKiB * 1024)),
			cell(tr('连接跟踪', 'Conntrack'), pct(conn, 1), fmt(sys.Conntrack) + ' / ' + fmt(sys.Limit))),
		error && notice(error, 'err'),
		h('div', 'grid2 chartGrid resources', app.chart(charts.trend(7, [], [], history)),
			h('div', 'panel pad stack', h('div', null, h('h2', null, tr('系统负载', 'System load')), bars(load)),
				h('div', null, h('h3', null, tr('历史存储', 'Storage')), storage(snapshot))))
	];
}

function probeCosts(app) {
	const s = app.snapshot, status = s.status || {};
	const raw = app.data('target');
	const stations = stats.targets(s, s.config.targets, raw.rows, app.prefs);
	const total = stats.total(stations, app.prefs);
	const spacing = status.probe_spacing_ms;
	return [
		h('div', 'grid4',
			cell(tr('全局速率', 'Global rate'), fmt(s.probe_rate ?? status.probe_rate, 2, tr(' 次/秒', '/s')), spacing > 0 && tr('间隔 ', 'Interval ') + fmt(spacing, 0, ' ms')),
			cell(tr('当前并发', 'Concurrency'), fmt(status.inflight) + ' / ' + fmt(status.probe_limit)),
			cell(tr('今日流量', 'Traffic today'), size(total.todayFlow), s.today_partial && tr('截至 ', 'Through ') + stamp(s.today_through, true).slice(0, 5)),
			cell(tr('今日计量覆盖', 'Metered today'), pct(total.todayCoverage, 1))),
		raw.error && notice(raw.error, 'err'),
		app.chart(charts.trend(6, app.history(stations))),
		h('div', 'panel tablebox', table([tr('线路', 'WAN'), tr('发送', 'Sent'), tr('接收', 'Received'), tr('复测', 'Retest'), tr('计量覆盖', 'Metered')],
			app.lines(stations).map(r => [r.label, size(r.tx), size(r.rx), fmt(r.checked), pct(r.coverage, 1)])))
	];
}

function health(app) {
	const s = app.snapshot, status = s.status || {};
	const live = Object.values(status.targets || {});
	const config = app.manager.conflict ? tr('存在冲突', 'Conflict') : s.pending ? tr('其他更改待提交', 'Other pending changes') : app.manager.dirty ? tr('待应用', 'Pending') : tr('已同步', 'Synced');
	return h('div', 'grid2',
		h('section', 'panel pad', h('h2', null, tr('运行状态', 'Service')), pairs([
			[tr('核心服务', 'Core service'), status.state === 'running' ? tr('运行中', 'Running') : tr('已停止', 'Stopped')],
			[tr('资源保护', 'Protection'), status.guard ? widgets.reason(status.guard) + tr(' · 暂停', ' · paused') :
				!status.system ? '—' : status.system.Reduced ? tr('降速中', 'Throttled') : tr('正常', 'Normal')],
			[tr('界面兼容', 'API'), app.compatible ? tr('兼容', 'Compatible') : tr('只读', 'Read only')],
			[tr('配置变更', 'Configuration'), config], [tr('最近更新', 'Last snapshot'), stamp(status.updated)], [tr('启动时间', 'Started'), stamp(status.started)]
		])),
		h('section', 'panel pad', h('h2', null, tr('分配质量', 'Assignment quality')), pairs([
			[tr('端口冲突', 'Port conflicts'), fmt(stats.sum(live, 'conflicts'))],
			[tr('库存不足回退', 'Empty pool'), fmt(stats.sum(live, 'fallback_empty'))],
			[tr('未激活回退', 'Inactive'), fmt(stats.sum(live, 'fallback_inactive'))],
			[tr('无可用端口目标', 'Empty targets'), fmt(live.filter(t => t.state === 'live' && t.available === 0).length)],
			[tr('历史存储', 'History storage'), status.history_error || (status.history_error === '' ? tr('正常', 'Normal') : '—')]
		])));
}

function events(app, t) {
	const source = app.data('event', t ? { target: t.name } : {});
	const types = Array.from(new Set(source.rows.map(e => e.Event)));
	const current = t ? 'targetEvent' : 'event';
	const filter = types.includes(app[current]) ? app[current] : '';
	return h('section', 'panel pad stack', select(tr('事件类型', 'Event type'),
		[['', tr('全部事件', 'All events')], ...types.map(key => [key, eventNames[key] || key])], filter,
		v => { app[current] = v; app.drawData(true); }), source.error && notice(source.error, 'err'),
		table([tr('时间', 'Time'), tr('事件', 'Event'), tr('目标', 'Target'), tr('详情', 'Details')], source.rows.filter(e => !filter || e.Event === filter).map(e =>
			[stamp(e.At), eventNames[e.Event] || e.Event, e.Target || tr('全局', 'Global'), widgets.reason(e.Detail)]),
		source.loading ? tr('正在读取', 'Loading') : tr('暂无事件', 'No events')));
}

function monitor(app) {
	return [
		tabs(monitorNames, app.monitor, i => { app.monitor = i; app.drawData(true); }),
		h('div', 'head', h('h2', null, monitorNames[app.monitor]),
			h('div', 'tools', app.monitor !== 2 && app.timePick(), app.exportButton())),
		...[ [resources, probeCosts, health, events][app.monitor](app) ].flat()
	];
}

function csvCell(value) {
	let text = String(value ?? '');
	if (typeof value === 'string' && (/^[\s\u0000-\u001f\u007f]*[=+@\-＝＋＠－]/u.test(text) || /^[\r\n\t]/.test(text)))
		text = "'" + text;
	return '"' + text.replace(/"/g, '""') + '"';
}

function download(rows, format) {
	let content;
	if (format === 'CSV') {
		const values = [Object.keys(rows[0]), ...rows.map(r => Object.values(r))];
		content = '\ufeff' + values.map(row => row.map(csvCell).join(',')).join('\r\n');
	} else content = JSON.stringify(rows, null, 2);
	const type = format === 'CSV' ? 'text/csv' : 'application/json';
	const href = URL.createObjectURL(new Blob([content], { type: type + ';charset=utf-8' }));
	const link = h('a', { href, download: 'ecmp-' + Date.now() + '.' + format.toLowerCase() });
	link.click();
	setTimeout(() => URL.revokeObjectURL(href), 60000);
}

function exportDialog(app) {
	const s = app.snapshot;
	const dialog = modal(tr('导出数据', 'Export data'));
	const checks = {};
	const field = (label, node) => h('label', 'field', label, node);
	const format = select(tr('文件格式', 'File type'), ['CSV', 'JSON'], 'CSV');
	const period = select(tr('时间范围', 'Time range'), stats.periods.map((label, i) => [i, label]), app.period);
	const wan = select(tr('出口线路', 'WAN'), [['', tr('全部线路', 'All WANs')], ...widgets.lineOptions(s)], app.page === 3 ? '' : app.line);
	const target = select(tr('目标', 'Target'), [], '');
	const group = select(tr('汇总方式', 'Group by'), [['target', tr('按目标', 'By target')], ['line', tr('按线路', 'By WAN')]], 'target');
	const step = select(tr('时间粒度', 'Interval'), [[0, tr('全时段', 'Entire range')], [900, tr('15 分钟', '15 min')], [3600, tr('1 小时', '1 h')], [21600, tr('6 小时', '6 h')], [86400, tr('1 天', '1 d')]], 0);
	const type = select(tr('数据', 'Data'), [tr('收益对照', 'Gains'), tr('探测开销', 'Probe cost')], app.page === 3 ? tr('探测开销', 'Probe cost') : tr('收益对照', 'Gains'));
	const err = notice('', 'err');
	err.hidden = true;
	function refreshTargets() {
		const options = s.config.targets.filter(t => !wan.value || wan.value === t.wan);
		target.replaceChildren(h('option', { value: '' }, tr('全部目标', 'All targets')),
			...options.map(t => h('option', { value: t.name, selected: app.page === 1 && app.target === t.name }, title(t))));
	}
	wan.addEventListener('change', refreshTargets);
	refreshTargets();
	const fields = h('div', 'tools');
	for (const k of [tr('收益', 'Gain'), tr('样本', 'Samples'), tr('发放', 'Assignments'), tr('隐藏出口 IP', 'Hide WAN IP')]) {
		const c = check(k, true);
		checks[k] = c.querySelector('input');
		fields.append(c);
	}
	type.addEventListener('change', () => {
		for (const name of [tr('收益', 'Gain'), tr('样本', 'Samples'), tr('发放', 'Assignments')]) checks[name].disabled = type.value === tr('探测开销', 'Probe cost');
	});
	type.dispatchEvent(new Event('change'));
	dialog.inside.append(err, h('div', 'formgrid', field(tr('文件格式', 'File type'), format), field(tr('时间范围', 'Time range'), period),
		field(tr('出口线路', 'WAN'), wan), field(tr('目标', 'Target'), target), field(tr('汇总方式', 'Group by'), group), field(tr('时间粒度', 'Interval'), step), field(tr('数据', 'Data'), type)), fields);
	const submit = button(tr('导出', 'Export'), async () => {
		submit.disabled = true;
		err.hidden = true;
		try {
			const query = stats.range(s.now, +period.value);
			if (+step.value) query.step = +step.value;
			const args = { ...query, kind: 'target' };
			if (wan.value) args.wan = wan.value;
			if (target.value) args.target = target.value;
			const flags = Object.fromEntries(Object.entries(checks).map(([key, c]) => [key, c.checked]));
			const gains = type.value === tr('收益对照', 'Gains'), byTarget = group.value === 'target';
			const byTime = +step.value, file = format.value;
			if (gains && !flags[tr('收益', 'Gain')] && !flags[tr('样本', 'Samples')] && !flags[tr('发放', 'Assignments')]) throw new Error(tr('请选择导出字段', 'Select fields'));
			const rows = await app.readRows('history', args);
			if (!dialog.open) return;
			const groups = stats.groupBy(rows, r =>
				JSON.stringify([r.WAN, byTarget && r.Target, byTarget && r.Remote, byTime && r.At]));
			const output = Array.from(groups.values(), items => {
				const first = items[0], t = s.config.targets.find(t => t.name === first.Target);
				const total = stats.summary(items, app.prefs);
				const from = byTime ? first.At : query.from;
				const to = byTime ? first.End ?? Math.min(query.to, first.At + query.step) : query.to;
				const targetLabel = t && stats.matches(first, t) ? title(t) : first.Remote || first.Target;
				const row = { 开始时间: new Date(from * 1000).toISOString(), 结束时间: new Date(to * 1000).toISOString(),
					线路: widgets.line(s, first.WAN), 目标: byTarget ? targetLabel : new Set(items.map(r => r.Target)).size };
				if (!flags[tr('隐藏出口 IP', 'Hide WAN IP')]) row.出口地址 = [...new Set(items.map(r => r.Address).filter(Boolean))].join(' ');
				if (!gains) Object.assign(row, { 发送字节: total.tx, 接收字节: total.rx,
					已计量: total.accounted, 探测次数: total.attempts, '覆盖率（%）': total.coverage });
				if (gains && flags[tr('收益', 'Gain')]) Object.assign(row, { '业务收益（%）': total.business.pct,
					'业务收益（ms）': total.business.delta, '探测收益（%）': total.probe.pct, '探测收益（ms）': total.probe.delta });
				if (gains && flags[tr('样本', 'Samples')]) Object.assign(row, { 业务样本: total.business.n, 独立复测: total.probe.n,
					随机对照: total.controlN, 业务覆盖: total.business.coverage, 探测覆盖: total.probe.coverage });
				if (gains && flags[tr('发放', 'Assignments')]) Object.assign(row, { 优选分配: total.issued, 库存不足回退: total.empty,
					未激活回退: total.inactive, '命中率（%）': total.hit });
				return row;
			});
			if (!output.length) throw new Error(tr('没有匹配数据', 'No matching data'));
			download(output, file);
			dialog.close();
		} catch (e) {
			err.textContent = e.message;
			err.hidden = false;
		} finally { submit.disabled = false; }
	}, 'primary', 'download');
	dialog.actions.append(button(tr('取消', 'Cancel'), () => dialog.close()), submit);
}

return baseclass.extend({ analytics, monitor, events, storage, exportDialog });
