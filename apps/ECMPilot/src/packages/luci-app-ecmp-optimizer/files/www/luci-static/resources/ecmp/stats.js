'use strict';
'require baseclass';
'require ecmp.ui as widgets';
'require ecmp.anchor as anchor';

const { tr } = widgets;
const periods = [tr('1 小时', '1 h'), tr('6 小时', '6 h'), tr('24 小时', '24 h'), tr('7 天', '7 d'), tr('30 天', '30 d')];
const quantiles = ['Mean', 'Median', 'P95'];
const groups = [tr('随机对照', 'Random control'), tr('独立复测', 'Retests'), tr('业务优选', 'Live traffic')];
const kinds = ['Control', 'Recheck', 'Optimized'];
const ageBins = ['0–5', '5–10', '10–15', '15–30', '30–45', '45–60'];

function range(now, period) {
	const step = [900, 900, 3600, 21600, 86400][period];
	return { from: now + 1 - [1, 6, 24, 168, 720][period] * 3600, to: now + 1, step };
}

function groupBy(rows, key) {
	const map = new Map();
	for (const row of rows) {
		const k = typeof key === 'function' ? key(row) : row[key];
		if (!map.has(k)) map.set(k, []);
		map.get(k).push(row);
	}
	return map;
}

// An absent counter never becomes a zero or a successful observation.
function sum(rows, key) {
	let total = null;
	for (const row of rows) {
		const n = typeof key === 'function' ? key(row) : row?.[key];
		if (Number.isFinite(n)) total = (total ?? 0) + n;
	}
	return total;
}

function ratio(n, d) {
	return Number.isFinite(n) && d > 0 ? 100 * n / d : null;
}

function average(rows, key, weight) {
	let total = 0;
	let count = 0;
	for (const row of rows) {
		const n = row?.[key], w = weight ? row?.[weight] : 1;
		if (!Number.isFinite(n) || !Number.isFinite(w) || w <= 0) continue;
		total += n * w;
		count += w;
	}
	return count ? total / count : null;
}

// Pairing by target, endpoint, local address and time happens before RPC aggregation.
// Average each target over matched observations before applying the cross-target weights.
function gain(rows, key, equal) {
	const matched = [];
	for (const samples of groupBy(rows, 'Target').values()) {
		const pairs = samples.map(r => r[key]).filter(p =>
			p?.N > 0 && p.ControlN > 0 && p.Random > 0 && p.Preferred > 0);
		if (!pairs.length) continue;
		const base = average(pairs, 'Random', 'N');
		const delta = base - average(pairs, 'Preferred', 'N');
		matched.push({ n: sum(pairs, 'N'), control: sum(pairs, 'ControlN'), delta, pct: ratio(delta, base) });
	}
	const weight = equal ? null : 'n';
	return {
		n: sum(matched, 'n') ?? 0, control: sum(matched, 'control') ?? 0, coverage: matched.length,
		pct: average(matched, 'pct', weight), delta: average(matched, 'delta', weight)
	};
}

function metric(rows, key, measure) {
	const samples = rows.map(r => r[key]).filter(s => s?.N > 0);
	if (measure === 'Mean') return average(samples, 'Mean', 'N');
	if (samples.length === 1) return samples[0][measure] ?? null;
	if (!samples.length || samples.some(s => s.Covered !== s.N || !s.Bins?.length)) return null;
	const bins = new Map();
	let count = 0;
	for (const sample of samples) {
		for (const [ms, n] of sample.Bins) {
			bins.set(ms, (bins.get(ms) || 0) + n);
			count += n;
		}
	}
	if (count !== sum(samples, 'N')) return null;
	const values = Array.from(bins.keys()).sort((a, b) => a - b);
	const rank = index => {
		for (const ms of values) {
			if (index < bins.get(ms)) return ms;
			index -= bins.get(ms);
		}
	};
	if (measure === 'P95') return rank(Math.ceil(count * 0.95) - 1);
	return (rank(Math.floor((count - 1) / 2)) + rank(Math.floor(count / 2))) / 2;
}

function handshakes(rows, equal = false) {
	const samples = rows.map(r => r.Optimized).filter(s => s?.N > 0 || s?.Attempted > 0);
	const valid = sum(samples, 'N');
	const complete = samples.length && samples.every(s =>
		[s.Attempted, s.Connected, s.Timeout, s.Failed, s.BindError, s.N, s.Retransmit].every(n => Number.isInteger(n) && n >= 0) &&
		s.Attempted > 0 &&
		s.Connected + s.Timeout + s.Failed + s.BindError === s.Attempted &&
		s.N <= s.Connected && s.Connected - s.N <= s.Retransmit && s.Retransmit <= s.Attempted - s.N);
	const count = key => complete ? sum(samples, key) : null;
	const attempts = count('Attempted');
	const slow = samples.length && samples.every(s => Number.isInteger(s.Slow) && s.Slow >= 0 && s.Slow <= s.N)
		? sum(samples, 'Slow') : null;
	// Repeated SYNs and failures can overlap. Valid RTTs exclude both.
	const abnormal = attempts != null && slow != null ? attempts - valid + slow : null;
	return { attempts, valid, slow, retransmit: count('Retransmit'), timeout: count('Timeout'),
		abnormal, rate: ratio(abnormal, attempts), typical: gain(rows, 'Typical', equal) };
}

function handshakeReport(stations, equal) {
	const items = stations.map(station => ({ station, ...handshakes(station.history, equal) }));
	const known = items.filter(item => item.attempts > 0 && item.abnormal != null);
	const rows = known.filter(item => item.abnormal > 0).sort((a, b) => b.abnormal - a.abnormal || b.rate - a.rate);
	return { rows, covered: known.length, count: sum(known, 'abnormal'), attempts: sum(known, 'attempts') };
}

function outcome(row) {
	if (row.retransmit) return row.ok === false ? tr('失败 · 重传', 'Failed · retransmitted') : tr('观测重传', 'Observed retransmission');
	if (row.ok === false) return tr('失败', 'Failed');
	if (row.kind === 'recheck' && row.checked) return row.kept ? tr('通过', 'Passed') : tr('淘汰', 'Rejected');
	if (row.suspected) return tr('慢握手 · 疑似重传', 'Slow · possible retransmission');
	if (row.slow) return tr('慢握手', 'Slow handshake');
	return row.ok === true ? tr('成功', 'OK') : '—';
}

function portHistory(points) {
	let last = null;
	return [...points].sort((a, b) => a.at - b.at).map(row => {
		const valid = row.ok === true && !row.retransmit && row.rtt > 0;
		const business = row.kind === 'optimized';
		// A timeline contains one port. Cross-port results supply their own reference.
		const prior = row.port != null ? { at: row.previousAt, rtt: row.previous } : last;
		const previous = business && prior?.rtt > 0 && prior.at < row.at && row.at - prior.at < 3600
			? prior.rtt : null;
		const delta = valid && previous != null ? row.rtt - previous : null;
		const slow = business && valid && row.rtt > 1000;
		// The excess time is a clue, never evidence of a second SYN.
		const suspected = slow && delta != null && delta >= 900 && delta <= 1200 && row.rtt >= 4 * previous;
		if (row.kind === 'explore') last = null;
		if (row.kind === 'recheck' && valid) last = row;
		return { ...row, previous, previousAt: previous == null ? null : prior.at, delta, slow, suspected };
	}).reverse();
}

function formal(issued, pilot) {
	return Number.isFinite(issued) && issued >= (pilot ?? 0) ? issued - (pilot ?? 0) : null;
}

function summary(rows, prefs) {
	const count = key => sum(rows, r => r.Counts?.[key]);
	const issued = sum(rows, r => r.Issued ?? formal(r.Counts?.issued, r.Counts?.pilot));
	const empty = count('empty'), inactive = count('inactive');
	const fallback = empty == null || inactive == null ? null : empty + inactive;
	return {
		business: gain(rows, 'Business', prefs.businessEqual), probe: gain(rows, 'Probe', prefs.probeEqual),
		control: metric(rows, 'Control', prefs.measure),
		optimized: metric(rows, 'Optimized', prefs.measure),
		recheck: metric(rows, 'Recheck', prefs.measure),
		controlN: sum(rows, r => r.Control?.N), optimizedN: sum(rows, r => r.Optimized?.N),
		recheckN: sum(rows, r => r.Recheck?.N),
		issued, empty, inactive, fallback,
		hit: fallback != null && issued != null ? ratio(issued, issued + fallback) : null,
		success: ratio(count('business_connected'), count('business_attempts')),
		tx: count('probe_tx_bytes'), rx: count('probe_rx_bytes'),
		attempts: count('probe_attempts'), accounted: count('probes_accounted'),
		coverage: ratio(count('probes_accounted'), count('probe_attempts')),
		checked: count('checked'), conflicts: count('conflicts')
	};
}

function stateOf(target, live, enabled) {
	if (!target.enabled) return [tr('停用', 'Disabled'), 'off'];
	if (!enabled) return [tr('保护暂停', 'Paused'), 'off'];
	switch (live?.state) {
	case 'wan_down': return [tr('离线', 'Offline'), 'bad'];
	case 'paused': return [tr('保护暂停', 'Paused'), 'caution'];
	case 'warming': return [tr('学习', 'Learning'), 'caution'];
	case 'observe': return [tr('观察', 'Observe'), 'caution'];
	case 'pilot': return [tr('受控验证', 'Pilot'), 'caution'];
	case 'live': return [tr('优选', 'Live'), ''];
	default: return [tr('未知', 'Unknown'), 'off'];
	}
}

function matches(row, t) {
	return row.Target === t.name && (!row.WAN || row.WAN === t.wan) &&
		(!row.Remote || row.Remote === t.address + ':' + t.port);
}

function targets(snapshot, configured, rows, prefs, distribution = []) {
	const grouped = groupBy(rows, 'Target');
	const metrics = groupBy(distribution, 'Target');
	return configured.map(t => {
		const live = snapshot.status?.targets?.[t.name] || {};
		const state = stateOf(t, live, snapshot.config?.main?.enabled !== false);
		const history = (grouped.get(t.name) || []).filter(row => matches(row, t));
		const summaryRow = summary(history, prefs);
		if (metrics.has(t.name)) {
			const merged = metrics.get(t.name).filter(row => matches(row, t));
			for (const key of kinds) summaryRow[key.toLowerCase()] = metric(merged, key, prefs.measure);
		}
		const method = { bands: tr('分档', 'Bands'), percentile: tr('百分位', 'Top 20%') }[live.method] || '—';
		return {
			t, live, state, method, history, ...summaryRow,
			title: widgets.title(t), line: widgets.line(snapshot, t.wan),
			stock: live.stock || t.stock || snapshot.config?.main?.stock,
			issuedLive: formal(live.issued, live.stats?.pilot?.Attempted),
			today: snapshot.today?.[t.name]
		};
	});
}

function total(stations, prefs) {
	const history = stations.flatMap(s => s.history);
	const live = stations.map(s => s.live);
	const issued = sum(stations, s => s.today?.issued);
	const tx = sum(stations, s => s.today?.probe_tx_bytes);
	const rx = sum(stations, s => s.today?.probe_rx_bytes);
	const coverage = ratio(sum(stations, s => s.today?.probes_accounted), sum(stations, s => s.today?.probe_attempts));
	const active = stations.filter(s => s.state[0] === tr('优选', 'Live'));
	return {
		...summary(history, prefs), typical: gain(history, 'Typical', prefs.businessEqual),
		active: active.length, count: stations.length,
		wanCount: new Set(stations.map(s => s.t.wan)).size,
		connections: sum(live, 'established'), new60s: sum(live, 'new_60s'),
		available: sum(active, s => s.live.available), stock: sum(active, 'stock'),
		emptyStations: active.filter(s => s.live.available === 0).length,
		today: issued, todayFlow: tx != null && rx != null ? tx + rx : null, todayCoverage: coverage
	};
}

function timeline(rows, query, prefs, resource = false) {
	const { step } = query;
	if (!rows.length) return [];
	const start = Math.min(...rows.map(r => r.At));
	const end = Math.max(...rows.map(r => r.At));
	const day = query.dayStart || 0;
	const from = day + Math.floor((start - day) / step) * step;
	const byTime = groupBy(rows, r => Math.floor((r.At - from) / step));
	return Array.from({ length: Math.floor((end - from) / step) + 1 }, (_, i) => {
		const samples = byTime.get(i) || [];
		const at = from + i * step;
		const label = widgets.stamp(at, step < 21600).slice(0, step >= 86400 ? 5 : -3);
		if (resource) {
			const peak = samples.map(s => s.PeakRSSKiB).filter(Number.isFinite);
			return { label, cpu: average(samples, 'ServiceCPU', 'Samples'),
				rss: peak.length ? Math.max(...peak) / 1024 : null };
		}
		const latest = Array.from(groupBy(samples, 'Target').values(),
			list => list.reduce((a, b) => a.At > b.At ? a : b));
		const tx = sum(samples, r => r.Counts?.probe_tx_bytes);
		const rx = sum(samples, r => r.Counts?.probe_rx_bytes);
		return {
			label, ...summary(samples, prefs), count: latest.length || null,
			available: sum(latest, 'Ready'), spare: sum(latest, 'Spare'), stock: sum(latest, 'Stock'),
			cooling: sum(latest, 'Cooling'), waiting: sum(latest, 'Waiting'),
			connections: sum(latest, 'Active'), flow: tx != null && rx != null ? tx + rx : null
		};
	});
}

function decay(rows, by, prefs) {
	const bins = groupBy(rows.filter(r => r.By === by), 'Bucket');
	return ageBins.map((label, i) => {
		const items = bins.get(i) || [];
		const checked = sum(items, 'Checked');
		return { label, business: gain(items, 'Business', prefs.businessEqual),
			probe: gain(items, 'Probe', prefs.probeEqual),
			pass: ratio(sum(items, 'Kept'), checked),
			drift: average(items, 'Drift', items.some(r => r.DriftN != null) ? 'DriftN' : 'Checked'), checked };
	});
}

return baseclass.extend({
	anchor, periods, quantiles, groups, kinds, range, groupBy, sum, ratio, average, metric,
	summary, handshakes, handshakeReport, outcome, portHistory, stateOf, matches, targets, total, timeline, decay
});
