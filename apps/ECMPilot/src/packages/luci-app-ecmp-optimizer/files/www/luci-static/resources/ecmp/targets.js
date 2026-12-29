'use strict';
'require baseclass';
'require ecmp.ui as widgets';
'require ecmp.stats as stats';
'require ecmp.charts as charts';
'require ecmp.reports as reports';

const { tr } = widgets;
const { h, action, button, select, toggle, check, table, flag, fmt, gain, diff, pct, stamp,
	icon, patch, notice, modal, cell, pairs, tabs } = widgets;
const columns = [tr('目标', 'Target'), tr('线路', 'WAN'), tr('状态', 'State'), tr('筛选策略', 'Method'), tr('随机 RTT', 'Random RTT'), tr('优选 RTT', 'Live RTT'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('命中率', 'Hit rate'), tr('库存', 'Pool'), tr('连接', 'Open')];
const states = [tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled'), tr('学习', 'Learning'), tr('受控验证', 'Pilot'), tr('保护暂停', 'Paused'), tr('离线', 'Offline')];
const dnsModes = { fixed: tr('固定 IP', 'Fixed IP'), notify: tr('变更提醒', 'Notify'), auto: tr('自动更新', 'Auto-update') };
const strategies = { auto: tr('自动', 'Auto'), percentile: tr('百分位', 'Top 20%') };
const detailPages = [tr('实时状态', 'Status'), tr('收益趋势', 'Trends'), tr('端口库存', 'Port pool'), tr('事件记录', 'Events')];
const portStates = { available: tr('可用', 'Ready'), spare: tr('备用', 'Spare'), cooling: tr('冷却', 'Cooling'), waiting: tr('待复测', 'Pending'), busy: tr('使用中', 'Busy') };
const portEvents = { explore: tr('探索', 'Discovery'), recheck: tr('复测', 'Retest'), issued: tr('发放', 'Assignments'), optimized: tr('优选使用', 'Selected traffic'), summary: tr('汇总', 'Summary') };

function chooseColumns(app) {
	const selected = new Set(app.prefs.columns);
	const order = [...selected, ...columns.map((_, i) => i).filter(i => !selected.has(i))];
	const dialog = modal(tr('列设置', 'Columns'));
	const move = (i, d) => {
		[order[i], order[i + d]] = [order[i + d], order[i]];
		render();
	};
	function render() {
		patch(dialog.inside, h('div', 'panel pad', order.map((c, i) => {
			const field = check(columns[c], selected.has(c), on => on ? selected.add(c) : selected.delete(c));
			if (!c) field.querySelector('input').disabled = true;
			return h('div', 'line head', field, h('div', 'tools',
				button(tr('上移', 'Move up'), () => move(i, -1), 'ghost', '', { disabled: i < 2, 'aria-label': columns[c] + tr('上移', 'Move up') }),
				button(tr('下移', 'Move down'), () => move(i, 1), 'ghost', '', { disabled: !i || i === order.length - 1, 'aria-label': columns[c] + tr('下移', 'Move down') })));
		})));
	}
	render();
	dialog.actions.append(button(tr('重置', 'Reset'), () => {
		dialog.close();
		app.preference('columns', columns.map((_, i) => i));
	}), button(tr('确定', 'OK'), () => {
		dialog.close();
		app.preference('columns', order.filter(i => selected.has(i)));
	}, 'primary'));
}

function options(app, t, manage) {
	const dialog = modal(widgets.title(t));
	const entry = (label, fn, writable = true, cls = '') => button(label, () => {
		dialog.close();
		fn();
	}, cls, '', { disabled: !writable });
	const command = a => app.manager.command(a, t);
	const state = (k, label) => entry(label, () => app.manager.state(k, [t]), app.can(), k === 'delete' ? 'neg' : '');
	const active = app.snapshot.config.targets.some(x => x.name === t.name);
	dialog.inside.append(h('div', 'grid2',
		entry(tr('详情', 'Details'), () => detail(app, t), active),
		entry(tr('编辑', 'Edit'), () => app.manager.edit(t), app.can()),
		entry(tr('复测', 'Retest'), () => command('recheck'), active && app.can('commands') && t.enabled),
		entry(tr('重新学习', 'Relearn'), () => command('relearn'), active && app.can('commands') && t.enabled),
		(!t.enabled || t.mode !== 'live') && state('live', tr('优选', 'Enabled')),
		(!t.enabled || t.mode !== 'observe') && state('observe', tr('观察', 'Observe')),
		t.enabled && state('off', tr('停用', 'Disabled')),
		manage && state('delete', tr('删除', 'Delete'))));
}

function sortKey(row, key) {
	return [row.title, row.line, row.state[0], row.method, row.control, row.optimized,
		row.business.pct, row.probe.pct, row.hit, row.live.available, row.live.established][key];
}

function matching(app, stations, manage) {
	const query = app.query.trim().toLowerCase();
	const rows = stations.filter(s => {
		const t = s.t;
		const state = manage ? (!t.enabled ? tr('停用', 'Disabled') : t.mode === 'observe' ? tr('观察', 'Observe') : t.mode === 'pilot' ? tr('受控验证', 'Pilot') : tr('优选', 'Live')) : s.state[0];
		return (!app.filter || app.filter === state) &&
			[t.label, t.name, t.domain, t.address, t.region, t.tags, t.note, s.line].join(' ').toLowerCase().includes(query);
	});
	if (app.sort >= 0 && !manage)
		rows.sort((a, b) => {
			const x = sortKey(a, app.sort), y = sortKey(b, app.sort);
			if (x == null || y == null) return Number(x == null) - Number(y == null);
			return app.dir * (typeof x === 'number' ? x - y : x.localeCompare(y, 'zh', { numeric: true }));
		});
	return rows;
}

function list(app, stations, manage) {
	if (!app.snapshot.config.targets.length && !app.manager.draft.targets.length) return null;
	const count = h('small');
	const rows = h('div');
	const mobile = app.mobile.matches;
	const prefs = app.prefs;
	const picks = app.selection;
	const selected = t => picks.has(t);
	const search = h('label', 'search', icon('search'), h('input', {
		'aria-label': tr('搜索目标', 'Search targets'), placeholder: tr('搜索目标', 'Search targets'), value: app.query, type: 'search',
		input(e) { app.query = e.target.value; render(); }
	}));
	function pick(items, on) {
		for (const t of items) {
			if (on) picks.add(t);
			else picks.delete(t);
		}
		render();
	}
	function checkbox(label, checked, items) {
		const field = check('', checked, on => pick(items, on), label);
		field.querySelector('input').disabled = !app.can() || !items.length;
		return field;
	}
	function sort(i) {
		app.dir = app.sort === i ? -app.dir : 1;
		app.sort = i;
		render();
	}
	function row(s) {
		const { t, live } = s;
		const entry = () => manage && app.can() ? app.manager.edit(t) : detail(app, t);
		const more = action('more', s.title + tr(' 操作', ' actions'), () => options(app, t, manage));
		const name = button(s.title, entry, 'link hostname', '', {
			'data-key': 'target-' + (t.name || s.title), title: [t.label, t.domain, t.address, t.port].filter(Boolean).join(' · ')
		});
		const ck = manage && checkbox(tr('选择 ', 'Select ') + s.title, selected(t), [t]);
		const stock = fmt(live.available) + ' / ' + fmt(s.stock);
		const state = manage ? (!t.enabled ? [tr('停用', 'Disabled'), 'off'] : t.mode === 'observe' ? [tr('观察', 'Observe'), 'caution'] :
			t.mode === 'pilot' ? [tr('受控验证', 'Pilot'), 'caution'] : [tr('优选', 'Live'), '']) : s.state;
		const dns = dnsModes[t.dns] || '—';
		if (mobile) {
			name.append(h('small', null, s.line + ' · ' + state[0]));
			return h('div', 'mobileRow' + (prefs.cards ? ' cardview' : ''),
				h('div', 'pair', ck, name),
				h('div', 'gain', manage ? [t.address || tr('待解析', 'Unresolved'), h('small', null, dns)] :
					[tr('业务 ', 'Traffic '), gain(s.business.pct), h('small', null, tr('探测 ', 'Probe '), gain(s.probe.pct))]),
				more, prefs.cards && h('div', 'below head', manage
					? [(t.label || t.name), ' · TCP ', t.port, ' · ', strategies[t.strategy]]
					: [h('div', null, tr('随机 ', 'Random '), fmt(s.control, 1), tr(' → 优选 ', ' → Live '), fmt(s.optimized, 1), ' ms'),
						h('div', null, tr('命中 ', 'Hit '), pct(s.hit, 1), tr('　库存 ', ' Pool '), stock, tr('　连接 ', ' Open '), fmt(live.established))]));
		}
		const values = [name, s.line, flag(...state), s.method, fmt(s.control, 2), fmt(s.optimized, 2),
			gain(s.business.pct), gain(s.probe.pct), pct(s.hit, 1), stock,
			app.snapshot.features?.connections && live.established != null ? button(fmt(live.established), entry, 'link') : fmt(live.established)];
		return manage ? [ck, name, s.line, t.address || tr('待解析', 'Unresolved'), fmtPort(t.port), dns, strategies[t.strategy],
			t.stock || tr('继承', 'Inherit'), flag(...state), [button(tr('编辑', 'Edit'), () => app.manager.edit(t), 'link', '', { disabled: !app.can() }), more]]
			: [...prefs.columns.map(i => values[i]), more];
	}
	function render() {
		const visible = matching(app, stations, manage);
		count.textContent = visible.length + tr(' 个', ' ') + (manage || mobile ? '' : tr(' · RTT 单位 ms', ' · RTT in ms'));
		const all = manage && checkbox(tr('全选', 'Select all'), visible.length > 0 && visible.every(s => selected(s.t)), visible.map(s => s.t));
		const headings = manage ? [all, tr('目标', 'Target'), tr('线路', 'WAN'), tr('目标地址', 'Endpoint'), tr('端口', 'port'), tr('地址策略', 'Address change'), tr('筛选策略', 'Method'), tr('库存下限', 'Pool floor'), tr('状态', 'State'), tr('操作', 'Actions')] :
			[...prefs.columns.map(i => button(columns[i] + (app.sort === i ? app.dir > 0 ? ' ↑' : ' ↓' : ''),
				() => sort(i), 'ghost', '', { 'aria-label': columns[i] + tr('排序', ' sort') })), tr('操作', 'Actions')];
		const groups = prefs.group ? Array.from(stats.groupBy(visible, s => s.t.wan).values()) : [visible];
		const body = [];
		for (const group of groups) {
			if (!group.length) continue;
			const wan = group[0].t.wan;
			if (prefs.group) {
				const folded = app.folds.has(wan), total = stats.total(group, prefs);
				const label = [icon(folded ? 'right' : 'down'), group[0].line, h('small', null, group.length + tr(' 个', ' ')),
					!manage && h('small', null, tr('业务 ', 'Traffic '), gain(total.business.pct), tr('　探测 ', ' Probes '), gain(total.probe.pct))];
				const control = button(label, () => {
					if (folded) app.folds.delete(wan);
					else app.folds.add(wan);
					render();
				}, mobile ? 'mgroup' : 'ghost', '', { 'aria-expanded': !folded, 'data-key': 'wan-' + wan });
				body.push(mobile ? control : h('tr', 'group', h('td', { colspan: headings.length }, control)));
				if (folded) continue;
			}
			body.push(...group.map(row));
		}
		const none = h('div', 'empty', tr('没有匹配的目标　', 'No matching targets '), button(tr('清除筛选', 'Clear filters'), () => {
			app.line = app.query = app.filter = '';
			app.draw();
		}, 'link'));
		const block = manage && h('div', 'head pickline',
			h('div', 'tools', mobile && all, mobile && tr('全选', 'Select all'), h('small', null, tr('已选 ', 'Selected ') + picks.size + tr(' 个', ' '))),
			button(tr('批量操作', 'Bulk actions'), () => app.manager.bulk(), '', '', { disabled: !picks.size || !app.can() }));
		const grid = !body.length ? none : mobile ? body : table(headings, body);
		if (!mobile && !manage && body.length && prefs.columns.includes(app.sort))
			grid.querySelectorAll('th')[prefs.columns.indexOf(app.sort)].setAttribute('aria-sort', app.dir > 0 ? 'ascending' : 'descending');
		patch(rows, block, grid);
	}
	render();
	const filters = manage ? [tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled'), tr('受控验证', 'Pilot')] : states;
	const tools = h('div', 'tools', search,
		select(tr('筛选状态', 'Filter by state'), [['', tr('全部状态', 'All states')], ...filters], app.filter, v => { app.filter = v; render(); }),
		mobile ? toggle([tr('紧凑', 'Compact'), tr('卡片', 'Cards')], +prefs.cards, i => app.preference('cards', !!i)) :
			[toggle([tr('按线路', 'By WAN'), tr('平铺', 'Flat')], +!prefs.group, i => app.preference('group', !i)),
				button(prefs.compact ? tr('标准', 'Standard') : tr('紧凑', 'Compact'), () => app.preference('compact', !prefs.compact), 'ghost'),
				!manage && button(tr('列设置', 'Columns'), () => chooseColumns(app), '', 'gear')]);
	return h('section', 'target-list panel tablebox',
		h('div', 'head', h('div', 'tools', h('h2', null, manage ? tr('管理目标', 'Manage') : tr('目标状态', 'Targets')), count), tools), rows);
}

function fmtPort(port) {
	return Number.isInteger(port) ? String(port) : '—';
}

function handshakeTable(rows, multiple, empty = tr('暂无明细', 'No records')) {
	const points = stats.portHistory(rows);
	const compact = window.matchMedia('(max-width: 700px)').matches;
	const item = multiple ? tr('端口', 'Port') : tr('事件', 'Event');
	const headers = compact ? [item + tr(' / 时间', ' / Time'), tr('实测 / 复测', 'RTT / Retest'), tr('偏差 / 结果', 'Δ / Result')]
		: [tr('时间', 'Time'), item, tr('上次复测', 'Last retest'), tr('实测 ms', 'RTT (ms)'), tr('偏差', 'Δ'), tr('结果', 'Result')];
	const pair = (value, hint) => [h('div', null, value), h('small', null, hint)];
	return [h('small', 'muted', tr('偏差 = 业务 − 近 1 小时复测（ms）', 'Δ = live RTT − last valid retest within 1 h (ms)'),
		points.some(r => r.suspected) && tr(' · 疑似重传仅供参考', ' · Timing alone cannot confirm retransmission')),
		table(headers, points.map(r => {
			const label = multiple ? fmtPort(r.port) : portEvents[r.kind] || r.kind;
			const previous = r.previousAt ? h('span', { title: stamp(r.previousAt) }, fmt(r.previous, 2)) : '—';
			const rtt = r.ok === true && !r.retransmit && r.rtt > 0 ? fmt(r.rtt, r.slow ? 3 : 2) : '—';
			const delta = (r.delta > 0 ? '+' : '') + fmt(r.delta, 2);
			return compact ? [pair(label, stamp(r.at)), pair(rtt, previous), pair(delta, stats.outcome(r))]
				: [stamp(r.at), label, previous, rtt, delta, stats.outcome(r)];
		}), empty)];
}

async function showAnomalies(app, station) {
	const target = station.t.name;
	const dialog = modal(tr('异常明细', 'Anomalies'), tr('正在读取', 'Loading'), 'handshakes');
	const scope = () => JSON.stringify([app.snapshot.status?.started, app.snapshot.revision,
		app.portIdentity('timeline', target), app.snapshot.status?.targets?.[target]?.device]);
	const current = scope();
	const now = app.snapshot.now;
	let invalidated = false;
	dialog.update = () => {
		if (dialog.open && !invalidated && current !== scope()) {
			invalidated = true;
			patch(dialog.inside, notice(tr('目标出口已变更', 'WAN or target changed')));
		}
	};
	let content;
	try {
		const rows = await app.readRows('history', { kind: 'handshakes', target, from: now - 86400, to: now + 1 });
		content = handshakeTable(rows, true);
	} catch {
		content = notice(tr('异常明细加载失败，请稍后重试。', 'Details unavailable'), 'err');
	}
	if (dialog.open && !invalidated) {
		if (current !== scope()) return dialog.update();
		patch(dialog.inside, h('div', 'head', (station.t.label || station.title) + ':' + station.t.port, h('small', null, tr('近 24 小时 · 最近 50 条', 'Last 24 h · latest 50'))), content);
	}
}

function mapping(app, t) {
	const info = stats.anchor.details(app.snapshot, t);
	const label = stats.anchor.labels.anchor_enabled;
	return h('section', 'panel pad stack',
		h('div', 'head', h('div', 'tools', h('h2', null, label), widgets.guideButton('anchor', null, label),
			flag(info.state, app.snapshot.status?.targets?.[t.name]?.anchor?.reason ? 'caution' : info.enabled ? '' : 'off')),
			info.enabled && info.echo && t.anchor_check && button(tr('映射自检', 'Check mapping'),
				() => app.manager.command('anchor_check', t), '', '', { disabled: !app.manager.canCheck(t) })),
		info.hint && h('small', null, info.hint),
		info.enabled && [
			h('div', 'grid2',
				h('div', null, h('h2', null, tr('连接状态', 'Connection status')), pairs(info.health)),
				h('div', null, h('div', 'tools', h('h2', null, tr('资源占用', 'Resource usage')),
					widgets.guideButton('anchor-limits', null, tr('资源占用', 'Resource usage'))), pairs(info.resources))),
			pairs(info.test),
			h('div', 'tools', h('small', null, info.note), widgets.guideButton('anchor-check', tr('帮助', 'Help'))),
			h('h2', null, tr('锚定前后业务收益', 'Traffic gain before and after anchoring')),
			table(info.comparison.headers, info.comparison.rows), h('small', null, info.comparison.note)
		]);
}

function comparison(app, station) {
	const { t, live } = station;
	const samples = ['control', 'recheck', 'optimized'].map(key => live.stats?.[key]);
	const number = key => samples.map(s => s?.Valid > 0 ? fmt(s[key], 2) : '—');
	const metrics = [
		[tr('均值', 'Mean'), ...number('Mean')], [tr('中位数', 'Median'), ...number('Median')], ['P95', ...number('P95')],
		[tr('抖动', 'Jitter'), ...number('Jitter')],
		[tr('成功率', 'Success rate'), ...samples.map(s => pct(stats.ratio(s?.Connected, s?.Attempted)))],
		[tr('有效样本', 'Valid samples'), ...samples.map(s => fmt(s?.Valid))]
	];
	const events = stats.handshakes(station.history, app.prefs.businessEqual);
	const canView = app.snapshot.features?.ports && !app.stale && t.enabled && live.address && live.wan === t.wan &&
		live.device === t.device && live.target === t.address && live.port === t.port;
	return [
		h('section', 'panel tablebox',
			h('div', 'head', h('h2', null, tr('业务握手', 'Live handshakes')), h('small', null, stats.periods[app.period]),
				canView && button(tr('异常明细', 'View anomalies'), () => showAnomalies(app, station))),
			h('div', 'tools', tr('中位收益 ', 'Median gain '), gain(events.typical.pct), diff(events.typical.delta),
				h('small', 'muted', tr('同窗配对 ', 'Matched samples · ') + fmt(events.typical.n))),
			table([tr('异常率', 'Rate'), tr('异常 / 尝试', 'Anomalies / Attempts'), tr('成功 > 1 秒', 'Success > 1 s'), tr('观测重传', 'Observed retransmissions'), tr('超时', 'Timeouts')], [[
				pct(events.rate), fmt(events.abnormal) + ' / ' + fmt(events.attempts), fmt(events.slow),
				fmt(events.retransmit), fmt(events.timeout)
			]])),
		h('section', 'panel tablebox', h('div', 'head', h('h2', null, tr('握手对比', 'TCP handshakes')), h('small', null, tr('最近样本 · ms', 'Recent samples · ms'))),
			table([tr('指标', 'Metric'), ...stats.groups], metrics)),
		mapping(app, t),
		h('section', 'panel pad', pairs([
			[tr('当前状态', 'Current state'), [flag(...station.state), live.pause && ' · ' + widgets.reason(live.pause)]],
			[tr('当前连接', 'Connections'), fmt(live.established)],
			[tr('优选分配', 'Issued'), fmt(station.issuedLive)], [tr('跳空命中', 'Recovered after a gap'), fmt(live.recovered)],
			[tr('连续可用', 'Ready before first gap'), fmt(live.contiguous)], [tr('库存不足回退', 'Empty pool'), fmt(live.fallback_empty)],
			[tr('未激活回退', 'Inactive'), fmt(live.fallback_inactive)], [tr('端口冲突', 'Port conflicts'), fmt(live.conflicts)],
			[tr('出口地址', 'WAN address'), station.line + ' · ' + (live.address || '—')],
			[tr('最近验证', 'Last verified'), stamp(live.verified_at)], [tr('地址策略', 'DNS policy'), dnsModes[t.dns]],
			[tr('普通端口排除', 'Excluded ports'), t.exclude_ports || '—'], [tr('标签', 'Tags'), t.tags?.join('、') || '—'], [tr('备注', 'Notes'), t.note || '—']
		]))
	];
}

function age(now, at) {
	if (!at) return '—';
	const delta = Math.max(0, now - at);
	if (delta < 60) return fmt(delta) + tr(' 秒', ' s');
	if (delta < 3600) return fmt(Math.floor(delta / 60)) + tr(' 分钟', ' min');
	return fmt(delta / 3600, 1) + tr(' 小时', ' h');
}

function portDetail(app, station, p) {
	const { t, live, line } = station;
	const dialog = modal(tr('源端口 ', 'Source port ') + p.port, null, 'handshakes');
	let period = 2;
	const identity = () => {
		const current = app.snapshot.status?.targets?.[t.name];
		return current?.address === live.address && current?.target === t.address &&
			current?.port === t.port && current?.wan === t.wan;
	};
	function draw() {
		if (!dialog.open) return;
		if (!identity()) return patch(dialog.inside, notice(tr('目标出口已变更，请重新选择端口', 'WAN changed. Select a port again.')));
		const inventory = app.data('ports', { target: t.name });
		if (!inventory.loading && !inventory.error)
			p = inventory.rows.find(item => item.port === p.port) || { port: p.port };
		const source = app.data('timeline', { target: t.name, port: p.port }, period);
		const recent = [...source.rows].sort((a, b) => a.at - b.at);
		const points = recent.map(r => stamp(r.at));
		const valid = r => r.ok !== false && !r.retransmit && r.rtt > 0;
		const series = key => recent.map(r => r.kind === key && valid(r) ? r.rtt : null);
		const spec = { title: tr('端口 RTT', 'Port RTT'), labels: points, data: [
			charts.series(tr('独立复测', 'Retests'), series('recheck'), 'ms'),
			charts.series(tr('业务握手', 'Live handshake'), series('optimized'), 'ms'),
			charts.series(tr('探索', 'Discovery'), series('explore'), 'ms')
		] };
		if (recent.some(row => row.kind === 'summary')) spec.data.push(charts.series(tr('日均值', 'Daily mean'), series('summary'), 'ms'));
		const chart = spec.data.some(s => s.values.some(Number.isFinite)) && app.chart(spec);
		const daily = recent.filter(r => r.kind === 'summary').reverse();
		const detail = recent.filter(r => r.kind !== 'summary').reverse();
		patch(dialog.inside,
			h('div', 'muted line', line + ' · ' + live.address + ' → ' + t.address + ':' + t.port),
			h('div', 'head', toggle(stats.periods.slice(2), period - 2, i => { period = i + 2; draw(); }),
				h('small', null, portStates[p.state] || tr('不在库存', 'Not in pool'), p.until ? tr('至 ', ' until ') + stamp(p.until) : '')),
			h('div', 'grid3', cell(tr('最近验证', 'Last verified'), p.rtt > 0 ? fmt(p.rtt, 2, ' ms') : '—', p.verified ? stamp(p.verified) : null),
				cell(tr('复测通过', 'Passed'), pct(stats.ratio(p.kept, p.checked), 1), p.checked ? fmt(p.kept) + ' / ' + fmt(p.checked) : null),
				cell(tr('最近使用', 'Last used'), age(app.snapshot.now, p.used), p.used ? stamp(p.used) : null)),
			source.error && notice(source.error, 'err'), chart,
			!daily.length || detail.length ? h('section', 'panel tablebox',
				h('div', 'head', h('h2', null, tr('复测与使用', 'Retests and traffic'))),
				handshakeTable(detail, false, source.loading ? tr('正在读取', 'Loading') : tr('暂无记录', 'No records'))) : null,
			daily.length ? h('section', 'panel tablebox', h('div', 'head', h('h2', null, tr('每日汇总', 'Daily summary'))),
				table([tr('日期', 'Date'), tr('复测', 'Retest'), tr('已连接', 'Connected'), tr('有效数', 'Valid'), tr('均值（ms）', 'Mean (ms)')], daily.map(r => [
					stamp(r.at).slice(0, 5), fmt(r.checked ?? 0), fmt(r.connected ?? 0), fmt(r.n),
					valid(r) ? fmt(r.rtt, 2) : '—'
				]))) : null);
	}
	dialog.update = draw;
	draw();
}

function connections(app, station, filter) {
	const { t, live } = station;
	if (!app.snapshot.features?.connections || app.stale || !t.enabled || !live.address || live.wan !== t.wan ||
		live.device !== t.device || live.target !== t.address || live.port !== t.port) return;
	const src = app.data('connections', { target: t.name }, 0);
	if (src.error) return notice(src.error, 'err');
	const out = h('div', 'flows');
	const preferred = src.rows.filter(p => p.port >= 61000).length;
	function render() {
		const q = (filter.flow || '').trim();
		const visible = src.rows.filter(p => p.source.includes(q) || String(p.port).includes(q));
		patch(out, table([tr('发起地址', 'Source'), tr('出口端口', 'WAN port'), tr('握手 RTT', 'Handshake RTT')], visible.map(p => [
			p.source,
			p.port >= 61000
				? [button(fmtPort(p.port), () => portDetail(app, station, p), 'link'), ' ', flag(tr('优选', 'Preferred'))]
				: [fmtPort(p.port), ' ', flag(tr('普通', 'Ordinary'), 'off')],
			[p.rtt > 0 ? fmt(p.rtt, 2, ' ms') : p.retransmit ? tr('握手重传', 'Retransmitted')
				: p.previous > 0 ? tr('同端口历史 ', 'Port history ') + fmt(p.previous, 2, ' ms') : tr('未采集', 'Not captured'),
				(p.at || p.previousAt) && h('small', 'muted', stamp(p.at || p.previousAt))]
		]), src.loading ? tr('正在读取', 'Loading') : src.rows.length ? tr('无匹配连接', 'No matching connections') : tr('暂无在用连接', 'No open connections')));
	}
	render();
	return h('section', 'panel tablebox', h('div', 'head', h('h2', null, tr('在用连接', 'Open connections')),
		h('small', null, tr('优选 ', 'Preferred '), preferred, tr(' · 普通 ', ' · Ordinary '), src.rows.length - preferred,
			live.established > 512 && tr(' · 仅列 512 条', ' · First 512 only')),
		h('input', { 'aria-label': tr('查找在用连接', 'Find connection'), placeholder: tr('地址或端口', 'Address or port'),
			value: filter.flow || '', input: e => { filter.flow = e.target.value; render(); } })), out);
}

function pool(app, station, filter) {
	const t = station.t;
	const source = app.data('ports', { target: t.name });
	const rows = source.rows;
	if (source.error && !rows.length) return notice(source.error, 'err');
	const out = h('div', 'panel tablebox pool-table');
	const controls = h('div', 'grid4');
	const states = Object.entries(portStates).filter(([key]) => key !== 'busy' || rows.some(r => r.state === key));
	const status = select(tr('端口状态', 'Port state'), [['', tr('全部状态', 'All states')], ...states], filter.state, v => {
		filter.state = v;
		render();
	});
	const sorts = [['rtt', tr('RTT 升序', 'RTT ↑')], ['port', tr('端口升序', 'Port ↑')], ['verified', tr('最近验证', 'Last verified')], ['used', tr('最近使用', 'Last used')]];
	const tools = h('div', 'tools poolTools',
		h('input', { 'aria-label': tr('查找源端口', 'Find source port'), placeholder: tr('查找源端口', 'Find source port'), value: filter.query,
			inputmode: 'numeric', input: e => { filter.query = e.target.value; render(); } }),
		status, select(tr('端口排序', 'Sort ports'), sorts, filter.sort, v => { filter.sort = v; render(); }));
	function render() {
		patch(controls, states.filter(([key]) => key !== 'busy').map(([key, label]) => {
			const n = rows.filter(r => r.state === key).length;
			const known = key === 'available' || !!app.snapshot.features?.ports;
			return button([label, '　', known ? fmt(n) : '—'], () => {
				filter.state = filter.state === key ? '' : key;
				status.value = filter.state;
				render();
			}, filter.state === key ? 'on' : '', '', { disabled: !known, 'aria-pressed': filter.state === key });
		}));
		const visible = rows.filter(p => (!filter.state || filter.state === p.state) &&
			String(p.port).includes(filter.query.trim()));
		const key = filter.sort;
		const dir = key === 'rtt' || key === 'port' ? 1 : -1;
		visible.sort((a, b) => !a[key] || !b[key]
			? Number(!a[key]) - Number(!b[key]) : (a[key] - b[key]) * dir);
		patch(out, table([tr('源端口', 'Source port'), tr('状态', 'State'), 'RTT (ms)', tr('复测', 'Retest'), tr('距今', 'Age')], visible.map(p => [
			app.snapshot.features?.ports
				? button(fmtPort(p.port), () => portDetail(app, station, p), 'link') : fmtPort(p.port),
			portStates[p.state], p.rtt > 0 ? fmt(p.rtt, 2) : '—', fmt(p.checked, 0, tr(' 次', ' samples')), age(app.snapshot.now, p.verified)
		]), source.loading ? tr('正在读取', 'Loading') : tr('暂无端口', 'No ports')));
	}
	render();
	return h('div', 'stack pool', source.error && notice(source.error, 'err'),
		!app.snapshot.features?.ports && notice(tr('当前版本仅支持显示可用端口。', 'Only ready ports are shown on this version'), 'info'), controls, tools, out);
}

function detail(app, target) {
	if (app.detail?.open) {
		app.detail.showTarget(target.name);
		return;
	}
	const dialog = modal(tr('目标详情', 'Target details'), null, 'drawer detail');
	app.detail = dialog;
	let name = target.name, page = 0, full = false;
	let filter = { query: '', sort: 'rtt', state: '' };
	function step(n) {
		const pool = matching(app, app.stations(), app.page === 2);
		if (!pool.length) return;
		const i = pool.findIndex(s => s.t.name === name);
		dialog.showTarget(pool[(i + n + pool.length) % pool.length].t.name);
	}
	dialog.showTarget = id => {
		name = id;
		filter = { query: '', sort: 'rtt', state: '' };
		draw(true);
		dialog.scrollTop = 0;
	};
	function draw(force = false) {
		if (!dialog.open) return;
		const sub = Array.from(app.root.querySelectorAll('dialog[open]')).pop();
		if (sub !== dialog) {
			sub?.update?.();
			return;
		}
		if (!force && dialog.querySelector('input:focus,select:focus,.plot:focus,.tip:not([hidden])')) return;
		dialog.chartTab = page === 1;
		const station = app.stations().find(s => s.t.name === name);
		if (!station) return patch(dialog.inside, notice(tr('目标已变更', 'Target changed')));
		const { t, line, method, business, probe } = station;
		dialog.heading.textContent = t.label || tr('目标详情', 'Target details');
		dialog.setAttribute('aria-label', tr('目标详情 ', 'Target details ') + station.title);
		dialog.className = (full ? 'full' : 'drawer') + ' detail';
		const head = h('div', 'head', h('div', 'tools',
			action('left', tr('上一个目标', 'Previous target'), () => step(-1)), action('right', tr('下一个目标', 'Next target'), () => step(1)), t.region,
			widgets.guideButton(['details', 'benefits', 'ports', 'history'][page], tr('帮助', 'Help')),
			widgets.targetGuide(station.live) && widgets.guideButton(widgets.targetGuide(station.live), tr('排查', 'Diagnose'))),
			button(full ? tr('收起', 'Collapse') : tr('全屏', 'Full screen'), () => { full = !full; draw(true); }, 'ghost desktopOnly', 'expand'));
		const summary = h('div', 'panel pad stack',
			h('div', 'head', h('div', null, h('h2', null, station.title),
				h('span', 'muted', (t.domain ? t.address + ' · ' : '') + 'TCP ' + t.port)),
			h('div', 'tools',
				button(tr('编辑', 'Edit'), () => app.manager.edit(t), '', '', { disabled: !app.can() }),
				button(tr('复测', 'Retest'), () => app.manager.command('recheck', t), '', '', { disabled: !app.can('commands') || !t.enabled }),
				action('more', tr('目标操作', 'Target actions'), () => options(app, t, false)))),
			h('div', 'grid4', cell(tr('线路', 'WAN'), line), cell(tr('筛选策略', 'Method'), method),
				cell(tr('业务收益', 'Traffic gain'), gain(business.pct), business.delta != null && diff(business.delta)),
				cell(tr('探测收益', 'Probe gain'), gain(probe.pct), probe.delta != null && diff(probe.delta))));
		let body;
		if (page === 0) body = comparison(app, station);
		if (page === 1) {
			const history = app.history([station]);
			body = [h('div', 'tools', app.timePick(app.page === 1)),
				...[0, 3, 1].map(i => app.chart(charts.trend(i, history)))];
		}
		if (page === 2) body = pool(app, station, filter);
		if (page === 3) body = reports.events(app, t);
		patch(dialog.inside, head, summary, tabs(detailPages, page, i => {
			page = i;
			draw(true);
			dialog.scrollTop = 0;
		}), (page === 0 || page === 2) && connections(app, station, filter), body);
	}
	dialog.update = draw;
	dialog.addEventListener('close', () => {
		if (app.detail === dialog) app.detail = null;
		app.drawData();
	});
	draw();
}

return baseclass.extend({ columns, list, detail });
