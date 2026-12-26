'use strict';
'require baseclass';

const chinese = /^zh(?:-|_|$)/i.test(document.documentElement.lang || navigator.language || '');
const tr = (zh, en) => chinese ? zh : en;

// The policy table is supplied by the core in Chinese. Localize only the
// fixed table entries, never user labels, domains or address fields.
const policyLabels = {
	普通端口: 'Ordinary ports', 优选端口: 'Preferred ports', 冷却时间: 'Cooldown', 自动库存: 'Pool sizes',
	预热每秒: 'Warm-up per second', 预热并发: 'Warm-up concurrency', 常规每秒: 'Routine per second', 常规并发: 'Routine concurrency',
	每秒上限: 'Per second', 并发上限: 'Concurrency', 首批探索: 'Initial search', 追加探索: 'Extra search',
	冷启动上限: 'Cold-start cap', 常规周期: 'Interval', 提前复测: 'Retest at', 有效期: 'Lifetime', 单轮上限: 'Per round',
	插件单核: 'Single core', 常驻内存: 'Service RSS', 系统负载: 'System load', 单核软中断: 'Per-core soft IRQ',
	可用内存: 'Available memory', 连接跟踪: 'Conntrack', 降速条件: 'Throttle after', 恢复等待: 'Recovery',
	系统与业务: 'System and traffic', 分钟数据: 'Minute data', 分时汇总: 'Quarter-hour data', 每日和事件: 'Daily and events',
	端口历史: 'Port history', 端口明细: 'Port records', 端口汇总: 'Port summary',
	'服务 CPU 与软中断': 'Service CPU or soft IRQ', '连续 3 次超限暂停': 'Pause after 3 hard samples', '每级 30 秒': '30 s per stage',
	'连续 3 次预警': '3 consecutive warnings', '每级 5 分钟': '5 min per stage', '30 个自然日': '30 calendar days'
};
function policy(rows) {
	if (chinese || !Array.isArray(rows)) return rows;
	const units = { 个: '', 次: '', 秒: ' s', 分钟: ' min', 小时: ' h', 天: ' d' };
	return rows.map(([key, value]) => [policyLabels[key] || key, policyLabels[value] ||
		String(value).replace(/ (个|次|秒|分钟|小时|天)$/, (_, unit) => units[unit])]);
}

// Load local help only on request. Neither the endpoint nor the current URL
// is passed to the documentation module.
async function openHelp(event, topic) {
	event.preventDefault();
	event.stopPropagation();
	const trigger = event.currentTarget;
	const scope = trigger.closest('dialog, .n-modal, .n-drawer, #ecmp-next, #ecmp-panel');
	// The classic toolbar may be rebuilt by a snapshot while help is open.
	const current = () => {
		if (trigger.isConnected) return trigger;
		if (scope?.isConnected)
			return Array.from(scope.querySelectorAll('[data-guide]')).find(b => b.dataset.guide === topic);
	};
	const dark = !!trigger.closest('#ecmp-next[data-mode="dark"], #ecmp-panel.dark');
	try {
		const { showHelp } = await import(L.resource('ecmp/help.js'));
		const button = current();
		if (button) {
			const dialog = showHelp(button, topic, chinese, dark);
			dialog?.addEventListener('close', () => {
				if (!button.isConnected) current()?.focus({ preventScroll: true });
			}, { once: true });
		}
	} catch {
		window.alert(tr('本地帮助加载失败，请检查路由器连接。', 'Could not load local help. Check the router connection.'));
	}
}

function guideButton(topic, text, context) {
	const label = tr('帮助', 'Help') + (context ? ' · ' + context : '');
	return button(text || '', e => openHelp(e, topic), text ? 'link' : 'icon guide', text ? '' : 'info',
		{ 'aria-label': text || label, title: label, 'aria-haspopup': 'dialog', 'data-guide': topic });
}

function pageGuide(page, sub) {
	if ((page === 3 && sub === 3) || (page === 4 && sub === 4)) return 'history';
	return ['overview', 'benefits', 'manage', 'monitoring', 'settings'][page];
}

function targetGuide(live) {
	if (live?.pause === 'probe_failures' || live?.state === 'wan_down') return 'probes';
	if (live?.pause === 'insufficient_ports') return 'inventory';
	if (live?.pause) return 'monitoring';
	if (live?.conflicts > 0) return 'nat';
	if (live?.state === 'warming' || (live?.state === 'live' && !live.available)) return 'inventory';
	return '';
}

const paths = {
	grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
	bars: 'M4 20V10 M10 20V4 M16 20v-7 M22 20H2',
	target: 'M3 12h4m10 0h4M12 3v4m0 10v4M12 4a8 8 0 1 0 .01 0M12 10a2 2 0 1 0 .01 0',
	pulse: 'M2 12h5l3-9 4 18 3-9h5',
	gear: 'M5 5h7m4 0h4M4 12h3m4 0h9M4 19h9m4 0h3M16 5a2 2 0 1 0-4 0 2 2 0 1 0 4 0M11 12a2 2 0 1 0-4 0 2 2 0 1 0 4 0M17 19a2 2 0 1 0-4 0 2 2 0 1 0 4 0',
	up: 'M3 17l6-6 4 4 8-9M14 6h7v7',
	layers: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
	connect: 'M8 12h8M7 6H6a6 6 0 1 0 0 12h1m10 0h1a6 6 0 1 0 0-12h-1',
	arrow: 'M3 7h17l-4-4M21 17H4l4 4',
	box: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h1M7 17h1',
	moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
	sun: 'M12 7a5 5 0 1 0 .01 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
	refresh: 'M21 4v6h-6M3 20v-6h6M4 9a8.5 8.5 0 0 1 16.7 1M20 15A8.5 8.5 0 0 1 3.3 14',
	download: 'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
	expand: 'M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6',
	table: 'M3 4h18v16H3zM3 9h18M3 14h18M9 4v16',
	down: 'M5 9l7 7 7-7',
	right: 'M9 5l7 7-7 7',
	left: 'M15 5l-7 7 7 7',
	close: 'M5 5l14 14M5 19 19 5',
	more: 'M5 12a1 1 0 1 0 .01 0M12 12a1 1 0 1 0 .01 0M19 12a1 1 0 1 0 .01 0',
	search: 'M17 10a7 7 0 1 0-14 0 7 7 0 1 0 14 0M15 15l6 6',
	plus: 'M4 12h16M12 4v16',
	info: 'M12 3a9 9 0 1 0 .01 0M12 11v5m0-9v.5',
	check: 'M4 12l5 5L20 6',
	sort: 'M8 4v16m-4-4 4 4 4-4M16 20V4m-4 4 4-4 4 4'
};

// RPC data reaches the page only as text or explicit DOM attributes.
function h(tag, attrs, ...children) {
	const node = tag.startsWith('svg:')
		? document.createElementNS('http://www.w3.org/2000/svg', tag.slice(4))
		: document.createElement(tag);
	if (typeof attrs === 'string')
		node.setAttribute('class', attrs);
	else for (const [name, value] of Object.entries(attrs || {})) {
		if (value == null) continue;
		if (typeof value === 'function')
			node.addEventListener(name, value);
		else if (['checked', 'disabled', 'hidden', 'selected', 'readOnly'].includes(name))
			node[name] = value;
		else
			node.setAttribute(name, value);
	}
	for (const child of children.flat(Infinity))
		if (child != null && child !== false) node.append(child);
	return node;
}

function icon(name) {
	return h('svg:svg', { class: 'i', 'aria-hidden': true, viewBox: '0 0 24 24' },
		h('svg:path', { d: paths[name] }));
}

function button(text, click, cls = '', glyph = '', attrs = {}) {
	return h('button', { type: 'button', class: cls, click, ...attrs }, glyph && icon(glyph), text);
}

function action(name, label, click, attrs) {
	return button('', click, 'icon', name, { title: label, 'aria-label': label, ...attrs });
}

function select(label, options, value, change, attrs) {
	return h('select', { 'aria-label': label, change: change && (e => change(e.target.value)), ...attrs },
		options.map(item => {
			const [key, text] = Array.isArray(item) ? item : [item, item];
			return h('option', { value: key, selected: String(key) === String(value) }, text);
		}));
}

function tabs(labels, index, change, cls = 'tabs') {
	return h('div', cls, labels.map((label, i) =>
		button(label, () => change(i), i === index ? 'active' : '', '', { 'aria-pressed': i === index })));
}

function toggle(labels, index, change) {
	return tabs(labels, index, change, 'toggle');
}

function check(label, checked, change, name = label) {
	return h('label', 'check', h('input', {
		type: 'checkbox', checked, 'aria-label': name, change: change && (e => change(e.target.checked))
	}), label);
}

function table(headers, rows, empty = tr('暂无数据', 'No data')) {
	return h('div', 'scroll', h('table', null,
		h('thead', null, h('tr', null, headers.map(title => h('th', { scope: 'col' }, title)))),
		h('tbody', null, rows.length
			? rows.map(row => Array.isArray(row) ? h('tr', null, row.map(v => h('td', null, v ?? '—'))) : row)
			: h('tr', null, h('td', { colspan: headers.length }, h('div', 'empty', empty))))));
}

function cell(label, value, detail) {
	return h('div', 'cell', h('small', null, label), h('strong', null, value ?? '—'),
		detail && h('small', null, detail));
}

function pairs(rows) {
	return h('div', null, rows.map(([title, value]) =>
		h('div', 'line rowdata', h('span', 'muted', title), h('strong', null, value ?? '—'))));
}

function notice(text, tone = '') {
	return h('div', { class: 'notice ' + tone, role: tone === 'err' ? 'alert' : 'status' }, text);
}

function flag(text, tone = '') {
	return h('span', 'flag ' + tone, text);
}

function dispose(holder) {
	holder.querySelectorAll('.plot').forEach(p => p.dispose?.());
}

function patch(holder, ...nodes) {
	const focused = document.activeElement;
	const controls = 'button,input,select,textarea,[tabindex]';
	const key = el => el.dataset.key || el.getAttribute('aria-label') || el.tagName + el.textContent;
	const scrollers = '.scroll,.nav,.tabs,.toggle';
	const saved = Array.from(holder.querySelectorAll(scrollers), el => el.scrollLeft);
	let focusKey, index;
	if (holder.contains(focused)) {
		focusKey = key(focused);
		index = Array.from(holder.querySelectorAll(controls)).findIndex(el => el === focused);
	}
	dispose(holder);
	holder.replaceChildren(...nodes.flat().filter(n => n != null && n !== false));
	holder.querySelectorAll(scrollers).forEach((el, i) => {
		if (saved[i]) el.scrollLeft = saved[i];
	});
	if (focusKey) {
		const fields = Array.from(holder.querySelectorAll(controls));
		const field = key(fields[index] || holder) === focusKey ? fields[index] : fields.find(e => key(e) === focusKey);
		field?.focus({ preventScroll: true });
	}
}

function modal(title, body, cls = '') {
	const root = document.getElementById('ecmp-panel');
	const dialog = h('dialog', { class: cls, 'aria-label': title });
	dialog.heading = h('h2', null, title);
	dialog.inside = h('div', 'inside stack', body);
	dialog.actions = h('div', 'end');
	dialog.append(h('div', 'bar head', dialog.heading, action('close', tr('关闭', 'Close'), () => dialog.close())),
		dialog.inside, dialog.actions);
	dialog.addEventListener('close', () => {
		dispose(dialog);
		dialog.remove();
	}, { once: true });
	root.append(dialog);
	dialog.showModal();
	return dialog;
}

function toast(text) {
	const dialogs = document.querySelectorAll('#ecmp-panel dialog[open]');
	const holder = dialogs[dialogs.length - 1] || document.getElementById('ecmp-panel');
	if (!holder) return;
	holder.querySelector('.toast')?.remove();
	const node = h('div', { class: 'toast', role: 'status' }, text);
	holder.append(node);
	setTimeout(() => node.remove(), 3500);
}

function fmt(value, digits = 0, unit = '') {
	return Number.isFinite(value) ? value.toLocaleString('zh-CN', {
		minimumFractionDigits: digits, maximumFractionDigits: digits
	}) + unit : '—';
}

function pct(value, digits = 2) {
	return fmt(value, digits, '%');
}

function gain(value) {
	const tone = value > 0 ? 'pos' : value < 0 ? 'neg' : 'muted';
	return h('span', tone, pct(value));
}

function diff(value) {
	if (!Number.isFinite(value)) return '—';
	return (value > 0 ? '↓ ' : value < 0 ? '↑ ' : '') + fmt(Math.abs(value), 2, ' ms');
}

function size(bytes, precision = 1) {
	if (!Number.isFinite(bytes)) return '—';
	if (bytes >= 1073741824) return fmt(bytes / 1073741824, precision, ' GiB');
	if (bytes >= 1048576) return fmt(bytes / 1048576, precision, ' MiB');
	if (bytes >= 1024) return fmt(bytes / 1024, precision, ' KiB');
	return fmt(bytes, 0, ' B');
}

function stamp(unix, brief = false) {
	if (!Number.isFinite(unix) || unix <= 0) return '—';
	const d = new Date(unix * 1000);
	const pad = n => String(n).padStart(2, '0');
	const day = brief ? '' : pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ';
	return day + [d.getHours(), d.getMinutes(), d.getSeconds()].map(pad).join(':');
}

function title(target) {
	return target.domain || target.address || target.label || target.name;
}

function line(snapshot, wan) {
	return snapshot.wans?.find(w => w.wan === wan)?.label || wan || '—';
}

function lineOptions(snapshot) {
	const names = new Set([...(snapshot.wans || []), ...(snapshot.config?.targets || [])].map(t => t.wan));
	return Array.from(names).filter(Boolean).map(w => [w, line(snapshot, w)]);
}

function reason(value) {
	const labels = { manual: tr('手动', 'Manual'), cpu: tr('服务 CPU', 'Service CPU'), rss: tr('服务内存', 'Service RSS'), system_load: tr('系统负载', 'System load'), softirq: tr('单核软中断', 'Per-core soft IRQ'), memory: tr('可用内存', 'Free memory'),
		conntrack: tr('连接跟踪', 'Conntrack'), insufficient_ports: tr('端口不足', 'Insufficient ports'), probe_failures: tr('连续探测失败', 'Consecutive probe failures'),
		inflight: tr('进行中探测', 'Probes in flight'), probe_close: tr('探测已关闭', 'Probes closed'), counters: tr('统计计数异常', 'Counters') };
	return labels[value] || value || '—';
}

return baseclass.extend({
	chinese, tr, policy, openHelp, guideButton, pageGuide, targetGuide, h, icon, button, action, select, check, toggle, tabs, table, cell, pairs, notice, flag, modal, toast, patch, dispose,
	fmt, pct, gain, diff, size, stamp, title, line, lineOptions, reason
});
