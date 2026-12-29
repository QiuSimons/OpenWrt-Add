'use strict';
'require baseclass';
'require ecmp.ui as widgets';

const { tr } = widgets;
const { h, button, action, modal, table, fmt } = widgets;
const titles = [tr('优化收益趋势', 'RTT gains'), tr('业务连接趋势', 'Connections'), tr('线路收益对比', 'Gains by WAN'), tr('延迟变化趋势', 'RTT over time'),
	tr('端口库存趋势', 'Port pool'), tr('连接质量趋势', 'Connection quality'), tr('探测开销趋势', 'Probe traffic'), tr('资源占用趋势', 'Resource usage')];
const colors = ['var(--b)', 'var(--c)', 'var(--d)', 'var(--v)'];
const finite = Number.isFinite;

function series(name, values, unit = '%', kind = 'line', right = false) {
	return { name, values, unit, kind, right };
}

function trend(index, history, lines, resources) {
	const points = index === 2 ? lines : index === 7 ? resources : history;
	const add = (label, field, unit, kind, right) => series(label,
		points.map(p => typeof field === 'function' ? field(p) : p[field]), unit, kind, right);
	const mib = n => finite(n) ? n / 1048576 : null;
	let data;
	switch (index) {
	case 0: case 2:
		data = [add(tr('业务收益', 'Traffic gain'), p => p.business.pct, '%', index ? 'bar' : 'line'),
			add(tr('探测收益', 'Probe gain'), p => p.probe.pct, '%', index ? 'bar' : 'line')];
		break;
	case 1:
		data = [add(tr('优选', 'Live'), 'issued', tr('次', 'count'), 'stack'), add(tr('回退', 'Fallback'), 'fallback', tr('次', 'count'), 'stack'),
			add(tr('命中率', 'Hit rate'), 'hit', '%', 'line', true)];
		break;
	case 3:
		data = [add(tr('随机对照', 'Random control'), 'control', 'ms'), add(tr('业务优选', 'Live traffic'), 'optimized', 'ms'),
			add(tr('独立复测', 'Retests'), 'recheck', 'ms')];
		break;
	case 4:
		data = [add(tr('可用', 'Ready'), 'available', tr('个', 'ports')), add(tr('备用', 'Spare'), 'spare', tr('个', 'ports')),
			add(tr('冷却', 'Cooling'), 'cooling', tr('个', 'ports')), add(tr('待复测', 'Pending'), 'waiting', tr('个', 'ports'))];
		break;
	case 5:
		data = [add(tr('握手成功率', 'Handshake success'), 'success'), add(tr('命中率', 'Hit rate'), 'hit')];
		break;
	case 6:
		data = [add(tr('发送', 'Sent'), p => mib(p.tx), 'MiB'), add(tr('接收', 'Received'), p => mib(p.rx), 'MiB')];
		break;
	case 7:
		data = [add(tr('插件 CPU', 'Service CPU'), 'cpu'), add(tr('内存峰值', 'Peak RSS'), 'rss', 'MiB', 'line', true)];
		break;
	}
	return { title: titles[index], labels: points.map(p => p.label), data };
}

function path(values, x, y) {
	let d = '';
	values.forEach((v, i) => {
		if (finite(v)) d += (finite(values[i - 1]) ? 'L' : 'M') + x(i) + ' ' + y(v);
	});
	return d;
}

function spark(values, color) {
	const present = values.filter(finite);
	if (present.length < 2) return null;
	const min = Math.min(...present), range = Math.max(...present) - min;
	const x = i => i * 98 / (values.length - 1) + 1;
	const y = v => range > 0 ? 30 - 26 * (v - min) / range : 17;
	return h('svg:svg', { class: 'spark', viewBox: '0 0 100 34', preserveAspectRatio: 'none', 'aria-hidden': true },
		h('svg:path', { d: path(values, x, y), stroke: color, 'stroke-width': 1.8, fill: 'none',
			'vector-effect': 'non-scaling-stroke', 'stroke-linecap': 'round' }));
}

function axis(data) {
	const values = data.flatMap(s => s.values).filter(finite);
	const stacks = data.filter(s => s.kind === 'stack');
	if (stacks.length) {
		for (let i = 0; i < stacks[0].values.length; i++)
			values.push(stacks.reduce((n, s) => n + (s.values[i] || 0), 0));
	}
	const bars = data.some(s => s.kind === 'bar' || s.kind === 'stack');
	if (!values.length) return null;
	if (data.every(s => s.unit === '%' && s.right)) return { lo: 0, hi: 100, unit: '%' };
	const min = Math.min(...values), max = Math.max(...values);
	const padding = (max - min || Math.max(1, Math.abs(max) * 0.05)) * 0.2;
	if ([tr('次', 'count'), tr('个', 'ports')].includes(data[0].unit)) {
		const lo = bars ? 0 : Math.max(0, Math.floor(min - padding));
		return { lo, hi: lo + Math.max(1, Math.ceil((max - lo) / 4)) * 4, unit: data[0].unit };
	}
	const lower = bars ? Math.min(0, min) : min - padding;
	const upper = bars ? Math.max(0, max) : max + padding;
	const step = Math.pow(10, Math.floor(Math.log10((upper - lower || 1) / 4)));
	const tick = [1, 2, 2.5, 5, 10].map(n => n * step).find(n => n >= (upper - lower) / 4) || step;
	const lo = Math.floor(lower / tick) * tick;
	const hi = Math.max(lo + tick, Math.ceil(upper / tick) * tick);
	if (data.every(s => s.unit === '%' && s.name.endsWith(tr('率', 'rate'))))
		return { lo: Math.max(0, lo), hi: Math.min(100, hi), unit: '%' };
	return { lo, hi, unit: data[0].unit };
}

function value(s, i) {
	const unit = s.unit === '%' ? '%' : ' ' + s.unit;
	const digits = [tr('次', 'count'), tr('个', 'ports')].includes(s.unit) ? 0 : s.unit === 'MiB' ? 3 : 2;
	return fmt(s.values[i], digits, unit);
}

function tick(value, unit) {
	const v = Math.abs(value) < 1e-8 ? 0 : value;
	const text = Math.abs(v) >= 10000 ? String(+(v / 1000).toFixed(1)) + 'k' : String(+v.toFixed(3));
	return text + (unit === '%' ? '%' : '');
}

function plotSVG(plot, spec, visible) {
	const width = plot.clientWidth, height = plot.clientHeight;
	if (!width || !height) return;
	const left = axis(visible.filter(s => !s.right));
	const right = axis(visible.filter(s => s.right));
	if (!left && !right) {
		plot.replaceChildren(h('div', 'empty', tr('暂无有效样本', 'No valid samples')));
		return null;
	}
	const svg = h('svg:svg', { 'aria-hidden': true, viewBox: '0 0 ' + width + ' ' + height });
	const draw = (tag, attrs, text) => svg.append(h('svg:' + tag, attrs, text));
	const text = (x, y, content, anchor = 'middle') =>
		draw('text', { x, y, 'text-anchor': anchor }, content);
	const margin = a => !a ? 8 : Math.max(32, ...[a.hi, a.lo, (a.hi + a.lo) / 2]
		.map(n => tick(n, a.unit).length * 6.6 + 9));
	const x0 = margin(left), x1 = width - margin(right);
	const y0 = 14, y1 = height - 25;
	const labels = spec.box ? visible.map(s => s.name) : spec.labels;
	const count = labels.length;
	const step = (x1 - x0) / Math.max(count, 1);
	const x = i => x0 + (i + 0.5) * step;
	const scale = a => v => y1 - (v - a.lo) / (a.hi - a.lo) * (y1 - y0);
	for (let i = 0; i <= 4; i++) {
		const y = y1 - (y1 - y0) * i / 4;
		draw('line', { x1: x0, y1: y, x2: x1, y2: y, stroke: 'var(--grid)' });
		if (left) text(x0 - 6, y + 4, tick(left.lo + (left.hi - left.lo) * i / 4, left.unit), 'end');
		if (right) text(x1 + 6, y + 4, tick(right.lo + (right.hi - right.lo) * i / 4, right.unit), 'start');
	}
	const labelWidth = Math.max(45, ...labels.map(label => String(label).length * 6.6 + 8));
	const span = Math.max(1, Math.ceil(labelWidth / step));
	for (let i = 0; i < count; i += span)
		text(Math.max(labelWidth / 2, Math.min(width - labelWidth / 2, x(i))), height - 5, labels[i]);

	const stacks = new Array(count).fill(0);
	const columns = visible.filter(s => s.kind === 'bar');
	visible.forEach((s, j) => {
		const a = s.right ? right : left;
		if (!a) return;
		const y = scale(a), color = colors[spec.data.indexOf(s)];
		if (spec.box) {
			if (!s.values.every(finite)) return;
			const [low, q1, median, q3, high] = s.values.map(y);
			const mid = x(j), half = Math.min(28, step * 0.28);
			draw('path', { d: 'M' + mid + ' ' + low + 'V' + high +
				'M' + (mid - half / 2) + ' ' + low + 'h' + half +
				'M' + (mid - half / 2) + ' ' + high + 'h' + half, stroke: color, fill: 'none' });
			draw('rect', { x: mid - half, y: q3, width: 2 * half, height: Math.max(q1 - q3, 1),
				stroke: color, fill: 'var(--soft)', 'stroke-width': 2 });
			draw('line', { x1: mid - half, x2: mid + half, y1: median, y2: median, stroke: color, 'stroke-width': 3 });
		} else if (s.kind === 'line') {
			draw('path', { d: path(s.values, x, y), stroke: color, fill: 'none', 'stroke-width': 2.2,
				'stroke-linejoin': 'round', 'stroke-dasharray': [null, '6 3', '2 3', '8 2 2 2'][spec.data.indexOf(s)] });
			s.values.forEach((v, i) => {
				if (finite(v) && (count <= 12 || !finite(s.values[i - 1]) || !finite(s.values[i + 1])))
					draw('circle', { cx: x(i), cy: y(v), r: 2.3, fill: color });
			});
		} else {
			const w = Math.min(48, step * 0.68) / Math.max(1, columns.length);
			s.values.forEach((v, i) => {
				if (!finite(v) || !v) return;
				const stack = s.kind === 'stack';
				const start = stack ? stacks[i] : 0;
				const offset = stack ? 0 : columns.indexOf(s) - (columns.length - 1) / 2;
				draw('rect', { x: x(i) + w * (offset - 0.5), y: y(start + Math.max(0, v)), width: w * 0.94,
					height: Math.abs(y(v) - y(0)), fill: color, opacity: 0.88, rx: 1.5 });
				if (stack) stacks[i] += v;
			});
		}
	});
	plot.replaceChildren(svg);
	return { labels, x, step, x0 };
}

function chart(spec, opts = {}) {
	const { title, data, labels } = spec;
	const hidden = opts.hidden || new Set();
	const section = h('section', 'panel chart');
	const controls = h('div', 'tools',
		action('table', tr('查看数据', 'Show data'), () => modal(title,
			table([spec.xTitle || tr('时间', 'Time'), ...data.map(s => s.name)], labels.map((label, i) =>
				[label, ...data.map(s => value(s, i))])))),
		!opts.large && action('expand', tr('展开图表', 'Expand chart'), () =>
			modal(tr('图表详情', 'Chart details'), chart(spec, { large: true, hidden: new Set(hidden) }), 'full')),
		opts.fold && action(opts.folded ? 'right' : 'down', opts.folded ? tr('显示图表', 'Show chart') : tr('收起图表', 'Hide chart'), opts.fold));
	section.append(h('div', 'head', opts.heading || h('h2', null, title), controls));
	if (opts.folded) return section;

	const legend = h('div', 'legend');
	const plot = h('div', { class: 'plot', tabindex: 0, role: 'group',
		'aria-label': title + tr('，可使用左右方向键查看数值', '. Use arrow keys to inspect values.') });
	const tip = h('div', { class: 'tip', hidden: true, 'aria-live': 'polite' });
	const cross = h('div', { class: 'cross', hidden: true });
	section.append(legend, plot);
	let visible, chartArea, index = null;
	function hide() {
		tip.hidden = cross.hidden = true;
		index = null;
	}
	function point(i) {
		if (!chartArea) return;
		index = Math.max(0, Math.min(i, chartArea.labels.length - 1));
		const items = spec.box
			? labels.map((name, j) => [name, value(visible[index], j)])
			: visible.map(s => [s.name, value(s, index)]);
		tip.replaceChildren(h('strong', null, chartArea.labels[index]), ...items.map(([name, v]) =>
			h('div', null, name, h('b', null, v))));
		tip.hidden = cross.hidden = false;
		const x = chartArea.x(index);
		cross.style.left = x + 'px';
		tip.style.left = Math.max(0, Math.min(x + 10 + tip.offsetWidth <= plot.clientWidth
			? x + 10 : x - tip.offsetWidth - 10, plot.clientWidth - tip.offsetWidth)) + 'px';
	}
	function redraw() {
		visible = data.filter(s => !hidden.has(s.name));
		chartArea = plotSVG(plot, spec, visible);
		if (!chartArea) return;
		plot.append(cross, tip);
		if (index != null) point(index);
	}
	data.forEach((s, i) => {
		const mark = h('span', 'key' + (s.kind !== 'line' || spec.box ? ' square' : i === 2 ? ' dot' : i ? ' dash' : ''));
		mark.style.color = colors[i];
		if (mark.classList.contains('square')) mark.style.background = colors[i];
		const label = s.name + (s.unit && s.unit !== '%' ? ' · ' + s.unit : '');
		const control = button([mark, label], () => {
			if (hidden.has(s.name)) hidden.delete(s.name);
			else if (data.some(t => t !== s && !hidden.has(t.name))) hidden.add(s.name);
			control.classList.toggle('dim', hidden.has(s.name));
			control.setAttribute('aria-pressed', !hidden.has(s.name));
			hide();
			redraw();
		}, 'ghost' + (hidden.has(s.name) ? ' dim' : ''), '', { 'aria-pressed': !hidden.has(s.name) });
		legend.append(control);
	});
	function locate(e) {
		if (!chartArea) return;
		point(Math.floor((e.clientX - plot.getBoundingClientRect().left - chartArea.x0) / chartArea.step));
	}
	plot.addEventListener('pointermove', locate);
	plot.addEventListener('pointerdown', e => {
		if (e.pointerType === 'touch') plot.focus({ preventScroll: true });
		locate(e);
	});
	plot.addEventListener('pointerleave', e => { if (e.pointerType !== 'touch') hide(); });
	plot.addEventListener('blur', hide);
	plot.addEventListener('focus', () => { if (index == null) point(0); });
	plot.addEventListener('keydown', e => {
		if (!chartArea) return;
		const keys = { ArrowLeft: (index ?? 1) - 1, ArrowRight: (index ?? -1) + 1,
			Home: 0, End: chartArea.labels.length - 1 };
		if (e.key === 'Escape' && index != null) hide();
		else if (Object.hasOwn(keys, e.key)) point(keys[e.key]);
		else return;
		e.preventDefault();
		e.stopPropagation();
	});
	let frame;
	const observer = new ResizeObserver(() => {
		cancelAnimationFrame(frame);
		frame = requestAnimationFrame(redraw);
	});
	observer.observe(plot);
	plot.dispose = () => {
		observer.disconnect();
		cancelAnimationFrame(frame);
	};
	return section;
}

return baseclass.extend({ series, chart, trend, spark, titles });
