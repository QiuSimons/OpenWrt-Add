'use strict';
'require view';
'require rpc';
'require ecmp.ui as widgets';
'require ecmp.stats as stats';
'require ecmp.charts as charts';
'require ecmp.targets as targets';
'require ecmp.reports as reports';
'require ecmp.management as management';

const { tr } = widgets;
const { h, button, action, select, toggle, pairs, flag, modal, notice, fmt, pct, gain,
	diff, size, stamp, patch } = widgets;
const pages = [tr('运行概览', 'Overview'), tr('收益分析', 'Gains'), tr('目标管理', 'Targets'), tr('系统监测', 'Monitor'), tr('全局设置', 'Settings')];
const glyphs = ['grid', 'bars', 'target', 'pulse', 'gear'];
const intervals = [[5, tr('5 秒', '5 s')], [10, tr('10 秒', '10 s')], [30, tr('30 秒', '30 s')], [60, tr('60 秒', '60 s')], [0, tr('暂停', 'Paused')]];
const prefKey = 'ecmp-optimizer.ui.v1';
const methods = {};
for (const method of ['snapshot', 'history', 'distribution', 'decay', 'ports', 'connections', 'timeline',
	'preview', 'apply', 'versions', 'restore', 'command', 'resolve'])
	methods[method] = rpc.declare({ object: 'luci.ecmp_optimizer', method, params: ['data'] });

async function request(method, data = {}) {
	const result = await methods[method](JSON.stringify(data));
	if (data.action === 'anchor_check' && result?.error) {
		const messages = {
			busy: tr('自检进行中', 'Check in progress'),
			cooldown: tr('请等自检冷却结束', 'Wait until the check cooldown ends'),
			protected: tr('资源保护已暂停自检', 'Checks paused by resource protection'),
			no_eligible_port: tr('暂无可用自检端口', 'No eligible port for the check'),
			invalid_request: tr('请核对回显和自检端点', 'Check the echo and test endpoints'),
			target_unavailable: tr('目标暂不可用', 'Target unavailable')
		};
		throw Object.assign(new Error(messages[result.error] || tr('自检提交失败', 'Could not submit the check')), { code: result.error });
	}
	if (!result || result.error)
		throw Object.assign(new Error(result?.message || tr('数据读取失败，请稍后重试', 'Read failed')), { field: result?.field, code: result?.error });
	if (method === 'snapshot') {
		if (!Number.isFinite(result.now)) throw new Error(tr('无法获取当前运行状态，请稍后刷新重试', 'No snapshot'));
		if (!result.config?.main || !Array.isArray(result.config.targets)) {
			result.compatible = false;
			result.config_error = result.config_error || tr('配置读取失败', 'Configuration unavailable');
			const live = Object.entries(result.status?.targets || {});
			result.config = { main: { enabled: result.status?.state === 'running' },
				targets: live.map(([name, t]) => ({ name, address: t.target, port: t.port, wan: t.wan,
					device: t.device, enabled: true, mode: t.mode, strategy: t.strategy })) };
		}
	}
	return result;
}

function preferences() {
	let p = {};
	try { p = JSON.parse(localStorage.getItem(prefKey)) || {}; } catch (_) {}
	const columns = Array.isArray(p.columns) ? [...new Set(p.columns)].filter(i =>
		Number.isInteger(i) && i >= 0 && i < targets.columns.length) : [];
	return {
		dark: p.dark ?? matchMedia('(prefers-color-scheme: dark)').matches,
		tick: intervals.some(([n]) => n === p.tick) ? p.tick : 5,
		group: p.group !== false, cards: !!p.cards, compact: !!p.compact,
		columns: columns[0] === 0 ? columns : targets.columns.map((_, i) => i),
		plots: [0, 1].map(i => Number.isInteger(p.plots?.[i]) && charts.titles[p.plots[i]] ? p.plots[i] : i),
		collapsed: [0, 1].map(i => !!p.collapsed?.[i]),
		measure: stats.quantiles.includes(p.measure) ? p.measure : 'Mean',
		businessEqual: !!p.businessEqual, probeEqual: p.probeEqual !== false,
		expert: !!p.expert
	};
}

function shellStatus(snapshot) {
	const status = snapshot.status;
	if (!snapshot.config?.main?.enabled) return flag(tr('已停止', 'Stopped'), 'off');
	if (status?.state !== 'running') return flag(tr('离线', 'Offline'), 'bad');
	if (status.guard) return flag(tr('保护暂停', 'Paused'), 'caution');
	if (status.system?.Reduced) return flag(tr('保护降速', 'Throttled'), 'caution');
	return flag(tr('运行中', 'Running'));
}

function formula() {
	modal(tr('统计口径', 'Metrics'), [
		h('div', 'panel pad', pairs([
			[tr('相对收益', 'Relative gain'), tr('（随机 RTT − 优选 RTT）÷ 随机 RTT', '(Random RTT − Selected RTT) ÷ Random RTT')],
			[widgets.guideButton('business', tr('业务收益', 'Traffic gain')), tr('业务优选握手与同期随机对照', 'Live handshakes vs concurrent random probes')],
			[widgets.guideButton('probe', tr('探测收益', 'Probe gain')), tr('同端口独立复测与同期随机对照', 'Same-port retests vs concurrent random probes')],
			[tr('优选 RTT', 'Live RTT'), tr('业务优选握手延迟（ms）', 'Live selected handshake RTT (ms)')],
			[widgets.guideButton('hit', tr('命中率', 'Hit rate')), tr('优选分配 ÷（优选分配 + 库存不足回退 + 未激活回退）', 'Issued ÷ (issued + empty + inactive)')],
			[widgets.guideButton('p95', 'P95'), tr('有效 RTT 的第 95 百分位', '95th percentile of valid RTTs')],
			[tr('优选分配', 'Issued'), tr('分配总数扣除受控验证', 'Assignments excluding pilot traffic')],
			[tr('跳空命中', 'Recovered after a gap'), tr('跳过空位后成功分配的连接数', 'Connections assigned after skipping gaps')],
			[tr('连续可用', 'Ready before first gap'), tr('首个空位前可发的端口数', 'Ready ports before the next gap')],
			[tr('分组', 'Group by'), tr('按目标、出口及地址分时配对', 'Target, WAN and addresses in the same time window')],
			[tr('统计范围', 'Scope'), tr('连接和库存显示当前实时状态，今日数据按设备本地自然日统计。', 'Current pool and connections. Day starts at router midnight.')],
			[tr('样本缺失', 'Missing'), tr('无有效样本或无法合并时留空', 'Unavailable or incompatible samples are blank')]
		])),
		notice(tr('业务收益为同期对照估计。普通回退不作随机对照。', 'Traffic gain uses a concurrent control. Fallbacks are excluded.'), 'info')
	]);
}

// Loaded by LuCI. The classic branch must remain independent from the Vue bundle.
const modeKey = 'ecmp-optimizer.mode'
function mode() {
	const forced = new URL(location.href).searchParams.get('ecmp_ui')
	if (forced === 'classic' || forced === 'next') return forced
	try { return sessionStorage.getItem(modeKey) || 'next' } catch { return 'next' }
}
function changeMode(name) {
	try { sessionStorage.setItem(modeKey, name) } catch {}
	const url = new URL(location.href)
	url.searchParams.set('ecmp_ui', name)
	location.replace(url.href)
}
function openNext(panel, setup = false) {
	const manager = panel.manager
	if (manager.busy) return widgets.toast(tr('操作进行中，请稍候', 'Operation in progress'))
	let saved
	try { saved = JSON.parse(sessionStorage.getItem('ecmp-optimizer.draft.v1')) } catch {}
	const edited = panel.root.querySelector('dialog[data-editor][open]')
	const unsaved = (manager.dirty || manager.conflict) && JSON.stringify(manager.draft) !== JSON.stringify(saved?.config)
	if ((edited || unsaved) && !window.confirm(tr('当前有未保存的更改，确认放弃吗？', 'Discard unsaved input?'))) return
	if (setup) {
		try { sessionStorage.setItem('ecmp-optimizer.setup.v1', JSON.stringify({ revision: panel.snapshot.revision, open: true })) } catch {}
	}
	panel.stop()
	changeMode('next')
}

function setupButton(panel) {
	if (panel.can() && !panel.manager.dirty && !panel.failure)
		return button(tr('新版向导', 'New UI setup'), () => openNext(panel, true), 'ghost')
}

function asset(tag, attrs) {
	return new Promise((resolve, reject) => {
		const node = h(tag, attrs)
		node.onload = resolve
		node.onerror = reject
		document.head.append(node)
	})
}
if (mode() !== 'classic') return view.extend({
	load() {
		const styles = asset('link', { rel: 'stylesheet', href: L.resource('ecmp/next-936cc780b9977a90.css') })
		const script = asset('script', { src: L.resource('ecmp/next-caf770ba18379b5e.js') })
		this.assets = Promise.all([styles, script]).then(() => true, () => false)
		return request('snapshot').catch(() => null)
	},
	render(initial) {
		const host = h('div', { id: 'ecmp-next' })
		const classic = () => {
			this.panel?.close()
			changeMode('classic')
		}
		const fallback = (text, allow) => host.replaceChildren(h('div', { role: 'status' }, text, ' ',
			button(tr('经典版', 'Classic'), () => { if (!allow || allow()) classic() }, 'cbi-button cbi-button-action')))
		const failed = (err, allow) => {
			console.error('ECMP', err)
			this.panel?.close()
			fallback(tr('新版界面暂无法加载，请刷新页面或切换至经典版。', 'New UI unavailable'), allow)
		}
		fallback(tr('加载中', 'Loading'))
		this.assets.then(ok => {
			if (!ok || !window.ECMPNext?.mount) return failed(new Error('Missing assets'))
			const bridge = { stats, widgets, request, canWrite: () => L.hasViewPermission(), switchUI: classic, failed }
			this.panel = window.ECMPNext.mount(host, bridge, initial)
		}).catch(failed)
		return host
	},
	handleSave() { return this.panel?.saveDraft() },
	handleSaveApply() { return this.panel?.applyDraft() },
	handleReset() { return this.panel?.resetDraft() },
	addFooter() { return null }
})


class Panel {
	constructor(view, initial) {
		this.view = view;
		this.prefs = preferences();
		this.mobile = matchMedia('(max-width: 700px)');
		this.page = this.analytic = this.monitor = this.settings = 0;
		this.period = 2;
		this.line = this.target = '';
		this.query = this.filter = '';
		this.sort = -1;
		this.dir = 1;
		this.folds = new Set();
		this.selection = new Set();
		this.legends = new Map();
		this.cache = new Map();
		this.pending = new Map();
		this.snapshot = initial;
		this.last = performance.now();
		this.next = this.last + this.prefs.tick * 1000;
		this.refreshing = null;
		this.manager = management.create(this);
		this.title = h('div', 'ep-title head');
		this.nav = h('nav', { class: 'nav wrap', 'aria-label': tr('优选功能', 'Port selection') });
		this.notes = h('div', 'stack notes');
		this.content = h('div', 'stack');
		this.footer = h('footer', 'wrap');
		this.root = h('div', { id: 'ecmp-panel' }, this.title, h('div', 'navline', this.nav),
			h('main', 'wrap', this.notes, this.content), this.footer);
		this.draw();
	}

	start() {
		this.visibility = () => {
			if (document.hidden) return;
			this.tick();
			this.drawData();
		};
		this.layout = () => this.draw();
		this.unload = () => this.stop();
		document.addEventListener('visibilitychange', this.visibility);
		this.mobile.addEventListener('change', this.layout);
		window.addEventListener('pagehide', this.unload);
		this.timer = setInterval(() => this.tick(), 1000);
	}

	stop() {
		this.stopped = true;
		clearInterval(this.timer);
		document.removeEventListener('visibilitychange', this.visibility);
		this.mobile.removeEventListener('change', this.layout);
		window.removeEventListener('pagehide', this.unload);
		widgets.dispose(this.root);
		this.cache.clear();
	}

	get stale() {
		const s = this.snapshot;
		const age = s.status?.state === 'running' && s.status.updated ? s.now - s.status.updated : 0;
		return !s.now || age * 1000 + performance.now() - this.last > 10000;
	}

	get compatible() {
		return this.snapshot.api === 1 && this.snapshot.compatible === true;
	}

	can(feature = 'manage') {
		const s = this.snapshot;
		return this.compatible && !!s.features?.manage && !!s.features[feature] &&
			!!L.hasViewPermission() && !this.stale && !s.pending && !this.manager?.busy && !this.manager?.conflict;
	}

	async call(method, data) {
		return request(method, data);
	}

	tick() {
		if (!this.root.isConnected) return this.stop();
		if (document.hidden) return;
		if (this.stale !== this.wasStale) {
			this.chrome();
			this.drawData(this.page === 4);
		}
		const now = performance.now(), interval = this.prefs.tick * 1000;
		if (interval && !this.refreshing && !this.manager.busy && now >= this.next) {
			this.next += (Math.floor((now - this.next) / interval) + 1) * interval;
			this.refresh();
		}
	}

	async refresh(force = false) {
		if (document.hidden || this.stopped || this.refreshing) return this.refreshing;
		const writable = this.can();
		const revision = this.snapshot.revision;
		if (force) this.next = performance.now() + this.prefs.tick * 1000;
		this.refreshing = request('snapshot');
		try {
			const s = await this.refreshing;
			const old = this.snapshot;
			if (s.probe_rate == null) s.probe_rate = s.status?.probe_rate;
			if (s.probe_rate == null && s.status?.started === old.status?.started &&
				s.status?.updated > old.status?.updated && s.status.probe_starts >= old.status.probe_starts)
				s.probe_rate = (s.status.probe_starts - old.status.probe_starts) / (s.status.updated - old.status.updated);
			if (force || old.revision !== s.revision || !old.now) this.cache.clear();
			this.snapshot = s;
			this.manager.sync();
			this.last = performance.now();
			this.failure = null;
		} catch (e) {
			this.failure = e.message;
		} finally {
			this.refreshing = null;
			if (!this.stopped && !document.hidden) {
				this.chrome();
				this.drawData(this.page === 4 && (force || this.can() !== writable || revision !== this.snapshot.revision));
			}
		}
	}

	async afterWrite() {
		await this.refreshing?.catch(() => {});
		this.cache.clear();
		this.next = 0;
		await this.refresh(true);
	}

	portIdentity(method, target) {
		if (!['ports', 'connections', 'timeline'].includes(method)) return null;
		const live = this.snapshot.status?.targets?.[target];
		return [live?.wan, live?.device, live?.address, live?.target, live?.port, this.snapshot.status?.started];
	}

	async readRows(method, args) {
		const key = JSON.stringify([method, args, this.snapshot.revision, this.portIdentity(method, args.target)]);
		if (this.pending.has(key)) return this.pending.get(key);
		const task = (async () => {
			const rows = [];
			let { to, offset = 0 } = args;
			do {
				if (document.hidden || this.stopped) throw new Error(tr('读取已暂停', 'Paused'));
				const page = await request(method, { ...args, to, offset });
				if (!Array.isArray(page.rows)) throw new Error(tr('返回数据异常，请检查核心与面板版本是否一致。', 'Incompatible data'));
				rows.push(...page.rows);
				if (page.next == null && !page.cursor) break;
				const next = page.cursor || { to, offset: page.next };
				if (!Number.isSafeInteger(next.offset) || next.offset < 0 ||
					page.cursor && (!Number.isSafeInteger(next.to) || next.to <= args.from || next.to > to) ||
					next.to === to && next.offset <= offset)
					throw new Error(tr('数据加载异常，请刷新后重试。', 'Invalid pagination'));
				to = next.to;
				offset = next.offset;
			} while (true);
			return rows;
		})();
		this.pending.set(key, task);
		try { return await task; } finally { this.pending.delete(key); }
	}

	// Keep the last valid result while refreshing only the visible selection.
	data(kind, filters = {}, period = this.period) {
		if (kind === 'target' && this.prefs.measure !== 'Mean' && this.snapshot.features?.distribution &&
			(this.page === 0 && this.prefs.plots.includes(3) || this.detail?.open && this.detail.chartTab))
			filters = { ...filters, bins: true };
		const key = JSON.stringify([kind, filters, period, this.portIdentity(kind, filters.target)]);
		const query = stats.range(this.snapshot.now, period);
		if (kind === 'resource' && period === 0) query.step = 60;
		if (period === 2 && this.snapshot.now - this.snapshot.status?.started < 21600) {
			if (kind === 'target') query.step = 900;
			if (kind === 'resource') query.step = 300;
		}
		const historical = ['target', 'resource', 'event', 'daily'].includes(kind);
		const args = kind === 'ports' || kind === 'connections' ? filters : { ...query, ...filters };
		if (historical) args.kind = kind;
		const ttl = { event: 30000, ports: 15000, connections: 4000, timeline: 30000, resource: 60000 }[kind] || 180000;
		let entry = this.cache.get(key);
		if (!entry) {
			entry = { rows: [], query, due: 0 };
			if (this.cache.size >= 12) this.cache.delete(this.cache.keys().next().value);
			this.cache.set(key, entry);
		}
		if (!entry.loading && performance.now() >= entry.due && !this.stopped && !document.hidden &&
			this.snapshot.now && !this.stale) {
			entry.loading = true;
			this.readRows(historical ? 'history' : kind, args).then(rows => {
				entry.rows = rows;
				entry.query = { ...query, dayStart: this.snapshot.day_start };
				entry.error = null;
			}).catch(e => { entry.error = e.message; }).finally(() => {
				entry.due = performance.now() + (document.hidden ? 0 : entry.error ? 30000 : ttl);
				entry.loading = false;
				if (this.cache.get(key) === entry && !this.stopped && !document.hidden) this.drawData();
			});
		}
		return entry;
	}

	preference(key, value, redraw = true) {
		this.prefs[key] = value;
		try { localStorage.setItem(prefKey, JSON.stringify(this.prefs)); } catch (_) {}
		if (key === 'tick') this.next = performance.now() + value * 1000;
		if (redraw) this.draw();
	}

	route(page, tab = 0) {
		this.page = page;
		if (page === 1) this.analytic = tab;
		if (page === 3) this.monitor = tab;
		if (page !== 1) this.period = Math.min(3, this.period);
		this.target = this.filter = this.query = '';
		this.selection.clear();
		this.draw();
	}

	chooseLine() {
		return select(tr('出口线路', 'WAN'), [['', tr('全部线路', 'All WANs')], ...widgets.lineOptions(this.snapshot)], this.line, v => {
			this.line = v;
			this.target = '';
			this.selection.clear();
			this.draw();
		});
	}

	measure() {
		return [select(tr('统计值', 'Statistic'), stats.quantiles.map((k, i) => [k, [tr('均值', 'Mean'), tr('中位数', 'Median'), 'P95'][i]]),
			this.prefs.measure, v => this.preference('measure', v)), action('info', tr('统计口径', 'Metrics'), formula)];
	}

	timePick(long = false) {
		return toggle(stats.periods.slice(0, long ? 5 : 4), this.period, i => {
			this.period = i;
			this.drawData(true);
		});
	}

	exportButton() {
		return button(tr('导出', 'Export'), () => reports.exportDialog(this), '', 'download');
	}

	openTarget(target) {
		targets.detail(this, target);
	}

	chart(spec, opts = {}) {
		const id = (opts.slot ?? '') + ':' + spec.title;
		if (!this.legends.has(id)) this.legends.set(id, new Set());
		return charts.chart(spec, { ...opts, hidden: this.legends.get(id) });
	}

	stations(manage = false) {
		const config = manage ? this.manager.draft : this.snapshot.config;
		const configured = (config?.targets || []).filter(t => (!this.line || t.wan === this.line) &&
			(this.page !== 1 || !this.target || t.name === this.target));
		const distribution = !manage && this.page === 0 && this.prefs.measure !== 'Mean' &&
			this.snapshot.features?.distribution ? this.data('distribution').rows : [];
		return stats.targets(this.snapshot, configured, manage ? [] : this.data('target').rows, this.prefs, distribution);
	}

	history(stations) {
		return stats.timeline(stations.flatMap(s => s.history), this.data('target').query, this.prefs);
	}

	lines(stations) {
		return Array.from(stats.groupBy(stations, s => s.t.wan), ([wan, group]) =>
			({ label: widgets.line(this.snapshot, wan), ...stats.total(group, this.prefs) }));
	}

	resources() {
		const source = this.data('resource');
		return stats.timeline(source.rows, source.query, this.prefs, true);
	}

	chrome() {
		const s = this.snapshot, status = s.status || {}, sys = status.system || {};
		this.wasStale = this.stale;
		this.root.classList.toggle('dark', this.prefs.dark);
		this.root.classList.toggle('compact', this.prefs.compact);
		patch(this.title, h('h1', null, 'ECMPilot', !this.stale && s.running_version && h('small', 'meta', ' ' + s.running_version)),
			h('div', 'tools', h('span', this.stale ? 'warn meta' : 'meta',
				this.stale ? tr('数据已过期', 'Stale snapshot') : stamp(status.updated || s.now, true)),
			widgets.guideButton(widgets.pageGuide(this.page, this.page === 3 ? this.monitor : this.settings), tr('帮助', 'Help')),
			button(tr('新版', 'New UI'), () => openNext(this), 'ghost'),
			select(tr('刷新间隔', 'Refresh interval'), intervals, this.prefs.tick, v => this.preference('tick', +v)),
			action('refresh', tr('刷新', 'Refresh'), () => this.refresh(true)),
			action(this.prefs.dark ? 'sun' : 'moon', tr('切换主题', 'Theme'), () => this.preference('dark', !this.prefs.dark))));
		patch(this.nav, pages.map((title, i) => button(title, () => this.route(i),
			i === this.page ? 'active' : '', glyphs[i], { 'aria-current': i === this.page ? 'page' : null })));
		const warnings = [];
		const addWarning = (message, tone = '', topic = 'install') => {
			warnings.push(notice([message, ' ', widgets.guideButton(topic, tr('排查', 'Diagnose'))], tone));
		};
		if (!s.now || this.failure)
			addWarning(s.now ? tr('刷新失败，当前显示上次获取的数据，请稍后重试。', 'Refresh failed. Showing the last snapshot.') : tr('无法连接服务，请检查运行状态后刷新。', 'Dashboard unavailable'), 'err', 'logs');
		if (s.config_error) addWarning(s.config_error, 'err');
		if (s.now && this.stale) addWarning(tr('运行状态已过期，暂不可修改配置。', 'Stale snapshot · Changes paused'), '', 'logs');
		if (s.now && (!this.compatible || !s.features?.manage))
			addWarning(tr('核心版本 ', 'Core ') + (s.core || '—') + tr(' 与面板不兼容，当前仅可查看。', ' · Read only for this version'), 'info');
		else if (s.now && !L.hasViewPermission()) addWarning(tr('当前账号仅可查看', 'View-only account'), 'info');
		if (s.pending) addWarning(tr('检测到其他未提交的配置，请先处理后再修改。', 'Pending changes · Editing paused'));
		if (status.guard) addWarning(tr('资源保护已暂停优选端口分配：', 'Assignments paused · ') + widgets.reason(status.guard), '', 'monitoring');
		else if (sys.Reduced) addWarning(tr('资源保护已降速，当前并发上限为 ', 'Reduced rate · Concurrency limit ') + fmt(status.probe_limit), '', 'monitoring');
		if (this.manager.conflict) addWarning(tr('配置已在其他位置更新，请核对草稿后再应用。', 'Configuration changed · Review draft'), '', 'manage');
		if ((this.page === 0 || this.page === 2) && s.now && !s.config_error &&
			!s.config.targets.length && !this.manager.draft.targets.length)
			warnings.push(notice(h('div', 'head', tr('尚未添加目标', 'No targets yet'),
				setupButton(this), widgets.guideButton('first', tr('首次配置', 'First target'))), 'info'));
		patch(this.notes, warnings, this.manager.dnsNotice(), this.manager.banner());
		patch(this.footer,
			h('span', null, tr('服务 CPU ', 'Service CPU '), pct(sys.ServiceCPU)),
			h('span', null, tr('内存 ', 'Memory '), size(sys.ServiceRSSKiB * 1024)),
			h('span', null, tr('探测 ', 'Probes '), fmt(s.probe_rate ?? status.probe_rate, 2, tr(' 次/秒', '/s'))),
			h('span', null, tr('进行中 ', 'In flight '), fmt(status.inflight), ' / ', fmt(status.probe_limit)),
			h('span', 'right', tr('更新于 ', 'Updated '), stamp(status.updated || s.now, true)));
	}

	cards(stations, history) {
		const s = stats.total(stations, this.prefs);
		const sample = pair => pair.n
			? [diff(pair.delta), ' · ', pair.n === 1 ? h('span', 'warn', tr('仅 1 次', '1 sample only')) : fmt(pair.n) + tr(' 次', ' samples')]
			: tr('样本不足', 'Too few samples');
		const today = this.snapshot.today_partial
			? tr('截至 ', 'Through ') + stamp(this.snapshot.today_through, true).slice(0, 5) : tr('正式业务连接', 'Live connections');
		const sort = (index, direction) => {
			this.sort = index;
			this.dir = direction;
			this.preference('group', false);
			this.content.querySelector('.target-list')?.scrollIntoView({ block: 'start' });
		};
		const cards = [
			['target', tr('优选目标', 'Live targets'), [fmt(s.active), h('small', null, ' / ', fmt(s.count))],
				tr('覆盖 ', 'WANs · ') + s.wanCount + tr(' 条线路', ''), 'b', () => this.route(2), p => p.count],
			['up', tr('业务收益', 'Traffic gain'), gain(s.business.pct), sample(s.business), 'c', () => this.route(1), p => p.business.pct],
			['pulse', tr('探测收益', 'Probe gain'), gain(s.probe.pct), sample(s.probe), 'c', () => this.route(1, 1), p => p.probe.pct],
			['check', tr('优选命中率', 'Hit rate'), pct(s.hit), tr('回退 ', 'Fallbacks · ') + fmt(s.fallback) + tr(' 次', ''), 'b', formula, p => p.hit],
			['connect', tr('当前连接', 'Connections'), fmt(s.connections), [tr('近 1 分钟新建', 'New in 1 min'), h('span', 'count', fmt(s.new60s))], 'v',
				() => sort(10, -1), p => p.connections],
			['box', tr('可用库存', 'Available ports'), [fmt(s.available), h('small', null, ' / ', fmt(s.stock))],
				tr('无可用端口：', 'Empty · ') + s.emptyStations + tr(' 个目标', ' targets'), 'b', () => sort(9, 1), p => p.available],
			['layers', tr('今日优选', 'Issued today'), fmt(s.today), today, 'v', () => this.route(1, 4), p => p.issued],
			['arrow', tr('探测流量', 'Probe traffic'), size(s.todayFlow), tr('今日计量覆盖 ', 'Metered today · ') + pct(s.todayCoverage, 1),
				'b', () => this.route(3, 1), p => p.flow]
		];
		const metrics = [s.active, s.business.pct, s.probe.pct, s.hit, s.connections, s.available, s.today, s.todayFlow];
		return h('div', 'grid4', cards.map(([glyph, name, value, desc, color, click, get], i) => {
			const label = h('span', null, widgets.icon(glyph));
			label.style.color = 'var(--' + color + ')';
			return button([h('span', 'label', label, name), h('span', 'num', value),
				h('span', 'desc', desc), metrics[i] != null && charts.spark(history.map(get), label.style.color)],
			click, 'kpi', '', { 'data-key': name });
		}));
	}

	overview() {
		const data = this.data('target');
		const stations = this.stations();
		const history = this.history(stations), lines = this.lines(stations);
		const rows = stations.flatMap(s => s.history);
		const earliest = Math.min(...rows.map(r => r.At));
		const latest = Math.min(this.snapshot.today_through || this.snapshot.now,
			Math.max(...rows.map(r => r.End || r.At)));
		const time = unix => stamp(unix, this.period < 2).slice(0, -3);
		const span = rows.length ? tr('统计 ', 'Range ') + time(earliest) + tr(' 至 ', ' – ') + time(latest) : data.loading ? tr('读取历史中', 'Loading history') : tr('暂无历史', 'No history');
		const plots = this.prefs.plots.map((index, slot) => {
			const heading = select(tr('图表类型 ', 'Chart type ') + (slot + 1), charts.titles.map((s, i) => [i, s]), index, v => {
				this.prefs.plots[slot] = +v;
				this.preference('plots', this.prefs.plots);
			}, { class: 'title' });
			const folded = this.prefs.collapsed[slot];
			const fold = () => {
				this.prefs.collapsed[slot] = !folded;
				this.preference('collapsed', this.prefs.collapsed);
			};
			const spec = charts.trend(index, history, lines, index === 7 && !folded ? this.resources() : []);
			if (index === 2) spec.xTitle = tr('线路', 'WAN');
			return this.chart(spec, { heading, fold, folded, slot });
		});
		return [
			h('div', 'head', h('div', 'tools', shellStatus(this.snapshot), this.chooseLine(), this.measure(), h('small', null, span)),
				h('div', 'tools mobileFull', this.timePick(), this.exportButton())),
			data.error && notice(tr('历史数据读取失败：', 'History unavailable: ') + data.error, 'err'),
			this.cards(stations, history),
			h('div', 'grid2 chartGrid', plots),
			targets.list(this, stations, false)
		];
	}

	drawData(force = false) {
		if (!this.snapshot.now) return;
		if (this.detail?.open) this.detail.update(force);
		if (!force && (this.page === 4 && [0, 2].includes(this.settings) || this.root.querySelector('dialog[open]') ||
			this.content.querySelector('input:focus,select:focus,textarea:focus,.plot:focus,.tip:not([hidden])'))) return;
		if (this.snapshot.config_error && (this.page === 2 || this.page === 4))
			return patch(this.content, h('div', 'empty', tr('配置暂不可用', 'Configuration unavailable')));
		const node = [
			() => this.overview(), () => reports.analytics(this),
			() => [this.manager.tools(), targets.list(this, this.stations(true), true)],
			() => reports.monitor(this), () => this.manager.settings()
		][this.page]();
		patch(this.content, node);
	}

	draw() {
		this.chrome();
		this.drawData(true);
	}
}

return view.extend({
	load() {
		if (!document.getElementById('ecmp-styles'))
			document.head.append(h('link', { id: 'ecmp-styles', rel: 'stylesheet', href: L.resource('ecmp/panel.css') }));
		return request('snapshot').catch(() => ({}));
	},

	render(initial) {
		this.panel = new Panel(this, initial);
		this.panel.start();
		return this.panel.root;
	},

	handleSave() { return this.panel.manager.save(); },
	handleSaveApply() { return this.panel.manager.review(); },
	handleReset() { return this.panel.manager.reset(); },

	// Only the scoped draft participates in this view's native save actions.
	addFooter() { return null; }
});
