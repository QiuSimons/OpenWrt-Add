'use strict';
'require baseclass';
'require ecmp.ui as widgets';
'require ecmp.anchor as anchor';
'require ecmp.editing as editing';
'require ecmp.reports as reports';

const { tr } = widgets;
const { h, button, toggle, tabs, pairs, table, fmt, stamp, title, modal, notice, toast, patch } = widgets;
const settingsNames = [tr('基础设置', 'General'), tr('探测策略', 'Probes'), tr('端口管理', 'Ports'), tr('资源保护', 'Protection'), tr('数据存储', 'Storage'), tr('维护管理', 'Maintenance')];
const modeNames = { live: tr('优选', 'Enabled'), observe: tr('观察', 'Observe'), off: tr('停用', 'Disabled'), delete: tr('删除', 'Delete') };
const commandNames = {
	updates_on: tr('自动更新', 'Enable auto-update'), updates_off: tr('关闭更新', 'Disable auto-update'),
	anchor_check: tr('映射自检', 'Check mapping'), recheck: tr('复测', 'Retest'), relearn: tr('重新学习', 'Relearn'), restart: tr('重启', 'Restart'), clear: tr('清空历史', 'Clear history') };
const draftKey = 'ecmp-optimizer.draft.v1';
const labels = { ...anchor.labels, high_performance: tr('高性能模式', 'High performance'), main: tr('全局设置', 'Settings'), name: tr('标识', 'ID'), label: tr('名称', 'Name'), enabled: tr('启用', 'Enabled'), mode: tr('运行方式', 'Mode'), domain: tr('域名', 'Domain'),
	address: tr('目标地址', 'Endpoint'), port: tr('端口', 'port'), wan: tr('线路', 'WAN'), device: tr('设备', 'Device'), strategy: tr('筛选策略', 'Method'), stock: tr('库存下限', 'Pool floor'),
	dns: tr('地址策略', 'DNS policy'), dns_interval: tr('检查间隔', 'Interval'), region: tr('地区', 'Region'), tags: tr('标签', 'Tags'), note: tr('备注', 'Notes'),
	exclude_ports: tr('普通端口排除', 'Excluded ports'), exclude_preferred_ports: tr('优选端口排除', 'Excluded ports'), add: tr('新增', 'Add'), delete: tr('删除', 'Delete') };
const options = { live: tr('优选', 'Live'), observe: tr('观察', 'Observe'), pilot: tr('受控验证', 'Pilot'), fixed: tr('固定 IP', 'Fixed IP'), notify: tr('变更提醒', 'Notify'),
	auto: tr('自动', 'Auto'), percentile: tr('百分位', 'Top 20%') };

function display(value, name) {
	if (value == null || value === '') return '—';
	if (typeof value === 'boolean') return value ? tr('是', 'Yes') : tr('否', 'No');
	if (Array.isArray(value)) return value.join('、') || '—';
	if (typeof value === 'object') return pairs(Object.entries(value)
		.filter(([, v]) => v !== '' && v != null).map(([k, v]) => [labels[k] || k, display(v, k)]));
	if (name === 'stock' && !value) return tr('继承', 'Inherit');
	if (name === 'dns' && value === 'auto') return tr('自动更新', 'Auto-update');
	if (name === 'anchor_mode') return anchor.modes[value] || value;
	return ['mode', 'dns', 'strategy'].includes(name) ? options[value] || value : String(value);
}

function changeRows(changes) {
	return h('div', 'panel pad', changes.map(change => {
		const { target, field, before, after } = change;
		return h('div', 'line stack',
			h('strong', null, target === 'main' ? labels.main : target, ' · ', labels[field] || field),
			field === 'add' ? display(after, field) : field === 'delete' ? display(before, field)
				: pairs([[tr('原值', 'Before'), display(before, field)], [tr('新值', 'After'), display(after, field)]]));
	}));
}

function confirm(title, message, submit, act, danger = false) {
	const dialog = modal(title, message);
	dialog.dataset.editor = 'confirm';
	if (title === tr('变更预览', 'Review changes'))
		dialog.inside.append(widgets.guideButton('manage', tr('帮助', 'Help')));
	const ok = button(submit, async () => {
		ok.disabled = true;
		try { await act(dialog); } finally { ok.disabled = false; }
	}, danger ? 'danger' : 'primary');
	dialog.actions.append(button(tr('取消', 'Cancel'), () => dialog.close()), ok);
	return dialog;
}

function clone(value) {
	return JSON.parse(JSON.stringify(value));
}

class Manager {
	constructor(app) {
		this.app = app;
		this.busy = false;
		this.sync(true);
	}

	sync(initial = false) {
		const { snapshot, root } = this.app;
		const base = snapshot.config || { main: {}, targets: [] };
		// UCI may include uncommitted values without changing the file revision.
		// Keep an existing clean base. A first read under that lock is provisional.
		if (!initial && (snapshot.pending || snapshot.config_error)) return;
		if (this.pendingBase) initial = true;
		this.pendingBase = !!snapshot.pending;
		if (!initial && snapshot.revision === this.revision) return;
		if (!initial && (this.dirty || root?.querySelector('dialog[data-editor][open]'))) {
			this.conflict = true;
			return;
		}
		this.load(base);
		if (initial && snapshot.revision && snapshot.features?.manage && L.hasViewPermission()) {
			let draft;
			try { draft = JSON.parse(sessionStorage.getItem(draftKey)); } catch (_) {}
			if (draft?.config?.main && Array.isArray(draft.config.targets)) {
				this.draft = draft.config;
				this.conflict = draft.revision !== this.revision;
			}
		}
	}

	load(config) {
		this.base = JSON.stringify(config);
		this.draft = clone(config);
		this.revision = this.app.snapshot.revision;
		this.conflict = false;
		this.app.selection.clear();
	}

	get dirty() {
		return this.base !== JSON.stringify(this.draft);
	}

	lookup(t) {
		return t && this.draft.targets.find(row => row === t || t.name && row.name === t.name);
	}

	guard(feature = 'manage') {
		if (this.conflict || this.revision !== this.app.snapshot.revision) {
			toast(tr('配置已变更，请核对草稿', 'Configuration changed. Review draft.'));
			return false;
		}
		if (!this.app.can(feature)) {
			toast(tr('当前仅可查看', 'Read only'));
			return false;
		}
		return true;
	}

	edit(t) { editing.edit(this, t); }

	tools() {
		const app = this.app;
		return h('div', 'head', h('div', 'tools', app.chooseLine(),
			button(tr('地址检查', 'DNS checks'), () => editing.addresses(this), '', 'refresh')),
		h('div', 'tools', app.exportButton(),
			button(tr('批量导入', 'Import'), () => editing.importTargets(this), '', '', { disabled: !app.can() }),
			button(tr('新增', 'Add'), () => this.edit(), 'primary', 'plus', { disabled: !app.can() })));
	}

	banner() {
		if (!this.dirty && !this.conflict) return null;
		if (this.app.page === 4 && (this.app.settings === 0 || this.app.settings === 2)) return null;
		return notice(h('div', 'head', tr('有待应用的更改', 'Pending changes'), this.actions()), 'info');
	}

	dnsNotice() {
		const { snapshot } = this.app;
		if (!snapshot.features?.dns) return null;
		const names = new Set(snapshot.config.targets.filter(t => t.domain && t.dns !== 'fixed' &&
			['changed', 'multiple', 'failed', 'invalid', 'conflict'].includes(snapshot.dns?.[t.name]?.issue))
			.map(t => t.name));
		return names.size ? notice(h('div', 'head', names.size + tr(' 个目标地址待核对', ' addresses to review'),
			widgets.guideButton('dns', tr('排查', 'Diagnose')), button(tr('查看', 'View'), () => editing.addresses(this, names)))) : null;
	}

	actions() {
		const writable = this.app.can() && !this.conflict;
		const view = this.app.view;
		return h('div', 'tools',
			button(tr('重置', 'Reset'), () => view.handleReset(), '', '', { disabled: !this.dirty && !this.conflict }),
			button(tr('保存', 'Save'), () => view.handleSave(), '', '', { disabled: !writable }),
			button(tr('保存并应用', 'Save & apply'), () => view.handleSaveApply(), 'primary', '', { disabled: !writable }));
	}

	settings() {
		const app = this.app, s = app.snapshot;
		const index = app.settings, expert = app.prefs.expert;
		const main = this.draft.main;
		const { controls, summary, field, errors } = editing.form(true);
		this.formErrors = errors;
		const locked = { disabled: !app.can() || this.conflict };
		const policy = s.policy || {};
		const status = s.status || {};
		const sections = [
			[[tr('转发范围', 'Scope'), tr('本机及下游', 'Local and forwarded')], [tr('线路匹配', 'WAN match'), tr('实际出口设备', 'Actual egress device')], [tr('默认端口', 'Default port'), 'TCP 443'], [tr('低收益目标', 'Low gains'), tr('持续优选', 'Keep selecting')]],
			widgets.policy(policy.probe) || [], widgets.policy(policy.ports) || [], widgets.policy(policy.limits) || [], widgets.policy(policy.storage) || [],
			[[tr('已装核心', 'Installed core'), s.core || '—'], [tr('协议版本', 'API version'), fmt(s.api)], [tr('兼容状态', 'Compatibility'), app.compatible ? tr('兼容', 'Compatible') : tr('只读', 'Read only')],
				[tr('自动更新', 'Auto-update'), s.auto_update == null ? '—' : s.auto_update ? tr('已开启', 'On') : tr('已关闭', 'Off')]]
		];
		const body = [];
		if (index === 0) body.push(h('div', 'formgrid',
			field(tr('核心服务', 'Core service'), 'enabled', +!!main.enabled, [[1, tr('启用', 'Enabled')], [0, tr('停用', 'Disabled')]], locked),
			field(labels.high_performance, 'high_performance', +!!main.high_performance, [[0, tr('停用', 'Disabled')], [1, tr('启用', 'Enabled')]], locked),
			field(tr('默认库存下限', 'Default pool floor'), 'stock', main.stock, [32, 64, 128], locked),
			field(tr('地址检查间隔（分钟）', 'DNS interval (min)'), 'dns_interval', main.dns_interval, [15, 30, 60], { ...locked, disabled: locked.disabled || !s.features?.dns }),
			Object.entries(anchor.limits).map(([key, limit]) =>
				field(labels[key], key, main[key] ?? limit.initial, 'number', { ...locked, min: 8, max: limit.max, inputmode: 'numeric' }))));
		if (index === 1) body.push(pairs([
			[tr('探测速率', 'Probe rate'), fmt(s.probe_rate ?? status.probe_rate, 2, tr(' 次/秒', '/s'))],
			[tr('探测间隔', 'Probe interval'), fmt(status.probe_spacing_ms, 0, ' ms')], [tr('并发上限', 'Concurrency limit'), fmt(status.probe_limit)],
			...(expert ? [[tr('累计探测', 'Total probes'), fmt(status.probe_starts)], [tr('并发峰值', 'Peak concurrency'), fmt(status.peak_inflight)],
				[tr('RTT 样本上限', 'RTT window'), fmt(status.rtt_window)]] : [])
		]));
		if (index === 2) body.push(h('div', 'formgrid',
			field(tr('全局优选端口排除', 'Excluded preferred ports'), 'exclude_preferred_ports', main.exclude_preferred_ports,
				'text', { ...locked, placeholder: tr('单端口或区间，逗号分隔', 'Ports or ranges, comma-separated') }, true)));
		if (index === 3) body.push(pairs([
			[tr('保护状态', 'Protection'), status.guard ? tr('已暂停', 'Paused') : !status.system ? '—' : status.system.Reduced ? tr('降速中', 'Throttled') : tr('正常', 'Normal')],
			[tr('资源压力', 'Pressure'), widgets.reason(status.guard || status.system?.Pressure)],
			...(expert ? [[tr('核心 CPU', 'Core CPU'), fmt(status.system?.CPU, 2, '%')], [tr('辅助 CPU', 'Helper CPU'), fmt(status.system?.HelperCPU, 2, '%')],
				[tr('连接跟踪上限', 'Conntrack limit'), fmt(status.system?.Limit)]] : [])
		]));
		if (index === 4) body.push(reports.storage(s));
		if (index === 5) body.push(h('div', 'tools',
			s.auto_update != null && button(commandNames[s.auto_update ? 'updates_off' : 'updates_on'],
				() => this.command(s.auto_update ? 'updates_off' : 'updates_on'), '', '', locked),
			button(tr('历史配置', 'Saved versions'), () => this.versions(), '', '', { disabled: !app.can() }),
			button(tr('重启', 'Restart'), () => this.command('restart'), '', '', { disabled: !app.can('commands') }),
			button(tr('清空历史', 'Clear history'), () => this.command('clear'), 'neg', '', { disabled: !app.can('commands') })));
		if (index === 0 || index === 2) {
			const actions = this.actions();
			body.push(actions);
			for (const [key, control] of Object.entries(controls)) {
				control.addEventListener('input', () => {
					main[key] = key === 'enabled' || key === 'high_performance' ? !!+control.value :
						key === 'exclude_preferred_ports' ? control.value.trim() : +control.value;
					actions.querySelector('button').disabled = !this.dirty;
				});
			}
		}
		return [
			h('div', 'head', h('h2', null, tr('全局设置', 'Settings')), toggle([tr('标准', 'Standard'), tr('专家', 'Expert')], +expert,
				i => app.preference('expert', !!i))),
			tabs(settingsNames, index, i => { app.settings = i; app.draw(); }),
			h('div', 'grid2', h('section', 'panel pad stack', h('h2', null, settingsNames[index]), summary, body),
				h('section', 'panel pad', h('h2', null, [tr('匹配范围', 'Scope'), tr('采样规则', 'Sampling rules'), tr('端口边界', 'Port range'), tr('保护阈值', 'Thresholds'), tr('保留周期', 'Retention'), tr('版本管理', 'Versions')][index]),
					sections[index].length ? pairs(sections[index]) : h('div', 'empty', tr('暂无参数', 'No parameters'))))
		];
	}

	error(error) {
		const path = (error.field || '').replace(/^config\./, '').split('.');
		if (path[0] === 'targets' && this.draft.targets[+path[1]] && !this.conflict && this.app.can()) {
			const field = { device: 'wan', name: 'label' }[path[2]] || path[2];
			editing.edit(this, this.draft.targets[+path[1]], [field, error.message]);
		} else if (path[0] === 'main') {
			this.app.settings = path[1] === 'exclude_preferred_ports' ? 2 : 0;
			this.app.route(4);
			this.formErrors([[path[1], error.message]]);
		} else modal(tr('操作未完成', 'Action failed'), notice(error.message, 'err'));
	}

	save(silent = false) {
		if (!this.guard()) return false;
		for (const [key, limit] of Object.entries(anchor.limits)) {
			const message = anchor.limitError(key, this.draft.main[key] ?? limit.initial);
			if (message) {
				this.error({ field: 'main.' + key, message });
				return false;
			}
		}
		const minimum = Math.max(96, this.draft.main.stock || 0, ...this.draft.targets.map(t => t.stock || 0));
		const error = editing.validPorts(this.draft.main.exclude_preferred_ports, true, minimum);
		if (error) {
			this.error({ field: 'main.exclude_preferred_ports', message: error });
			return false;
		}
		try {
			if (this.dirty)
				sessionStorage.setItem(draftKey, JSON.stringify({ revision: this.revision, config: this.draft }));
			else sessionStorage.removeItem(draftKey);
		} catch (_) {
			toast(tr('草稿仅保留在当前页面', 'Draft kept in this page only'));
			this.app.draw();
			return true;
		}
		this.app.draw();
		if (!silent) toast(this.dirty ? tr('已保存草稿', 'Draft saved') : tr('没有新更改', 'No changes'));
		return true;
	}

	reset() {
		if (!this.dirty && !this.conflict) return;
		confirm(tr('放弃更改', 'Discard changes'), tr('将清除本页未应用的更改。', 'Clear unapplied changes on this page.'), tr('重置', 'Reset'), dialog => {
			try { sessionStorage.removeItem(draftKey); } catch (_) {}
			this.load(this.app.snapshot.config);
			dialog.close();
			this.app.draw();
		}, true);
	}

	async review() {
		if (!this.save(true)) return;
		if (!this.dirty) return toast(tr('没有新更改', 'No changes'));
		let preview;
		const revision = this.revision;
		const config = clone(this.draft);
		this.busy = true;
		try {
			preview = await this.app.call('preview', { revision, config });
		} catch (e) {
			this.busy = false;
			this.error(e);
			return;
		} finally { this.busy = false; }
		if (!this.guard() || this.app.stopped) return;
		if (!preview.token || !preview.config || !Array.isArray(preview.changes)) return toast(tr('无法加载完整的变更预览，请重新预览。', 'Incomplete preview'));
		if (JSON.stringify(config) !== JSON.stringify(this.draft)) return toast(tr('草稿已更新，请重新预览', 'Draft changed. Review again.'));
		if (!preview.changes.length) return toast(tr('没有新更改', 'No changes'));
		const risky = preview.changes.some(x => x.field === 'delete' || x.field === 'enabled' && x.after === false);
		const stop = preview.changes.some(x => x.target === 'main' && x.field === 'enabled' && !x.after);
		const body = [notice(tr('共 ', 'Total ') + preview.changes.length + tr(' 项更改 · 应用后生效', ' changes · pending'), risky ? '' : 'info'),
			stop && notice(tr('停止核心服务后仍会保留普通端口隔离。如需恢复默认转发，请停用目标并应用。', 'Stopping preserves fallback rules. Disable the target to restore normal NAT.')),
			changeRows(preview.changes)];
		confirm(tr('变更预览', 'Review changes'), body, tr('确认应用', 'Apply'), async dialog => {
			if (!this.guard() || revision !== this.revision) return;
			this.busy = true;
			try {
				const result = await this.app.call('apply', { revision, config: preview.config, token: preview.token, confirm: true });
				if (!result.ok) throw new Error(tr('应用未完成', 'Apply incomplete'));
				try { sessionStorage.removeItem(draftKey); } catch (_) {}
				this.load(preview.config);
				dialog.close();
				await this.app.afterWrite();
				toast(tr('配置已应用', 'Applied'));
			} catch (e) {
				dialog.close();
				this.busy = false;
				this.error(e);
			} finally {
				this.busy = false;
				this.app.draw();
			}
		}, risky);
	}

	bulk() {
		if (!this.guard()) return;
		const targets = Array.from(this.app.selection);
		if (!targets.length) return;
		const dialog = modal(tr('批量操作 · ', 'Bulk · ') + targets.length + tr(' 个目标', ' targets'));
		dialog.inside.append(h('div', 'grid2', Object.entries(modeNames).map(([key, label]) =>
			button(label, () => {
				dialog.close();
				this.state(key, targets);
			}, key === 'delete' ? 'neg' : ''))));
	}

	state(mode, items) {
		if (!this.guard()) return;
		const list = items.map(t => this.lookup(t)).filter(Boolean);
		if (list.length !== items.length) return toast(tr('部分目标已移出草稿', 'Some targets have left the draft'));
		const explanation = {
			live: tr('持续启用端口优选。即使延迟改善较小，也会保持启用。', 'Keep selecting even when gains are small.'), observe: tr('继续探测并维护端口池，暂不向新连接分配优选端口。', 'Keep probing and port isolation. Pause selection.'),
			off: tr('停止探测与端口优化。新连接将恢复默认网络转发。', 'Stop probing and isolation. Restore normal NAT for new connections.'), delete: tr('移除该目标，并停止对其执行端口优化。', 'Remove target and stop isolation.')
		};
		confirm(modeNames[mode] + tr('目标', ' target'), [
			h('div', 'line', list.map(title).join('、')), notice(explanation[mode] + tr('', ' ') + tr('已建立连接保持原映射。', 'Existing connections keep their mappings.'))
		], tr('加入草稿', 'Add to draft'), dialog => {
			if (!this.guard()) return;
			if (mode === 'delete') this.draft.targets = this.draft.targets.filter(t => !list.includes(t));
			else for (const t of list) {
				t.enabled = mode !== 'off';
				if (t.enabled) t.mode = mode;
			}
			this.app.selection.clear();
			dialog.close();
			this.save();
		}, mode === 'delete' || mode === 'off');
	}

	canCheck(target) {
		return this.app.can('commands') && anchor.canCheck(this.app.snapshot, target, this.lookup(target));
	}

	command(action, target) {
		const updating = action === 'updates_on' || action === 'updates_off';
		const feature = updating ? 'manage' : 'commands';
		if (!this.guard(feature)) return;
		if (target) {
			target = this.app.snapshot.config.targets.find(t => t.name === target.name);
			if (!target?.enabled) return toast(tr('该目标尚未启用', 'Target disabled'));
		}
		if (action === 'anchor_check' && !this.canCheck(target)) return;
		const description = {
			updates_on: tr('每日凌晨四点检查并安装官网正式版。更新期间服务可能重启，面板可能需要重新登录。', 'Check and install stable releases from the official site daily at 04:00. Updates may restart the service and sign you out.'),
			updates_off: tr('停止定时更新，正在安装的版本将继续完成。', 'Stop scheduled updates. An installation in progress will finish.'),
			anchor_check: tr('将通过已生效的检测端点验证端口映射，结果稍后显示。', 'Check mapping across the two applied echo endpoints. Results will appear shortly.'),
			recheck: tr('按当前探测配额提交复测。', 'Retest within the current probe budget.'), relearn: tr('清除该目标的学习结果并重新探索。', 'Clear this target and restart discovery.'),
			clear: tr('永久删除系统、业务和端口历史。', 'Permanently delete service, traffic and port history.'), restart: tr('重启优选服务，期间暂停优选。', 'Restart the service. Selection pauses temporarily.')
		};
		const name = commandNames[action];
		const data = { action, target: target?.name, confirm: true, revision: this.revision };
		const run = async dialog => {
			if (!this.guard(feature) || data.revision !== this.revision) return;
			if (action === 'anchor_check' && !this.canCheck(target)) {
				dialog.close();
				return toast(tr('当前无法自检', 'Check unavailable'));
			}
			this.busy = true;
			try {
				const result = await this.app.call('command', data);
				if (!result.ok) throw new Error(tr('操作未完成', 'Action incomplete'));
				if (action === 'anchor_check') anchor.markSubmitted(this.app.snapshot, data.target);
				dialog.close();
				await this.app.afterWrite();
				toast(tr('已提交', 'Submitted · ') + name);
			} catch (e) { this.error(e); }
			finally { this.busy = false; this.app.draw(); }
		};
		const immediate = [target && h('strong', null, title(target)), notice(description[action]),
			h('small', null, tr('立即执行，不随草稿撤销。', 'Immediate action. Resetting the draft cannot undo it.'))];
		if (updating || action === 'recheck' || action === 'anchor_check') return confirm(name, immediate, name, run);
		confirm(name, immediate, tr('继续', 'Continue'), dialog => {
			dialog.close();
			confirm(tr('确认', 'Confirm ') + name, notice(description[action], 'err'), tr('确认', 'Confirm'), run, true);
		});
	}

	async versions() {
		if (!this.guard()) return;
		const dialog = modal(tr('历史配置', 'Saved versions'), tr('正在读取', 'Loading'));
		const restore = async row => {
			if (!this.guard()) return;
			if (this.dirty) return toast(tr('请先处理已有草稿', 'Resolve the draft first'));
			try {
				const result = await this.app.call('restore', { id: row.id, revision: this.revision });
				if (!dialog.open || !this.guard()) return;
				if (!result.config?.main || !Array.isArray(result.config.targets)) throw new Error(tr('该历史版本不可用，请选择其他版本。', 'Invalid version'));
				this.draft = clone(result.config);
				this.app.selection.clear();
				dialog.close();
				await this.review();
			} catch (e) { this.error(e); }
		};
		try {
			const { rows } = await this.app.call('versions', {});
			patch(dialog.inside, table([tr('时间', 'Time'), tr('目标数', 'Targets'), tr('操作', 'Actions')], rows.slice(0, 10).map(row => [
				stamp(row.at), fmt(row.count), button(tr('恢复', 'Restore'), () => restore(row))
			]), tr('暂无历史配置', 'No saved versions')));
		} catch (e) { patch(dialog.inside, notice(e.message, 'err')); }
	}
}

return baseclass.extend({ create: app => new Manager(app) });
