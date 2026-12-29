'use strict';
'require baseclass';
'require ecmp.ui as widgets';
'require ecmp.anchor as anchor';

const { tr } = widgets;
const { h, button, select, table, notice, modal, toast, patch, stamp, title } = widgets;
const dnsModes = [['notify', tr('变更提醒', 'Notify')], ['auto', tr('自动更新', 'Auto-update')], ['fixed', tr('固定 IP', 'Fixed IP')]];
const issues = { changed: tr('地址变更', 'Address change'), multiple: tr('多地址', 'Multiple IPs'), invalid: tr('地址不可用', 'Invalid address'), failed: tr('解析失败', 'DNS failed'),
	conflict: tr('地址冲突', 'Address conflict'), awaiting: tr('待复核', 'Pending'), updated: tr('已更新', 'Updated') };
const limits = { label: 64, region: 32, note: 256 };

function isPublic(address) {
	const parts = address.split('.');
	if (parts.length !== 4 || !parts.every(v => /^(0|[1-9]\d{0,2})$/.test(v) && Number(v) < 256)) return false;
	const [a, b, c] = parts.map(Number);
	return a > 0 && a < 224 && ![10, 127].includes(a) && !(a === 100 && b >= 64 && b <= 127) &&
		!(a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31) &&
		!(a === 192 && (b === 168 || b === 0 && [0, 2].includes(c) || b === 88 && c === 99)) &&
		!(a === 198 && ([18, 19].includes(b) || b === 51 && c === 100)) && !(a === 203 && b === 0 && c === 113);
}

function validDomain(value) {
	return value.length <= 253 && value.includes('.') && !/\.\d+$/.test(value) &&
		value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function validPorts(input, preferred, minimum = 96) {
	if (!input) return null;
	const min = preferred ? 61000 : 1024, max = preferred ? 65535 : 60999;
	const ranges = [];
	let last = min - 1;
	for (const part of input.split(',')) {
		const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part.trim());
		if (!match) return tr('请用英文逗号分隔端口或区间', 'Separate ports or ranges with commas');
		const from = +match[1], to = +(match[2] ?? match[1]);
		if (from < min || to > max || from > to) return tr('端口范围需在 ', 'Port range ') + min + tr(' 至 ', '–') + max + tr(' 之间', '');
		if (!preferred && from <= last) return tr('普通端口请按从小到大排列，且区间不能重叠', 'Sort ordinary ports and remove overlaps');
		ranges.push([from, to]);
		last = to;
	}
	ranges.sort((a, b) => a[0] - b[0]);
	let available = max - min + 1;
	last = min - 1;
	for (const [from, to] of ranges) {
		available -= Math.max(0, to - Math.max(from - 1, last));
		last = Math.max(last, to);
	}
	if (preferred && available < minimum) return tr('至少保留 ', 'Reserve at least ') + minimum + tr(' 个优选端口', ' selected ports');
	if (!preferred && available < 1) return tr('至少保留 1 个普通端口', 'Reserve at least 1 ordinary port');
	return null;
}

function validTarget(t, targets, previous) {
	const errors = [];
	if (!t.wan || !t.device) errors.push(['wan', tr('请选择出口线路', 'Select a WAN')]);
	if (t.domain && !validDomain(t.domain)) errors.push(['domain', tr('域名格式不正确，请重新填写', 'Invalid domain')]);
	if (t.dns !== 'fixed' && !t.domain) errors.push(['domain', tr('请填写域名或选择固定 IP', 'Enter a domain or select Fixed IP')]);
	if ((t.dns === 'fixed' || t.address) && !isPublic(t.address))
		errors.push(['address', tr('请填写可用的公网 IPv4 地址', 'Enter a public IPv4 address')]);
	if (!Number.isInteger(t.port) || t.port < 1 || t.port > 65535) errors.push(['port', tr('端口范围需在 1 至 65535 之间', 'Port range 1–65535')]);
	const omit = validPorts(t.exclude_ports, false);
	if (omit) errors.push(['exclude_ports', omit]);
	if (targets.some(x => x !== previous && x.device === t.device && x.port === t.port &&
		(t.address && x.address === t.address || !t.address && !x.address && t.domain && x.domain?.toLowerCase() === t.domain.toLowerCase())))
		errors.push(['port', tr('同一出口的目标和端口重复', 'Duplicate endpoint on this WAN')]);
	for (const key of Object.keys(limits))
		if (Array.from(t[key] || '').length > limits[key] || /[\u0000-\u001f\u007f]/.test(t[key]))
			errors.push([key, tr('最多 ', 'Max ') + limits[key] + tr(' 字，且不可换行', ' characters without control characters')]);
	if (t.tags.length > 16 || t.tags.some(tag => Array.from(tag).length > 24 || /[\u0000-\u001f\u007f]/.test(tag)))
		errors.push(['tags', tr('最多 16 个标签，每项 24 字', 'Up to 16 tags, 24 characters each')]);
	return errors.concat(Object.entries(anchor.validate(t, targets, previous)));
}

let fieldId = 0;
function form(global = false) {
	const controls = {};
	const summary = h('div', { class: 'notice err errors', role: 'alert', tabindex: -1, hidden: true });
	function field(label, name, value, type = 'text', attrs = {}, wide = false) {
		const control = Array.isArray(type) ? select(label, type, value, null, attrs)
			: h('input', { type, value: value ?? '', 'aria-label': label, ...attrs });
		control.id = 'ecmp-input-' + ++fieldId;
		controls[name] = control;
		const keys = global
			? { stock: 'floor', dns_interval: 'interval', exclude_preferred_ports: 'exclude', enabled: 'enabled' }
			: { label: 'metadata', region: 'metadata', note: 'metadata', tags: 'metadata', exclude_ports: 'omit' };
		const topic = { anchor_limit: 'anchor-limits', anchor_wan_limit: 'anchor-limits', anchor_enabled: 'anchor',
			anchor_mode: 'anchor', anchor_key: 'anchor-key', anchor_check: 'anchor-check' };
		return h('div', 'field' + (wide ? ' wide' : ''),
			h('div', 'field-label', h('label', { for: control.id }, label),
				widgets.guideButton(keys[name] || topic[name] || name, null, label)), control,
			h('small', { class: 'neg', id: control.id + '-error', hidden: true }));
	}
	function errors(list) {
		summary.hidden = !list.length;
		summary.replaceChildren();
		for (const control of Object.values(controls)) {
			control.removeAttribute('aria-invalid');
			control.removeAttribute('aria-describedby');
			control.nextElementSibling.hidden = true;
		}
		for (const [name, message] of list) {
			const control = controls[name];
			if (!control) {
				summary.append(h('div', null, message));
				continue;
			}
			const note = control.nextElementSibling;
			note.hidden = false;
			note.textContent = message;
			control.setAttribute('aria-invalid', true);
			control.setAttribute('aria-describedby', note.id);
			summary.append(button(control.getAttribute('aria-label') + ' · ' + message, () => control.focus(), 'link'));
		}
		if (list.length) summary.focus();
		return !!list.length;
	}
	return { controls, field, summary, errors };
}

function lineOptions(app) {
	const wans = app.snapshot.wans || [];
	return widgets.lineOptions(app.snapshot).map(([wan, label]) => {
		const device = wans.find(w => w.wan === wan)?.device;
		return [wan, label + (device ? ' · ' + device : '')];
	});
}

function defaults(app, wan) {
	const device = app.snapshot.wans?.find(w => w.wan === wan)?.device || '';
	return { name: '', label: '', domain: '', address: '', port: 443, wan, device, enabled: true,
		mode: 'live', strategy: 'auto', stock: 0, exclude_ports: '', dns: 'notify', region: '', note: '', tags: [], ...anchor.defaults };
}

function edit(manager, target, error) {
	if (!manager.guard()) return;
	const { app, draft } = manager;
	const prev = manager.lookup(target);
	if (target && !prev) return toast(tr('目标已移出草稿', 'Target removed from draft'));
	const wans = lineOptions(app);
	const t = prev || defaults(app, app.line || wans[0]?.[0]);
	const { controls, field, summary, errors } = form();
	const mode = [['live', tr('优选', 'Live')], ['observe', tr('观察', 'Observe')], ['off', tr('停用', 'Disabled')]];
	if (t.mode === 'pilot') mode.push(['pilot', tr('受控验证', 'Pilot')]);
	const hint = notice('', 'info');
	const resolve = button(tr('解析', 'Resolve'), async () => {
		const domain = controls.domain.value.trim().toLowerCase().replace(/\.$/, '');
		if (!validDomain(domain)) return errors([['domain', tr('域名格式不正确，请重新填写', 'Invalid domain')]]);
		if (!manager.guard('dns')) return;
		resolve.disabled = true;
		try {
			const result = await app.call('resolve', { domain });
			if (!dialog.open || domain !== controls.domain.value.trim().toLowerCase().replace(/\.$/, '')) return;
			const addresses = (result.addresses || []).filter(isPublic);
			if (!addresses.length) return errors([['domain', tr('未解析到可用的公网地址', 'No valid addresses')]]);
			const choose = modal(tr('选择地址', 'Select IP'));
			choose.inside.append(...addresses.map(address => button(address, () => {
				controls.address.value = address;
				choose.close();
				errors([]);
			})));
		} catch (e) { errors([['domain', e.message]]); }
		finally { resolve.disabled = false; }
	}, '', '', { disabled: !app.can('dns') });
	const wanHint = h('small', 'wide');
	const modeHint = h('small', 'wide');
	const mapping = h('div', 'formgrid',
		wanHint,
		field(anchor.labels.anchor_enabled, 'anchor_enabled', +!!t.anchor_enabled, [[0, tr('停用', 'Off')], [1, tr('启用', 'Enabled')]]),
		field(anchor.labels.anchor_mode, 'anchor_mode', t.anchor_mode || 'idle', Object.entries(anchor.modes)),
		field(anchor.labels.anchor, 'anchor', t.anchor, 'text', { placeholder: tr('IPv4:端口', 'IPv4:port') }),
		field(anchor.labels.anchor_check, 'anchor_check', t.anchor_check, 'text', { placeholder: tr('IPv4:端口 · 选填', 'IPv4:port · optional') }),
		field(anchor.labels.anchor_key, 'anchor_key', t.anchor_key, 'text', { placeholder: anchor.keyHint, autocomplete: 'off' }),
		modeHint);
	const dialog = modal(prev ? tr('编辑目标', 'Edit target') : tr('新增目标', 'Add target'), [summary, h('div', 'formgrid',
		field(tr('目标名称', 'Target name'), 'label', t.label || '', 'text', { placeholder: t.name || tr('选填', 'Optional') }),
		field(tr('出口线路', 'WAN'), 'wan', t.wan, wans),
		field(tr('域名', 'Domain'), 'domain', t.domain),
		field(tr('目标端口（TCP）', 'Remote TCP port'), 'port', t.port, 'number', { min: 1, max: 65535 }),
		field(tr('地址策略', 'DNS policy'), 'dns', t.dns, dnsModes),
		h('div', 'lookup', field(tr('目标 IPv4', 'Remote IPv4'), 'address', t.address, 'text', { placeholder: tr('按域名解析', 'Resolve domain') }), resolve),
		field(tr('运行方式', 'Mode'), 'mode', t.enabled ? t.mode : 'off', mode),
		field(tr('筛选策略', 'Selection'), 'strategy', t.strategy, [['auto', tr('自动', 'Auto')], ['percentile', tr('百分位', 'Top 20%')]]),
		field(tr('库存下限', 'Pool floor'), 'stock', t.stock, [[0, tr('继承', 'Inherit')], 32, 64, 128]),
		field(tr('普通端口排除', 'Excluded ordinary ports'), 'exclude_ports', t.exclude_ports, 'text', { placeholder: tr('单端口或区间', 'Port or range') }),
		field(tr('地区', 'Region'), 'region', t.region), field(tr('标签', 'Tags'), 'tags', (t.tags || []).join(','), 'text', { placeholder: tr('逗号分隔', 'Comma-separated') }),
		field(tr('备注', 'Notes'), 'note', t.note, 'text', {}, true)), hint,
		h('h2', null, tr('端口映射', 'Port mapping')), mapping]);
	dialog.dataset.editor = 'target';
	dialog.actions.append(widgets.guideButton('first', tr('帮助', 'Help')));
	let previousDomain = (t.domain || '').toLowerCase();
	function dnsChange() {
		const dns = controls.dns.value;
		const domain = controls.domain.value.trim().toLowerCase().replace(/\.$/, '');
		controls.address.readOnly = dns !== 'fixed';
		if (dns !== 'fixed' && (domain !== previousDomain || !isPublic(controls.address.value)))
			controls.address.value = domain === t.domain ? t.address || '' : '';
		previousDomain = domain;
		hint.textContent = dns === 'fixed' ? tr('固定地址不随域名更新。', 'Pinned IP does not follow DNS.') : dns === 'auto'
			? tr('连续 2 次解析一致后自动更新；返回多个地址时需手动确认。', 'Two consistent answers required. Confirm multiple IPs.')
			: tr('每 ', 'Check every ') + draft.main.dns_interval + tr(' 分钟检查，仅提醒变更。', ' min. Notify only.');
	}
	controls.domain.addEventListener('input', dnsChange);
	controls.dns.addEventListener('change', dnsChange);
	dnsChange();
	function mappingChange() {
		const wan = controls.wan.value;
		const device = app.snapshot.wans?.find(w => w.wan === wan)?.device || t.device;
		wanHint.textContent = anchor.hint(app.snapshot, { name: t.name, wan, device });
		wanHint.hidden = !wanHint.textContent;
		const enabled = controls.anchor_enabled.value === '1';
		const show = enabled || controls.anchor.value || controls.anchor_key.value || controls.anchor_check.value;
		const echo = controls.anchor_mode.value === 'echo';
		for (const key of ['anchor', 'anchor_mode']) controls[key].parentElement.hidden = !show;
		for (const key of ['anchor_check', 'anchor_key']) controls[key].parentElement.hidden = !show || !echo;
		modeHint.hidden = !enabled;
		modeHint.textContent = echo ? anchor.echoHint : anchor.idleHint;
	}
	controls.wan.addEventListener('change', mappingChange);
	controls.anchor_enabled.addEventListener('change', mappingChange);
	controls.anchor_mode.addEventListener('change', () => {
		if (controls.anchor_mode.value === 'idle' && (controls.anchor_key.value || controls.anchor_check.value)) {
			if (!window.confirm(anchor.clearEcho)) {
				controls.anchor_mode.value = 'echo';
				return;
			}
			controls.anchor_key.value = controls.anchor_check.value = '';
		}
		mappingChange();
	});
	mappingChange();
	dialog.actions.append(button(tr('取消', 'Cancel'), () => dialog.close()), button(tr('保存', 'Save'), () => {
		if (!manager.guard()) return;
		const values = Object.fromEntries(Object.entries(controls).map(([name, c]) => [name, c.value.trim()]));
		const remote = app.snapshot.wans.find(w => w.wan === values.wan);
		const next = { ...t, ...values, port: +values.port, stock: +values.stock, enabled: values.mode !== 'off',
			anchor_enabled: values.anchor_enabled === '1',
			mode: values.mode === 'off' ? t.mode : values.mode, domain: values.domain.toLowerCase().replace(/\.$/, ''),
			device: remote?.device || (t.wan === values.wan ? t.device : ''),
			tags: values.tags.split(/[,，]/).map(x => x.trim()).filter(Boolean) };
		if (errors(validTarget(next, draft.targets, prev))) return;
		if (prev) Object.assign(prev, next);
		else draft.targets.push(next);
		dialog.close();
		manager.save();
	}, 'primary'));
	if (error) errors([error]);
}

function importTargets(manager) {
	if (!manager.guard()) return;
	const { app, draft } = manager;
	const wans = lineOptions(app);
	const wan = select(tr('默认线路', 'Default WAN'), wans, app.line || wans[0]?.[0]);
	const text = h('textarea', { rows: 6, 'aria-label': tr('每行一个目标', 'One target per line'), spellcheck: 'false',
		placeholder: tr('域名:端口\n域名:端口@固定地址\nIPv4:端口', 'host:port\nhost:port@fixed-IP\nIPv4:port') });
	const preview = h('div', null);
	const dialog = modal(tr('批量导入', 'Import'), [h('label', 'field', tr('默认线路', 'Default WAN'), wan), h('label', 'field', tr('每行一个目标', 'One target per line'), text), preview]);
	dialog.dataset.editor = 'import';
	let pending = [];
	const add = button(tr('加入草稿', 'Add to draft'), () => {
		if (!manager.guard() || add.disabled) return;
		draft.targets.push(...pending);
		dialog.close();
		manager.save();
	}, 'primary', '', { disabled: true });
	function parse() {
		const rows = [];
		pending = [];
		text.value.split(/\r?\n/).forEach((raw, i) => {
			if (!raw.trim()) return;
			const m = /^([a-z0-9.-]+)(?::(\d+))?(?:@([\d.]+))?$/i.exec(raw.trim());
			if (!m || isPublic(m[1]) && m[3]) {
				rows.push([i + 1, raw, tr('格式有误，请按提示格式填写', 'Invalid format')]);
				return;
			}
			const t = defaults(app, wan.value);
			if (isPublic(m[1])) t.address = m[1];
			else { t.domain = m[1].toLowerCase().replace(/\.$/, ''); t.address = m[3] || ''; }
			t.port = +(m[2] || 443);
			t.dns = t.address ? 'fixed' : 'notify';
			const error = validTarget(t, draft.targets.concat(pending))[0];
			if (!error) pending.push(t);
			rows.push([i + 1, title(t) + ':' + t.port, error ? h('span', 'neg', error[1]) : t.dns === 'fixed' ? tr('固定 IP', 'Fixed IP') : tr('变更提醒', 'Notify')]);
		});
		patch(preview, table([tr('行', 'Line'), tr('目标', 'Target'), tr('检查结果', 'Validation')], rows, tr('暂无目标', 'No targets')));
		add.disabled = !rows.length || pending.length !== rows.length;
	}
	for (const input of [text, wan])
		input.addEventListener('input', () => { add.disabled = true; preview.replaceChildren(); });
	dialog.actions.append(button(tr('取消', 'Cancel'), () => dialog.close()), button(tr('预览', 'Preview'), parse), add);
}

function addresses(manager, names) {
	const { app, draft } = manager;
	const targets = draft.targets.filter(t => t.domain && t.dns !== 'fixed' &&
		(names ? names.has(t.name) : !app.line || t.wan === app.line));
	const dialog = modal(tr('地址检查', 'DNS checks'));
	dialog.dataset.editor = 'addresses';
	const record = t => app.snapshot.config.targets.some(site => site.name === t.name && site.domain === t.domain)
		? app.snapshot.dns?.[t.name] : null;
	function review(t) {
		const info = record(t);
		const choices = h('div', 'stack');
		const detail = modal(tr('地址变更', 'Address change'), [
			widgets.pairs([[tr('目标', 'Target'), title(t)], [tr('当前地址', 'Current address'), t.address || tr('待解析', 'Unresolved')], [tr('最近检查', 'Last check'), stamp(info?.at)]]), choices
		]);
		function display(addresses) {
			const values = [...new Set(addresses.filter(isPublic))];
			patch(choices, values.length ? values.map(address => {
				const error = validTarget({ ...t, address }, draft.targets, t)[0];
				return h('div', 'head', h('strong', null, address), error && h('small', 'neg', error[1]),
					button(address === t.address ? tr('当前', 'Current') : tr('加入草稿', 'Add to draft'), () => {
						if (!manager.guard()) return;
						t.address = address;
						detail.close();
						dialog.close();
						manager.save();
					}, '', '', { disabled: !app.can() || !!error || t.address === address }));
			}) : notice(tr('暂无有效解析结果', 'No valid addresses')));
		}
		display(info?.addresses || []);
		const resolve = button(tr('解析', 'Resolve'), async () => {
			if (!manager.guard('dns')) return;
			resolve.disabled = true;
			try {
				const result = await app.call('resolve', { domain: t.domain });
				display(result.addresses || []);
			} catch (e) { patch(choices, notice(e.message, 'err')); }
			finally { resolve.disabled = false; }
		}, 'primary', '', { disabled: !app.can('dns') });
		detail.actions.append(button(tr('关闭', 'Close'), () => detail.close()), resolve);
	}
	dialog.inside.append(table([tr('目标', 'Target'), tr('当前地址', 'Current address'), tr('检查时间', 'Checked'), tr('结果', 'Result')], targets.map(t => {
		const result = record(t);
		const label = issues[result?.issue] || (result?.matches ? tr('一致', 'Matched') : tr('待检查', 'Not checked'));
		return [button(title(t), () => review(t), 'link'), t.address || '—', stamp(result?.at), label];
	}), tr('暂无域名目标', 'No domain targets')));
}

return baseclass.extend({ form, validPorts, edit, importTargets, addresses });
