'use strict';
'require baseclass';
'require ecmp.ui as widgets';

const { tr, fmt, pct, size, stamp } = widgets;
const unknown = tr('未知', 'Unknown');
const labels = {
	anchor_enabled: tr('上游 NAT 锚定', 'Upstream NAT anchor'),
	anchor: tr('锚定端点', 'Anchor endpoint'),
	anchor_mode: tr('锚定模式', 'Anchor mode'),
	anchor_check: tr('自检端点', 'Check endpoint'),
	anchor_key: tr('密钥文件名', 'Key file ID'),
	anchor_limit: tr('整机锚定上限', 'Device anchor limit'),
	anchor_wan_limit: tr('每出口锚定上限', 'Per-WAN anchor limit')
};
const modes = { idle: tr('空闲连接', 'Idle TCP'), echo: 'ECMPilot Anchor' };
const defaults = { anchor_enabled: false, anchor: '', anchor_mode: 'idle', anchor_check: '', anchor_key: '' };
const limits = { anchor_limit: { initial: 256, max: 1024 }, anchor_wan_limit: { initial: 128, max: 512 } };
const clearEcho = tr('切换为空闲连接后，将停用回显认证，并清空密钥文件名和自检端点。是否继续？',
	'Switch to idle TCP? This disables echo authentication and clears the key file ID and check endpoint.');
const keyHint = tr('仅填文件名，不含 .key', 'File ID only, without .key');
const echoHint = tr('应用后在目标详情手动自检', 'Apply, then run the check in target details.');
const idleHint = tr('空闲连接仅监测连接状态', 'Idle TCP only reports connection health.');

function limitError(key, value) {
	const max = limits[key].max;
	return Number.isInteger(value) && value >= 8 && value <= max ? '' :
		tr('请输入 8 至 ', 'Enter an integer from 8–') + max + tr(' 之间的整数', '');
}

function wanAddress(snapshot, target) {
	const live = snapshot.status?.targets?.[target.name];
	if (live?.wan === target.wan && live?.device === target.device && live?.address) return live.address;
	return snapshot.wans?.find(w => w.wan === target.wan && w.device === target.device)?.address;
}

function hint(snapshot, target) {
	const [a, b] = (wanAddress(snapshot, target) || '').split('.').map(Number);
	if (a === 100 && b >= 64 && b <= 127) return tr('共享地址，可能有 CGNAT', 'Shared WAN address. CGNAT is possible.');
	if (a === 10 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168)
		return tr('私网出口，可能有上游 NAT', 'Private WAN address. Upstream NAT is possible.');
	return '';
}

// Self-hosted anchors may use private IPv4 addresses. Service endpoints have stricter rules.
function validEndpoint(value) {
	const pair = /^([0-9.]+):([1-9]\d{0,4})$/.exec(value);
	if (!pair || +pair[2] > 65535) return false;
	const parts = pair[1].split('.');
	if (parts.length !== 4 || !parts.every(v => /^(0|[1-9]\d{0,2})$/.test(v) && +v <= 255)) return false;
	const [a, b] = parts.map(Number);
	return a > 0 && a !== 127 && a < 224 && !(a === 169 && b === 254 || a === 198 && (b === 18 || b === 19));
}

function validate(t, targets, previous) {
	const errors = {};
	const active = t.enabled && t.anchor_enabled;
	const others = targets.filter(x => x !== previous && x.enabled);
	const remote = t.address + ':' + t.port;
	if (t.enabled && others.some(x => x.anchor_enabled && (x.anchor === remote || x.anchor_check === remote)))
		errors.port = tr('与锚定或自检端点重复', 'Already used for anchoring or checks');
	// An inactive, unchanged legacy option must never block disabling a target.
	if (!active && previous && ['anchor', 'anchor_mode', 'anchor_key', 'anchor_check'].every(k => previous[k] === t[k]))
		return errors;
	if (active && t.anchor_mode !== 'echo' && (t.anchor_key || t.anchor_check))
		errors.anchor_mode = tr('使用密钥或自检需选择 ECMPilot Anchor 模式', 'Keys and checks require ECMPilot Anchor mode');
	for (const key of ['anchor', 'anchor_check']) {
		const endpoint = t[key];
		if (!endpoint && (key === 'anchor_check' || !t.anchor_enabled)) continue;
		if (!validEndpoint(endpoint)) errors[key] = tr('请填写 IPv4:端口', 'Enter IPv4:port');
		else if (active && (endpoint === remote || others.some(x => x.address + ':' + x.port === endpoint)))
			errors[key] = tr('与启用的目标重复', 'Matches an enabled target');
	}
	if (t.anchor_check && t.anchor_check === t.anchor)
		errors.anchor_check = tr('与锚定端点重复', 'Matches the anchor endpoint');
	if (t.anchor_key && !/^[a-zA-Z0-9_]{1,32}$/.test(t.anchor_key))
		errors.anchor_key = tr('限 1 至 32 位字母、数字或下划线', 'Use 1–32 letters, digits or underscores');
	if (!active) return errors;
	for (const x of others) {
		if (!x.anchor_enabled) continue;
		if (t.anchor_check && t.anchor_check === x.anchor)
			errors.anchor_check = tr('与锚定端点重复', 'Matches an anchor endpoint');
		if (t.anchor && t.anchor === x.anchor_check)
			errors.anchor = tr('与自检端点重复', 'Matches a check endpoint');
		if (t.anchor !== x.anchor || t.device !== x.device) continue;
		if (t.anchor_mode !== x.anchor_mode) errors.anchor_mode = tr('共用锚定须使用相同模式', 'Shared anchors require the same mode');
		else if ((t.anchor_key || '') !== (x.anchor_key || ''))
			errors.anchor_key = tr('共用锚定须使用相同密钥', 'Shared anchors require the same key');
	}
	return errors;
}

// A successful command only queues the check. The next snapshot can still carry
// the previous run's result until the daemon publishes a new start timestamp.
const submitted = new Map();
function markSubmitted(snapshot, name) {
	const live = snapshot.status?.targets?.[name];
	submitted.set(name, { revision: snapshot.revision, address: live?.address,
		at: live?.anchor?.check?.at, since: snapshot.now });
}

function currentCheck(snapshot, name) {
	const live = snapshot.status?.targets?.[name];
	const check = live?.anchor?.check;
	const last = submitted.get(name);
	if (!last) return check;
	if (last.revision !== snapshot.revision || last.address !== live?.address ||
		check?.state === 'running' || check?.at > (last.at || 0)) {
		submitted.delete(name);
		return check;
	}
	return snapshot.now - last.since < 15 ? { state: 'submitted' } : { state: 'unknown', reason: 'timeout' };
}

function configReady(snapshot) {
	return !snapshot.pending && !snapshot.config_error && snapshot.compatible === true &&
		(snapshot.status?.state !== 'running' || !!snapshot.revision && snapshot.status.config_hash === snapshot.revision);
}

function canCheck(snapshot, target, draft) {
	if (!configReady(snapshot)) return false;
	const live = snapshot.status?.targets?.[target?.name];
	if (!target?.enabled || !target.anchor_enabled || target.anchor_mode !== 'echo' || !target.anchor_check ||
		!snapshot.config?.main?.enabled || snapshot.status?.state !== 'running' || snapshot.status.guard ||
		!live?.anchor || live.pause || live.anchor.open < 1 || !draft?.enabled) return false;
	const current = live.anchor;
	if (current.endpoint !== target.anchor || current.mode !== 'echo' ||
		['submitted', 'running'].includes(currentCheck(snapshot, target.name)?.state) ||
		current.check?.next > snapshot.now || live.wan !== target.wan || live.device !== target.device ||
		live.target !== target.address || live.port !== target.port) return false;
	return ['wan', 'device', 'address', 'port', ...Object.keys(defaults)].every(k => draft[k] === target[k]);
}

const reasons = {
	capacity: tr('锚定数已达上限', 'Anchor limit reached'), fd: tr('系统连接资源不足', 'File descriptor pressure'),
	memory: tr('内存不足', 'Memory pressure'), conntrack: tr('连接跟踪压力', 'Conntrack pressure'),
	endpoint: tr('端点异常', 'Endpoint failure'), key: tr('密钥不可用', 'Key unavailable'),
	cooldown: tr('冷却中', 'Cooling down'), paused: tr('已暂停', 'Paused'),
	unavailable: tr('暂不可用', 'Unavailable'), timeout: tr('超时', 'Timed out'),
	lost: tr('连接中断', 'Connection lost'), resource: tr('资源受限', 'Resource limit'),
	configuration: tr('配置待核对', 'Check configuration')
};

function checkStatus(check) {
	if (!check) return unknown;
	if (check.reason) return unknown + ' · ' + (reasons[check.reason] || unknown);
	if (check.state === 'submitted') return tr('已提交', 'Submitted');
	if (check.state === 'running') return tr('自检中', 'Running');
	if (check.state === 'consistent' && check.total > 0 && check.matched === check.total && check.completed === check.total)
		return tr('映射一致', 'Consistent');
	if (check.state === 'changed' && check.completed > check.matched && check.matched >= 0)
		return tr('映射变化', 'Changed');
	return unknown;
}

function comparison(a) {
	const rows = [[tr('普通优选', 'Unanchored'), a?.before], [tr('锚定优选', 'Anchored'), a?.after]];
	return {
		headers: [tr('方式', 'Mode'), tr('样本', 'Samples'), tr('对照 ms', 'Control ms'), tr('业务 ms', 'Traffic ms'), tr('收益', 'Gain')],
		rows: rows.map(([label, sample]) => {
			const valid = sample?.samples > 0 && sample.control_ms > 0 && sample.business_ms > 0;
			return [label, fmt(sample?.samples), valid ? fmt(sample.control_ms, 2) : '—',
				valid ? fmt(sample.business_ms, 2) : '—', valid && Number.isFinite(sample.gain_pct) ? pct(sample.gain_pct) : unknown];
		}),
		note: tr('前后样本仅供参考，不能直接证明锚定效果。', 'Before and after samples do not establish causation.')
	};
}

function details(snapshot, t) {
	if (!configReady(snapshot)) return { enabled: false, state: unknown };
	const live = snapshot.status?.targets?.[t.name];
	const a = live?.anchor;
	const enabled = !!t.anchor_enabled;
	const echo = t.anchor_mode === 'echo';
	const state = !enabled ? tr('未启用', 'Off') : !t.enabled || !snapshot.config?.main?.enabled ? tr('已停用', 'Disabled') :
		a?.reason ? tr('降级', 'Degraded') + ' · ' + (reasons[a.reason] || unknown) :
		a?.open > 0 ? tr('已连接', 'Connected') : a?.opening > 0 ? tr('连接中', 'Connecting') : a?.open === 0 ? tr('等待连接', 'Waiting') : unknown;
	const info = { state, hint: hint(snapshot, t), enabled, echo };
	if (!enabled) return info;
	const usage = (value, max) => fmt(value) + ' / ' + fmt(max);
	const check = currentCheck(snapshot, t.name);
	info.health = [
		[labels.anchor, a?.endpoint || t.anchor || '—'],
		[labels.anchor_mode, modes[t.anchor_mode] || unknown],
		[tr('本组连接', 'Group connections'), usage(a?.open, a?.limit)],
		[tr('正在建立', 'Opening'), fmt(a?.opening)],
		[tr('累计建立 / 失败', 'Opened / failed'), usage(a?.opened, a?.failed)],
		[tr('中断 / 受限', 'Lost / limited'), usage(a?.lost, a?.limited)]
	];
	if (a?.retry_after > snapshot.now) info.health.push([tr('重试时间', 'Retry after'), stamp(a.retry_after)]);
	info.resources = [
		[tr('整机锚定', 'Device anchors'), usage(a?.global_open, a?.global_limit)],
		[tr('本出口锚定', 'WAN anchors'), usage(a?.wan_open, a?.wan_limit)],
		[tr('文件描述符', 'File descriptors'), usage(a?.fd_used, a?.fd_limit)],
		[tr('连接跟踪', 'Conntrack'), usage(a?.conntrack, a?.conntrack_max)],
		[tr('锚定连接内存估算', 'Anchor socket objects (est.)'), size(a?.socket_base_bytes)],
		[tr('整机 TCP 缓冲', 'System TCP buffers'), Number.isFinite(a?.socket_kib) ? size(a.socket_kib * 1024) : '—']
	];
	info.test = [[tr('业务映射复用', 'Traffic mapping reuse'), unknown]];
	info.note = idleHint;
	if (echo) {
		info.note = tr('自检仅比较两个回显端点', 'The check covers only the two echo endpoints.');
		info.test.unshift([labels.anchor_check, t.anchor_check || tr('未配置', 'Not configured')], [tr('映射自检', 'Mapping check'), checkStatus(check)]);
		if (check?.total > 0) info.test.push([tr('一致 / 完成 / 总数', 'Matched / done / total'),
			[check.matched, check.completed, check.total].map(n => fmt(n)).join(' / ')]);
		if (check?.at > 0) info.test.push([tr('自检时间', 'Checked'), stamp(check.at)]);
		if (check?.next > snapshot.now) info.test.push([check.state === 'running' ? tr('下次采样', 'Next sample') : tr('可再次自检', 'Next check after'), stamp(check.next)]);
	}
	info.comparison = comparison(a);
	return info;
}

return baseclass.extend({ labels, modes, defaults, limits, clearEcho, keyHint, echoHint, idleHint,
	limitError, hint, validate, markSubmitted, canCheck, details });
