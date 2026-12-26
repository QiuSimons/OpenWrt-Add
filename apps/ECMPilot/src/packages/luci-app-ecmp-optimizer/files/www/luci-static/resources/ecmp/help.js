// Shared with the documentation demo. No RPC access, form data or current URL.
export const sections = [
	['入门', 'Get started'],
	['面板', 'Dashboard'],
	['参数', 'Parameters'],
	['指标', 'Metrics'],
	['排障', 'Troubleshooting']
];

const topics = [
	['prepare', 0, 'start/prepare',
		['准备工作', '请准备固定的公网 IPv4 地址和远端 TCP 端口，并确认已获得探测许可。', '请确认原路由已指定出口，并检查上游 NAT 是否会改写端口。'],
		['Before you start', 'Choose a fixed public IPv4 address and remote TCP port you have permission to probe.', 'Verify the existing route and check whether an upstream NAT rewrites source ports.']],
	['first', 0, 'start/first-target',
		['首个目标', '在“目标管理”中新增目标，填写远端地址、TCP 端口及当前出口。', '先选择“观察”模式并启用核心服务，预览无误后确认应用。注意：观察模式仍会探测并隔离端口。'],
		['First target', 'Add the remote address, TCP port and existing WAN under Targets.', 'Choose Observe, enable the core, then review and apply. Observe still probes and isolates ports.']],
	['verify', 0, 'start/verify',
		['验证优选', '核对复测结果，切换至优选并应用，等待出现可用端口。', '新建一条 TCP 连接。先确认优选分配次数是否增加，再结合有效样本查看业务收益。'],
		['Verify selection', 'Check retests, apply Live mode and wait for ready ports.', 'Open a fresh TCP connection. Check assignments before comparing traffic gain with valid samples.']],
	['overview', 1, 'luci/overview',
		['运行概览', '连接数和端口库存显示当前实时状态，收益按所选时段统计。', '先选择出口线路和统计时段，再查看各目标的命中率、样本和回退情况。'],
		['Overview', 'Connections and ports are current. Gains cover the selected period.', 'Choose a WAN and period, then compare hit rates, samples and fallbacks by target.']],
	['manage', 1, 'luci/manage',
		['目标管理', '“保存”仅保留当前标签页的草稿。“保存并应用”会先显示变更预览。', '核对出口线路、地址和模式后再确认。如有冲突，请先核对现有配置。'],
		['Manage targets', 'Save keeps a draft in this tab. Save & apply opens a preview.', 'Review the WAN, endpoint and mode before confirming. Resolve any conflicts first.']],
	['details', 1, 'luci/details',
		['目标详情', '核对当前出口线路、目标地址和最近的握手样本。', '复测遵循当前探测配额。重新学习将清除已学结果并重新探索。'],
		['Target details', 'Check the WAN address, endpoint and recent handshake samples.', 'Retests share the probe budget. Relearning clears previous results and starts discovery again.']],
	['ports', 1, 'luci/ports',
		['端口库存', '在用连接按出口端口区分优选和普通。握手 RTT 取自建连时刻，同端口历史仅供参考。', '端口复用需等待连接记录释放并冷却 125 秒。'],
		['Port pool', 'Open connections show the WAN port range and handshake RTT at setup. Port history is a separate reference.', 'Reuse requires a cleared connection record and a 125-second cooldown.']],
	['benefits', 1, 'luci/benefits',
		['收益分析', '比较同一目标、出口线路和时段的握手延迟。', '按连接加权反映实际业务量，按目标等权便于对比各目标。查看时请核对样本数和 P95。'],
		['Gains', 'Compare handshakes for the same target, WAN and time window.', 'Traffic weighting follows connection volume. Equal weighting gives each target one vote. Check samples and P95.']],
	['history', 1, 'luci/history',
		['历史记录', '最近 1 小时的数据可能尚未归档，请核对设备时间与归档范围。', '两类历史记录各有 64 MiB 上限。空间不足时，保留天数会缩短。清空历史后无法恢复。'],
		['History', 'The current hour may still be in memory. Check the clock and archive coverage.', 'Each store is capped at 64 MiB. High volume shortens retention. Clearing history is permanent.']],
	['monitoring', 1, 'luci/monitoring',
		['系统监测', '核对 CPU、内存、连接跟踪和软中断。', '连续 3 次预警后降速。常规模式每级恢复需 5 分钟，高性能模式需 30 秒。'],
		['Monitoring', 'Check CPU, memory, connection tracking and software interrupts.', 'Three consecutive warnings reduce the rate. Recovery takes five healthy minutes per step, or 30 seconds in high performance mode.']],
	['settings', 1, 'luci/settings',
		['全局设置', '基础设置控制服务、默认库存和地址检查间隔。', '修改前请保留配置备份。恢复历史配置同样需要预览和确认。'],
		['Settings', 'General controls the service, default pool floor and DNS interval.', 'Back up the configuration first. Restoring a saved version also requires review and confirmation.']],
	['enabled', 2, 'reference/global#enabled',
		['核心服务', '仅在确认目标和探测许可后启用。', '停止服务后仍会保留普通端口隔离。如需恢复默认转发，请在服务运行状态下停用目标并应用。'],
		['Core service', 'Enable only after checking the target and probe permissions.', 'Stopping the service keeps ordinary port isolation. To restore normal NAT, disable the target while the service runs and apply.']],
	['high_performance', 2, 'reference/global#high-performance',
		['高性能模式', '常规探测上限为每秒 8 次，并发 8。', '服务 CPU 或单核软中断连续 3 次超限才暂停。整机过载、内存或连接跟踪超限仍立即暂停。'],
		['High performance', 'Routine probes share up to 8 starts per second and 8 in flight.', 'Service CPU or soft IRQ needs three consecutive hard samples. System CPU, memory and connection tracking still stop immediately.']],
	['floor', 2, 'reference/global#stock',
		['默认库存下限', '全局下限可选 32、64、128。首次使用建议从 32 开始。', '先核对库存不足回退次数，再按并发需求调整。提高下限会增加补充探测。'],
		['Default pool floor', 'Choose 32, 64 or 128. Start with 32.', 'Check empty-pool fallbacks before raising the floor. A higher floor can increase probe traffic.']],
	['interval', 2, 'reference/global#dns-interval',
		['地址检查间隔', '域名检查间隔可选 15、30 或 60 分钟。', '固定 IP 不随解析变化。开启自动更新前，请先核对外部选路规则。'],
		['DNS interval', 'Choose checks every 15, 30 or 60 minutes.', 'Pinned IPs do not follow DNS changes. Verify external routing rules before enabling automatic updates.']],
	['exclude', 2, 'reference/global#exclude-preferred-ports',
		['优选端口排除', '请在 61000 至 65535 范围内填写端口或区间，用英文逗号分隔。', '请排除其他服务占用的端口。剩余可用端口需至少保留 96 个，且不少于库存下限。'],
		['Preferred exclusions', 'List ports or ranges in 61000–65535, separated by commas.', 'Exclude ports needed elsewhere. Keep at least 96 and no fewer than the pool floor.']],
	['wan', 2, 'reference/target#wan',
		['出口线路', '请选择原路由实际使用的出口接口，并核对其设备名称和 IPv4 地址。', '优选不会改选出口线路。若线路未列出，请检查接口地址和路由配置。'],
		['WAN', 'Choose the logical interface already used by the route. Verify its layer 3 device and IPv4 address.', 'Port selection does not change routes. Check the address and routes if the WAN is missing.']],
	['address', 2, 'reference/target#address',
		['目标 IPv4', '请使用获准探测的公网服务地址。保留地址仅供示例。', '本地代理的监听地址不参与远端匹配。'],
		['Remote IPv4', 'Use a public service address you may probe. Reserved addresses are examples only.', 'The local proxy listener is not the remote destination.']],
	['port', 2, 'reference/target#port',
		['目标端口', '请填写远端服务监听的 TCP 端口，范围为 1 至 65535。', '代理场景请填写实际远端端口，不要填写本地监听端口或 UDP 端口。'],
		['Remote TCP port', 'Enter the TCP port on the remote service, from 1 to 65535.', 'For a proxy, use its remote endpoint. A local listener or UDP flow will not match.']],
	['domain', 2, 'reference/target#domain',
		['目标域名', '只填写域名，不带协议、路径或端口。', '仅使用固定 IPv4 时可留空，并将地址策略设为“固定 IP”。'],
		['Domain', 'Enter the hostname without a scheme, path or port.', 'For a fixed IPv4 address, leave the domain blank and choose Fixed IP.']],
	['metadata', 2, 'reference/target#metadata',
		['名称与备注', '名称、地区、标签和备注仅用于识别目标。', '标签用英文逗号分隔。请勿填写凭据或其他敏感信息。'],
		['Target labels', 'Name, region, tags and notes identify a target in the dashboard.', 'Separate tags with commas. Keep credentials and sensitive data out of these fields.']],
	['dns', 2, 'reference/target#dns',
		['地址策略', '“固定 IP”保持地址不变，“变更提醒”仅提示解析变化。', '“自动更新”需连续 2 次解析出同一唯一地址。返回多个地址时，请先核对选路。'],
		['DNS policy', 'Fixed IP pins the address. Notify reports changes without applying them.', 'Auto-update requires one valid answer in two consecutive checks. Review routes when there are multiple IPs.']],
	['mode', 2, 'reference/target#mode',
		['运行方式', '观察模式仍会探测并隔离端口。优选模式仅对匹配的新建 IPv4 TCP 连接分配端口。', '停用目标并应用可撤销隔离。已建立的连接将保持原映射。'],
		['Mode', 'Observe still probes and isolates ports. Live selects ports for matching new IPv4 TCP connections.', 'Disable the target and apply to remove its isolation. Existing connections keep their mappings.']],
	['strategy', 2, 'reference/target#strategy',
		['筛选策略', '自动模式优先寻找明确快档。无明显分档时，筛选最快的前 20%。', '百分位候选必须通过独立复测。收益较低不会自动停用目标。'],
		['Selection policy', 'Auto looks for a distinct fast group. Otherwise it samples the fastest 20%.', 'Percentile candidates must pass an independent retest. Low gain does not disable a target.']],
	['stock', 2, 'reference/target#stock',
		['目标库存下限', '可继承全局下限，或为此目标选择 32、64、128。', '这是容量下限。实际可用量受冷却、连接占用和补测进度影响。'],
		['Target pool floor', 'Inherit the global floor or choose 32, 64 or 128 for this target.', 'The floor sets capacity. Cooldowns, open connections and retests affect the ready count.']],
	['omit', 2, 'reference/target#exclude-ports',
		['普通端口排除', '请在 1024 至 60999 范围内填写端口或区间，需按升序排列且不可重叠。', '使用英文逗号分隔，至少保留 1 个普通端口。'],
		['Ordinary exclusions', 'List non-overlapping ports or ranges from 1024 to 60999 in ascending order.', 'Separate entries with commas and leave at least one ordinary port.']],
	['anchor', 2, 'guide/cgnat',
		['上游 NAT 锚定', '共享或私网地址仅表示可能存在上游 NAT。该功能默认关闭，仅建议在上游跨端点复用映射时启用。', '请使用获准的独立 IPv4:端口。空闲连接适合第三方服务，ECMPilot Anchor 支持回显自检。更换端点后将重新学习。'],
		['Upstream NAT anchor', 'Shared and private addresses suggest upstream NAT. Anchoring is off by default. Consider it only for mappings reused across endpoints.', 'Use a separate, authorized IPv4:port. Idle TCP works with third-party servers. ECMPilot Anchor supports echo checks. Changing the endpoint restarts learning.']],
	['anchor-key', 2, 'guide/cgnat',
		['回显密钥', '仅填写文件名中的标识，限 1 至 32 位字母、数字或下划线。密钥文件需存放在 /etc/ecmp-optimizer/anchor-keys/<id>.key。', '两个回显端点共用同一密钥。留空时不验证身份，请勿在面板中粘贴密钥。'],
		['Echo key', 'Enter only the file ID, using 1–32 letters, digits or underscores. Store the key in /etc/ecmp-optimizer/anchor-keys/<id>.key.', 'Both echo endpoints use the same key. Leaving the ID blank disables authentication. Never paste the key into the dashboard.']],
	['anchor-check', 2, 'guide/cgnat',
		['映射自检', '配置另一个回显端点并应用后，可在目标详情中手动自检。结果仅反映这两个端点之间的映射关系。', '若超时或样本不足，结果将显示为未知。业务端是否复用映射需由服务端确认，前后收益变化不能直接证明因果关系。'],
		['Mapping check', 'Set a second echo endpoint, save and apply, then run a check from target details. Results cover only those two endpoints.', 'A timeout or missing evidence leaves the result unknown. Only the service can confirm reuse. A change in gain does not prove causation.']],
	['anchor-limits', 2, 'guide/cgnat',
		['锚定开销', '每条锚定连接都会占用系统连接资源和上游端口。共用同一锚定的目标共享连接，并同时受整机和每出口上限约束。', '锚定连接内存估算不含缓冲区和连接跟踪。整机 TCP 缓冲包含其他服务。'],
		['Anchor overhead', 'Each connection uses a socket, a conntrack entry and an upstream port. Targets can share anchors. Both device and WAN limits apply.', 'The estimate excludes buffers and conntrack. System TCP buffers include other services.']],
	['business', 3, 'evaluation/metrics#business',
		['业务收益', '将业务优选握手与同一窗口的随机探测对照相比。', '收益为 RTT 降幅。回退连接不计入对照，缺少有效配对时留空。'],
		['Traffic gain', 'Live selected handshakes are compared with random probes in the same window.', 'Gain is the relative drop in RTT. Fallbacks are excluded from controls. Missing pairs give no estimate.']],
	['probe', 3, 'evaluation/metrics#probe',
		['探测收益', '将同端口独立复测与同期随机探测对照相比。', '用于衡量候选端口的复测表现。判断实际业务效果还需结合业务样本。'],
		['Probe gain', 'Compares independent same-port retests with concurrent random probes.', 'This measures candidate quality. Check actual traffic samples to assess live gains.']],
	['hit', 3, 'evaluation/metrics#hit-rate',
		['优选命中率', '计算公式：优选分配 ÷（优选分配 + 库存不足回退 + 未激活回退）。', '受控验证单独统计。请先确认有新的匹配连接，再排查回退原因。'],
		['Hit rate', 'Divide live assignments by live assignments plus empty and inactive fallbacks.', 'Pilot traffic is separate. Check for new matching connections before investigating fallbacks.']],
	['p95', 3, 'evaluation/metrics#p95',
		['尾延迟', 'P95 指将有效 RTT 从小到大排序后，位于 95% 位置的数值（向上取整）。', '请对照均值、P95 和成功率。重传握手不计入有效 RTT。'],
		['Tail latency', 'P95 is item ⌈0.95 × sample count⌉ in ascending order of valid RTT.', 'Compare the mean, P95 and success rate. Retransmitted handshakes are excluded from RTT samples.']],
	['install', 4, 'troubleshooting/install',
		['面板只读', '请检查核心服务与面板版本是否一致、账号是否具备操作权限，以及是否存在未提交的系统配置更改。', '核对草稿后再刷新，避免覆盖其他会话的更改。'],
		['Read-only dashboard', 'Check both package versions, permissions and pending UCI changes.', 'Review the draft before refreshing. Preserve changes from other sessions.']],
	['probes', 4, 'troubleshooting/probe',
		['探测异常', '请核对出口地址、目标端口、探测许可和资源保护状态。', '连续 3 次失败或重传后，该目标将延后 15 分钟再试。'],
		['Probe failures', 'Check the WAN address, remote port, probe permission and protection status.', 'Three consecutive failures or retransmissions delay the next attempt by 15 minutes.']],
	['inventory', 4, 'troubleshooting/inventory',
		['库存不足', '请先核对运行方式、冷却状态、待复测数量和端口排除配置。', '观察模式不分配优选端口。优选预热期间，新连接将使用普通端口。'],
		['Empty pool', 'Check the mode, cooldowns, pending retests and exclusions.', 'Observe issues no preferred ports. During warm-up, new connections use ordinary ports.']],
	['hits', 4, 'troubleshooting/hits',
		['没有命中', '请核对实际出口线路和远端端点，并新建 TCP 连接（避开连接池复用）。', '检查未激活与库存不足回退次数。已有连接不会重新分配端口。'],
		['No hits', 'Check the actual WAN and remote endpoint. Open a new TCP connection without pooling.', 'Inspect inactive and empty fallbacks. Established connections are not reassigned.']],
	['benefit', 4, 'troubleshooting/benefit',
		['收益不明显', '请检查配对样本数、P95、重传情况、出口变化及上游端口改写。', '握手 RTT 无法反映物理路径或应用耗时。部分网络环境下可能无法获得稳定的优化收益。'],
		['Little or no gain', 'Check paired samples, P95, retransmissions, WAN changes and upstream port rewriting.', 'Handshake RTT cannot identify a physical path or predict application time. Some networks show no repeatable gain.']],
	['nat', 4, 'troubleshooting/nat',
		['端口冲突', '请检查其他源 NAT 规则、已占用端口及相关标记。', '建议先添加排除端口，或停用冲突目标并应用，请勿清理现有连接记录。'],
		['Port conflicts', 'Check other source NAT rules, reserved ports and probe marks.', 'Add necessary exclusions or disable the conflicting target and apply. Preserve connection tracking records.']],
	['logs', 4, 'troubleshooting/logs',
		['状态异常', '请核对最近更新、服务状态、设备时间和剩余空间。', '查看“系统监测”中的事件记录。共享日志前，请移除地址、凭据和配置信息。'],
		['Missing or stale status', 'Check snapshot age, service health, the clock and free storage.', 'Review events under Monitor. Remove addresses, credentials and configuration before sharing logs.']]
];

export function guide(zh, local = false) {
	const root = local ? '' : 'https://ecmpilot.nxtrace.org';
	return topics.map(([id, section, path, cn, en]) => {
		const [title, ...steps] = zh ? cn : en;
		return { id, section, title, steps, url: root + '/v1.0/' + (zh ? 'zh/' : 'en/') + path };
	});
}

const styles = `
#ecmp-quick-help {
	--paper:#fff; --ink:#172744; --sub:#425777; --border:#d7dfeb; --blue:#1555bf; --soft:#f3f7ff;
	box-sizing:border-box; color-scheme:light; position:fixed; inset:0; margin:auto;
	width:min(510px,94vw); max-width:none; max-height:90vh; max-height:90dvh;
	padding:0; background:var(--paper); color:var(--ink); border:1px solid var(--border);
	border-radius:14px; box-shadow:0 18px 60px #0b1e402f; overflow:auto; text-align:start;
	font:14px/1.62 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
}
#ecmp-quick-help::backdrop { background:rgba(10,24,48,.36) }
#ecmp-quick-help.night {
	color-scheme:dark; --paper:#182333; --ink:#edf4ff; --sub:#c2d2e9;
	--border:#3e5068; --blue:#99c3ff; --soft:#20334e;
}
#ecmp-quick-help * { box-sizing:border-box; color:inherit; font:inherit; margin:0; padding:0 }
#ecmp-quick-help .qh-row { display:flex; align-items:center; gap:10px; flex-wrap:wrap }
#ecmp-quick-help .qh-bar {
	border-bottom:1px solid var(--border); position:sticky; top:0; background:var(--paper);
	padding:6px 18px; justify-content:space-between; font-weight:600
}
#ecmp-quick-help .qh-body { padding:18px 20px 20px }
#ecmp-quick-help .qh-body select {
	display:block; width:100%; padding:0 10px; appearance:auto; font-weight:600; color:var(--ink);
	background:var(--paper); border:1px solid var(--border); border-radius:7px; height:42px;
}
#ecmp-quick-help ul { list-style:disc; margin:18px 0 0; padding-left:18px; color:var(--sub) }
#ecmp-quick-help li { list-style:disc; display:list-item; margin-bottom:9px }
#ecmp-quick-help li::marker { color:var(--blue) }
#ecmp-quick-help button, #ecmp-quick-help a {
	display:inline-flex; align-items:center; justify-content:center; cursor:pointer; box-shadow:none;
	min-height:38px; padding:4px 10px; font-weight:500; border:0; outline-offset:2px; border-radius:7px;
	background:var(--soft); color:var(--blue); text-decoration:none;
}
#ecmp-quick-help .qh-bar button { min-width:38px; color:var(--sub); font-size:22px; line-height:1; background:none }
#ecmp-quick-help .qh-row.qh-links { padding-top:15px; border-top:1px solid var(--border); margin-top:18px; gap:8px }
#ecmp-quick-help .qh-links button { background:none; font-size:13px; padding:2px 5px }
#ecmp-quick-help .qh-links a { margin-left:auto; font-weight:600 }
#ecmp-quick-help :is(a,button):hover { text-decoration:underline }
#ecmp-quick-help :focus-visible { outline:2px solid var(--blue); outline-offset:1px }
@media(max-width:700px) {
	#ecmp-quick-help .qh-body { padding:14px 16px }
	#ecmp-quick-help :is(button,select,a) { min-width:44px; min-height:44px }
}
`;

// Links contain only an allow-listed topic, software series and UI locale.
export function showHelp(trigger, id, zh, dark, local = false) {
	if (document.getElementById('ecmp-quick-help')) return;
	const entries = guide(zh, local);
	const el = (tag, text = '', cls = '') => {
		const node = document.createElement(tag);
		if (text) node.textContent = text;
		if (cls) node.className = cls;
		return node;
	};
	const title = zh ? '离线帮助' : 'Offline help';
	const dialog = el('dialog', '', dark ? 'night' : '');
	dialog.id = 'ecmp-quick-help';
	dialog.lang = zh ? 'zh-CN' : 'en';
	dialog.setAttribute('aria-label', title);
	const header = el('div', '', 'qh-row qh-bar');
	const close = el('button', '×');
	close.type = 'button';
	close.setAttribute('aria-label', zh ? '关闭帮助' : 'Close help');
	close.onclick = () => dialog.close();
	header.append(el('strong', title + ' · v1.0'), close);
	const body = el('div', '', 'qh-body');
	const select = el('select');
	select.setAttribute('aria-label', zh ? '帮助主题' : 'Help topic');
	select.autofocus = true;
	sections.forEach((names, group) => {
		const choices = el('optgroup');
		choices.label = names[zh ? 0 : 1];
		for (const item of entries.filter(t => t.section === group))
			choices.append(new Option(item.title, item.id));
		select.append(choices);
	});
	const article = el('div');
	article.setAttribute('aria-live', 'polite');
	const links = el('div', '', 'qh-row qh-links');
	const read = item => {
		select.value = item.id;
		const list = el('ul');
		for (const step of item.steps) list.append(el('li', step));
		article.replaceChildren(list);
		links.replaceChildren();
		const related = {
			anchor: ['anchor-check', 'anchor-limits'], 'anchor-key': ['anchor', 'anchor-check'],
			'anchor-check': ['anchor', 'anchor-key'], 'anchor-limits': ['anchor', 'monitoring'],
			business: ['benefit', 'probe'], probe: ['probes', 'business'], hit: ['hits', 'inventory']
		}[item.id] || [
			['first', 'verify', 'prepare'], ['details', 'ports', 'history'],
			['mode', 'wan', 'dns'], ['hit', 'business', 'probe'], ['inventory', 'hits', 'probes']
		][item.section];
		for (const key of related.filter(key => key !== item.id).slice(0, 2)) {
			const other = entries.find(t => t.id === key);
			const button = el('button', other.title);
			button.type = 'button';
			button.onclick = () => {
				read(other);
				select.focus({ preventScroll: true });
				dialog.scrollTop = 0;
			};
			links.append(button);
		}
		const link = el('a', zh ? '在线文档' : 'Open docs');
		link.target = '_blank';
		link.rel = 'noopener noreferrer';
		link.referrerPolicy = 'no-referrer';
		link.href = item.url;
		link.hreflang = dialog.lang;
		link.setAttribute('aria-label', zh ? '在线文档，打开新标签页' : 'Open docs in a new tab');
		links.append(link);
	};
	select.onchange = () => read(entries.find(t => t.id === select.value));
	read(entries.find(t => t.id === id) || entries[0]);
	body.append(select, article, links);
	dialog.append(el('style', styles), header, body);
	// Keep the dialog within the current drawer's keyboard focus boundary.
	const container = trigger.closest('.n-drawer, .n-modal') || document.body;
	container.append(dialog);
	dialog.onkeydown = e => { if (e.key === 'Escape') e.stopPropagation(); };
	dialog.onclose = () => {
		dialog.remove();
		if (trigger.isConnected) trigger.focus({ preventScroll: true });
	};
	dialog.showModal();
	return dialog;
}
