'use strict';
(function() {
	/* Live synthetic data engine for the static GitHub Pages demo.
	   Uses RFC 5737 / RFC 3849 / RFC 7042 documentation addresses and invented
	   hostnames exclusively. Zero real network data, zero backend calls. */

	var STORE_KEY = 'vantage.demo.state.v1';
	var MAC_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i;
	var VALID_ICONS = [
		'phone', 'laptop', 'tablet', 'desktop', 'tv', 'speaker', 'printer', 'camera', 'console', 'watch', 'iot', 'router', 'device',
		'nas', 'vacuum', 'humidifier', 'printer3d', 'mediaserver', 'homeassistant', 'fridge', 'oven',
		'netswitch', 'server', 'sbc', 'dish', 'cctv', 'doorbell', 'plug', 'thermostat', 'aircon', 'washer', 'solar', 'car', 'headphones', 'ereader'
	];

	function clone(v) { return JSON.parse(JSON.stringify(v)); }
	function normMac(m) { return typeof m === 'string' && MAC_RE.test(m) ? m.toLowerCase() : null; }

	function loadSaved() {
		try {
			var raw = window.sessionStorage.getItem(STORE_KEY);
			if (raw) {
				var parsed = JSON.parse(raw);
				if (parsed && typeof parsed === 'object') return parsed;
			}
		} catch (e) {}
		return null;
	}

	function defaultSaved() {
		return {
			aliases: {
				'00:00:5e:00:53:07': { sid: 'c07', name: 'Studio Workstation', icon: 'desktop' },
				'00:00:5e:00:53:33': { sid: 'c33', name: 'Vault NAS', icon: 'nas' },
				'00:00:5e:00:53:31': { sid: 'c31', name: 'Home Assistant', icon: 'homeassistant' },
				'00:00:5e:00:53:41': { sid: 'c41', name: 'Living Room TV', icon: 'tv' },
				'00:00:5e:00:53:43': { sid: 'c43', name: 'Hallway Vacuum', icon: 'vacuum' },
				'00:00:5e:00:53:44': { sid: 'c44', name: 'Workshop 3D Printer', icon: 'printer3d' }
			},
			ports: {
				lan1: { sid: 'p1', name: 'Hallway AP', icon: 'ap' },
				lan2: { sid: 'p2', name: 'Storage Trunk', icon: 'nas' },
				lan3: { sid: 'p3', name: 'Office Switch', icon: 'netswitch' }
			},
			quiet: {},
			look: {}
		};
	}

	var saved = loadSaved() || defaultSaved();
	function persist() {
		try { window.sessionStorage.setItem(STORE_KEY, JSON.stringify(saved)); } catch (e) {}
	}

	function resetSaved() {
		saved = defaultSaved();
		try {
			window.sessionStorage.removeItem(STORE_KEY);
			window.sessionStorage.removeItem('vantage.hist.v1');
			window.sessionStorage.removeItem('vantage.walk.v1');
			window.sessionStorage.removeItem('vantage.demo.hist.scenario');
		} catch (e) {}
		try {
			[
				'vantage.theme', 'vantage.theme.own', 'vantage.rail', 'vantage.nav.pins', 'vantage.nav.branches',
				'vantage.rail.hover', 'vantage.palette', 'vantage.palette.own', 'vantage.colors', 'vantage.colors.own',
				'vantage.backdrop', 'vantage.backdrop.own', 'vantage.backdrop.v1',
				'vantage.login', 'vantage.login.own', 'vantage.power', 'vantage.power.own',
				'vantage.unfocused', 'vantage.unfocused.own', 'vantage.units', 'vantage.units.own',
				'vantage.rates', 'vantage.rates.own', 'vantage.text', 'vantage.text.own',
				'vantage.brand', 'vantage.brand.own', 'vantage.layout.v1', 'vantage.chart.v1',
				'vantage.path.v1', 'vantage.providers.v1', 'vantage.view.unsaved', 'vantage.fold.v1', 'vantage.fold.v2',
				'vantage.sort.v1', 'vantage.cpu.v1', 'vantage.update.auto', 'vantage.update.last',
				'vantage.private.v1', 'vantage.nft.mode'
			].forEach(function(k) { window.localStorage.removeItem(k); });
		} catch (e) {}
	}

	/* Accumulate realistic smooth counter deltas as time advances */
	var startMs = Date.now();
	var startEpoch = Math.floor(startMs / 1000);
	var lastMs = startMs;
	var acc = {
		cpuBusy: 84200,
		cpuIdle: 742000,
		wanRx: 18420000000,
		wanTx: 4120000000,
		wan2Rx: 6210000000,
		wan2Tx: 1480000000,
		lanRx: 8910000000,
		lanTx: 16240000000,
		iotRx: 410000000,
		iotTx: 580000000,
		wgRx: 1940000000,
		wgTx: 1120000000,
		ports: {
			lan1: { rx: 4200000000, tx: 8100000000 },
			lan2: { rx: 3800000000, tx: 6400000000 },
			lan3: { rx: 1450000000, tx: 2900000000 },
			lan4: { rx: 620000000, tx: 1120000000 }
		},
		radios: {
			'phy0-ap0': { rx: 1240000000, tx: 2380000000 },
			'phy1-ap0': { rx: 6420000000, tx: 14800000000 },
			'phy2-ap0': { rx: 4180000000, tx: 9640000000 }
		},
		sta: {
			'00:00:5e:00:53:01': { rx: 42000000, tx: 118000000, p: 42100, r: 940, f: 14 },
			'00:00:5e:00:53:02': { rx: 18000000, tx: 39000000, p: 19800, r: 3420, f: 910 },
			'00:00:5e:00:53:03': { rx: 840000000, tx: 2910000000, p: 312000, r: 2100, f: 38 },
			'00:00:5e:00:53:04': { rx: 310000000, tx: 1120000000, p: 142000, r: 1650, f: 22 },
			'00:00:5e:00:53:05': { rx: 190000000, tx: 640000000, p: 86400, r: 980, f: 15 },
			'00:00:5e:00:53:06': { rx: 520000000, tx: 2140000000, p: 218000, r: 3200, f: 84 },
			'00:00:5e:00:53:07': { rx: 1420000000, tx: 4680000000, p: 524000, r: 1950, f: 12 },
			'00:00:5e:00:53:08': { rx: 690000000, tx: 1890000000, p: 268000, r: 1400, f: 19 },
			'00:00:5e:00:53:41': { rx: 280000000, tx: 1640000000, p: 196000, r: 1840, f: 42 },
			'00:00:5e:00:53:42': { rx: 92000000, tx: 340000000, p: 58000, r: 740, f: 18 },
			'00:00:5e:00:53:43': { rx: 14000000, tx: 24000000, p: 12400, r: 1860, f: 240 },
			'00:00:5e:00:53:44': { rx: 38000000, tx: 112000000, p: 34200, r: 410, f: 8 }
		},
		dnsQueries: 284910,
		dnsForwarded: 92140,
		dnsCached: 188240,
		sqmDrops: 128,
		sqmMarks: 4120
	};

	function stepCounters() {
		var now = Date.now();
		var dt = Math.max(0.2, Math.min(10, (now - lastMs) / 1000));
		if (now - lastMs < 400) return;
		lastMs = now;
		var t = (now - startMs) / 1000;
		var wave = 0.68 + 0.32 * Math.sin(t * 0.24) + 0.18 * Math.sin(t * 0.71 + 1.2);
		var burst = Math.sin(t * 0.13) > 0.65 ? 1.55 : 1.0;
		var mult = wave * burst;

		var cpuShare = Math.min(0.42, Math.max(0.06, 0.11 + 0.08 * mult));
		acc.cpuBusy += Math.round(dt * 400 * cpuShare);
		acc.cpuIdle += Math.round(dt * 400 * (1 - cpuShare));

		var wanDown = Math.round(dt * (11500000 * mult)); /* ~92 Mbit/s average */
		var wanUp = Math.round(dt * (2900000 * (0.7 + 0.4 * Math.cos(t * 0.31))));
		acc.wanRx += wanDown;
		acc.wanTx += wanUp;
		acc.wan2Rx += Math.round(wanDown * 0.48);
		acc.wan2Tx += Math.round(wanUp * 0.46);
		acc.lanRx += Math.round(wanUp * 1.15);
		acc.lanTx += Math.round(wanDown * 1.1);
		acc.iotRx += Math.round(dt * 24000 * wave);
		acc.iotTx += Math.round(dt * 38000 * wave);
		acc.wgRx += Math.round(dt * 640000 * wave);
		acc.wgTx += Math.round(dt * 420000 * wave);

		acc.ports.lan1.rx += Math.round(dt * 920000 * mult);
		acc.ports.lan1.tx += Math.round(dt * 3100000 * mult);
		acc.ports.lan2.rx += Math.round(dt * 1250000 * mult);
		acc.ports.lan2.tx += Math.round(dt * 4400000 * mult);
		acc.ports.lan3.rx += Math.round(dt * 380000 * wave);
		acc.ports.lan3.tx += Math.round(dt * 980000 * wave);
		acc.ports.lan4.rx += Math.round(dt * 110000 * wave);
		acc.ports.lan4.tx += Math.round(dt * 260000 * wave);

		acc.radios['phy0-ap0'].rx += Math.round(dt * 120000 * wave);
		acc.radios['phy0-ap0'].tx += Math.round(dt * 310000 * wave);
		acc.radios['phy1-ap0'].rx += Math.round(dt * 860000 * mult);
		acc.radios['phy1-ap0'].tx += Math.round(dt * 2850000 * mult);
		acc.radios['phy2-ap0'].rx += Math.round(dt * 1450000 * mult);
		acc.radios['phy2-ap0'].tx += Math.round(dt * 4120000 * mult);

		var staSpeeds = {
			'00:00:5e:00:53:01': [ 18000, 52000, 14, 1, 0 ],
			'00:00:5e:00:53:02': [ 14000, 32000, 12, 3, 1 ],
			'00:00:5e:00:53:03': [ 420000, 1420000, 220, 2, 0 ],
			'00:00:5e:00:53:04': [ 180000, 610000, 110, 1, 0 ],
			'00:00:5e:00:53:05': [ 110000, 390000, 68, 1, 0 ],
			'00:00:5e:00:53:06': [ 160000, 880000, 140, 3, 0 ],
			'00:00:5e:00:53:07': [ 940000, 2960000, 380, 2, 0 ],
			'00:00:5e:00:53:08': [ 480000, 1340000, 210, 2, 0 ],
			'00:00:5e:00:53:41': [ 140000, 1280000, 175, 2, 0 ],
			'00:00:5e:00:53:42': [ 64000, 240000, 52, 1, 0 ],
			'00:00:5e:00:53:43': [ 9000, 16000, 9, 2, 0 ],
			'00:00:5e:00:53:44': [ 26000, 74000, 28, 1, 0 ]
		};
		Object.keys(staSpeeds).forEach(function(m, idx) {
			var s = acc.sta[m], sp = staSpeeds[m];
			var jitter = 0.72 + 0.56 * Math.abs(Math.sin(t * (0.28 + idx * 0.05) + idx));
			s.rx += Math.round(dt * sp[0] * jitter);
			s.tx += Math.round(dt * sp[1] * jitter * burst);
			s.p += Math.round(dt * sp[2] * jitter);
			s.r += Math.round(dt * sp[3] * jitter);
			s.f += Math.round(dt * sp[4]);
		});

		acc.dnsQueries += Math.round(dt * (18 + 14 * wave));
		acc.dnsForwarded += Math.round(dt * (6 + 5 * wave));
		acc.dnsCached += Math.round(dt * (11 + 8 * wave));
		acc.sqmMarks += Math.round(dt * (2 + 4 * burst));
		if (burst > 1.3) acc.sqmDrops += 1;
	}

	function nowSec() { return Math.floor(Date.now() / 1000); }
	function uptimeSec() { return 614820 + (nowSec() - startEpoch); }

	function uciVantageValues() {
		var out = {};
		Object.keys(saved.aliases).forEach(function(mac) {
			var a = saved.aliases[mac];
			out[a.sid] = { '.type': 'client', '.name': a.sid, mac: mac, name: a.name, icon: a.icon || '' };
		});
		Object.keys(saved.ports).forEach(function(dev) {
			var p = saved.ports[dev];
			out[p.sid] = { '.type': 'port', '.name': p.sid, device: dev, name: p.name, icon: p.icon || '' };
		});
		Object.keys(saved.quiet).forEach(function(mac) {
			if (!saved.quiet[mac]) return;
			var sid = 'q' + mac.replace(/:/g, '').slice(-6);
			out[sid] = { '.type': 'quiet', '.name': sid, mac: mac };
		});
		return out;
	}

	function firewallConfig(scenario) {
		if (scenario === 'siderouter') {
			return {
				cfg01e63d: { '.type': 'defaults', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', synflood_protect: '1' },
				cfg02dc81: { '.type': 'zone', name: 'lan', network: [ 'lan', 'lan6' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', masq: '1' },
				cfg03dc81: { '.type': 'zone', name: 'wan', network: [ 'wan', 'wan6' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', masq: '1', mtu_fix: '1' },
				cfg04ad58: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
			};
		}
		return {
			cfg01e63d: { '.type': 'defaults', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', synflood_protect: '1' },
			cfg02dc81: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT' },
			cfg03dc81: { '.type': 'zone', name: 'wan', network: [ 'wan', 'wan6', 'wanb' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', masq: '1', mtu_fix: '1' },
			cfg04dc81: { '.type': 'zone', name: 'iot', network: [ 'iot' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
			cfg05dc81: { '.type': 'zone', name: 'guest', network: [ 'guest' ], input: 'REJECT', output: 'ACCEPT', forward: 'REJECT' },
			cfg06ad58: { '.type': 'forwarding', src: 'lan', dest: 'wan' },
			cfg07ad58: { '.type': 'forwarding', src: 'lan', dest: 'iot' },
			cfg08ad58: { '.type': 'forwarding', src: 'iot', dest: 'wan' },
			cfg09ad58: { '.type': 'forwarding', src: 'guest', dest: 'wan' },
			cfg1092bd: { '.type': 'rule', name: 'Allow-WireGuard', src: 'wan', proto: [ 'udp' ], dest_port: '51820', target: 'ACCEPT' },
			cfg1192bd: { '.type': 'rule', name: 'Allow-SSH-Temp', src: 'wan', proto: [ 'tcp' ], dest_port: '22', target: 'ACCEPT' },
			cfg1292bd: { '.type': 'rule', name: 'Allow-ICMPv6-Input', src: 'wan', proto: [ 'icmp' ], family: 'ipv6', icmp_type: [ 'echo-request', 'nd-router-advert' ], target: 'ACCEPT' },
			cfg1392bd: { '.type': 'redirect', name: 'Reverse-Proxy-HTTPS', src: 'wan', dest: 'lan', proto: [ 'tcp' ], src_dport: '443', dest_ip: '192.0.2.33', dest_port: '8443', target: 'DNAT' },
			cfg1492bd: { '.type': 'redirect', name: 'Game-Server-UDP', src: 'wan', dest: 'lan', proto: [ 'udp' ], src_dport: '27015-27030', dest_ip: '192.0.2.28', dest_port: '27015-27030', target: 'DNAT' },
			cfg1592bd: { '.type': 'redirect', name: 'Old-HTTP-Forward', src: 'wan', dest: 'lan', proto: [ 'tcp' ], src_dport: '80', dest_ip: '192.0.2.33', dest_port: '8080', target: 'DNAT', enabled: '0' }
		};
	}

	function nftRuleset() {
		return {
			nftables: [
				{ metainfo: { version: '1.1.1', json_schema_version: 1 } },
				{ table: { family: 'inet', name: 'fw4', handle: 1 } },
				{ chain: { family: 'inet', name: 'input', table: 'fw4', handle: 2, type: 'filter', hook: 'input', prio: 0, policy: 'drop' } },
				{ chain: { family: 'inet', name: 'forward', table: 'fw4', handle: 3, type: 'filter', hook: 'forward', prio: 0, policy: 'drop' } },
				{ chain: { family: 'inet', name: 'output', table: 'fw4', handle: 4, type: 'filter', hook: 'output', prio: 0, policy: 'accept' } },
				{ chain: { family: 'inet', name: 'dstnat', table: 'fw4', handle: 5, type: 'nat', hook: 'prerouting', prio: -100, policy: 'accept' } },
				{ chain: { family: 'inet', name: 'srcnat', table: 'fw4', handle: 6, type: 'nat', hook: 'postrouting', prio: 100, policy: 'accept' } },
				{ chain: { family: 'inet', name: 'input_lan', table: 'fw4', handle: 10 } },
				{ chain: { family: 'inet', name: 'input_wan', table: 'fw4', handle: 11 } },
				{ chain: { family: 'inet', name: 'forward_lan', table: 'fw4', handle: 12 } },
				{ chain: { family: 'inet', name: 'forward_wan', table: 'fw4', handle: 13 } },
				{ chain: { family: 'inet', name: 'dstnat_wan', table: 'fw4', handle: 14 } },
				{ chain: { family: 'inet', name: 'srcnat_wan', table: 'fw4', handle: 15 } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input', handle: 20, comment: '!fw4: Accept loopback', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'lo' } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input', handle: 21, comment: '!fw4: Allow established traffic', expr: [ { match: { op: 'in', left: { ct: { key: 'state' } }, right: [ 'established', 'related' ] } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input', handle: 22, comment: '!fw4: Handle lan IPv4/IPv6 input traffic', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'br-lan' } }, { jump: { target: 'input_lan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input', handle: 23, comment: '!fw4: Handle wan IPv4/IPv6 input traffic', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'eth1' } }, { jump: { target: 'input_wan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input_lan', handle: 24, comment: '!fw4: Accept lan to router traffic', expr: [ { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input_wan', handle: 25, comment: '!fw4: Allow-WireGuard', expr: [ { match: { op: '==', left: { payload: { protocol: 'udp', field: 'dport' } }, right: 51820 } }, { counter: { packets: 14820, bytes: 2140980 } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input_wan', handle: 26, comment: '!fw4: Allow-SSH-Temp', expr: [ { match: { op: '==', left: { payload: { protocol: 'tcp', field: 'dport' } }, right: 22 } }, { counter: { packets: 412, bytes: 24720 } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'input_wan', handle: 27, comment: '!fw4: Reject unmatched wan input', expr: [ { reject: { type: 'icmpx', expr: 'port-unreachable' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward', handle: 30, comment: '!fw4: Allow established forwarded traffic', expr: [ { match: { op: 'in', left: { ct: { key: 'state' } }, right: [ 'established', 'related' ] } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward', handle: 31, comment: '!fw4: Handle lan forward traffic', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'br-lan' } }, { jump: { target: 'forward_lan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward', handle: 32, comment: '!fw4: Handle wan forward traffic', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'eth1' } }, { jump: { target: 'forward_wan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward_lan', handle: 33, comment: '!fw4: Accept lan to wan forwarding', expr: [ { match: { op: '==', left: { meta: { key: 'oifname' } }, right: 'eth1' } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward_wan', handle: 34, comment: '!fw4: Accept port forwards', expr: [ { match: { op: 'in', left: { ct: { key: 'status' } }, right: [ 'dnat' ] } }, { accept: null } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'forward_wan', handle: 35, comment: '!fw4: Reject unmatched wan forward', expr: [ { reject: { type: 'icmpx', expr: 'port-unreachable' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'dstnat', handle: 40, comment: '!fw4: Handle wan IPv4 dstnat', expr: [ { match: { op: '==', left: { meta: { key: 'iifname' } }, right: 'eth1' } }, { jump: { target: 'dstnat_wan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'dstnat_wan', handle: 41, comment: '!fw4: Reverse-Proxy-HTTPS', expr: [ { match: { op: '==', left: { payload: { protocol: 'tcp', field: 'dport' } }, right: 443 } }, { dnat: { addr: '192.0.2.33', port: 8443 } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'srcnat', handle: 50, comment: '!fw4: Handle wan IPv4 srcnat', expr: [ { match: { op: '==', left: { meta: { key: 'oifname' } }, right: 'eth1' } }, { jump: { target: 'srcnat_wan' } } ] } },
				{ rule: { family: 'inet', table: 'fw4', chain: 'srcnat_wan', handle: 51, comment: '!fw4: Masquerade IPv4 wan traffic', expr: [ { masquerade: null } ] } }
			]
		};
	}

	function buildScenario(scenario) {
		stepCounters();
		var nowS = nowSec();
		var up = uptimeSec();
		var t = (Date.now() - startMs) / 1000;
		var wiredOnly = scenario === 'wired';
		var multiwan = scenario === 'multiwan';
		var sideRouter = scenario === 'siderouter';

		var hostname = wiredOnly ? 'core-gw' : multiwan ? 'edge-wan' : sideRouter ? 'side-gw' : 'home-router';
		var model = wiredOnly ? 'OpenWrt Reference Gateway (x86_64)'
			: multiwan ? 'Example Dual-WAN Router (2.5G + 1G)'
			: sideRouter ? 'Example Side Router'
			: 'Example Tri-Band Wi-Fi 7 Router';

		var board = {
			kernel: '6.6.86',
			hostname: hostname,
			system: wiredOnly ? 'Intel N100 Quad-Core' : 'ARMv8 Quad-Core Cortex-A73',
			model: model,
			board_name: 'example,vantage-demo',
			release: { distribution: 'OpenWrt', version: '25.12.6', revision: 'r29842-demo', target: wiredOnly ? 'x86/64' : 'mediatek/filogic' }
		};

		var memTotal = 1073741824;
		var memAvail = Math.round(692000000 - 18000000 * Math.sin(t * 0.2));
		var info = {
			localtime: nowS,
			uptime: up,
			load: [
				Math.round((0.28 + 0.14 * Math.abs(Math.sin(t * 0.22))) * 65536),
				Math.round(0.24 * 65536),
				Math.round(0.19 * 65536)
			],
			memory: { total: memTotal, free: Math.round(memAvail * 0.62), shared: 4194304, buffered: 41943040, available: memAvail, cached: Math.round(memAvail * 0.34) },
			root: { total: 131072, free: 88240, used: 42832, avail: 88240 },
			tmp: { total: 524288, free: 512000, used: 12288, avail: 512000 },
			swap: { total: 0, free: 0 }
		};

		var stat = [
			'cpu  ' + acc.cpuBusy + ' 0 18400 ' + acc.cpuIdle + ' 420 0 680 0 0 0',
			'cpu0 ' + Math.floor(acc.cpuBusy / 4) + ' 0 4600 ' + Math.floor(acc.cpuIdle / 4) + ' 105 0 170 0 0 0',
			'cpu1 ' + Math.floor(acc.cpuBusy / 4) + ' 0 4600 ' + Math.floor(acc.cpuIdle / 4) + ' 105 0 170 0 0 0',
			'cpu2 ' + Math.floor(acc.cpuBusy / 4) + ' 0 4600 ' + Math.floor(acc.cpuIdle / 4) + ' 105 0 170 0 0 0',
			'cpu3 ' + Math.floor(acc.cpuBusy / 4) + ' 0 4600 ' + Math.floor(acc.cpuIdle / 4) + ' 105 0 170 0 0 0'
		].join('\n') + '\n';

		var ifaces = sideRouter ? [
			{
				'interface': 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan', uptime: up,
				'ipv4-address': [ { address: '192.0.2.239', mask: 24 } ],
				'ipv6-address': [],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', metric: 0 } ],
				'dns-server': [ '192.0.2.1' ]
			},
			{
				'interface': 'lan6', up: true, proto: 'dhcpv6', l3_device: 'br-lan', device: 'br-lan', uptime: up,
				'ipv4-address': [],
				'ipv6-address': [ { address: '2001:db8:28::239', mask: 64 } ],
				route: [ { target: '::', mask: 0, nexthop: 'fe80::1', metric: 512 } ],
				'dns-server': [ '2001:db8:28::1' ]
			}
		] : [
			{
				'interface': 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', uptime: up,
				'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ],
				'ipv6-address': [ { address: '2001:db8:1::10', mask: 64 } ],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 0 },
					{ target: '::', mask: 0, nexthop: 'fe80::1' } ],
				'dns-server': [ '203.0.113.53', '2001:db8::53' ]
			},
			{
				'interface': 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan', uptime: up,
				'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ],
				'ipv6-address': [ { address: '2001:db8::1', mask: 64 } ],
				route: [], 'dns-server': []
			},
			{
				'interface': 'iot', up: true, proto: 'static', l3_device: 'br-lan.3', device: 'br-lan.3', uptime: up,
				'ipv4-address': [ { address: '198.51.100.1', mask: 24 } ],
				'ipv6-address': [], route: [], 'dns-server': []
			}
		];

		if (multiwan) {
			ifaces.push({
				'interface': 'wanb', up: true, proto: 'dhcp', l3_device: 'eth2.30', device: 'eth2.30', uptime: up - 14200,
				'ipv4-address': [ { address: '203.0.113.18', mask: 28 } ],
				'ipv6-address': [],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.17', metric: 20 } ],
				'dns-server': [ '203.0.113.54' ]
			});
		}

		if (wiredOnly) {
			ifaces.push({
				'interface': 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', uptime: up,
				'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ],
				'ipv6-address': [],
				route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ],
				'dns-server': []
			});
		}

		function ethDev(mac, speed, rxb, txb, carrier) {
			return {
				devtype: 'ethernet', up: true, carrier: carrier !== false, macaddr: mac, speed: speed || '1000F',
				'link-supported': [ '100baseT-F', '1000baseT-F', '2500baseT-F' ],
				statistics: { rx_bytes: rxb, tx_bytes: txb, rx_packets: Math.floor(rxb / 1100), tx_packets: Math.floor(txb / 1100), rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0 }
			};
		}

		var devs = {
			eth1: ethDev('02:00:5E:00:00:01', '2500F', acc.wanRx, acc.wanTx, true),
			'br-lan': {
				devtype: 'bridge', up: true, carrier: true, macaddr: '02:00:5E:00:00:02',
				'bridge-members': wiredOnly ? [ 'lan1', 'lan2', 'lan3', 'lan4' ] : [ 'lan1', 'lan2', 'lan3', 'lan4', 'phy0-ap0', 'phy1-ap0', 'phy2-ap0' ],
				statistics: { rx_bytes: acc.lanRx, tx_bytes: acc.lanTx }
			},
			'br-lan.3': {
				devtype: 'vlan', up: true, carrier: true, macaddr: '02:00:5E:00:00:02',
				statistics: { rx_bytes: acc.iotRx, tx_bytes: acc.iotTx }
			},
			lan1: ethDev('02:00:5E:00:00:11', '2500F', acc.ports.lan1.rx, acc.ports.lan1.tx, true),
			lan2: ethDev('02:00:5E:00:00:12', '2500F', acc.ports.lan2.rx, acc.ports.lan2.tx, true),
			lan3: ethDev('02:00:5E:00:00:13', '1000F', acc.ports.lan3.rx, acc.ports.lan3.tx, true),
			lan4: ethDev('02:00:5E:00:00:14', '1000F', acc.ports.lan4.rx, acc.ports.lan4.tx, true),
			wg0: { devtype: 'wireguard', up: true, carrier: true, statistics: { rx_bytes: acc.wgRx, tx_bytes: acc.wgTx } }
		};

		if (!wiredOnly) {
			devs['phy0-ap0'] = { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: acc.radios['phy0-ap0'].rx, tx_bytes: acc.radios['phy0-ap0'].tx } };
			devs['phy1-ap0'] = { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: acc.radios['phy1-ap0'].rx, tx_bytes: acc.radios['phy1-ap0'].tx } };
			devs['phy2-ap0'] = { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: acc.radios['phy2-ap0'].rx, tx_bytes: acc.radios['phy2-ap0'].tx } };
		}

		var switches = {}, switchState = {};
		if (multiwan) {
			devs['eth2.30'] = ethDev('02:00:5E:00:53:82', '1000F', acc.wan2Rx, acc.wan2Tx, true);
			devs['eth2.30'].devtype = 'vlan';
			switches['eth2.30'] = { name: 'switch0', vlan: 30, ports: [ { num: 0, role: 'lan', index: 2, vlans: 1 } ] };
			switchState.switch0 = [ { port: 0, link: true, speed: 1000, duplex: true } ];
		}

		var wifi = wiredOnly ? [] : {
			radio0: {
				up: true, config: { band: '2g', channel: '6', htmode: 'HE20', country: 'US' },
				interfaces: [ { section: 'wifinet0', ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'Home-IoT', encryption: 'sae-mixed', network: [ 'iot' ] } } ]
			},
			radio1: {
				up: true, config: { band: '5g', channel: '36', htmode: 'HE80', country: 'US' },
				interfaces: [ { section: 'wifinet1', ifname: 'phy1-ap0', config: { mode: 'ap', ssid: 'Home-5G', encryption: 'sae-mixed', network: [ 'lan' ] } } ]
			},
			radio2: {
				up: true, config: { band: '6g', channel: '37', htmode: 'EHT160', country: 'US' },
				interfaces: [ { section: 'wifinet2', ifname: 'phy2-ap0', config: { mode: 'ap', ssid: 'Home-6G', encryption: 'sae', network: [ 'lan' ] } } ]
			}
		};

		var iwinfo = {
			'phy0-ap0': { ssid: 'Home-IoT', bssid: '02:00:5E:20:00:01', channel: 6, frequency: 2437, htmode: 'HE20', txpower: 18, signal: -58, noise: -92, quality: 58, quality_max: 70, encryption: { enabled: true, wpa: [ 2, 3 ], authentication: [ 'psk', 'sae' ], ciphers: [ 'ccmp' ] } },
			'phy1-ap0': { ssid: 'Home-5G', bssid: '02:00:5E:20:00:02', channel: 36, frequency: 5180, htmode: 'HE80', txpower: 21, signal: -51, noise: -94, quality: 64, quality_max: 70, encryption: { enabled: true, wpa: [ 2, 3 ], authentication: [ 'psk', 'sae' ], ciphers: [ 'ccmp' ] } },
			'phy2-ap0': { ssid: 'Home-6G', bssid: '02:00:5E:20:00:03', channel: 37, frequency: 6135, htmode: 'EHT160', txpower: 20, signal: -46, noise: -95, quality: 68, quality_max: 70, encryption: { enabled: true, wpa: [ 3 ], authentication: [ 'sae' ], ciphers: [ 'ccmp' ] } }
		};

		function mkSta(mac, sig, rxR, txR, mhz, proto, conn) {
			var s = acc.sta[mac];
			var sigShift = Math.round(Math.sin(t * 0.4 + parseInt(mac.slice(-2), 16)) * 1.4);
			var rxPhy = { rate: rxR, mcs: proto === 'ht' ? 7 : 10, mhz: mhz, nss: proto === 'ht' ? 1 : 2, bytes: s.rx, packets: Math.floor(s.p * 0.65) };
			var txPhy = { rate: txR, mcs: proto === 'ht' ? 7 : 11, mhz: mhz, nss: proto === 'ht' ? 1 : 2, bytes: s.tx, packets: s.p, retries: s.r, failed: s.f };
			rxPhy[proto] = true;
			txPhy[proto] = true;
			return { mac: mac.toUpperCase(), signal: sig + sigShift, noise: -93, inactive: 80, connected_time: conn + (nowS - startEpoch), authorized: true, rx: rxPhy, tx: txPhy };
		}

		var assoc = wiredOnly ? {} : {
			'phy0-ap0': [
				mkSta('00:00:5e:00:53:01', -61, 144400, 172100, 20, 'he', 48200),
				mkSta('00:00:5e:00:53:02', -81, 58500, 65000, 20, 'ht', 9120)
			],
			'phy1-ap0': [
				mkSta('00:00:5e:00:53:03', -48, 960700, 1201000, 80, 'he', 14200),
				mkSta('00:00:5e:00:53:04', -55, 720600, 960700, 80, 'he', 8400),
				mkSta('00:00:5e:00:53:05', -63, 576400, 720600, 80, 'he', 3600),
				mkSta('00:00:5e:00:53:06', -67, 433300, 520000, 80, 'vht', 21400)
			],
			'phy2-ap0': [
				mkSta('00:00:5e:00:53:07', -44, 2161900, 2882400, 160, 'eht', 31200),
				mkSta('00:00:5e:00:53:08', -52, 1729400, 2401900, 160, 'eht', 6400)
			]
		};

		var fdbHosts = [
			{ mac: '02:00:5e:10:00:01', port: 'lan1', bridge: 'br-lan', seen: 1 },
			{ mac: '00:00:5e:00:53:31', port: 'lan3', bridge: 'br-lan', vlan: 3, seen: 2 },
			{ mac: '00:00:5e:00:53:32', port: 'lan3', bridge: 'br-lan', seen: 4 },
			{ mac: '00:00:5e:00:53:33', port: 'lan2', bridge: 'br-lan', seen: 1 },
			{ mac: '00:00:5e:00:53:34', port: 'lan4', bridge: 'br-lan', seen: 2 }
		];

		var hints = {
			'00:00:5E:00:53:01': { name: 'kitchen-speaker', ipaddrs: [ '198.51.100.21' ] },
			'00:00:5E:00:53:02': { name: 'porch-cam', ipaddrs: [ '198.51.100.22' ] },
			'00:00:5E:00:53:03': { name: 'alex-laptop', ipaddrs: [ '192.0.2.23', '2001:db8::23' ] },
			'00:00:5E:00:53:04': { name: 'alex-phone', ipaddrs: [ '192.0.2.24', '2001:db8::24' ] },
			'00:00:5E:00:53:05': { name: 'living-tablet', ipaddrs: [ '192.0.2.25' ] },
			'00:00:5E:00:53:06': { name: 'bedroom-tv', ipaddrs: [ '192.0.2.26' ] },
			'00:00:5E:00:53:07': { name: 'studio-pc', ipaddrs: [ '192.0.2.27', '2001:db8::27' ] },
			'00:00:5E:00:53:08': { name: 'game-console', ipaddrs: [ '192.0.2.28' ] },
			'00:00:5E:00:53:31': { name: 'homeassistant', ipaddrs: [ '198.51.100.31' ] },
			'00:00:5E:00:53:32': { name: 'office-printer', ipaddrs: [ '192.0.2.32' ] },
			'00:00:5E:00:53:33': { name: 'vault-nas', ipaddrs: [ '192.0.2.33', '2001:db8::33' ] },
			'00:00:5E:00:53:34': { name: 'proxmox-node', ipaddrs: [ '192.0.2.34' ] },
			'00:00:5E:00:53:41': { name: 'living-tv', ipaddrs: [ '192.0.2.41' ] },
			'00:00:5E:00:53:42': { name: 'sam-phone', ipaddrs: [ '192.0.2.42' ] },
			'00:00:5E:00:53:43': { name: 'hall-vacuum', ipaddrs: [ '198.51.100.43' ] },
			'00:00:5E:00:53:44': { name: 'workshop-3d', ipaddrs: [ '192.0.2.44' ] },
			'02:00:5E:10:00:01': { name: 'ap-hallway', ipaddrs: [ '192.0.2.10' ] },
			'02:00:5E:10:00:02': { name: 'ap-office', ipaddrs: [ '192.0.2.11' ] },
			'02:00:5E:10:00:03': { name: 'ap-garage', ipaddrs: [ '192.0.2.12' ] }
		};

		function apSta(mac, ifname, sig, rxR, txR, phy, mhz, conn) {
			var s = acc.sta[mac];
			var shift = Math.round(Math.sin(t * 0.35 + parseInt(mac.slice(-2), 16)));
			var p = { mhz: mhz, mcs: phy === 'ht' ? 7 : 9, nss: phy === 'ht' ? 1 : 2, ht: phy === 'ht', vht: phy === 'vht', he: phy === 'he', eht: phy === 'eht', sgi: false };
			return {
				mac: mac, ifname: ifname, signal: sig + shift,
				rxRate: rxR, txRate: txR,
				rx: Math.round(rxR * 0.45), tx: Math.round(txR * 1.1),
				connected: conn + (nowS - startEpoch),
				rxPhy: p, txPhy: p,
				txPackets: s.p, txRetries: s.r, txFailed: s.f
			};
		}

		var aps = [
			{
				id: '0123456789abcdef', name: 'ap-hallway', addr: '192.0.2.10', state: 'ok', age: 2,
				report: {
					name: 'ap-hallway', model: 'Example Ceiling AP (Wi-Fi 6)', uptime: up - 8400,
					mac: '02:00:5e:10:00:01', macs: [ '02:00:5e:10:00:01' ],
					ssids: [
						{ ifname: 'phy0-ap0', bssid: '02:00:5e:21:00:01', ssid: 'Home-5G', freq: 5220, channel: 44, band: '5g', htmode: 'HE80', txpower: 21 },
						{ ifname: 'phy1-ap0', bssid: '02:00:5e:21:00:02', ssid: 'Home-IoT', freq: 2462, channel: 11, band: '2g', htmode: 'HE20', txpower: 17 }
					],
					stations: [
						apSta('00:00:5e:00:53:41', 'phy0-ap0', -54, 720600, 960700, 'he', 80, 18400),
						apSta('00:00:5e:00:53:42', 'phy0-ap0', -61, 576400, 720600, 'he', 80, 4200),
						apSta('00:00:5e:00:53:43', 'phy1-ap0', -69, 65000, 72200, 'ht', 20, 62400)
					],
					wired: [ { mac: '02:00:5e:10:00:02', port: 'lan2', speed: 1000, rx: 140000, tx: 320000 } ]
				}
			},
			{
				id: 'fedcba9876543210', name: 'ap-office', addr: '192.0.2.11', state: 'ok', age: 3,
				report: {
					name: 'ap-office', model: 'Example Wall AP (Wi-Fi 6)', uptime: up - 24100,
					mac: '02:00:5e:10:00:02', macs: [ '02:00:5e:10:00:02' ],
					ssids: [
						{ ifname: 'phy0-ap0', bssid: '02:00:5e:22:00:01', ssid: 'Home-5G', freq: 5745, channel: 149, band: '5g', htmode: 'HE80', txpower: 20 }
					],
					stations: [
						apSta('00:00:5e:00:53:44', 'phy0-ap0', -59, 433300, 576400, 'he', 80, 9600)
					],
					wired: []
				}
			}
		];

		if (wiredOnly) {
			aps.push({
				id: '1122334455667788', name: 'ap-garage', addr: '192.0.2.12', state: 'offline', error: 'timeout', age: 185,
				report: null
			});
		}

		var wg = {
			wg0: {
				name: 'wg0', listen_port: '51820', public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
				peers: [
					{ name: 'alex-laptop-vpn', public_key: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', endpoint: '198.51.100.40:51820', allowed_ips: [ '198.51.100.41/32' ], latest_handshake: String(nowS - 28), transfer_rx: String(acc.wgRx), transfer_tx: String(acc.wgTx) },
					{ name: 'offsite-backup', public_key: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=', endpoint: '198.51.100.90:51820', allowed_ips: [ '198.51.100.42/32' ], latest_handshake: String(nowS - 94), transfer_rx: String(Math.floor(acc.wgRx * 0.42)), transfer_tx: String(Math.floor(acc.wgTx * 0.88)) }
				]
			}
		};

		var upnp = {
			rules: [
				{ num: '1', proto: 'TCP', extport: '8443', intaddr: '192.0.2.33', intport: '8443', descr: 'Vault NAS Sync', expires: 3420, host_hint: 'vault-nas' },
				{ num: '2', proto: 'UDP', extport: '3074', intaddr: '192.0.2.28', intport: '3074', descr: 'Console Matchmaking', expires: 1940, host_hint: 'game-console' },
				{ num: '3', proto: 'UDP', extport: '51413', intaddr: '192.0.2.23', intport: '51413', descr: 'Peer Transfer', expires: 2780, host_hint: 'alex-laptop' }
			]
		};

		var trafficHosts = Object.keys(acc.sta).map(function(m) {
			return { mac: m, rx: acc.sta[m].rx, tx: acc.sta[m].tx };
		});
		trafficHosts.push({ mac: '00:00:5e:00:53:33', rx: acc.ports.lan2.rx, tx: acc.ports.lan2.tx });
		trafficHosts.push({ mac: '00:00:5e:00:53:31', rx: acc.iotRx, tx: acc.iotTx });

		var cachePct = Math.round((acc.dnsCached / (acc.dnsCached + acc.dnsForwarded)) * 1000) / 10;
		var providerReplies = {
			'vantage.tile.tailnet': {
				v: 1, title: 'Tailscale', icon: 'lock', state: 'ok', every: 15, note: 'home-tailnet · exit node off',
				items: [
					{ label: 'This router', text: '198.51.100.88' },
					{ label: 'Peers online', value: 3, max: 4 },
					{ label: 'Devices', rows: [
						[ 'alex-laptop', '198.51.100.89', 'direct' ],
						[ 'vault-backup', '198.51.100.90', 'direct' ],
						[ 'travel-router', '198.51.100.91', 'DERP' ]
					], total: 4 }
				]
			},
			'vantage.tile.dns': {
				v: 1, title: 'DNS', icon: 'globe', state: 'ok', every: 10, page: 'admin/network/dns', note: 'dnsmasq, since boot',
				items: [
					{ label: 'Queries', value: acc.dnsQueries, rate: true, trend: true },
					{ label: 'Forwarded', value: acc.dnsForwarded, rate: true },
					{ label: 'From cache', value: cachePct, unit: '%', max: 100 },
					{ label: 'Unanswered', value: 0 }
				]
			},
			'vantage.tile.sqm': {
				v: 1, title: 'SQM QoS', icon: 'pulse', state: 'ok', every: 10, note: 'cake on eth1 · diffserv4',
				items: [
					{ label: 'ECN marks', value: acc.sqmMarks, rate: true, trend: true },
					{ label: 'Drops', value: acc.sqmDrops, rate: true },
					{ label: 'Headroom', value: 88.4, unit: '%', max: 100 }
				]
			},
			'vantage.tile.modem': {
				v: 1, title: '5G Backup', icon: 'signal', state: 'ok', every: 15, note: 'Example Carrier · n78 NSA',
				items: [
					{ label: 'RSRP', value: -87, unit: 'dBm' },
					{ label: 'SINR', value: 14.5, unit: 'dB' },
					{ label: 'Bandwidth', value: 100, unit: 'MHz' }
				]
			}
		};

		var routes = multiwan
			? { routes: [
				{ family: 4, dev: null, metric: 0, multipath: [ { dev: 'eth1', weight: 2 }, { dev: 'eth2.30', weight: 1 } ] },
				{ family: 6, dev: 'eth1', metric: 256 }
			] }
			: sideRouter
			? { routes: [ { family: 4, dev: 'br-lan', metric: 0 } ] }
			: { routes: [ { family: 4, dev: 'eth1', metric: 0 }, { family: 6, dev: 'eth1', metric: 256 } ] };

		return {
			board: board, info: info, stat: stat, ifaces: ifaces, devs: devs, wifi: wifi, iwinfo: iwinfo,
			assoc: assoc, fdbHosts: fdbHosts, hints: hints, aps: aps, wg: wg, upnp: upnp,
			switches: switches, switchState: switchState, routes: routes,
			trafficHosts: trafficHosts, providerReplies: providerReplies,
			firewall: firewallConfig(scenario)
		};
	}

	function callUbus(scenario, obj, method, args) {
		args = args || {};
		var fx = buildScenario(scenario);

		if (obj === 'session' && method === 'access') {
			if (!args.object) {
				return [ 0, {
					'access-group': {
						'luci-mod-status-index': [ 'read' ],
						'luci-app-vantage': [ 'read' ],
						'luci-app-vantage-names': [ 'read', 'write' ],
						'luci-app-vantage-rdns': [ 'read' ],
						'luci-app-vantage-aps-view': [ 'read' ],
						'luci-app-vantage-traffic': [ 'read' ],
						'luci-theme-vantage': [ 'read', 'write' ],
						'vantage-tile-tailnet': [ 'read' ],
						'vantage-tile-dns': [ 'read' ],
						'vantage-tile-sqm': [ 'read' ],
						'vantage-tile-modem': [ 'read' ]
					},
					ubus: {
						'vantage.tile.tailnet': [ 'status' ],
						'vantage.tile.dns': [ 'status' ],
						'vantage.tile.sqm': [ 'status' ],
						'vantage.tile.modem': [ 'status' ]
					}
				} ];
			}
			return [ 0, { access: true } ];
		}
		if (obj === 'system' && method === 'board') return [ 0, fx.board ];
		if (obj === 'system' && method === 'info') return [ 0, fx.info ];
		if (obj === 'file' && method === 'read') {
			if (args.path === '/proc/stat') return [ 0, { data: fx.stat } ];
			if (args.path === '/proc/sys/net/netfilter/nf_conntrack_count') return [ 0, { data: '412\n' } ];
			if (args.path === '/proc/sys/net/netfilter/nf_conntrack_max') return [ 0, { data: '4096\n' } ];
			return [ 6 ];
		}
		if (obj === 'network.interface' && method === 'dump') return [ 0, { 'interface': fx.ifaces } ];
		if (obj === 'network.device' && method === 'status') return [ 0, args.name ? (fx.devs[args.name] || {}) : fx.devs ];
		if (obj === 'luci.vantage' && method === 'wireless') return scenario === 'wired' ? [ 0 ] : [ 0, fx.wifi ];
		if (obj === 'luci.vantage' && method === 'proxies')
			return [ 0, { suites: scenario === 'multiwan' ? [ { id: 'homeproxy', running: true } ] : [] } ];
		if (obj === 'luci.vantage' && method === 'thermal') {
			var temp = 47200 + Math.round(1400 * Math.sin((Date.now() - startMs) / 6000));
			return [ 0, { zones: [ { name: 'cpu-thermal', temp: temp }, { name: 'wifi-5g', temp: temp + 4100 } ] } ];
		}
		if (obj === 'luci.vantage' && method === 'crash') return [ 0, { pstore: true, now: fx.info.localtime, crashes: [] } ];
		if (obj === 'luci.vantage' && method === 'wired') return [ 0, { hosts: fx.fdbHosts, crowded: false, switches: fx.switches, neighbours: [] } ];
		if (obj === 'luci.vantage' && method === 'routes') return [ 0, fx.routes ];
		if (obj === 'luci.vantage' && method === 'survey') return [ 0, { results: [ { mhz: 2437, noise: -92 }, { mhz: 5180, noise: -94 }, { mhz: 6135, noise: -95 } ] } ];
		if (obj === 'luci.vantage' && method === 'stations') return [ 0, { stations: {} } ];
		if (obj === 'luci.vantage' && method === 'set_alias') {
			var mac = normMac(args.mac);
			if (!mac) return [ 0, { ok: false, error: 'invalid-mac' } ];
			var name = String(args.name || '').trim().slice(0, 64);
			var ic = String(args.icon || '');
			if (ic && VALID_ICONS.indexOf(ic) < 0) return [ 0, { ok: false, error: 'invalid-icon' } ];
			if (!name && !ic) { delete saved.aliases[mac]; persist(); return [ 0, { ok: true, mac: mac } ]; }
			var sid = (saved.aliases[mac] && saved.aliases[mac].sid) || ('c' + mac.replace(/:/g, '').slice(-6));
			saved.aliases[mac] = { sid: sid, name: name, icon: ic };
			persist();
			return [ 0, { ok: true, mac: mac, sid: sid, name: name, icon: ic } ];
		}
		if (obj === 'luci.vantage' && method === 'set_port') {
			var dev = String(args.device || '').trim();
			if (!/^[a-zA-Z0-9_.-]{1,15}$/.test(dev)) return [ 0, { ok: false, error: 'invalid-device' } ];
			var pname = String(args.name || '').trim().slice(0, 64);
			var pic = String(args.icon || '');
			if (pic && pic !== 'ap' && VALID_ICONS.indexOf(pic) < 0) return [ 0, { ok: false, error: 'invalid-icon' } ];
			if (!pname && !pic) { delete saved.ports[dev]; persist(); return [ 0, { ok: true, device: dev } ]; }
			var psid = (saved.ports[dev] && saved.ports[dev].sid) || ('p' + dev.replace(/[^a-zA-Z0-9]/g, ''));
			saved.ports[dev] = { sid: psid, name: pname, icon: pic };
			persist();
			return [ 0, { ok: true, device: dev, sid: psid, name: pname, icon: pic } ];
		}
		if (obj === 'luci.vantage' && method === 'set_quiet') {
			var qmac = normMac(args.mac);
			if (!qmac) return [ 0, { ok: false, error: 'invalid-mac' } ];
			if (args.quiet) saved.quiet[qmac] = true;
			else delete saved.quiet[qmac];
			persist();
			return [ 0, { ok: true, mac: qmac, quiet: !!args.quiet } ];
		}
		if (obj === 'luci.vantage.ports' && method === 'counters') return [ 0, { v: 1, state: 'none', took: 0, more: false, ports: {} } ];
		if (obj === 'luci.vantage.traffic' && method === 'hosts')
			return [ 0, { v: 1, at: lastMs - startMs, every: 5000, acct: true, partial: false, hosts: fx.trafficHosts } ];
		if (obj === 'vantage.collector' && method === 'report') return [ 0, { aps: fx.aps } ];
		if (obj === 'luci.wireguard' && method === 'getWgInstances') return [ 0, fx.wg ];
		if (obj === 'luci.upnp' && method === 'get_status') return [ 0, fx.upnp ];
		if (obj === 'luci-rpc' && method === 'getHostHints') return [ 0, fx.hints ];
		if (obj === 'luci-rpc' && method === 'getWirelessDevices') return [ 0, fx.wifi ];
		if (obj === 'luci' && method === 'getSwconfigPortState') return [ 0, { result: fx.switchState[args.switch] || [] } ];
		if (obj === 'iwinfo' && method === 'info') return [ 0, fx.iwinfo[args.device] || {} ];
		if (obj === 'iwinfo' && method === 'assoclist') return [ 0, { results: fx.assoc[args.device] || [] } ];
		if (obj === 'network.rrdns' && method === 'lookup') return [ 0, {} ];
		if (obj === 'umdns' && method === 'hosts') return [ 0, {} ];
		if (obj === 'uci' && method === 'get') {
			if (args.config === 'vantage') return [ 0, { values: uciVantageValues() } ];
			if (args.config === 'firewall') return [ 0, { values: fx.firewall } ];
			return [ 0, { values: {} } ];
		}
		if (obj === 'uci' && (method === 'set' || method === 'commit' || method === 'revert')) {
			if (method === 'set' && args.config === 'vantage_theme' && args.values) {
				Object.assign(saved.look, args.values);
				persist();
			}
			return [ 0, {} ];
		}
		if (fx.providerReplies[obj] && method === 'status') return [ 0, clone(fx.providerReplies[obj]) ];
		if (obj && obj.indexOf('hostapd.') === 0) return [ 0, {} ];
		return [ 4 ];
	}

	window.VantageDemoData = {
		call: callUbus,
		snapshot: buildScenario,
		nftRuleset: nftRuleset,
		reset: resetSaved,
		savedLook: function() { return clone(saved.look || {}); }
	};
})();
