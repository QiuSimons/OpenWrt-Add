#!/usr/bin/env node
'use strict';
/* Self-contained synthetic LuCI 25.12 harness for browser E2E tests.
   Serves the real shipped files from luci-theme-vantage/ and luci-app-vantage/
   on 127.0.0.1 with a minimal LuCI browser runtime and deterministic JSON-RPC
   replies built strictly from RFC 5737 / RFC 3849 / RFC 7042 documentation
   addresses and synthetic names. Never touches a real device or recording. */
const http = require('http');
const fs = require('fs');
const path = require('path');
const tiles = require('../replay/tiles');
const uplinks = require('../replay/uplinks');
const { routes, kernelLookup, survey } = require('../replay/vantage-plugin');
const { NONE } = require('../replay/dsa');

const ROOT = path.join(__dirname, '..', '..');
const APP_STATIC = path.join(ROOT, 'luci-app-vantage', 'htdocs', 'luci-static');
const THEME_STATIC = path.join(ROOT, 'luci-theme-vantage', 'htdocs', 'luci-static');

const MIME = {
	'.js': 'application/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.woff2': 'font/woff2',
	'.json': 'application/json; charset=utf-8',
	'.html': 'text/html; charset=utf-8'
};

function safeStatic(base, rel) {
	const clean = path.posix.normalize('/' + rel).slice(1);
	if (!clean || clean.startsWith('..')) return null;
	const full = path.resolve(base, clean);
	const root = path.resolve(base);
	if (full !== root && !full.startsWith(root + path.sep)) return null;
	try {
		if (fs.statSync(full).isFile()) return full;
	} catch (e) {}
	return null;
}

function makeFixtures(state, opts) {
	const tick = state.tick;
	if (!state.baseS) state.baseS = Math.floor(Date.now() / 1000);
	const nowS = state.baseS + tick * 5;
	const sibling = opts.scenario === 'sibling';
	const mlo = opts.scenario === 'mlo';
	const wiredOnly = opts.scenario === 'wired';
	/* an MLO network as netifd lists it: one interface under both radios (#425) */
	const mld = opts.scenario === 'mld';
	const rx = (base, step) => base + tick * step;

	const board = {
		kernel: '6.6.73',
		hostname: sibling ? 'doc-ap-main' : 'doc-router',
		system: 'ARMv8 Processor rev 4',
		model: 'Example Reference Board',
		board_name: 'example,reference-board',
		release: { distribution: 'OpenWrt', version: '25.12.6', revision: 'r00000-0000000000', target: 'example/generic' }
	};

	const info = {
		localtime: nowS,
		uptime: 86400 + tick * 5,
		load: [ 19660, 16384, 13107 ],
		memory: { total: 536870912, free: 268435456, shared: 2097152, buffered: 25165824, available: 348127232, cached: 62914560 },
		root: { total: 131072, free: 98304, used: 32768, avail: 98304 },
		tmp: { total: 262144, free: 258048, used: 4096, avail: 258048 },
		swap: { total: 0, free: 0 }
	};

	const cpuBusy = 4200 + tick * 60;
	const cpuIdle = 38000 + tick * 440;
	const stat = [
		`cpu  ${cpuBusy} 0 1200 ${cpuIdle} 100 0 80 0 0 0`,
		`cpu0 ${Math.floor(cpuBusy / 2)} 0 600 ${Math.floor(cpuIdle / 2)} 50 0 40 0 0 0`,
		`cpu1 ${Math.floor(cpuBusy / 2)} 0 600 ${Math.floor(cpuIdle / 2)} 50 0 40 0 0 0`
	].join('\n') + '\n';

	const ifaces = sibling ? [
		{
			'interface': 'lan', up: true, proto: 'dhcp', l3_device: 'br-lan', device: 'br-lan', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '192.0.2.2', mask: 24 } ],
			'ipv6-address': [ { address: '2001:db8::2', mask: 64 } ],
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1', metric: 0 } ],
			'dns-server': [ '192.0.2.1' ]
		}
	] : [
		{
			'interface': 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ],
			'ipv6-address': [ { address: '2001:db8:1::10', mask: 64 } ],
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 0 } ],
			'dns-server': [ '203.0.113.53' ]
		},
		{
			'interface': 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ],
			'ipv6-address': [ { address: '2001:db8::1', mask: 64 } ],
			route: [], 'dns-server': []
		},
		{
			'interface': 'iot', up: true, proto: 'static', l3_device: 'br-lan.3', device: 'br-lan.3', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '198.51.100.1', mask: 24 } ],
			'ipv6-address': [], route: [], 'dns-server': []
		}
	];

	const ethDev = (mac, speed, rxb, txb, rxs, txs, carrier) => ({
		devtype: 'ethernet', up: true, carrier: carrier !== false, macaddr: mac, speed: speed || '1000F',
		'link-supported': [ '100baseT-F', '1000baseT-F', '2500baseT-F' ],
		statistics: { rx_bytes: rx(rxb, rxs), tx_bytes: rx(txb, txs), rx_packets: 1000 + tick * 40, tx_packets: 1000 + tick * 30, rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0 }
	});

	const devs = {
		eth1: ethDev('02:00:5E:00:00:01', '2500F', 500000000, 120000000, 2200000, 580000),
		'br-lan': {
			devtype: 'bridge', up: true, carrier: true, macaddr: '02:00:5E:00:00:02',
			'bridge-members': [ 'lan1', 'lan2', 'lan3', 'lan4', 'lan5', 'phy0-ap0', 'phy1-ap0', 'phy2-ap0' ],
			statistics: { rx_bytes: rx(300000000, 900000), tx_bytes: rx(450000000, 1800000) }
		},
		'br-lan.3': {
			devtype: 'vlan', up: true, carrier: true, macaddr: '02:00:5E:00:00:02',
			statistics: { rx_bytes: rx(12000000, 45000), tx_bytes: rx(18000000, 62000) }
		},
		lan1: ethDev('02:00:5E:00:00:11', '2500F', 80000000, 140000000, 480000, 820000),
		lan2: ethDev('02:00:5E:00:00:12', '1000F', 65000000, 92000000, 390000, 640000),
		lan3: ethDev('02:00:5E:00:00:13', '1000F', 42000000, 74000000, 290000, 510000),
		lan4: ethDev('02:00:5E:00:00:14', '1000F', 31000000, 55000000, 210000, 370000),
		lan5: ethDev('02:00:5E:00:00:15', '1000F', 18000000, 24000000, 120000, 180000),
		'phy0-ap0': { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: rx(90000000, 180000), tx_bytes: rx(150000000, 460000) } },
		'phy1-ap0': { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: rx(210000000, 620000), tx_bytes: rx(380000000, 1450000) } },
		'phy2-ap0': { devtype: 'wlan', up: true, carrier: true, statistics: { rx_bytes: rx(60000000, 320000), tx_bytes: rx(110000000, 740000) } }
	};
	const switches = {}, switchState = {};
	if (opts.scenario === 'shared-offload') {
		devs['eth1.3'] = {
			devtype: 'vlan', type: '8021q', parent: 'eth1', up: true, carrier: true,
			statistics: { rx_bytes: rx(12000000, 120000), tx_bytes: rx(18000000, 440000) }
		};
		devs['br-lan']['bridge-members'] = [ 'eth1.3', 'lan1', 'lan2', 'lan3', 'lan4', 'lan5', 'phy0-ap0', 'phy1-ap0', 'phy2-ap0' ];
	}
	if (opts.scenario === 'summary') {
		ifaces[0]['ipv6-address'] = [];
		ifaces.push({ interface: 'wan6', l3_device: 'eth1', up: true, proto: 'dhcpv6', uptime: 121 + tick * 5,
			'ipv6-address': [ { address: '2001:db8:1::10', mask: 64 } ],
			'ipv6-prefix': [ { address: '2001:db8:2::', mask: 56 } ],
			route: [ { target: '::', mask: 0, nexthop: 'fe80::1' } ],
			'dns-server': [ '2001:db8::53' ] });
	}
	if ([ 'multiwan', 'weighted', 'failover', 'preference', 'uplinks' ].includes(opts.scenario)) {
		ifaces.push({
			'interface': 'wanb', up: true, proto: 'dhcp', l3_device: 'eth2.30', device: 'eth2.30',
			'ipv4-address': [ { address: '203.0.113.18', mask: 28 } ],
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.17', metric: 20 } ]
		});
		ifaces[0]['ipv4-address'][0].mask = 28;
		if (opts.scenario === 'preference') ifaces[0].route[0].metric = 10;
		if (opts.scenario === 'failover') {
			ifaces[ifaces.length - 1].interface = 'backup';
			if (tick === 2 || tick === 3) {
				Object.assign(ifaces[0], { up: false, route: [], 'ipv4-address': [], 'ipv6-address': [] });
				devs.eth1.carrier = false;
			}
		}
		devs['eth2.30'] = { ...ethDev('02:00:5E:00:53:82', '10000F', 9000000, 1000000, 88000, 22000), devtype: 'vlan' };
		switches['eth2.30'] = { name: 'switch0', vlan: 30, ports: [ { num: 0, role: 'lan', index: 2, vlans: 1 } ] };
		switchState.switch0 = [ { port: 0, link: true, speed: 1000, duplex: true } ];
	}
	if (wiredOnly) {
		ifaces.push({
			'interface': 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ],
			'ipv6-address': [],
			route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ],
			'dns-server': []
		});
		devs.wg0 = { devtype: 'wireguard', up: true, carrier: true, statistics: { rx_bytes: rx(2500000, 12000), tx_bytes: rx(1800000, 9000) } };
	}
	if (sibling) {
		devs.lan1 = ethDev('02:00:5E:00:00:11', '2500F', 80000000, 140000000, 480000, 820000);
		devs['br-lan']['bridge-members'] = [ 'eth1', 'lan1', 'lan2', 'phy0-ap0', 'phy1-ap0', 'phy2-ap0' ];
	}

	const wifi = wiredOnly ? [] : mlo ? {
		radio0: {
			up: true, config: { band: '2g', channel: '7', htmode: 'EHT20', country: 'US' },
			interfaces: [ { section: 'wifinet0', ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'DocMLO', encryption: 'sae', network: [ 'lan' ] } } ]
		},
		radio1: {
			up: true, config: { band: '5g', channel: '64', htmode: 'EHT160', country: 'US' },
			interfaces: [ { section: 'wifinet1', ifname: 'phy1-ap0', config: { mode: 'ap', ssid: 'DocMLO', encryption: 'sae', network: [ 'lan' ] } } ]
		},
		radio2: {
			up: true, config: { band: '6g', channel: '37', htmode: 'EHT320', country: 'US' },
			interfaces: [ { section: 'wifinet2', ifname: 'phy2-ap0', config: { mode: 'ap', ssid: 'DocMLO', encryption: 'sae', network: [ 'lan' ] } } ]
		},
		radio3: {
			up: false, disabled: true, config: { band: '5g', channel: 'auto', disabled: '1', country: 'US' },
			interfaces: [ { section: 'wifinet3', ifname: 'phy3-ap0', config: { mode: 'ap', ssid: 'DocOff', encryption: 'sae', network: [ 'lan' ] } } ]
		}
	} : {
		radio0: {
			up: true, config: { band: '2g', channel: '6', htmode: 'HE20', country: 'US' },
			interfaces: [ { section: 'wifinet0', ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'DocNet', encryption: 'sae-mixed', network: [ 'lan' ] } } ]
		},
		radio1: {
			up: true, config: { band: '5g', channel: '36', htmode: 'HE80', country: 'US' },
			interfaces: [ { section: 'wifinet1', ifname: 'phy1-ap0', config: { mode: 'ap', ssid: 'DocNet-5G', encryption: 'sae-mixed', network: [ 'lan' ] } } ]
		},
		radio2: {
			up: true, config: { band: '6g', channel: '37', htmode: 'HE160', country: 'US' },
			interfaces: [ { section: 'wifinet2', ifname: 'phy2-ap0', config: { mode: 'ap', ssid: 'DocNet-6G', encryption: 'sae', network: [ 'lan' ] } } ]
		}
	};

	if (mld) {
		wifi.radio0.interfaces[0].ifname = wifi.radio1.interfaces[0].ifname = 'ap-mld0';
		wifi.radio0.interfaces[0].config.ssid = wifi.radio1.interfaces[0].config.ssid = 'DocMLO';
		wifi.radio1.interfaces[0].config.encryption = wifi.radio0.interfaces[0].config.encryption = 'sae';
	}

	const iwinfo = mlo ? {
		'phy0-ap0': { ssid: 'DocMLO', bssid: '02:00:5E:20:00:01', channel: 7, frequency: 2442, htmode: 'NOHT', txpower: 20, noise: -92 },
		'phy1-ap0': { ssid: 'DocMLO', bssid: '02:00:5E:20:00:02', channel: 64, frequency: 6250, htmode: 'NOHT', txpower: 23, noise: -94 },
		'phy2-ap0': { ssid: 'DocMLO', bssid: '02:00:5E:20:00:03', channel: 37, frequency: 6135, htmode: 'NOHT', txpower: 20, noise: -95 }
	} : {
		'phy0-ap0': { ssid: 'DocNet', bssid: '02:00:5E:20:00:01', channel: 6, frequency: 2437, htmode: 'HE20', txpower: 18, signal: -58, noise: -92, quality: 58, quality_max: 70, encryption: { enabled: true, wpa: [ 2, 3 ], authentication: [ 'psk', 'sae' ], ciphers: [ 'ccmp' ] } },
		'phy1-ap0': { ssid: 'DocNet-5G', bssid: '02:00:5E:20:00:02', channel: 36, frequency: 5180, htmode: 'HE80', txpower: 21, signal: -52, noise: -94, quality: 64, quality_max: 70, encryption: { enabled: true, wpa: [ 2, 3 ], authentication: [ 'psk', 'sae' ], ciphers: [ 'ccmp' ] } },
		'phy2-ap0': { ssid: 'DocNet-6G', bssid: '02:00:5E:20:00:03', channel: 37, frequency: 6135, htmode: 'HE160', txpower: 20, signal: -48, noise: -95, quality: 68, quality_max: 70, encryption: { enabled: true, wpa: [ 3 ], authentication: [ 'sae' ], ciphers: [ 'ccmp' ] } }
	};

	const sta = (mac, sig, rxRate, txRate, mhz, rxb, txb, rxs, txs, conn) => ({
		mac, signal: sig + (tick % 2 === 0 ? 0 : -1), noise: -93, inactive: 120, connected_time: conn + tick * 5,
		rx: { rate: rxRate, mcs: 9, he: true, mhz, nss: 2, bytes: rx(rxb, rxs), packets: 5000 + tick * 120 },
		tx: { rate: txRate, mcs: 11, he: true, mhz, nss: 2, bytes: rx(txb, txs), packets: 8000 + tick * 200 }
	});

	const assoc = {
		'phy0-ap0': [
			sta('00:00:5E:00:53:01', -62, 144000, 172000, 20, 4200000, 11000000, 42000, 130000, 4200),
			sta('00:00:5E:00:53:02', -81, 54000, 65000, 20, 1800000, 3900000, 25000, 68000, 1800)
		],
		'phy1-ap0': [
			sta('00:00:5E:00:53:03', -49, 864000, 1201000, 80, 32000000, 96000000, 240000, 720000, 7400),
			sta('00:00:5E:00:53:04', -56, 720000, 960000, 80, 21000000, 64000000, 190000, 540000, 5100),
			sta('00:00:5E:00:53:05', -64, 576000, 720000, 80, 14000000, 41000000, 140000, 390000, 2900),
			sta('00:00:5E:00:53:06', -70, 433000, 520000, 80, 9500000, 29000000, 95000, 260000, 1400)
		],
		'phy2-ap0': [
			sta('00:00:5E:00:53:07', -46, 1728000, 2402000, 160, 48000000, 135000000, 360000, 980000, 3600),
			sta('00:00:5E:00:53:08', -54, 1441000, 1921000, 160, 25000000, 72000000, 185000, 495000, 2200)
		]
	};

	if (mlo) assoc['phy3-ap0'] = null;
	if (mld) {
		assoc['ap-mld0'] = assoc['phy0-ap0'];
		iwinfo['ap-mld0'] = Object.assign({}, iwinfo['phy0-ap0'], { ssid: 'DocMLO', htmode: 'NOHT' });
		devs['ap-mld0'] = devs['phy0-ap0'];
		[ assoc, iwinfo, devs ].forEach(o => { delete o['phy0-ap0']; delete o['phy1-ap0']; });
	}

	const fdbHosts = [
		/* lan1: shared port holding ap-hall + two hosts (VLAN 3 and VLAN 30) */
		{ mac: '02:00:5e:10:00:01', port: 'lan1', bridge: 'br-lan', seen: 1 },
		{ mac: '00:00:5e:00:53:31', port: 'lan1', bridge: 'br-lan', vlan: 3, seen: 2 },
		{ mac: '00:00:5e:00:53:32', port: 'lan1', bridge: 'br-lan', vlan: 30, seen: 4 },
		/* dedicated ports lan2..lan5 so Top talkers gets >= 10 active entries */
		{ mac: '00:00:5e:00:53:33', port: 'lan2', bridge: 'br-lan', seen: 1 },
		{ mac: '00:00:5e:00:53:34', port: 'lan3', bridge: 'br-lan', seen: 3 },
		{ mac: '00:00:5e:00:53:35', port: 'lan4', bridge: 'br-lan', seen: 2 },
		{ mac: '00:00:5e:00:53:36', port: 'lan5', bridge: 'br-lan', seen: 5 }
	];
	if (wiredOnly) {
		ifaces.push({
			'interface': 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ],
			'ipv6-address': [],
			route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ],
			'dns-server': []
		});
		devs.wg0 = { devtype: 'wireguard', up: true, carrier: true, statistics: { rx_bytes: rx(2500000, 12000), tx_bytes: rx(1800000, 9000) } };
	}
	if (sibling) {
		fdbHosts.push({ mac: '02:00:5e:00:00:fe', port: 'eth1', bridge: 'br-lan', seen: 1 });
	}

	const hints = {
		'00:00:5E:00:53:01': { name: 'doc-speaker', ipaddrs: [ '192.0.2.21' ] },
		'00:00:5E:00:53:02': { name: 'doc-cam', ipaddrs: [ '192.0.2.22' ] },
		'00:00:5E:00:53:03': { name: 'doc-laptop', ipaddrs: [ '192.0.2.23' ] },
		'00:00:5E:00:53:04': { name: 'doc-phone', ipaddrs: [ '192.0.2.24' ] },
		'00:00:5E:00:53:05': { name: 'doc-tablet', ipaddrs: [ '192.0.2.25' ] },
		'00:00:5E:00:53:06': { name: 'doc-tv', ipaddrs: [ '192.0.2.26' ] },
		'00:00:5E:00:53:07': { name: 'doc-desk', ipaddrs: [ '192.0.2.27' ] },
		'00:00:5E:00:53:08': { name: 'doc-console', ipaddrs: [ '192.0.2.28' ] },
		'00:00:5E:00:53:31': { name: 'doc-iot-hub', ipaddrs: [ '198.51.100.31' ] },
		'00:00:5E:00:53:32': { name: 'doc-lab-node', ipaddrs: [ '192.0.2.32' ] },
		'00:00:5E:00:53:33': { name: 'doc-nas', ipaddrs: [ '192.0.2.33' ] },
		'00:00:5E:00:53:34': { name: 'vlan_3-bridge', ipaddrs: [ '192.0.2.34' ] },
		'00:00:5E:00:53:35': { name: 'doc-printer', ipaddrs: [ '192.0.2.35' ] },
		'00:00:5E:00:53:36': { name: 'doc-server', ipaddrs: [ '192.0.2.36' ] },
		'02:00:5E:10:00:01': { name: 'doc-ap-hall', ipaddrs: [ '192.0.2.10' ] },
		'02:00:5E:00:00:FE': { name: 'doc-gateway', ipaddrs: [ '192.0.2.1' ] }
	};

	const aps = wiredOnly ? [] : [
		{
			id: '0123456789abcdef', name: 'doc-ap-hall', addr: '192.0.2.10', state: 'ok', at: nowS - 2,
			report: {
				v: 1, at: nowS - 2, hostname: 'doc-ap-hall', model: 'Example AP', mac: '02:00:5e:10:00:01',
				macs: [ '02:00:5e:10:00:01' ],
				radios: [ { id: 'radio0', band: '5g', up: true, channel: 44, width: 80 } ],
				ssids: [ { ifname: 'phy0-ap0', ssid: 'DocNet-5G', freq: 5220, channel: 44, band: '5g' } ],
				stations: [ { mac: '00:00:5e:00:53:41', ifname: 'phy0-ap0', signal: -58, rx_bytes: rx(8000000, 90000), tx_bytes: rx(16000000, 210000) } ],
				wired: [ { mac: '02:00:5e:10:00:02', port: 'lan2', speed: 1000 } ]
			}
		},
		{
			id: 'fedcba9876543210', name: 'doc-ap-den', addr: '192.0.2.11', state: 'ok', at: nowS - 2,
			report: {
				v: 1, at: nowS - 2, hostname: 'doc-ap-den', model: 'Example AP', mac: '02:00:5e:10:00:02',
				macs: [ '02:00:5e:10:00:02' ],
				radios: [ { id: 'radio0', band: '5g', up: true, channel: 149, width: 80 } ],
				ssids: [ { ifname: 'phy0-ap0', ssid: 'DocNet-5G', freq: 5745, channel: 149, band: '5g' } ],
				stations: [ { mac: '00:00:5e:00:53:42', ifname: 'phy0-ap0', signal: -61, rx_bytes: rx(5000000, 75000), tx_bytes: rx(12000000, 160000) } ],
				wired: []
			}
		}
	];
	if (wiredOnly) {
		ifaces.push({
			'interface': 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', uptime: 86400 + tick * 5,
			'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ],
			'ipv6-address': [],
			route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ],
			'dns-server': []
		});
		devs.wg0 = { devtype: 'wireguard', up: true, carrier: true, statistics: { rx_bytes: rx(2500000, 12000), tx_bytes: rx(1800000, 9000) } };
	}
	if (opts.scenario === 'apstats') {
		const report = aps[0].report;
		report.ssids[0].htmode = 'HE80';
		report.ssids[0].txpower = 0;
		Object.assign(report.stations[0], {
			rxPhy: { ht: true, mhz: 20 }, txPhy: { ht: true, mhz: 20 }, rxRate: 72200, txRate: 144400,
			txPackets: 800, txRetries: 400, txFailed: 200
		});
	}
	if (sibling) {
		/* Third AP with no local port -> wired from gateway on its own root lane */
		aps.push({
			id: '1122334455667788', name: 'doc-ap-loft', addr: '192.0.2.12', state: 'ok', at: nowS - 2,
			report: {
				v: 1, at: nowS - 2, hostname: 'doc-ap-loft', model: 'Example AP', mac: '02:00:5e:10:00:03',
				macs: [ '02:00:5e:10:00:03' ],
				radios: [ { id: 'radio0', band: '2g', up: true, channel: 11, width: 20 } ],
				ssids: [ { ifname: 'phy0-ap0', ssid: 'DocNet', freq: 2462, channel: 11, band: '2g' } ],
				stations: [], wired: []
			}
		});
	}

	const wg = {
		wg0: {
			name: 'wg0', listen_port: '51820', public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
			peers: [
				{ name: 'doc-peer-a', public_key: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', endpoint: '198.51.100.40:51820', allowed_ips: [ '198.51.100.41/32' ], latest_handshake: String(nowS - 25), transfer_rx: String(rx(9000000, 48000)), transfer_tx: String(rx(14000000, 72000)) }
			]
		}
	};

	const upnp = {
		rules: [
			{ num: '1', proto: 'TCP', extport: '8443', intaddr: '192.0.2.33', intport: '8443', descr: 'doc-nas @ 192.0.2.33', expires: 3600, host_hint: 'doc-nas' },
			{ num: '2', proto: 'UDP', extport: '51413', intaddr: '192.0.2.23', intport: '51413', descr: 'Example Peer', expires: 1800, host_hint: 'doc-laptop' }
		]
	};

	return { board, info, stat, ifaces, devs, wifi, iwinfo, assoc, fdbHosts, hints, aps, wg, upnp, switches, switchState };
}

function handleUbus(calls, state, opts) {
	const batch = Array.isArray(calls);
	const list = batch ? calls : [ calls ];
	const isFull = list.some(c => c && c.params && c.params[1] === 'network.interface' && c.params[2] === 'dump');
	/* Browser RPCs for one poll arrive separately, in any order. Direct
	   calls without a poll number still advance on the interface dump. */
	if (Number.isSafeInteger(opts.poll) && opts.poll > 0) state.tick = opts.poll;
	else if (isFull) state.tick++;
	const fx = makeFixtures(state, opts);

	const answerOne = req => {
		const id = req.id;
		const [ , obj, method, args = {} ] = req.params || [];
		let res = null;
		if (obj === 'session' && method === 'access') {
			if (!args.object) res = { 'access-group': { 'luci-app-vantage': [ 'read' ] }, ubus: {} };
			else res = { access: true };
			if (!args.object && opts.scenario === 'summary') res['access-group']['luci-mod-status-index'] = [ 'read' ];
			/* four providers of tiles (#308), the replay's */
			if (!args.object && opts.scenario === 'providers')
				for (const g of Object.values(tiles.acl(true))) Object.assign(res.ubus, g.read.ubus);
			if (!args.object && opts.scenario === 'uplinks')
				for (const g of Object.values(uplinks.acl())) Object.assign(res.ubus, g.read.ubus);
		} else if (obj === 'system' && method === 'board') res = fx.board;
		else if (obj === 'system' && method === 'info') res = fx.info;
		else if (obj === 'file' && method === 'read') {
			if (args.path === '/proc/stat') res = { data: fx.stat };
			else if (opts.scenario === 'summary' && args.path === '/proc/sys/net/netfilter/nf_conntrack_count') res = { data: '412\n' };
			else if (opts.scenario === 'summary' && args.path === '/proc/sys/net/netfilter/nf_conntrack_max') res = { data: '4096\n' };
		}
		else if (obj === 'network.interface' && method === 'dump') res = { 'interface': fx.ifaces };
		else if (obj === 'network.device' && method === 'status') res = args.name ? (fx.devs[args.name] || {}) : fx.devs;
		else if (obj === 'luci.vantage' && method === 'wireless') {
			/* Real uhttpd-mod-ubus omits the payload for an empty top-level table (#271). */
			if (opts.scenario === 'wired') return { jsonrpc: '2.0', id, result: [ 0 ] };
			res = fx.wifi;
		}
		else if (obj === 'luci.vantage' && method === 'thermal') res = { zones: [ { name: 'cpu-thermal', temp: 48500 } ] };
		/* a crash 20 minutes before this boot: the System tile's hint and the drawer's rows (a day up: no health card) */
		else if (obj === 'luci.vantage' && method === 'crash') res = { pstore: true, now: fx.info.localtime, crashes: [ { name: 'dmesg-ramoops-0',
			at: fx.info.localtime - fx.info.uptime - 1200, kind: 'oops', reason: 'Oops: Fatal exception in interrupt', fn: 'mt7915_mac_tx_free', module: 'mt7915e' } ] };
		else if (obj === 'luci.vantage' && method === 'wired') res = { hosts: fx.fdbHosts, crowded: false, switches: fx.switches, neighbours: [] };
		else if (obj === 'luci' && method === 'getSwconfigPortState') res = { result: fx.switchState[args.switch] || [] };
		else if (obj === 'luci.vantage' && method === 'routes' && opts.scenario === 'failover')
			res = { routes: [ fx.ifaces[0].up ? { family: 4, dev: 'eth1', metric: 0 } : { family: 4, dev: 'eth2.30', metric: 20 } ], offload: 'none' };
		else if (obj === 'luci.vantage' && method === 'routes' && opts.scenario === 'preference' && state.tick === 2)
			res = { routes: [ { family: 4, dev: 'eth2.30', metric: 3 } ], offload: 'none' };
		else if (obj === 'luci.vantage' && method === 'routes' && (opts.scenario === 'weighted' || opts.scenario === 'uplinks'))
			res = { routes: [ { family: 4, dev: null, metric: 0, multipath: [ { dev: 'eth2.30', weight: 1 }, { dev: 'eth1', weight: 2 } ] } ], offload: 'none' };
		else if (obj === 'luci.vantage' && method === 'routes')
			res = { routes: routes(kernelLookup(fx.ifaces)), offload: opts.offload !== undefined ? opts.offload : (opts.scenario === 'shared-offload' ? 'sw' : 'none') };
		else if (obj === 'luci.vantage' && method === 'proxies') res = { suites: opts.scenario === 'proxies' ? [
			{ id: 'openclash', running: true },
			{ id: 'passwall', running: false },
			{ id: 'sing-box', running: true }
		] : [] };
		else if (obj === 'luci.vantage' && method === 'survey') res = { results: survey(args.device, [
			{ frequency: 2437, noise: -92 }, { frequency: 5180, noise: -94 }, { frequency: 6135, noise: -95 }
		].map(survey_info => ({ survey_info })), name => !!fx.iwinfo[name]) };
		else if (obj === 'luci.vantage' && method === 'stations') res = { stations: {} };
		else if (obj === 'luci.vantage.ports' && method === 'counters') res = { ...NONE, ports: {} };
		else if (obj === 'vantage.collector' && method === 'report') res = opts.scenario === 'apmoves' ? {
			aps: fx.aps,
			moves: [
				{ mac: '00:00:5e:00:53:42', from: '0123456789abcdef', to: 'fedcba9876543210', band: '5g', age: 18 },
				{ mac: '00:00:5e:00:53:42', from: 'fedcba9876543210', to: '0123456789abcdef', band: '5g', age: 85 },
				{ mac: '00:00:5e:00:53:42', from: '0123456789abcdef', to: 'fedcba9876543210', band: '5g', age: 190 }
			],
			moveGaps: [ { age: 420, duration: 120 } ]
		} : { aps: fx.aps };
		else if (obj === 'luci.wireguard' && method === 'getWgInstances') res = fx.wg;
		else if (obj === 'luci.upnp' && method === 'get_status') res = fx.upnp;
		else if (obj === 'luci-rpc' && method === 'getHostHints') res = fx.hints;
		else if (obj === 'iwinfo' && method === 'info') res = fx.iwinfo[args.device] || {};
		else if (obj === 'iwinfo' && method === 'assoclist') {
			if (fx.assoc[args.device] === null) return { jsonrpc: '2.0', id, result: [ 4 ] };
			res = { results: fx.assoc[args.device] || [] };
		}
		else if (obj === 'uci' && method === 'get') res = { values: {} };
		else if (obj === 'umdns' && method === 'hosts') res = {};
		else if (opts.scenario === 'providers' && obj && obj.startsWith('vantage.tile.')) {
			const a = tiles.transform(obj, method, args, true);
			return Object.assign({ jsonrpc: '2.0', id }, a);
		}
		else if (opts.scenario === 'uplinks' && obj && obj.startsWith('vantage.uplink.')) {
			const a = uplinks.transform(obj, method);
			return Object.assign({ jsonrpc: '2.0', id }, a);
		}
		else if (obj && obj.startsWith('hostapd.')) res = {};
		else return { jsonrpc: '2.0', id, result: [ 4 ] };
		return { jsonrpc: '2.0', id, result: [ 0, res ] };
	};

	const out = list.map(answerOne);
	return batch ? out : out[0];
}

function pageHtml(query) {
	const theme = query.get('theme') === 'bootstrap' ? 'bootstrap' : 'vantage';
	const text = query.get('text') || '100';
	const palette = query.get('palette') || '';
	const colors = query.get('colors') || '';
	const scenario = query.get('scenario') || 'router';
	const upnpHold = query.get('upnp_hold') || '';
	const themeHead = theme === 'vantage'
		? `<link rel="stylesheet" href="/luci-static/vantage/vantage.css">\n<script src="/luci-static/vantage/text.js"></script>\n<script src="/luci-static/vantage/palette.js"></script>`
		: `<style>body { margin: 0; padding: 16px; font-family: system-ui, sans-serif; background: #fff; color: #222; }</style>`;
	const darkAttr = query.get('dark') === 'true' ? ' data-darkmode="true"' : query.get('dark') === 'false' ? ' data-darkmode="false"' : '';
	const lookAttrs = darkAttr +
		(palette ? ` data-vt-look-palette="${palette.replace(/[^a-z]/g, '')}"` : '') +
		(colors ? ` data-vt-look-colors="${colors.replace(/[^a-z0-9.: -]/g, '')}"` : '');

	return `<!DOCTYPE html>
<html lang="en" data-vt-theme="dark" data-vt-backdrop="none" data-vt-text="${text}"${lookAttrs}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vantage E2E Harness</title>
${themeHead}
</head>
<body>
<div id="maincontent"></div>
<script>
(function() {
	'use strict';
	var UBUS_URL = '/ubus?scenario=' + encodeURIComponent(${JSON.stringify(scenario)}) + '&upnp_hold=' + encodeURIComponent(${JSON.stringify(upnpHold)});
	window._ = function(s) { return s; };
	window.N_ = function(n, a, b) { return n === 1 ? a : b; };
	if (!String.prototype.format) {
		String.prototype.format = function() {
			var i = 0, args = arguments;
			return this.replace(/%(%|s|d|\\.?\\d*f)/g, function(m, k) {
				if (k === '%') return '%';
				var v = args[i++];
				if (k === 's') return String(v);
				if (k === 'd') return String(Math.trunc(+v));
				var p = /\\.(\\d+)f/.exec(k);
				return (+v).toFixed(p ? +p[1] : 6);
			});
		};
	}

	function appendContent(el, content) {
		if (content == null) return;
		if (Array.isArray(content)) {
			for (var i = 0; i < content.length; i++) appendContent(el, content[i]);
		} else if (content instanceof Node) {
			el.appendChild(content);
		} else if (content !== '') {
			el.appendChild(document.createTextNode(String(content)));
		}
	}

	window.E = function(tag, attrs, content) {
		var el = document.createElement(tag);
		if (attrs && typeof attrs === 'object') {
			Object.keys(attrs).forEach(function(k) {
				var v = attrs[k];
				if (typeof v === 'function') el.addEventListener(k, v);
				else if (v != null) {
					if (k === 'hidden') el.hidden = true;
					else if (k === 'disabled') el.disabled = true;
					else el.setAttribute(k, String(v));
				}
			});
		}
		if (Array.isArray(content) || content instanceof Node) appendContent(el, content);
		else if (content != null) el.textContent = String(content);
		return el;
	};

	var domMod = {
		create: window.E,
		content: function(el, content) {
			while (el.firstChild) el.removeChild(el.firstChild);
			appendContent(el, content);
			return el;
		},
		append: function(el, content) { appendContent(el, content); return el; }
	};

	function makeClass(baseProto, props) {
		function C() {}
		C.prototype = Object.create(baseProto || Object.prototype);
		Object.assign(C.prototype, props || {});
		C.prototype.constructor = C;
		C.extend = function(more) { return makeClass(C.prototype, more); };
		return C;
	}
	var BaseClass = makeClass(Object.prototype, {});
	var ViewClass = BaseClass.extend({});

	var rpcSeq = 1, pollNumber = 1;
	var rpcMod = {
		declare: function(opts) {
			return function() {
				if (window.__vantageRoutesLost && opts.object === 'luci.vantage' && opts.method === 'routes')
					return Promise.reject(new Error('routes unavailable'));
				var params = {};
				var names = opts.params || [];
				for (var i = 0; i < names.length; i++) params[names[i]] = arguments[i];
				var payload = { jsonrpc: '2.0', id: rpcSeq++, method: 'call', params: [ 'e2e00001', opts.object, opts.method, params ] };
				return fetch(UBUS_URL + '&poll=' + pollNumber + (window.__vantageOffload !== undefined ? '&offload=' + encodeURIComponent(window.__vantageOffload === null ? 'null' : window.__vantageOffload) : ''), {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(payload)
				}).then(function(r) { return r.json(); }).then(function(body) {
					if (body && body.error) throw new Error('RPC error ' + body.error.code);
					var res = body && body.result;
					if (!Array.isArray(res)) {
						if (opts.reject) throw new Error('invalid ubus result');
						return null;
					}
					if (opts.reject && res[0] !== 0) throw new Error('ubus code ' + res[0]);
					/* Mirror LuCI's real rpc.js: [0] with no payload resolves to 0. */
					var data = res.length > 1 ? res[1] : res[0];
					if (opts.expect) {
						var ek = Object.keys(opts.expect);
						if (ek.length === 1) {
							var k = ek[0], want = opts.expect[k];
							if (data != null && k !== '') data = data[k];
							if (data == null || Object.prototype.toString.call(data) !== Object.prototype.toString.call(want)) data = want;
						}
					}
					if (opts.filter) return opts.filter(data);
					return data;
				});
			};
		}
	};

	var pollers = [];
	var pollMod = {
		active: function() { return true; },
		add: function(fn, interval) { pollers.push({ fn: fn, interval: interval }); }
	};
	window.__vantageTriggerPoll = function() {
		pollNumber++;
		if (window.__vantageView) window.__vantageView.fullAt = 0;
		var full = pollers[pollers.length - 1];
		return full ? Promise.resolve(full.fn()) : Promise.resolve();
	};

	var uiMod = {
		menu: {
			load: function() {
				var ok = function(title, children) { return { satisfied: true, title: title, children: children || {} }; };
				return Promise.resolve(ok('', {
					admin: ok('Admin', {
						status: ok('Status', { overview: ok('Overview'), wireguard: ok('WireGuard'), processes: ok('Processes'), realtime: ok('Realtime Graphs') }),
						services: ok('Services', Object.assign({ upnp: ok('UPnP') }, ${JSON.stringify(scenario === 'proxies')} ? { openclash: ok('OpenClash') } : {})),
						network: ok('Network', { network: ok('Interfaces'), wireless: ok('Wireless') }),
						system: ok('System', { system: ok('System') })
					})
				}));
			}
		}
	};

	var cache = Object.create(null);
	var builtins = { baseclass: BaseClass, view: ViewClass, dom: domMod, rpc: rpcMod, poll: pollMod, ui: uiMod };

	window.L = {
		env: { resource: '/luci-static/resources', media: ${JSON.stringify(theme === 'bootstrap' ? '/luci-static/bootstrap' : '/luci-static/vantage')}, resource_version: 'e2e', sessionid: 'e2e00001' },
		resource: function(p) { return '/luci-static/resources/' + p; },
		url: function() { return '/cgi-bin/luci/' + Array.prototype.slice.call(arguments).join('/'); },
		bind: function(fn, ctx) { return fn.bind(ctx); },
		resolveDefault: function(p, def) { return Promise.resolve(p).catch(function() { return def; }); },
		require: function(name) {
			if (builtins[name]) return Promise.resolve(builtins[name]);
			if (cache[name]) return cache[name];
			var url = '/luci-static/resources/' + name.replace(/\\./g, '/') + '.js';
			cache[name] = fetch(url).then(function(r) {
				if (!r.ok) throw new Error('Failed to load ' + url + ' (' + r.status + ')');
				return r.text();
			}).then(function(src) {
				var reqs = [], names = [], re = /^'require ([\\w.-]+)(?: as (\\w+))?';$/gm, m;
				while ((m = re.exec(src))) {
					reqs.push(window.L.require(m[1]));
					names.push(m[2] || m[1]);
				}
				return Promise.all(reqs).then(function(vals) {
					var exported = Function.apply(null, names.concat([ src ])).apply(null, vals);
					return typeof exported === 'function' ? new exported() : exported;
				});
			});
			return cache[name];
		}
	};

	window.__vantageReady = window.L.require('view.vantage.overview').then(function(view) {
		window.__vantageView = view;
		return Promise.resolve(view.load()).then(function(data) {
			var root = view.render(data);
			domMod.content(document.getElementById('maincontent'), [ root ]);
			return new Promise(function(resolve) {
				requestAnimationFrame(function() {
					if (typeof view.doLayout === 'function') view.doLayout();
					if (typeof view.drawWires === 'function') view.drawWires();
					requestAnimationFrame(function() { resolve(true); });
				});
			});
		});
	});
})();
</script>
</body>
</html>`;
}

function createServer() {
	const states = new Map();
	/* UPnP answers kept back (?upnp_hold=<id>) until POST /upnp-release?id=<id>:
	   the test says when a late answer comes, not a clock a slow browser can miss */
	const held = new Map(), released = new Set();
	const server = http.createServer((req, res) => {
		const url = new URL(req.url, 'http://127.0.0.1');
		if (url.pathname === '/favicon.ico') {
			res.writeHead(204);
			res.end();
			return;
		}
		if (url.pathname === '/' || url.pathname === '/cgi-bin/luci/admin/dashboard') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(pageHtml(url.searchParams));
			return;
		}
		if (url.pathname === '/upnp-release' && req.method === 'POST') {
			const id = url.searchParams.get('id') || '';
			released.add(id);
			(held.get(id) || []).forEach(answer => answer());
			held.delete(id);
			res.writeHead(204);
			res.end();
			return;
		}
		if (url.pathname === '/ubus' && req.method === 'POST') {
			let body = '';
			req.on('data', c => { body += c; });
			req.on('end', () => {
				try {
					const parsed = JSON.parse(body || '{}');
					const scenario = url.searchParams.get('scenario') || 'router';
					const hold = url.searchParams.get('upnp_hold') || '';
					const key = scenario + ':' + hold;
					if (!states.has(key)) states.set(key, { tick: 0 });
					const isUpnp = !Array.isArray(parsed) && parsed.params && parsed.params[1] === 'luci.upnp';
					const respond = () => {
						const rawOff = url.searchParams.get('offload');
						const offload = rawOff === null ? undefined : rawOff === 'null' ? null : rawOff;
						const out = handleUbus(parsed, states.get(key), { scenario, poll: Number(url.searchParams.get('poll')), offload });
						res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
						res.end(JSON.stringify(out));
					};
					if (isUpnp && hold && !released.has(hold)) held.set(hold, (held.get(hold) || []).concat(respond));
					else respond();
				} catch (e) {
					res.writeHead(400, { 'Content-Type': 'application/json' });
					res.end(JSON.stringify({ error: e.message }));
				}
			});
			return;
		}
		if (url.pathname.startsWith('/luci-static/')) {
			const rel = url.pathname.slice('/luci-static/'.length);
			const ref = req.headers.referer || '';
			const bootstrapOnly = /[?&]theme=bootstrap\b/.test(ref);
			const file = (bootstrapOnly ? null : safeStatic(THEME_STATIC, rel)) || safeStatic(APP_STATIC, rel);
			if (file) {
				const ext = path.extname(file).toLowerCase();
				res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
				if (req.method === 'HEAD') res.end();
				else fs.createReadStream(file).pipe(res);
				return;
			}
		}
		res.writeHead(404, { 'Content-Type': 'text/plain' });
		res.end('Not found');
	});
	return server;
}

if (require.main === module) {
	const portArg = process.argv.indexOf('--port');
	const port = portArg >= 0 ? parseInt(process.argv[portArg + 1], 10) : 0;
	const server = createServer();
	server.listen(port, '127.0.0.1', () => {
		const addr = server.address();
		console.log(`http://127.0.0.1:${addr.port}/`);
	});
}

module.exports = { createServer, handleUbus, makeFixtures };
