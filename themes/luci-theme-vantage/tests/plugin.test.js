'use strict';
const mkTmp = require('./tmpdir');
/* luci-app-vantage's rpcd ucode plugin (root/usr/share/rpcd/ucode/luci.vantage)
   and its replay stand-in (dev/replay/vantage-plugin.js).

   The same cases run through
     - names.js (the view's own checks: validateAlias, normMac),
     - the replay stand-in, always,
     - the real plugin under a host ucode binary, when one is found
       ($UCODE, else `ucode` on PATH; skipped otherwise), with uci and ubus
       replaced by the doubles in tests/ucode/stubs and rpcd's argument
       check emulated by tests/ucode/harness.uc.
   The ucode and JavaScript results must be identical, so the device, the
   replay and the view agree on what a valid name is. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { load } = require('./luci-stub');
const shim = require('../dev/replay/vantage-plugin');

const names = load('vantage.names');
const ROOT = path.join(__dirname, '..');
const PLUGIN = path.join(ROOT, 'luci-app-vantage/root/usr/share/rpcd/ucode/luci.vantage');

/* ------------------------------------------------------------- ucode */

function findUcode() {
	const cands = [ process.env.UCODE ].concat((process.env.PATH || '').split(path.delimiter).map(d => d && path.join(d, 'ucode')));
	for (const c of cands) {
		if (!c) continue;
		try { fs.accessSync(c, fs.constants.X_OK); return c; } catch (e) {}
	}
	return null;
}
const UCODE = findUcode();
const NO_UCODE = UCODE ? false : 'no ucode binary (set UCODE=/path/to/ucode, e.g. an OpenWrt build\'s staging_dir/hostpkg/bin/ucode)';

/* a fake /sys/class/net: br-lan and br-guest with forwarding records
   in brforward (16 bytes each; `entries` is br-lan's count, or both as
   [ lan, guest ]), eth0 without one, phy2g-ap0, a Wi-Fi interface that
   cfg80211 drives (its phy80211), and ra0, one MediaTek's mtwifi drives
   (no phy80211, #124) */
const BRIDGES = [ 'br-lan', 'br-guest' ];
const WIFI_NET = [ 'phy2g-ap0' ];
/* Qualcomm qcawificfg80211's interfaces, named as their uci sections;
   cfg80211 drives them too (phy80211) */
const QCA_NET = [ 'ath0', 'ath1' ];
const NETDEVS = [ 'eth0', 'ra0' ].concat(BRIDGES, WIFI_NET, QCA_NET);
function fakeNet(dir, entries) {
	const net = path.join(dir, 'net'), n = [].concat(entries, 0);
	fs.mkdirSync(path.join(net, 'eth0'), { recursive: true });
	fs.mkdirSync(path.join(net, 'ra0'));
	QCA_NET.forEach(q => fs.mkdirSync(path.join(net, q, 'phy80211'), { recursive: true }));
	WIFI_NET.forEach(w => fs.mkdirSync(path.join(net, w, 'phy80211'), { recursive: true }));
	if (entries !== false) BRIDGES.forEach((b, i) => {
		fs.mkdirSync(path.join(net, b));
		fs.writeFileSync(path.join(net, b, 'brforward'), Buffer.alloc(16 * n[i]));
	});
	return net;
}

/* run cases through a plugin (the real one unless given its source),
   reading its bridges from a fake /sys/class/net with `entries` (default
   3) records on br-lan, and /etc/board.json from `board` (an object, or
   text as it is; none when left out): the harness's spawnSync result.
   The names' file and its override are two paths of the test's: the uci
   double holds the config, the first has its text, written again when a
   case has someone else commit (others); the second is there for a case
   with override */
function spawnUcode(cases, source, entries, board) {
	const dir = mkTmp('vantage-plugin-');
	const file = path.join(dir, 'cases.json');
	const plugin = path.join(dir, 'luci.vantage');
	const boardFile = path.join(dir, 'board.json');
	const namesFile = path.join(dir, 'vantage'), override = path.join(dir, 'override');
	const offloadFile = path.join(dir, 'offload_refcnt');
	const initDir = path.join(dir, 'init.d');
	const procDir = path.join(dir, 'proc');
	const proxyTmp = path.join(dir, 'tmp_etc');
	const proxyVar = path.join(dir, 'var_etc');
	try {
		const src = source == null ? fs.readFileSync(PLUGIN, 'utf8') : source;
		fs.writeFileSync(file, JSON.stringify(cases));
		if (board != null) fs.writeFileSync(boardFile, typeof board === 'string' ? board : JSON.stringify(board));
		const net = fakeNet(dir, entries == null ? 3 : entries);
		fs.writeFileSync(plugin, src.replace(/^const NET = .*$/m, () => 'const NET = ' + JSON.stringify(net) + ';')
			.replace(/^const BOARD = .*$/m, () => 'const BOARD = ' + JSON.stringify(boardFile) + ';')
			.replace(/^const OFFLOAD_REFCNT = .*$/m, () => 'const OFFLOAD_REFCNT = ' + JSON.stringify(offloadFile) + ';')
			.replace(/^const INIT_DIR = .*$/m, () => 'const INIT_DIR = ' + JSON.stringify(initDir) + ';')
			.replace(/^const PROC_DIR = .*$/m, () => 'const PROC_DIR = ' + JSON.stringify(procDir) + ';')
			.replace(/^const PROXY_TMP = .*$/m, () => 'const PROXY_TMP = ' + JSON.stringify(proxyTmp) + ';')
			.replace(/^const PROXY_VAR = .*$/m, () => 'const PROXY_VAR = ' + JSON.stringify(proxyVar) + ';')
			.replace(/^const CONFIG_FILE = .*$/m, () => 'const CONFIG_FILE = ' + JSON.stringify(namesFile) + ';')
			.replace(/^const CONFIG_OVERRIDE = .*$/m, () => 'const CONFIG_OVERRIDE = ' + JSON.stringify(override) + ';'));
		const args = [ '-L', path.join(__dirname, 'ucode/stubs') ];
		const lib = path.join(path.dirname(UCODE), '../lib/ucode');
		if (fs.existsSync(lib)) args.push('-L', lib);
		args.push('-D', 'PLUGIN=' + plugin, '-D', 'CASES=' + file, '-D', 'NET=' + net, '-D', 'VANTAGE_FILE=' + namesFile, '-D', 'OVERRIDE=' + override, '-D', 'OFFLOAD_FILE=' + offloadFile, path.join(__dirname, 'ucode/harness.uc'));
		return spawnSync(UCODE, args, { encoding: 'utf8' });
	} finally {
		for (const f of [ file, plugin, boardFile, namesFile, override, offloadFile ].concat(BRIDGES.map(b => path.join(dir, 'net', b, 'brforward')))) if (fs.existsSync(f)) fs.unlinkSync(f);
		for (const d of BRIDGES.map(b => 'net/' + b).concat(WIFI_NET.map(w => 'net/' + w + '/phy80211'), WIFI_NET.map(w => 'net/' + w), QCA_NET.map(q => 'net/' + q + '/phy80211'), QCA_NET.map(q => 'net/' + q), [ 'net/ra0', 'net/eth0', 'net', '' ])) if (fs.existsSync(path.join(dir, d))) fs.rmdirSync(path.join(dir, d));
	}
}

/* the bridges' sysfs brforward as the kernel would hold it beside an
   rtnl-shaped dump: a 16-byte record (MAC, port number, is_local, ageing
   in 1/100 s, the port number's high byte) for each entry a bridge
   learned or owns, the switches' copies (self) left out. opts.age: every
   record's ageing instead of the dump's; opts.be: written big-endian, as
   on a big-endian router. { bridge: base64 } for the harness */
const PORT_NO = { lan1: 1, lan2: 2, 'phy2g-ap0': 3, eth0: 4 };
function brforward(list, opts) {
	const o = opts || {}, out = {};
	for (const b of BRIDGES) {
		const recs = (Array.isArray(list) ? list : []).filter(n => n && typeof n === 'object' && !Array.isArray(n) && n.master === b &&
			typeof n.lladdr === 'string' && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(n.lladdr) && !(n.flags & 0x02));
		const buf = Buffer.alloc(16 * recs.length);
		recs.forEach((n, i) => {
			n.lladdr.split(':').forEach((x, j) => buf[16 * i + j] = parseInt(x, 16));
			buf[16 * i + 6] = PORT_NO[n.dev] || 9;
			buf[16 * i + 7] = (n.state & 0x80) ? 1 : 0;
			const u = n.cacheinfo && n.cacheinfo.updated;
			const age = o.age != null ? o.age : (Number.isInteger(u) && u >= 0 ? u : 0);
			if (o.be) buf.writeUInt32BE(age, 16 * i + 8); else buf.writeUInt32LE(age, 16 * i + 8);
		});
		out[b] = buf.toString('base64');
	}
	return out;
}

/* one case through the real plugin with `entries` records on br-lan: its reply */
function spawnUcodeReply(c, entries) {
	const r = spawnUcode([ c ], null, entries);
	assert.equal(r.status, 0, r.stderr);
	return JSON.parse(r.stdout)[0].reply;
}

/* run cases through the real plugin: [ { status, reply, sections,
   committed } ]; a wired case's bridges hold what its dump has */
function runUcode(cases, source) {
	const r = spawnUcode(cases.map(c => c.method === 'wired' && (Array.isArray(c.fdb) || c.fdb === null) && !c.brforward ? Object.assign({ brforward: brforward(c.fdb) }, c) : c), source);
	assert.equal(r.status, 0, r.stderr);
	return JSON.parse(r.stdout);
}

/* the stand-in's wired reply: the neighbours only where it has some, on
   the fake /sys/class/net's plain devices */
function wiredShim(c) {
	const nbs = shim.neighbours(c.neigh ?? null, d => !BRIDGES.includes(d) && !WIFI_NET.includes(d));
	const reply = {};
	reply.hosts = shim.wired(c.fdb ?? null, reply);
	return Object.assign(reply, nbs.length ? { neighbours: nbs } : {});
}

/* the same cases through the stand-in, with a cursor that behaves like
   the ucode test double (a new section under the name it is given) */
function runShim(cases) {
	return cases.map(c => {
		const orig = JSON.parse(JSON.stringify(c.sections || []));
		let sections = JSON.parse(JSON.stringify(orig)), committed = false, reverted = false;
		const find = sid => sections.find(s => s['.name'] === sid);
		const cursor = {
			sections: () => sections.map(s => Object.assign({}, s)),
			add: (type, sid) => { assert.ok(/^[A-Za-z0-9_]+$/.test(sid) && !find(sid), 'a new section\'s name: ' + sid); sections.push({ '.name': sid, '.type': type, '.anonymous': false }); return sid; },
			set: (sid, opt, v) => { const s = find(sid); if (s) s[opt] = v; },
			del: (sid, opt) => { if (opt != null) { const s = find(sid); if (s) delete s[opt]; } else sections = sections.filter(s => s['.name'] !== sid); },
			commit: () => { if (c.fail_commit) return false; committed = true; return true; },
			revert: () => { reverted = true; }
		};
		if (!Object.prototype.hasOwnProperty.call(shim.POLICY, c.method)) return { status: 3, reply: null, sections: orig, committed, reverted };
		if (!shim.argsOk(c.method, c.args)) return { status: 2, reply: null, sections: orig, committed, reverted };
		const reply = c.method === 'wireless'
			? shim.wirelessReply((c.ubus || {})['network.wireless status'] ?? null, c.wireless_uci ?? null, d => NETDEVS.includes(d), c.ifaces ?? null)
			: c.method === 'wired' ? wiredShim(c)
			: c.method === 'routes' ? { routes: shim.routes(c.lookup ?? null), offload: shim.offload(Object.prototype.hasOwnProperty.call(c, 'firewall_uci') ? c.firewall_uci : [], c.offload_refcnt == null ? null : String(c.offload_refcnt)) }
			: c.method === 'proxies' ? { suites: shim.proxies((c.ubus || {})['service list'] ?? null) }
			: c.method === 'survey' ? { results: shim.survey((c.args || {}).device, (c.survey && typeof c.survey === 'object') ? c.survey[(c.args || {}).device] : null, d => WIFI_NET.includes(d)) }
			: c.method === 'stations' ? { stations: shim.stations((c.args || {}).device, (c.args || {}).macs, c.wireless_uci ?? null, d => NETDEVS.includes(d),
				d => WIFI_NET.includes(d) || QCA_NET.includes(d), mac => stationReply(c, (c.args || {}).device, mac)) }
			: c.method === 'set_quiet' ? shim.setQuiet(cursor, c.args || {})
			: c.method === 'set_port' ? shim.setPort(cursor, c.args || {})
			: shim.setAlias(cursor, c.args || {});
		return { status: 0, reply, sections: committed ? sections : orig, committed, reverted };
	});
}

/* a station's GET_STATION reply in a case, as the nl80211 double gives
   it: none ('no stations') or 'never asked' stop the run */
function stationReply(c, dev, mac) {
	const r = c.stations === undefined ? 'no stations' : ((c.stations || {})[dev] || {})[mac];
	if (r === 'no stations' || r === 'never asked') throw new Error(`station ${mac} of ${dev} where none may be asked`);
	return r === undefined ? null : r;
}

/* ucode prints null object members; JSON.stringify keeps them too, but
   ucode has no undefined: normalise both through JSON */
const norm = v => JSON.parse(JSON.stringify(v));

/* -------------------------------------------------------------- cases */

const MAC = '00:00:5e:00:53:21';
const client = (sid, mac, name, icon) => Object.assign({ '.name': sid, '.type': 'client', '.anonymous': true, mac, name }, icon ? { icon } : {});
const quietSec = (sid, mac) => ({ '.name': sid, '.type': 'quiet', '.anonymous': true, mac });
const portSec = (sid, device, name, icon) => Object.assign({ '.name': sid, '.type': 'port', '.anonymous': true, device, name }, icon ? { icon } : {});
/* a section the plugin made: under a name, as it sets it */
const named = s => Object.assign({}, s, { '.anonymous': false });

/* names: [ input, ok, value ] as validateAlias sees them */
const NAMES = [
	[ 'TV', true, 'TV' ],
	[ '  Hall   printer ', true, 'Hall printer' ],
	[ 'Hall\u00a0\u2003 printer', true, 'Hall printer' ],
	[ '', true, '' ],
	[ '   ', true, '' ],
	[ 'x'.repeat(48), true, 'x'.repeat(48) ],
	[ 'x'.repeat(49), false ],
	[ '\u{1F4FA}'.repeat(48), true, '\u{1F4FA}'.repeat(48) ],
	[ '\u{1F4FA}'.repeat(49), false ],
	[ ' '.repeat(40) + 'y'.repeat(48) + ' '.repeat(40), true, 'y'.repeat(48) ],
	[ ' '.repeat(300) + 'y' + ' '.repeat(100), false ],
	/* the raw cap in its largest form: 384 units that take three bytes each */
	[ '\u3000'.repeat(336) + '\u4e2d'.repeat(48), true, '\u4e2d'.repeat(48) ],
	[ '\u3000'.repeat(337) + '\u4e2d'.repeat(48), false ],
	[ 'Café über 中文', true, 'Café über 中文' ],
	[ '<img src=x onerror=alert(1)>', true, '<img src=x onerror=alert(1)>' ],
	[ '\u{1F468}\u200d\u{1F4BB} desk', true, '\u{1F468}\u200d\u{1F4BB} desk' ],
	[ 'a\tb', false ], [ 'a\nb', false ], [ 'a\rb', false ], [ 'a\u001bb', false ], [ 'a\u007fb', false ],
	[ 'a\u0085b', false ], [ 'a\u009fb', false ], [ 'evil\u202etxt', false ], [ 'a\u200bb', false ],
	[ 'a\u200eb', false ], [ 'a\u2066b', false ], [ 'a\u2028b', false ], [ 'a\ufeffb', false ], [ 'a\u00adb', false ],
	[ 'a\u{E0041}b', false ], [ 'a\ufe00b', false ], [ 'a\u3164b', false ]
];

const MACS = [ '00:00:5E:00:53:21', '00-00-5e-00-53-21', '0000.5e00.5321', '00005E005321', ' 00:00:5e:00:53:21\t',
	'00:00:5e:00:53', '00:00:5e:00:53:21:00', '00:00:5e:00:53:2g', '00:00-5e:00:53:21', '00:00:5e:00:53:21\n; rm', '0:0:5e:0:53:21',
	'01:00:5e:00:53:21', 'ff:ff:ff:ff:ff:ff', '02:00:5E:00:53:0F', '' ];

const SECRETS = { key: 'SECRET-PSK-1', sae_password: 'SECRET-SAE-2', auth_secret: 'SECRET-RADIUS-3', acct_secret: 'SECRET-RADIUS-4',
	r0kh: [ '02:00:5e:00:53:01,nas,SECRET-R0KH-5' ], r1kh: [ '02:00:5e:00:53:01,02:00:5e:00:53:01,SECRET-R1KH-6' ],
	password: 'SECRET-EAP-7', identity: 'SECRET-ID-8', key1: 's:SECRET-WEP-9', priv_key_pwd: 'SECRET-10' };

const WIRELESS = {
	radio0: {
		up: true, pending: false, autostart: true, disabled: false, retry_setup_failed: false,
		config: { disabled: false, type: 'mac80211', channel: '6', band: '2g', htmode: 'EHT20', country: 'US', path: 'platform/soc@0/x', txpower: 20, channels: [ '1', '6' ] },
		interfaces: [
			{ section: 'default_radio0', ifname: 'phy2g-ap0', vlans: [], stations: [],
				config: Object.assign({ network: [ 'lan' ], device: 'radio0', mode: 'ap', ssid: 'Home', encryption: 'sae-mixed+ccmp', ieee80211w: 1, macaddr: '02:00:5E:00:53:A0', hidden: '1', ieee80211r: true }, SECRETS) },
			{ section: 'sta0', ifname: 'phy2g-sta0',
				config: Object.assign({ network: 'wwan', mode: 'sta', ssid: 'Upstream', encryption: 'wpa2+ccmp key=SECRET-11' }, SECRETS) },
			'junk'
		]
	},
	'bad name': { up: true },
	radio1: 'junk'
};

/* uci wireless of firmware without netifd's network.wireless object,
   shaped like GL.iNet's mtkwifi config (MediaTek MT7990, issue #60) */
const dev = (name, band, channel, htmode, extra) => Object.assign({ '.name': name, '.type': 'wifi-device', type: 'mtkwifi', txpower: '100', band, channel, htmode, disabled: '0' }, extra);
const wif = (name, device, ifname, extra) => Object.assign({ '.name': name, '.type': 'wifi-iface', device, ifname, mode: 'ap', network: 'lan', disabled: '0', hidden: '0' }, SECRETS, extra);
const MTK = [
	dev('MT7990_1_1', '2g', '11', 'EHT20'),
	wif('ra0', 'MT7990_1_1', 'ra0', { ssid: 'Home', encryption: 'psk2+ccmp', ieee80211w: '1' }),
	dev('MT7990_1_2', '5g', '48', 'EHT80'),
	wif('rai0', 'MT7990_1_2', 'rai0', { ssid: 'Home', encryption: 'sae-mixed', ieee80211w: '1' }),
	dev('MT7990_1_3', '6g', 'auto', 'EHT160'),
	wif('rax0', 'MT7990_1_3', 'rax0', { ssid: 'Home', encryption: 'sae', ieee80211w: '2' }),
	wif('guest2g', 'MT7990_1_1', 'ra1', { ssid: 'Guest', encryption: 'psk2+ccmp', disabled: '1' }),
	wif('wlanmld2g', 'MT7990_1_1', 'ra2', { ssid: 'Home MLO', encryption: 'sae', mld: 'mld0', network: ' lan  guest ' }),
	wif('bbss5g', 'MT7990_1_2', 'rai4', { ssid: 'Backhaul', disabled: '1' }),
	wif('wlanmldguest5g', 'MT7990_1_2', 'rai4', { ssid: 'Guest MLO', encryption: 'sae' }),
	wif('again5g', 'MT7990_1_2', 'rai4', { ssid: 'Same name' }),
	wif('noname', 'MT7990_1_2', null, { ssid: 'No ifname' }),
	wif('badname', 'MT7990_1_2', 'ra0; reboot', { ssid: 'Bad ifname' }),
	wif('orphan', 'radio9', 'ra9', { ssid: 'No radio' }),
	{ '.name': 'mld0', '.type': 'wifi-mld', ssid: 'Home MLO', key: 'SECRET-MLD-12' },
	wif('bsta5g', 'MT7990_1_2', 'apclii0', { mode: 'sta', disabled: '1' }),
	dev('MT7990_off', '2g', '1', 'EHT20', { disabled: '1' }),
	dev('bad radio', '5g', '36', 'EHT80')
];
/* disabled as the init scripts read it (config_get_bool): a section
   switched off with 'true' or 'yes' claims no ifname, so it cannot stand
   in for the open network that is on air */
const BOOLS = [
	dev('r_on', '5g', '36', 'EHT80', { disabled: 'off' }),
	wif('old', 'r_on', 'rai4', { ssid: 'Old', encryption: 'sae', disabled: 'true' }),
	wif('off', 'r_on', 'rai4', { ssid: 'Off', encryption: 'sae', disabled: 'yes' }),
	wif('gone', 'r_on', 'rai4', { ssid: 'Gone', encryption: 'sae', disabled: 'on' }),
	wif('unused', 'r_on', 'rai4', { ssid: 'Unused', encryption: 'sae', disabled: 'enabled' }),
	wif('open', 'r_on', 'rai4', { ssid: 'Open', encryption: 'none' }),
	wif('kept', 'r_on', 'rai5', { ssid: 'Kept', encryption: 'psk2', disabled: 'no' }),
	wif('upper', 'r_on', 'rai6', { ssid: 'Upper', encryption: 'psk2', disabled: 'TRUE' }),
	dev('r_true', '2g', '1', 'EHT20', { disabled: 'true' }),
	dev('r_yes', '6g', '37', 'EHT160', { disabled: 'yes' }),
	dev('r_no', '2g', '6', 'EHT20', { disabled: 'false' })
];

/* uci wireless of Qualcomm's qcawificfg80211 (QSDK firmware such as
   QWRT): wifi-iface sections named after their interface with no ifname,
   and htmode HT20 to HT160 whatever the standard, which hwmode carries */
const qdev = (name, hwmode, htmode, channel) => ({ '.name': name, '.type': 'wifi-device', type: 'qcawificfg80211', hwmode, htmode, channel, country: 'US', macaddr: '02:00:5E:00:53:C0' });
const qwif = (name, device, extra) => Object.assign({ '.name': name, '.type': 'wifi-iface', device, mode: 'ap', network: 'lan' }, SECRETS, extra);
const QCA = [
	qdev('wifi0', '11axa', 'HT160', '44'),
	qwif('ath0', 'wifi0', { ssid: 'Home', encryption: 'psk2+ccmp' }),
	qdev('wifi1', '11axg', 'HT40', 'auto'),
	qwif('ath1', 'wifi1', { ssid: 'Home', encryption: 'psk-mixed' }),
	qwif('ath9', 'wifi0', { ssid: 'Not created' }),
	qwif('guest', 'wifi1', { ssid: 'Taken', ifname: 'ath1' }),
	qdev('wifi2', '11ac', 'HT80', '149'),
	qwif('ath2', 'wifi2', { ssid: 'Off', disabled: '1' }),
	qdev('wifi3', '11ng', 'VHT80', '1')
];

/* a route lookup's answer as ucode's rtnl gives it (RTM_GETROUTE with
   RTM_F_FIB_MATCH, one a family): the route that matched, no dst on a
   default, priority its metric; false is the kernel's error (no route),
   null a request not sent */
const rt = (family, oif, priority, extra) => Object.assign({ family, tos: 0, protocol: 4, scope: 0, type: 1, flags: 0, table: 254 },
	oif == null ? {} : { oif }, priority == null ? {} : { priority }, extra);
const LOOKUPS = {
	both: { 2: rt(2, 'eth0', null, { gateway: '192.0.2.1' }), 10: rt(10, 'eth0', 1024, { gateway: 'fe80::1' }) },
	tunnel: { 2: rt(2, 'wg0', 0), 10: false },
	def1: { 2: rt(2, 'tun0', 0, { dst: '128.0.0.0/1' }), 10: false },     /* OpenVPN's redirect-gateway def1: not a default */
	ownTable: { 2: rt(2, 'wg1', 0, { table: 100 }), 10: false },
	blackhole: { 2: rt(2, 'lo', 0, { type: 6 }), 10: false },
	multipath: { 2: rt(2, null, 5, { multipath: [ { dev: 'eth0' }, { dev: 'eth9' } ] }), 10: false },
	weighted: { 2: rt(2, null, 0, { multipath: [
		{ dev: 'eth9', weight: 1, gateway: '192.0.2.1', realm: 7 }, { dev: 'eth0', weight: 2, onlink: true }
	] }), 10: false },
	oddDev: { 2: rt(2, 'bad name!', -3), 10: false },
	notSent: { 2: rt(2, 'eth0', 0), 10: null },
	junk: { 2: 'x', 10: 7 }
};

/* the bridge forwarding database as ucode's rtnl dumps it (RTM_GETNEIGH,
   AF_BRIDGE): learned hosts are kept, everything else is left out */
const fdb = (lladdr, dev, extra) => Object.assign({ family: 7, dev, master: 'br-lan', lladdr, state: 0x02, flags: 0,
	cacheinfo: { confirmed: 0, used: 0, updated: 1234, refcnt: 0 } }, extra);
const FDB = [
	fdb('00:00:5e:00:53:01', 'lan1'),
	fdb('00:00:5e:00:53:02', 'lan2', { vlan: 10, cacheinfo: { updated: 30099 } }),
	fdb('00:00:5e:00:53:03', 'lan2', { state: 0x40 }),                          /* static: never heard */
	fdb('00:00:5E:00:53:04', 'phy2g-ap0', { vlan: 4095, cacheinfo: { updated: -5 } }),
	fdb('00:00:5e:00:53:05', 'eth0', { master: 'br-guest', state: 0x04, cacheinfo: null }),
	fdb('00:00:5e:00:53:10', 'lan1', { state: 0x80 }),                          /* the bridge's own */
	fdb('00:00:5e:00:53:11', 'lan1', { master: null, flags: 0x02 }),           /* the switch's copy */
	fdb('01:00:5e:90:10:01', 'lan1'),                                          /* a group address */
	fdb('00:00:5e:00:53:12', 'lan1; reboot'),
	fdb('00:00:5e:00:53:13', 'lan1', { master: 'br lan' }),
	fdb('00:00:5e:00:53:14', 'a-port-name-too-long'),
	fdb('00:00:5e:00:53:15', 'lan1', { state: true }),
	fdb('not a mac', 'lan1'),
	'junk', null, [ 'lan1' ]
];
const FDB_MANY = Array.from({ length: 600 }, (_, i) => fdb('02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'lan1'));
const FDB_UPLINK = Array.from({ length: 700 }, (_, i) => fdb('02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'eth0'))
	.concat([ fdb('00:00:5e:00:53:31', 'lan1'), fdb('00:00:5e:00:53:32', 'lan2') ]);

/* the kernel's neighbours as ucode's rtnl dumps a family (RTM_GETNEIGH,
   AF_INET or AF_INET6), keyed by family as the test double wants them:
   on a device that is no bridge, no Wi-Fi interface and no VLAN on one,
   the hosts confirmed within 300 s are kept, each once a device */
const nb = (lladdr, dev, confirmed, extra) => Object.assign({ family: 2, dev, state: 0x02, flags: 0, type: 1, dst: '192.0.2.9', lladdr,
	cacheinfo: { confirmed, used: 0, updated: 0, refcnt: 0 }, probes: 0 }, extra);
const nb6 = (lladdr, dev, confirmed, extra) => nb(lladdr, dev, confirmed, Object.assign({ family: 10, dst: '2001:db8::9' }, extra));
const NEIGH = {
	2: [
		nb('00:00:5e:00:53:41', 'eth0', 1234),
		nb('00:00:5E:00:53:42', 'eth0', 29999, { state: 0x04 }),               /* stale, answered 299 s ago */
		nb('00:00:5e:00:53:43', 'eth0', 30000, { state: 0x04 }),               /* 300 s: too long ago */
		nb('00:00:5e:00:53:44', 'eth2', 0, { state: 0x08 }),                   /* a device the fake sysfs has not: plain */
		nb('00:00:5e:00:53:45', 'br-lan', 100),                                /* a bridge's: its forwarding table has them */
		nb('00:00:5e:00:53:46', 'br-guest', 100),
		nb('00:00:5e:00:53:52', 'br-lan.20', 100),                             /* a VLAN on a bridge: the bridge's table has them too */
		nb('00:00:5e:00:53:53', 'phy2g-ap0.3', 100),                           /* a VLAN on a Wi-Fi interface */
		nb('00:00:5e:00:53:54', 'eth0.3', 100),                                /* a VLAN on an adapter: a network without a bridge */
		nb('00:00:5e:00:53:47', 'phy2g-ap0', 100),                             /* a station */
		nb('00:00:5e:00:53:48', 'eth0', 100, { state: 0x80 }),                 /* permanent */
		nb('00:00:5e:00:53:49', 'eth0', 100, { state: 0x40 }),                 /* a device without ARP */
		nb('00:00:5e:00:53:4a', 'eth0', 100, { state: 0x20 }),                 /* failed */
		nb('00:00:5e:00:53:4b', 'eth0', 100, { state: 0 }),
		nb('01:00:5e:90:10:02', 'eth0', 100),                                  /* a group address */
		nb('00:00:5e:00:53:4c', 'eth0; reboot', 100),
		nb('00:00:5e:00:53:4d', 'eth0', -1),
		nb('00:00:5e:00:53:4e', 'eth0', 1.5),
		nb('00:00:5e:00:53:4f', 'eth0', 100, { cacheinfo: null }),
		nb('00:00:5e:00:53:50', 'eth0', 100, { cacheinfo: [ 100 ] }),
		nb('00:00:5e:00:53:51', 'eth0', 100, { state: '2' }),
		nb('not a mac', 'eth0', 100),
		'junk', null, [ 'eth0' ]
	],
	10: [
		nb6('00:00:5e:00:53:41', 'eth0', 299),                                 /* its IPv6 address, confirmed later: one host */
		nb6('00:00:5e:00:53:42', 'eth0', 40000, { state: 0x04 }),              /* an old entry of a host confirmed since */
		nb6('00:00:5e:00:53:43', 'eth2', 500, { state: 0x10 }),                /* a MAC on another device: a row of its own */
		nb6('00:00:5e:00:53:41', 'eth2', 700),                                 /* also beside its row on eth0 */
		nb6('00:00:5e:00:53:55', 'eth0', 100, { dst: '2001:db8::55' }),                /* a host with IPv6 alone */
		nb6('01:00:5e:90:10:03', 'eth0', 100, { state: 0x40, dst: 'ff02::1' })
	]
};
const mac6 = i => '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0');
const NEIGH_CASES = [
	{ method: 'wired', fdb: FDB, neigh: NEIGH },
	{ method: 'wired', fdb: null, neigh: NEIGH },
	/* a dump that failed, one that is no list: no neighbours, the bridges' hosts as ever */
	{ method: 'wired', fdb: FDB, neigh: { 2: null, 10: 'junk' } },
	/* 128 a device and 512 in all; a host already listed still takes its later answer */
	{ method: 'wired', fdb: null, neigh: { 2: Array.from({ length: 200 }, (_, i) => nb(mac6(i), 'eth0', 5000)), 10: [ nb6(mac6(0), 'eth0', 100), nb6(mac6(199), 'eth0', 100) ] } },
	{ method: 'wired', fdb: null, neigh: { 2: Array.from({ length: 640 }, (_, i) => nb(mac6(i), 'eth' + (i % 5), 5000)), 10: [] } }
];

const BEHAVIOUR = [
	/* add, one section per MAC, icon handling */
	{ method: 'set_alias', args: { mac: '00-00-5E-00-53-21', name: '  TV  ', icon: 'tv' } },
	{ method: 'set_alias', args: { mac: MAC, name: 'TV' } },
	{ method: 'set_alias', args: { mac: MAC, name: 'TV', icon: '' } },
	{ method: 'set_alias', args: { mac: MAC, name: 'TV', icon: 'rocket' } },
	{ method: 'set_alias', sections: [ client('cfgold', MAC, 'Old', 'tv') ], args: { mac: MAC, name: 'New', icon: 'phone' } },
	{ method: 'set_alias', sections: [ client('cfgold', MAC, 'Old', 'tv') ], args: { mac: MAC, name: 'New', icon: '' } },
	/* duplicates from before (two tabs, the old raw uci writes): one survives */
	{ method: 'set_alias', sections: [ client('a', MAC, 'One'), client('b', '00-00-5E-00-53-21', 'Two'), client('c', '00:00:5e:00:53:22', 'Other') ], args: { mac: MAC, name: 'Only' } },
	{ method: 'set_alias', sections: [ client('a', MAC, 'One'), client('b', MAC.toUpperCase(), 'Two'), client('c', '00:00:5e:00:53:22', 'Other') ], args: { mac: MAC, name: '' } },
	{ method: 'set_alias', sections: [ client('c', '00:00:5e:00:53:22', 'Other') ], args: { mac: MAC, name: '' } },
	{ method: 'set_alias', args: { mac: MAC } },
	/* refusals */
	{ method: 'set_alias', args: { mac: '01:00:5e:00:53:21', name: 'Group' } },
	{ method: 'set_alias', args: { name: 'No MAC' } },
	{ method: 'set_alias', args: { mac: MAC, name: 'a\u202eb' } },
	{ method: 'set_alias', args: { mac: MAC, name: 'x'.repeat(49) } },
	{ method: 'set_alias', args: { mac: MAC, name: 'TV' }, fail_commit: true },
	/* rpcd's argument check */
	{ method: 'set_alias', args: { mac: MAC, name: 'TV', icon: 5 } },
	{ method: 'set_alias', args: { mac: MAC, name: [ 'TV' ] } },
	{ method: 'set_alias', args: { mac: MAC, name: 'TV', section: 'x' } },
	{ method: 'nope', args: {} },
	/* the cap: a new MAC is refused at 512 client sections, an existing one is updated */
	(() => { const s = []; for (let i = 0; i < 512; i++) s.push(client('s' + i, '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'n' + i)); return { method: 'set_alias', sections: s, args: { mac: MAC, name: 'One too many' } }; })(),
	(() => { const s = []; for (let i = 0; i < 512; i++) s.push(client('s' + i, '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'n' + i)); return { method: 'set_alias', sections: s, args: { mac: '02:00:5e:00:00:07', name: 'Renamed' } }; })(),
	/* wireless */
	{ method: 'wireless', ubus: { 'network.wireless status': WIRELESS } },
	{ method: 'wireless', ubus: {} },
	{ method: 'wireless', args: { device: 'radio0' } },
	/* no network.wireless object: the config stands in; netifd's status
	   wins whenever it answers */
	{ method: 'wireless', ubus: {}, wireless_uci: MTK },
	{ method: 'wireless', ubus: { 'network.wireless status': WIRELESS }, wireless_uci: MTK },
	{ method: 'wireless', ubus: {}, wireless_uci: BOOLS },
	/* wired: the bridges' learned hosts */
	{ method: 'wired', fdb: FDB },
	{ method: 'wired', fdb: null },
	{ method: 'wired', fdb: FDB_MANY },
	{ method: 'wired', args: { port: 'lan1' } },
	/* netifd answers but skipped every radio: the config as well */
	{ method: 'wireless', ubus: { 'network.wireless status': {} }, wireless_uci: MTK },
	/* the uplink's port full of upstream hosts leaves room for the others */
	{ method: 'wired', fdb: FDB_UPLINK },
	/* routes: the route lookups' answers */
	{ method: 'routes', lookup: LOOKUPS.both },
	{ method: 'routes', lookup: LOOKUPS.tunnel },
	{ method: 'routes', lookup: LOOKUPS.def1 },
	{ method: 'routes', lookup: LOOKUPS.ownTable },
	{ method: 'routes', lookup: LOOKUPS.blackhole },
	{ method: 'routes', lookup: LOOKUPS.multipath },
	{ method: 'routes', lookup: LOOKUPS.weighted },
	...[ 0, -1, 257, 1.5, '2', null ].map(weight => ({ method: 'routes', lookup: {
		2: rt(2, null, 0, { multipath: [ { dev: 'eth0', weight: 1 }, { dev: 'eth9', weight } ] }), 10: false
	} })),
	{ method: 'routes', lookup: LOOKUPS.oddDev },
	{ method: 'routes', lookup: LOOKUPS.notSent },
	{ method: 'routes', lookup: LOOKUPS.junk },
	{ method: 'routes', lookup: LOOKUPS.both, args: { table: 100 } },
	/* routes.offload (#166): firewall defaults + kernel module refcnt */
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: null },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '1' } ] },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '1', flow_offloading_hw: '1' } ] },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '0', flow_offloading_hw: '1' } ] },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: 'maybe' } ] },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '1' } ], offload_refcnt: '0\n' },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '0' } ], offload_refcnt: '1\n' },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: [ { '.type': 'defaults', flow_offloading: '1', flow_offloading_hw: '1' } ], offload_refcnt: '2\n' },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: null, offload_refcnt: '0\n' },
	{ method: 'routes', lookup: LOOKUPS.both, firewall_uci: null, offload_refcnt: '1\n' },
	/* set_quiet (#110): one quiet section per muted MAC, beside the names */
	{ method: 'set_quiet', args: { mac: '00-00-5E-00-53-21', quiet: true } },
	{ method: 'set_quiet', sections: [ client('a', MAC, 'TV'), quietSec('q', MAC) ], args: { mac: MAC, quiet: true } },
	{ method: 'set_quiet', sections: [ client('a', MAC, 'TV'), quietSec('q', MAC), quietSec('r', MAC.toUpperCase()), quietSec('s', '00:00:5e:00:53:22') ], args: { mac: MAC, quiet: false } },
	{ method: 'set_quiet', sections: [ client('a', MAC, 'TV') ], args: { mac: MAC, quiet: false } },
	{ method: 'set_quiet', args: { mac: '01:00:5e:00:53:21', quiet: true } },
	{ method: 'set_quiet', args: { quiet: true } },
	{ method: 'set_quiet', args: { mac: MAC } },
	{ method: 'set_quiet', args: { mac: MAC, quiet: true }, fail_commit: true },
	{ method: 'set_quiet', args: { mac: MAC, quiet: 'yes' } },
	{ method: 'set_quiet', args: { mac: MAC, quiet: 1 } },
	{ method: 'set_quiet', args: { mac: MAC, quiet: true, name: 'x' } },
	(() => { const s = []; for (let i = 0; i < 512; i++) s.push(quietSec('q' + i, '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'))); return { method: 'set_quiet', sections: s, args: { mac: MAC, quiet: true } }; })(),
	(() => { const s = []; for (let i = 0; i < 512; i++) s.push(client('s' + i, '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'n' + i)); return { method: 'set_quiet', sections: s, args: { mac: MAC, quiet: true } }; })()
];

/* set_port (#196): a port section a device, beside the names; its icon a station's or 'ap' */
const PORT_FULL = () => Array.from({ length: 64 }, (_, i) => portSec('p' + i, 'lan' + i, 'n' + i));
const PORT_CASES = [
	{ method: 'set_port', args: { device: 'lan3', name: '  Upstairs   access point ', icon: 'ap' } },
	{ method: 'set_port', sections: [ client('a', MAC, 'TV'), portSec('p', 'lan3', 'Old', 'ap') ], args: { device: 'lan3', name: 'Desk switch', icon: '' } },
	{ method: 'set_port', sections: [ portSec('p', 'lan3', 'One'), portSec('q', 'lan3', 'Two'), portSec('r', 'lan4', 'Other') ], args: { device: 'lan3', name: 'Only', icon: 'printer' } },
	{ method: 'set_port', sections: [ portSec('p', 'lan3', 'One'), portSec('q', 'lan3', 'Two'), portSec('r', 'lan4', 'Other') ], args: { device: 'lan3', name: '' } },
	{ method: 'set_port', sections: [ portSec('r', 'lan4', 'Other') ], args: { device: 'lan3' } },
	{ method: 'set_port', args: { device: 'eth0.1', name: 'Switch' } },
	/* what is no device's name, no name, no icon of a port */
	{ method: 'set_port', args: { device: 'lan 3', name: 'x' } },
	{ method: 'set_port', args: { device: 'x'.repeat(16), name: 'x' } },
	{ method: 'set_port', args: { device: '', name: 'x' } },
	{ method: 'set_port', args: { name: 'No device' } },
	{ method: 'set_port', args: { device: 'lan3', name: 'a\u202eb' } },
	{ method: 'set_port', args: { device: 'lan3', name: 'x'.repeat(49) } },
	{ method: 'set_port', args: { device: 'lan3', name: 'x', icon: 'rocket' } },
	{ method: 'set_port', args: { device: 'lan3', name: 'x' }, fail_commit: true },
	/* refused by rpcd's argument policy, before the plugin */
	{ method: 'set_port', args: { device: 5, name: 'x' } },
	{ method: 'set_port', args: { device: 'lan3', name: 'x', mac: MAC } },
	/* 64 at most; one of them can still be renamed */
	{ method: 'set_port', sections: PORT_FULL(), args: { device: 'wan', name: 'x' } },
	{ method: 'set_port', sections: PORT_FULL(), args: { device: 'lan7', name: 'Seven' } }
];
const NAME_CASES = NAMES.map(([ n ]) => ({ method: 'set_alias', args: { mac: MAC, name: n } }));
const MAC_CASES = MACS.map(m => ({ method: 'set_alias', args: { mac: m, name: 'x' } }));
/* survey: a channel survey dump as ucode's nl80211 gives it
   (NL80211_CMD_GET_SURVEY, NLM_F_DUMP): one message per channel, the
   noise a signed byte, 0 or missing when the driver has none */
const SURVEY_DUMP = [
	{ dev: 'phy2g-ap0', wiphy: 0, survey_info: { frequency: 2412, noise: 0, time: 1000 } },
	{ dev: 'phy2g-ap0', wiphy: 0, survey_info: { frequency: 2437, noise: -110, time: 239619, busy: 54570, time_rx: 28406, time_tx: 20562 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 2462 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 2484, noise: -95.5 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 0, noise: -90 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 200000, noise: -90 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 5975, noise: 200 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 5955, noise: -129 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: '5180', noise: -92 } },
	{ dev: 'phy2g-ap0', survey_info: { frequency: 5200, noise: '-92' } },
	{ dev: 'phy2g-ap0', survey_info: [ 2437, -110 ] },
	{ dev: 'phy2g-ap0' },
	'junk', null, [ 1 ],
	{ dev: 'phy2g-ap0', survey_info: { frequency: 5180, noise: -92 } }
];
const SURVEY_MANY = Array.from({ length: 300 }, (_, i) => ({ dev: 'phy2g-ap0', survey_info: { frequency: 2000 + i, noise: -90 } }));
const SURVEY_CASES = [
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': SURVEY_DUMP } },
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': SURVEY_DUMP[1] } },
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': null } },
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': false } },
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': true } },
	{ method: 'survey', args: { device: 'phy2g-ap0' }, survey: { 'phy2g-ap0': SURVEY_MANY } },
	/* not an interface cfg80211 drives, or not an interface name: the
	   kernel is not asked (the nl80211 double stops the run if it is) */
	{ method: 'survey', args: { device: 'ra0' } },
	{ method: 'survey', args: { device: 'eth0' } },
	{ method: 'survey', args: { device: 'br-lan' } },
	{ method: 'survey', args: { device: 'nope0' } },
	{ method: 'survey', args: { device: '..' } },
	{ method: 'survey', args: { device: '.' } },
	{ method: 'survey', args: { device: '../net/phy2g-ap0' } },
	{ method: 'survey', args: { device: 'phy2g-ap0/' } },
	{ method: 'survey', args: { device: '' } },
	{ method: 'survey', args: { device: 'x'.repeat(16) } },
	{ method: 'survey', args: {} },
	/* rpcd's argument check */
	{ method: 'survey', args: { device: 5 } },
	{ method: 'survey', args: { device: [ 'phy2g-ap0' ] } },
	{ method: 'survey', args: { device: 'phy2g-ap0', extra: 'x' } }
];
const QCA_CASES = [ { method: 'wireless', ubus: {}, wireless_uci: QCA } ];
/* #164: the kernel's wireless interfaces as ucode's nl80211 dumps them (iftype 3: an access point, 4: AP_VLAN, the
   interface hostapd makes for a VLAN its network hands out, or for a WDS station), in the kernel's order */
const AP_ADDR = '02:00:5e:00:53:a0';
const nlIf = (ifname, iftype, mac, wiphy, extra) => Object.assign({ ifname, dev: ifname, iftype, mac, wiphy }, extra);
const NL_IFACES = [
	nlIf('wlan0.3', 4, AP_ADDR, 0), nlIf('phy2g-ap0', 3, AP_ADDR.toUpperCase(), 0, { ssid: 'Home' }), nlIf('wlan0.1', 4, AP_ADDR, 0),
	nlIf('phy2g-ap0.sta1', 4, AP_ADDR, 0, { '4addr': 1 }), nlIf('phy2g-sta0', 2, '02:00:5e:00:53:a1', 0),
	/* that address on another wiphy, an address of no access point, and what is no interface at all */
	nlIf('wlan9.1', 4, AP_ADDR, 1), nlIf('wlan8.1', 4, '02:00:5e:00:53:a9', 0),
	nlIf('bad name', 4, AP_ADDR, 0), nlIf('wlan7.1', 4, 'junk', 0), nlIf('wlan6.1', 4, AP_ADDR, '0'), nlIf('wlan5.1', '4', AP_ADDR, 0), 'junk', null
];
const withIfaces = ifaces => ({ method: 'wireless', ubus: { 'network.wireless status': WIRELESS }, ifaces });
const VLAN_CASES = [
	withIfaces(NL_IFACES),
	/* no dump, one cut short, a single message: none */
	withIfaces(null), withIfaces(false), withIfaces(NL_IFACES[0]),
	/* two access points with one address on a wiphy: the VLAN interface is neither's */
	withIfaces([ nlIf('phy2g-ap0', 3, AP_ADDR, 0), nlIf('phy2g-sta0', 3, AP_ADDR, 0), nlIf('wlan0.1', 4, AP_ADDR, 0) ]),
	/* 32 in all */
	withIfaces([ nlIf('phy2g-ap0', 3, AP_ADDR, 0) ].concat(Array.from({ length: 40 }, (_, i) => nlIf('v' + String(i).padStart(2, '0'), 4, AP_ADDR, 0)))),
	/* and for a radio read from the config */
	{ method: 'wireless', ubus: {}, wireless_uci: MTK, ifaces: [ nlIf('ra0', 3, AP_ADDR, 0), nlIf('ra0.7', 4, AP_ADDR, 0) ] },
	/* an interface may be named anything a device may: these are names of JavaScript's own */
	{ method: 'wireless', ubus: { 'network.wireless status': { radio0: { up: true, config: {}, interfaces: [ 'constructor', '__proto__', 'toString' ].map(n => ({ section: n, ifname: n, config: { mode: 'ap', ssid: n } })) } } },
		ifaces: [ nlIf('constructor', 3, AP_ADDR, 0), nlIf('v1', 4, AP_ADDR, 0), nlIf('__proto__', 3, '02:00:5e:00:53:b0', 0), nlIf('v2', 4, '02:00:5e:00:53:b0', 0),
			nlIf('toString', 3, '02:00:5e:00:53:b1', 0), nlIf('v3', 4, '02:00:5e:00:53:b1', 0) ] }
];
/* stations: one station's NL80211_CMD_GET_STATION reply as ucode's nl80211
   gives it, with the sta_info QSDK 12.5's qcawificfg80211 answers (32-bit
   byte counters, no rx_bytes64 or tx_bytes64); its station dump answers
   nothing, so iwinfo's assoclist has 0 bytes for every station */
const STA = [ 1, 2, 3, 4, 5, 6, 7, 8 ].map(i => '00:00:5e:00:53:0' + i);
const staReply = (rx, tx, rxp, txp, extra) => ({ ifindex: 9, dev: 'ath0', mac: STA[0], generation: 3, sta_info: Object.assign({
	inactive_time: 120, rx_bytes: rx, tx_bytes: tx, rx_packets: rxp, tx_packets: txp, tx_retries: 3, tx_failed: 0, rx_drop_misc: 0,
	signal: -52, signal_avg: -53, chain_signal_avg: [ -54, -56 ], connected_time: 3600, assoc_at_boottime: 4000000000,
	bss_param: { dtim_period: 2, beacon_interval: 100 }, sta_flags: { authorized: true }, rx_bitrate: { bitrate32: 12010 }, tx_bitrate: { bitrate32: 24020 } }, extra) });
const stationsOf = (device, macs, replies, extra) => Object.assign({ method: 'stations', args: { device, macs }, wireless_uci: QCA }, replies ? { stations: replies } : {}, extra);
/* QCA with ath0 on a PPE VP of type vp (ppe_vp: 2 active, 3 DS) and a
   qcawifi section with ppe_ds_enable ds (none when null), as QSDK 12.5
   writes them on a BE10000 */
const qcaDs = (vp, ds) => QCA.map(x => x['.name'] === 'ath0' ? Object.assign({}, x, { ppe_vp: vp }) : x)
	.concat(ds == null ? [] : [ { '.name': 'qcawifi', '.type': 'qcawifi', ppe_ds_enable: ds, ppeds_wifi_soc_cfg: '0xff' } ]);
const MANY_STA = Array.from({ length: 200 }, (_, i) => '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'));
const STATION_CASES = [
	/* 0: a MAC as iwinfo or a browser writes it; a station that left (no reply) is left out */
	stationsOf('ath0', [ '00:00:5E:00:53:01', '00-00-5e-00-53-02', STA[2] ],
		{ ath0: { [STA[0]]: staReply(4123456789, 987654321, 3200000, 2900000), [STA[1]]: staReply(0, 66, 0, 1), [STA[2]]: null } }),
	/* 1: 64-bit byte counters, where a driver has them */
	stationsOf('ath0', [ STA[0] ], { ath0: { [STA[0]]: staReply(705032704, 1, 2, 3, { rx_bytes64: 5000000000, tx_bytes64: 1 }) } }),
	/* 2: what is no counter: a fraction, below 0, text, null, past 2^53 - 1, a reply or sta_info of another shape */
	stationsOf('ath0', STA, { ath0: {
		[STA[0]]: staReply(1.5, -1, '7', null), [STA[1]]: { sta_info: [ 1, 2 ] }, [STA[2]]: true, [STA[3]]: 'junk', [STA[4]]: [ staReply(1, 1, 1, 1) ],
		[STA[5]]: staReply(9007199254740992, 9007199254740991, 1, 1), [STA[6]]: { sta_info: { rx_bytes: 10 } }, [STA[7]]: { sta_info: { rx_bytes64: 'x', rx_bytes: 5 } } } }),
	/* 3: each unicast MAC once; a group address, the broadcast one and what is no MAC are never asked */
	stationsOf('ath0', [ STA[0], '00:00:5E:00:53:01', '01:00:5e:00:53:01', 'ff:ff:ff:ff:ff:ff', 'junk', 5, null, [ STA[0] ], { mac: STA[0] }, '' ],
		{ ath0: { [STA[0]]: staReply(1, 2, 3, 4), '01:00:5e:00:53:01': 'never asked', 'ff:ff:ff:ff:ff:ff': 'never asked' } }),
	/* 4: at most MAX_STATIONS, the first ones */
	stationsOf('ath0', MANY_STA, { ath0: Object.fromEntries(MANY_STA.map((m, i) => [ m, i < 128 ? staReply(i, i, i, i) : 'never asked' ])) }),
	/* 5: none to ask */
	stationsOf('ath0', [], {}),
	/* 6: ath1 is named by its second section's ifname */
	stationsOf('ath1', [ STA[0] ], { ath1: { [STA[0]]: staReply(10, 20, 1, 2) } }),
	/* 7-8: Wi-Fi DS turned off in the qcawifi section, or the interface on an active VP: asked */
	stationsOf('ath0', [ STA[0] ], { ath0: { [STA[0]]: staReply(1, 2, 3, 4) } }, { wireless_uci: qcaDs('3', '0') }),
	stationsOf('ath0', [ STA[0] ], { ath0: { [STA[0]]: staReply(1, 2, 3, 4) } }, { wireless_uci: qcaDs('2', '1') }),
	/* 9-10: Wi-Fi DS (ppe_vp 3), on by default or by the qcawifi section: never asked */
	stationsOf('ath0', [ STA[0] ], null, { wireless_uci: qcaDs('3', null) }),
	stationsOf('ath0', [ STA[0] ], null, { wireless_uci: qcaDs('3', '1') }),
	/* not asked (the nl80211 double stops the run if it is): an interface
	   of no qcawificfg80211 radio, no wireless config, a device cfg80211
	   does not drive, or not an interface name */
	stationsOf('phy2g-ap0', [ STA[0] ]),
	stationsOf('ath0', [ STA[0] ], null, { wireless_uci: MTK }),
	stationsOf('ath0', [ STA[0] ], null, { wireless_uci: null }),
	stationsOf('ath0', [ STA[0] ], null, { wireless_uci: QCA.map(x => x.type === 'qcawificfg80211' ? Object.assign({}, x, { type: 'mac80211' }) : x) }),
	stationsOf('ra0', [ STA[0] ]), stationsOf('eth0', [ STA[0] ]), stationsOf('br-lan', [ STA[0] ]), stationsOf('nope0', [ STA[0] ]),
	stationsOf('..', [ STA[0] ]), stationsOf('.', [ STA[0] ]), stationsOf('../net/ath0', [ STA[0] ]), stationsOf('ath0/', [ STA[0] ]),
	stationsOf('', [ STA[0] ]), stationsOf('x'.repeat(16), [ STA[0] ]),
	{ method: 'stations', args: { macs: [ STA[0] ] }, wireless_uci: QCA },
	{ method: 'stations', args: { device: 'ath0' }, wireless_uci: QCA },
	/* rpcd's argument check */
	stationsOf(5, [ STA[0] ]), stationsOf('ath0', STA[0]), stationsOf('ath0', { [STA[0]]: true }),
	{ method: 'stations', args: { device: 'ath0', macs: [ STA[0] ], extra: 'x' }, wireless_uci: QCA }
];
/* A new section's name. libuci names an unnamed section by its place in
   the file (cfg + its number + a hash of its type), and a config restored
   from `uci -n export` keeps such names: RESTORED is the second of two
   ports after the first was deleted, whose name is the one libuci gives
   the next port added. The plugin makes the name of the section's key:
   <type>_<the MAC without its colons>, <type>_<the device's name, each
   character a section's name cannot hold as _ and its two hex digits>.
   No other station or port gets that name, whatever was removed before:
   <type><n>, counted up, was given out again, and a change someone had
   staged for the removed section then went into another device's (the
   libuci tests below). Where a section that is not the key's holds the
   name, made by hand, nothing is written */
const RESTORED = named(portSec('cfg03614a', 'lan2', 'Two'));
const ID_DEVICES = [ 'a.b', 'a-b', 'a_b', 'a_2eb', 'a2eb', 'ab', 'A.b', 'x'.repeat(15), '.-_'.repeat(5) ];
const NEW_NAME_CASES = [
	{ method: 'set_port', sections: [ RESTORED ], args: { device: 'lan3', name: 'Three' } },
	/* the counted names of before stay as they are, and none is counted on */
	{ method: 'set_port', sections: [ named(portSec('port1', 'lan1', 'One')), named(client('port2', MAC, 'TV')), portSec('cfg04614a', 'lan2', 'Two') ], args: { device: 'lan3', name: 'Three' } },
	{ method: 'set_alias', sections: [ named(client('client1', '00:00:5e:00:53:22', 'Other')), named(quietSec('client3', MAC)) ], args: { mac: MAC, name: 'TV' } },
	{ method: 'set_quiet', sections: [ named(quietSec('quiet1', '00:00:5e:00:53:22')), named(client('quiet2', MAC, 'TV')) ], args: { mac: MAC, quiet: true } },
	/* the name is a section's of another key, or of another type: refused */
	{ method: 'set_alias', sections: [ named(client('client_00005e005321', '00:00:5e:00:53:22', 'Other')) ], args: { mac: MAC, name: 'TV' } },
	{ method: 'set_port', sections: [ named(client('port_lan3', MAC, 'TV')) ], args: { device: 'lan3', name: 'Three' } },
	{ method: 'set_quiet', sections: [ named(quietSec('quiet_00005e005321', '00:00:5e:00:53:22')) ], args: { mac: MAC, quiet: true } },
	/* the key's own section under that name: updated, as under any name */
	{ method: 'set_alias', sections: [ named(client('client_00005e005321', MAC, 'Old')) ], args: { mac: MAC, name: 'TV' } }
].concat(ID_DEVICES.map(device => ({ method: 'set_port', args: { device, name: 'x' } })));

/* A name stored as asked already (review 1.3.3 #6): the reply of any other
   save, and no commit, which would put a new file in the old one's place.
   Whatever differs is written: the name, the icon, the spelling of the
   stored MAC, a duplicate */
const STORED = [ client('a', MAC, 'TV', 'tv'), portSec('p', 'lan3', 'Desk switch') ];
const UNCHANGED_CASES = [
	{ method: 'set_alias', sections: STORED, args: { mac: MAC, name: 'TV', icon: 'tv' } },
	{ method: 'set_alias', sections: STORED, args: { mac: '00-00-5E-00-53-21', name: '  TV ', icon: 'tv' } },
	{ method: 'set_port', sections: STORED, args: { device: 'lan3', name: 'Desk switch' } },
	{ method: 'set_port', sections: STORED, args: { device: 'lan3', name: 'Desk switch', icon: '' } },
	{ method: 'set_alias', sections: STORED, args: { mac: MAC, name: 'TV' } },
	{ method: 'set_alias', sections: STORED, args: { mac: MAC, name: 'TV', icon: 'phone' } },
	{ method: 'set_alias', sections: STORED, args: { mac: MAC, name: 'Tv', icon: 'tv' } },
	{ method: 'set_port', sections: STORED, args: { device: 'lan3', name: 'Desk switch', icon: 'ap' } },
	{ method: 'set_alias', sections: [ client('a', MAC.toUpperCase(), 'TV') ], args: { mac: MAC, name: 'TV' } },
	{ method: 'set_alias', sections: [ client('a', MAC, 'TV'), client('b', MAC, 'TV') ], args: { mac: MAC, name: 'TV' } }
];

const ALL = BEHAVIOUR.concat(NAME_CASES, MAC_CASES, SURVEY_CASES, QCA_CASES, VLAN_CASES, NEIGH_CASES, STATION_CASES, PORT_CASES, NEW_NAME_CASES, UNCHANGED_CASES);

/* -------------------------------------------------------------- tests */

test('names: the stand-in, names.js and the table agree', () => {
	for (const [ n, ok, value ] of NAMES) {
		const v = names.validateAlias(n), s = shim.validateName(n);
		assert.equal(v.ok, ok, 'names.js ' + JSON.stringify(n));
		assert.equal(s.ok, ok, 'stand-in ' + JSON.stringify(n));
		if (ok) { assert.equal(v.value, value); assert.equal(s.value, value); }
	}
	for (const n of [ 'a\ud800b', '\udc00', '\ud83d' ]) {
		assert.equal(names.validateAlias(n).ok, false);
		assert.equal(shim.validateName(n).ok, false, 'lone surrogate');
	}
});

test('MACs: the stand-in and names.js normalise alike; multicast is refused', () => {
	for (const m of MACS) {
		assert.equal(shim.normMac(m), names.normMac(m), JSON.stringify(m));
		const r = runShim([ { method: 'set_alias', args: { mac: m, name: 'x' } } ])[0].reply;
		const want = names.normMac(m) && !names.isMulticastMac(m) ? names.normMac(m) : null;
		assert.equal(r.ok ? r.mac : null, want, JSON.stringify(m));
	}
});

test('stand-in: set_alias keeps one section per MAC, caps at 512, refuses bad input', () => {
	const r = runShim(BEHAVIOUR);
	assert.deepEqual(r[0].reply, { ok: true, op: 'add', mac: MAC });
	assert.deepEqual(r[0].sections, [ named(client('client_00005e005321', MAC, 'TV', 'tv')) ]);
	assert.deepEqual(r[3].reply, { ok: false, error: 'invalid-icon' });
	assert.deepEqual(r[4].sections, [ Object.assign(client('cfgold', MAC, 'New', 'phone')) ]);
	assert.deepEqual(r[5].sections, [ client('cfgold', MAC, 'New') ]);
	assert.deepEqual(r[6].reply, { ok: true, op: 'set', mac: MAC });
	assert.deepEqual(r[6].sections.map(s => [ s['.name'], s.mac, s.name ]), [ [ 'a', MAC, 'Only' ], [ 'c', '00:00:5e:00:53:22', 'Other' ] ]);
	assert.deepEqual(r[7].reply, { ok: true, op: 'delete', mac: MAC });
	assert.deepEqual(r[7].sections.map(s => s['.name']), [ 'c' ]);
	assert.deepEqual(r[8].reply, { ok: true, op: 'none', mac: MAC });
	assert.deepEqual(r[9].reply, { ok: true, op: 'none', mac: MAC }, 'no name removes');
	assert.deepEqual(r.slice(10, 14).map(x => x.reply.error), [ 'invalid-mac', 'invalid-mac', 'invalid-name', 'name-too-long' ]);
	assert.deepEqual(r[14].reply, { ok: false, error: 'failed' });
	assert.deepEqual(r[14].sections, [], 'nothing committed');
	assert.equal(r[14].reverted, true, 'a failed commit drops the pending change (SEC-002)');
	assert.equal(r[0].reverted, false);
	assert.deepEqual(r.slice(15, 19).map(x => x.status), [ 2, 2, 2, 3 ]);
	assert.deepEqual(r[19].reply, { ok: false, error: 'too-many' });
	assert.equal(r[19].sections.length, 512);
	assert.deepEqual(r[20].reply, { ok: true, op: 'set', mac: '02:00:5e:00:00:07' });
	assert.equal(r[20].sections.length, 512);
	for (const x of r.slice(0, 21)) for (const s of x.sections) {
		assert.equal(s['.type'], 'client');
		assert.ok(names.validateAlias(s.name).ok, 'stored names pass validateAlias');
	}
});

test('stand-in: set_port keeps one section a device, caps at 64, refuses bad input; names.js takes the same devices and icons', () => {
	const r = runShim(PORT_CASES);
	assert.deepEqual(r[0].reply, { ok: true, op: 'add', device: 'lan3' });
	assert.deepEqual(r[0].sections, [ named(portSec('port_lan3', 'lan3', 'Upstairs access point', 'ap')) ]);
	assert.deepEqual([ r[1].reply, r[1].sections ], [ { ok: true, op: 'set', device: 'lan3' }, [ client('a', MAC, 'TV'), portSec('p', 'lan3', 'Desk switch') ] ], 'the icon removed, a station\'s name untouched');
	assert.deepEqual(r[2].sections, [ portSec('p', 'lan3', 'Only', 'printer'), portSec('r', 'lan4', 'Other') ], 'its duplicates dropped');
	assert.deepEqual([ r[3].reply, r[3].sections ], [ { ok: true, op: 'delete', device: 'lan3' }, [ portSec('r', 'lan4', 'Other') ] ]);
	assert.deepEqual(r[4].reply, { ok: true, op: 'none', device: 'lan3' }, 'no name removes, and there was none');
	assert.deepEqual(r[5].sections, [ named(portSec('port_eth0_2e1', 'eth0.1', 'Switch')) ], 'a VLAN\'s device is a device');
	assert.deepEqual(r.slice(6, 13).map(x => x.reply.error), [ 'invalid-device', 'invalid-device', 'invalid-device', 'invalid-device', 'invalid-name', 'name-too-long', 'invalid-icon' ]);
	assert.deepEqual([ r[13].reply, r[13].sections, r[13].reverted ], [ { ok: false, error: 'failed' }, [], true ], 'a failed commit drops the pending change');
	assert.deepEqual(r.slice(14, 16).map(x => x.status), [ 2, 2 ]);
	assert.deepEqual([ r[16].reply, r[16].sections.length ], [ { ok: false, error: 'too-many' }, 64 ]);
	assert.deepEqual([ r[17].reply, r[17].sections.length, r[17].sections[7].name ], [ { ok: true, op: 'set', device: 'lan7' }, 64, 'Seven' ]);
	assert.equal(shim.MAX_PORT_NAMES, names.PORT_MAX);
	/* what the page offers and reads is what the plugin stores */
	for (const d of [ 'lan3', 'eth0.1', 'x'.repeat(15), 'x'.repeat(16), 'lan 3', '', 'a/b', 5, null ]) {
		const ok = typeof d === 'string' && runShim([ { method: 'set_port', args: { device: d, name: 'x' } } ])[0].reply.ok === true;
		assert.equal(names.validPortDev(d), ok, JSON.stringify(d));
	}
	for (const ic of names.PORT_ICONS.concat([ 'rocket', 'AP' ]))
		assert.equal(runShim([ { method: 'set_port', args: { device: 'lan3', name: 'x', icon: ic } } ])[0].reply.ok, names.validPortIcon(ic) === ic, ic);
	for (const x of r) for (const sec of x.sections.filter(q => q['.type'] === 'port')) {
		assert.ok(names.validateAlias(sec.name).ok && names.validPortDev(sec.device), 'stored names and devices pass names.js');
		assert.deepEqual(Object.keys(names.portMap([ sec ])), [ sec.device ], 'and are read back by portMap');
	}
});


test('a new section is named after its key, as no other station or port ever is, and never takes a name that a section has: one restored from an export keeps its name and its options', () => {
	for (const r of [ runShim(NEW_NAME_CASES) ].concat(NO_UCODE ? [] : [ runUcode(NEW_NAME_CASES) ])) {
		assert.deepEqual([ r[0].reply, r[0].sections ], [ { ok: true, op: 'add', device: 'lan3' }, [ RESTORED, named(portSec('port_lan3', 'lan3', 'Three')) ] ], 'lan2 keeps its name');
		assert.deepEqual(r[1].sections.map(x => [ x['.name'], x['.type'], x.device || x.mac, x.name ]),
			[ [ 'port1', 'port', 'lan1', 'One' ], [ 'port2', 'client', MAC, 'TV' ], [ 'cfg04614a', 'port', 'lan2', 'Two' ], [ 'port_lan3', 'port', 'lan3', 'Three' ] ], 'beside the names of before, of every type');
		assert.deepEqual(r[2].sections.map(x => x['.name']), [ 'client1', 'client3', 'client_00005e005321' ]);
		assert.deepEqual(r[3].sections.map(x => [ x['.name'], x['.type'] ]), [ [ 'quiet1', 'quiet' ], [ 'quiet2', 'client' ], [ 'quiet_00005e005321', 'quiet' ] ]);
		for (const i of [ 4, 5, 6 ])
			assert.deepEqual([ r[i].reply, r[i].sections, r[i].committed ], [ { ok: false, error: 'failed' }, NEW_NAME_CASES[i].sections, false ], 'case ' + i + ': the section that holds the name stays as it is');
		assert.deepEqual([ r[7].reply, r[7].sections ], [ { ok: true, op: 'set', mac: MAC }, [ named(client('client_00005e005321', MAC, 'TV')) ] ]);
		/* a device's name to a section's: one for each, in the characters libuci takes */
		const ids = r.slice(8).map(x => x.sections[0]['.name']);
		assert.deepEqual(ids, [ 'port_a_2eb', 'port_a_2db', 'port_a_5fb', 'port_a_5f2eb', 'port_a2eb', 'port_ab', 'port_A_2eb', 'port_' + 'x'.repeat(15), 'port_' + '_2e_2d_5f'.repeat(5) ]);
		assert.equal(new Set(ids).size, ID_DEVICES.length);
		for (const id of ids) assert.match(id, /^[A-Za-z0-9_]+$/);
	}
});

test('a name stored as asked already is not written again; whatever differs is', () => {
	for (const r of [ runShim(UNCHANGED_CASES) ].concat(NO_UCODE ? [] : [ runUcode(UNCHANGED_CASES) ])) {
		assert.deepEqual(r.map(x => x.reply), [ 0, 1, 4, 5, 6, 8, 9 ].reduce((a, i) => { a[i] = { ok: true, op: 'set', mac: MAC }; return a; }, Array(10).fill({ ok: true, op: 'set', device: 'lan3' })), 'the reply of any save');
		assert.deepEqual(r.map(x => x.committed), [ false, false, false, false, true, true, true, true, true, true ]);
		for (const x of r.slice(0, 4)) assert.deepEqual(x.sections, STORED);
		assert.deepEqual(r.slice(4).map(x => x.sections.map(q => [ q.mac || q.device, q.name, q.icon ])), [
			[ [ MAC, 'TV', undefined ], [ 'lan3', 'Desk switch', undefined ] ], [ [ MAC, 'TV', 'phone' ], [ 'lan3', 'Desk switch', undefined ] ], [ [ MAC, 'Tv', 'tv' ], [ 'lan3', 'Desk switch', undefined ] ],
			[ [ MAC, 'TV', 'tv' ], [ 'lan3', 'Desk switch', 'ap' ] ], [ [ MAC, 'TV', undefined ] ], [ [ MAC, 'TV', undefined ] ] ]);
	}
});

/* What the uci double shows of libuci here: a cursor commits what it
   read, with its change; `others` are sections that someone else commits,
   one after each read of the names (review 1.3.3 #1). And the override of
   the config's file, there for a case with `override` (#5) */
test('the real plugin: a commit someone else makes between a name\'s read and its write is kept, the name made again from a fresh read, three times at most; nothing is written underneath an override', { skip: NO_UCODE }, () => {
	const theirs = n => Array.from({ length: n }, (_, i) => named(portSec('theirs' + i, 'wan' + i, 'Theirs')));
	const mine = [ client('a', MAC, 'Old'), quietSec('q', MAC) ];
	const CALLS = [ [ 'set_alias', { mac: MAC, name: 'New' } ], [ 'set_alias', { mac: MAC, name: '' } ], [ 'set_port', { device: 'lan3', name: 'Three' } ], [ 'set_quiet', { mac: MAC, quiet: false } ],
		[ 'set_quiet', { mac: '00:00:5e:00:53:22', quiet: true } ] ];
	const run = extra => runUcode(CALLS.map(([ method, args ]) => Object.assign({ method, args, sections: mine }, extra())));
	const quiet = runUcode(CALLS.map(([ method, args ]) => ({ method, args, sections: mine })));
	assert.deepEqual(quiet.map(x => x.reply.op), [ 'set', 'delete', 'add', 'delete', 'add' ]);
	for (const n of [ 1, 2 ]) {
		const r = run(() => ({ others: theirs(n) }));
		assert.deepEqual(r.map(x => [ x.reply, x.committed ]), quiet.map(x => [ x.reply, true ]), n + ' commits of theirs: the change is made all the same');
		/* their sections, and the change as it is without them: the cursor that wrote had read them */
		r.forEach((x, i) => assert.deepEqual(x.sections.slice().sort((a, b) => a['.name'] < b['.name'] ? -1 : 1), quiet[i].sections.concat(theirs(n)).sort((a, b) => a['.name'] < b['.name'] ? -1 : 1), 'call ' + i));
	}
	/* someone who commits after every read */
	for (const x of run(() => ({ others: theirs(3) })))
		assert.deepEqual([ x.reply, x.committed, x.sections ], [ { ok: false, error: 'failed' }, false, mine.concat(theirs(3)) ], 'refused; their three commits stand, and nothing of the change');
	for (const x of run(() => ({ override: true })).concat(runUcode([ { method: 'set_alias', override: true, sections: mine, args: { mac: MAC, name: 'Old' } } ])))
		assert.deepEqual([ x.reply, x.committed, x.sections ], [ { ok: false, error: 'failed' }, false, mine ], 'underneath an override: refused, whatever is asked');
	/* what is no change at all is still told so: bad input first */
	assert.deepEqual(runUcode([ { method: 'set_alias', override: true, args: { mac: 'x', name: 'New' } } ])[0].reply, { ok: false, error: 'invalid-mac' });
});

/* the uci double refuses `add`, fails the set of a case's fail_set option
   and does not load config vantage for no_config; like libuci, it fails
   the removal of an option that is not there */
test('the real plugin: a step that fails is no success and commits nothing; a config that does not load is no "nothing to remove"', { skip: NO_UCODE }, () => {
	const stored = [ client('a', MAC, 'TV'), portSec('p', 'lan3', 'Old') ];
	const r = runUcode([
		{ method: 'set_port', fail_set: 'name', args: { device: 'lan4', name: 'New' } },
		{ method: 'set_port', fail_set: 'device', sections: stored, args: { device: 'lan3', name: 'New' } },
		{ method: 'set_alias', fail_set: 'icon', sections: stored, args: { mac: MAC, name: 'TV', icon: 'tv' } },
		{ method: 'set_quiet', fail_set: 'mac', args: { mac: MAC, quiet: true } },
		{ method: 'set_port', no_config: true, sections: stored, args: { device: 'lan3', name: '' } },
		{ method: 'set_alias', no_config: true, sections: stored, args: { mac: MAC, name: 'New' } },
		{ method: 'set_quiet', no_config: true, sections: [ quietSec('q', MAC) ], args: { mac: MAC, quiet: false } },
		/* no icon stored, none given: nothing to remove, and no failure for it */
		{ method: 'set_port', sections: stored, args: { device: 'lan3', name: 'New', icon: '' } }
	]);
	/* and no revert, which would drop what others staged: the double stops a run that makes one */
	for (const x of r.slice(0, 7))
		assert.deepEqual(x.reply, { ok: false, error: 'failed' });
	assert.deepEqual(r[0].sections, []);
	for (const i of [ 1, 2, 4, 5 ]) assert.deepEqual(r[i].sections, stored, 'case ' + i);
	assert.deepEqual([ r[7].reply, r[7].sections[1] ], [ { ok: true, op: 'set', device: 'lan3' }, portSec('p', 'lan3', 'New') ]);
});

test('stand-in: wireless keeps the fields the view reads and no secret', () => {
	const r = runShim(BEHAVIOUR)[21].reply;
	assert.deepEqual(Object.keys(r), [ 'radio0' ]);
	const text = JSON.stringify(r);
	for (const v of Object.values(SECRETS).flat()) assert.ok(!text.includes(v.replace(/^s:/, '')), 'secret value ' + v);
	assert.doesNotMatch(text, /SECRET/);
	for (const k of Object.keys(SECRETS)) assert.ok(!new RegExp('"' + k + '"').test(text), 'secret key ' + k);
	assert.deepEqual(r.radio0.config, { band: '2g', channel: '6', htmode: 'EHT20', country: 'US', txpower: 20, disabled: false });
	const [ ap, sta ] = r.radio0.interfaces;
	assert.equal(r.radio0.interfaces.length, 2);
	assert.deepEqual(ap, { ifname: 'phy2g-ap0', section: 'default_radio0', config: { ssid: 'Home', mode: 'ap', hidden: '1', encryption: 'sae-mixed+ccmp',
		ieee80211w: 1, ieee80211r: true, ieee80211k: null, ieee80211v: null, network: [ 'lan' ], macaddr: '02:00:5e:00:53:a0' } });
	assert.equal(sta.config.encryption, 'wpa2+ccmp', 'anything beyond the mode string is dropped');
	assert.deepEqual(sta.config.network, [ 'wwan' ]);
	assert.deepEqual(runShim(BEHAVIOUR)[22].reply, {});
});

test('stand-in: an access point interface names the interfaces of its VLANs, from the kernel\'s dump (#164)', () => {
	const r = runShim(VLAN_CASES).map(x => x.reply);
	const vlans = x => x.radio0.interfaces.map(i => [ i.ifname, 'vlans' in i ? i.vlans : null ]);
	assert.deepEqual(vlans(r[0]), [ [ 'phy2g-ap0', [ 'wlan0.1', 'wlan0.3' ] ], [ 'phy2g-sta0', null ] ],
		'its address on its wiphy, in name order; not a WDS station\'s, another wiphy\'s or another address\'s');
	for (const i of [ 1, 2, 3, 4 ]) assert.deepEqual(vlans(r[i]), [ [ 'phy2g-ap0', null ], [ 'phy2g-sta0', null ] ], 'case ' + i);
	assert.equal(r[5].radio0.interfaces[0].vlans.length, 32);
	assert.deepEqual(r[6].MT7990_1_1.interfaces.filter(i => i.ifname === 'ra0')[0].vlans, [ 'ra0.7' ]);
	assert.deepEqual(r[7].radio0.interfaces.map(i => [ i.ifname, i.vlans ]), [ [ 'constructor', [ 'v1' ] ], [ '__proto__', [ 'v2' ] ], [ 'toString', [ 'v3' ] ] ]);
	/* nothing else of the reply moves */
	const plain = runShim([ { method: 'wireless', ubus: { 'network.wireless status': WIRELESS } } ])[0].reply;
	r[0].radio0.interfaces.forEach(i => delete i.vlans);
	assert.deepEqual(r[0], plain);
	assert.deepEqual(r[1], plain);
});

test('the model accepts what wireless returns', () => {
	const model = load('vantage.model');
	const wifi = runShim([ BEHAVIOUR[21] ])[0].reply;
	const m = model.build({ wifi, iwinfo: { 'phy2g-ap0': { channel: 6, frequency: 2437, bssid: '02:00:5E:00:53:A0', ssid: 'Home' } } });
	assert.deepEqual(m.radios.map(r => [ r.id, r.band, r.channel, r.country ]), [ [ 'radio0', '2g', 6, 'US' ] ]);
	assert.deepEqual(m.ssids.map(s => [ s.ssid, s.bssid, s.security.short, s.hidden ]), [ [ 'Home', '02:00:5E:00:53:A0', 'WPA2/3', true ], [ 'Upstream', '', 'WPA2-Ent', false ] ]);
});

test('stand-in: without network.wireless, wireless comes from the config, enabled interfaces only, no secret', () => {
	const [ r, netifd ] = runShim(BEHAVIOUR.slice(24, 26)).map(x => x.reply);
	assert.deepEqual(Object.keys(r), [ 'MT7990_1_1', 'MT7990_1_2', 'MT7990_1_3', 'MT7990_off' ]);
	const text = JSON.stringify(r);
	assert.doesNotMatch(text, /SECRET/);
	for (const k of Object.keys(SECRETS)) assert.ok(!new RegExp('"' + k + '"').test(text), 'secret key ' + k);
	assert.deepEqual(r.MT7990_1_1, {
		up: false, pending: false, disabled: false, source: 'config',
		config: { band: '2g', channel: '11', htmode: 'EHT20', country: null, txpower: null, disabled: '0' },
		interfaces: [
			{ ifname: 'ra0', section: 'ra0', config: { ssid: 'Home', mode: 'ap', hidden: '0', encryption: 'psk2+ccmp',
				ieee80211w: '1', ieee80211r: null, ieee80211k: null, ieee80211v: null, network: [ 'lan' ], macaddr: null } },
			{ ifname: 'ra2', section: 'wlanmld2g', config: { ssid: 'Home MLO', mode: 'ap', hidden: '0', encryption: 'sae',
				ieee80211w: null, ieee80211r: null, ieee80211k: null, ieee80211v: null, network: [ 'lan', 'guest' ], macaddr: null } }
		]
	});
	assert.deepEqual(r.MT7990_1_2.interfaces.map(i => [ i.ifname, i.section ]), [ [ 'rai0', 'rai0' ], [ 'rai4', 'wlanmldguest5g' ] ], 'first enabled section per ifname');
	assert.deepEqual(r.MT7990_1_3.config, { band: '6g', channel: 'auto', htmode: 'EHT160', country: null, txpower: null, disabled: '0' });
	assert.equal(r.MT7990_off.disabled, true);
	assert.deepEqual(netifd, runShim([ BEHAVIOUR[21] ])[0].reply, 'netifd answers: the config is not read');
	assert.equal(netifd.radio0.source, undefined);
});

test('stand-in: disabled reads like config_get_bool, and a disabled section claims no ifname', () => {
	const r = runShim([ BEHAVIOUR[26] ])[0].reply;
	assert.deepEqual(Object.keys(r).map(n => [ n, r[n].disabled ]), [ [ 'r_on', false ], [ 'r_true', true ], [ 'r_yes', true ], [ 'r_no', false ] ]);
	assert.deepEqual(r.r_on.interfaces.map(i => [ i.ifname, i.section, i.config.encryption ]),
		[ [ 'rai4', 'open', 'none' ], [ 'rai5', 'kept', 'psk2' ], [ 'rai6', 'upper', 'psk2' ] ], 'case as config_get_bool: TRUE is not a boolean');
	const m = load('vantage.model').build({ wifi: r, iwinfo: { rai4: { channel: 36 }, rai5: { channel: 36 }, rai6: { channel: 36 } } });
	assert.deepEqual(m.ssids.filter(s => s.ifname === 'rai4').map(s => [ s.ssid, s.security.short ]), [ [ 'Open', 'Open' ] ]);
	assert.deepEqual(m.radios.map(x => [ x.id, x.disabled ]), [ [ 'r_no', false ], [ 'r_on', false ], [ 'r_true', true ], [ 'r_yes', true ] ]);
});

test('stand-in: survey keeps each channel with a noise value, and asks nothing of a device cfg80211 does not drive (#124)', () => {
	const r = runShim(SURVEY_CASES);
	assert.deepEqual(r[0].reply, { results: [ { mhz: 2437, noise: -110 }, { mhz: 5180, noise: -92 } ] }, 'no noise, a bad frequency or a noise outside a signed byte: left out');
	assert.deepEqual(r[1].reply, { results: [ { mhz: 2437, noise: -110 } ] }, 'a single message');
	assert.deepEqual([ r[2].reply, r[3].reply, r[4].reply ], [ { results: [] }, { results: [] }, { results: [] } ], 'an empty or failed dump (null), one cut short (false), an acknowledgement (true)');
	assert.equal(r[5].reply.results.length, shim.MAX_SURVEY, 'at most MAX_SURVEY channels');
	for (const x of r.slice(6, 17)) assert.deepEqual([ x.status, x.reply ], [ 0, { results: [] } ]);
	assert.deepEqual(r.slice(17).map(x => x.status), [ 2, 2, 2 ], 'rpcd refuses a number, an array, an unknown argument');
	/* the replay has no nl80211: no channels, and the model takes iwinfo info's noise */
	assert.deepEqual(shim.call({}, 'survey', { device: 'phy2g-ap0' }), { result: [ 0, { results: [] } ] });
	const m = load('vantage.model').build({ wifi: { radio0: { up: true, config: { band: '2g' }, interfaces: [ { ifname: 'phy2g-ap0', config: { mode: 'ap' } } ] } },
		iwinfo: { 'phy2g-ap0': { channel: 6, frequency: 2437, noise: -95 } }, survey: { 'phy2g-ap0': r[0].reply.results } });
	assert.equal(m.radios[0].noiseRaw, -110, 'the survey\'s noise floor, as the plugin gives it');
});

test('stand-in: stations asks a qcawificfg80211 interface\'s driver for each station once, never with a dump, and keeps whole counters only', () => {
	const r = runShim(STATION_CASES);
	assert.deepEqual(r[0].reply, { stations: {
		[STA[0]]: { rx_bytes: 4123456789, tx_bytes: 987654321, rx_packets: 3200000, tx_packets: 2900000 },
		[STA[1]]: { rx_bytes: 0, tx_bytes: 66, rx_packets: 0, tx_packets: 1 }
	} }, 'by the normalised MAC; a station without a reply left out');
	assert.deepEqual(r[1].reply.stations[STA[0]], { rx_bytes: 5000000000, tx_bytes: 1, rx_packets: 2, tx_packets: 3 }, 'the 64-bit byte counters over the 32-bit ones');
	assert.deepEqual(r[2].reply, { stations: {
		[STA[5]]: { tx_bytes: 9007199254740991, rx_packets: 1, tx_packets: 1 },
		[STA[6]]: { rx_bytes: 10 },
		[STA[7]]: { rx_bytes: 5 }
	} }, 'only integers from 0 to 2^53 - 1; a station with none left out');
	assert.deepEqual(r[3].reply, { stations: { [STA[0]]: { rx_bytes: 1, tx_bytes: 2, rx_packets: 3, tx_packets: 4 } } });
	assert.equal(Object.keys(r[4].reply.stations).length, shim.MAX_STATIONS, 'at most MAX_STATIONS');
	assert.deepEqual(Object.keys(r[4].reply.stations), MANY_STA.slice(0, shim.MAX_STATIONS));
	assert.deepEqual(r[5].reply, { stations: {} });
	assert.deepEqual(r[6].reply, { stations: { [STA[0]]: { rx_bytes: 10, tx_bytes: 20, rx_packets: 1, tx_packets: 2 } } });
	for (const x of r.slice(7, 9)) assert.deepEqual(x.reply, { stations: { [STA[0]]: { rx_bytes: 1, tx_bytes: 2, rx_packets: 3, tx_packets: 4 } } }, 'no Wi-Fi DS on the interface');
	for (const x of r.slice(9, 27)) assert.deepEqual([ x.status, x.reply ], [ 0, { stations: {} } ]);
	assert.deepEqual(r.slice(27).map(x => x.status), [ 2, 2, 2, 2 ], 'rpcd refuses a number, a string or an object for an array, an unknown argument');
	for (const x of r) for (const c of Object.values((x.reply || {}).stations || {}))
		for (const v of Object.values(c)) assert.ok(Number.isSafeInteger(v) && v >= 0, JSON.stringify(c));
	/* the replay has no nl80211: no stations, and the view keeps iwinfo's counters */
	assert.deepEqual(shim.call({}, 'stations', { device: 'ath0', macs: [ STA[0] ] }), { result: [ 0, { stations: {} } ] });
	assert.deepEqual(shim.call({}, 'stations', { device: 'ath0', macs: STA[0] }), { result: [ 2 ] });
});

test('stand-in: wired keeps the hosts the bridges learned, with port, VLAN and seconds since heard', () => {
	const [ r, none, many, bad ] = runShim(BEHAVIOUR.slice(27, 31));
	assert.deepEqual(r.reply.hosts, [
		{ mac: '00:00:5e:00:53:01', port: 'lan1', bridge: 'br-lan', vlan: null, seen: 12 },
		{ mac: '00:00:5e:00:53:02', port: 'lan2', bridge: 'br-lan', vlan: 10, seen: 300 },
		{ mac: '00:00:5e:00:53:03', port: 'lan2', bridge: 'br-lan', vlan: null, seen: null },
		{ mac: '00:00:5e:00:53:04', port: 'phy2g-ap0', bridge: 'br-lan', vlan: null, seen: null },
		{ mac: '00:00:5e:00:53:05', port: 'eth0', bridge: 'br-guest', vlan: null, seen: null }
	]);
	assert.deepEqual(none.reply, { hosts: [], unavailable: true });
	assert.equal(many.reply.hosts.length, 128, 'at most 128 on one port');
	assert.equal(bad.status, 2);
	const [ up ] = runShim([ BEHAVIOUR.find(c => c.fdb === FDB_UPLINK) ]);
	assert.deepEqual(up.reply.hosts.slice(-2).map(h => h.port), [ 'lan1', 'lan2' ], 'the downstream ports still listed');
	assert.equal(up.reply.hosts.filter(h => h.port === 'eth0').length, 128);
});

test('stand-in: wired lists the neighbours that answered on a device without a bridge (#178)', () => {
	const [ r, alone, none, perDev, inAll ] = runShim(NEIGH_CASES).map(x => x.reply);
	assert.deepEqual(r.neighbours, [
		{ mac: '00:00:5e:00:53:41', dev: 'eth0', seen: 2 },
		{ mac: '00:00:5e:00:53:42', dev: 'eth0', seen: 299 },
		{ mac: '00:00:5e:00:53:44', dev: 'eth2', seen: 0 },
		{ mac: '00:00:5e:00:53:54', dev: 'eth0.3', seen: 1 },
		{ mac: '00:00:5e:00:53:43', dev: 'eth2', seen: 5 },
		{ mac: '00:00:5e:00:53:41', dev: 'eth2', seen: 7 },
		{ mac: '00:00:5e:00:53:55', dev: 'eth0', seen: 1 }
	], 'no bridge, Wi-Fi interface or VLAN on one; each MAC once a device, by its latest confirmation');
	assert.equal(r.hosts.length, 5, 'beside the bridges\' hosts, which stay as they were');
	assert.deepEqual(alone, { hosts: [], unavailable: true, neighbours: r.neighbours });
	assert.deepEqual(none, { hosts: r.hosts }, 'none: no member at all');
	assert.equal(perDev.neighbours.length, 128, 'at most 128 on one device');
	assert.equal(perDev.neighbours[0].seen, 1, 'a later answer of a host already listed');
	assert.ok(!perDev.neighbours.some(h => h.mac === mac6(199)), 'not of one over the cap');
	assert.equal(inAll.neighbours.length, 512, 'at most 512 in all');
	assert.deepEqual(shim.neighbours(null, () => true), []);
});

test('routes: only device and weight for every hop of a complete IPv4 multipath default (#270)', () => {
	const hops = LOOKUPS.weighted[2].multipath;
	const weights = [ { dev: 'eth9', weight: 1 }, { dev: 'eth0', weight: 2 } ];
	const route = { family: 4, dev: null, metric: 0 };
	assert.deepEqual(shim.routes(LOOKUPS.weighted), [ { ...route, multipath: weights } ]);
	const lookup = (multipath, oif = null) => shim.routes({ 2: rt(2, oif, 0, { multipath }), 10: false });
	for (const weight of [ 0, -1, 257, 1.5, '2', null ])
		assert.deepEqual(lookup([ hops[0], { dev: 'eth0', weight } ]), [ route ]);
	for (const other of [ null, {}, hops[0], { dev: 'invalid name', weight: 1 } ])
		assert.deepEqual(lookup([ hops[0], other ]), [ route ]);
	assert.deepEqual(lookup(hops.slice(0, 1)), [ route ]);
	assert.deepEqual(lookup(Array.from({ length: 6 }, (_, i) => ({ dev: 'eth' + i, weight: 1 }))), [ route ]);
	assert.deepEqual(lookup(hops, 'eth0'), [ { ...route, dev: 'eth0' } ]);
	assert.deepEqual(shim.routes({ 2: false, 10: rt(10, null, 5, { multipath: hops }) }), [ { family: 6, dev: null, metric: 5 } ]);
});

test('stand-in: routes keeps the lookups\' default routes in the main table, device and metric only', () => {
	const R = k => shim.routes(LOOKUPS[k]);
	assert.deepEqual(R('both'), [ { family: 4, dev: 'eth0', metric: 0 }, { family: 6, dev: 'eth0', metric: 1024 } ]);
	assert.deepEqual(R('tunnel'), [ { family: 4, dev: 'wg0', metric: 0 } ], 'no IPv6 route: left out');
	for (const k of [ 'def1', 'ownTable', 'blackhole', 'junk' ]) assert.deepEqual(R(k), [], k);
	assert.deepEqual(R('multipath'), [ { family: 4, dev: null, metric: 5 } ], 'several next hops still count');
	assert.deepEqual(R('oddDev'), [ { family: 4, dev: null, metric: 0 } ]);
	assert.equal(R('notSent'), null, 'a lookup not sent: no answer at all');
	assert.equal(shim.routes(null), null);
	/* the replay's kernel: netifd's routes, the lowest metric; of a
	   tunnel's and its line's, the tunnel's */
	const wan = { interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth0', metric: 0, route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1' } ] };
	const vpn = { interface: 'vpn', up: true, proto: 'wireguard', l3_device: 'wg0', route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0' } ] };
	const wanb = { interface: 'wanb', up: true, proto: 'dhcp', l3_device: 'eth9', metric: 20, route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.201' } ] };
	const pbr = { interface: 'vpn2', up: true, proto: 'wireguard', l3_device: 'wg1', ip4table: '100', route: [ { target: '0.0.0.0', mask: 0, nexthop: '0.0.0.0' } ] };
	const wan6 = { interface: 'wan6', up: true, proto: 'dhcpv6', l3_device: 'eth0', route: [ { target: '::', mask: 0, nexthop: 'fe80::1' } ] };
	assert.deepEqual(shim.routes(shim.kernelLookup([ vpn, wan, wanb, pbr ])), [ { family: 4, dev: 'wg0', metric: 0 } ]);
	assert.deepEqual(shim.routes(shim.kernelLookup([ wan, wanb, wan6 ])), [ { family: 4, dev: 'eth0', metric: 0 }, { family: 6, dev: 'eth0', metric: 1024 } ]);
	assert.deepEqual(shim.routes(shim.kernelLookup([ Object.assign({}, vpn, { metric: 5 }), wan ])), [ { family: 4, dev: 'eth0', metric: 0 } ]);
	assert.deepEqual(shim.routes(shim.kernelLookup([])), []);
});

test('routes.offload: read-only flow offloading state from kernel refcnt and firewall defaults (#166)', () => {
	const def = (sw, hw) => [ { '.type': 'defaults', ...(sw !== undefined ? { flow_offloading: sw } : {}), ...(hw !== undefined ? { flow_offloading_hw: hw } : {}) } ];
	assert.equal(shim.offload([]), 'none');
	assert.equal(shim.offload(def('0', '1')), 'none', 'flow_offloading_hw ignored without flow_offloading');
	assert.equal(shim.offload(def('1')), 'sw');
	assert.equal(shim.offload(def('yes', 'true')), 'hw');
	assert.equal(shim.offload(null), null, 'missing firewall config and no sysfs -> unknown');
	assert.equal(shim.offload(def('maybe')), null, 'unparseable boolean -> unknown');
	assert.equal(shim.offload(def('1', 'maybe')), null, 'unparseable hw boolean -> unknown');
	assert.equal(shim.offload(def('1', '1'), '0\n'), 'none', 'zero kernel refcnt overrides stopped/unapplied config');
	assert.equal(shim.offload(null, '0\n'), 'none', 'zero kernel refcnt proves off even without firewall config');
	assert.equal(shim.offload(def('0'), '1\n'), 'sw', 'custom nftables flowtable detected via kernel refcnt');
	assert.equal(shim.offload(def('1', '1'), '2\n'), 'hw');
	assert.equal(shim.offload(null, '1\n'), null, 'active refcnt without firewall config cannot distinguish sw vs hw');
});

test('ucode plugin: crowded bridges are counted, not dumped', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const NET = '\/sys\/class\/net';$/m);
	assert.match(src, /^const FDB_LIMIT = 4096;/m);
	/* never more read than the budget left, so a huge table costs no more */
	assert.match(src, /let left = FDB_LIMIT \* FDB_ENTRY;/);
	assert.match(src, /readfile\(NET \+ '\/' \+ n \+ '\/brforward', left\)/);
	const run = (entries, fdbIn) => { const r = spawnUcode([ { method: 'wired', fdb: fdbIn } ], null, entries); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout)[0].reply; };
	/* 'no dump': the rtnl double stops the run if the table is dumped */
	assert.deepEqual(run(4096, 'no dump'), { hosts: [], crowded: true }, 'at the limit: nothing dumped');
	assert.deepEqual(run([ 3000, 3000 ], 'no dump'), { hosts: [], crowded: true }, 'two bridges add up: one dump returns both');
	assert.equal(run(4095, FDB).hosts.length, 5, 'one below: dumped as usual');
	assert.equal(run([ 2000, 2095 ], FDB).hosts.length, 5);
	assert.equal(run(0, FDB).hosts.length, 5);
	assert.deepEqual(spawnUcodeReply({ method: 'wired', fdb: 'no dump', neigh: NEIGH }, 4096), { hosts: [], crowded: true, neighbours: wiredShim({ neigh: NEIGH }).neighbours },
		'the neighbours of the networks without a bridge all the same');
	const dumped = spawnUcode([ { method: 'wired', fdb: 'no dump' } ], null, 0);
	assert.notEqual(dumped.status, 0, 'the double does catch a dump');
	assert.match(dumped.stderr, /rtnl stub: a dump where none may happen/);
});

/* #101: on a router with a switch chip the dump also has its driver read
   the chip's own table (29 ms a dump on an MT7981): taken again only when
   brforward shows a host arrive, leave or change port, or after 30 s */
test('ucode plugin: wired dumps again only when the hosts move, or after FDB_DUMP_S', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const FDB_DUMP_S = 30;/m);
	const run = (cases, source) => { const r = spawnUcode(cases, source); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout).map(x => x.reply.hosts); };
	const seen = hosts => hosts.map(h => h.mac + ' ' + h.port + ' ' + h.vlan + ' ' + h.seen);
	const first = shim.wired(FDB);
	const added = FDB.concat([ fdb('00:00:5e:00:53:40', 'lan2') ]);
	const moved = FDB.map(n => n && n.lladdr === '00:00:5e:00:53:01' ? Object.assign({}, n, { dev: 'lan2' }) : n);
	const gone = FDB.filter(n => !(n && n.lladdr === '00:00:5e:00:53:02'));
	const [ a, b, c, d, e ] = run([
		{ method: 'wired', fdb: FDB, brforward: brforward(FDB) },
		/* the same hosts: the dump's, heard 2.5 s ago; 'no dump' stops the run on a dump */
		{ method: 'wired', fdb: 'no dump', brforward: brforward(FDB, { age: 250 }) },
		{ method: 'wired', fdb: added, brforward: brforward(added) },
		{ method: 'wired', fdb: moved, brforward: brforward(moved) },
		{ method: 'wired', fdb: gone, brforward: brforward(gone) }
	]);
	assert.deepEqual(a, first);
	assert.deepEqual(seen(b), [ '00:00:5e:00:53:01 lan1 null 2', '00:00:5e:00:53:02 lan2 10 2', '00:00:5e:00:53:03 lan2 null null',
		'00:00:5e:00:53:04 phy2g-ap0 null null', '00:00:5e:00:53:05 eth0 null null' ], 'static and unknown times stay unknown');
	assert.deepEqual(c, shim.wired(added), 'a host arrived: dumped');
	assert.deepEqual(d, shim.wired(moved), 'a host changed port: dumped');
	assert.deepEqual(e, shim.wired(gone), 'a host left: dumped');
	/* after FDB_DUMP_S (here 0): dumped though nothing moved, a VLAN changed */
	const vlan = FDB.map(n => n && n.lladdr === '00:00:5e:00:53:02' ? Object.assign({}, n, { vlan: 20 }) : n);
	const [ , late ] = run([ { method: 'wired', fdb: FDB, brforward: brforward(FDB) }, { method: 'wired', fdb: vlan, brforward: brforward(FDB) } ],
		src.replace(/^const FDB_DUMP_S = 30;/m, 'const FDB_DUMP_S = 0;'));
	assert.deepEqual(late, shim.wired(vlan));
	/* a big-endian router: the byte order is learned from the dump */
	const [ , be ] = run([ { method: 'wired', fdb: FDB, brforward: brforward(FDB, { be: true }) }, { method: 'wired', fdb: 'no dump', brforward: brforward(FDB, { be: true, age: 250 }) } ]);
	assert.deepEqual(seen(be).slice(0, 2), [ '00:00:5e:00:53:01 lan1 null 2', '00:00:5e:00:53:02 lan2 10 2' ]);
	/* a MAC on two ports of one bridge: each row's time is the dump's own,
	   so it is dumped every call (one brforward key cannot tell them apart) */
	const twice = FDB.concat([ fdb('00:00:5e:00:53:01', 'lan2', { vlan: 10, cacheinfo: { updated: 5000 } }) ]);
	const twiceVlan = twice.map(n => n && n.dev === 'lan2' && n.lladdr === '00:00:5e:00:53:01' ? Object.assign({}, n, { vlan: 20 }) : n);
	const [ , both ] = run([ { method: 'wired', fdb: twice, brforward: brforward(twice) }, { method: 'wired', fdb: twiceVlan, brforward: brforward(twice) } ]);
	assert.deepEqual(both, shim.wired(twiceVlan), 'dumped again');
	/* a MAC on two VLANs of the same trunk port (#347): one brforward key
	   cannot tell the VLANs' ages apart either, so each VLAN keeps its own
	   seen time instead of taking the younger VLAN's age on cached polls */
	const trunk = [
		fdb('00:00:5e:00:53:01', 'lan1', { vlan: 1, cacheinfo: { updated: 12000 } }),
		fdb('00:00:5e:00:53:01', 'lan1', { vlan: 200, cacheinfo: { updated: 50 } })
	];
	const trunkNext = [
		fdb('00:00:5e:00:53:01', 'lan1', { vlan: 1, cacheinfo: { updated: 12500 } }),
		fdb('00:00:5e:00:53:01', 'lan1', { vlan: 200, cacheinfo: { updated: 100 } })
	];
	const [ , trunkSecond ] = run([
		{ method: 'wired', fdb: trunk, brforward: brforward(trunk) },
		{ method: 'wired', fdb: trunkNext, brforward: brforward(trunk) }
	]);
	assert.deepEqual(seen(trunkSecond), [ '00:00:5e:00:53:01 lan1 1 125', '00:00:5e:00:53:01 lan1 200 1' ],
		'same trunk port across VLANs: dumped again with distinct ages');
	/* over FDB_PARSE records the tables are only counted, so nothing tells whether the hosts moved: the last dump stands
	   for FDB_DUMP_S as well. A LAN host that makes up a few hundred addresses must not have every call of every open
	   dashboard dump the table in rpcd (on a DSA switch the dump reads the chip's own table too, under rtnl) */
	const big = Array.from({ length: 513 }, (_, i) => fdb('02:00:5e:01:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), 'lan1'));
	const bigVlan = big.map((n, i) => i === 0 ? Object.assign({}, n, { vlan: 30 }) : n);
	const [ many, kept ] = run([ { method: 'wired', fdb: big, brforward: brforward(big) }, { method: 'wired', fdb: 'no dump', brforward: brforward(big) } ]);
	assert.deepEqual(kept, many, 'within FDB_DUMP_S: the last dump, not another');
	const [ , late2 ] = run([ { method: 'wired', fdb: big, brforward: brforward(big) }, { method: 'wired', fdb: bigVlan, brforward: brforward(big) } ],
		src.replace(/^const FDB_DUMP_S = 30;/m, 'const FDB_DUMP_S = 0;'));
	assert.deepEqual(late2, shim.wired(bigVlan), 'after FDB_DUMP_S: dumped again');
	/* from crowded to not, and back: each is a dump of its own */
	const [ , , calm, busy ] = run([ { method: 'wired', fdb: big, brforward: brforward(big) }, { method: 'wired', fdb: 'no dump', brforward: brforward(big) },
		{ method: 'wired', fdb: FDB, brforward: brforward(FDB) }, { method: 'wired', fdb: bigVlan, brforward: brforward(big) } ]);
	assert.deepEqual([ calm, busy ], [ first, shim.wired(bigVlan) ]);
	assert.match(src, /^const FDB_PARSE = 512;/m);
	/* a failed dump is not kept */
	const [ , retry ] = run([ { method: 'wired', fdb: null, brforward: brforward(FDB) }, { method: 'wired', fdb: FDB, brforward: brforward(FDB) } ]);
	assert.deepEqual(retry, first);
});

test('ucode plugin: only confirmed duplicate rows can share a same-second dump, with each VLAN age intact', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8').replace('clock(true)?.[0] ?? 0', 'global.STUB.ubus.now');
	assert.ok(src.includes('global.STUB.ubus.now'));
	const mac = '00:00:5e:00:53:01';
	const pair = (a, b) => [ fdb(mac, 'lan1', { vlan: 1, cacheinfo: { updated: a } }), fdb(mac, 'lan1', { vlan: 200, cacheinfo: { updated: b } }) ];
	const read = (now, rows, dump = rows) => ({ method: 'wired', ubus: { now }, fdb: dump, brforward: brforward(rows) });
	const first = pair(12000, 50), next = pair(12500, 550), moved = [ { ...next[0], dev: 'lan2' }, next[1] ];
	const replies = runUcode([
		read(100, first), read(105, next), read(105, next, 'no dump'), read(105, moved),
		read(106, next), read(107, next), read(108, next, null), read(108, first)
	], src).map(x => x.reply);
	assert.deepEqual(replies[2].hosts.map(h => [ h.vlan, h.seen ]), [ [ 1, 125 ], [ 200, 5 ] ]);
	assert.equal(replies[3].hosts[0].port, 'lan2', 'a move still triggers a dump in the same second');
	assert.equal(replies[6].unavailable, true, 'the next second must recheck');
	assert.deepEqual(replies[7].hosts, shim.wired(first), 'never keep a failed dump');
	const changed = runUcode([ read(100, first), read(105, next), read(105, first) ], src);
	assert.deepEqual(changed[2].reply.hosts, shim.wired(first), 'an age change within the same second invalidates a shared sample');
});

test('ucode plugin: relearning a tagged host on a VLAN bridge rechecks its VLAN on the next poll', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8').replace('clock(true)?.[0] ?? 0', 'global.STUB.ubus.now')
		.replace('return lsdir(NET) ?? [];', "return [ ...(lsdir(NET) ?? []), 'br-lan.200' ];");
	assert.ok(src.includes("'br-lan.200'") && src.includes('global.STUB.ubus.now'));
	const mac = '00:00:5e:00:53:01';
	const read = (now, vlan, seen, skip) => {
		const rows = [ fdb(mac, 'lan1', { vlan, cacheinfo: { updated: seen * 100 } }) ];
		return { method: 'wired', ubus: { now }, fdb: skip ? 'no dump' : rows, brforward: brforward(rows) };
	};
	const seen = runUcode([ read(100, 1, 0), read(105, 200, 0), read(106, 200, 1, true), read(110, 200, 5, true),
		read(115, 1, 0) ], src).map(x => x.reply.hosts[0].vlan);
	assert.deepEqual(seen, [ 1, 200, 200, 200, 1 ]);
});

/* a swconfig switch as OpenWrt's board.json describes it: LAN 1-4 on
   ports 0-3, WAN on 4, the CPU on 5 as eth1; documentation values only */
const SWITCH_BOARD = { model: { id: 'example,router', name: 'Example Router' }, switch: { switch0: { enable: true, reset: true,
	ports: [ { num: 0, role: 'lan', index: 1 }, { num: 1, role: 'lan', index: 2 }, { num: 2, role: 'lan', index: 3 }, { num: 3, role: 'lan', index: 4 },
		{ num: 4, role: 'wan' }, { num: 5, device: 'eth1', need_tag: false, want_untag: false } ],
	roles: [ { role: 'lan', ports: '0 1 2 3 5t', device: 'eth1.1' }, { role: 'wan', ports: '4 5t', device: 'eth1.2' } ] } } };
const SWITCH_UCI = [
	{ '.name': 'cfg01', '.type': 'switch', name: 'switch0', reset: '1', enable_vlan: '1' },
	{ '.name': 'cfg02', '.type': 'switch_vlan', device: 'switch0', vlan: '1', ports: '0 1 2 3 5t' },
	{ '.name': 'cfg03', '.type': 'switch_vlan', device: 'switch0', vlan: '2', ports: '4 5t' },
	{ '.name': 'wan', '.type': 'interface', device: 'eth1.2', proto: 'pppoe', username: 'user', password: 'not-for-the-dashboard' }
];

test('ucode plugin: a switch VLAN behind a port, from board.json and the switch_vlan sections only', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const BOARD = '\/etc\/board\.json';$/m);
	const run = (board, network, fdbIn) => {
		const r = spawnUcode([ { method: 'wired', fdb: fdbIn || FDB, network_uci: network } ], null, 3, board);
		assert.equal(r.status, 0, r.stderr);
		return JSON.parse(r.stdout)[0].reply;
	};
	/* vlans: how many of the switch's VLANs the port is in (#166) */
	const lan = (n, vlans = 1) => ({ num: n, role: 'lan', index: n + 1, vlans });
	const r = run(SWITCH_BOARD, SWITCH_UCI);
	assert.equal(r.hosts.length, 5, 'the hosts as before');
	assert.deepEqual(r.switches, {
		'eth1.1': { name: 'switch0', vlan: 1, ports: [ lan(0), lan(1), lan(2), lan(3) ] },
		'eth1.2': { name: 'switch0', vlan: 2, ports: [ { num: 4, role: 'wan', index: null, vlans: 1 } ] }
	});
	assert.ok(!JSON.stringify(r).includes('not-for-the-dashboard'), 'nothing else of the network config');

	/* no switch in board.json (DSA), no board.json, or one that does not
	   parse: no switches, and the network config is never loaded */
	const dsa = { model: { id: 'example,dsa' }, network: { lan: { ports: [ 'lan1', 'lan2' ] } } };
	for (const b of [ dsa, null, '{"switch": {"switch0": ', '[]', JSON.stringify({ switch: { switch0: { ports: [ { num: 0, role: 'lan' } ] } } }) ])
		assert.equal(run(b, 'no load').switches, undefined, 'board ' + JSON.stringify(b).slice(0, 40));
	assert.deepEqual(run(SWITCH_BOARD, []).switches, r.switches, 'no switch_vlan sections: board.json\'s roles');

	/* without what the plugin counts for #166 */
	const bare = map => Object.fromEntries(Object.entries(map).map(([ dev, e ]) => [ dev, Object.assign({}, e, { ports: e.ports.map(q => { const o = Object.assign({}, q); delete o.vlans; return o; }) }) ]));
	/* ports 0 and 1 are in VLAN 6 as well, which reaches no CPU port: counted all the same */
	const shared = [ { '.name': 'a', '.type': 'switch_vlan', device: 'switch0', vid: '100', ports: '0 1t 5t' }, { '.name': 'b', '.type': 'switch_vlan', device: 'switch0', vlan: '4', ports: '2 3 5' },
		{ '.name': 'e', '.type': 'switch_vlan', device: 'switch0', vlan: '6', ports: '0 1' } ];
	assert.deepEqual(run(SWITCH_BOARD, shared).switches, { 'eth1.100': { name: 'switch0', vlan: 100, ports: [ lan(0, 2), lan(1, 2) ] }, 'eth1': { name: 'switch0', vlan: 4, ports: [ lan(2), lan(3) ] } });
	/* a VLAN of the config that reaches no CPU port, and none that does: the roles lay the ports out, and its ports are in two */
	assert.deepEqual(run(SWITCH_BOARD, [ { '.name': 'e', '.type': 'switch_vlan', device: 'switch0', vlan: '7', ports: '0 4' } ]).switches, {
		'eth1.1': { name: 'switch0', vlan: 1, ports: [ lan(0, 2), lan(1), lan(2), lan(3) ] }, 'eth1.2': { name: 'switch0', vlan: 2, ports: [ { num: 4, role: 'wan', index: null, vlans: 2 } ] } });
	/* a section of a switch named another way (swconfig takes an alias too): what it adds to a port is not known, so no port says */
	assert.deepEqual(run(SWITCH_BOARD, SWITCH_UCI.concat([ { '.name': 'tv', '.type': 'switch_vlan', device: 'eth1', vlan: '100', ports: '3 4t' } ])).switches, bare(r.switches));
	/* more roles than are read: the same */
	const roled = JSON.parse(JSON.stringify(SWITCH_BOARD));
	roled.switch.switch0.roles = roled.switch.switch0.roles.concat(Array.from({ length: 15 }, (_, i) => ({ role: 'x' + i, ports: '3 5t', device: 'eth1.' + (10 + i) })));
	assert.ok(Object.values(run(roled, []).switches).every(e => e.ports.every(q => q.vlans === undefined)));

	/* vid over vlan; an untagged CPU port is the bare device; bad tokens,
	   unknown switches and bad device names skipped (and with a section
	   skipped, no port says how many VLANs it is in) */
	const odd = run(SWITCH_BOARD, [
		{ '.name': 'a', '.type': 'switch_vlan', device: 'switch0', vlan: '3', vid: '100', ports: '0 1t 5t' },
		{ '.name': 'b', '.type': 'switch_vlan', device: 'switch0', vlan: '4', ports: '2 x 99 7 3* 5' },
		{ '.name': 'c', '.type': 'switch_vlan', device: 'switch1', vlan: '1', ports: '0 5t' },
		{ '.name': 'd', '.type': 'switch_vlan', device: 'switch0', vlan: '1.5', ports: '0 5t' },
		{ '.name': 'e', '.type': 'switch_vlan', device: 'switch0', vlan: '6', ports: '0 1' }
	]);
	assert.deepEqual(odd.switches, bare({
		'eth1.100': { name: 'switch0', vlan: 100, ports: [ lan(0), lan(1) ] },
		'eth1': { name: 'switch0', vlan: 4, ports: [ lan(2), { num: 7, role: null, index: null }, lan(3) ] }
	}));
	/* GL.iNet's layout (#67): ports with a role and no number, a role
	   longer than "wan", the CPU tagged; the switch_vlan sections named,
	   or without their ports: board.json's roles */
	const gl = { model: { id: 'example,gl' }, switch: { switch0: { enable: true, reset: 0,
		ports: [ 0, 1, 2, 3 ].map(n => ({ num: n, role: 'lan' })).concat([ { num: 4, role: 'secondwan' }, { num: 5, device: 'eth1', need_tag: true, want_untag: false } ]),
		roles: [ { role: 'lan', ports: '0 1 2 3 5t', device: 'eth1.1' }, { role: 'secondwan', ports: '4 5t', device: 'eth1.2' } ] } } };
	const plain = n => ({ num: n, role: 'lan', index: null, vlans: 1 });
	const glWant = { 'eth1.1': { name: 'switch0', vlan: 1, ports: [ plain(0), plain(1), plain(2), plain(3) ] }, 'eth1.2': { name: 'switch0', vlan: 2, ports: [ { num: 4, role: 'secondwan', index: null, vlans: 1 } ] } };
	const named = [ { '.name': 'cfg01', '.type': 'switch', name: 'switch0', reset: '0', enable_vlan: '1' },
		{ '.name': 'vlan_lan', '.type': 'switch_vlan', device: 'switch0', vlan: '1', ports: '0 1 2 3 5t' },
		{ '.name': 'vlan_secondwan', '.type': 'switch_vlan', device: 'switch0', vlan: '2', ports: '4 5t' } ];
	assert.deepEqual(run(gl, named).switches, glWant);
	assert.deepEqual(run(gl, named.map(x => x['.type'] === 'switch_vlan' ? { '.name': x['.name'], '.type': x['.type'], device: x.device } : x)).switches, bare(glWant), 'sections without ports: the roles');
	/* the config wins where it has the switch's VLANs, roles or not */
	assert.deepEqual(run(gl, [ { '.name': 'v', '.type': 'switch_vlan', device: 'switch0', vlan: '1', ports: '0 1 5t' } ]).switches,
		{ 'eth1.1': { name: 'switch0', vlan: 1, ports: [ plain(0), plain(1) ] } });
	/* roles that do not add up (a device that is not the CPU port's, no
	   VLAN, no device name) are skipped */
	const odd2 = JSON.parse(JSON.stringify(gl));
	odd2.switch.switch0.roles = [ { role: 'lan', ports: '0 1 5t', device: 'eth2.1' }, { role: 'x', ports: '2 5', device: 'eth1' }, { role: 'y', ports: '3 5t', device: 'eth1.3;x' } ];
	assert.equal(run(odd2, []).switches, undefined);
	/* a VLAN on two CPU ports reaches this device on both */
	const twoCpu = { switch: { switch0: { ports: [ { num: 0, role: 'lan', index: 1 }, { num: 5, device: 'eth0' }, { num: 6, device: 'eth1' } ] } } };
	assert.deepEqual(run(twoCpu, [ { '.name': 'v', '.type': 'switch_vlan', device: 'switch0', vlan: '100', ports: '0 5t 6t' } ]).switches,
		{ 'eth0.100': { name: 'switch0', vlan: 100, ports: [ lan(0) ] }, 'eth1.100': { name: 'switch0', vlan: 100, ports: [ lan(0) ] } });
	/* only plain names, roles and numbers reach the reply */
	const hostile = { switch: {
		'switch0': { ports: [ { num: 0, role: 'lan<b>', index: 1 }, { num: 1, role: 'a'.repeat(17), index: 2 }, { num: 2, role: 'lan', index: 100 }, { num: 5, device: 'eth1' } ],
			roles: [ { ports: '0 5t', device: 'eth1.4095' } ] },
		'sw itch': { ports: [ { num: 0 }, { num: 5, device: 'eth2' } ], roles: [ { ports: '0 5t', device: 'eth2.1' } ] } } };
	assert.deepEqual(run(hostile, [ { '.name': 'v', '.type': 'switch_vlan', device: 'switch0', vlan: '4095', ports: '0 5t' },
		{ '.name': 'w', '.type': 'switch_vlan', device: 'switch0', vlan: '9', ports: '0 1 2 5t' } ]).switches,
		{ 'eth1.9': { name: 'switch0', vlan: 9, ports: [ { num: 0, role: null, index: 1 }, { num: 1, role: null, index: 2 }, { num: 2, role: 'lan', index: null } ] } },
		'no VLAN 4095, no odd role, index or switch name');
	assert.equal(run(hostile, [ { '.name': 'v', '.type': 'switch_vlan', device: 'switch1', vlan: '1', ports: '0 5t' } ]).switches, undefined, 'roles with VLAN 4095: none');
	const many = Array.from({ length: 70 }, (_, i) => ({ '.name': 'v' + i, '.type': 'switch_vlan', device: 'switch0', vlan: String(i + 1), ports: '0 5t' }));
	const capped = run(SWITCH_BOARD, many).switches;
	assert.equal(Object.keys(capped).length, 64, 'at most 64 VLANs');
	assert.ok(Object.values(capped).every(e => e.ports.every(q => q.vlans === undefined)), 'not every VLAN read: no port says how many it is in');
	const evil = JSON.parse(JSON.stringify(SWITCH_BOARD));
	evil.switch.switch0.ports[5].device = 'eth1;reboot';
	assert.equal(run(evil, 'no load').switches, undefined, 'a CPU device that is no device name: no switch');
	const crowded = spawnUcode([ { method: 'wired', fdb: 'no dump', network_uci: SWITCH_UCI } ], null, 4096, SWITCH_BOARD);
	assert.equal(crowded.status, 0, crowded.stderr);
	assert.deepEqual(Object.keys(JSON.parse(crowded.stdout)[0].reply), [ 'hosts', 'crowded', 'switches' ], 'crowded bridges: the switches still');
});

test('stand-in: the replay falls back to the store\'s uci wireless when network.wireless is missing or empty', () => {
	const values = {};
	MTK.forEach((s, i) => { values[s['.name']] = Object.assign({ '.index': MTK.length - i }, s); });
	const store = status => ({ data: () => status, uci: (m, a) => (m === 'get' && a.config === 'wireless') ? { result: [ 0, { values } ] } : { result: [ 4 ] } });
	const r = shim.call(store(null), 'wireless', {}).result[1];
	assert.deepEqual(Object.keys(r).sort(), [ 'MT7990_1_1', 'MT7990_1_2', 'MT7990_1_3', 'MT7990_off' ]);
	assert.deepEqual(r.MT7990_1_2.interfaces.map(i => i.section), [ 'again5g', 'rai0' ], 'config order is the store\'s .index order');
	assert.deepEqual(Object.keys(shim.call(store({}), 'wireless', {}).result[1]).sort(), [ 'MT7990_1_1', 'MT7990_1_2', 'MT7990_1_3', 'MT7990_off' ], 'an empty status: the config');
	assert.deepEqual(shim.call({ data: () => ({}), uci: () => ({ result: [ 4 ] }) }, 'wireless', {}), { result: [ 0, {} ] }, 'empty and no config: nothing');
	assert.deepEqual(shim.call({ data: () => null, uci: () => ({ result: [ 4 ] }) }, 'wireless', {}), { result: [ 0, {} ] });
});

test('model: a radio from the config shows its configured Wi-Fi 7 mode and is up when iwinfo answers', () => {
	const model = load('vantage.model');
	const wifi = runShim([ BEHAVIOUR[24] ])[0].reply;
	/* mtkwifi's iwinfo: HE only, txpower in dBm; rai4 does not answer */
	const iw = (channel, frequency, htmode, centre) => ({ mode: 'Master', ssid: 'Home', bssid: '02:00:5E:00:53:B0', channel, frequency, htmode, center_chan1: centre, txpower: 23, hwmodes: [ 'ax' ] });
	const iwinfo = { ra0: iw(11, 2462, 'HE20', 11), ra2: iw(11, 2462, 'HE20', 11), rai0: iw(48, 5240, 'HE80', 42), rax0: iw(37, 6135, 'HE160', 47), rai4: {} };
	const m = model.build({ wifi, iwinfo });
	assert.deepEqual(m.radios.map(r => [ r.id, r.band, r.gen, r.width, r.htmode, r.channel, r.up, r.disabled, r.txpower, r.txpowerCfg ]), [
		[ 'MT7990_1_1', '2g', 'Wi-Fi 7', 20, 'EHT20', 11, true, false, 23, null ],
		[ 'MT7990_1_2', '5g', 'Wi-Fi 7', 80, 'EHT80', 48, true, false, 23, null ],
		[ 'MT7990_1_3', '6g', 'Wi-Fi 7', 160, 'EHT160', 37, true, false, 23, null ],
		[ 'MT7990_off', '2g', 'Wi-Fi 7', 20, 'EHT20', 1, false, true, null, null ]
	]);
	assert.deepEqual(m.ssids.map(s => [ s.ifname, s.ssid, s.up ]), [ [ 'ra0', 'Home', true ], [ 'ra2', 'Home MLO', true ],
		[ 'rai0', 'Home', true ], [ 'rai4', 'Guest MLO', true ], [ 'rax0', 'Home', true ] ]);
	/* nothing answers: down, not up */
	assert.deepEqual(model.build({ wifi, iwinfo: { ra0: {}, ra2: {} } }).radios.map(r => r.up), [ false, false, false, false ]);
});

test('stand-in: qcawificfg80211 sections without ifname are named after their interface, and HT modes follow hwmode', () => {
	const r = runShim(QCA_CASES)[0].reply;
	assert.deepEqual(Object.keys(r), [ 'wifi0', 'wifi1', 'wifi2', 'wifi3' ]);
	assert.doesNotMatch(JSON.stringify(r), /SECRET/);
	assert.deepEqual(r.wifi0, {
		up: false, pending: false, disabled: false, source: 'config',
		config: { band: null, channel: '44', htmode: 'HE160', country: 'US', txpower: null, disabled: null },
		interfaces: [
			{ ifname: 'ath0', section: 'ath0', config: { ssid: 'Home', mode: 'ap', hidden: null, encryption: 'psk2+ccmp',
				ieee80211w: null, ieee80211r: null, ieee80211k: null, ieee80211v: null, network: [ 'lan' ], macaddr: null } }
		]
	}, 'ath9 is not a device: left out');
	assert.deepEqual(r.wifi1.interfaces.map(i => [ i.ifname, i.section, i.config.ssid ]), [ [ 'ath1', 'ath1', 'Home' ] ], 'the first section to claim ath1 wins');
	assert.deepEqual([ 'wifi1', 'wifi2', 'wifi3' ].map(n => r[n].config.htmode), [ 'HE40', 'VHT80', 'VHT80' ], 'hwmode gives the standard; other htmodes stay');
	assert.deepEqual(r.wifi2.interfaces, [], 'a disabled section claims nothing');
	/* only qcawificfg80211: mtkwifi's sections without ifname stay out */
	assert.ok(!runShim([ BEHAVIOUR[24] ])[0].reply.MT7990_1_2.interfaces.some(i => i.section === 'noname'));
});

test('model: a qcawificfg80211 radio from the config reads as Wi-Fi 6 on the band iwinfo reports', () => {
	const model = load('vantage.model');
	const wifi = runShim(QCA_CASES)[0].reply;
	const iw = (channel, frequency, bssid) => ({ mode: 'Master', ssid: 'Home', bssid, channel, frequency, txpower: 20 });
	const m = model.build({ wifi, iwinfo: { ath0: iw(44, 5220, '02:00:5E:00:53:C1'), ath1: iw(6, 2437, '02:00:5E:00:53:C2') } });
	assert.deepEqual(m.radios.filter(x => x.up).map(x => [ x.id, x.band, x.gen, x.width, x.htmode ]), [
		[ 'wifi0', '5g', 'Wi-Fi 6', 160, 'HE160' ],
		[ 'wifi1', '2g', 'Wi-Fi 6', 40, 'HE40' ]
	]);
	assert.deepEqual(m.ssids.map(x => [ x.ifname, x.ssid, x.band, x.up ]), [ [ 'ath0', 'Home', '5g', true ], [ 'ath1', 'Home', '2g', true ] ]);
});

test('model: a radio netifd reports keeps iwinfo\'s mode over the configured one', () => {
	const model = load('vantage.model');
	const wifi = { radio0: { up: true, config: { band: '6g', channel: '37', htmode: 'EHT160' }, interfaces: [ { ifname: 'phy6g-ap0', config: { ssid: 'Home', mode: 'ap' } } ] } };
	const m = model.build({ wifi, iwinfo: { 'phy6g-ap0': { channel: 37, frequency: 6135, htmode: 'HE160', center_chan1: 47 } } });
	assert.deepEqual(m.radios.map(r => [ r.gen, r.width, r.htmode, r.up ]), [ [ 'Wi-Fi 6E', 160, 'HE160', true ] ]);
	const down = model.build({ wifi: { radio0: Object.assign({}, wifi.radio0, { up: false }) }, iwinfo: { 'phy6g-ap0': { channel: 37 } } });
	assert.equal(down.radios[0].up, false, 'netifd says down: iwinfo does not make it up');
});

/* a fake /sys/class/thermal under a fixtures root: [ zone, type, temp ] */
const ZONES = [
	[ 'thermal_zone0', 'cpu-thermal\n', '52100\n' ],
	[ 'thermal_zone1', 'gpu thermal\n', '-5000\n' ],       /* not a plain word: sent as '' */
	[ 'thermal_zone2', 'off\n', null ],                     /* no reading: left out */
	[ 'thermal_zone10', 'tsens_tz_sensor11\n', '77100\n' ], /* numeric order */
	[ 'thermal_zone3', 'x\n', 'hot\n' ],                    /* not a number: left out */
	[ 'cooling_device0', 'fan\n', '1\n' ]                   /* not a zone */
];
const ZONES_OUT = [
	{ zone: 'thermal_zone0', type: 'cpu-thermal', temp: 52100 },
	{ zone: 'thermal_zone1', type: '', temp: -5000 },
	{ zone: 'thermal_zone10', type: 'tsens_tz_sensor11', temp: 77100 }
];
function fakeThermal() {
	const dir = mkTmp('vantage-thermal-');
	const sys = path.join(dir, 'root/sys/class/thermal');
	for (const [ zone, type, temp ] of ZONES) {
		fs.mkdirSync(path.join(sys, zone), { recursive: true });
		fs.writeFileSync(path.join(sys, zone, 'type'), type);
		if (temp != null) fs.writeFileSync(path.join(sys, zone, 'temp'), temp);
	}
	return { dir, sys };
}

test('stand-in: thermal reads the zones of a fixtures file system, none without one', () => {
	const { Fixtures } = require('../dev/replay/fixtures');
	const { dir } = fakeThermal();
	assert.deepEqual(shim.call({ fixtures: new Fixtures([ dir ]) }, 'thermal', {}), { result: [ 0, { zones: ZONES_OUT } ] });
	assert.deepEqual(shim.call({ fixtures: null }, 'thermal', {}), { result: [ 0, { zones: [] } ] });
	assert.deepEqual(load('vantage.model').temps(ZONES_OUT).map(t => t.name), [ 'tsens_tz_sensor11', 'cpu-thermal', 'thermal_zone1' ]);
});

test('ucode plugin: wireless closes its connection on each poll, including the config fallback', { skip: NO_UCODE }, () => {
	const cases = [ { 'network.wireless status': WIRELESS }, {}, false, { 'network.wireless status': WIRELESS } ]
		.map(ubus => ({ method: 'wireless', ubus, wireless_uci: MTK }));
	const replies = runUcode(cases).map(r => r.reply);
	assert.deepEqual(replies, runShim(cases).map(r => r.reply));
});

/* 'wpa2/tkip+aes': the older separator before the ciphers, which netifd still reads */
test('ucode plugin: an encryption with a slash before its ciphers is passed on whole, and nothing beyond the mode string', { skip: NO_UCODE }, () => {
	const ifc = (ifname, encryption) => ({ section: ifname, ifname, config: { mode: 'ap', ssid: 'Home', encryption } });
	const status = { radio0: { up: true, config: { band: '5g', channel: '36' }, interfaces: [
		ifc('wl0', 'wpa2/tkip+aes'), ifc('wl1', 'psk2/tkip'), ifc('wl2', 'psk2/tkip key=SECRET-11'), ifc('wl3', 'psk2/tkip\\x'), ifc('wl4', 'psk2/' + 'tkip+'.repeat(20)) ] } };
	const r = runUcode([ { method: 'wireless', ubus: { 'network.wireless status': status } } ])[0].reply;
	const enc = r.radio0.interfaces.map(i => i.config.encryption);
	assert.deepEqual(enc.slice(0, 4), [ 'wpa2/tkip+aes', 'psk2/tkip', 'psk2/tkip', 'psk2/tkip' ], 'the slash and the ciphers; a space, a key or a backslash ends it');
	assert.equal(enc[4].length, 40, 'and 40 characters at most');
	assert.doesNotMatch(JSON.stringify(r), /SECRET/);
	/* what the browser makes of them */
	const wifi = load('vantage.wifi');
	assert.deepEqual(enc.slice(0, 2).map(e => wifi.security(e).tone), [ 'weak', 'weak' ]);
});

test('ucode plugin: thermal reads the same file system alike', { skip: NO_UCODE }, () => {
	const { dir, sys } = fakeThermal();
	const hwmon = path.join(dir, 'root/sys/class/hwmon');
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const THERMAL = '\/sys\/class\/thermal';$/m);
	assert.match(src, /^const HWMON = '\/sys\/class\/hwmon';$/m);
	const copy = path.join(dir, 'luci.vantage');
	fs.writeFileSync(copy, src
		.replace(/^const THERMAL = .*$/m, () => 'const THERMAL = ' + JSON.stringify(sys) + ';')
		.replace(/^const HWMON = .*$/m, () => 'const HWMON = ' + JSON.stringify(hwmon) + ';'));
	const args = [ '-L', path.join(__dirname, 'ucode/stubs') ];
	const lib = path.join(path.dirname(UCODE), '../lib/ucode');
	if (fs.existsSync(lib)) args.push('-L', lib);
	args.push('-e', "printf('%J', loadfile(" + JSON.stringify(copy) + ", { raw_mode: true })()['luci.vantage'].thermal.call())");
	const r = spawnSync(UCODE, args, { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	assert.deepEqual(JSON.parse(r.stdout), { zones: ZONES_OUT });
});

test('thermal: reads /sys/class/hwmon sensors (e.g. ath10k, mt76, coretemp), skips thermal_zone duplicates, and keeps replay parity (#409)', () => {
	const { Fixtures } = require('../dev/replay/fixtures');
	const dir = mkTmp('vantage-hwmon-');
	const thermalDir = path.join(dir, 'root/sys/class/thermal');
	const hwmonDir = path.join(dir, 'root/sys/class/hwmon');
	const mk = (base, rel, files) => {
		const p = path.join(base, rel);
		fs.mkdirSync(p, { recursive: true });
		for (const [ k, v ] of Object.entries(files)) fs.writeFileSync(path.join(p, k), v);
	};
	/* thermal_zone0 (cpu-thermal) + matching thermal_hwmon duplicate hwmon0 (cpu_thermal) */
	mk(thermalDir, 'thermal_zone0', { type: 'cpu-thermal\n', temp: '48200\n' });
	mk(hwmonDir, 'hwmon0', { name: 'cpu_thermal\n', temp1_input: '48200\n' });
	/* Standalone Wi-Fi chip hwmon sensor (no label, as ath10k / mt76 expose) */
	mk(hwmonDir, 'hwmon1', { name: 'ath10k_thermal\n', temp1_input: '58000\n' });
	/* Multi-channel CPU sensor with labels, numeric channel ordering (2 before 10), and unreadable/bad channels */
	mk(hwmonDir, 'hwmon2', {
		name: 'coretemp\n',
		temp1_input: '51000\n', temp1_label: 'Package id 0\n',
		temp2_input: '49000\n', temp2_label: 'Core 0\n',
		temp10_input: '47000\n', temp10_label: 'Core 9\n',
		temp3_input: 'N/A\n',
		temp4_input: '50000\n', temp4_label: 'bad\u0007label\n',
		fan1_input: '1800\n'
	});
	/* hwmon10 sorts numerically after hwmon2; non-matching dirs are ignored */
	mk(hwmonDir, 'hwmon10', { name: 'mt7915_phy0\n', temp1_input: '62000\n' });
	mk(hwmonDir, 'not_hwmon', { name: 'evil\n', temp1_input: '99000\n' });

	const expected = [
		{ zone: 'thermal_zone0', type: 'cpu-thermal', temp: 48200 },
		{ zone: 'hwmon1/temp1', type: 'ath10k_thermal', temp: 58000 },
		{ zone: 'hwmon2/temp1', type: 'coretemp Package id 0', temp: 51000 },
		{ zone: 'hwmon2/temp2', type: 'coretemp Core 0', temp: 49000 },
		{ zone: 'hwmon2/temp4', type: 'coretemp', temp: 50000 },
		{ zone: 'hwmon2/temp10', type: 'coretemp Core 9', temp: 47000 },
		{ zone: 'hwmon10/temp1', type: 'mt7915_phy0', temp: 62000 }
	];
	const shimReply = shim.call({ fixtures: new Fixtures([ dir ]) }, 'thermal', {});
	assert.deepEqual(shimReply, { result: [ 0, { zones: expected } ] });
	/* model.temps() sorts hottest first and keeps clean sensor labels */
	assert.deepEqual(load('vantage.model').temps(expected).slice(0, 3), [
		{ name: 'mt7915_phy0', celsius: 62, other: true },
		{ name: 'ath10k_thermal', celsius: 58, other: true },
		{ name: 'coretemp Package id 0', celsius: 51 }
	]);

	/* Also verify hwmon-only device (no /sys/class/thermal zones at all, e.g. RBR50v1 / x86) */
	const dirOnly = mkTmp('vantage-hwmon-only-');
	const hwOnly = path.join(dirOnly, 'root/sys/class/hwmon');
	mk(hwOnly, 'hwmon0', { name: 'ath10k_thermal\n', temp1_input: '56000\n' });
	const onlyExpected = [ { zone: 'hwmon0/temp1', type: 'ath10k_thermal', temp: 56000 } ];
	assert.deepEqual(shim.call({ fixtures: new Fixtures([ dirOnly ]) }, 'thermal', {}), { result: [ 0, { zones: onlyExpected } ] });

	if (UCODE) {
		const src = fs.readFileSync(PLUGIN, 'utf8');
		const runOne = (tDir, hDir) => {
			const copy = path.join(tDir, '..', 'luci.vantage');
			fs.writeFileSync(copy, src
				.replace(/^const THERMAL = .*$/m, () => 'const THERMAL = ' + JSON.stringify(tDir) + ';')
				.replace(/^const HWMON = .*$/m, () => 'const HWMON = ' + JSON.stringify(hDir) + ';'));
			const args = [ '-L', path.join(__dirname, 'ucode/stubs') ];
			const lib = path.join(path.dirname(UCODE), '../lib/ucode');
			if (fs.existsSync(lib)) args.push('-L', lib);
			args.push('-e', "printf('%J', loadfile(" + JSON.stringify(copy) + ", { raw_mode: true })()['luci.vantage'].thermal.call())");
			const r = spawnSync(UCODE, args, { encoding: 'utf8' });
			assert.equal(r.status, 0, r.stderr);
			return JSON.parse(r.stdout);
		};
		assert.deepEqual(runOne(thermalDir, hwmonDir), { zones: expected });
		assert.deepEqual(runOne(path.join(dirOnly, 'root/sys/class/thermal'), hwOnly), { zones: onlyExpected });
	}
	fs.rmSync(dir, { recursive: true, force: true });
	fs.rmSync(dirOnly, { recursive: true, force: true });
});

/* a fake /sys/fs/pstore under a fixtures root: { name: [ mtime, text ] }
   (text null: a directory of that name). Kernel log tails as a panic or
   an oops leaves them, with the documentation addresses a real one
   would hold in their place: none of it may leave the method */
const T0 = 1798000000;
const LOG_NOISE = [
	'<6>[ 3601.104512] br-lan: port 2(phy0-ap0) entered forwarding state',
	'<6>[ 3602.551203] phy0-ap0: STA 00:00:5e:00:53:01 IEEE 802.11: associated',
	'<6>[ 3602.551977] neighbour: 192.0.2.1 is reachable via br-lan, SSID ExampleNet'
];
const rec = lines => 'Panic#1 Part1\n' + LOG_NOISE.concat(lines).join('\n') + '\n';
const ARM64 = rec([
	'<1>[ 3605.000001] Unable to handle kernel NULL pointer dereference at virtual address 0000000000000008',
	'<0>[ 3605.000210] Internal error: Oops: 0000000096000006 [#1] SMP',
	'<4>[ 3605.000300] Modules linked in: mt7915e mt76_connac_lib mt76',
	'<4>[ 3605.000400] pc : mt7915_mac_tx_free+0x1c4/0x6a0 [mt7915e]',
	'<4>[ 3605.000401] lr : mt7915_mac_tx_free+0x1a0/0x6a0 [mt7915e]',
	'<0>[ 3605.000900] Kernel panic - not syncing: Oops: Fatal exception in interrupt',
	/* the kernel's closing line repeats it, bracketed */
	'<0>[ 3605.001010] ---[ end Kernel panic - not syncing: Oops: Fatal exception in interrupt ]---'
]);
const ARM = rec([
	'<1>[  812.300000] Internal error: Oops: 17 [#1] SMP ARM',
	'<4>[  812.300100] PC is at __skb_unlink+0x10/0x2c',
	'<4>[  812.300101] LR is at skb_dequeue+0x40/0x58',
	'<0>[  812.300900] Kernel panic - not syncing: Fatal exception\r'
]);
const MIPS = rec([
	'<0>[ 1500.200000] watchdog: BUG: soft lockup - CPU#0 stuck for 23s! [kworker/0:1:42]',
	'<4>[ 1500.200100] epc   : 8012abcd ath10k_ce_per_engine_service+0x8c/0x1e4 [ath10k_core]',
	'<4>[ 1500.200101] ra    : 8012ab00 ath10k_pci_napi_poll+0x50/0x120 [ath10k_pci]',
	'<0>[ 1500.200900] Kernel panic - not syncing: softlockup: hung tasks'
]);
const X86 = rec([
	'<1>[   44.100000] BUG: kernel NULL pointer dereference, address: 0000000000000010',
	'<4>[   44.100100] RIP: 0010:igc_poll.cold+0x5/0x7 [igc]'
]);
const QUIET = rec([ '<6>[   10.000000] random: crng init done' ]);
const HOSTILE = rec([
	'<4>[   20.000000] pc : evil$fn+0x1/0x2 [mod]',
	'<0>[   20.000100] Kernel panic - not syncing: <img src=x onerror=alert(1)> 00:00:5e:00:53:01'
]);
const VFS = rec([ '<0>[    2.000000] Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)' ]);
const LONG_FN = rec([
	'<4>[    3.000000] pc : ' + 'f'.repeat(65) + '+0x1/0x2 [' + 'm'.repeat(65) + ']',
	'<0>[    3.000100] Kernel panic - not syncing: Fatal exception'
]);
/* a NUL in a line: ucode's regexes read the line up to it */
const NUL = rec([ '<0>[    4.000000] Kernel panic - not syncing: Attempted to kill init!\0 00:00:5e:00:53:01' ]);
const CRASH_SETS = {
	/* four architectures' program counters, a record without a marker,
	   and names that are not dmesg records */
	arches: {
		'dmesg-ramoops-0': [ T0 - 100, ARM64 ], 'dmesg-ramoops-1': [ T0 - 200, ARM ], 'dmesg-ramoops-2': [ T0 - 300, MIPS ],
		'dmesg-efi-3': [ T0 - 400, X86 ], 'dmesg-ramoops-4': [ T0 - 10, QUIET ],
		'console-ramoops-0': [ T0, ARM64 ], 'pmsg-ramoops-0': [ T0, ARM64 ], 'dmesg-ramoops-5.enc.z': [ T0, ARM64 ], 'dmesg-ramoops-6': [ T0, null ]
	},
	/* five crashes: the four newest; what fails its rule is sent as '' */
	hostile: {
		'dmesg-ramoops-0': [ T0 - 50, HOSTILE ], 'dmesg-ramoops-1': [ T0 - 40, VFS ], 'dmesg-ramoops-2': [ T0 - 30, LONG_FN ],
		'dmesg-ramoops-3': [ T0 - 20, NUL ], 'dmesg-ramoops-4': [ T0 - 500, ARM64 ]
	},
	/* ten records: the first eight by name are read, and hold nothing */
	many: Object.fromEntries([ ...Array(10).keys() ].map(i => [ 'dmesg-ramoops-' + i, [ T0 - i, i < 8 ? QUIET : ARM64 ] ])),
	/* no pstore directory */
	none: null
};
const CRASH_OUT = {
	arches: [
		{ name: 'dmesg-ramoops-0', at: T0 - 100, kind: 'oops', reason: 'Oops: Fatal exception in interrupt', fn: 'mt7915_mac_tx_free', module: 'mt7915e' },
		{ name: 'dmesg-ramoops-1', at: T0 - 200, kind: 'oops', reason: 'Fatal exception', fn: '__skb_unlink', module: '' },
		{ name: 'dmesg-ramoops-2', at: T0 - 300, kind: 'watchdog', reason: 'softlockup: hung tasks', fn: 'ath10k_ce_per_engine_service', module: 'ath10k_core' },
		{ name: 'dmesg-efi-3', at: T0 - 400, kind: 'bug', reason: '', fn: 'igc_poll.cold', module: 'igc' }
	],
	hostile: [
		{ name: 'dmesg-ramoops-3', at: T0 - 20, kind: 'panic', reason: 'Attempted to kill init!', fn: '', module: '' },
		{ name: 'dmesg-ramoops-2', at: T0 - 30, kind: 'panic', reason: 'Fatal exception', fn: '', module: '' },
		{ name: 'dmesg-ramoops-1', at: T0 - 40, kind: 'panic', reason: 'VFS: Unable to mount root fs on unknown-block(0,0)', fn: '', module: '' },
		{ name: 'dmesg-ramoops-0', at: T0 - 50, kind: 'panic', reason: '', fn: '', module: '' }
	],
	many: [],
	none: []
};
function fakePstore(records) {
	const dir = mkTmp('vantage-pstore-');
	const sys = path.join(dir, 'root/sys/fs/pstore');
	if (records) fs.mkdirSync(sys, { recursive: true });
	for (const [ name, [ at, body ] ] of Object.entries(records || {})) {
		const f = path.join(sys, name);
		if (body == null) fs.mkdirSync(f);
		else fs.writeFileSync(f, body, 'latin1');
		fs.utimesSync(f, at, at);
	}
	return { dir, sys };
}
/* the reply without its clock, which is the device's at the call */
function withoutNow(reply) {
	assert.equal(typeof reply.now, 'number', 'now: the device\'s clock');
	assert.ok(Math.abs(reply.now - Date.now() / 1000) < 60, 'now: the device\'s clock');
	const { now, ...rest } = reply;
	return rest;
}
function assertNoLog(reply) {
	const s = JSON.stringify(reply);
	for (const bit of [ '00:00:5e:00:53:01', '192.0.2.1', 'ExampleNet', 'br-lan', 'onerror', 'Modules linked' ]) assert.ok(!s.includes(bit), bit + ' left the method');
}

test('stand-in: crash reads the pstore records of a fixtures file system, none without one', () => {
	const { Fixtures } = require('../dev/replay/fixtures');
	assert.equal(shim.POLICY.crash && Object.keys(shim.POLICY.crash).length, 0, 'crash takes no argument');
	for (const [ set, records ] of Object.entries(CRASH_SETS)) {
		const { dir } = fakePstore(records);
		const r = shim.call({ fixtures: new Fixtures([ dir ]) }, 'crash', {});
		assert.equal(r.result[0], 0, set);
		assert.deepEqual(withoutNow(r.result[1]), { pstore: records != null, crashes: CRASH_OUT[set] }, set);
		assertNoLog(r.result[1]);
	}
	assert.deepEqual(withoutNow(shim.call({ fixtures: null }, 'crash', {}).result[1]), { pstore: false, crashes: [] });
});

test('ucode plugin: crash reads the same pstore records alike', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const PSTORE = '\/sys\/fs\/pstore';$/m);
	for (const [ set, records ] of Object.entries(CRASH_SETS)) {
		const { dir, sys } = fakePstore(records);
		const copy = path.join(dir, 'luci.vantage');
		fs.writeFileSync(copy, src.replace(/^const PSTORE = .*$/m, () => 'const PSTORE = ' + JSON.stringify(sys) + ';'));
		const args = [ '-L', path.join(__dirname, 'ucode/stubs') ];
		const lib = path.join(path.dirname(UCODE), '../lib/ucode');
		if (fs.existsSync(lib)) args.push('-L', lib);
		args.push('-e', "printf('%J', loadfile(" + JSON.stringify(copy) + ", { raw_mode: true })()['luci.vantage'].crash.call())");
		const r = spawnSync(UCODE, args, { encoding: 'utf8' });
		assert.equal(r.status, 0, r.stderr);
		const reply = JSON.parse(r.stdout);
		assert.deepEqual(withoutNow(reply), { pstore: records != null, crashes: CRASH_OUT[set] }, set);
		assertNoLog(reply);
	}
});

/* all but `reverted`: the stand-in drops what a failed commit left in the
   replay's cursor; the plugin stages nothing (it loads its config by its
   path), so it has nothing to drop and never reverts: on a router that
   drops what others staged (the uci double stops a run that does it) */
test('ucode plugin: same results as the stand-in for every case', { skip: NO_UCODE }, () => {
	/* each case a dump of its own: the stand-in keeps no dump between calls (the plugin's, FDB_DUMP_S, is tested above) */
	const fresh = fs.readFileSync(PLUGIN, 'utf8').replace(/^const FDB_DUMP_S = 30;/m, 'const FDB_DUMP_S = 0;');
	const u = runUcode(ALL, fresh), s = runShim(ALL);
	assert.equal(u.length, ALL.length);
	for (let i = 0; i < ALL.length; i++)
		assert.deepEqual(norm(u[i]), norm({ status: s[i].status, reply: s[i].reply, sections: s[i].sections, committed: s[i].committed }), `case ${i}: ${JSON.stringify(ALL[i]).slice(0, 160)}`);
	assert.deepEqual(ALL.map((c, i) => c.fail_commit ? u[i].reply : null).filter(Boolean), Array(3).fill({ ok: false, error: 'failed' }), 'a commit that fails is a failure, three times: set_alias, set_quiet, set_port');
});

test('ucode plugin: a name over 1152 bytes is refused before it is decoded', { skip: NO_UCODE }, () => {
	/* decode() takes an array for every character: a copy whose decode()
	   stops on more bytes than 384 units can take shows it is never
	   handed them */
	const src = fs.readFileSync(PLUGIN, 'utf8'), at = 'function decode(s) {\n';
	assert.ok(src.includes(at), 'insertion point');
	const copy = src.replace(at, at + "\tif (length(s) > 1152)\n\t\tdie('decode: ' + length(s) + ' bytes');\n");
	const most = '\u3000'.repeat(336) + '\u4e2d'.repeat(48);
	assert.equal(Buffer.byteLength(most), 1152);
	const cases = [ most, most + 'x', '\u4e2d'.repeat(385), '\u{1F4FA}'.repeat(289), 'x'.repeat(100000) ].map(name => ({ method: 'set_alias', args: { mac: MAC, name } }));
	const r = spawnUcode(cases, copy);
	assert.equal(r.status, 0, r.stderr);
	const out = JSON.parse(r.stdout);
	assert.deepEqual(out[0].reply, { ok: true, op: 'add', mac: MAC }, 'the largest input that can pass still does');
	assert.equal(out[0].sections[0].name, '\u4e2d'.repeat(48));
	assert.deepEqual(out.slice(1).map(x => x.reply), Array(4).fill({ ok: false, error: 'name-too-long' }));
	/* and the stand-in says the same */
	assert.deepEqual(runShim(cases).map(x => x.reply), out.map(x => x.reply));
});

test('ucode plugin: the test doubles stop a copy that writes wireless, reads another config, calls another object, writes over netlink or asks for a station', { skip: NO_UCODE }, () => {
	const src = fs.readFileSync(PLUGIN, 'utf8'), at = '\tlet wl = cursor();\n';
	assert.ok(src.includes(at), 'insertion point');
	const MUTANTS = {
		'write wireless': "let w = cursor(); w.set('wireless', 'x', 'encryption', 'none'); w.commit('wireless');",
		'commit wireless': 'wl.commit(WIRELESS);',
		'read network': "wl.load('network');",
		'cursor on another directory': "cursor('/etc/init.d');",
		'the names loaded by name, with what others staged': "cursor().load('vantage');",
		'a revert, which drops what others staged': "cursor().revert('vantage');",
		'another ubus call': "connect().call('file', 'read', { path: '/etc/shadow' });",
		'a netlink write': 'rtnl.request(rtnl.const.RTM_DELNEIGH, 0, { family: rtnl.const.AF_BRIDGE });',
		'a survey where none was asked for': "nl80211.request(nl80211.const.NL80211_CMD_GET_SURVEY, nl80211.const.NLM_F_DUMP, { dev: 'phy2g-ap0' });",
		'another nl80211 request': 'nl80211.request(nl80211.const.NL80211_CMD_SET_INTERFACE, 0, { dev: \'phy2g-ap0\', iftype: 2 });',
		'a station dump': 'nl80211.request(nl80211.const.NL80211_CMD_GET_STATION, nl80211.const.NLM_F_DUMP, { dev: \'ath0\' });',
		'a station where none was asked for': 'nl80211.request(nl80211.const.NL80211_CMD_GET_STATION, 0, { dev: \'ath0\', mac: \'00:00:5e:00:53:01\' });'
	};
	const run = [ BEHAVIOUR[24], BEHAVIOUR[0] ];      /* the config fallback and an alias write */
	const ok = spawnUcode(run, src);
	assert.equal(ok.status, 0, ok.stderr);
	for (const [ name, code ] of Object.entries(MUTANTS)) {
		const r = spawnUcode(run, src.replace(at, at + '\t' + code + '\n'));
		assert.notEqual(r.status, 0, name);
		assert.match(r.stderr, /(uci|ubus|rtnl|nl80211) stub: /, name);
	}
});

test('ucode plugin: compiles as rpcd loads it', { skip: NO_UCODE }, () => {
	/* imports resolve against the test doubles; the device has the real modules */
	const r = spawnSync(UCODE, [ '-L', path.join(__dirname, 'ucode/stubs'), '-c', '-o', '/dev/null', PLUGIN ], { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
});

/* rpcd runs each ucode script in a VM of its own and frees the VM of one
   that fails to load. ucode before late 2024 (OpenWrt 23.05, vendor
   firmware built on it) keeps the uci, ubus and fs modules' types in
   variables that the last script to load them sets: a plugin that loaded
   them and then failed on rtnl or nl80211 (from another feed, unable to
   load) would leave LuCI's own script, which uses all three, on freed
   memory, which can crash rpcd and every login with it (#134). The plugin
   loads the modules LuCI's script does not before those three, so such a
   failure stops it first. */
const LUCI_SHARED = [ 'uci', 'ubus', 'fs' ];

/* [ { module, names } ] in source order; names null for `import * as` */
function pluginImports() {
	const re = /^import\s+(?:\{([^}]*)\}|\*\s+as\s+\w+)\s+from\s+'([^']+)';/gm;
	return [ ...fs.readFileSync(PLUGIN, 'utf8').matchAll(re) ].map(m =>
		({ module: m[2], names: m[1] == null ? null : m[1].split(',').map(n => n.trim().split(/\s+/)[0]).filter(Boolean) }));
}

test('ucode plugin: imports uci, ubus and fs after every other module (#134)', () => {
	const mods = pluginImports().map(i => i.module);
	assert.ok(mods.includes('rtnl') && mods.includes('nl80211'), mods.join(', '));
	const first = mods.findIndex(m => LUCI_SHARED.includes(m));
	assert.deepEqual(mods.slice(first).filter(m => !LUCI_SHARED.includes(m)), [], 'imported after uci, ubus or fs: ' + mods.join(', '));
});

/* the real plugin loaded under stand-ins that note each module's load in
   order; `fail` names one whose load fails, as a failed dlopen() would:
   { loaded, err, methods } */
function loadPlugin(fail) {
	const dir = mkTmp('vantage-imports-');
	const harness = path.join(dir, 'load.uc');
	for (const { module, names } of pluginImports())
		fs.writeFileSync(path.join(dir, module + '.uc'), "'use strict';\n" +
			`push(global.LOADED, ${JSON.stringify(module)});\n` +
			(module === fail ? `die(${JSON.stringify(module + ' stand-in: cannot load')});\n` : '') +
			'function f() {}\nconst C = {};\n' +
			`export { ${(names || [ 'request' ]).map(n => 'f as ' + n).concat(names ? [] : [ "C as 'const'" ]).join(', ')} };\n`);
	fs.writeFileSync(harness, "'use strict';\nglobal.LOADED = [];\nlet err = null, obj = null;\n" +
		"try { obj = loadfile(PLUGIN, { raw_mode: true })()?.['luci.vantage']; } catch (e) { err = e.message; }\n" +
		"print(sprintf('%J\\n', { loaded: global.LOADED, err, methods: obj ? sort(keys(obj)) : null }));\n");
	const r = spawnSync(UCODE, [ '-L', dir, '-D', 'PLUGIN=' + PLUGIN, harness ], { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	return JSON.parse(r.stdout);
}

test('ucode plugin: a module that cannot load stops it before uci, ubus and fs are loaded (#134)', { skip: NO_UCODE }, () => {
	const mods = pluginImports().map(i => i.module);
	const ok = loadPlugin(null);
	assert.deepEqual(ok.loaded, mods, ok.err);
	assert.ok(ok.methods && ok.methods.includes('wireless'), JSON.stringify(ok));
	for (const m of mods.filter(x => !LUCI_SHARED.includes(x))) {
		const r = loadPlugin(m);
		assert.match(String(r.err), new RegExp(m + ' stand-in: cannot load'), m);
		assert.equal(r.methods, null, m);
		assert.deepEqual(r.loaded.filter(x => LUCI_SHARED.includes(x)), [], `${m} failed after ${r.loaded.join(', ')}`);
	}
});

/* ucode compiles a regular expression literal each time the code reaches it,
   and musl takes milliseconds over a counted repeat on a router (8.5 ms
   against 0.07 ms on an ARM access point): the plugin's patterns are module
   constants, compiled once while rpcd keeps the module loaded */
test('ucode plugin: every regular expression is a module constant', () => {
	const bad = [];
	fs.readFileSync(PLUGIN, 'utf8').split('\n').forEach((line, i) => {
		const code = line.replace(/\/\/.*$/, '');
		if (/^const RE_[A-Z0-9_]+ = \//.test(code)) return;
		/* a "/" that starts an expression: after ( , = : ! & | ? or return */
		if (/(?:[(,=:!&|?]|\breturn)\s*\/(?![/*])/.test(code)) bad.push((i + 1) + ': ' + line.trim().slice(0, 80));
	});
	assert.deepEqual(bad, []);
});

test('stand-in: set_quiet keeps one quiet section per MAC, beside the names; off removes them all; caps at 512; refuses bad input', () => {
	const pick = c => runShim([ c ])[0];
	const QUIET = BEHAVIOUR.filter(c => c.method === 'set_quiet');
	let r = pick(QUIET[0]);
	assert.deepEqual(r.reply, { ok: true, op: 'add', mac: MAC });
	assert.deepEqual(r.sections.map(s => [ s['.type'], s.mac ]), [ [ 'quiet', MAC ] ], 'normalised MAC');
	r = pick(QUIET[1]);
	assert.deepEqual(r.reply, { ok: true, op: 'none', mac: MAC }, 'already quiet');
	r = pick(QUIET[2]);
	assert.deepEqual(r.reply.op, 'delete');
	assert.deepEqual(r.sections.map(s => s['.name']), [ 'a', 's' ], 'both spellings of the MAC go; the name and another MAC stay');
	assert.deepEqual(pick(QUIET[3]).reply, { ok: true, op: 'none', mac: MAC }, 'not quiet: nothing to do');
	assert.deepEqual(pick(QUIET[4]).reply, { ok: false, error: 'invalid-mac' }, 'multicast');
	assert.deepEqual(pick(QUIET[5]).reply, { ok: false, error: 'invalid-mac' });
	assert.deepEqual(pick(QUIET[6]).reply, { ok: false, error: 'invalid-value' }, 'quiet missing');
	r = pick(QUIET[7]);
	assert.deepEqual([ r.reply, r.reverted, r.sections ], [ { ok: false, error: 'failed' }, true, [] ], 'a failed commit is reverted');
	assert.deepEqual([ pick(QUIET[8]).status, pick(QUIET[9]).status, pick(QUIET[10]).status ], [ 2, 2, 2 ], 'rpcd refuses a string, a number, an unknown argument');
	assert.deepEqual(pick(QUIET[11]).reply, { ok: false, error: 'too-many' }, '512 quiet sections');
	assert.equal(pick(QUIET[12]).reply.op, 'add', '512 names do not count');
});

/* ------------------------------------------- the names under libuci */

/* set_alias, set_port and set_quiet under libuci itself, where the doubles
   above cannot tell: what a call does to changes someone else has staged
   (`uci set` at a shell, not committed yet), to a commit of theirs that
   lands while it runs, and to the file. Every uci command and every
   cursor made without arguments shares one staging directory, /tmp/.uci,
   and libuci reads it for every config it loads by name, whatever save
   directory a cursor is given.
   Needs a ucode with its uci module, in the binary's own lib directory or
   in UCODE_UCI=<the directory of a uci.so> (dev/ci/build-ucode.sh builds
   both); skipped otherwise, but never in CI, which sets
   VANTAGE_REQUIRE_LIBUCI. The plugin runs as a copy whose paths are the
   test's: CONF for /etc/config, SHARED for /tmp/.uci, and a file of its
   own for the config's override in /var/run/uci; the other person works
   on the same two directories, with no override directory at all (the
   cursor's third argument, empty). libuci still looks into this
   machine's own /tmp/.uci, which no workstation has: skipped where it
   holds a vantage. */
function libuciArgs() {
	const args = [], lib = UCODE && path.join(path.dirname(UCODE), '../lib/ucode');
	if (lib && fs.existsSync(lib)) args.push('-L', lib);
	if (process.env.UCODE_UCI) args.push('-L', process.env.UCODE_UCI);
	return args;
}
const NO_LIBUCI = NO_UCODE || (spawnSync(UCODE, libuciArgs().concat([ '-e', "import { cursor } from 'uci'; cursor();" ])).status !== 0
	? 'ucode without its uci module (set UCODE_UCI=<the directory of a uci.so built from libuci>)'
	: fs.existsSync('/tmp/.uci/vantage') ? 'this machine has staged changes of a config vantage of its own' : false);
const NOT_AS_ROOT = NO_LIBUCI || (process.getuid && process.getuid() === 0 ? 'root writes a file whatever its mode' : false);

test('libuci: its tests run where VANTAGE_REQUIRE_LIBUCI asks for them', { skip: !process.env.VANTAGE_REQUIRE_LIBUCI && 'VANTAGE_REQUIRE_LIBUCI is not set' }, () => {
	assert.equal(NOT_AS_ROOT, false);
});

/* steps, in order: { call, args }: the dashboard's call, its reply;
   { stage: [ [ section, option, value ] | [ section, type ] | [ section ] ] }:
   the other person's `uci set` (a section alone: `uci delete`), saved as
   the command saves it; with commit: true, or that alone: their
   `uci commit vantage`.
   A call's `meanwhile`: such steps of the other person, one after each
   time the plugin has read the names, so between that read and its
   commit. The plugin's cursor is libuci's own on the test's directories,
   behind an object that passes its five calls on and takes the next of
   `meanwhile` after a load: the plugin's text has no seam for it */
const LIBUCI_STEPS = `
import { cursor } from 'uci';
import { readfile } from 'fs';

function other(s) {
	let c = cursor(CONF, SHARED, ''), ok = c.load('vantage') === true;

	for (let x in s.stage ?? [])
		ok = ((length(x) == 1) ? c.delete('vantage', x[0]) : c.set('vantage', ...x)) === true && ok;

	return ok && (s.commit ? c.commit('vantage') : c.save('vantage')) === true;
}

let meanwhile = [];

global.names_cursor = function() {
	let c = cursor(CONF, SHARED, '');

	return {
		load: function(...a) {
			let r = c.load(...a), s = shift(meanwhile);

			if (s && !other(s))
				die('the other person\\'s step failed');

			return r;
		},
		foreach: (...a) => c.foreach(...a),
		set: (...a) => c.set(...a),
		delete: (...a) => c.delete(...a),
		commit: (...a) => c.commit(...a)
	};
};

let plugin = loadfile(PLUGIN, { raw_mode: true })()['luci.vantage'], out = [];

for (let s in json(readfile(STEPS))) {
	if (s.call) {
		meanwhile = s.meanwhile ?? [];
		push(out, plugin[s.call].call({ args: s.args }));
	}
	else {
		push(out, other(s));
	}
}

print(sprintf('%J', out), '\\n');
`;

const NAMES_FILE = "config vantage 'main'\n\nconfig client 'client1'\n\toption mac '00:00:5e:00:53:21'\n\toption name 'TV'\n\nconfig port 'port1'\n\toption device 'lan3'\n\toption name 'Desk switch'\n\n";

/* a config directory with NAMES_FILE (0600, as the package installs it), an
   empty staging directory, no override and the plugin's copy: { conf,
   shared, file, staged, override, run(steps) -> results, text(), pending() } */
function libuciBed() {
	const dir = mkTmp('vantage-names-');
	const conf = path.join(dir, 'config'), shared = path.join(dir, 'staged'), mods = path.join(dir, 'mods'), over = path.join(dir, 'override');
	const file = path.join(conf, 'vantage'), staged = path.join(shared, 'vantage'), override = path.join(over, 'vantage'), plugin = path.join(dir, 'luci.vantage');
	for (const d of [ conf, shared, mods, over ]) fs.mkdirSync(d);
	fs.writeFileSync(file, NAMES_FILE, { mode: 0o600 });
	/* the doubles of everything but uci, which is libuci's here */
	for (const m of [ 'rtnl.uc', 'nl80211.uc', 'ubus.uc' ]) fs.copyFileSync(path.join(__dirname, 'ucode/stubs', m), path.join(mods, m));
	const made = 'let uci = names_cursor();', paths = {
		CONFIG_FILE: file, CONFIG_OVERRIDE: override,
		INIT_DIR: path.join(dir, 'init.d'), PROC_DIR: path.join(dir, 'proc'),
		PROXY_TMP: path.join(dir, 'tmp_etc'), PROXY_VAR: path.join(dir, 'var_etc')
	};
	let src = fs.readFileSync(PLUGIN, 'utf8').split('let uci = cursor();').join(made);
	assert.equal(src.split(made).length - 1, 2, 'the two cursors of the names are on the test\'s directories');
	/* Pass the fixture's paths as data. They can themselves be under /tmp.
	   Keep checking the copy for any literal host path we missed. */
	for (const name of Object.keys(paths)) {
		const line = new RegExp('^const ' + name + " = '/.*$", 'm');
		assert.match(src, line, name);
		src = src.replace(line, () => 'const ' + name + ' = TEST_PATHS.' + name + ';');
	}
	assert.doesNotMatch(src, /['"]\/(etc\/config|var\/run|tmp)\b/, 'and no string of the copy is a path in the machine\'s own /etc/config, /var/run or /tmp');
	fs.writeFileSync(plugin, src);
	return {
		conf, shared, file, staged, override,
		run(steps) {
			const stepsFile = path.join(dir, 'steps.json');
			fs.writeFileSync(stepsFile, JSON.stringify(steps));
			const r = spawnSync(UCODE, [ '-L', mods ].concat(libuciArgs(), [
				'-D', 'PLUGIN=' + plugin, '-D', 'STEPS=' + stepsFile, '-D', 'TEST_PATHS=' + JSON.stringify(paths),
				'-D', 'CONF=' + conf, '-D', 'SHARED=' + shared, '-e', LIBUCI_STEPS
			]), { encoding: 'utf8' });
			assert.equal(r.status, 0, r.stderr);
			return JSON.parse(r.stdout);
		},
		text: () => fs.readFileSync(file, 'utf8'),
		/* what is staged and not committed, as the staging file holds it */
		pending: () => fs.existsSync(staged) ? fs.readFileSync(staged, 'utf8') : ''
	};
}

const NAMING = [
	{ call: 'set_alias', args: { mac: '00:00:5e:00:53:22', name: 'Hall printer', icon: 'printer' } },
	{ call: 'set_alias', args: { mac: MAC, name: 'Television' } },
	{ call: 'set_port', args: { device: 'lan4', name: 'Upstairs access point', icon: 'ap' } },
	{ call: 'set_port', args: { device: 'lan3', name: '' } },
	{ call: 'set_quiet', args: { mac: MAC, quiet: true } }
];
const PRINTER = "config client 'client_00005e005322'\n\toption mac '00:00:5e:00:53:22'\n\toption name 'Hall printer'\n\toption icon 'printer'\n\n";
const NAMED = "config vantage 'main'\n\nconfig client 'client1'\n\toption mac '00:00:5e:00:53:21'\n\toption name 'Television'\n\n" + PRINTER +
	"config port 'port_lan4'\n\toption device 'lan4'\n\toption name 'Upstairs access point'\n\toption icon 'ap'\n\n" +
	"config quiet 'quiet_00005e005321'\n\toption mac '00:00:5e:00:53:21'\n\n";
/* a config as libuci writes it: a blank line before the first section too */
const written = t => t.replace(/^\n/, '');

test('libuci: naming neither sees, commits nor drops what someone else has staged; their own commit still applies it', { skip: NO_LIBUCI }, () => {
	const b = libuciBed();
	assert.deepEqual(b.run([ { stage: [ [ 'main', 'example', 'draft' ] ] } ]), [ true ]);
	const theirs = b.pending();
	assert.equal(theirs, "vantage.main.example='draft'\n", 'staged as `uci set` leaves it');
	assert.deepEqual(b.run(NAMING), [
		{ ok: true, op: 'add', mac: '00:00:5e:00:53:22' }, { ok: true, op: 'set', mac: MAC },
		{ ok: true, op: 'add', device: 'lan4' }, { ok: true, op: 'delete', device: 'lan3' }, { ok: true, op: 'add', mac: MAC } ]);
	assert.equal(written(b.text()), NAMED, 'the names are committed, and nothing else: no "draft"');
	assert.equal(b.pending(), theirs, 'their change is still staged, as they left it');
	assert.deepEqual([ fs.readdirSync(b.conf), fs.readdirSync(b.shared) ], [ [ 'vantage' ], [ 'vantage' ] ], 'nothing of the plugin\'s is left in either directory');
	assert.equal(fs.statSync(b.file).mode & 0o777, 0o600, 'the file keeps its mode');
	/* their own commit, later: their change and the names */
	assert.deepEqual(b.run([ { commit: true } ]), [ true ]);
	assert.equal(written(b.text()), NAMED.replace("config vantage 'main'\n", "config vantage 'main'\n\toption example 'draft'\n"));
	assert.equal(b.pending(), '');
});

test('libuci: a name that cannot be written is refused, and what someone else has staged stays staged', { skip: NOT_AS_ROOT }, () => {
	const b = libuciBed();
	assert.deepEqual(b.run([ { stage: [ [ 'main', 'example', 'draft' ] ] } ]), [ true ]);
	const theirs = b.pending();
	/* a read-only /etc/config beside a writable /tmp */
	fs.chmodSync(b.file, 0o400);
	fs.chmodSync(b.conf, 0o500);
	try {
		assert.deepEqual(b.run(NAMING), Array(5).fill({ ok: false, error: 'failed' }));
		assert.equal(b.text(), NAMES_FILE, 'nothing written');
		assert.equal(b.pending(), theirs, 'their change is still staged: nothing of the failed calls joined it, nothing of theirs was dropped');
		assert.deepEqual([ fs.readdirSync(b.conf), fs.readdirSync(b.shared) ], [ [ 'vantage' ], [ 'vantage' ] ]);
	} finally {
		fs.chmodSync(b.conf, 0o700);
		fs.chmodSync(b.file, 0o600);
	}
	/* writable again: their commit applies their change, and no name of the calls that failed */
	assert.deepEqual(b.run([ { commit: true } ]), [ true ]);
	assert.equal(written(b.text()), NAMES_FILE.replace("config vantage 'main'\n", "config vantage 'main'\n\toption example 'draft'\n"));
});

test('libuci: naming reads what is committed; a change someone staged for a section is theirs to commit, and never lands on another device', { skip: NO_LIBUCI }, () => {
	const b = libuciBed();
	/* staged: another name for the TV, a station of their own, and the port's section gone */
	assert.deepEqual(b.run([ { stage: [ [ 'client1', 'name', 'Theirs' ], [ 'mine', 'client' ], [ 'mine', 'mac', '00:00:5e:00:53:23' ], [ 'mine', 'name', 'Staged' ], [ 'port1' ] ] } ]), [ true ]);
	const theirs = b.pending();
	assert.deepEqual(b.run([
		{ call: 'set_alias', args: { mac: MAC, name: 'Ours' } },
		/* not committed, so not there yet: a section of its own, under the name of its MAC */
		{ call: 'set_alias', args: { mac: '00:00:5e:00:53:23', name: 'Lamp' } },
		/* still there for the plugin, whatever is staged */
		{ call: 'set_port', args: { device: 'lan3', name: 'Switch' } }
	]), [ { ok: true, op: 'set', mac: MAC }, { ok: true, op: 'add', mac: '00:00:5e:00:53:23' }, { ok: true, op: 'set', device: 'lan3' } ]);
	assert.equal(written(b.text()), "config vantage 'main'\n\nconfig client 'client1'\n\toption mac '00:00:5e:00:53:21'\n\toption name 'Ours'\n\n" +
		"config port 'port1'\n\toption device 'lan3'\n\toption name 'Switch'\n\nconfig client 'client_00005e005323'\n\toption mac '00:00:5e:00:53:23'\n\toption name 'Lamp'\n\n");
	assert.equal(b.pending(), theirs);
	/* their commit: their changes over the names, as over any commit made since they staged */
	assert.deepEqual(b.run([ { commit: true } ]), [ true ]);
	assert.equal(written(b.text()), "config vantage 'main'\n\nconfig client 'client1'\n\toption mac '00:00:5e:00:53:21'\n\toption name 'Theirs'\n\n" +
		"config client 'client_00005e005323'\n\toption mac '00:00:5e:00:53:23'\n\toption name 'Lamp'\n\nconfig client 'mine'\n\toption mac '00:00:5e:00:53:23'\n\toption name 'Staged'\n\n");
	/* a change staged for a section the dashboard then removes does not stop their commit */
	assert.deepEqual(b.run([ { stage: [ [ 'client_00005e005323', 'icon', 'iot' ] ] }, { call: 'set_alias', args: { mac: '00:00:5e:00:53:23', name: '' } }, { commit: true } ]), [ true, { ok: true, op: 'delete', mac: '00:00:5e:00:53:23' }, true ]);
	const tv = "config vantage 'main'\n\nconfig client 'client1'\n\toption mac '00:00:5e:00:53:21'\n\toption name 'Theirs'\n\n";
	assert.equal(written(b.text()), tv);
	/* and the section of the next device named is not the removed one under
	   its name (review 1.3.3 #2): staged, another name for the TV in client1
	   and a port of theirs; the dashboard removes the TV's name and names a
	   printer and a port; their commit leaves the printer its name */
	assert.deepEqual(b.run([
		{ stage: [ [ 'port1', 'port' ], [ 'port1', 'device', 'lan3' ], [ 'port1', 'name', 'Desk switch' ] ], commit: true },
		{ stage: [ [ 'client1', 'name', 'Living room TV' ], [ 'port1', 'name', 'Rack' ] ] },
		{ call: 'set_alias', args: { mac: MAC, name: '' } },
		{ call: 'set_port', args: { device: 'lan3', name: '' } },
		NAMING[0],
		NAMING[2]
	]), [ true, true, { ok: true, op: 'delete', mac: MAC }, { ok: true, op: 'delete', device: 'lan3' }, { ok: true, op: 'add', mac: '00:00:5e:00:53:22' }, { ok: true, op: 'add', device: 'lan4' } ]);
	const named2 = "config vantage 'main'\n\n" + PRINTER + "config port 'port_lan4'\n\toption device 'lan4'\n\toption name 'Upstairs access point'\n\toption icon 'ap'\n\n";
	assert.equal(written(b.text()), named2);
	assert.deepEqual(b.run([ { commit: true } ]), [ true ]);
	assert.equal(written(b.text()), named2, 'the printer is no "Living room TV", the access point\'s port no "Rack"');
});

test('libuci: a commit someone else makes between a name\'s read and its write is kept: the name is made again from a fresh read, three times at most', { skip: NO_LIBUCI }, () => {
	const b = libuciBed();
	/* `uci set vantage.port1.name=...; uci commit vantage`, once the plugin has read the names */
	const theirs = n => ({ stage: [ [ 'port1', 'name', 'Rack ' + n ] ], commit: true });
	assert.deepEqual(b.run([ { call: 'set_alias', args: { mac: MAC, name: 'Television' }, meanwhile: [ theirs(1) ] } ]), [ { ok: true, op: 'set', mac: MAC } ]);
	assert.equal(written(b.text()), NAMES_FILE.replace("'TV'", "'Television'").replace("'Desk switch'", "'Rack 1'"), 'their commit and the name, both');
	/* twice in a row, and for a new section, a quiet one and a removal alike */
	assert.deepEqual(b.run([
		{ call: 'set_port', args: { device: 'lan4', name: 'Upstairs' }, meanwhile: [ theirs(2), theirs(3) ] },
		{ call: 'set_quiet', args: { mac: MAC, quiet: true }, meanwhile: [ theirs(4) ] },
		{ call: 'set_alias', args: { mac: MAC, name: '' }, meanwhile: [ theirs(5) ] }
	]), [ { ok: true, op: 'add', device: 'lan4' }, { ok: true, op: 'add', mac: MAC }, { ok: true, op: 'delete', mac: MAC } ]);
	const now = "config vantage 'main'\n\nconfig port 'port1'\n\toption device 'lan3'\n\toption name 'Rack 5'\n\nconfig port 'port_lan4'\n\toption device 'lan4'\n\toption name 'Upstairs'\n\n" +
		"config quiet 'quiet_00005e005321'\n\toption mac '00:00:5e:00:53:21'\n\n";
	assert.equal(written(b.text()), now);
	/* someone who commits after every read: refused after the third, their commits stand, nothing of the change is written */
	assert.deepEqual(b.run([ { call: 'set_port', args: { device: 'lan4', name: 'Never' }, meanwhile: [ theirs(6), theirs(7), theirs(8), theirs(9) ] } ]), [ { ok: false, error: 'failed' } ]);
	assert.equal(written(b.text()), now.replace('Rack 5', 'Rack 8'), 'three reads, three commits of theirs');
	assert.deepEqual([ fs.readdirSync(b.conf), b.pending() ], [ [ 'vantage' ], '' ], 'and nothing of the plugin\'s left behind');
});

test('libuci: while the config has an override, nothing is written underneath it', { skip: NO_LIBUCI }, () => {
	const b = libuciBed();
	/* /var/run/uci/vantage: what a read by name gets instead of the file */
	fs.writeFileSync(b.override, "config vantage 'main'\n");
	assert.deepEqual(b.run(NAMING), Array(5).fill({ ok: false, error: 'failed' }));
	assert.equal(b.text(), NAMES_FILE, 'the file underneath is as it was');
	fs.unlinkSync(b.override);
	assert.deepEqual(b.run(NAMING.slice(1, 2)), [ { ok: true, op: 'set', mac: MAC } ], 'written again once the override is gone');
});

test('libuci: a config far larger than the names can make it is refused, not read whole into rpcd; one that only holds them all is not', { skip: NO_LIBUCI }, () => {
	const b = libuciBed(), calls = [ { call: 'set_alias', args: { mac: MAC, name: 'TV 2' } }, { call: 'set_quiet', args: { mac: '00:00:5e:00:53:22', quiet: true } } ];
	const fill = size => NAMES_FILE + '# '.padEnd(size - NAMES_FILE.length - 1, 'x') + '\n';
	fs.writeFileSync(b.file, fill(524289));
	assert.deepEqual(b.run(calls), [ { ok: false, error: 'failed' }, { ok: false, error: 'failed' } ]);
	assert.equal(b.text(), fill(524289), 'left as it is');
	fs.writeFileSync(b.file, fill(524288));
	assert.deepEqual(b.run(calls).map(r => r.ok), [ true, true ]);
});

test('libuci: a name saved as it is stored is not written again: the file stays the one it was, comments and all', { skip: NO_LIBUCI }, () => {
	const b = libuciBed();
	const text = '# the names of this house\n' + NAMES_FILE + "config quiet\n\toption mac '00:00:5e:00:53:21'\n";
	fs.writeFileSync(b.file, text);
	const ino = fs.statSync(b.file).ino;
	assert.deepEqual(b.run([
		{ call: 'set_alias', args: { mac: MAC, name: 'TV' } },
		{ call: 'set_alias', args: { mac: '00-00-5E-00-53-21', name: ' TV ', icon: '' } },
		{ call: 'set_port', args: { device: 'lan3', name: 'Desk switch' } },
		{ call: 'set_quiet', args: { mac: MAC, quiet: true } },
		{ call: 'set_alias', args: { mac: '00:00:5e:00:53:22', name: '' } },
		{ call: 'set_quiet', args: { mac: '00:00:5e:00:53:22', quiet: false } }
	]), [ { ok: true, op: 'set', mac: MAC }, { ok: true, op: 'set', mac: MAC }, { ok: true, op: 'set', device: 'lan3' },
		{ ok: true, op: 'none', mac: MAC }, { ok: true, op: 'none', mac: '00:00:5e:00:53:22' }, { ok: true, op: 'none', mac: '00:00:5e:00:53:22' } ]);
	assert.equal(b.text(), text, 'not a byte of it changed');
	assert.equal(fs.statSync(b.file).ino, ino, 'and it is the same file, not a new one in its place');
	/* a change is written, as libuci writes a config: without its comments */
	assert.deepEqual(b.run([ { call: 'set_alias', args: { mac: MAC, name: 'TV', icon: 'tv' } } ]), [ { ok: true, op: 'set', mac: MAC } ]);
	assert.doesNotMatch(b.text(), /#/);
	assert.match(b.text(), /option name 'TV'\n\toption icon 'tv'\n/);
});

test('wired: only omitted learned hosts flag a partial list, including a cached dump', { skip: NO_UCODE }, () => {
	for (const [ limit, ports ] of [ [ 128, 1 ], [ 512, 5 ] ]) {
		const hosts = Array.from({ length: limit }, (_, i) => fdb(mac6(i), 'lan' + (i % ports)));
		const ignored = fdb(mac6(limit), 'lan0', { state: 0x80 });
		const extra = fdb(mac6(limit), 'lan0');
		const read = fdb => ({ method: 'wired', fdb });
		const [ exact, more, cached ] = runUcode([ read(limit === 128 ? hosts.concat(ignored) : hosts), read(hosts.concat(extra)),
			{ ...read('no dump'), brforward: brforward(hosts.concat(extra)) } ]).map(x => x.reply);
		assert.equal(exact.hosts.length, limit);
		assert.equal(exact.truncated, undefined);
		assert.deepEqual(more, { hosts: exact.hosts, truncated: true });
		assert.deepEqual(cached, more);
		assert.deepEqual(wiredShim(read(hosts.concat(extra))), more);
	}
});

test('wired: a router without bridges does not report unavailable when AF_BRIDGE fails', { skip: NO_UCODE }, () => {
	assert.deepEqual(spawnUcodeReply({ method: 'wired', fdb: null }, false), { hosts: [] }, 'no bridges: empty, not unavailable');
	assert.deepEqual(spawnUcodeReply({ method: 'wired', fdb: null }), { hosts: [], unavailable: true }, 'with bridges: failed dump is unavailable');
});

test('device icons: the picker, replay and rpcd agree on manual appliance icons (#304)', { skip: NO_UCODE }, () => {
	const ids = [ 'nas', 'vacuum', 'humidifier', 'printer3d', 'mediaserver', 'homeassistant', 'fridge', 'oven',
		'netswitch', 'server', 'sbc', 'dish', 'cctv', 'doorbell', 'plug', 'thermostat', 'aircon', 'washer', 'solar', 'car', 'headphones', 'ereader' ];
	const paths = load('vantage.kit').ICONS;
	assert.equal(new Set(ids.map(id => JSON.stringify(paths[id]))).size, ids.length);
	assert.deepEqual(names.ICONS, shim.ICONS);
	const cases = [];
	for (const icon of ids) {
		assert.ok(Array.isArray(paths[icon]) && paths[icon].length > 0, icon);
		assert.equal(names.validIcon(icon), icon);
		assert.equal(names.validPortIcon(icon), icon);
		cases.push({ method: 'set_alias', args: { mac: MAC, name: 'Lab', icon } },
			{ method: 'set_port', args: { device: 'lan2', name: 'Lab', icon } });
	}
	const replay = runShim(cases), actual = runUcode(cases);
	assert.equal(actual.length, cases.length);
	for (const [ i, saved ] of replay.entries()) {
		assert.equal(actual[i].reverted, undefined);
		assert.deepEqual(saved, { ...actual[i], reverted: false });
		assert.equal(saved.committed, true);
		assert.equal(saved.reply.ok, true);
		assert.equal(saved.sections[0].icon, cases[i].args.icon);
	}
});

test('proxies: allowlisted proxy suites return { id, running } only, never argv, env or other services (#7)', () => {
	const services = {
		dropbear: { instances: { instance1: { running: true, command: [ '/usr/sbin/dropbear', '-F' ], env: { SECRET: '1' } } } },
		openclash: { instances: { clash: { running: true, command: [ '/etc/openclash/clash', '-t', 'secret-token' ], env: { API_SECRET: 'xyz' } } } },
		passwall: { instances: { main: { running: false, command: [ '/usr/bin/xray' ] } } },
		mihomo: { instances: { a: { running: false }, b: { running: true } } },
		shellcrash: { instances: { instance1: { running: true, command: [ '/etc/ShellCrash/CrashCore', '-d', '/tmp/ShellCrash' ], env: { OIX_TOKEN: 'secret' } } } },
		'sing-box': { instances: {} },
		unknown_proxy: { instances: { main: { running: true } } }
	};
	const cases = [
		{ method: 'proxies', ubus: { 'service list': services } },
		{ method: 'proxies', ubus: { 'service list': {} } },
		{ method: 'proxies', ubus: { 'service list': null } },
		{ method: 'proxies', ubus: false },
		{ method: 'proxies', args: { name: 'openclash' }, ubus: { 'service list': services } }
	];
	const expected = [
		{ status: 0, reply: { suites: [
			{ id: 'openclash', running: true },
			{ id: 'passwall', running: false },
			{ id: 'mihomo', running: true },
			{ id: 'shellcrash', running: true },
			{ id: 'sing-box', running: false }
		] } },
		{ status: 0, reply: { suites: [] } },
		{ status: 0, reply: { suites: [] } },
		{ status: 0, reply: { suites: [] } },
		{ status: 2, reply: null }
	];
	const replay = runShim(cases);
	for (let i = 0; i < cases.length; i++) {
		assert.equal(replay[i].status, expected[i].status);
		assert.deepEqual(replay[i].reply, expected[i].reply);
	}
	/* no secret or extra field leaks */
	assert.doesNotMatch(JSON.stringify(replay[0].reply), /secret|dropbear|unknown_proxy|command|env|API_SECRET/i);
	if (UCODE) {
		const actual = runUcode(cases);
		for (let i = 0; i < cases.length; i++) {
			assert.equal(actual[i].status, expected[i].status);
			assert.deepEqual(norm(actual[i].reply), expected[i].reply);
		}
		assert.doesNotMatch(JSON.stringify(actual[0].reply), /secret|dropbear|unknown_proxy|command|env|API_SECRET/i);
	}
});

test('proxies: non-procd PassWall and PassWall 2 fallback via init script and bounded /proc cmdline (#402)', () => {
	/* Replay shim parity */
	const shimRes = shim.proxies(
		{ openclash: { instances: { clash: { running: true } } }, mihomo: { instances: { main: { running: false } } } },
		{
			hasInit: id => id === 'passwall' || id === 'passwall2',
			hasBin: id => id === 'passwall' || id === 'passwall2',
			entries: () => [
				{ name: 'self', cmdline: '/tmp/etc/passwall2/bin/xray\0' },
				{ name: '101', cmdline: '/usr/sbin/dropbear\0-F\0' },
				{ name: '202', cmdline: '/tmp/etc/passwall/bin/xray\0run\0-c\0/tmp/etc/passwall/secret.json\0' },
				{ name: '303', cmdline: '/usr/bin/xray\0/tmp/etc/passwall2/bin/fake\0' }
			]
		}
	);
	assert.deepEqual(shimRes, [
		{ id: 'openclash', running: true },
		{ id: 'passwall', running: true },
		{ id: 'passwall2', running: false },
		{ id: 'mihomo', running: false }
	], 'preserves PROXY_SERVICES order, ignores non-numeric /proc entries and non-prefix matches');

	/* Replay shim: /var/etc/<id>/bin/ prefix and procd precedence */
	assert.deepEqual(shim.proxies(
		{ passwall: { instances: { main: { running: false } } } },
		{
			hasInit: id => id === 'passwall' || id === 'passwall2',
			hasBin: id => id === 'passwall' || id === 'passwall2',
			entries: () => [
				{ name: '10', cmdline: '/tmp/etc/passwall/bin/xray\0' },
				{ name: '11', cmdline: '/var/etc/passwall2/bin/sing-box\0run\0' }
			]
		}
	), [
		{ id: 'passwall', running: false },
		{ id: 'passwall2', running: true }
	], 'procd entry takes precedence over /proc fallback; /var/etc prefix matches');

	if (!UCODE) return;

	/* Real ucode plugin against a fixture filesystem */
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.match(src, /^const INIT_DIR = '\/etc\/init\.d';$/m);
	assert.match(src, /^const PROC_DIR = '\/proc';$/m);
	assert.match(src, /^const PROXY_TMP = '\/tmp\/etc';$/m);
	assert.match(src, /^const PROXY_VAR = '\/var\/etc';$/m);

	const runFixture = (setupFs, serviceList) => {
		const dir = mkTmp('vantage-passwall-');
		const initDir = path.join(dir, 'init.d');
		const procDir = path.join(dir, 'proc');
		const tmpEtc = path.join(dir, 'tmp_etc');
		const varEtc = path.join(dir, 'var_etc');
		const copy = path.join(dir, 'luci.vantage');
		const casesFile = path.join(dir, 'cases.json');
		fs.mkdirSync(initDir, { recursive: true });
		fs.mkdirSync(procDir, { recursive: true });
		fs.mkdirSync(tmpEtc, { recursive: true });
		fs.mkdirSync(varEtc, { recursive: true });
		setupFs({ initDir, procDir, tmpEtc, varEtc });
		/* Scale the fixture copy's CMDLINE_MAX when $TMPDIR makes tmpEtc/varEtc
		   longer than the real 8-byte /tmp/etc prefix (real router stays 64). */
		const cmdMax = Math.max(64, Math.max(tmpEtc.length, varEtc.length) + 32);
		const patched = src
			.replace(/^const INIT_DIR = .*$/m, () => 'const INIT_DIR = ' + JSON.stringify(initDir) + ';')
			.replace(/^const PROC_DIR = .*$/m, () => 'const PROC_DIR = ' + JSON.stringify(procDir) + ';')
			.replace(/^const PROXY_TMP = .*$/m, () => 'const PROXY_TMP = ' + JSON.stringify(tmpEtc) + ';')
			.replace(/^const PROXY_VAR = .*$/m, () => 'const PROXY_VAR = ' + JSON.stringify(varEtc) + ';')
			.replace(/^const CMDLINE_MAX = 64;.*$/m, () => 'const CMDLINE_MAX = ' + cmdMax + ';');
		fs.writeFileSync(copy, patched);
		fs.writeFileSync(casesFile, JSON.stringify([ { method: 'proxies', ubus: { 'service list': serviceList } } ]));
		const args = [ '-L', path.join(__dirname, 'ucode/stubs') ];
		const lib = path.join(path.dirname(UCODE), '../lib/ucode');
		if (fs.existsSync(lib)) args.push('-L', lib);
		args.push('-D', 'PLUGIN=' + copy, '-D', 'CASES=' + casesFile, '-D', 'NET=' + dir, '-D', 'VANTAGE_FILE=' + path.join(dir, 'v'), '-D', 'OVERRIDE=' + path.join(dir, 'o'), '-D', 'OFFLOAD_FILE=' + path.join(dir, 'f'), path.join(__dirname, 'ucode/harness.uc'));
		try {
			const r = spawnSync(UCODE, args, { encoding: 'utf8' });
			assert.equal(r.status, 0, r.stderr);
			return JSON.parse(r.stdout)[0].reply;
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	};

	/* 1. Neither installed: empty */
	assert.deepEqual(norm(runFixture(() => {}, {})), { suites: [] });

	/* 2. PassWall installed + stopped (no bin dir, no proc match): running: false */
	assert.deepEqual(norm(runFixture(({ initDir }) => {
		fs.writeFileSync(path.join(initDir, 'passwall'), '#!/bin/sh\n');
	}, {})), { suites: [ { id: 'passwall', running: false } ] });

	/* 3. PassWall running via tmpEtc/passwall/bin/xray (with NUL-separated argv) + PassWall 2 installed & stopped + non-prefix decoy */
	const replyRunning = norm(runFixture(({ initDir, procDir, tmpEtc }) => {
		fs.writeFileSync(path.join(initDir, 'passwall'), '#!/bin/sh\n');
		fs.writeFileSync(path.join(initDir, 'passwall2'), '#!/bin/sh\n');
		fs.mkdirSync(path.join(tmpEtc, 'passwall', 'bin'), { recursive: true });
		fs.mkdirSync(path.join(tmpEtc, 'passwall2', 'bin'), { recursive: true });
		fs.mkdirSync(path.join(procDir, 'self'), { recursive: true });
		fs.writeFileSync(path.join(procDir, 'self', 'cmdline'), tmpEtc + '/passwall2/bin/xray\0');
		fs.mkdirSync(path.join(procDir, '1234'), { recursive: true });
		fs.writeFileSync(path.join(procDir, '1234', 'cmdline'), tmpEtc + '/passwall/bin/xray\0run\0-c\0' + tmpEtc + '/passwall/secret-node.json\0');
		fs.mkdirSync(path.join(procDir, '5678'), { recursive: true });
		fs.writeFileSync(path.join(procDir, '5678', 'cmdline'), '/usr/bin/sh\0' + tmpEtc + '/passwall2/bin/xray\0');
	}, { openclash: { instances: { clash: { running: true } } }, mihomo: { instances: { main: { running: false } } } }));
	assert.deepEqual(replyRunning, { suites: [
		{ id: 'openclash', running: true },
		{ id: 'passwall', running: true },
		{ id: 'passwall2', running: false },
		{ id: 'mihomo', running: false }
	] });
	assert.doesNotMatch(JSON.stringify(replyRunning), /1234|xray|secret-node|cmdline/i);

	/* 4. PassWall 2 running via varEtc/passwall2/bin/sing-box + procd takes precedence for passwall */
	assert.deepEqual(norm(runFixture(({ initDir, procDir, tmpEtc, varEtc }) => {
		fs.writeFileSync(path.join(initDir, 'passwall'), '#!/bin/sh\n');
		fs.writeFileSync(path.join(initDir, 'passwall2'), '#!/bin/sh\n');
		fs.mkdirSync(path.join(tmpEtc, 'passwall', 'bin'), { recursive: true });
		fs.mkdirSync(path.join(varEtc, 'passwall2', 'bin'), { recursive: true });
		fs.mkdirSync(path.join(procDir, '42'), { recursive: true });
		fs.writeFileSync(path.join(procDir, '42', 'cmdline'), tmpEtc + '/passwall/bin/xray\0');
		fs.mkdirSync(path.join(procDir, '43'), { recursive: true });
		fs.writeFileSync(path.join(procDir, '43', 'cmdline'), varEtc + '/passwall2/bin/sing-box\0run\0');
	}, { passwall: { instances: { main: { running: false } } } })), { suites: [
		{ id: 'passwall', running: false },
		{ id: 'passwall2', running: true }
	] });

	/* 5. Non-PassWall init scripts (e.g. openclash, dropbear) never trigger fallback */
	assert.deepEqual(norm(runFixture(({ initDir, procDir, tmpEtc }) => {
		fs.writeFileSync(path.join(initDir, 'openclash'), '#!/bin/sh\n');
		fs.writeFileSync(path.join(initDir, 'dropbear'), '#!/bin/sh\n');
		fs.mkdirSync(path.join(tmpEtc, 'openclash', 'bin'), { recursive: true });
		fs.mkdirSync(path.join(procDir, '99'), { recursive: true });
		fs.writeFileSync(path.join(procDir, '99', 'cmdline'), tmpEtc + '/openclash/bin/clash\0');
	}, {})), { suites: [] });
});
