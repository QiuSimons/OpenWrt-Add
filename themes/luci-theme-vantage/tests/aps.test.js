'use strict';
/* luci-app-vantage-aps' ucode: the shared checks (vantage.aps), the
   pairing plugin (luci.vantage-pair) in a sandbox of its own files, and
   the access point's report against a fake sysfs and ubus. Runs under a
   host ucode binary ($UCODE, else `ucode` on PATH; skipped otherwise),
   with the doubles in tests/ucode/aps-stubs. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const mkTmp = require('./tmpdir');

const ROOT = path.join(__dirname, '..');
const PKG = path.join(ROOT, 'luci-app-vantage-aps/root');
const MODULES = path.join(PKG, 'usr/share/ucode');
const PLUGIN = path.join(PKG, 'usr/share/rpcd/ucode/luci.vantage-pair');
const REPORT = path.join(PKG, 'usr/libexec/vantage/report');
const STUBS = path.join(__dirname, 'ucode/aps-stubs');
const HARNESS = path.join(__dirname, 'ucode/aps-harness.uc');

function findUcode() {
	const cands = [ process.env.UCODE ].concat((process.env.PATH || '').split(path.delimiter).map(d => d && path.join(d, 'ucode')));
	for (const c of cands) {
		if (!c) continue;
		try { fs.accessSync(c, fs.constants.X_OK); return c; } catch (e) {}
	}
	return null;
}
const UCODE = findUcode();
const NO_UCODE = UCODE ? false : 'no ucode binary (set UCODE=/path/to/ucode)';

function ucodeArgs() {
	const args = [ '-L', STUBS, '-L', MODULES ];
	const lib = UCODE && path.join(path.dirname(UCODE), '../lib/ucode');
	if (lib && fs.existsSync(lib)) args.push('-L', lib);
	return args;
}

/* an Ed25519 public key blob in base64, its 32 key bytes all `fill` */
const blob = fill => Buffer.concat([ Buffer.from([ 0, 0, 0, 11 ]), Buffer.from('ssh-ed25519'), Buffer.from([ 0, 0, 0, 32 ]), Buffer.alloc(32, fill) ]);
const key = fill => blob(fill).toString('base64');
/* dropbear's key file for it: string "ssh-ed25519", 32 private bytes, the 32 public ones */
const keyFile = fill => Buffer.concat([ Buffer.from([ 0, 0, 0, 11 ]), Buffer.from('ssh-ed25519'), Buffer.from([ 0, 0, 0, 64 ]), Buffer.alloc(32, 0xee), Buffer.alloc(32, fill) ]);

const K1 = key(1), K2 = key(2), K3 = key(3);
const routerCode = (k, n) => [ 'vantage-router', '1', 'ssh-ed25519', k, n ].join(' ');
const AP_MAC = '00:00:5e:00:53:a1';
const apCode = (k, a, p, n, m) => [ 'vantage-ap', '1', 'ssh-ed25519', k, a, String(p), m || AP_MAC, n ].join(' ');

/* ------------------------------------------------------------ module */

function runModule(cases) {
	const dir = mkTmp('vantage-aps-');
	const file = path.join(dir, 'cases.json');
	fs.writeFileSync(file, JSON.stringify(cases));
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-D', 'MODE=module', '-D', 'CASES=' + file, HARNESS ]), { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	return JSON.parse(r.stdout);
}

test('vantage.aps: keys are exactly an Ed25519 blob', { skip: NO_UCODE }, () => {
	const bad19 = 'AAAAC3NzaC1lZDI1NTE5AAAAIQ' + K1.slice(26);
	const rsa = Buffer.concat([ Buffer.from([ 0, 0, 0, 7 ]), Buffer.from('ssh-rsa'), Buffer.alloc(40, 1) ]).toString('base64');
	const cases = [ K1, K1 + '=', K1.slice(0, -1), bad19, rsa, K1 + ' ', ' ' + K1, K1.replace(/.$/, '!'), 12, null, '' ];
	const r = runModule(cases.map(v => [ 'key', v ]));
	assert.deepEqual(r, [ K1, null, null, null, null, null, null, null, null, null, null ]);
});

test('vantage.aps: names, addresses, ports', { skip: NO_UCODE }, () => {
	const names = [ 'ap-hall', 'AP.2_x', 'a', 'x'.repeat(63), 'x'.repeat(64), '-ap', '.ap', 'ap hall', 'ap\nhall', 'ap;rm', '', 7 ];
	assert.deepEqual(runModule(names.map(v => [ 'name', v ])), [ 'ap-hall', 'AP.2_x', 'a', 'x'.repeat(63), null, null, null, null, null, null, null, null ]);
	const addrs = [
		[ '192.0.2.10', '192.0.2.10' ], [ '198.51.100.255', '198.51.100.255' ], [ '0.1.2.3', null ], [ '127.0.0.1', null ],
		[ '224.0.0.1', null ], [ '255.255.255.255', null ], [ '192.0.2.256', null ], [ '192.0.2.01', null ], [ '192.0.2', null ],
		[ ' 192.0.2.1', null ], [ '2001:db8::1', '2001:db8::1' ], [ '2001:DB8::A', '2001:db8::a' ], [ '2001:db8:0:0:0:0:0:1', '2001:db8:0:0:0:0:0:1' ],
		[ 'fe80::1', null ], [ 'ff02::1', null ], [ '::1', null ], [ '::', null ], [ '2001:db8::1::2', null ], [ '2001:db8:::1', null ],
		[ '1:2:3:4:5:6:7:8:9', null ], [ '[2001:db8::1]', null ], [ '2001:db8::1%br-lan', null ], [ 'router.lan', null ], [ 5, null ]
	];
	assert.deepEqual(runModule(addrs.map(a => [ 'addr', a[0] ])), addrs.map(a => a[1]));
	const ports = [ [ 22, 22 ], [ '22', 22 ], [ 65535, 65535 ], [ 0, null ], [ 65536, null ], [ '2a', null ], [ -1, null ], [ 22.5, null ] ];
	assert.deepEqual(runModule(ports.map(p => [ 'port', p[0] ])), ports.map(p => p[1]));
	assert.deepEqual(runModule([ [ 'name_of', 'My Router!', 'router' ], [ 'name_of', '---', 'router' ], [ 'name_of', null, 'access-point' ], [ 'name_of', 'x'.repeat(80), 'r' ] ]),
		[ 'My-Router-', 'router', 'access-point', 'x'.repeat(63) ]);
});

test('vantage.aps: codes parse only in their exact form', { skip: NO_UCODE }, () => {
	const ok = routerCode(K1, 'gw');
	const r = runModule([
		[ 'parse_router', ok ], [ 'parse_router', '  ' + ok + '\r\n' ], [ 'parse_router', ok.replace(/ /g, '\t') ],
		[ 'parse_router', ok + ' extra' ], [ 'parse_router', ok.replace('vantage-router 1', 'vantage-router 2') ],
		[ 'parse_router', ok.replace('ssh-ed25519', 'ssh-rsa') ], [ 'parse_router', routerCode(K1, 'g w') ],
		[ 'parse_router', routerCode(K1, 'gw\ncommand="sh"') ], [ 'parse_router', routerCode(K1, 'gw') + ' '.repeat(600) + 'x' ],
		[ 'parse_router', apCode(K1, '192.0.2.10', 22, 'ap') ], [ 'parse_router', null ],
		[ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap-hall') ], [ 'parse_ap', apCode(K2, '2001:DB8::10', '2222', 'ap') ],
		[ 'parse_ap', apCode(K2, '192.0.2.10', 0, 'ap') ], [ 'parse_ap', apCode(K2, 'fe80::1', 22, 'ap') ],
		[ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap') + ' x' ], [ 'parse_ap', ok ],
		[ 'router_code', K1, 'gw' ], [ 'ap_code', K2, '192.0.2.10', 22, AP_MAC, 'ap' ],
		[ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap', '00:00:5E:00:53:A1') ], [ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap', '01:00:5e:00:53:a1') ],
		[ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap', '00:00:00:00:00:00') ], [ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap', '00-00-5e-00-53-a1') ],
		[ 'parse_ap', [ 'vantage-ap', '1', 'ssh-ed25519', K2, '192.0.2.10', '22', 'ap' ].join(' ') ]
	]);
	assert.deepEqual(r.slice(0, 3), [ { key: K1, name: 'gw' }, { key: K1, name: 'gw' }, { key: K1, name: 'gw' } ]);
	assert.deepEqual(r.slice(3, 11), [ null, null, null, null, null, null, null, null ]);
	assert.deepEqual(r.slice(11, 17), [ { key: K2, addr: '192.0.2.10', port: 22, mac: AP_MAC, name: 'ap-hall' }, { key: K2, addr: '2001:db8::10', port: 2222, mac: AP_MAC, name: 'ap' }, null, null, null, null ]);
	assert.deepEqual(r.slice(17, 19), [ ok, apCode(K2, '192.0.2.10', 22, 'ap') ]);
	/* the MAC: lower-cased; multicast, all zeros, dashes or none: no reply */
	assert.deepEqual(r.slice(19), [ { key: K2, addr: '192.0.2.10', port: 22, mac: AP_MAC, name: 'ap' }, null, null, null, null ]);
});

test('vantage.aps: the paired list keeps valid entries once, at most 16', { skip: NO_UCODE }, () => {
	const e = (i, k) => ({ id: i.toString(16).padStart(16, '0'), name: 'ap' + i, key: k, addr: '192.0.2.' + (i + 1), port: 22, mac: AP_MAC });
	const many = Array.from({ length: 20 }, (_, i) => e(i, key(10 + i)));
	const r = runModule([
		[ 'aps', JSON.stringify([ e(1, K1), e(1, K2), e(2, K1), Object.assign(e(3, K3), { addr: '127.0.0.1' }), Object.assign(e(4, key(4)), { port: '22' }), Object.assign(e(5, key(5)), { mac: null }), 'x', null ]) ],
		[ 'aps', JSON.stringify(many) ], [ 'aps', 'not json' ], [ 'aps', '{"id":1}' ], [ 'aps', null ]
	]);
	assert.deepEqual(r[0], [ e(1, K1), Object.assign(e(4, key(4)), { port: 22 }) ]);
	assert.equal(r[1].length, 16);
	assert.deepEqual(r.slice(2), [ [], [], [] ]);
});

test('vantage.aps find_addrs: where a MAC is now, from the neighbour table and the leases', { skip: NO_UCODE }, () => {
	const arp = 'IP address       HW type     Flags       HW address            Mask     Device\n' +
		'192.0.2.40       0x1         0x2         00:00:5E:00:53:A1     *        br-lan\n' +
		'192.0.2.41       0x1         0x0         00:00:5e:00:53:a1     *        br-lan\n' +
		'192.0.2.42       0x1         0x2         00:00:5e:00:53:a2     *        br-lan\n' +
		'127.0.0.1        0x1         0x2         00:00:5e:00:53:a1     *        lo\n';
	const leases = '1700000000 00:00:5e:00:53:a1 192.0.2.43 ap-hall *\n1700000000 00:00:5e:00:53:a1 192.0.2.40 ap-hall *\n' +
		'1700000000 00:00:5e:00:53:a3 192.0.2.44 other *\n1700000000 00:00:5e:00:53:a1 2001:db8::5 ap-hall *\ngarbage\n';
	const r = runModule([ [ 'find_addrs', AP_MAC, arp, leases, LAN_NET ], [ 'find_addrs', '00:00:5E:00:53:A1', arp, null, LAN_NET ], [ 'find_addrs', null, arp, leases, LAN_NET ],
		[ 'find_addrs', '01:00:5e:00:53:a1', arp, leases, LAN_NET ], [ 'find_addrs', AP_MAC, null, null, LAN_NET ] ]);
	assert.deepEqual(r, [ [ '192.0.2.43', '192.0.2.40' ], [ '192.0.2.40' ], [], [], [] ], 'what dnsmasq leased it first, then the neighbour table');
});

/* this router's LAN as ubus network.interface dump gives it, and as network_of() hands it on */
const LAN_IF = { interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ],
	'ipv6-address': [], 'ipv6-prefix-assignment': [ { address: '2001:db8:1::', mask: 64, 'local-address': { address: '2001:db8:1::1', mask: 64 } } ] };
const WAN_IF = { interface: 'wan', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '203.0.113.2', mask: 29 } ], 'ipv6-address': [ { address: '2001:db8:ffff::2', mask: 64 } ] };
const GUEST_IF = { interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '198.51.100.1', mask: 25 } ] };
const LAN_NET = { dev: 'br-lan', nets: [ [ [ 192, 0, 2, 1 ], 24 ] ] };
const DUMP = { interface: [ { interface: 'loopback', up: true, l3_device: 'lo', 'ipv4-address': [ { address: '127.0.0.1', mask: 8 } ] }, WAN_IF, LAN_IF, GUEST_IF ] };

test('vantage.aps: an access point is looked for on the network it was paired on only', { skip: NO_UCODE }, () => {
	const N = a => [ 'network_of', a, DUMP.interface ];
	const nets = runModule([ N('192.0.2.10'), N('192.0.2.255'), N('198.51.100.10'), N('198.51.100.200'), N('203.0.113.6'), N('203.0.113.9'), N('2001:db8:1::10'), N('2001:DB8:1:0::10'),
		N('2001:db8:ffff::9'), N('2001:db8:2::10'), N('198.51.100.129'), N(null), N('x'), [ 'network_of', '192.0.2.10', null ],
		[ 'network_of', '192.0.2.10', [ Object.assign({}, LAN_IF, { up: false }) ] ], [ 'network_of', '192.0.2.10', [ Object.assign({}, LAN_IF, { l3_device: '../x' }) ] ],
		[ 'network_of', '192.0.2.10', [ { interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 0 } ] }, null, 7 ] ] ]);
	assert.deepEqual(nets.map(n => n && n.dev), [ 'br-lan', 'br-lan', 'br-guest', null, 'eth1', null, 'br-lan', 'br-lan', 'eth1', null, null, null, null, null, null, null, null ]);
	assert.deepEqual(nets[0], LAN_NET);
	/* a wider subnet around a network's own on another interface (an uplink whose DHCP hands out a wide one) that netifd lists first: the narrowest one that holds the address */
	const wide = { interface: 'internet', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '198.51.100.2', mask: 24 } ] };
	assert.deepEqual(runModule([ [ 'network_of', '198.51.100.10', [ wide, GUEST_IF ] ], [ 'network_of', '198.51.100.10', [ GUEST_IF, wide ] ], [ 'network_of', '198.51.100.200', [ wide, GUEST_IF ] ] ]).map(n => n && n.dev),
		[ 'br-guest', 'br-guest', 'eth1' ]);
	assert.deepEqual(nets[6], LAN_NET, 'paired by an IPv6 address: that network\'s IPv4 subnets');
	/* the neighbour table takes a row under any MAC and address from any device of a network: rows of other
	   networks, rows outside the network's subnets and leases outside them are not followed */
	const row = (ip, dev) => ip + ' 0x1 0x2 ' + AP_MAC + ' * ' + dev + '\n';
	const arp = 'IP address HW type Flags HW address Mask Device\n' + row('203.0.113.5', 'eth1') + row('198.51.100.9', 'br-guest') + row('192.0.2.50', 'br-guest') + row('192.0.2.51', 'eth1') +
		row('198.51.100.10', 'br-lan') + row('203.0.113.77', 'br-lan') + row('192.0.2.60', 'br-lan') + row('192.0.2.61', 'br-lan.10');
	const leases = '1 ' + AP_MAC + ' 198.51.100.20 x *\n1 ' + AP_MAC + ' 192.0.2.70 x *\n';
	assert.deepEqual(runModule([ [ 'find_addrs', AP_MAC, arp, leases, LAN_NET ], [ 'find_addrs', AP_MAC, arp, leases, null ], [ 'find_addrs', AP_MAC, arp, leases, { dev: 'br-lan', nets: [] } ],
		[ 'find_addrs', AP_MAC, arp, leases, { dev: 'eth1', nets: [ [ [ 203, 0, 113, 2 ], 29 ] ] } ], [ 'find_addrs', AP_MAC, arp, leases, { dev: '../x', nets: LAN_NET.nets } ] ]),
		[ [ '192.0.2.70', '192.0.2.60' ], [], [], [ '203.0.113.5' ], [] ]);
	/* four rows of other networks no longer push the real one out of the four that are tried */
	const planted = 'h\n' + [ 1, 2, 3, 4 ].map(i => row('198.51.100.' + i, 'br-guest')).join('') + row('192.0.2.90', 'br-lan');
	assert.deepEqual(runModule([ [ 'find_addrs', AP_MAC, planted, '', LAN_NET ], [ 'next_addr', AP_MAC, '192.0.2.10', {}, planted, '', LAN_NET ] ]), [ [ '192.0.2.90' ], '192.0.2.90' ]);
	/* at most four, of the right network too */
	assert.equal(runModule([ [ 'find_addrs', AP_MAC, 'h\n' + [ 1, 2, 3, 4, 5, 6 ].map(i => row('192.0.2.' + (100 + i), 'br-lan')).join(''), '', LAN_NET ] ])[0].length, 4);
});

/* the LAN after its subnet was changed: the same network, by name and device, with another subnet */
const LAN_MOVED = Object.assign({}, LAN_IF, { 'ipv4-address': [ { address: '198.51.100.1', mask: 24 } ] });
const MOVED_NET = { dev: 'br-lan', nets: [ [ [ 198, 51, 100, 1 ], 24 ] ] };

test('vantage.aps: a network\'s name is a uci section\'s; the paired list takes an entry with one, without one, and none with a name that is no name', { skip: NO_UCODE }, () => {
	const names = [ [ 'lan', 'lan' ], [ 'LAN_2', 'LAN_2' ], [ 'a', 'a' ], [ '_', '_' ], [ 'x'.repeat(64), 'x'.repeat(64) ], [ 'x'.repeat(65), null ], [ '', null ], [ 'br-lan', null ], [ 'lan.1', null ],
		[ 'lan guest', null ], [ 'lan\n', null ], [ ' lan', null ], [ 'lan\u0000x', null ], [ '../x', null ], [ 'län', null ], [ 7, null ], [ null, null ], [ [ 'lan' ], null ], [ { lan: 1 }, null ], [ true, null ] ];
	assert.deepEqual(runModule(names.map(n => [ 'net', n[0] ])), names.map(n => n[1]));
	const e = (i, k, extra) => Object.assign({ id: i.toString(16).padStart(16, '0'), name: 'ap' + i, key: k, addr: '192.0.2.' + (i + 1), port: 22, mac: AP_MAC }, extra);
	const withNet = e(1, K1, { net: 'lan' }), old = e(2, K2), guest = e(3, K3, { net: 'guest_2' });
	const good = JSON.stringify([ withNet, old, guest ]);
	const r = runModule([ [ 'aps', good ], [ 'aps', good, true ] ]);
	/* the name kept where there is one; no net at all on an entry without (written back, such an entry is as it was) */
	assert.deepEqual(r, [ [ withNet, old, guest ], [ withNet, old, guest ] ]);
	assert.deepEqual(r[0].map(a => 'net' in a), [ true, false, true ]);
	/* a net that is no name: no entry, as with any other field. The collector passes it over; the one who writes the list back gets none */
	for (const bad of [ '', 'br-lan', 'lan.1', 'lan ', 'x'.repeat(65), 'lan\u0000x', 5, null, true, [ 'lan' ], { name: 'lan' } ]) {
		const text = JSON.stringify([ withNet, e(4, key(4), { net: bad }), old ]);
		assert.deepEqual(runModule([ [ 'aps', text ], [ 'aps', text, true ] ]), [ [ withNet, old ], null ], JSON.stringify(bad));
	}
	/* a field of some later version is passed over, as before; it is not the network */
	assert.deepEqual(runModule([ [ 'aps', JSON.stringify([ Object.assign({ network: 'guest', Net: 'guest' }, old) ]), true ] ]), [ [ old ] ]);
});

test('vantage.aps: the network of a pairing by name, the one its address is on then; by that name it is known again whatever its subnet is now', { skip: NO_UCODE }, () => {
	/* net_of: the name of the very interface network_of() finds */
	const addrs = [ '192.0.2.10', '192.0.2.255', '198.51.100.10', '198.51.100.200', '203.0.113.6', '203.0.113.9', '2001:db8:1::10', '2001:DB8:1:0::10', '2001:db8:ffff::9', '2001:db8:2::10', null, 'x' ];
	const got = runModule(addrs.flatMap(a => [ [ 'net_of', a, DUMP.interface ], [ 'network_of', a, DUMP.interface ] ]));
	assert.deepEqual(addrs.map((a, i) => got[2 * i]), [ 'lan', 'lan', 'guest', null, 'wan', null, 'lan', 'lan', 'wan', null, null, null ]);
	const dev = { lan: 'br-lan', guest: 'br-guest', wan: 'eth1' };
	addrs.forEach((a, i) => assert.equal(got[2 * i + 1] ? got[2 * i + 1].dev : null, got[2 * i] ? dev[got[2 * i]] : null, a + ': one rule for both'));
	const wide = { interface: 'internet', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '198.51.100.2', mask: 24 } ] };
	assert.deepEqual(runModule([ [ 'net_of', '198.51.100.10', [ wide, GUEST_IF ] ], [ 'net_of', '198.51.100.10', [ GUEST_IF, wide ] ], [ 'net_of', '198.51.100.200', [ wide, GUEST_IF ] ] ]),
		[ 'guest', 'guest', 'internet' ], 'the narrowest subnet that holds it');
	/* no name to keep: the interface down or without a device, netifd silent, or a name that is none (what netifd was handed by another program) */
	const named = n => [ Object.assign({}, LAN_IF, { interface: n }) ];
	assert.deepEqual(runModule([ [ 'net_of', '192.0.2.10', [ Object.assign({}, LAN_IF, { up: false }) ] ], [ 'net_of', '192.0.2.10', [ Object.assign({}, LAN_IF, { l3_device: '../x' }) ] ],
		[ 'net_of', '192.0.2.10', null ], [ 'net_of', '192.0.2.10', named('my-lan') ], [ 'net_of', '192.0.2.10', named('x'.repeat(65)) ], [ 'net_of', '192.0.2.10', named(7) ],
		[ 'net_of', '192.0.2.10', named(undefined) ], [ 'net_of', '192.0.2.10', named('lan\u0000') ], [ 'network_of', '192.0.2.10', named('my-lan') ] ]),
		[ null, null, null, null, null, null, null, null, LAN_NET ]);

	/* network_named: that interface now, its device and the subnets it has now */
	const N = (n, ifaces) => [ 'network_named', n, ifaces ];
	const moved = [ WAN_IF, LAN_MOVED, { interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ] } ];
	const bare = Object.assign({}, LAN_IF, { 'ipv4-address': [] });
	const r = runModule([ N('lan', DUMP.interface), N('guest', DUMP.interface), N('lan', moved), N('guest', moved),
		/* gone (renamed or removed), down, without a device: nowhere */
		N('lan', [ WAN_IF, GUEST_IF ]), N('lan', [ Object.assign({}, LAN_IF, { interface: 'home' }) ]), N('lan', [ Object.assign({}, LAN_IF, { up: false }) ]),
		N('lan', [ Object.assign({}, LAN_IF, { up: 1 }) ]), N('lan', [ Object.assign({}, LAN_IF, { l3_device: '../x' }) ]), N('lan', [ Object.assign({}, LAN_IF, { l3_device: null }) ]),
		N('lan', null), N('lan', {}), N('lan', [ null, 7, 'lan', [ LAN_IF ] ]),
		/* the name itself, whole: no other spelling, no part of one, nothing that is no name */
		N('LAN', DUMP.interface), N('lan6', DUMP.interface), N('la', DUMP.interface), N('lan\u0000', DUMP.interface), N('', DUMP.interface), N(null, DUMP.interface), N(7, DUMP.interface),
		N('br-lan', [ Object.assign({}, LAN_IF, { interface: 'br-lan' }) ]), N([ 'lan' ], DUMP.interface),
		/* up, and without an IPv4 subnet for now: the network, with nowhere in it to look */
		N('lan', [ bare ]),
		/* the first of that name is the one, as it is (netifd lists a name once) */
		N('lan', [ Object.assign({}, LAN_IF, { up: false }), LAN_MOVED ]) ]);
	assert.deepEqual(r.slice(0, 4), [ LAN_NET, { dev: 'br-guest', nets: [ [ [ 198, 51, 100, 1 ], 25 ] ] }, MOVED_NET, { dev: 'br-guest', nets: [ [ [ 192, 0, 2, 1 ], 24 ] ] } ]);
	assert.deepEqual(r.slice(4, 13), Array(9).fill(null), 'gone, down or without a device');
	assert.deepEqual(r.slice(13, 22), Array(9).fill(null), 'the name whole, and only a name');
	assert.deepEqual(r.slice(22), [ { dev: 'br-lan', nets: [] }, null ]);

	/* the search there: what its MAC has now inside the network's new subnet, on its device. The subnet it was paired in is another
	   network's by now (the guests'): rows and leases there are not followed, nor is the address it was paired at */
	const row = (ip, dev) => ip + ' 0x1 0x2 ' + AP_MAC + ' * ' + dev + '\n';
	const arp = 'IP address HW type Flags HW address Mask Device\n' + row('192.0.2.60', 'br-guest') + row('192.0.2.61', 'br-lan') + row('198.51.100.60', 'br-guest') + row('198.51.100.61', 'br-lan') + row('203.0.113.5', 'eth1');
	const leases = '1 ' + AP_MAC + ' 192.0.2.70 x *\n1 ' + AP_MAC + ' 198.51.100.70 x *\n';
	assert.deepEqual(runModule([ [ 'find_addrs', AP_MAC, arp, leases, MOVED_NET ], [ 'next_addr', AP_MAC, '192.0.2.10', {}, arp, leases, MOVED_NET ],
		[ 'next_addr', AP_MAC, '192.0.2.10', { '198.51.100.70': true }, arp, leases, MOVED_NET ], [ 'next_addr', AP_MAC, '192.0.2.10', { '198.51.100.70': true, '198.51.100.61': true }, arp, leases, MOVED_NET ],
		[ 'find_addrs', AP_MAC, arp, leases, { dev: 'br-lan', nets: [] } ], [ 'find_addrs', AP_MAC, arp, leases, null ] ]),
		[ [ '198.51.100.70', '198.51.100.61' ], '198.51.100.70', '198.51.100.61', null, [], [] ]);
	/* at most four there too, counted after those already tried */
	const many = 'h\n' + [ 1, 2, 3, 4, 5, 6 ].map(i => row('198.51.100.' + (100 + i), 'br-lan')).join('');
	assert.deepEqual(runModule([ [ 'find_addrs', AP_MAC, many, '', MOVED_NET ], [ 'find_addrs', AP_MAC, many, '', MOVED_NET, { '198.51.100.101': true, '198.51.100.102': true, '198.51.100.103': true } ] ]),
		[ [ 101, 102, 103, 104 ].map(n => '198.51.100.' + n), [ 104, 105, 106 ].map(n => '198.51.100.' + n) ]);
});

test('vantage.aps: no NUL byte passes a check; loopback, link-local and IPv4-mapped addresses however spelled do not either', { skip: NO_UCODE }, () => {
	/* ucode matches a regular expression against the bytes before a NUL only */
	const nul = runModule([ [ 'name', 'ap\u0000evil' ], [ 'mac', AP_MAC + '\u0000x' ], [ 'addr', '192.0.2.1\u0000x' ], [ 'key', K1 + '\u0000' ], [ 'id', '0123456789abcdef\u0000' ], [ 'port', '22\u0000' ],
		[ 'parse_router', routerCode(K1, 'gw\u0000 x') ], [ 'parse_ap', apCode(K2, '192.0.2.10', 22, 'ap') + '\u0000' ],
		[ 'normalize', { v: 1, ssids: [ { ifname: 'w0' }, { ifname: 'w0\u0000b' } ], stations: [ { mac: MAC_(1), ifname: 'w0' }, { mac: MAC_(1) + '\u0000x', ifname: 'w0' }, { mac: MAC_(2), ifname: 'w0\u0000' }, { mac: MAC_(3), ifname: 7 }, { mac: MAC_(4), ifname: true } ] } ] ]);
	assert.deepEqual(nul.slice(0, 8), [ null, null, null, null, null, null, null, null ]);
	assert.deepEqual([ nul[8].ssids.map(x => x.ifname), nul[8].stations.map(x => x.mac) ], [ [ 'w0' ], [ MAC_(1) ] ], 'one SSID, one station: no NUL twin, no ifname that is not a string');
	const addrs = [ '0::1', '::0', '0:0:0:0:0:0:0:1', '0:0:0:0:0:0:0:0', '::0:1', '::2', '::ffff:c000:201', '::ffff:7f00:1', '64:ff9b::c000:201', [ 169, 254, 1, 1 ].join('.'),
		'192.0.2.1,198.51.100.1', '192.0.2.1;id', '192.0.2.1\n', '-oProxyCommand=x', '192.0.2.1/22', '192.0.2.1^x', 'root@192.0.2.1' ];
	assert.deepEqual(runModule(addrs.map(a => [ 'addr', a ])), addrs.map(() => null));
	assert.deepEqual(runModule([ [ 'addr', '100::1' ], [ 'addr', '2001:db8:0:1::20' ], [ 'addr', '2001:db8::' ] ]), [ '100::1', '2001:db8:0:1::20', '2001:db8::' ]);
});

/* dbclient's own last line, up to its reason */
const DBC = '/usr/bin/dbclient: Connection to root@192.0.2.10:22 exited: ';

test('vantage.aps: how a fetch ended, the state it makes, and where to look next', { skip: NO_UCODE }, () => {
	const E = (code, out, err, timedout) => [ 'fetch_error', code, out, err, !!timedout, 100 ];
	assert.deepEqual(runModule([
		E(0, '{}', ''), E(0, '{}', '', true), E(0, '', ''), E(0, 'x'.repeat(101), ''), E(0, null, ''), E(1, '{}', ''),
		E(1, '', 'dbclient: Connection to root@192.0.2.10:22 exited: Connect failed: Connection refused'), E(1, '', null),
		E(1, '', '\n\nssh-ed25519 host key mismatch for 192.0.2.10 !\nFingerprint is SHA256:x'), E(1, '', "Host '192.0.2.10' key unknown.\n" + DBC + 'Not accepted automatically'),
		E(1, '', DBC + 'No auth methods could be used.'), E(127, '', 'ash: /usr/libexec/vantage/report: not found'), E(126, '', 'ash: /usr/libexec/vantage/report: No such file or directory'),
		E(127, '', 'ash: something-else: not found')
	]), [ null, 'timeout', 'unreachable', 'invalid', 'unreachable', 'invalid', 'unreachable', 'unreachable', 'hostkey', 'hostkey', 'denied', 'missing', 'missing', 'unreachable' ],
		'no bytes on standard output and no word of dbclient\'s or of the access point\'s shell: not its answer');
	/* dbclient's error text as Dropbear 2024.86 and 2025.89 write it (taken from both, on OpenWrt 24.10 and 25.12) */
	assert.deepEqual(runModule([
		E(1, '', '\n' + DBC + 'No auth methods could be used.\n'),
		E(1, '', '/usr/bin/dbclient: Connection to root@2001:db8::10:22 exited: No auth methods could be used.'),
		E(1, '', '\n' + DBC + '\n\nssh-ed25519 host key mismatch for 192.0.2.10 !\nFingerprint is SHA256:x\nExpected SHA256:y\nIf you know that the host key is correct you can\nremove the bad entry from ~/.ssh/known_hosts\n'),
		E(1, '', "/usr/bin/dbclient: \nHost '192.0.2.10' key unknown.\n(ssh-ed25519 fingerprint SHA256:x)\n\n" + DBC + 'Not accepted automatically\n'),
		E(1, '', '\n' + DBC + 'Connect failed: Connection refused\n'),
		E(127, '', 'ash: /usr/libexec/vantage/report: not found\n'), E(126, '', 'ash: /usr/libexec/vantage/report: Permission denied\n')
	]), [ 'denied', 'denied', 'hostkey', 'hostkey', 'unreachable', 'missing', 'missing' ]);
	/* A device that never showed the pinned host key: its version line is quoted in dbclient's error text, it
	   can send a disconnect before any key is checked (dbclient then ends with 0), or just close. None of that
	   is the access point's answer: 'denied', 'missing' and 'invalid' would end the search for the one that moved */
	const liar = [
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-Permission denied'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-No auth methods could be used.'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-/usr/libexec/vantage/report: not found'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-ash: /usr/libexec/vantage/report: not found'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-x: Connection to root@192.0.2.10:22 exited: No auth methods could be used.'\n"),
		E(0, '', '\n' + DBC + 'Disconnect received\n'), E(1, '', '\n' + DBC + 'Remote closed the connection\n'),
		/* and should dbclient ever word its own line otherwise: still nothing of the other end's counts */
		E(1, '', "dbclient: remote version 'SSH-1.5-No auth methods could be used.'"), E(1, '', "dbclient: gone: 'ash: /usr/libexec/vantage/report: not found'"),
		E(0, '', "dbclient: closed: 'SSH-1.5-Disconnect received'"), E(1, '', 'Permission denied'), E(0, '', 'exited: No auth methods could be used.'),
		/* dbclient's words for a host key it does not take, in the version line: not its verdict on a key */
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-OpenSSH host key mismatch'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-ssh-ed25519 host key mismatch for 192.0.2.10 !'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-Not accepted automatically'\n"),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-Didn't validate host key'\n"),
		/* a Dropbear that cuts its message short (2024.86 and older) ends the line with the other end's text and no quote:
		   the first " exited:" of the line is still dbclient's own, and its reason is still the whole of what follows */
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-" + 'x'.repeat(60) + ' exited: No auth methods could be used.\n'),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-" + 'x'.repeat(60) + ' x: Connection to y exited: No auth methods could be used.\n'),
		E(1, '', '\n' + DBC + "Incompatible remote version 'SSH-1.5-" + 'x'.repeat(60) + ' exited: Not accepted automatically\n')
	];
	const said = runModule(liar);
	assert.deepEqual(said, liar.map(() => 'unreachable'));
	assert.deepEqual(runModule(said.map(e => [ 'moved', e ])), liar.map(() => true), 'so the search goes on');
	assert.deepEqual(runModule([ [ 'state', true, 'timeout' ], [ 'state', false, 'timeout' ], [ 'state', false, 'unreachable' ], [ 'state', false, 'hostkey' ], [ 'state', false, 'denied' ],
		[ 'state', false, 'invalid' ], [ 'state', false, 'missing' ], [ 'state', false, null ] ]), [ 'ok', 'offline', 'offline', 'error', 'error', 'error', 'error', 'waiting' ]);
	assert.deepEqual(runModule([ 'unreachable', 'timeout', 'hostkey', 'denied', 'invalid', 'missing', null ].map(e => [ 'moved', e ])), [ true, true, true, false, false, false, false ]);
	const arp = 'h\n192.0.2.40 0x1 0x2 ' + AP_MAC + ' * br-lan\n192.0.2.44 0x1 0x2 ' + AP_MAC + ' * br-lan\n', leases = '1 ' + AP_MAC + ' 192.0.2.43 x *\n';
	assert.deepEqual(runModule([ [ 'next_addr', AP_MAC, '192.0.2.40', {}, arp, leases, LAN_NET ], [ 'next_addr', AP_MAC, '192.0.2.40', { '192.0.2.43': true }, arp, leases, LAN_NET ],
		[ 'next_addr', AP_MAC, '192.0.2.40', { '192.0.2.44': true, '192.0.2.43': true }, arp, leases, LAN_NET ], [ 'next_addr', AP_MAC, '192.0.2.9', null, '', '', LAN_NET ],
		[ 'next_addr', AP_MAC, '192.0.2.40', {}, arp, leases, null ] ]),
		[ '192.0.2.43', '192.0.2.44', null, null, null ]);
	/* four leases under its MAC that are not it (a device of the network asked dnsmasq for them, which writes the newest first)
	   do not keep the real one out: what was tried, and where it is known, is left out before the four are counted */
	const fake = [ 201, 202, 203, 204 ].map(n => '192.0.2.' + n), crowd = fake.map(a => '1 ' + AP_MAC + ' ' + a + ' x *\n').join('') + '1 ' + AP_MAC + ' 192.0.2.77 x *\n';
	const all = Object.fromEntries(fake.map(a => [ a, true ]));
	assert.deepEqual(runModule([ [ 'find_addrs', AP_MAC, '', crowd, LAN_NET ], [ 'find_addrs', AP_MAC, '', crowd, LAN_NET, all ], [ 'next_addr', AP_MAC, '192.0.2.10', {}, '', crowd, LAN_NET ],
		[ 'next_addr', AP_MAC, '192.0.2.10', all, '', crowd, LAN_NET ], [ 'next_addr', AP_MAC, '192.0.2.201', { '192.0.2.202': true }, '', crowd, LAN_NET ],
		[ 'next_addr', AP_MAC, '192.0.2.77', all, '', crowd, LAN_NET ], [ 'next_addr', AP_MAC, null, 'junk', '', crowd, LAN_NET ] ]),
		[ fake, [ '192.0.2.77' ], '192.0.2.201', '192.0.2.77', '192.0.2.203', null, '192.0.2.201' ]);
	/* a lease file is read as text only as a plain file of root's or of the daemon's own account */
	const F = (st, uid) => [ 'own_file', st, uid ];
	assert.deepEqual(runModule([ F({ type: 'file', uid: 0 }, 453), F({ type: 'file', uid: 453 }, 453), F({ type: 'file', uid: 1000 }, 453), F({ type: 'file', uid: 453 }, null), F({ type: 'file', uid: 0 }, null),
		F({ type: 'fifo', uid: 0 }, 0), F({ type: 'link', uid: 0 }, 0), F({ type: 'directory', uid: 0 }, 0), F({ type: 'file' }, 453), F({ type: 'file', uid: '0' }, 453), F(null, 0), F('file', 0) ]),
		[ true, true, false, false, true, false, false, false, false, false, false, false ]);
});

const MAC_ = n => '00:00:5e:00:53:' + n.toString(16).padStart(2, '0');
const MAC = n => '00:00:5e:00:53:' + n.toString(16).padStart(2, '0');

test('vantage.aps normalize: a hostile report keeps only what fits', { skip: NO_UCODE }, () => {
	const sta = (n, ifname, extra) => Object.assign({ mac: MAC(n), ifname, signal: -50, rx_rate: 1000, tx_rate: 2000, rx_bytes: 10, tx_bytes: 20, connected: 30 }, extra || {});
	const report = {
		v: 1, name: 'ap\u0001', model: 'M'.repeat(65), uptime: -5, mac: MAC(1).toUpperCase(),
		/* its own addresses (#167): MACs of one device, each once */
		macs: [ MAC(1).toUpperCase(), MAC(2), MAC(2), 'junk', '01:00:5e:00:53:09', '00:00:00:00:00:00', 5, [ MAC(3) ] ],
		ssids: [ { ifname: 'phy0-ap0', bssid: MAC(16), ssid: 'Café', freq: 5180, channel: 36 }, { ifname: 'phy0-ap0', ssid: 'again' },
			{ ifname: 'bad name' }, { ifname: 'phy1-ap0', ssid: 'x'.repeat(33), freq: 'many' }, 'junk' ],
		stations: [ sta(32, 'phy0-ap0'), sta(32, 'phy0-ap0'), sta(33, 'nowhere'), sta(34, 'phy0-ap0', { signal: 5, rx_rate: 0, rx_bytes: -1, connected: 'x' }),
			{ mac: 'ff:ff:ff:ff:ff:fg', ifname: 'phy0-ap0' }, { mac: '00:00:00:00:00:00', ifname: 'phy0-ap0' },
			/* a station's link (#155): numbers in range, flags that are true, nothing else */
			sta(35, 'phy0-ap0', { rx_phy: { mhz: 80, mcs: 9, nss: 2, vht: true, sgi: true, more: 'x' },
				tx_phy: { mhz: 9999, mcs: -1, nss: 'two', ht: 'yes', he: 1, eht: true, sgi: 'on' } }),
			sta(36, 'phy0-ap0', { rx_phy: 'fast', tx_phy: [ 80 ] }) ],
		ports: { lan2: { speed: 1000, rx_bytes: 1, tx_bytes: 2, hosts: 1 }, lan3: { hosts: 0 }, 'x y': { hosts: 1 }, lan4: 'x' },
		wired: [ { mac: MAC(48), port: 'lan2' }, { mac: MAC(48), port: 'lan2' }, { mac: MAC(32), port: 'lan2' }, { mac: MAC(1), port: 'lan2' },
			{ mac: MAC(49), port: 'lan3' }, { mac: MAC(50), port: 'lan9' } ]
	};
	const [ r, wrongV, notObj, big ] = runModule([ [ 'normalize', report ], [ 'normalize', Object.assign({}, report, { v: 2 }) ], [ 'normalize', 'x' ],
		[ 'normalize', { v: 1, ssids: [ { ifname: 'w0' } ], macs: Array.from({ length: 100 }, (_, i) => '02:00:5e:02:00:' + i.toString(16).padStart(2, '0')), stations: Array.from({ length: 300 }, (_, i) => ({ mac: '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), ifname: 'w0' })),
			wired: Array.from({ length: 200 }, (_, i) => ({ mac: '02:00:5e:01:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), port: 'lan2' })),
			ports: Object.fromEntries(Array.from({ length: 40 }, (_, i) => [ 'p' + i, { hosts: 1 } ]).concat([ [ 'lan2', { hosts: 1 } ] ])) } ]
	]);
	assert.equal(wrongV, null);
	assert.equal(notObj, null);
	assert.deepEqual(r, {
		name: '', model: '', uptime: null, mac: MAC(1), macs: [ MAC(1), MAC(2) ],
		ssids: [ { ifname: 'phy0-ap0', bssid: MAC(16), ssid: 'Café', freq: 5180, channel: 36 }, { ifname: 'phy1-ap0', bssid: null, ssid: '', freq: null, channel: null } ],
		stations: [ sta(32, 'phy0-ap0', { rx_phy: null, tx_phy: null }),
			{ mac: MAC(34), ifname: 'phy0-ap0', signal: null, rx_rate: null, tx_rate: 2000, rx_bytes: null, tx_bytes: 20, connected: null, rx_phy: null, tx_phy: null },
			sta(35, 'phy0-ap0', { rx_phy: { mhz: 80, mcs: 9, nss: 2, ht: false, vht: true, he: false, eht: false, sgi: true },
				tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: true, sgi: false } }),
			/* neither a text nor a list is a link */
			sta(36, 'phy0-ap0', { rx_phy: null, tx_phy: null }) ],
		ports: { lan2: { speed: 1000, rx_bytes: 1, tx_bytes: 2, hosts: 1 } },
		wired: [ { mac: MAC(48), port: 'lan2' } ]
	});
	assert.equal(big.stations.length, 256);
	assert.equal(big.macs.length, 64);
	assert.equal(big.wired.length, 0, 'lan2 is not among the first 32 ports, so its hosts go');
	assert.equal(Object.keys(big.ports).length, 32);
});

test('vantage.aps normalize: names and SSIDs are well-formed UTF-8 without controls', { skip: NO_UCODE }, () => {
	const texts = [ 'Café', 'a\tb', 'a\u007fb', 'x'.repeat(32), 'x'.repeat(33), '\u{1F4FA}' ];
	const r = runModule(texts.map(t => [ 'normalize', { v: 1, ssids: [ { ifname: 'w0', ssid: t } ] } ]));
	assert.deepEqual(r.map(x => x.ssids[0].ssid), [ 'Café', '', '', 'x'.repeat(32), '', '\u{1F4FA}' ]);
});

test('vantage.aps view: increasing counters need the same boot, station and exclusive wired host', { skip: NO_UCODE }, () => {
	const report = (uptime, connected, bytes) => ({ uptime, mac: MAC(15), ssids: [ { ifname: 'w0', bssid: MAC(16) } ],
		stations: [ { mac: MAC(17), ifname: 'w0', connected, rx_bytes: bytes, tx_bytes: bytes } ],
		ports: { lan1: { rx_bytes: bytes, tx_bytes: bytes, hosts: 1 } }, wired: [ { mac: MAC(18), port: 'lan1' } ] });
	const old = report(300, 100, 1000), now = report(310, 110, 5000);
	const inputs = [
		[ now, old ], [ { ...now, uptime: 5 }, old ], [ { ...now, mac: MAC(1) }, old ],
		[ { ...now, stations: [ { ...now.stations[0], ifname: 'w1' } ], ssids: [ { ifname: 'w1' } ] }, old ],
		[ { ...now, ssids: [ { ifname: 'w0', bssid: MAC(1) } ] }, old ],
		[ report(310, 1, 5000), old ],
		[ now, { ...old, wired: [ { mac: MAC(4), port: 'lan1' } ] } ],
		[ now, { ...old, ports: { lan1: { ...old.ports.lan1, hosts: 2 } } } ],
		[ now, { ...old, wired: [] } ], [ now, { ...old, stations: [] } ]
	];
	const output = runModule(inputs.map(pair => [ 'view', ...pair, 10 ]));
	const both = [ 3200, 3200 ], none = [ null, null ];
	assert.deepEqual(output.map(v => [ v.stations[0].rx, v.stations[0].tx ]),
		[ both, none, none, none, none, none, both, both, both, none ]);
	assert.deepEqual(output.map(v => [ v.wired[0].rx, v.wired[0].tx ]),
		[ both, none, none, both, both, both, none, none, none, both ]);
	const conflict = { ...old, wired: old.wired.concat({ mac: MAC(19), port: 'lan1' }) };
	const disputed = runModule([ [ 'view', now, conflict, 10 ], [ 'view', { ...now, wired: conflict.wired }, old, 10 ] ]);
	assert.deepEqual(disputed.map(v => v.wired.map(c => [ c.rx, c.tx ])), [ [ none ], [ none, none ] ]);
});

test('vantage.aps view: rates from two reports, none across a reset or on a shared port', { skip: NO_UCODE }, () => {
	const cur = { name: 'ap', model: '', uptime: 1, mac: null, ssids: [ { ifname: 'w0', bssid: null, ssid: 's', freq: 5180, channel: 36 } ],
		stations: [ { mac: MAC(32), ifname: 'w0', signal: -50, rx_rate: 1, tx_rate: 2, rx_bytes: 2000, tx_bytes: 1000, connected: 3,
			rx_phy: { mhz: 80, mcs: 9, nss: 2, ht: false, vht: true, he: false, eht: false, sgi: true }, tx_phy: null } ],
		ports: { lan2: { speed: 100, rx_bytes: 500, tx_bytes: 600, hosts: 1 }, lan3: { speed: null, rx_bytes: 900, tx_bytes: 900, hosts: 2 } },
		wired: [ { mac: MAC(48), port: 'lan2' }, { mac: MAC(49), port: 'lan3' }, { mac: MAC(50), port: 'lan3' } ] };
	/* Both normalized reports identify the interface and the owners of the ports. */
	const prev = { stations: [ { mac: MAC(32), ifname: 'w0', rx_bytes: 1000, tx_bytes: 2000 } ], wired: cur.wired,
		ports: { lan2: { hosts: 1, rx_bytes: 0, tx_bytes: 100 }, lan3: { hosts: 2, rx_bytes: 0, tx_bytes: 0 } } };
	const [ v, first ] = runModule([ [ 'view', cur, prev, 10 ], [ 'view', cur, null, 0 ] ]);
	const [ links ] = runModule([ [ 'view', { ...cur, ssids: [ { freq: 6250, channel: 60 }, { freq: 5975, channel: 5 }, { freq: 5935, channel: 2 } ] }, null, 0 ] ]);
	assert.deepEqual(links.ssids.map(n => [ n.freq, n.band ]), [ [ null, null ], [ 5975, '6g' ], [ 5935, '6g' ] ]);
	assert.deepEqual(v.ssids, [ { ifname: 'w0', bssid: null, ssid: 's', freq: 5180, channel: 36, band: '5g' } ]);
	assert.deepEqual(v.stations, [ { mac: MAC(32), ifname: 'w0', signal: -50, rxRate: 1, txRate: 2, rx: 800, tx: null, connected: 3,
		rxPhy: { mhz: 80, mcs: 9, nss: 2, ht: false, vht: true, he: false, eht: false, sgi: true }, txPhy: null } ]);
	assert.deepEqual(v.wired, [ { mac: MAC(48), port: 'lan2', speed: 100, rx: 400, tx: 400 },
		{ mac: MAC(49), port: 'lan3', speed: null, rx: null, tx: null }, { mac: MAC(50), port: 'lan3', speed: null, rx: null, tx: null } ]);
	assert.deepEqual(first.stations[0].rx, null);
	assert.deepEqual(first.wired[0].rx, null);
	/* the access point's own addresses go through as they are */
	assert.deepEqual(runModule([ [ 'view', Object.assign({ macs: [ MAC(1), MAC(2) ] }, cur), null, 0 ] ])[0].macs, [ MAC(1), MAC(2) ]);
	/* counters a terabyte apart, or near the top of 64 bits: no rate, and no wrapped number */
	const huge = Object.assign({}, cur, { stations: [ Object.assign({}, cur.stations[0], { rx_bytes: 9223372036854775807, tx_bytes: 1000 + 1099511627776 }) ] });
	const [ h ] = runModule([ [ 'view', huge, { stations: [ { mac: MAC(32), ifname: 'w0', rx_bytes: 1000, tx_bytes: 1000 } ], ports: {} }, 10 ] ]);
	assert.deepEqual([ h.stations[0].rx, h.stations[0].tx ], [ null, 879609302220 ]);
});

/* ------------------------------------------------------------ plugin */

const DROPBEAR_OK = 'ELF...no-port-forwarding...command="...';
/* a router's key line: the report command's options, the key, and a comment naming the router and its key (the first 8 of its 32 bytes) */
const KID = k => Buffer.from(k, 'base64').subarray(19, 27).toString('hex');
const COMMENT = (k, n) => 'vantage-router@' + n + '+' + KID(k);
const OPTIONS = 'command="/usr/libexec/vantage/report",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding';
const LINE = (k, n) => OPTIONS + ' ssh-ed25519 ' + k + ' ' + COMMENT(k, n);

test('vantage.aps: a router\'s key line is written one way and known again only as that', { skip: NO_UCODE }, () => {
	const mixed = Buffer.concat([ blob(0).subarray(0, 19), Buffer.from(Array.from({ length: 32 }, (_, i) => 0xa0 + i)) ]).toString('base64');
	assert.equal(COMMENT(mixed, 'gw'), 'vantage-router@gw+a0a1a2a3a4a5a6a7');
	assert.deepEqual(runModule([ [ 'auth_line', K1, 'gw' ], [ 'auth_line', mixed, 'My-Router.lan' ] ]), [ LINE(K1, 'gw'), LINE(mixed, 'My-Router.lan') ]);
	assert.match(COMMENT(mixed, 'My-Router.lan'), /^[A-Za-z0-9.,_+@-]+$/, 'only what dropbear hands on as SSH_PUBKEYINFO');
	const P = l => [ 'parse_auth_line', l ], one = { key: K1, name: 'gw', comment: COMMENT(K1, 'gw') };
	assert.deepEqual(runModule([ P(LINE(K1, 'gw')), P(LINE(K1, 'gw') + ' '), P(LINE(K1, 'gw') + '\r'), P(LINE(K1, 'gw') + '  \r') ]), [ one, one, one, one ], 'an editor\'s blanks or carriage return after it: still that line');
	const not = [ OPTIONS + ' ssh-ed25519 ' + K1 + ' vantage-router@gw', OPTIONS + ' ssh-ed25519 ' + K1 + ' ' + COMMENT(K2, 'gw'), OPTIONS + ' ssh-ed25519 ' + K1 + ' ' + COMMENT(K1, 'g w'),
		OPTIONS + ' ssh-ed25519 ' + K1 + ' ' + COMMENT(K1, 'gw') + '+x', OPTIONS + ' ssh-ed25519 ' + K1 + ' ' + COMMENT(K1, 'gw') + ' more', ' ' + LINE(K1, 'gw'), LINE(K1, 'gw').replace(' ssh-ed25519 ', '  ssh-ed25519 '),
		LINE(K1, 'gw').replace(',no-port-forwarding', ''), LINE(K1, 'gw').replace('/vantage/report', '/vantage/report2'), 'ssh-ed25519 ' + K1 + ' ' + COMMENT(K1, 'gw'), LINE(K1, 'gw').replace(K1, 'AAAA'),
		LINE(K1, 'gw').replace('vantage-router@', 'vantage-routers@'), LINE(K1, 'gw') + '\u0000', LINE(K1, 'gw') + '\nx', '', null, 7,
		/* a tab after it: dropbear takes the key and names no comment to the report, so it is not a line the page may call its own */
		LINE(K1, 'gw') + '\t', LINE(K1, 'gw') + ' \t\r', LINE(K1, 'gw') + '\t ' ];
	assert.deepEqual(runModule(not.map(P)), not.map(() => null));
});

/* a sandbox of the plugin's files: dropbear (with or without the options
   parser), its host key, dbclient, dropbearkey (copies a prepared key),
   the collector's init script (logs its argument, and can refuse one), hostname, urandom */
function sandbox(o) {
	const dir = mkTmp('vantage-pair-');
	const p = rel => path.join(dir, rel);
	for (const d of [ 'etc/dropbear', 'etc/init.d', 'usr/sbin', 'usr/bin', 'proc', 'dev', 'sys/class/net/br-lan' ]) fs.mkdirSync(p(d), { recursive: true });
	if (o.lanMac !== null) fs.writeFileSync(p('sys/class/net/br-lan/address'), (o.lanMac ?? '00:00:5E:00:53:B1') + '\n');
	if (o.dropbear !== null) fs.writeFileSync(p('usr/sbin/dropbear'), o.dropbear ?? DROPBEAR_OK, { mode: 0o755 });
	if (o.dbclient !== false) fs.writeFileSync(p('usr/bin/dbclient'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
	fs.writeFileSync(p('keysrc'), keyFile(o.routerKey ?? 9));
	fs.writeFileSync(p('usr/bin/dropbearkey'), '#!/bin/sh\n[ "$1 $2 $3" = "-t ed25519 -f" ] && cp "' + p('keysrc') + '" "$4" && echo "$*" >> "' + p('dropbearkey.log') + '"\n', { mode: 0o755 });
	/* o.collectorFails: the words the init script refuses, once for each time a word is listed (it is logged all the same) */
	fs.writeFileSync(p('collector.fail'), (o.collectorFails || []).map(w => w + '\n').join(''));
	fs.writeFileSync(p('etc/init.d/vantage-collector'), '#!/bin/sh\necho "$*" >> "' + p('collector.log') + '"\nF="' + p('collector.fail') + '"\n' +
		'grep -qx "$1" "$F" || exit 0\nawk -v w="$1" \'!done && $0 == w { done = 1; next } { print }\' "$F" > "$F.new"\nmv "$F.new" "$F"\nexit 1\n', { mode: 0o755 });
	if (o.hostKey !== null) fs.writeFileSync(p('etc/dropbear/dropbear_ed25519_host_key'), o.hostKey ?? keyFile(7), { mode: 0o600 });
	if (o.auth != null) fs.writeFileSync(p('etc/dropbear/authorized_keys'), o.auth, { mode: 0o600 });
	if (o.aps != null) { fs.mkdirSync(p('etc/vantage'), { recursive: true }); fs.writeFileSync(p('etc/vantage/aps.json'), JSON.stringify(o.aps)); }
	if (o.haveKey) { fs.mkdirSync(p('etc/vantage'), { recursive: true }); fs.writeFileSync(p('etc/vantage/id_ed25519'), keyFile(o.routerKey ?? 9), { mode: 0o600 }); }
	fs.writeFileSync(p('proc/hostname'), (o.hostname ?? 'gw') + '\n');
	fs.writeFileSync(p('dev/urandom'), Buffer.from([ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef ]));
	return { dir, p };
}

const PATHS = {
	DIR: 'etc/vantage', KEY: 'etc/vantage/id_ed25519', APS: 'etc/vantage/aps.json', APS_TMP: 'etc/vantage/aps.json.tmp',
	AUTH: 'etc/dropbear/authorized_keys', AUTH_TMP: 'etc/dropbear/authorized_keys.vantage', HOST_KEY: 'etc/dropbear/dropbear_ed25519_host_key',
	DROPBEAR: 'usr/sbin/dropbear', DBCLIENT: 'usr/bin/dbclient', DROPBEARKEY: 'usr/bin/dropbearkey', COLLECTOR: 'etc/init.d/vantage-collector',
	HOSTNAME: 'proc/hostname', RANDOM: 'dev/urandom', NET: 'sys/class/net'
};

/* procd's word on its services (service list, all of them: 'service list'; one by name: 'service list <name>'): dropbear
   as OpenWrt's init script starts it (the command line of a 24.10 device; more arguments for a section's options), and
   the collector's service running, registered without an instance, or not there */
const dropbearCmd = (...more) => [ '/usr/sbin/dropbear', '-F', '-P', '/var/run/dropbear.1.pid', '-l', 'br-lan', '-p', '22', '-K', '300', '-T', '3', '-W', '262144' ].concat(more);
const dropbearUp = (...more) => ({ running: true, pid: 1234, command: dropbearCmd(...more) });
const COLLECTOR_UP = { 'vantage-collector': { instances: { instance1: { running: true, pid: 2345, command: [ '/usr/libexec/vantage/collector' ] } } } };
const COLLECTOR_IDLE = { 'vantage-collector': {} };
/* what procd answers about the collector, one call after the other (true: running), the last from then on */
const collectorSeq = (...runs) => ({ __seq: runs.map(r => r === true ? COLLECTOR_UP : r === false ? COLLECTOR_IDLE : r) });
const UBUS_OK = {
	'service list': { dropbear: { instances: { instance1: dropbearUp() } } },
	/* after add_ap's start; a test that removes the last one says what procd answers then */
	'service list vantage-collector': COLLECTOR_UP,
	'network.interface.lan status': { l3_device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.10', mask: 24 } ] }
};

/* run calls on one load of the plugin in a sandbox: { results, ubus, sb } */
function runPlugin(o, calls) {
	const sb = sandbox(o);
	if (o.before) o.before(sb);
	let src = fs.readFileSync(PLUGIN, 'utf8');
	for (const [ name, rel ] of Object.entries(PATHS)) {
		const re = new RegExp('^const ' + name + ' = .*$', 'm');
		assert.match(src, re, name);
		src = src.replace(re, () => 'const ' + name + ' = ' + JSON.stringify((o.paths && o.paths[name]) || sb.p(rel)) + ';');
	}
	/* a millisecond between two looks at a collector that is stopping, in place of a tenth of a second */
	assert.match(src, /^const STOP_WAIT_MS = 100;/m, 'STOP_WAIT_MS');
	src = src.replace(/^const STOP_WAIT_MS = 100;/m, () => 'const STOP_WAIT_MS = 1;');
	const plugin = sb.p('plugin.uc'), file = sb.p('case.json');
	fs.writeFileSync(plugin, src);
	fs.writeFileSync(file, JSON.stringify({ stub: { ubus: o.ubus ?? UBUS_OK, uci: o.uci ?? { dropbear: [ { '.type': 'dropbear', Port: '22' } ] } }, calls }));
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-D', 'MODE=plugin', '-D', 'PLUGIN=' + plugin, '-D', 'CASES=' + file, HARNESS ]), { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	return Object.assign(JSON.parse(r.stdout), { sb });
}
const read = (sb, rel) => fs.existsSync(sb.p(rel)) ? fs.readFileSync(sb.p(rel), 'utf8') : null;
const mode = (sb, rel) => fs.statSync(sb.p(rel)).mode & 0o777;

test('pair: a router code is made once, from the key dropbearkey writes', { skip: NO_UCODE }, () => {
	const { results, sb } = runPlugin({}, [ { method: 'status' }, { method: 'router_code' }, { method: 'router_code' }, { method: 'status' } ]);
	assert.equal(results[0].reply.router.code, null);
	assert.deepEqual(results[1].reply, { code: routerCode(key(9), 'gw') });
	assert.deepEqual(results[2].reply, results[1].reply);
	assert.equal(results[3].reply.router.code, routerCode(key(9), 'gw'));
	assert.equal(read(sb, 'dropbearkey.log'), '-t ed25519 -f ' + sb.p('etc/vantage/id_ed25519') + '\n', 'made once');
	assert.equal(mode(sb, 'etc/vantage'), 0o700);
	const nodb = runPlugin({ dbclient: false }, [ { method: 'router_code' }, { method: 'status' } ]);
	assert.deepEqual(nodb.results[0].reply, { error: 'no-dbclient' });
	assert.equal(nodb.results[1].reply.router.code, null);
	assert.equal(read(nodb.sb, 'dropbearkey.log'), null);
	const host = runPlugin({ hostname: 'My Router' }, [ { method: 'router_code' } ]);
	assert.equal(host.results[0].reply.code, routerCode(key(9), 'My-Router'));
});

test('pair: an empty key file, left by a full flash or a power cut, does not keep a router from ever getting its code', { skip: NO_UCODE }, () => {
	const key0 = before => runPlugin({ before: sb => { fs.mkdirSync(sb.p('etc/vantage'), { recursive: true, mode: 0o700 }); before(sb.p('etc/vantage/id_ed25519')); } }, [ { method: 'router_code' } ]);
	const empty = key0(f => fs.writeFileSync(f, '', { mode: 0o600 }));
	assert.deepEqual(empty.results[0].reply, { code: routerCode(key(9), 'gw') });
	/* one that holds something is not this plugin's to remove */
	const other = key0(f => fs.writeFileSync(f, 'not a key', { mode: 0o600 }));
	assert.deepEqual(other.results[0].reply, { error: 'failed' });
	assert.equal(read(other.sb, 'etc/vantage/id_ed25519'), 'not a key');
});

/* what is written beside authorized_keys on the way to replacing it (the mode it is made with is pinned in
   security-tests/test_acl_policy.js: what follows is over before a test could look) */
test('pair: a new authorized_keys is a file of its own, never one left there or a link, and does not stay when it fails', { skip: NO_UCODE }, () => {
	const own = 'ssh-ed25519 ' + K3 + ' admin@laptop\n', call = [ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } } ];
	const TMP = 'etc/dropbear/authorized_keys.vantage', AUTH = 'etc/dropbear/authorized_keys';
	/* left by an interrupted write, readable by all: a name opened anew would keep that mode, and its other names */
	const old = runPlugin({ auth: own, before: sb => { fs.writeFileSync(sb.p(TMP), 'left', { mode: 0o644 }); fs.chmodSync(sb.p(TMP), 0o644); fs.linkSync(sb.p(TMP), sb.p('etc/dropbear/other')); } }, call);
	assert.ok(old.results[0].reply.reply);
	assert.equal(read(old.sb, AUTH), own + LINE(K1, 'gw') + '\n');
	assert.equal(mode(old.sb, AUTH), 0o600);
	assert.equal(read(old.sb, 'etc/dropbear/other'), 'left', 'not written through');
	/* a link there is not followed */
	const link = runPlugin({ auth: own, before: sb => { fs.writeFileSync(sb.p('etc/victim'), 'kept'); fs.symlinkSync(sb.p('etc/victim'), sb.p(TMP)); } }, call);
	assert.equal(read(link.sb, 'etc/victim'), 'kept');
	assert.equal(fs.lstatSync(link.sb.p(AUTH)).isFile(), true);
	/* written, and then not moved (no such directory): told, with nothing left behind to fill a flash */
	const o = { before: sb => { o.paths = { AUTH: sb.p('etc/dropbear/none/authorized_keys') }; } };
	const failed = runPlugin(o, call);
	assert.deepEqual(failed.results[0].reply, { error: 'failed' });
	assert.deepEqual(fs.readdirSync(failed.sb.p('etc/dropbear')), [ 'dropbear_ed25519_host_key' ]);
});

test('pair: allow_router adds one restricted line and keeps every other byte', { skip: NO_UCODE }, () => {
	const own = '# my keys\r\nssh-ed25519 ' + K3 + ' admin@laptop\r\n\r\nno-pty ssh-rsa AAAAB3Nza admin2\n';
	const { results, sb, ubus } = runPlugin({ auth: own }, [
		{ method: 'allow_router', args: { code: routerCode(K1, 'gw') } },
		{ method: 'allow_router', args: { code: routerCode(K1, 'gw') } },
		{ method: 'status' }
	]);
	const reply = apCode(key(7), '192.0.2.10', 22, 'gw', '00:00:5e:00:53:b1');
	assert.deepEqual(results[0].reply, { reply });
	assert.deepEqual(results[1].reply, { reply }, 'again: the same answer, no second line');
	assert.equal(read(sb, 'etc/dropbear/authorized_keys'), own + LINE(K1, 'gw') + '\n');
	assert.equal(mode(sb, 'etc/dropbear/authorized_keys'), 0o600);
	assert.deepEqual(results[2].reply.ap, { ssh: 'ok', routers: [ { name: 'gw', key: K1 } ], unread: false, reply, forced: false });
	assert.ok(ubus.every(c => [ 'service list', 'network.interface.lan status' ].includes(c)), JSON.stringify(ubus));
	/* a line as an earlier build of this add-on wrote it (no key id in its comment), or one with a tab after it: Dropbear
	   takes the key, the report gives it nothing, and the page neither lists nor replaces it. It is the administrator's to remove */
	for (const old of [ OPTIONS + ' ssh-ed25519 ' + K1 + ' vantage-router@gw\n', LINE(K1, 'gw') + '\t\n' ]) {
		const was = runPlugin({ auth: own + old }, [ { method: 'status' }, { method: 'revoke_router', args: { key: K1 } }, { method: 'allow_router', args: { code: routerCode(K1, 'gw') } } ]);
		assert.deepEqual([ was.results[0].reply.ap.routers, was.results[1].reply, was.results[2].reply ], [ [], { error: 'unknown' }, { error: 'duplicate' } ]);
		assert.equal(read(was.sb, 'etc/dropbear/authorized_keys'), own + old);
	}
	assert.equal(fs.existsSync(sb.p('etc/dropbear/authorized_keys.vantage')), false);
});

test('pair: allow_router refuses bad codes, keys of the admin\'s own, a ninth router', { skip: NO_UCODE }, () => {
	const bad = [ '', routerCode(K1, 'g w'), routerCode(K1, 'gw') + '\n' + LINE(K2, 'x'), apCode(K1, '192.0.2.10', 22, 'ap'), routerCode('AAAA', 'gw') ];
	const r1 = runPlugin({ auth: 'ssh-ed25519 ' + K1 + ' admin\n' }, bad.map(code => ({ method: 'allow_router', args: { code } }))
		.concat([ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } }, { method: 'allow_router', args: { code: 5 } }, { method: 'allow_router', args: { code: 'x', more: 1 } } ]));
	assert.deepEqual(r1.results.map(x => x.status === 0 ? x.reply : x.status),
		bad.map(() => ({ error: 'invalid' })).concat([ { error: 'duplicate' }, 2, 2 ]));
	assert.equal(read(r1.sb, 'etc/dropbear/authorized_keys'), 'ssh-ed25519 ' + K1 + ' admin\n');
	const eight = Array.from({ length: 8 }, (_, i) => LINE(key(20 + i), 'r' + i)).join('\n') + '\n';
	const r2 = runPlugin({ auth: eight }, [ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } } ]);
	assert.deepEqual(r2.results[0].reply, { error: 'full' });
	assert.equal(read(r2.sb, 'etc/dropbear/authorized_keys'), eight);
});

test('pair: no pairing while SSH cannot hold a key to its command', { skip: NO_UCODE }, () => {
	const code = routerCode(K1, 'gw');
	const cases = [
		[ { dropbear: null }, 'no-dropbear' ],
		[ { dropbear: 'ELF built without key options' }, 'no-key-options' ],
		[ { hostKey: null }, 'no-host-key' ],
		[ { hostKey: Buffer.alloc(83, 1) }, 'no-host-key' ],
		[ { ubus: { 'network.interface.lan status': UBUS_OK['network.interface.lan status'], 'service list': { dropbear: { instances: { instance1: { running: false } } } } } }, 'not-running' ],
		[ { ubus: { 'service list': UBUS_OK['service list'] } }, 'no-address' ],
		[ { lanMac: null }, 'no-address' ],
		[ { lanMac: 'ff:ff:ff:ff:ff:fz' }, 'no-address' ],
		[ { ubus: { 'service list': UBUS_OK['service list'], 'network.interface.lan status': { l3_device: '../../etc', 'ipv4-address': [ { address: '192.0.2.10' } ] } } }, 'no-address' ]
	];
	for (const [ o, state ] of cases) {
		const { results, sb } = runPlugin(o, [ { method: 'allow_router', args: { code } }, { method: 'status' } ]);
		assert.deepEqual(results[0].reply, { error: state }, state);
		assert.equal(results[1].reply.ap.ssh, state);
		assert.equal(results[1].reply.ap.reply, null);
		assert.equal(read(sb, 'etc/dropbear/authorized_keys'), null, state + ': nothing written');
	}
});

test('pair: the reply names the first dropbear section that is on; settings that keep a router out refuse pairing', { skip: NO_UCODE }, () => {
	const code = routerCode(K1, 'gw'), sec = o => Object.assign({ '.type': 'dropbear' }, o);
	const port = uci => runPlugin({ uci: { dropbear: uci } }, [ { method: 'allow_router', args: { code } } ]).results[0].reply;
	assert.deepEqual(port([ sec({ enable: '0', Port: '22' }), sec({ Port: '2222 2223' }), sec({ Port: '2224' }) ]), { reply: apCode(key(7), '192.0.2.10', 2222, 'gw', '00:00:5e:00:53:b1') });
	assert.deepEqual(port([ sec({}) ]), { reply: apCode(key(7), '192.0.2.10', 22, 'gw', '00:00:5e:00:53:b1') });
	assert.deepEqual(port([ sec({ Port: 'x' }) ]), { reply: apCode(key(7), '192.0.2.10', 22, 'gw', '00:00:5e:00:53:b1') });
	for (const s of [ { RootLogin: '0' }, { RootLogin: 'off' }, { ForceCommand: '/bin/true' }, { keyfile: [ '/etc/dropbear/other_host_key' ] } ]) {
		const { results, sb } = runPlugin({ uci: { dropbear: [ sec({ enable: 'off' }), sec(s) ] } }, [ { method: 'allow_router', args: { code } }, { method: 'status' } ]);
		assert.deepEqual(results[0].reply, { error: 'unsupported' }, JSON.stringify(s));
		assert.equal(results[1].reply.ap.ssh, 'unsupported');
		assert.equal(read(sb, 'etc/dropbear/authorized_keys'), null);
	}
});

/* Every dropbear section is a listener of its own, all of them read the same authorized_keys, and dropbear runs a
   listener's own command (ForceCommand, -c) in place of the one a key line names. A router's key, held to the report by its
   line, would run that command as root there: no such key is written, and one written before is said on the page */
test('pair: a listener that runs its own command for root keeps pairing off, whichever section it is; procd\'s instances count too', { skip: NO_UCODE }, () => {
	const code = routerCode(K1, 'gw'), sec = o => Object.assign({ '.type': 'dropbear' }, o);
	const own = sec({ Port: '2222', ForceCommand: '/usr/bin/backup-shell' });
	const run = (o, calls) => runPlugin(o, calls ?? [ { method: 'allow_router', args: { code } }, { method: 'status' } ]);
	/* the second listener, the first, and one behind a section that is off */
	for (const uci of [ [ sec({ Port: '22' }), own ], [ own, sec({ Port: '22' }) ], [ sec({ enable: '0' }), sec({ Port: '22' }), sec({ enable: '1', RootLogin: '1', ForceCommand: 'x' }) ] ]) {
		const { results, sb } = run({ uci: { dropbear: uci } });
		assert.deepEqual([ results[0].reply, results[1].reply.ap.ssh, results[1].reply.ap.forced ], [ { error: 'unsupported' }, 'unsupported', false ], JSON.stringify(uci));
		assert.equal(read(sb, 'etc/dropbear/authorized_keys'), null, 'no key written');
	}
	/* a listener root cannot log in on, or one that is off, runs its command for no root key: pairing as before */
	for (const other of [ { RootLogin: '0' }, { RootLogin: 'off' }, { enable: '0' } ]) {
		const { results } = run({ uci: { dropbear: [ sec({ Port: '22' }), sec(Object.assign({ Port: '2222', ForceCommand: 'x' }, other)) ] } });
		assert.ok(results[0].reply.reply, JSON.stringify(other));
		assert.equal(results[1].reply.ap.ssh, 'ok');
	}
	/* what procd runs, whatever uci says: -c, and not -w (no root login) */
	const inst = dropbearUp;
	const ubus = instances => Object.assign({}, UBUS_OK, { 'service list': { dropbear: { instances } } });
	assert.deepEqual(run({ ubus: ubus({ a: inst(), b: inst('-c', '/usr/bin/backup-shell') }) }).results[0].reply, { error: 'unsupported' });
	assert.deepEqual(run({ ubus: ubus({ b: inst('-c', '/usr/bin/backup-shell'), a: inst() }) }).results[0].reply, { error: 'unsupported' });
	assert.ok(run({ ubus: ubus({ a: inst(), b: inst('-c', 'x', '-w') }) }).results[0].reply.reply, 'no root login there');
	assert.ok(run({ ubus: ubus({ a: inst(), b: Object.assign(inst('-c', 'x'), { running: false }) }) }).results[0].reply.reply, 'not running');
	assert.ok(run({ ubus: ubus({ a: inst(), b: inst('-p', '2222') }) }).results[0].reply.reply, 'two plain listeners');
	/* a running instance whose command procd does not say, or says as something else than a list: what it runs is not known,
	   so it is not taken for a plain listener */
	for (const unread of [ { running: true }, { running: true, pid: 1234 }, { running: true, command: null }, { running: true, command: '/usr/sbin/dropbear -F' }, { running: true, command: { 0: '/usr/sbin/dropbear' } } ]) {
		const alone = run({ ubus: ubus({ a: unread }) }).results, beside = run({ ubus: ubus({ a: inst(), b: unread }) }).results;
		assert.deepEqual([ alone[0].reply, alone[1].reply.ap.ssh, beside[0].reply ], [ { error: 'unsupported' }, 'unsupported', { error: 'unsupported' } ], JSON.stringify(unread));
	}
	assert.ok(run({ ubus: ubus({ a: inst(), b: { running: false } }) }).results[0].reply.reply, 'one that does not run has no command to read');
	/* OpenWrt's own command lines are plain: the one above, and a key-only listener's (-s -g) */
	assert.ok(run({ ubus: ubus({ a: inst('-s', '-g') }) }).results[0].reply.reply, 'no passwords');

	/* a dropbear under another procd service than OpenWrt's own (a maintenance listener somebody made): seen by its
	   program, the last part of the path, whatever the service is called. Another program's -c is nothing of the kind */
	const other = (name, command) => Object.assign({}, UBUS_OK, { 'service list': { dropbear: { instances: { instance1: inst() } }, [name]: { instances: { main: { running: true, command } } } } });
	for (const prog of [ '/usr/sbin/dropbear', '/usr/local/sbin/dropbear', 'dropbear', '/opt/maint/bin/dropbear' ]) {
		const r = run({ ubus: other('maint-ssh', [ prog, '-F', '-p', '2222', '-c', '/usr/bin/backup-shell' ]) }).results;
		assert.deepEqual([ r[0].reply, r[1].reply.ap.ssh ], [ { error: 'unsupported' }, 'unsupported' ], prog);
	}
	assert.ok(run({ ubus: other('maint-ssh', [ '/usr/local/sbin/dropbear', '-F', '-p', '2222' ]) }).results[0].reply.reply, 'a plain one elsewhere');
	assert.ok(run({ ubus: other('maint-ssh', [ '/usr/local/sbin/dropbear', '-F', '-p', '2222', '-w', '-c', 'x' ]) }).results[0].reply.reply, 'no root there');
	for (const command of [ [ '/usr/sbin/uhttpd', '-f', '-c', '/etc/httpd.conf' ], [ '/usr/bin/dbclient', '-c', 'aes256-ctr' ], [ '/usr/sbin/dropbearkey', '-c' ], [ '/bin/sh', '-c', 'true' ] ])
		assert.ok(run({ ubus: other('web', command) }).results[0].reply.reply, command[0]);
	/* a running instance of any service whose command procd does not say: it may be one */
	assert.deepEqual(run({ ubus: Object.assign({}, UBUS_OK, { 'service list': { dropbear: { instances: { instance1: inst() } }, odd: { instances: { main: { running: true } } } } }) }).results[0].reply, { error: 'unsupported' });
	/* and a router let in before such a listener came is told of on the page, as with OpenWrt's own */
	const told = run({ auth: 'ssh-ed25519 ' + K3 + ' admin@laptop\n' + LINE(K1, 'gw') + '\n', ubus: other('maint-ssh', [ '/usr/local/sbin/dropbear', '-F', '-p', '2222', '-c', 'x' ]) }, [ { method: 'status' } ]).results[0].reply.ap;
	assert.deepEqual([ told.ssh, told.forced ], [ 'unsupported', true ]);
	/* procd is asked once a check, for all its services */
	assert.deepEqual(run({ ubus: other('maint-ssh', [ '/usr/local/sbin/dropbear', '-F', '-p', '2222' ]) }, [ { method: 'allow_router', args: { code } } ]).ubus.filter(c => c.startsWith('service ')), [ 'service list' ]);

	/* The options as dropbear reads them: a word is a "-" and option letters, several in one word too, and an option that
	   takes a value ends its word: the value is the rest of that word or the whole next word, never options itself */
	const line = (...words) => ({ dropbear: { instances: { a: { running: true, command: [ '/usr/sbin/dropbear' ].concat(words) } } } });
	const FORCED = [ [ '-c', 'x' ], [ '-Fc', 'x' ], [ '-sgc', 'x' ], [ '-F', '-c/usr/bin/x' ], [ '-Fsgc/usr/bin/x' ], [ '-p', '22', '-c', 'x' ], [ '-c', '-w' ], [ '-c', 'x', '-P', '-w' ],
		[ '-b', '-w', '-c', 'x' ], [ '-lwan', '-c', 'x' ], [ '-l', 'wan', '-c', 'x' ], [ '-Pw', '-c', 'x' ], [ '-G', 'wheel', '-c', 'x' ], [ '-D', '/etc/keys', '-c', 'x' ], [ '-r', '/etc/k', '-ac', 'x' ] ];
	const PLAIN = [ [], [ '-F' ], [ '-F', '-P', '/var/run/dropbear.1.pid', '-l', 'br-lan', '-p', '22', '-K', '300', '-T', '3', '-W', '262144' ], [ '-F', '-s', '-g' ], [ '-Fsg' ],
		[ '-w', '-c', 'x' ], [ '-c', 'x', '-w' ], [ '-wc', 'x' ], [ '-Fwc', 'x' ], [ '-c', 'x', '-Fw' ], [ '-cx', '-w' ], [ '-P', '-c' ], [ '-b', '-c', '-F' ], [ '-p', '-c' ], [ '-l', '-c', '-F' ],
		[ '-Pc' ], [ '-lcan0' ], [ '-p2222' ], [ '-K300', '-T3' ], [ '-r', '-c' ], [ '-D', '/etc/keys' ], [ '-jka' ], [ '-RFEemz' ] ];
	/* what dropbear itself would refuse, or a letter it does not have: not readable, so it counts */
	const UNREAD = [ [ 'extra' ], [ '-F', 'extra' ], [ '-' ], [ '-o', 'x' ], [ '-Fx' ], [ '-c' ], [ '-F', '-p' ], [ '-Fc' ], [ '--help' ], [ '-F', 7 ], [ '-F', null ], [ '-\u00e9' ] ];
	assert.deepEqual(runModule(FORCED.concat(PLAIN, UNREAD).map(w => [ 'forced_listener', line(...w) ])),
		FORCED.map(() => true).concat(PLAIN.map(() => false), UNREAD.map(() => true)), 'each line, in order: forced, plain, not readable');
	/* a few of them through the plugin */
	for (const [ words, state ] of [ [ [ '-Fsgc', 'x' ], 'unsupported' ], [ [ '-lwan', '-c', 'x' ], 'unsupported' ], [ [ '-P', '-c' ], 'ok' ], [ [ '-Fwc', 'x' ], 'ok' ], [ [ '-o' ], 'unsupported' ] ])
		assert.equal(run({ ubus: Object.assign({}, UBUS_OK, { 'service list': line(...words) }) }).results[1].reply.ap.ssh, state, words.join(' '));
	/* the check itself, which the report uses too (vantage.aps): procd's services -> whether one runs such a listener */
	const svc = instances => ({ dropbear: { instances } });
	assert.deepEqual(runModule([ [ 'forced_listener', svc({ a: inst() }) ], [ 'forced_listener', svc({ a: inst(), b: inst('-c', 'x') }) ], [ 'forced_listener', svc({ a: inst('-c', 'x', '-w') }) ],
		[ 'forced_listener', svc({ a: { running: true } }) ], [ 'forced_listener', svc({ a: { running: false, command: dropbearCmd('-c', 'x') } }) ], [ 'forced_listener', {} ], [ 'forced_listener', null ],
		[ 'forced_listener', { dropbear: {}, x: 'y', z: { instances: 'no table' }, w: { instances: { a: 'no instance' } } } ] ]),
		[ false, true, false, true, false, false, false, false ]);

	/* a router let in before the listener got its command: its line stays (nothing is revoked on its own), the page is
	   told what that key runs now, no other router is let in, and this one can still be revoked */
	const auth = 'ssh-ed25519 ' + K3 + ' admin@laptop\n' + LINE(K1, 'gw') + '\n';
	for (const o of [ { uci: { dropbear: [ sec({ Port: '22' }), own ] } }, { ubus: ubus({ a: inst(), b: inst('-c', 'x') }) }, { ubus: ubus({ a: inst(), b: { running: true } }) } ]) {
		const { results, sb } = run(Object.assign({ auth }, o), [ { method: 'status' }, { method: 'allow_router', args: { code: routerCode(K2, 'gw2') } }, { method: 'status' },
			{ method: 'revoke_router', args: { key: K1 } }, { method: 'status' } ]);
		assert.deepEqual(results[0].reply.ap, { ssh: 'unsupported', routers: [ { name: 'gw', key: K1 } ], unread: false, reply: null, forced: true });
		assert.deepEqual([ results[1].reply, results[2].reply.ap.routers.length ], [ { error: 'unsupported' }, 1 ]);
		assert.deepEqual(results[3].reply, { ok: true });
		assert.deepEqual(results[4].reply.ap, { ssh: 'unsupported', routers: [], unread: false, reply: null, forced: false });
		assert.equal(read(sb, 'etc/dropbear/authorized_keys'), 'ssh-ed25519 ' + K3 + ' admin@laptop\n', 'only the revoked line went');
	}
	/* unsupported for another reason (root login off on the listener a router is given), a router let in: not this case */
	const off = run({ auth, uci: { dropbear: [ sec({ RootLogin: '0' }) ] } }, [ { method: 'status' } ]).results[0].reply.ap;
	assert.deepEqual([ off.ssh, off.forced, off.routers.length ], [ 'unsupported', false, 1 ]);
});

test('pair: a write that does not hold leaves the keys as they were', { skip: NO_UCODE }, () => {
	/* /dev/full takes the bytes and keeps none, as a full flash does: writefile reports no error */
	const own = 'ssh-ed25519 ' + K3 + ' admin@laptop\n';
	const a = runPlugin({ auth: own, paths: { AUTH_TMP: '/dev/full' } }, [ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } }, { method: 'status' } ]);
	assert.deepEqual(a.results[0].reply, { error: 'failed' });
	assert.equal(read(a.sb, 'etc/dropbear/authorized_keys'), own, 'untouched');
	assert.deepEqual(a.results[1].reply.ap.routers, []);
	const b = runPlugin({ haveKey: true, paths: { APS_TMP: '/dev/full' } }, [ { method: 'add_ap', args: { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') } } ]);
	assert.deepEqual(b.results[0].reply, { error: 'failed' });
	assert.equal(read(b.sb, 'etc/vantage/aps.json'), null);
	assert.equal(read(b.sb, 'collector.log'), null, 'the collector is not started for a list that was not saved');
});

test('pair: revoke_router removes only that router\'s line', { skip: NO_UCODE }, () => {
	const auth = 'ssh-ed25519 ' + K1 + ' admin\n' + LINE(K1, 'gw') + '\n' + LINE(K2, 'gw2') + '\n';
	const { results, sb } = runPlugin({ auth }, [
		{ method: 'revoke_router', args: { key: K1 } }, { method: 'revoke_router', args: { key: K1 } },
		{ method: 'revoke_router', args: { key: 'AAAA' } }, { method: 'revoke_router', args: { key: K3 } }
	]);
	assert.deepEqual(results.map(x => x.reply), [ { ok: true }, { error: 'unknown' }, { error: 'unknown' }, { error: 'unknown' } ]);
	assert.equal(read(sb, 'etc/dropbear/authorized_keys'), 'ssh-ed25519 ' + K1 + ' admin\n' + LINE(K2, 'gw2') + '\n');
});

test('pair: a line an editor left a blank or a carriage return on is still listed and can be revoked', { skip: NO_UCODE }, () => {
	/* dropbear lets such a line in all the same; unlisted, the page would say no router can read this device */
	const auth = '# keys\r\n' + LINE(K1, 'gw') + '\r\n' + LINE(K2, 'gw2') + ' \n' + LINE(K3, 'old').replace('+' + KID(K3), '') + '\n';
	const { results, sb } = runPlugin({ auth }, [ { method: 'status' }, { method: 'allow_router', args: { code: routerCode(K1, 'gw') } }, { method: 'revoke_router', args: { key: K1 } },
		{ method: 'revoke_router', args: { key: K2 } }, { method: 'status' } ]);
	assert.deepEqual(results[0].reply.ap.routers, [ { name: 'gw', key: K1 }, { name: 'gw2', key: K2 } ], 'both; a line without the key\'s id in its comment is not the add-on\'s');
	assert.ok(results[1].reply.reply, 'already allowed: the answer, no second line');
	assert.deepEqual([ results[2].reply, results[3].reply, results[4].reply.ap.routers ], [ { ok: true }, { ok: true }, [] ]);
	assert.equal(read(sb, 'etc/dropbear/authorized_keys'), '# keys\r\n' + LINE(K3, 'old').replace('+' + KID(K3), '') + '\n', 'every other byte kept');
});

test('pair: a key file or a paired list that is there and cannot be read whole is never written anew', { skip: NO_UCODE }, () => {
	const code = routerCode(K1, 'gw'), own = 'ssh-ed25519 ' + K3 + ' admin@laptop\n';
	const asDir = (sb, rel) => fs.mkdirSync(sb.p(rel), { recursive: true });
	/* a link to nothing: there, and no text to read. Unlike a directory, a rename would replace it, so the file itself shows whether anything was written */
	const asLink = (sb, rel) => { fs.mkdirSync(path.dirname(sb.p(rel)), { recursive: true }); fs.symlinkSync(sb.p('nowhere'), sb.p(rel)); };
	const isLink = (sb, rel) => fs.lstatSync(sb.p(rel)).isSymbolicLink() && fs.readlinkSync(sb.p(rel)) === sb.p('nowhere');
	/* the keys: a name that is there and gives no text (a directory, a link to nothing; an I/O error reads the same), and a file longer than is read */
	const cases = [ [ 'unreadable', sb => asDir(sb, 'etc/dropbear/authorized_keys'), sb => fs.statSync(sb.p('etc/dropbear/authorized_keys')).isDirectory() ],
		[ 'a link to nothing', sb => asLink(sb, 'etc/dropbear/authorized_keys'), sb => isLink(sb, 'etc/dropbear/authorized_keys') ],
		[ 'too long', sb => fs.writeFileSync(sb.p('etc/dropbear/authorized_keys'), own + '#'.repeat(262144 - own.length) + '\n'), sb => read(sb, 'etc/dropbear/authorized_keys').length === 262145 ] ];
	for (const [ what, make, intact ] of cases) {
		const { results, sb } = runPlugin({ before: make }, [ { method: 'allow_router', args: { code } }, { method: 'revoke_router', args: { key: K1 } }, { method: 'status' } ]);
		assert.deepEqual([ results[0].reply, results[1].reply ], [ { error: 'keys-unreadable' }, { error: 'failed' } ], what);
		assert.deepEqual(results[2].reply.ap, { ssh: 'keys-unreadable', routers: [], unread: true, reply: null, forced: false }, what + ': the page is told it does not know, not that there is none');
		assert.ok(intact(sb), what + ': left as it was');
		assert.equal(fs.existsSync(sb.p('etc/dropbear/authorized_keys.vantage')), false);
	}
	/* exactly as long as is read: fine; and a line that would take it past that is not added, since it could not be listed or revoked after */
	const fill = n => own + '#'.repeat(n - own.length - 1) + '\n', line = LINE(K1, 'gw') + '\n';
	const fits = runPlugin({ auth: fill(262144 - line.length) }, [ { method: 'allow_router', args: { code } }, { method: 'status' } ]);
	assert.ok(fits.results[0].reply.reply);
	assert.equal(read(fits.sb, 'etc/dropbear/authorized_keys').length, 262144);
	assert.deepEqual(fits.results[1].reply.ap.routers, [ { name: 'gw', key: K1 } ]);
	const over = runPlugin({ auth: fill(262144 - line.length + 1) }, [ { method: 'allow_router', args: { code } }, { method: 'status' } ]);
	assert.deepEqual(over.results[0].reply, { error: 'failed' });
	assert.equal(read(over.sb, 'etc/dropbear/authorized_keys'), fill(262144 - line.length + 1), 'untouched');
	assert.deepEqual([ over.results[1].reply.ap.ssh, over.results[1].reply.ap.routers ], [ 'ok', [] ]);

	/* the paired list */
	const ap = apCode(K2, '192.0.2.20', 22, 'ap-hall'), kept = [ { id: '00000000000000a1', name: 'ap-den', key: K3, addr: '192.0.2.11', port: 22, mac: AP_MAC } ];
	const long = JSON.stringify(kept) + ' '.repeat(65537);
	const text = s => [ sb => { fs.mkdirSync(sb.p('etc/vantage'), { recursive: true }); fs.writeFileSync(sb.p('etc/vantage/aps.json'), s); }, sb => read(sb, 'etc/vantage/aps.json') === s ];
	/* edited by hand: a quote lost, one entry's address typed over, no list at all, an entry twice. Written back, each would lose a pairing */
	const three = [ kept[0], Object.assign({}, kept[0], { id: '00000000000000a2', key: K1 }), Object.assign({}, kept[0], { id: '00000000000000a3', key: key(5) }) ];
	const broken = JSON.stringify(three).replace('"name":"ap-den"', '"name":"ap-den'), typed = JSON.stringify([ three[0], Object.assign({}, three[1], { addr: 'ap-hall.lan' }), three[2] ]);
	for (const [ what, make, intact ] of [ [ 'unreadable', sb => asDir(sb, 'etc/vantage/aps.json'), sb => fs.statSync(sb.p('etc/vantage/aps.json')).isDirectory() ],
		[ 'a link to nothing', sb => asLink(sb, 'etc/vantage/aps.json'), sb => isLink(sb, 'etc/vantage/aps.json') ],
		[ 'too long', ...text(long) ], [ 'not JSON', ...text(broken) ], [ 'an entry that is none', ...text(typed) ], [ 'no list', ...text('{"aps":[]}') ], [ 'an entry twice', ...text(JSON.stringify([ kept[0], kept[0] ])) ] ]) {
		const { results, sb } = runPlugin({ haveKey: true, before: make }, [ { method: 'add_ap', args: { code: ap } }, { method: 'remove_ap', args: { id: kept[0].id } }, { method: 'status' } ]);
		assert.deepEqual([ results[0].reply, results[1].reply, results[2].reply.router.aps, results[2].reply.router.unread ], [ { error: 'failed' }, { error: 'failed' }, [], true ], what);
		assert.ok(intact(sb), what + ': left as it was');
		assert.equal(read(sb, 'collector.log'), null, what);
	}
	/* no file at all is no list yet, as before, and so is an empty one; a list as the add-on wrote it is read */
	for (const before of [ undefined, text('')[0], text(' \n')[0], text('[]')[0] ]) {
		const fresh = runPlugin({ haveKey: true, before }, [ { method: 'add_ap', args: { code: ap } }, { method: 'status' } ]).results;
		assert.deepEqual([ fresh[0].reply, fresh[1].reply.router.unread, fresh[1].reply.router.aps.length ], [ { id: '0123456789abcdef', collector: true }, false, 1 ]);
	}
	assert.deepEqual(runPlugin({ haveKey: true, before: text(JSON.stringify(three))[0] }, [ { method: 'status' } ]).results[0].reply.router.aps.map(a => a.id), three.map(a => a.id));
	/* the collector reads what it can of such a list (it writes nothing back): the entries that are whole */
	assert.deepEqual(runModule([ [ 'aps', typed ], [ 'aps', typed, true ], [ 'aps', broken ], [ 'aps', broken, true ], [ 'aps', '' ], [ 'aps', '', true ], [ 'aps', null, true ], [ 'aps', '[]', true ] ])
		.map(l => l && l.map(a => a.id)), [ [ three[0].id, three[2].id ], null, [], null, [], [], null, [] ]);

	/* unread while SSH has another fault too, which the plugin names first: the page is still told */
	const down = { 'network.interface.lan status': UBUS_OK['network.interface.lan status'], 'service list': { dropbear: { instances: { instance1: { running: false } } } } };
	const st = (before) => runPlugin({ ubus: down, before }, [ { method: 'status' } ]).results[0].reply.ap;
	assert.deepEqual(st(sb => asLink(sb, 'etc/dropbear/authorized_keys')), { ssh: 'not-running', routers: [], unread: true, reply: null, forced: false });
	assert.deepEqual(st(), { ssh: 'not-running', routers: [], unread: false, reply: null, forced: false });
});

test('pair: allow_router has its answer before it writes the line', { skip: NO_UCODE }, () => {
	/* the LAN address gone between the check and the answer: without one there is nothing to hand the router, so no line either */
	const lanStatus = UBUS_OK['network.interface.lan status'];
	const { results, sb } = runPlugin({ ubus: Object.assign({}, UBUS_OK, { 'network.interface.lan status': { __seq: [ lanStatus, {} ] } }) }, [ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } } ]);
	assert.deepEqual(results[0].reply, { error: 'failed' });
	assert.equal(read(sb, 'etc/dropbear/authorized_keys'), null, 'nothing written');
});

test('pair: add_ap stores the access point and starts the collector; remove_ap stops it with the last', { skip: NO_UCODE }, () => {
	const code = apCode(K2, '192.0.2.20', 22, 'ap-hall');
	/* procd is asked after each change whether the collector runs: after the two adds it does, after the removals not */
	const { results, sb } = runPlugin({ haveKey: true, ubus: Object.assign({}, UBUS_OK, { 'service list vantage-collector': collectorSeq(true, true, false) }) }, [
		{ method: 'add_ap', args: { code } },
		{ method: 'add_ap', args: { code } },
		{ method: 'add_ap', args: { code: apCode(K3, '192.0.2.21', 2222, 'ap-loft'), addr: '198.51.100.7' } },
		{ method: 'add_ap', args: { code: apCode(key(4), '192.0.2.22', 22, 'x'), addr: '127.0.0.1' } },
		{ method: 'add_ap', args: { code: routerCode(K1, 'gw') } },
		{ method: 'status' },
		{ method: 'remove_ap', args: { id: '0123456789abcdef' } },
		{ method: 'remove_ap', args: { id: 'nope' } }
	]);
	const id = '0123456789abcdef';
	/* the same pairing again: nothing stored anew, its id once more, the collector's service set again. The urandom double
	   gives the same id again: a second entry under it is refused */
	assert.deepEqual(results.slice(0, 5).map(x => x.reply), [ { id, collector: true }, { id, collector: true }, { error: 'failed' }, { error: 'invalid' }, { error: 'invalid' } ]);
	assert.deepEqual(results[5].reply.router.aps, [ { id, name: 'ap-hall', addr: '192.0.2.20', port: 22 } ]);
	/* the last one removed: stopped; asked for one that is gone with none left: stopped again, whatever the first try did */
	assert.deepEqual(results.slice(6).map(x => x.reply), [ { ok: true, collector: true }, { error: 'unknown' } ]);
	assert.equal(read(sb, 'collector.log'), 'enable\nstart\nenable\nstart\nstop\ndisable\nstop\ndisable\n');
	const other = runPlugin({ haveKey: true }, [ { method: 'add_ap', args: { code: apCode(K3, '192.0.2.21', 2222, 'ap-loft'), addr: '198.51.100.7' } }, { method: 'status' } ]);
	assert.deepEqual(other.results[1].reply.router.aps, [ { id, name: 'ap-loft', addr: '198.51.100.7', port: 2222 } ], 'the address given wins');
	assert.deepEqual(JSON.parse(read(other.sb, 'etc/vantage/aps.json')), [ { id, name: 'ap-loft', key: K3, addr: '198.51.100.7', port: 2222, mac: AP_MAC } ], 'kept with its MAC');
	assert.equal(mode(sb, 'etc/vantage/aps.json'), 0o600);
	assert.deepEqual(JSON.parse(read(sb, 'etc/vantage/aps.json')), [], 'the last one removed');
	const nokey = runPlugin({}, [ { method: 'add_ap', args: { code } } ]);
	assert.deepEqual(nokey.results[0].reply, { error: 'no-key' });
	assert.equal(read(nokey.sb, 'collector.log'), null);
	/* the same access point under another name, address, port or MAC is no retry: paired already, and nothing run */
	for (const other of [ apCode(K2, '192.0.2.20', 22, 'ap-attic'), apCode(K2, '192.0.2.21', 22, 'ap-hall'), apCode(K2, '192.0.2.20', 2222, 'ap-hall'), apCode(K2, '192.0.2.20', 22, 'ap-hall', MAC(0xa9)) ]) {
		const twice = runPlugin({ haveKey: true }, [ { method: 'add_ap', args: { code } }, { method: 'add_ap', args: { code: other } }, { method: 'add_ap', args: { code, addr: '192.0.2.99' } } ]);
		assert.deepEqual(twice.results.slice(1).map(x => x.reply), [ { error: 'duplicate' }, { error: 'duplicate' } ], other);
		assert.equal(read(twice.sb, 'collector.log'), 'enable\nstart\n');
	}
	/* with two paired, removing one leaves the collector alone, and one that is gone as well */
	const two = runPlugin({ haveKey: true, aps: [ AP1, AP2 ] }, [ { method: 'remove_ap', args: { id: AP1.id } }, { method: 'remove_ap', args: { id: AP1.id } } ]);
	assert.deepEqual([ two.results.map(x => x.reply), read(two.sb, 'collector.log') ], [ [ { ok: true, collector: true }, { error: 'unknown' } ], null ]);
});

/* The collector's init script can fail (a full flash at enable, procd not answering), and it can end well without starting
   anything (no dbclient: it returns before it opens an instance). The list is saved by then. The reply says so beside
   the pairing, and the same call again runs the script again without a second pairing */
test('pair: a collector service that did not take a command, or does not run as asked, is said; the same call again sets it right', { skip: NO_UCODE }, () => {
	const code = apCode(K2, '192.0.2.20', 22, 'ap-hall'), id = '0123456789abcdef';
	const stored = [ { id, name: 'ap-hall', key: K2, addr: '192.0.2.20', port: 22, mac: AP_MAC } ];
	const procd = (...runs) => Object.assign({}, UBUS_OK, { 'service list vantage-collector': collectorSeq(...runs) });
	const looks = r => r.ubus.filter(c => c === 'service list vantage-collector').length;
	const add = { method: 'add_ap', args: { code } }, remove = { method: 'remove_ap', args: { id } };
	for (const word of [ 'enable', 'start' ]) {
		const { results, sb } = runPlugin({ haveKey: true, collectorFails: [ word ] }, [ add, { method: 'status' }, add, { method: 'status' } ]);
		assert.deepEqual([ results[0].reply, results[2].reply ], [ { id, collector: false }, { id, collector: true } ], word);
		assert.deepEqual([ results[1].reply.router.aps.length, results[3].reply.router.aps.length ], [ 1, 1 ], word + ': saved the first time, no second pairing');
		assert.deepEqual(JSON.parse(read(sb, 'etc/vantage/aps.json')), stored);
		assert.equal(read(sb, 'collector.log'), 'enable\nstart\nenable\nstart\n', word + ': both words each time, whichever failed');
	}
	/* both words taken and nothing running, however procd says it: the service without an instance, an instance that is not
	   running, no such service, no answer. Not a success; running the next time, it is */
	for (const idle of [ COLLECTOR_IDLE, { 'vantage-collector': { instances: {} } }, { 'vantage-collector': { instances: { instance1: { running: false, exit_code: 1 } } } }, {}, null, { 'vantage-collector': { instances: 'x' } } ]) {
		const r = runPlugin({ haveKey: true, ubus: procd(idle, true) }, [ add, { method: 'status' }, add ]);
		assert.deepEqual([ r.results[0].reply, r.results[1].reply.router.aps.length, r.results[2].reply ], [ { id, collector: false }, 1, { id, collector: true } ], JSON.stringify(idle));
		assert.equal(read(r.sb, 'collector.log'), 'enable\nstart\nenable\nstart\n');
		assert.equal(looks(r), 2, 'asked once a call: a start is not waited for');
	}
	for (const word of [ 'stop', 'disable' ]) {
		const { results, sb } = runPlugin({ haveKey: true, aps: stored, collectorFails: [ word ], ubus: procd(false) }, [ remove, { method: 'status' }, remove, remove ]);
		assert.deepEqual(results[0].reply, { ok: true, collector: false }, word);
		assert.deepEqual(results[1].reply.router.aps, [], word + ': removed all the same');
		assert.deepEqual([ results[2].reply, results[3].reply ], [ { error: 'unknown' }, { error: 'unknown' } ], word + ': gone already, and stopped now');
		assert.equal(read(sb, 'collector.log'), 'stop\ndisable\nstop\ndisable\nstop\ndisable\n');
	}
	/* still failing when asked again: said again */
	const still = runPlugin({ haveKey: true, aps: stored, collectorFails: [ 'stop', 'disable', 'disable' ], ubus: procd(false) }, [ remove, remove, remove ]);
	assert.deepEqual(still.results.map(x => x.reply), [ { ok: true, collector: false }, { error: 'unknown', collector: false }, { error: 'unknown' } ]);
	/* stop only asks the collector to end, and procd lists it until it has: looked at again, a few times. Ended by the third
	   look: stopped. Still running after the last: not stopped, and said; the next call finds it ended */
	const ending = runPlugin({ haveKey: true, aps: stored, ubus: procd(true, true, false) }, [ remove ]);
	assert.deepEqual([ ending.results[0].reply, looks(ending) ], [ { ok: true, collector: true }, 3 ]);
	const hung = runPlugin({ haveKey: true, aps: stored, ubus: procd(...Array(11).fill(true), false) }, [ remove, remove ]);
	assert.deepEqual([ hung.results.map(x => x.reply), looks(hung) ], [ [ { ok: true, collector: false }, { error: 'unknown' } ], 11 + 1 ]);
	assert.equal(read(hung.sb, 'collector.log'), 'stop\ndisable\nstop\ndisable\n');
});

test('pair: add_ap keeps the network the access point is on, by name; a list of an earlier version is read and stays as it was', { skip: NO_UCODE }, () => {
	const ubus = Object.assign({}, UBUS_OK, { 'network.interface dump': DUMP }), id = '0123456789abcdef';
	const add = (args, o) => runPlugin(Object.assign({ haveKey: true, ubus }, o), [ { method: 'add_ap', args }, { method: 'status' } ]);
	const entry = (r) => JSON.parse(read(r.sb, 'etc/vantage/aps.json'))[0];
	/* on the LAN: its name, in the list and on the page */
	const lan = add({ code: apCode(K2, '192.0.2.20', 22, 'ap-hall') });
	assert.deepEqual(lan.results[0].reply, { id, collector: true });
	assert.deepEqual(entry(lan), { id, name: 'ap-hall', key: K2, addr: '192.0.2.20', port: 22, mac: AP_MAC, net: 'lan' });
	assert.deepEqual(lan.results[1].reply.router.aps, [ { id, name: 'ap-hall', addr: '192.0.2.20', port: 22, net: 'lan' } ]);
	assert.equal(read(lan.sb, 'collector.log'), 'enable\nstart\n');
	/* netifd is asked once, for its interfaces, then procd whether the collector runs, and nothing else is asked for a pairing */
	assert.deepEqual(runPlugin({ haveKey: true, ubus }, [ { method: 'add_ap', args: { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') } } ]).ubus, [ 'network.interface dump', 'service list vantage-collector' ]);
	/* the network of the address it is paired at: the one given, by IPv6 too */
	assert.equal(entry(add({ code: apCode(K2, '192.0.2.20', 22, 'ap-hall'), addr: '198.51.100.7' })).net, 'guest');
	assert.equal(entry(add({ code: apCode(K2, '198.51.100.7', 22, 'ap-hall'), addr: '2001:db8:1::10' })).net, 'lan');
	/* on none of this router's networks (behind another router), netifd silent or the network down, or a name netifd has from
	   elsewhere that is no section's: paired all the same, as before, and no network kept */
	const plain = a => ({ id, name: 'ap-hall', key: K2, addr: a, port: 22, mac: AP_MAC });
	for (const [ what, args, o ] of [ [ 'no network', { code: apCode(K2, '198.51.100.200', 22, 'ap-hall') } ], [ 'no network, IPv6', { code: apCode(K2, '2001:db8:2::10', 22, 'ap-hall') } ],
		[ 'no dump', { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') }, { ubus: UBUS_OK } ],
		[ 'no interfaces', { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') }, { ubus: Object.assign({}, UBUS_OK, { 'network.interface dump': { interface: 'lan' } }) } ],
		[ 'down', { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') }, { ubus: Object.assign({}, UBUS_OK, { 'network.interface dump': { interface: [ Object.assign({}, LAN_IF, { up: false }) ] } }) } ],
		[ 'no name', { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') }, { ubus: Object.assign({}, UBUS_OK, { 'network.interface dump': { interface: [ Object.assign({}, LAN_IF, { interface: 'my-lan' }) ] } }) } ] ]) {
		const r = add(args, o);
		assert.deepEqual([ r.results[0].reply, entry(r) ], [ { id, collector: true }, plain(args.addr ?? args.code.split(' ')[4]) ], what);
		assert.deepEqual(r.results[1].reply.router.aps, [ { id, name: 'ap-hall', addr: plain(args.code.split(' ')[4]).addr, port: 22 } ], what + ': none on the page');
	}

	/* a list as an earlier version wrote it (no network in it): read, listed, and its entries written back as they were */
	const old = [ { id: '00000000000000a1', name: 'ap-den', key: K3, addr: '192.0.2.11', port: 22, mac: AP_MAC }, { id: '00000000000000a2', name: 'ap-loft', key: K1, addr: '198.51.100.12', port: 2222, mac: MAC(0xa2) } ];
	const up = runPlugin({ haveKey: true, ubus, aps: old }, [ { method: 'status' }, { method: 'add_ap', args: { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') } }, { method: 'status' },
		{ method: 'remove_ap', args: { id: old[0].id } } ]);
	assert.deepEqual([ up.results[0].reply.router.unread, up.results[0].reply.router.aps ], [ false, old.map(a => ({ id: a.id, name: a.name, addr: a.addr, port: a.port })) ]);
	assert.deepEqual(up.results[1].reply, { id, collector: true });
	assert.deepEqual(up.results[2].reply.router.aps.map(a => a.net), [ undefined, undefined, 'lan' ]);
	assert.deepEqual(up.results[3].reply, { ok: true, collector: true });
	assert.deepEqual(JSON.parse(read(up.sb, 'etc/vantage/aps.json')), [ old[1], Object.assign(plain('192.0.2.20'), { net: 'lan' }) ], 'no network made up for the old one');
	/* a network that is no name (a hand edit): the list is not this add-on's to write, as with any other field gone wrong */
	for (const bad of [ 'br-lan', '', null, 7 ]) {
		const text = JSON.stringify([ old[0], Object.assign({}, old[1], { net: bad }) ]);
		const r = runPlugin({ haveKey: true, ubus, before: sb => { fs.mkdirSync(sb.p('etc/vantage'), { recursive: true }); fs.writeFileSync(sb.p('etc/vantage/aps.json'), text); } },
			[ { method: 'add_ap', args: { code: apCode(K2, '192.0.2.20', 22, 'ap-hall') } }, { method: 'remove_ap', args: { id: old[0].id } }, { method: 'status' } ]);
		assert.deepEqual([ r.results[0].reply, r.results[1].reply, r.results[2].reply.router.aps, r.results[2].reply.router.unread ], [ { error: 'failed' }, { error: 'failed' }, [], true ], JSON.stringify(bad));
		assert.equal(read(r.sb, 'etc/vantage/aps.json'), text, 'left as it was');
		assert.equal(read(r.sb, 'collector.log'), null);
	}
});

test('pair: a device is not paired with itself', { skip: NO_UCODE }, () => {
	/* the reply this device gives a router, pasted into its own form: its own host key */
	const self = runPlugin({ haveKey: true }, [ { method: 'allow_router', args: { code: routerCode(K1, 'gw') } }, { method: 'status' } ]).results[0].reply.reply;
	assert.equal(self, apCode(key(7), '192.0.2.10', 22, 'gw', '00:00:5e:00:53:b1'));
	for (const args of [ { code: self }, { code: self, addr: '198.51.100.7' }, { code: apCode(key(7), '203.0.113.9', 2222, 'another-name', AP_MAC) } ]) {
		const r = runPlugin({ haveKey: true, ubus: Object.assign({}, UBUS_OK, { 'network.interface dump': DUMP }) }, [ { method: 'add_ap', args }, { method: 'status' } ]);
		assert.deepEqual([ r.results[0].reply, r.results[1].reply.router.aps ], [ { error: 'self' }, [] ]);
		assert.deepEqual([ read(r.sb, 'etc/vantage/aps.json'), read(r.sb, 'collector.log') ], [ null, null ], 'nothing written, nothing started');
		assert.ok(!r.ubus.includes('network.interface dump'), 'refused before netifd is asked');
	}
	/* said of a router without a key of its own too; a reply that is no reply is still that first */
	assert.deepEqual(runPlugin({}, [ { method: 'add_ap', args: { code: self } } ]).results[0].reply, { error: 'self' });
	assert.deepEqual(runPlugin({ haveKey: true }, [ { method: 'add_ap', args: { code: self, addr: '127.0.0.1' } } ]).results[0].reply, { error: 'invalid' });
	/* another device's key at this device's own address, and a device with no host key to compare: paired as before */
	assert.deepEqual(runPlugin({ haveKey: true }, [ { method: 'add_ap', args: { code: apCode(K2, '192.0.2.10', 22, 'gw', '00:00:5e:00:53:b1') } } ]).results[0].reply, { id: '0123456789abcdef', collector: true });
	assert.deepEqual(runPlugin({ haveKey: true, hostKey: null }, [ { method: 'add_ap', args: { code: self } } ]).results[0].reply, { id: '0123456789abcdef', collector: true });
});

test('pair: at most 16 access points', { skip: NO_UCODE }, () => {
	const aps = Array.from({ length: 16 }, (_, i) => ({ id: (i + 1).toString(16).padStart(16, '0'), name: 'ap' + i, key: key(40 + i), addr: '192.0.2.' + (i + 1), port: 22, mac: AP_MAC }));
	const { results, sb } = runPlugin({ haveKey: true, aps }, [ { method: 'add_ap', args: { code: apCode(K2, '192.0.2.100', 22, 'one-more') } } ]);
	assert.deepEqual(results[0].reply, { error: 'full' });
	assert.equal(JSON.parse(read(sb, 'etc/vantage/aps.json')).length, 16);
});

/* ------------------------------------------------------------ report */

/* a fake /sys/class/net and /proc/net/arp, and the report's ubus replies. Run as Dropbear runs it for a router's key
   line: the line's comment in SSH_PUBKEYINFO, what the router asked for in SSH_ORIGINAL_COMMAND (auth, keyinfo: another
   key file, another comment or none; shell: no key line's command, as from the administrator's shell). Its lock is in
   a directory of the sandbox */
function reportRun(o) {
	if (!('auth' in o) && !('keyinfo' in o) && !o.shell) o = Object.assign({ auth: LINE(K1, 'gw') + '\n', keyinfo: COMMENT(K1, 'gw') }, o);
	const dir = mkTmp('vantage-report-');
	const net = path.join(dir, 'net');
	const dev = (name, files) => {
		fs.mkdirSync(path.join(net, name, 'statistics'), { recursive: true });
		for (const [ f, v ] of Object.entries(files || {})) fs.writeFileSync(path.join(net, name, f), v);
	};
	dev('br-lan', { address: MAC(1) + '\n' });
	dev('lan1', { address: MAC(2) + '\n', speed: '1000\n', 'statistics/rx_bytes': '100\n', 'statistics/tx_bytes': '200\n' });
	dev('lan2', { address: MAC(3) + '\n', speed: '100\n', 'statistics/rx_bytes': '300\n', 'statistics/tx_bytes': '400\n' });
	dev('lan3', { address: MAC(4) + '\n', speed: '-1\n', 'statistics/rx_bytes': '500\n', 'statistics/tx_bytes': '600\n' });
	dev('phy0-ap0', { address: MAC(16) + '\n' });
	fs.mkdirSync(path.join(net, 'phy0-ap0', 'phy80211'));
	dev('ra0', { address: MAC(17) + '\n' });
	/* more devices of its own: { name: address }, or its files in /sys/class/net */
	for (const [ name, v ] of Object.entries(o.devs || {})) dev(name, typeof v === 'string' ? { address: v + '\n' } : v);
	const arp = path.join(dir, 'arp');
	fs.writeFileSync(arp, 'IP address       HW type     Flags       HW address            Mask     Device\n' + (o.arp || []).map(a => a.join('  ')).join('\n') + '\n');
	const host = path.join(dir, 'hostname');
	fs.writeFileSync(host, (o.hostname ?? 'ap-hall') + '\n');
	let src = fs.readFileSync(REPORT, 'utf8');
	const auth = path.join(dir, 'authorized_keys');
	if (o.auth != null) fs.writeFileSync(auth, o.auth);
	for (const [ name, v ] of Object.entries({ NET: net, ARP: arp, HOSTNAME: host, AUTH: auth, DIR: path.join(dir, 'run') })) {
		const re = new RegExp('^const ' + name + ' = .*$', 'm');
		assert.match(src, re);
		src = src.replace(re, () => 'const ' + name + ' = ' + JSON.stringify(v) + ';');
	}
	/* the lock's directory is root's on an access point: here this process's account */
	assert.ok(src.includes('st.uid === 0'), 'the owner check');
	src = src.replace('st.uid === 0', () => 'st.uid === ' + process.getuid());
	const script = path.join(dir, 'report.uc'), stub = path.join(dir, 'stub.json'), calls = path.join(dir, 'calls');
	fs.writeFileSync(script, src);
	fs.writeFileSync(stub, JSON.stringify({ ubus: o.ubus }));
	const env = Object.assign({}, process.env, { SSH_CLIENT: o.client ?? '', SSH_ORIGINAL_COMMAND: o.asked ?? 'rm -rf /' });
	delete env.SSH_PUBKEYINFO;
	if (o.shell) delete env.SSH_ORIGINAL_COMMAND;
	if (o.keyinfo != null) env.SSH_PUBKEYINFO = o.keyinfo;
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-D', 'STUBFILE=' + stub, '-D', 'CALLSFILE=' + calls, script, 'ignored', 'args' ]), { encoding: 'utf8', input: 'ignored stdin', env });
	const made = fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim().split('\n').map(l => JSON.parse(l)) : [];
	if (o.refused) return { status: r.status, stdout: r.stdout, calls: made };
	assert.equal(r.status, 0, r.stderr);
	return { out: JSON.parse(r.stdout), calls: made, stdout: r.stdout };
}

const REPORT_UBUS = {
	/* asked first: the listeners, as procd runs them (a plain one) */
	'service list': { dropbear: { instances: { instance1: dropbearUp() } } },
	'system board': { model: 'Example AP', release: {} },
	'system info': { uptime: 1234 },
	'iwinfo devices': { devices: [ 'phy0-ap0', 'phy0-sta0', 'bad name', 'ra0' ] },
	'iwinfo info phy0-ap0': { mode: 'Master', ssid: 'Home', bssid: MAC(16).toUpperCase(), frequency: 5180, channel: 36, encryption: { enabled: true } },
	'iwinfo info phy0-sta0': { mode: 'Client', ssid: 'Upstream' },
	'iwinfo info ra0': { mode: 'Master', ssid: 'Guest', bssid: MAC(17), frequency: 2437, channel: 6 },
	'iwinfo assoclist phy0-ap0': { results: [
		{ mac: MAC(32).toUpperCase(), signal: -55, connected_time: 60, authorized: true,
			rx: { rate: 866000, bytes: 1000, mhz: 80, mcs: 9, nss: 2, vht: true, short_gi: true },
			tx: { rate: 650000, bytes: 2000, mhz: 80, mcs: 7, nss: 2, he: true, he_gi: 1, he_dcm: 0 } },
		{ mac: MAC(33), signal: -70, authorized: false, rx: {}, tx: {} },
		{ mac: 'junk' } ] },
	/* MediaTek's driver: "authorized: false" for every station it has (#214) */
	'iwinfo assoclist ra0': { results: [ { mac: MAC(34), signal: -60, authorized: false, rx: { rate: 72000, bytes: 5 }, tx: { rate: 72000, bytes: 6 } },
		{ mac: MAC(35), signal: -61, authorized: false, rx: { rate: 72000, bytes: 7 }, tx: { rate: 72000, bytes: 8 } } ] },
	'network.interface dump': { interface: [
		{ interface: 'lan', l3_device: 'br-lan', route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1' } ] },
		{ interface: 'loopback', l3_device: 'lo', route: [] } ] },
	'luci.vantage wired': { hosts: [
		{ mac: MAC(64), port: 'lan1' }, { mac: MAC(65), port: 'lan1' },
		{ mac: MAC(66), port: 'lan2' },
		{ mac: MAC(67), port: 'lan3' }, { mac: MAC(68), port: 'lan3' },
		{ mac: MAC(69), port: 'phy0-ap0' }, { mac: MAC(70), port: 'ra0' },
		{ mac: MAC(1), port: 'lan2' }, { mac: 'bad', port: 'lan2' }, { mac: MAC(71), port: 'bad port' }, { mac: MAC(66), port: 'lan3' } ] }
};
/* and the switch chip's counters (#156): the dashboard's plugin runs ethtool for them, the report only asks */
const REPORT_CALLS = [ 'service list', 'system board', 'system info', 'iwinfo devices', 'iwinfo info', 'iwinfo assoclist', 'network.interface dump', 'luci.vantage wired', 'luci.vantage.ports counters' ];

test('report: unavailable radios, failed station lists and capped results cannot prove absence', { skip: NO_UCODE }, () => {
	const read = changes => reportRun({ ubus: { ...REPORT_UBUS, ...changes }, arp: [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ] }).out;
	const none = read({ 'iwinfo devices': { devices: [] } });
	assert.equal(none.incomplete, undefined, 'no Wi-Fi interfaces is a valid observation');
	const crowd = Array.from({ length: 257 }, (_, i) => ({ mac: '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0') }));
	for (const [ change, count ] of [
		[ { 'iwinfo devices': null }, 0 ], [ { 'iwinfo info ra0': null }, 2 ],
		[ { 'iwinfo assoclist ra0': {} }, 2 ], [ { 'iwinfo assoclist ra0': { results: crowd } }, 256 ]
	]) {
		const out = read(change);
		assert.equal(out.incomplete, true);
		const [ r ] = runModule([ [ 'normalize', out ] ]);
		const [ v ] = runModule([ [ 'view', r, null, 0 ] ]);
		assert.deepEqual([ r.incomplete, v.incomplete, v.stations.length ], [ true, true, count ]);
	}
	assert.equal(runModule([ [ 'normalize', { ...none, incomplete: 'yes' } ] ])[0].incomplete, undefined);
});

test('paired wired hosts: a partial forwarding table cannot prove a port has one host', { skip: NO_UCODE }, () => {
	const read = (wired, arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ]) =>
		reportRun({ ubus: { ...REPORT_UBUS, 'luci.vantage wired': wired }, arp }).out;
	const rows = REPORT_UBUS['luci.vantage wired'], ok = read(rows);
	assert.equal(ok.wired_incomplete, undefined);
	const crowd = Array.from({ length: 129 }, (_, i) => ({ mac: '02:00:5e:00:40:' + i.toString(16).padStart(2, '0'), port: 'lan2' }));
	for (const out of [ read(null), read(rows, []), read({ ...rows, crowded: true }),
		read({ ...rows, truncated: true }), read({ hosts: [ rows.hosts[0], ...crowd ] }) ]) {
		assert.equal(out.wired_incomplete, true);
		assert.equal(out.incomplete, undefined, 'the radio lists still stand');
	}
	const [ a, b ] = runModule([ [ 'normalize', ok ], [ 'normalize', read({ ...rows, truncated: true }) ] ]);
	const withByte = (x, v) => ({ ...x, ports: { ...x.ports, lan2: { ...x.ports.lan2, rx_bytes: v, tx_bytes: v } } });
	const seen = runModule([ [ a, a ], [ a, b ], [ b, a ] ].map(([ next, prev ]) => [ 'view', withByte(next, 4000), withByte(prev, 1000), 10 ]));
	assert.equal(seen[2].wiredIncomplete, true);
	assert.deepEqual(seen.map(r => [ r.wired[0].rx, r.wired[0].tx ]), [ [ 2400, 2400 ], [ null, null ], [ null, null ] ]);
});

test('report: SSIDs, stations, and the wired hosts past the uplink', { skip: NO_UCODE }, () => {
	const { out, calls } = reportRun({ ubus: REPORT_UBUS, arp: [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ], [ '192.0.2.99', '0x1', '0x0', MAC(65), '*', 'br-lan' ] ] });
	assert.deepEqual(out, {
		v: 1, name: 'ap-hall', model: 'Example AP', uptime: 1234, mac: MAC(1),
		/* every address of its own (#167), the LAN bridge's among them */
		macs: [ MAC(1), MAC(2), MAC(3), MAC(4), MAC(16), MAC(17) ],
		ssids: [ { ifname: 'phy0-ap0', bssid: MAC(16), ssid: 'Home', freq: 5180, channel: 36 }, { ifname: 'ra0', bssid: MAC(17), ssid: 'Guest', freq: 2437, channel: 6 } ],
		stations: [
			{ mac: MAC(32), ifname: 'phy0-ap0', signal: -55, rx_rate: 866000, tx_rate: 650000, rx_bytes: 1000, tx_bytes: 2000, connected: 60,
				rx_phy: { mhz: 80, mcs: 9, nss: 2, ht: false, vht: true, he: false, eht: false, sgi: true },
				/* he_gi 1 is 1.6 µs, the middle one of HE's three: not a short guard interval */
				tx_phy: { mhz: 80, mcs: 7, nss: 2, ht: false, vht: false, he: true, eht: false, sgi: false } },
			/* "authorized: false" leaves none out (#214): this device's own dashboard lists it too */
			{ mac: MAC(33), ifname: 'phy0-ap0', signal: -70, rx_rate: null, tx_rate: null, rx_bytes: null, tx_bytes: null, connected: null,
				rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
				tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } },
			/* a driver that says nothing of the link: every number unknown */
			{ mac: MAC(34), ifname: 'ra0', signal: -60, rx_rate: 72000, tx_rate: 72000, rx_bytes: 5, tx_bytes: 6, connected: null,
				rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
				tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } },
			{ mac: MAC(35), ifname: 'ra0', signal: -61, rx_rate: 72000, tx_rate: 72000, rx_bytes: 7, tx_bytes: 8, connected: null,
				rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
				tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } } ],
		ports: { lan2: { speed: 100, rx_bytes: 300, tx_bytes: 400, hosts: 1 }, lan3: { speed: null, rx_bytes: 500, tx_bytes: 600, hosts: 2 } },
		wired: [ { mac: MAC(66), port: 'lan2' }, { mac: MAC(67), port: 'lan3' }, { mac: MAC(68), port: 'lan3' } ]
	});
	for (const c of calls) assert.ok(REPORT_CALLS.some(k => c === k || c.startsWith(k + ' ')), c);
});

/* #164: hostapd makes an interface for each VLAN a network's passwords (or RADIUS) give out; iwinfo lists the stations
   on one under it alone, and it carries the network's BSSID */
test('report: the stations on a network\'s VLAN interfaces are that network\'s', { skip: NO_UCODE }, () => {
	const vlan = bssid => ({ mode: 'Master (VLAN)', bssid, frequency: 5180, channel: 36 });
	const sta = n => ({ mac: MAC(n), signal: -50, rx: { rate: 1000, bytes: 1 }, tx: { rate: 2000, bytes: 2 } });
	const ubus = Object.assign({}, REPORT_UBUS, {
		/* in iwinfo's order, which is any: one before its network, one of no network here, one without a BSSID */
		'iwinfo devices': { devices: [ 'wlan0.3', 'phy0-ap0', 'ra0', 'wlan0.1', 'wlan9.1', 'wlan8.1', 'phy0-ap0.sta1' ] },
		'iwinfo info wlan0.1': vlan(MAC(16)), 'iwinfo info wlan0.3': vlan(MAC(16).toUpperCase()), 'iwinfo info wlan9.1': vlan(MAC(99)), 'iwinfo info wlan8.1': vlan(null),
		/* a WDS station's interface is one too: its station is in the network's own list already */
		'iwinfo info phy0-ap0.sta1': vlan(MAC(16)),
		'iwinfo assoclist wlan0.1': { results: [ sta(40), sta(32) ] },
		'iwinfo assoclist wlan0.3': { results: [] },
		'iwinfo assoclist phy0-ap0.sta1': { results: [ sta(32) ] },
		'iwinfo assoclist wlan9.1': { results: [ sta(41) ] }, 'iwinfo assoclist wlan8.1': { results: [ sta(42) ] }
	});
	const { out, calls } = reportRun({ ubus, arp: [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ] });
	assert.deepEqual(out.ssids.map(s => s.ifname), [ 'phy0-ap0', 'ra0' ], 'no network of its own');
	const listed = [ [ MAC(32), 'phy0-ap0' ], [ MAC(33), 'phy0-ap0' ], [ MAC(34), 'ra0' ], [ MAC(35), 'ra0' ], [ MAC(40), 'phy0-ap0' ] ];
	assert.deepEqual(out.stations.map(s => [ s.mac, s.ifname ]), listed,
		'under its network, a MAC once, none from an interface whose network is not known');
	assert.deepEqual(out.stations[4], { mac: MAC(40), ifname: 'phy0-ap0', signal: -50, rx_rate: 1000, tx_rate: 2000, rx_bytes: 1, tx_bytes: 2, connected: null,
		rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
		tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } });
	assert.deepEqual(calls.filter(c => c.startsWith('iwinfo assoclist ')).map(c => c.slice(17)).sort(), [ 'phy0-ap0', 'phy0-ap0.sta1', 'ra0', 'wlan0.1', 'wlan0.3' ]);
	/* the router reads them as any station of that network */
	const [ n ] = runModule([ [ 'normalize', out ] ]);
	assert.deepEqual(n.stations.map(s => [ s.mac, s.ifname ]), listed);
	assert.deepEqual(n.macs, out.macs);
});

/* #214: MediaTek's driver (mtwifi) answers "authorized: false" for every station, and the report left all of them out:
   the router showed the access point's networks and wired hosts and not one of its 43 Wi-Fi clients */
test('report: stations a driver calls not authorized are listed, as the device\'s own dashboard lists them (#214)', { skip: NO_UCODE }, () => {
	const sta = (i) => ({ mac: '00:00:5e:00:53:' + (0x80 + i).toString(16), signal: -50 - (i % 30), authorized: false, rx: { rate: 72000, bytes: 100 + i }, tx: { rate: 72000, bytes: 200 + i } });
	const ubus = Object.assign({}, REPORT_UBUS, {
		'iwinfo devices': { devices: [ 'apcli0', 'rax0', 'apclix0', 'ra0' ] },
		'iwinfo info apcli0': { mode: 'Client' }, 'iwinfo info apclix0': { mode: 'Client' },
		'iwinfo info rax0': { mode: 'Master', ssid: 'Home', bssid: MAC(16), frequency: 5180, channel: 36 },
		'iwinfo assoclist rax0': { results: [ 0, 1, 2 ].map(sta) },
		'iwinfo assoclist ra0': { results: Array.from({ length: 40 }, (_, i) => sta(3 + i)) }
	});
	const { out } = reportRun({ ubus, arp: [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ] });
	assert.deepEqual(out.stations.map(s => s.ifname).reduce((n, k) => (n[k] = (n[k] || 0) + 1, n), {}), { rax0: 3, ra0: 40 });
	assert.equal(new Set(out.stations.map(s => s.mac)).size, 43);
	assert.deepEqual(out.stations[3], { mac: '00:00:5e:00:53:83', ifname: 'ra0', signal: -53, rx_rate: 72000, tx_rate: 72000, rx_bytes: 103, tx_bytes: 203, connected: null,
		rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
		tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } });
	/* and the router takes all of them from it */
	const [ n ] = runModule([ [ 'normalize', out ] ]);
	assert.equal(n.stations.length, 43);
});

/* With every station listed whatever "authorized" says (#214), a MAC was still listed once, first come. A station that
   moved between two networks of one access point is listed by both for a while, by the one it left often as not
   authorized: asked first, that row put the station on the SSID it had left */
test('report: a station two of its networks list is on the one that says authorized, else on the one it joined last; a sole row stays whatever it says', { skip: NO_UCODE }, () => {
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];
	const row = (n, more) => Object.assign({ mac: MAC(n), signal: -50, rx: { rate: 1000, bytes: 10 }, tx: { rate: 2000, bytes: 20 } }, more);
	/* phy0-ap0 is asked first, then ra0 */
	const report = (first, second) => reportRun({ ubus: Object.assign({}, REPORT_UBUS, { 'iwinfo assoclist phy0-ap0': { results: first }, 'iwinfo assoclist ra0': { results: second } }), arp }).out;
	const run = (first, second) => report(first, second).stations.map(s => [ s.mac, s.ifname, s.signal ]);
	/* left phy0-ap0 for ra0: it is where the row says authorized, with that row's values, at its first place in the list */
	assert.deepEqual(run([ row(40, { authorized: false, signal: -80 }), row(41, { authorized: false }) ], [ row(42, { authorized: true }), row(40, { authorized: true, signal: -45 }) ]),
		[ [ MAC(40), 'ra0', -45 ], [ MAC(41), 'phy0-ap0', -50 ], [ MAC(42), 'ra0', -50 ] ]);
	/* left ra0 for phy0-ap0: the first row is the one already */
	assert.deepEqual(run([ row(40, { authorized: true, signal: -45 }) ], [ row(40, { authorized: false, signal: -80 }) ]), [ [ MAC(40), 'phy0-ap0', -45 ] ]);
	/* a row that does not say is not one that says true */
	assert.deepEqual(run([ row(40, { signal: -80 }) ], [ row(40, { authorized: true, signal: -45 }) ]), [ [ MAC(40), 'ra0', -45 ] ]);
	/* both say the same (a vendor driver's false for every station, or true twice): the one connected for the shorter
	   time, which it joined last */
	for (const authorized of [ false, true ]) {
		assert.deepEqual(run([ row(40, { authorized, connected_time: 3600, signal: -80 }) ], [ row(40, { authorized, connected_time: 5, signal: -45 }) ]), [ [ MAC(40), 'ra0', -45 ] ], 'joined ra0 last, ' + authorized);
		assert.deepEqual(run([ row(40, { authorized, connected_time: 5, signal: -45 }) ], [ row(40, { authorized, connected_time: 3600, signal: -80 }) ]), [ [ MAC(40), 'phy0-ap0', -45 ] ], 'joined phy0-ap0 last, ' + authorized);
		/* as long on both, or one that does not say how long: the first row, as for a station listed once */
		assert.deepEqual(run([ row(40, { authorized, connected_time: 5, signal: -80 }) ], [ row(40, { authorized, connected_time: 5, signal: -45 }) ]), [ [ MAC(40), 'phy0-ap0', -80 ] ], 'as long, ' + authorized);
		assert.deepEqual(run([ row(40, { authorized, signal: -80 }) ], [ row(40, { authorized, connected_time: 5, signal: -45 }) ]), [ [ MAC(40), 'phy0-ap0', -80 ] ], 'the first does not say, ' + authorized);
		assert.deepEqual(run([ row(40, { authorized, connected_time: 3600, signal: -80 }) ], [ row(40, { authorized, signal: -45 }) ]), [ [ MAC(40), 'phy0-ap0', -80 ] ], 'the second does not say, ' + authorized);
	}
	/* "authorized" decides before the time connected does */
	assert.deepEqual(run([ row(40, { authorized: true, connected_time: 3600, signal: -80 }) ], [ row(40, { authorized: false, connected_time: 5, signal: -45 }) ]), [ [ MAC(40), 'phy0-ap0', -80 ] ]);
	/* a station only one network lists stays, authorized or not (#214) */
	assert.deepEqual(run([ row(40, { authorized: false }) ], [ row(41, { authorized: false }) ]), [ [ MAC(40), 'phy0-ap0', -50 ], [ MAC(41), 'ra0', -50 ] ]);
	/* a full list (256) still moves a station it holds, in its place, and takes no new one */
	const mac = i => '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0');
	const crowd = Array.from({ length: 256 }, (_, i) => ({ mac: mac(i), signal: -50, authorized: false, rx: { bytes: 1 }, tx: { bytes: 1 } }));
	const full = report(crowd, [ { mac: mac(300), signal: -40, authorized: true, rx: { bytes: 1 }, tx: { bytes: 1 } }, { mac: mac(7), signal: -40, authorized: true, rx: { bytes: 1 }, tx: { bytes: 1 } } ]);
	assert.deepEqual([ full.stations.length, full.stations.map(s => s.mac).join() === crowd.map(s => s.mac).join(), full.stations.filter(s => s.ifname === 'ra0').map(s => [ s.mac, s.signal ]) ],
		[ 256, true, [ [ mac(7), -40 ] ] ]);
	/* and the router has it once, on that network */
	const [ n ] = runModule([ [ 'normalize', report([ row(40, { authorized: false }) ], [ row(40, { authorized: true }) ]) ] ]);
	assert.deepEqual(n.stations.map(s => [ s.mac, s.ifname ]), [ [ MAC(40), 'ra0' ] ]);
});

/* Qualcomm's qcawificfg80211 answers no station dump, so iwinfo has 0 bytes for every station of its interfaces. With
   those stations listed (#214) the report sent the 0s, and from two reports the router made 0 bit/s for a busy client:
   shown as idle, ranked as measured. This device's own dashboard asks its plugin for the driver's counters there
   (luci.vantage stations, #182) and takes a station's bytes only as a pair; the report asks the same */
test('report: where iwinfo has no bytes for any station of an interface, the driver\'s counters from the dashboard\'s plugin, both or none: never iwinfo\'s 0', { skip: NO_UCODE }, () => {
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];
	const ap = (ssid, n, frequency, channel) => ({ mode: 'Master', ssid, bssid: MAC(n), frequency, channel });
	const sta = (n, more) => Object.assign({ mac: MAC(n).toUpperCase(), signal: -50, authorized: false, rx: { rate: 1000, bytes: 0, packets: 0 }, tx: { rate: 2000, bytes: 0, packets: 0 } }, more);
	const base = Object.assign({}, REPORT_UBUS, {
		'iwinfo devices': { devices: [ 'ath0', 'ath1', 'ath2', 'phy0-ap0', 'ra0' ] },
		'iwinfo info ath0': ap('Home', 18, 5180, 36), 'iwinfo info ath1': ap('Home', 19, 2437, 6), 'iwinfo info ath2': ap('Guest', 20, 2437, 6),
		'iwinfo assoclist ath0': { results: [ sta(40), sta(41), sta(42), sta(43) ] },
		/* Wi-Fi DS carries ath1's frames past the host: the plugin has no station to answer for */
		'iwinfo assoclist ath1': { results: [ sta(44) ] }, 'luci.vantage stations ath1': { stations: {} },
		/* no answer at all for ath2 (no such method, rpcd not answering); one of its stations without any byte field */
		'iwinfo assoclist ath2': { results: [ sta(45), { mac: MAC(46), signal: -60 } ] },
		/* another driver's interface, where iwinfo has bytes: a station that has moved nothing yet beside one that has.
		   iwinfo's stay, its 0 too, and the plugin is not asked (what it would say is not taken) */
		'iwinfo assoclist ra0': { results: [ sta(47), sta(48, { tx: { rate: 2000, bytes: 9 } }) ] },
		'luci.vantage stations ra0': { stations: { [MAC(47)]: { rx_bytes: 111, tx_bytes: 222 } } }
	});
	/* the driver about ath0: both byte counters; bytes one way; packets alone; nothing for the fourth */
	const run = (rx, tx) => reportRun({ ubus: Object.assign({}, base, { 'luci.vantage stations ath0': { stations: {
		[MAC(40)]: { rx_bytes: rx, tx_bytes: tx, rx_packets: 7, tx_packets: 9 }, [MAC(41)]: { rx_bytes: 5, rx_packets: 1, tx_packets: 1 }, [MAC(42)]: { rx_packets: 3, tx_packets: 4 } } } }), arp });
	const first = run(7000, 9000);
	assert.deepEqual(first.out.stations.map(s => [ s.mac, s.ifname, s.rx_bytes, s.tx_bytes ]), [
		[ MAC(40), 'ath0', 7000, 9000 ], [ MAC(41), 'ath0', null, null ], [ MAC(42), 'ath0', null, null ], [ MAC(43), 'ath0', null, null ],
		[ MAC(44), 'ath1', null, null ], [ MAC(45), 'ath2', null, null ], [ MAC(46), 'ath2', null, null ],
		[ MAC(32), 'phy0-ap0', 1000, 2000 ], [ MAC(33), 'phy0-ap0', null, null ],
		[ MAC(47), 'ra0', 0, 0 ], [ MAC(48), 'ra0', 0, 9 ] ]);
	assert.equal(first.out.stations[0].tx_packets, undefined, 'no fabricated delivery data on a dry interface');
	assert.equal(first.out.stations[9].tx_packets, 0, 'a measured zero on a working interface');
	/* the rest of such a station as iwinfo has it */
	assert.deepEqual(first.out.stations[1], { mac: MAC(41), ifname: 'ath0', signal: -50, rx_rate: 1000, tx_rate: 2000, rx_bytes: null, tx_bytes: null, connected: null,
		rx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false },
		tx_phy: { mhz: null, mcs: null, nss: null, ht: false, vht: false, he: false, eht: false, sgi: false } });
	/* asked once for an interface whose stations all read 0, by their MACs as the report lists them; not where iwinfo has bytes */
	assert.deepEqual(first.calls.filter(c => c.startsWith('luci.vantage stations')), [ 'luci.vantage stations ath0 ' + [ 40, 41, 42, 43 ].map(MAC).join(),
		'luci.vantage stations ath1 ' + MAC(44), 'luci.vantage stations ath2 ' + MAC(45) + ',' + MAC(46) ]);
	assert.deepEqual(first.calls.filter(c => c.startsWith('iwinfo assoclist ')).length, 5, 'iwinfo once an interface, as before');
	/* the router, 10 s and 8000 bytes later: a rate from the driver's counters, none (not 0 bit/s) without a sample, and
	   0 bit/s where iwinfo counted and nothing moved */
	const [ before, now ] = runModule([ [ 'normalize', first.out ], [ 'normalize', run(15000, 9000).out ] ]);
	assert.deepEqual(runModule([ [ 'view', now, before, 10 ] ])[0].stations.map(s => [ s.mac, s.rx, s.tx ]), [
		[ MAC(40), 6400, 0 ], [ MAC(41), null, null ], [ MAC(42), null, null ], [ MAC(43), null, null ], [ MAC(44), null, null ], [ MAC(45), null, null ], [ MAC(46), null, null ],
		[ MAC(32), 0, 0 ], [ MAC(33), null, null ], [ MAC(47), 0, 0 ], [ MAC(48), 0, 0 ] ]);
	/* the plugin answers for 128 stations a call: so many are asked about, the first, and the others have no sample */
	const mac = i => '02:00:5e:00:00:' + i.toString(16).padStart(2, '0');
	const crowd = Array.from({ length: 130 }, (_, i) => sta(0, { mac: mac(i) }));
	const big = reportRun({ ubus: Object.assign({}, base, { 'iwinfo assoclist ath0': { results: crowd },
		'luci.vantage stations ath0': { stations: Object.fromEntries(crowd.slice(0, 128).map((s, i) => [ s.mac, { rx_bytes: 100 + i, tx_bytes: 200 + i } ])) } }), arp });
	assert.deepEqual(big.calls.filter(c => c.startsWith('luci.vantage stations ath0 ')), [ 'luci.vantage stations ath0 ' + crowd.slice(0, 128).map(s => s.mac).join() ]);
	assert.deepEqual(big.out.stations.filter(s => s.ifname === 'ath0').map(s => [ s.rx_bytes, s.tx_bytes ]),
		crowd.map((s, i) => i < 128 ? [ 100 + i, 200 + i ] : [ null, null ]));
	/* an interface without stations: nothing to ask about */
	const empty = reportRun({ ubus: Object.assign({}, base, { 'iwinfo assoclist ath0': { results: [] }, 'iwinfo assoclist ath1': { results: [ 'junk', { mac: 'junk' } ] } }), arp });
	assert.deepEqual(empty.calls.filter(c => c.startsWith('luci.vantage stations')), [ 'luci.vantage stations ath2 ' + MAC(45) + ',' + MAC(46) ]);
	/* an answer that is no counter is no sample: a text, a negative, a number past 64 bits, a list, no table */
	for (const bad of [ { rx_bytes: '5', tx_bytes: 6 }, { rx_bytes: -1, tx_bytes: 2 }, { rx_bytes: 5, tx_bytes: 1e30 }, [ 5, 6 ], 'x', null ]) {
		const r = reportRun({ ubus: Object.assign({}, base, { 'luci.vantage stations ath0': { stations: { [MAC(40)]: bad, [MAC(41)]: { rx_bytes: 1, tx_bytes: 2 } } } }), arp });
		assert.deepEqual(r.out.stations.slice(0, 2).map(s => [ s.rx_bytes, s.tx_bytes ]), [ [ null, null ], [ 1, 2 ] ], JSON.stringify(bad));
	}
	for (const reply of [ 'x', [ 1 ], { stations: 'x' }, { stations: [ { rx_bytes: 1, tx_bytes: 2 } ] } ])
		assert.deepEqual(reportRun({ ubus: Object.assign({}, base, { 'luci.vantage stations ath0': reply }), arp }).out.stations.slice(0, 4).map(s => [ s.rx_bytes, s.tx_bytes ]),
			[ [ null, null ], [ null, null ], [ null, null ], [ null, null ] ], JSON.stringify(reply));
});

/* The router's side of a station without a byte sample (rx_bytes and tx_bytes null: its access point's driver has no
   counters for it, see the report). Nothing new for a router: a report has always sent null for a count its driver
   did not give, and 1.3.2's normalize() and view() are these */
test('vantage.aps: a station without a byte sample is kept and has no rate, in that report and in the next; 0 bit/s only between two samples', { skip: NO_UCODE }, () => {
	const rep = bytes => ({ v: 1, name: 'ap', ssids: [ { ifname: 'w0', ssid: 's', freq: 5180, channel: 36 } ],
		stations: [ Object.assign({ mac: MAC(32), ifname: 'w0', signal: -50, rx_rate: 1, tx_rate: 2, connected: 3 }, bytes) ] });
	/* null for both, the fields left out, bytes, and 0 that was counted */
	const norm = runModule([ { rx_bytes: null, tx_bytes: null }, {}, { rx_bytes: 1000, tx_bytes: 2000 }, { rx_bytes: 0, tx_bytes: 0 } ].map(b => [ 'normalize', rep(b) ]));
	assert.deepEqual(norm.map(r => r.stations.map(s => [ s.mac, s.rx_bytes, s.tx_bytes ])), [ [ [ MAC(32), null, null ] ], [ [ MAC(32), null, null ] ], [ [ MAC(32), 1000, 2000 ] ], [ [ MAC(32), 0, 0 ] ] ]);
	const [ none, , sample, zero ] = norm;
	const views = runModule([ [ 'view', none, none, 10 ], [ 'view', none, sample, 10 ], [ 'view', sample, none, 10 ], [ 'view', zero, zero, 10 ], [ 'view', sample, zero, 10 ] ]);
	assert.deepEqual(views.map(v => [ v.stations[0].rx, v.stations[0].tx ]), [ [ null, null ], [ null, null ], [ null, null ], [ 0, 0 ], [ 800, 1600 ] ],
		'no sample twice; none now; none before; nothing moved; moved');
	/* what the dashboard gets of such a station: everything but a rate */
	assert.deepEqual(views[1].stations[0], { mac: MAC(32), ifname: 'w0', signal: -50, rxRate: 1, txRate: 2, rx: null, tx: null, connected: 3, rxPhy: null, txPhy: null });
});

test('report: at most 32 VLAN interfaces are asked, none whose BSSID two networks share, and 64 of its own addresses', { skip: NO_UCODE }, () => {
	const vlan = bssid => ({ mode: 'Master (VLAN)', bssid });
	const names = Array.from({ length: 40 }, (_, i) => 'v' + String(i).padStart(2, '0'));
	const many = Object.assign({}, REPORT_UBUS, { 'iwinfo devices': { devices: [ 'phy0-ap0', 'ra0' ].concat(names) } },
		Object.fromEntries(names.map(n => [ 'iwinfo info ' + n, vlan(MAC(16)) ])), Object.fromEntries(names.map(n => [ 'iwinfo assoclist ' + n, { results: [] } ])));
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];
	const asked = r => r.calls.filter(c => c.startsWith('iwinfo assoclist ')).map(c => c.slice(17));
	assert.equal(asked(reportRun({ ubus: many, arp })).filter(n => /^v\d/.test(n)).length, 32);
	/* ra0 with phy0-ap0's BSSID: whose stations would they be? */
	const shared = Object.assign({}, REPORT_UBUS, { 'iwinfo devices': { devices: [ 'phy0-ap0', 'ra0', 'wlan0.1' ] }, 'iwinfo info wlan0.1': vlan(MAC(16)),
		'iwinfo info ra0': Object.assign({}, REPORT_UBUS['iwinfo info ra0'], { bssid: MAC(16) }), 'iwinfo assoclist wlan0.1': { results: [ { mac: MAC(40), signal: -50 } ] } });
	const s = reportRun({ ubus: shared, arp });
	assert.deepEqual([ asked(s).sort(), s.out.stations.map(x => x.mac) ], [ [ 'phy0-ap0', 'ra0' ], [ MAC(32), MAC(33), MAC(34), MAC(35) ] ]);
	/* 70 more devices, each with an address: the first 64 of them all, in order */
	const devs = Object.fromEntries(Array.from({ length: 70 }, (_, i) => [ 'x' + i, '02:00:5e:00:54:' + i.toString(16).padStart(2, '0') ]));
	const own = reportRun({ ubus: REPORT_UBUS, arp, devs }).out.macs;
	assert.deepEqual([ own.length, own.slice(0, 7), own.slice().sort().join() === own.join() ], [ 64, [ MAC(1), MAC(2), MAC(3), MAC(4), MAC(16), MAC(17), '02:00:5e:00:54:00' ], true ]);
});

/* A router's key runs the report only where the listener it logs in on leaves a key line its command. Where a listener
   that takes root runs a command of its own, the key runs that there: the report, asked on a plain listener of the same
   device, gives nothing, so the router shows the access point as not reporting and its pairing page says why */
test('report: no report while a dropbear listener that takes root runs a command of its own, or procd\'s word on them cannot be read', { skip: NO_UCODE }, () => {
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];
	const run = (svc, o) => reportRun(Object.assign({ ubus: Object.assign({}, REPORT_UBUS, { 'service list': svc }), arp }, o));
	const list = (instances, others) => Object.assign({ dropbear: { instances } }, others);
	const elsewhere = (...words) => ({ 'maint-ssh': { instances: { main: { running: true, command: [ '/usr/local/sbin/dropbear' ].concat(words) } } } });
	/* nothing printed, and nothing of the device asked for: procd's word on its services is the only call */
	for (const [ what, svc ] of [ [ 'a second listener with its command', list({ a: dropbearUp(), b: dropbearUp('-p', '2222', '-c', '/usr/bin/backup-shell') }) ],
		[ 'the only listener', list({ a: dropbearUp('-c', 'x') }) ], [ 'its command not said', list({ a: dropbearUp(), b: { running: true } }) ],
		[ 'its command no list', list({ a: { running: true, command: '/usr/sbin/dropbear -F' } }) ],
		[ 'no instances', { dropbear: {} } ], [ 'no such service', {} ], [ 'no answer', null ], [ 'instances no table', list('x') ],
		/* a dropbear under another service, and options in one word */
		[ 'a dropbear of another service', list({ a: dropbearUp() }, elsewhere('-F', '-p', '2222', '-c', 'x')) ], [ 'its options in one word', list({ a: dropbearUp() }, elsewhere('-Fsgc', 'x')) ],
		[ 'a letter dropbear does not have', list({ a: dropbearUp('-o', 'x') }) ], [ 'another service\'s command not said', list({ a: dropbearUp() }, { odd: { instances: { main: { running: true } } } }) ] ]) {
		const r = run(svc, { refused: true });
		assert.deepEqual([ r.status, r.stdout, r.calls ], [ 1, '', [ 'service list' ] ], what);
	}
	/* a listener root cannot log in on, and one that does not run, take nobody's root key: a report as before */
	for (const [ what, svc ] of [ [ 'no root there', list({ a: dropbearUp(), b: dropbearUp('-c', 'x', '-w') }) ], [ 'not running', list({ a: dropbearUp(), b: { running: false, command: dropbearCmd('-c', 'x') } }) ],
		[ 'two plain listeners', list({ a: dropbearUp(), b: dropbearUp('-p', '2222') }) ], [ 'a plain dropbear of another service', list({ a: dropbearUp() }, elsewhere('-F', '-p', '2222')) ],
		[ 'no root on the other one', list({ a: dropbearUp() }, elsewhere('-Fwc', 'x')) ], [ 'a value that looks like an option', list({ a: dropbearUp('-b', '-c') }) ],
		[ 'another program with -c', list({ a: dropbearUp() }, { web: { instances: { main: { running: true, command: [ '/usr/sbin/uhttpd', '-f', '-c', '/etc/httpd.conf' ] } } } }) ] ]) {
		const r = run(svc);
		assert.equal(r.out.name, 'ap-hall', what);
		assert.equal(r.calls[0], 'service list', what + ': asked before anything else');
	}
	/* the administrator's own shell is told the same: there is no report to show while a key would not run it */
	assert.equal(run(list({ a: dropbearUp('-c', 'x') }), { shell: true, refused: true }).status, 1);
});

/* The 16 networks a report lists used to end the asking: an interface named after the sixteenth was not looked at, a
   listed network's VLAN interface among them, so which stations showed depended on the order iwinfo names interfaces in */
test('report: with its 16 networks listed, the stations on their VLAN interfaces are still read, in whatever order the interfaces come', { skip: NO_UCODE }, () => {
	const names = Array.from({ length: 17 }, (_, i) => 'ap' + String(i).padStart(2, '0'));
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ], vlan = n => ({ mode: 'Master (VLAN)', bssid: MAC(100 + n) });
	const base = Object.assign({}, REPORT_UBUS,
		Object.fromEntries(names.map((n, i) => [ 'iwinfo info ' + n, { mode: 'Master', ssid: 'net' + i, bssid: MAC(100 + i), frequency: 5180, channel: 36 } ])),
		Object.fromEntries(names.map(n => [ 'iwinfo assoclist ' + n, { results: [] } ])),
		{ 'iwinfo info ap00.5': vlan(0), 'iwinfo assoclist ap00.5': { results: [ { mac: MAC(40), signal: -50 } ] },
			/* a VLAN interface of the seventeenth network, which is not listed: nobody's */
			'iwinfo info ap16.5': vlan(16), 'iwinfo assoclist ap16.5': { results: [ { mac: MAC(41), signal: -50 } ] } });
	for (const devices of [ names.concat([ 'ap00.5', 'ap16.5' ]), [ 'ap16.5', 'ap00.5' ].concat(names), names.slice(0, 16).concat([ 'ap16.5', 'ap16', 'ap00.5' ]) ]) {
		const { out } = reportRun({ ubus: Object.assign({}, base, { 'iwinfo devices': { devices } }), arp });
		assert.deepEqual(out.ssids.map(x => x.ifname), names.slice(0, 16), devices.slice(0, 2).join());
		assert.deepEqual(out.stations.map(x => [ x.mac, x.ifname ]), [ [ MAC(40), 'ap00' ] ], devices.slice(0, 2).join());
	}
	/* bounded all the same: with both the networks and the VLAN interfaces full, no further interface is asked about */
	const vlans = Array.from({ length: 40 }, (_, i) => 'v' + String(i).padStart(2, '0'));
	const full = Object.assign({}, base, { 'iwinfo devices': { devices: names.slice(0, 16).concat(vlans, [ 'ap16', 'ap00.5' ]) } },
		Object.fromEntries(vlans.map(n => [ 'iwinfo info ' + n, vlan(1) ])), Object.fromEntries(vlans.map(n => [ 'iwinfo assoclist ' + n, { results: [] } ])));
	assert.equal(reportRun({ ubus: full, arp }).calls.filter(c => c.startsWith('iwinfo info ')).length, 16 + 32);
	/* and with neither full: one iwinfo call an interface, 16 + 32 of them a report at most, whatever the interfaces are.
	   200 networks: the first 16 are listed, 48 looked at, and the VLAN interface after them is not */
	const crowd = Array.from({ length: 200 }, (_, i) => 'w' + String(i).padStart(3, '0'));
	const many = Object.assign({}, REPORT_UBUS, { 'iwinfo devices': { devices: crowd.concat([ 'w000.5' ]) } },
		Object.fromEntries(crowd.map((n, i) => [ 'iwinfo info ' + n, { mode: 'Master', ssid: 'net' + i, bssid: MAC(i % 200), frequency: 5180, channel: 36 } ])),
		Object.fromEntries(crowd.map(n => [ 'iwinfo assoclist ' + n, { results: [] } ])), { 'iwinfo info w000.5': vlan(-100), 'iwinfo assoclist w000.5': { results: [ { mac: MAC(40), signal: -50 } ] } });
	const big = reportRun({ ubus: many, arp });
	assert.deepEqual([ big.calls.filter(c => c.startsWith('iwinfo info ')).length, big.out.ssids.map(x => x.ifname), big.out.stations ], [ 48, crowd.slice(0, 16), [] ]);
	/* interfaces that are no network's (a client, a mesh point, one iwinfo says nothing of) count as looked at too */
	const odd = Array.from({ length: 60 }, (_, i) => 'sta' + i);
	const mixed = Object.assign({}, base, { 'iwinfo devices': { devices: odd.concat(names) } }, Object.fromEntries(odd.map((n, i) => [ 'iwinfo info ' + n, i % 2 ? { mode: 'Client' } : null ])));
	const m = reportRun({ ubus: mixed, arp });
	assert.deepEqual([ m.calls.filter(c => c.startsWith('iwinfo info ')).length, m.out.ssids ], [ 48, [] ]);
});

/* #167: an access point on a wire that carries several VLANs, each a device of its own here. It knows the gateway in
   its own network (eth0.1); what it hears on the wire's other VLANs is as far upstream: the other access points'
   bridges, every host of those networks. The kernel says which device a VLAN is on, whatever the names */
test('report: a host on another VLAN of the uplink\'s device is not its wired host', { skip: NO_UCODE }, () => {
	const vlan = (below, n) => ({ address: MAC(n) + '\n', uevent: 'DEVTYPE=vlan\nINTERFACE=x\nIFINDEX=9\n', ['lower_' + below]: '' });
	const devs = { eth0: MAC(5), 'eth0.1': vlan('eth0', 5), 'eth0.3': vlan('eth0', 6), vlan5: vlan('eth0', 7), 'eth0.3.7': vlan('eth0.3', 8),
		'eth1.3': vlan('eth1', 9), 'eth2.3': { address: MAC(10) + '\n', uevent: 'INTERFACE=eth2.3\n', lower_eth0: '' },
		'two.3': Object.assign(vlan('eth0', 12), { lower_eth1: '' }) };
	/* each port in a bridge of its own, as each network's is */
	const on = (n, port, bridge) => ({ mac: MAC(n), port, bridge: bridge || 'br-' + port });
	const hosts = up => [ on(64, up), on(65, up === 'eth0' ? 'eth0.1' : 'eth0'), on(66, 'eth0.3'), on(67, 'vlan5'), on(68, 'eth0.3.7'),
		on(69, 'eth1.3'), on(70, 'eth2.3'), on(71, 'lan2'), on(72, 'two.3') ];
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];
	/* the gateway on a VLAN of the wire, or on the device itself: either way the rest of that wire is upstream. A VLAN
	   of another device is not, nor a device that only has the name of one, nor one with two devices below it */
	for (const up of [ 'eth0.1', 'eth0', 'vlan5', 'eth0.3.7' ]) {
		const out = reportRun({ ubus: Object.assign({}, REPORT_UBUS, { 'luci.vantage wired': { hosts: hosts(up) } }), arp, devs }).out;
		assert.deepEqual(out.wired, [ { mac: MAC(69), port: 'eth1.3' }, { mac: MAC(70), port: 'eth2.3' }, { mac: MAC(71), port: 'lan2' }, { mac: MAC(72), port: 'two.3' } ], up);
		assert.deepEqual(Object.keys(out.ports).sort(), [ 'eth1.3', 'eth2.3', 'lan2', 'two.3' ], up);
	}
	/* the gateway elsewhere: that wire is no uplink, and its VLANs' hosts are this device's */
	const out = reportRun({ ubus: Object.assign({}, REPORT_UBUS, { 'luci.vantage wired': { hosts: hosts('lan2') } }), arp, devs }).out;
	assert.deepEqual(out.wired.map(h => h.port), [ 'eth0', 'eth0.3', 'vlan5', 'eth0.3.7', 'eth1.3', 'eth2.3', 'two.3' ]);
	/* two VLANs of the device in the bridge that hears the gateway (a switch's WAN port joined to its LAN): two wires
	   there, and the other one's host is this device's; in a bridge that does not hear it, still the uplink's wire. A
	   host with no bridge named goes by the wire */
	const joined = [ on(64, 'eth0.1', 'br-lan'), on(65, 'vlan5', 'br-lan'), on(66, 'eth0.3'), { mac: MAC(67), port: 'eth0' } ];
	assert.deepEqual(reportRun({ ubus: Object.assign({}, REPORT_UBUS, { 'luci.vantage wired': { hosts: joined } }), arp, devs }).out.wired,
		[ { mac: MAC(65), port: 'vlan5' } ]);
});

test('report: no uplink found, no wired hosts; the router\'s own address finds it too', { skip: NO_UCODE }, () => {
	assert.deepEqual(reportRun({ ubus: REPORT_UBUS, arp: [] }).out.wired, [], 'gateway not in the neighbour table');
	const ubus = Object.assign({}, REPORT_UBUS, { 'network.interface dump': { interface: [ { interface: 'lan', l3_device: 'br-lan', route: [] } ] } });
	assert.deepEqual(reportRun({ ubus, arp: [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ] }).out.wired, [], 'no default route');
	const viaRouter = reportRun({ ubus, client: '192.0.2.9 50000 22', arp: [ [ '192.0.2.9', '0x1', '0x2', MAC(66), '*', 'br-lan' ] ] }).out;
	/* the router's MAC is listed on lan2 and lan3: both are uplinks then */
	assert.deepEqual(viaRouter.wired, [ { mac: MAC(64), port: 'lan1' }, { mac: MAC(65), port: 'lan1' } ]);
});

test('report: a router whose key line is gone gets nothing, on a connection it still holds too', { skip: NO_UCODE }, () => {
	/* dropbear checks a key when a connection logs in. To every command it runs on that connection it names the line's
	   comment (SSH_PUBKEYINFO) and, when the line's command replaced the caller's, what the caller asked for (SSH_ORIGINAL_COMMAND) */
	const arp = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ], admin = 'ssh-ed25519 ' + K3 + ' admin@laptop\n';
	const run = (auth, keyinfo, more) => reportRun(Object.assign({ ubus: REPORT_UBUS, arp, auth, keyinfo }, more));
	const nothing = (r, what) => assert.deepEqual([ r.status, r.stdout, r.calls ], [ 1, '', [] ], 'nothing printed, nothing asked: ' + what);
	const plain = reportRun({ ubus: REPORT_UBUS, arp, shell: true }).out;
	/* its line is there: the report, whatever it asked for */
	for (const auth of [ admin + LINE(K1, 'gw') + '\n', LINE(K2, 'gw2') + '\n' + LINE(K1, 'gw') + '\r\n', LINE(K1, 'gw'), LINE(K1, 'gw') + ' \n' ])
		for (const asked of [ 'rm -rf /', '', '/usr/libexec/vantage/report' ])
			assert.deepEqual(run(auth, COMMENT(K1, 'gw'), { asked }).out, plain);
	/* revoked: the line gone, the file gone, another router's line left, a line for the same name and another key, the comment on a line that is not the add-on's */
	const gone = [ admin, null, LINE(K2, 'gw2') + '\n', LINE(K2, 'gw') + '\n', 'ssh-ed25519 ' + K1 + ' ' + COMMENT(K1, 'gw') + '\n', '# ' + LINE(K1, 'gw') + '\n', LINE(K1, 'gw').replace(',no-pty', '') + '\n' ];
	for (const auth of gone) nothing(run(auth, COMMENT(K1, 'gw'), { refused: true }), JSON.stringify(auth).slice(0, 60));
	/* a key line's command ran it and dropbear named no comment (a tab after it, or a dropbear that names none): the
	   report cannot tell whose line it was, so nothing, with the line there or gone */
	for (const auth of [ admin + LINE(K1, 'gw') + '\n', LINE(K1, 'gw') + '\t\n', admin ]) nothing(run(auth, null, { refused: true }), 'no comment named');
	/* under a key line's command, a comment that is no line of the add-on's: a line of the administrator's own with this command, an earlier build's line */
	for (const keyinfo of [ 'admin@laptop', '', 'vantage', 'xvantage-router@gw', 'vantage-router@', 'vantage-router@gw', COMMENT(K1, 'gw') + 'x' ])
		nothing(run(admin + LINE(K1, 'gw') + '\n' + OPTIONS + ' ssh-ed25519 ' + K2 + ' vantage-router@gw\n', keyinfo, { refused: true }), keyinfo);
	/* no key line's command (the administrator's shell, a login without a key): not the add-on's to judge */
	for (const keyinfo of [ null, 'admin@laptop', '' ]) assert.deepEqual(run(admin, keyinfo, { shell: true }).out, plain, String(keyinfo));
	/* named like the add-on's all the same, and no line of it there: refused */
	nothing(run(admin, COMMENT(K1, 'gw'), { shell: true, refused: true }), 'named, not held');
});

test('report: without ubus it prints nothing and fails', { skip: NO_UCODE }, () => {
	const dir = mkTmp('vantage-report-');
	const stub = path.join(dir, 'stub.json'), self = path.join(dir, 'report'), at = path.join(dir, 'run');
	/* its lock in the sandbox, so that it gets as far as ubus: the same copy reports with ubus there */
	fs.writeFileSync(self, fs.readFileSync(REPORT, 'utf8').replace(/^const DIR = .*$/m, () => 'const DIR = ' + JSON.stringify(at) + ';').replace('st.uid === 0', () => 'st.uid === ' + process.getuid()));
	const run = stubbed => { fs.writeFileSync(stub, JSON.stringify(stubbed)); return spawnSync(UCODE, ucodeArgs().concat([ '-D', 'STUBFILE=' + stub, self ]), { encoding: 'utf8' }); };
	assert.equal(run({ ubus: REPORT_UBUS }).status, 0, 'with ubus: a report');
	const r = run({ no_ubus: true });
	assert.equal(r.status, 1);
	assert.equal(r.stdout, '');
});

/* The lock used to be on the report's own file, which any account may open for reading (one that held a lock on it
   kept every router without a report) and which an upgrade replaces; and a report that could not open it ran unlocked */
test('report: one at a time, by a lock file only root can reach; a second run gives up without a report, and so does one that cannot have the lock', { skip: NO_UCODE }, async () => {
	const dir = mkTmp('vantage-report-'), stub = path.join(dir, 'stub.json');
	fs.writeFileSync(stub, JSON.stringify({ ubus: REPORT_UBUS }));
	/* a copy with its lock in `at`, root's there being this process's account (or uid) */
	const copy = (at, uid) => {
		const self = path.join(dir, 'report-' + path.basename(at));
		const src = fs.readFileSync(REPORT, 'utf8').replace(/^const DIR = .*$/m, () => 'const DIR = ' + JSON.stringify(at) + ';').replace('st.uid === 0', () => 'st.uid === ' + (uid ?? process.getuid()));
		assert.ok(src.includes(JSON.stringify(at)) && !src.includes('st.uid === 0'));
		fs.writeFileSync(self, src);
		return self;
	};
	const run = self => spawnSync(UCODE, ucodeArgs().concat([ '-D', 'STUBFILE=' + stub, self ]), { encoding: 'utf8' });
	const hold = async (file, mode, ms) => {
		const held = path.join(dir, 'held-' + path.basename(file));
		const holder = require('child_process').spawn(UCODE, [ '-e', 'import { open, writefile } from "fs"; let f = open(' + JSON.stringify(file) + ', ' + JSON.stringify(mode) + '); f.lock("x"); writefile(' + JSON.stringify(held) + ', "1"); sleep(' + ms + ');' ], { stdio: 'ignore' });
		for (let i = 0; i < 100 && !fs.existsSync(held); i++) await new Promise(resolve => setTimeout(resolve, 20));
		assert.ok(fs.existsSync(held), 'the lock is held');
		return holder;
	};
	const at = path.join(dir, 'run'), self = copy(at);
	assert.equal(run(self).status, 0, 'alone, it reports');
	/* all it wrote: its directory, root's alone, and the empty lock file in it */
	assert.deepEqual([ fs.statSync(at).mode & 0o777, fs.readdirSync(at), fs.statSync(path.join(at, 'lock')).mode & 0o777, fs.statSync(path.join(at, 'lock')).size ], [ 0o700, [ 'lock' ], 0o600, 0 ]);
	/* another holds the lock for two seconds */
	const holder = await hold(path.join(at, 'lock'), 'a', 2000);
	const second = run(self);
	assert.equal(second.status, 1);
	assert.equal(second.stdout === '', true, 'nothing printed');
	await new Promise(resolve => holder.once('exit', resolve));
	assert.equal(run(self).status, 0, 'and again once the first is done');
	/* a lock on the report's own file, which any account may read, keeps no router out */
	const other = await hold(self, 'r', 30000);
	const free = run(self);
	const gone = new Promise(resolve => other.once('exit', resolve));
	other.kill('SIGKILL');
	await gone;
	assert.equal(free.status, 0, 'its own file locked by another: it reports');
	/* without the lock, no report: the directory not as it makes it (open to others, a link, a file, another account's:
	   on an access point, not root's), or the lock file not to be opened (a directory under its name) */
	for (const [ what, make, uid ] of [
		[ 'open', d => { fs.mkdirSync(d); fs.chmodSync(d, 0o755); } ],
		[ 'link', d => { fs.mkdirSync(d + '-real', { mode: 0o700 }); fs.symlinkSync(d + '-real', d); } ],
		[ 'file', d => fs.writeFileSync(d, 'a file') ],
		[ 'other', d => fs.mkdirSync(d, { mode: 0o700 }), process.getuid() + 1 ],
		[ 'blocked', d => { fs.mkdirSync(path.join(d, 'lock'), { recursive: true }); fs.chmodSync(d, 0o700); } ]
	]) {
		const d = path.join(dir, 'run-' + what);
		make(d);
		const r = run(copy(d, uid));
		/* (this copy reads the machine's own interfaces: what it printed is not put into a failure's text) */
		assert.deepEqual([ r.status, r.stdout === '' ], [ 1, true ], what);
		if (what != 'blocked' && fs.lstatSync(d).isDirectory()) assert.deepEqual(fs.readdirSync(d), [], what + ': no file made in it');
		if (fs.existsSync(d + '-real')) assert.deepEqual(fs.readdirSync(d + '-real'), []);
	}
});

/* --------------------------------------------------------- collector */

const COLLECTOR = path.join(PKG, 'usr/libexec/vantage/collector');
const AP1 = { id: '00000000000000a1', name: 'ap-hall', key: K1, addr: '192.0.2.10', port: 22, mac: AP_MAC };
const AP2 = { id: '00000000000000a2', name: 'ap-den', key: K2, addr: '192.0.2.11', port: 2222, mac: '00:00:5e:00:53:a2' };
const apReport = (n, bytes, extra) => JSON.stringify(Object.assign({ v: 1, name: 'calls-itself-' + n, model: 'Example AP', uptime: 100, mac: MAC(99),
	ssids: [ { ifname: 'phy0-ap0', bssid: MAC(16), ssid: 'Home', freq: 5180, channel: 36 } ],
	stations: [ { mac: MAC(32), ifname: 'phy0-ap0', signal: -50, rx_rate: 866000, tx_rate: 650000, rx_bytes: bytes, tx_bytes: 2 * bytes, connected: 60 } ],
	ports: { lan2: { speed: 1000, rx_bytes: bytes, tx_bytes: bytes, hosts: 1 } }, wired: [ { mac: MAC(48), port: 'lan2' } ] }, extra || {})) + '\n';

/* the collector in a sandbox, under the uloop double's clock: a fake
   dbclient that logs how it was called and answers as hosts/<addr>/ says
   (out, err, code; no directory: connection refused; a file `hang`: never
   ends), a fake kill (o.deaf: no dbclient ends for a mere request), its
   own paired list, neighbour table and leases.
   Returns { results: one per step, log: dbclient's calls, sb } */
function runCollector(o, steps) {
	const dir = mkTmp('vantage-collector-');
	const p = rel => path.join(dir, rel);
	for (const d of [ 'etc/vantage', 'hosts', 'bin' ]) fs.mkdirSync(p(d), { recursive: true });
	if (o.run) o.run(p('run'));
	fs.writeFileSync(p('etc/vantage/aps.json'), JSON.stringify(o.aps ?? [ AP1 ]));
	fs.writeFileSync(p('etc/vantage/id_ed25519'), keyFile(9), { mode: 0o600 });
	fs.writeFileSync(p('arp'), o.arp ?? '');
	if (o.leasesAs === 'fifo') assert.equal(spawnSync('mkfifo', [ p('leases') ]).status, 0, 'mkfifo');
	else if (o.leasesAs === 'link') { fs.writeFileSync(p('leases.real'), o.leases ?? ''); fs.symlinkSync(p('leases.real'), p('leases')); }
	else fs.writeFileSync(p('leases'), o.leases ?? '');
	for (const [ addr, h ] of Object.entries(o.hosts || {})) {
		fs.mkdirSync(p('hosts/' + addr));
		for (const [ f, v ] of Object.entries(h)) fs.writeFileSync(p('hosts/' + addr + '/' + f), String(v));
	}
	fs.writeFileSync(p('bin/dbclient'), [ '#!/bin/sh', 'S="' + dir + '"', 'for a in "$@"; do case "$a" in root@*) addr=${a#root@};; esac; done',
		'{ echo "argv: $*"; echo "home: $HOME"; echo "known_hosts: $(cat "$HOME/.ssh/known_hosts")"; } >> "$S/dbclient.log"', 'd="$S/hosts/$addr"',
		'[ -d "$d" ] || { echo "dbclient: Connection to root@$addr exited: Connect failed: Connection refused" >&2; exit 1; }',
		'[ -f "$d/err" ] && cat "$d/err" >&2', '[ -f "$d/out" ] && cat "$d/out"', 'exit "$(cat "$d/code" 2>/dev/null || echo 0)"', '' ].join('\n'), { mode: 0o755 });
	fs.writeFileSync(p('bin/kill'), '#!/bin/sh\necho "$1" >> "' + dir + '/kill.log"\n' + (o.deaf ? '[ "$1" = -9 ] || exit 0\n' : '') + ': > "' + dir + '/killed.$2"\n', { mode: 0o755 });
	let src = fs.readFileSync(COLLECTOR, 'utf8');
	for (const [ name, rel ] of Object.entries({ KEY: 'etc/vantage/id_ed25519', APS: 'etc/vantage/aps.json', RUN: 'run', ARP: 'arp', LEASES: 'leases', DBCLIENT: 'bin/dbclient', KILL: 'bin/kill' })) {
		const re = new RegExp('^const ' + name + ' = .*$', 'm');
		assert.match(src, re, name);
		src = src.replace(re, () => 'const ' + name + ' = ' + JSON.stringify(p(rel)) + ';');
	}
	assert.ok(src.includes('run.uid !== 0'), 'the owner check');
	src = src.replace('run.uid !== 0', () => 'run.uid !== ' + process.getuid());
	/* the double's clock for the kernel's */
	assert.ok(src.includes('\treturn clock(true)?.[0] ?? 0;\n'), 'now()');
	src = src.replace('\treturn clock(true)?.[0] ?? 0;\n', '\treturn int(global.LOOP.now / 1000);\n');
	const script = p('collector.uc'), file = p('steps.json'), stub = p('stub.json');
	fs.writeFileSync(script, src);
	fs.writeFileSync(file, JSON.stringify(steps.map(s => s.write ? { write: [ p(s.write[0]), s.write[1] ] } : s.block ? { block: p(s.block) } : s)));
	fs.writeFileSync(stub, JSON.stringify({ ubus: { 'network.interface dump': o.dump ?? DUMP } }));
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-D', 'CASES=' + file, '-D', 'SANDBOX=' + dir, '-D', 'STUBFILE=' + stub,
		'-D', 'CALLSFILE=' + p('calls.log'), script ]), { encoding: 'utf8', timeout: 60000 });
	if (o.refused) return { status: r.status, p };
	assert.equal(r.status, 0, r.error ? 'the collector did not end: ' + r.error.message : r.stderr);
	const log = fs.existsSync(p('dbclient.log')) ? fs.readFileSync(p('dbclient.log'), 'utf8').trim().split('\n') : [];
	return { results: JSON.parse(r.stdout), log, calls: log.filter(l => l.startsWith('argv: ')), sb: { dir, p } };
}
const ASK = { report: true }, wait = s => ({ advance: s * 1000 });

/* Seen on a 24.10 device: every call that comes through rpcd carries ubus_rpc_session, and ucode's ubus
   answers "Invalid argument" (status 2) to a call with a field its method does not name. With args: {}
   the dashboard and the pairing page were refused, and no access point showed. The sandbox below calls
   the method directly, so it cannot see this: the form is held here */
test('collector: a browser\'s call through rpcd is answered: report names the session rpcd adds, and reads nothing of it', () => {
	const src = fs.readFileSync(COLLECTOR, 'utf8');
	assert.match(src, /\n\t\targs: \{ ubus_rpc_session: '' \}\n\t\}\n\}\)\)\n/);
	assert.equal([ ...src.matchAll(/\bargs:/g) ].length, 1, 'its one method');
	assert.doesNotMatch(src.replace(/^\s*\/\/.*$/gm, ''), /\breq\s*[.\[]/, 'the request is never read');
});

test('collector: nothing runs without a viewer; a viewer gets one fetch per access point every 10 s for 60 s', { skip: NO_UCODE }, () => {
	const idle = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ wait(120) ]);
	assert.deepEqual(idle.calls, [], 'no viewer, no login');
	const { results, calls, log, sb } = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK, wait(118), ASK ]);
	assert.deepEqual(results[0].aps.map(a => [ a.id, a.name, a.addr, a.state, a.error, a.age, a.report ]), [ [ AP1.id, 'ap-hall', '192.0.2.10', 'waiting', null, null, null ] ]);
	assert.equal(results[2].aps[0].state, 'ok');
	/* exactly how dbclient is called: the pinned host key, batch mode, no passwords, a home of its own */
	assert.equal(calls[0], 'argv: -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o PasswordAuthentication=no -i ' + sb.p('etc/vantage/id_ed25519') + ' -p 22 -I 15 root@192.0.2.10 /usr/libexec/vantage/report');
	assert.equal(log[1], 'home: ' + sb.p('run/' + AP1.id));
	assert.equal(log[2], 'known_hosts: 192.0.2.10 ssh-ed25519 ' + K1);
	/* a call at 0 s and one at 2 s keep it going until 62 s: fetches at 0, 10, ... 60,
	   then none until the call at 120 s starts the next one */
	assert.equal(calls.length, 8, calls.length + ' fetches: seven while looked at, one for the last call');
	/* after the pause the last report stands until the next fetch has ended */
	assert.equal(results[4].aps[0].state, 'ok');
	assert.ok(results[4].aps[0].age >= 58, 'age ' + results[4].aps[0].age);
});

test('collector: stagger large sites, share interface checks only within a tick and keep each AP on its schedule', { skip: NO_UCODE }, () => {
	const aps = Array.from({ length: 16 }, (_, i) => ({ id: (0xb0 + i).toString(16).padStart(16, '0'),
		name: 'ap' + i, key: key(60 + i), addr: '192.0.2.' + (20 + i), port: 22, mac: MAC(0x70 + i), net: 'lan' }));
	const hosts = Object.fromEntries(aps.map((a, i) => [ a.addr, { out: apReport(i, 1000) } ]));
	const stats = runCollector({ aps, hosts }, [ ASK, wait(1), ASK, wait(2), ASK, wait(2), ASK, wait(2), ASK, wait(52) ]);
	assert.deepEqual(stats.results.filter(Boolean).map(r => r.aps.filter(a => a.report).length), [ 0, 5, 10, 15, 16 ]);
	for (const a of aps)
		assert.equal(stats.calls.filter(l => l.includes('root@' + a.addr + ' ')).length, 6, a.name + ' read every 10 s');
	const dumps = r => fs.readFileSync(r.sb.p('calls.log'), 'utf8').trim().split('\n').map(l => JSON.parse(l));
	assert.deepEqual(dumps(stats), Array(24).fill('network.interface dump'));
	const faults = { ...hosts, [aps[0].addr]: { hang: '' } };
	delete faults[aps[5].addr];
	const degraded = runCollector({ aps, hosts: faults }, [ ASK, wait(59), ASK ]);
	for (const a of aps.slice(1).filter(a => a !== aps[5]))
		assert.equal(degraded.calls.filter(l => l.includes('root@' + a.addr + ' ')).length, 6, 'healthy peer ' + a.name);
	const current = degraded.results.at(-1).aps;
	assert.equal(current.filter(a => a.state === 'ok').length, 14);
	assert.equal(current[0].error, 'timeout');
	assert.equal(current[5].state, 'offline');
	const moved = runCollector({ aps: aps.slice(0, 2), hosts, dump: { __seq: [ { interface: [ LAN_IF ] }, { interface: [ LAN_MOVED ] } ] } },
		[ ASK, wait(12), ASK ]);
	assert.equal(moved.calls.length, 2, 'both addresses checked against the new network before the second round');
	assert.equal(dumps(moved).length, 2, 'no interface cache across ticks');
});

/* OpenWrt's uloop holds a timer until it is cancelled, fired or not (the double does too): an
   hour looked at, fetches that time out included, must not leave a timer per tick behind */
test('collector: an hour looked at leaves no timers behind', { skip: NO_UCODE }, () => {
	const TIMERS = { timers: true }, hour = [];
	for (let s = 0; s < 3600; s += 30) hour.push(ASK, wait(30));
	const fine = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), TIMERS, ...hour, TIMERS, wait(120), TIMERS ]);
	const held = fine.results.filter(r => typeof r === 'number');
	assert.ok(held[0] >= 1, 'the ticker, while looked at');
	assert.ok(held[1] <= held[0], 'after an hour: ' + held[1] + ' timers, ' + held[0] + ' at the start');
	assert.equal(held[2], 0, 'nobody looks: none');
	/* every fetch hangs and is ended by its timeout */
	const hung = runCollector({ hosts: { '192.0.2.10': { hang: '' } } }, [ ASK, wait(2), TIMERS, ...hour, TIMERS, wait(120), TIMERS ]);
	const kept = hung.results.filter(r => typeof r === 'number');
	assert.ok(kept[1] <= kept[0], 'after an hour of timeouts: ' + kept[1] + ' timers, ' + kept[0] + ' at the start');
	assert.equal(kept[2], 0, 'nobody looks: none');
});

test('collector: the report is checked, carries the pairing MAC, and rates come from two reports', { skip: NO_UCODE }, () => {
	const { results } = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } },
		[ ASK, wait(2), ASK, { write: [ 'hosts/192.0.2.10/out', apReport(1, 126000) ] }, wait(10), ASK ]);
	const first = results[2].aps[0].report, second = results[5].aps[0].report;
	assert.equal(first.mac, AP_MAC, 'the MAC of the pairing, not the one it reports');
	assert.equal(first.name, 'calls-itself-1');
	assert.deepEqual(first.ssids, [ { ifname: 'phy0-ap0', bssid: MAC(16), ssid: 'Home', freq: 5180, channel: 36, band: '5g' } ]);
	assert.deepEqual(first.stations, [ { mac: MAC(32), ifname: 'phy0-ap0', signal: -50, rxRate: 866000, txRate: 650000, rx: null, tx: null, connected: 60, rxPhy: null, txPhy: null } ]);
	assert.deepEqual(first.wired, [ { mac: MAC(48), port: 'lan2', speed: 1000, rx: null, tx: null } ]);
	/* 125000 bytes more in 10 s: 100 kbit/s from the station, twice that to it */
	assert.deepEqual([ second.stations[0].rx, second.stations[0].tx, second.wired[0].rx ], [ 100000, 200000, 100000 ]);
});

test('collector: why a fetch failed, and what the dashboard is told', { skip: NO_UCODE }, () => {
	const cases = [
		[ {}, 'offline', 'unreachable' ],
		[ { '192.0.2.10': { err: 'dbclient: Connection to root@192.0.2.10:22 exited:\n\nssh-ed25519 host key mismatch for 192.0.2.10 !', code: 1 } }, 'error', 'hostkey' ],
		[ { '192.0.2.10': { err: 'dbclient: Connection to root@192.0.2.10:22 exited: No auth methods could be used.', code: 1 } }, 'error', 'denied' ],
		[ { '192.0.2.10': { err: 'ash: /usr/libexec/vantage/report: not found', code: 127 } }, 'error', 'missing' ],
		[ { '192.0.2.10': { out: 'not json' } }, 'error', 'invalid' ],
		[ { '192.0.2.10': { out: JSON.stringify({ v: 2 }) } }, 'error', 'invalid' ],
		[ { '192.0.2.10': { out: 'x'.repeat(200000) } }, 'error', 'invalid' ],
		[ { '192.0.2.10': { hang: '' } }, 'offline', 'timeout' ]
	];
	for (const [ hosts, state, error ] of cases) {
		const { results, sb } = runCollector({ hosts }, [ ASK, wait(17), ASK ]);
		assert.deepEqual([ results[2].aps[0].state, results[2].aps[0].error, results[2].aps[0].report ], [ state, error, null ], error);
		if (error === 'timeout') assert.ok(fs.readdirSync(sb.dir).some(f => /^killed\.\d+$/.test(f)), 'the hung dbclient is killed after 15 s');
		/* what it printed is never left behind, and never more than the size limit allows */
		for (const f of [ 'out', 'err' ]) assert.equal(fs.existsSync(sb.p('run/' + AP1.id + '/' + f)), false, f + ' removed');
	}
});

test('collector: a dbclient that does not end when asked is ended, and its access point read again', { skip: NO_UCODE }, () => {
	const signals = o => {
		const { results, sb } = runCollector({ hosts: { '192.0.2.10': { hang: '' } }, ...o }, [ ASK, wait(20), ASK, wait(20), ASK ]);
		assert.equal(results.at(-1).aps[0].error, 'timeout');
		return read(sb, 'kill.log').trim().split('\n');
	};
	assert.deepEqual(signals({}), [ '-15', '-15' ], 'asked, which is enough, at the first fetch and the next');
	assert.deepEqual(signals({ deaf: true }), [ '-15', '-9', '-15', '-9' ], 'there is a next one');
});

test('collector: it keeps what dbclient trusts only in a directory of its own account alone', { skip: NO_UCODE }, () => {
	const hosts = { '192.0.2.10': { out: apReport(1, 1000) } };
	assert.equal(fs.statSync(runCollector({ hosts }, [ ASK ]).sb.p('run')).mode & 0o777, 0o700, 'made so');
	for (const [ what, run ] of [
		[ 'open to others', d => { fs.mkdirSync(d); fs.chmodSync(d, 0o755); } ],
		[ 'a link', d => { fs.mkdirSync(d + '.real', { mode: 0o700 }); fs.symlinkSync(d + '.real', d); } ],
		[ 'a file', d => fs.writeFileSync(d, '', { mode: 0o600 }) ]
	]) {
		const { status, p } = runCollector({ hosts, run, refused: true }, [ ASK, wait(2), ASK ]);
		assert.equal(status, 1, what);
		assert.equal(fs.existsSync(p('dbclient.log')), false, what + ': no login');
	}
});

test('collector: an access point that moved is found by its MAC, the pinned host key deciding', { skip: NO_UCODE }, () => {
	const arp = 'IP address HW type Flags HW address Mask Device\n192.0.2.78 0x1 0x2 ' + AP_MAC + ' * br-lan\n';
	const leases = '1700000000 ' + AP_MAC + ' 192.0.2.77 ap-hall *\n';
	/* gone from 192.0.2.10; another device answers at .77, its old lease, with another host key; it is at .78 */
	const { results, calls, log, sb } = runCollector({ arp, leases, hosts: {
		'192.0.2.77': { err: 'ssh-ed25519 host key mismatch for 192.0.2.77 !', code: 1 },
		'192.0.2.78': { out: apReport(1, 1000) }
	} }, [ ASK, wait(1), ASK, wait(1), ASK, wait(2), ASK, wait(10), ASK ]);
	assert.deepEqual(calls.slice(0, 3).map(c => /root@(\S+)/.exec(c)[1]), [ '192.0.2.10', '192.0.2.77', '192.0.2.78' ]);
	assert.equal(log.filter(l => l.startsWith('known_hosts: '))[2], 'known_hosts: 192.0.2.78 ssh-ed25519 ' + K1, 'the same pinned key at the new address');
	/* while it looks: the error where it was paired, never the other device's */
	assert.deepEqual([ results[2].aps[0].state, results[2].aps[0].error, results[2].aps[0].addr ], [ 'offline', 'unreachable', '192.0.2.10' ]);
	assert.deepEqual([ results[6].aps[0].state, results[6].aps[0].addr ], [ 'offline', '192.0.2.10' ], 'still looking');
	assert.deepEqual([ results[8].aps[0].state, results[8].aps[0].error, results[8].aps[0].addr ], [ 'ok', null, '192.0.2.78' ]);
	assert.equal(/root@(\S+)/.exec(calls[3])[1], '192.0.2.78', 'and from then on there');
	assert.deepEqual(JSON.parse(read(sb, 'etc/vantage/aps.json')), [ AP1 ], 'the paired list is not rewritten');
	/* nothing in the tables: it stays where it was paired */
	const lost = runCollector({ hosts: {} }, [ ASK, wait(25), ASK ]);
	assert.ok(lost.calls.every(c => c.includes('root@192.0.2.10 ')), 'no other address tried');
	/* four leases under its MAC that are not it, ahead of its own (a device of the network asked for them): each is
	   tried once, and then it is found */
	const crowd = [ 201, 202, 203, 204 ].map(n => '1 ' + AP_MAC + ' 192.0.2.' + n + ' x *\n').join('') + '1 ' + AP_MAC + ' 192.0.2.77 x *\n';
	const many = runCollector({ leases: crowd, hosts: { '192.0.2.77': { out: apReport(1, 1000) } } }, [ ASK, wait(30), ASK ]);
	assert.deepEqual([ ...new Set(many.calls.map(c => /root@(\S+)/.exec(c)[1])) ], [ '192.0.2.10', '192.0.2.201', '192.0.2.202', '192.0.2.203', '192.0.2.204', '192.0.2.77' ]);
	assert.deepEqual([ many.results[2].aps[0].state, many.results[2].aps[0].addr ], [ 'ok', '192.0.2.77' ]);
	/* at its new address it answers, and not with a report: the router's key refused there, the add-on gone there, something that is
	   no report. Only the holder of the pinned key gets that far, so it is there, and that is what the dashboard is told */
	const moved = '1 ' + AP_MAC + ' 192.0.2.77 x *\n';
	for (const [ answer, error ] of [ [ { err: 'dbclient: Connection to root@192.0.2.77:22 exited: No auth methods could be used.', code: 1 }, 'denied' ],
		[ { err: 'ash: /usr/libexec/vantage/report: not found', code: 127 }, 'missing' ], [ { out: 'not json' }, 'invalid' ] ]) {
		const at = runCollector({ leases: moved, hosts: { '192.0.2.77': answer } }, [ ASK, wait(15), ASK, wait(15), ASK ]);
		assert.deepEqual([ at.results[2].aps[0].state, at.results[2].aps[0].error, at.results[2].aps[0].addr ], [ 'error', error, '192.0.2.77' ], error);
		assert.ok(at.calls.slice(2).every(c => c.includes('root@192.0.2.77 ')), error + ': asked there from then on');
	}
});

test('collector: an access point is looked for on the network it was paired on only', { skip: NO_UCODE }, () => {
	const row = (ip, dev) => ip + ' 0x1 0x2 ' + AP_MAC + ' * ' + dev + '\n', head = 'IP address HW type Flags HW address Mask Device\n';
	const tried = r => [ ...new Set(r.calls.map(c => /root@(\S+)/.exec(c)[1])) ];
	const steps = [ ASK, wait(1), ASK, wait(30), ASK ];
	/* rows any device of the guest network or the WAN side can make: this router opens no connection to them */
	const elsewhere = head + row('198.51.100.9', 'br-guest') + row('203.0.113.5', 'eth1') + row('192.0.2.50', 'br-guest') + row('203.0.113.77', 'br-lan');
	const hosts = Object.fromEntries([ '198.51.100.9', '203.0.113.5', '192.0.2.50', '203.0.113.77', '198.51.100.20' ].map(a => [ a, { out: apReport(1, 1000) } ]));
	const none = runCollector({ arp: elsewhere, leases: '1 ' + AP_MAC + ' 198.51.100.20 x *\n', hosts }, steps);
	assert.deepEqual(tried(none), [ '192.0.2.10' ]);
	assert.deepEqual([ none.results[4].aps[0].state, none.results[4].aps[0].addr ], [ 'offline', '192.0.2.10' ]);
	/* four such rows ahead of the real one: it is found all the same */
	const planted = head + [ 1, 2, 3, 4 ].map(i => row('198.51.100.' + i, 'br-guest')).join('') + row('192.0.2.90', 'br-lan');
	const found = runCollector({ arp: planted, hosts: { '192.0.2.90': { out: apReport(1, 1000) } } }, steps);
	assert.deepEqual(tried(found), [ '192.0.2.10', '192.0.2.90' ]);
	assert.deepEqual([ found.results[4].aps[0].state, found.results[4].aps[0].addr ], [ 'ok', '192.0.2.90' ]);
	/* paired at an address of no network of this router (behind another router), or with that network down: no search */
	const far = Object.assign({}, AP1, { addr: '198.51.100.200' });
	assert.deepEqual(tried(runCollector({ aps: [ far ], arp: head + row('192.0.2.90', 'br-lan') + row('198.51.100.9', 'br-guest'), hosts }, steps)), [ '198.51.100.200' ]);
	assert.deepEqual(tried(runCollector({ arp: head + row('192.0.2.90', 'br-lan'), dump: { interface: [ Object.assign({}, LAN_IF, { up: false }), GUEST_IF ] }, hosts: { '192.0.2.90': { out: apReport(1, 1000) } } }, steps)), [ '192.0.2.10' ]);
	assert.deepEqual(tried(runCollector({ arp: head + row('192.0.2.90', 'br-lan'), dump: {}, hosts: { '192.0.2.90': { out: apReport(1, 1000) } } }, steps)), [ '192.0.2.10' ]);
	/* paired by an IPv6 address of the LAN: found at an IPv4 address there */
	const v6 = Object.assign({}, AP1, { addr: '2001:db8:1::10' });
	const six = runCollector({ aps: [ v6 ], arp: head + row('192.0.2.90', 'br-lan') + row('203.0.113.5', 'eth1'), hosts: { '192.0.2.90': { out: apReport(1, 1000) } } }, steps);
	assert.deepEqual(tried(six), [ '2001:db8:1::10', '192.0.2.90' ]);
});

test('collector: a pairing that names its network is found again after that network\'s subnet was changed, its old address not asked; looked for nowhere once the network is gone', { skip: NO_UCODE }, () => {
	const row = (ip, dev) => ip + ' 0x1 0x2 ' + AP_MAC + ' * ' + dev + '\n', head = 'IP address HW type Flags HW address Mask Device\n';
	const tried = r => [ ...new Set(r.calls.map(c => /root@(\S+)/.exec(c)[1])) ];
	const last = r => { const a = r.results[r.results.length - 1].aps[0]; return [ a.state, a.addr ]; };
	const steps = [ ASK, wait(1), ASK, wait(30), ASK ], report = { out: apReport(1, 1000) };
	const NAMED = Object.assign({}, AP1, { net: 'lan' });

	/* the LAN renumbered: the subnet it was paired in is no network of this router's any more, and it has a lease in the new one.
	   The address it was paired at is not asked: whoever holds it now is no device of that network (here it would answer, and is not reached) */
	const moved = { interface: [ WAN_IF, LAN_MOVED ] }, lease = '1700000000 ' + AP_MAC + ' 198.51.100.40 ap-hall *\n';
	const found = runCollector({ aps: [ NAMED ], dump: moved, leases: lease, hosts: { '198.51.100.40': report, '192.0.2.10': report } }, steps);
	assert.deepEqual(tried(found), [ '198.51.100.40' ]);
	assert.deepEqual(last(found), [ 'ok', '198.51.100.40' ]);
	assert.equal(found.log.filter(l => l.startsWith('known_hosts: '))[0], 'known_hosts: 198.51.100.40 ssh-ed25519 ' + K1, 'the same pinned key at the new address');
	assert.deepEqual(JSON.parse(read(found.sb, 'etc/vantage/aps.json')), [ NAMED ], 'the paired list is not rewritten');
	/* a pairing of an earlier version names none: its address is on no network now and nothing is searched, as before */
	const old = runCollector({ dump: moved, leases: lease, hosts: { '198.51.100.40': report } }, steps);
	assert.deepEqual([ tried(old), last(old) ], [ [ '192.0.2.10' ], [ 'offline', '192.0.2.10' ] ]);
	/* the pinned key decides in the new subnet too: another device holds its lease's address, it is at the one its neighbour row says */
	const other = runCollector({ aps: [ NAMED ], dump: moved, leases: lease, arp: head + row('198.51.100.41', 'br-lan'),
		hosts: { '198.51.100.40': { err: 'ssh-ed25519 host key mismatch for 198.51.100.40 !', code: 1 }, '198.51.100.41': report } }, steps);
	assert.deepEqual([ tried(other), last(other) ], [ [ '198.51.100.40', '198.51.100.41' ], [ 'ok', '198.51.100.41' ] ]);
	/* and nothing but the pinned key: every address its MAC has there answers with a report under another key. Not found, so
	   offline: no device was asked at the address it was paired at, and what the others showed is not its error */
	const none = runCollector({ aps: [ NAMED ], dump: moved, leases: lease, arp: head + row('198.51.100.41', 'br-lan'),
		hosts: Object.fromEntries([ '192.0.2.10', '198.51.100.40', '198.51.100.41' ].map(a => [ a, { out: apReport(1, 1000), err: 'ssh-ed25519 host key mismatch for ' + a + ' !', code: 1 } ])) }, steps);
	assert.deepEqual([ tried(none), last(none), none.results[4].aps[0].error, none.results[4].aps[0].report ], [ [ '198.51.100.40', '198.51.100.41' ], [ 'offline', '192.0.2.10' ], 'unreachable', null ]);

	/* one network: the named one. The subnet it was paired in is the guests' by now, and a guest made rows under its MAC there, in the
	   WAN's subnet and in the LAN's new one: none of them is followed, only what the LAN's own device heard inside the LAN's subnet */
	const swapped = { interface: [ WAN_IF, LAN_MOVED, { interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ] } ] };
	const planted = head + row('192.0.2.50', 'br-guest') + row('198.51.100.50', 'br-guest') + row('203.0.113.5', 'eth1') + row('192.0.2.51', 'br-lan');
	const everywhere = Object.fromEntries([ '192.0.2.50', '198.51.100.50', '203.0.113.5', '192.0.2.51', '192.0.2.70' ].map(a => [ a, report ]));
	const kept = runCollector({ aps: [ NAMED ], dump: swapped, arp: planted, leases: '1 ' + AP_MAC + ' 192.0.2.70 x *\n', hosts: everywhere }, steps);
	assert.deepEqual([ tried(kept), last(kept), kept.results[4].aps[0].error ], [ [], [ 'offline', '192.0.2.10' ], 'unreachable' ], 'no connection at all: its old address is a guest\'s now');
	/* (by its address alone, an earlier version's pairing is looked for among the guests there: as before) */
	assert.deepEqual(tried(runCollector({ dump: swapped, arp: planted, hosts: everywhere }, steps)).slice(0, 2), [ '192.0.2.10', '192.0.2.50' ]);

	/* the named network gone (renamed here, its subnet and device as they were), down, or netifd silent: asked where it was
	   paired, as a pairing that names none is, then looked for nowhere, and not on the network the address is on now in its
	   place. Offline, as an access point that cannot be found is */
	const there = { '192.0.2.90': report }, arp = head + row('192.0.2.90', 'br-lan');
	const renamed = { interface: [ WAN_IF, Object.assign({}, LAN_IF, { interface: 'home' }) ] };
	for (const [ what, dump ] of [ [ 'renamed', renamed ], [ 'removed', { interface: [ WAN_IF, GUEST_IF ] } ], [ 'down', { interface: [ Object.assign({}, LAN_IF, { up: false }), GUEST_IF ] } ],
		[ 'no device', { interface: [ Object.assign({}, LAN_IF, { l3_device: null }) ] } ], [ 'no dump', {} ] ]) {
		const gone = runCollector({ aps: [ NAMED ], dump, arp, hosts: there }, steps);
		assert.deepEqual([ tried(gone), last(gone), gone.results[4].aps[0].error ], [ [ '192.0.2.10' ], [ 'offline', '192.0.2.10' ], 'unreachable' ], what);
	}
	/* (an earlier version's pairing is found on the renamed network by its address: as before) */
	assert.deepEqual(last(runCollector({ dump: renamed, arp, hosts: there }, steps)), [ 'ok', '192.0.2.90' ]);
	/* a name that is only like the network's is not it */
	assert.deepEqual(tried(runCollector({ aps: [ Object.assign({}, AP1, { net: 'LAN' }) ], arp, hosts: there }, steps)), [ '192.0.2.10' ]);

	/* nothing changed on the network: with its name an access point is looked for exactly as without it, the same addresses in the
	   same order. Four made-up leases ahead of its own are each tried once, then it is found; rows of other networks are passed over */
	const crowd = [ 201, 202, 203, 204 ].map(n => '1 ' + AP_MAC + ' 192.0.2.' + n + ' x *\n').join('') + '1 ' + AP_MAC + ' 192.0.2.77 x *\n';
	const elsewhere = head + row('198.51.100.9', 'br-guest') + row('203.0.113.5', 'eth1') + row('192.0.2.50', 'br-guest') + row('203.0.113.77', 'br-lan');
	const runs = [ AP1, NAMED ].map(ap => runCollector({ aps: [ ap ], leases: crowd, arp: elsewhere,
		hosts: Object.assign({ '192.0.2.77': report }, Object.fromEntries([ '198.51.100.9', '203.0.113.5', '192.0.2.50', '203.0.113.77' ].map(a => [ a, report ]))) }, [ ASK, wait(30), ASK ]));
	assert.deepEqual(tried(runs[1]), [ '192.0.2.10', '192.0.2.201', '192.0.2.202', '192.0.2.203', '192.0.2.204', '192.0.2.77' ]);
	assert.deepEqual(...runs.map(r => r.calls.map(c => /root@(\S+)/.exec(c)[1])), 'call for call');
	assert.deepEqual(last(runs[1]), [ 'ok', '192.0.2.77' ]);
	/* and the same in the new subnet after a renumbering: each made-up address once, one fetch at a time */
	const crowd2 = [ 201, 202, 203, 204, 205 ].map(n => '1 ' + AP_MAC + ' 198.51.100.' + n + ' x *\n').join('') + lease;
	const late = runCollector({ aps: [ NAMED ], dump: moved, leases: crowd2, hosts: { '198.51.100.40': report } }, [ ASK, wait(30), ASK ]);
	assert.deepEqual(late.calls.slice(0, 6).map(c => /root@(\S+)/.exec(c)[1]), [ '198.51.100.201', '198.51.100.202', '198.51.100.203', '198.51.100.204', '198.51.100.205', '198.51.100.40' ]);
	assert.deepEqual(last(late), [ 'ok', '198.51.100.40' ]);
});

/* Where an access point answered after a move is kept in memory, and used to be asked from then on whatever became of
   that address: the named network was looked at only while the kept address was still the pairing's own */
test('collector: the address it last answered at is asked only while it is on the network its pairing names: a second renumbering, a subnet with a new owner', { skip: NO_UCODE }, () => {
	const tried = r => r.calls.map(c => /root@(\S+)/.exec(c)[1]);
	const report = { out: apReport(1, 1000) }, NAMED = Object.assign({}, AP1, { net: 'lan' });
	const lan = (address, mask) => Object.assign({}, LAN_IF, { 'ipv4-address': [ { address, mask } ] });
	/* the first move: the LAN is 198.51.100.0/24 now, and it has a lease there */
	const first = { interface: [ WAN_IF, lan('198.51.100.1', 24) ] };
	/* the second: the LAN keeps the upper half of that subnet and the guests get the lower, where it last answered */
	const second = { interface: [ WAN_IF, lan('198.51.100.129', 25), { interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '198.51.100.1', mask: 25 } ] } ] };
	const lease = a => '1700000000 ' + AP_MAC + ' ' + a + ' ap-hall *\n';
	/* a device answers at each of them, whoever it is */
	const hosts = { '192.0.2.10': report, '198.51.100.40': report, '198.51.100.140': report };
	const start = [ ASK, wait(1), ASK, wait(21), ASK ];
	const before = runCollector({ aps: [ NAMED ], dump: first, leases: lease('198.51.100.40'), hosts }, start);
	assert.deepEqual([ ...new Set(tried(before)) ], [ '198.51.100.40' ], 'found after the first move, and asked there');
	/* netifd is asked once before each connection: after as many answers as there were connections, the second move */
	const n = before.calls.length, moves = { __seq: Array(n).fill(first).concat([ second ]) };
	assert.ok(n >= 2, 'asked again at the address it moved to');
	const again = runCollector({ aps: [ NAMED ], dump: moves, leases: lease('198.51.100.40'), hosts }, start.concat([ { write: [ 'leases', lease('198.51.100.140') ] }, wait(30), ASK ]));
	assert.deepEqual(tried(again).slice(0, n), tried(before));
	assert.ok(tried(again).length > n, 'fetched after the second move');
	assert.deepEqual([ ...new Set(tried(again).slice(n)) ], [ '198.51.100.140' ], 'the guests\' address is not asked: it is looked for on the LAN as it is now');
	const a = again.results[again.results.length - 1].aps[0];
	assert.deepEqual([ a.state, a.addr, a.error ], [ 'ok', '198.51.100.140', null ]);
	/* nowhere on the LAN now: nobody is asked, and it is not found */
	const lost = runCollector({ aps: [ NAMED ], dump: moves, leases: lease('198.51.100.40'), hosts }, start.concat([ wait(30), ASK ]));
	assert.deepEqual([ tried(lost).slice(n), lost.results[lost.results.length - 1].aps[0].error ], [ [], 'unreachable' ]);
	/* still on the named network after a move: asked there, as before */
	const kept = runCollector({ aps: [ NAMED ], dump: first, leases: lease('198.51.100.40'), hosts }, start.concat([ wait(30), ASK ]));
	assert.deepEqual([ ...new Set(tried(kept)) ], [ '198.51.100.40' ]);
	assert.ok(kept.calls.length > n);

	/* An address its MAC was found at waits for the next fetch, and the network can change in between. Gone from where it
	   was paired (192.0.2.10 refuses), its lease in that subnet is queued; before the fetch the LAN is renumbered and that
	   subnet is the guests': the queued address is not asked, it is looked for on the LAN as it is now, and found there.
	   netifd is asked before the first connection, for the search after it failed, and before the next connection */
	const home = { interface: [ WAN_IF, LAN_IF ] };
	const away = { interface: [ WAN_IF, lan('198.51.100.1', 24), { interface: 'guest', up: true, l3_device: 'br-guest', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ] } ] };
	const both = lease('192.0.2.77') + lease('198.51.100.40');
	const queued = runCollector({ aps: [ NAMED ], dump: { __seq: [ home, home, away ] }, leases: both, hosts: { '192.0.2.77': report, '198.51.100.40': report } }, [ ASK, wait(1), ASK, wait(12), ASK ]);
	assert.deepEqual([ ...new Set(tried(queued)) ], [ '192.0.2.10', '198.51.100.40' ], 'the queued address, a guest\'s by now, is not asked');
	const q = queued.results[queued.results.length - 1].aps[0];
	assert.deepEqual([ q.state, q.addr ], [ 'ok', '198.51.100.40' ]);
	/* (the network as it was: the queued address is asked, as before) */
	assert.deepEqual([ ...new Set(tried(runCollector({ aps: [ NAMED ], dump: home, leases: both, hosts: { '192.0.2.77': report } }, [ ASK, wait(1), ASK, wait(12), ASK ]))) ], [ '192.0.2.10', '192.0.2.77' ]);
	/* and with nowhere else to look, nobody is asked */
	const nowhere = runCollector({ aps: [ NAMED ], dump: { __seq: [ home, home, away ] }, leases: lease('192.0.2.77'), hosts: { '192.0.2.77': report } }, [ ASK, wait(1), ASK, wait(12), ASK ]);
	assert.deepEqual([ [ ...new Set(tried(nowhere)) ], nowhere.results[nowhere.results.length - 1].aps[0].error ], [ [ '192.0.2.10' ], 'unreachable' ]);
});

test('collector: after a pause, an access point that had already failed is not shown as fine', { skip: NO_UCODE }, () => {
	const down = [ { write: [ 'hosts/192.0.2.10/out', '' ] }, { write: [ 'hosts/192.0.2.10/code', '1' ] }, { write: [ 'hosts/192.0.2.10/err', '\n' + DBC + 'Connect failed: No route to host\n' ] } ];
	/* fine, then gone while someone still looks; nobody looks for two minutes; the first reply after that */
	const { results } = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK, ...down, wait(20), ASK, wait(120), ASK ]);
	assert.equal(results[2].aps[0].state, 'ok');
	assert.deepEqual([ results[7].aps[0].state, results[7].aps[0].error ], [ 'ok', 'unreachable' ], 'a report under a minute old still stands');
	/* neither fine nor known to be failing still: it waits for the fetch that reply started */
	assert.deepEqual([ results[9].aps[0].state, results[9].aps[0].error, results[9].aps[0].report ], [ 'waiting', null, null ]);
	/* fine when the pause began: its last report stands until the first fetch after it has ended, as before */
	const fine = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK, wait(180), ASK ]);
	assert.equal(fine.results[4].aps[0].state, 'ok');
	/* ... or has failed to start (its known_hosts cannot be written): the old report does not stand on for as long as someone looks */
	const stuck = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } },
		[ ASK, wait(2), ASK, wait(180), { block: 'run/' + AP1.id + '/.ssh/known_hosts' }, ASK, wait(2), ASK, wait(30), ASK ]);
	/* from the very reply that tried to start it */
	for (const i of [ 5, 7, 9 ]) assert.deepEqual([ stuck.results[i].aps[0].state, stuck.results[i].aps[0].error, stuck.results[i].aps[0].report ], [ 'offline', 'unreachable', null ], 'reply ' + i);
});

test('collector: nothing is left of an access point that was removed', { skip: NO_UCODE }, () => {
	const home = sb => sb.p('run/' + AP1.id), gone = { write: [ 'etc/vantage/aps.json', '[]' ] };
	const a = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK ]);
	assert.ok(fs.existsSync(home(a.sb) + '/.ssh/known_hosts'), 'while it is paired: its known_hosts');
	const b = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK, gone, ASK ]);
	assert.deepEqual([ b.results[4].aps, fs.existsSync(home(b.sb)) ], [ [], false ]);
	/* removed while a fetch for it hangs: cleared once that fetch has been ended */
	const c = runCollector({ hosts: { '192.0.2.10': { hang: '' } } }, [ ASK, wait(1), gone, ASK, wait(20), ASK ]);
	assert.equal(fs.existsSync(home(c.sb)), false);
	/* removed and paired again while it hangs: the new pairing's files stay */
	const d = runCollector({ hosts: { '192.0.2.10': { hang: '' } } }, [ ASK, wait(1), gone, ASK, { write: [ 'etc/vantage/aps.json', JSON.stringify([ AP1 ]) ] }, ASK, wait(1), ASK, wait(16), ASK ]);
	assert.equal(d.results[d.results.length - 1].aps.length, 1);
	assert.ok(fs.existsSync(home(d.sb) + '/.ssh/known_hosts'), 'after the old fetch was ended: the new pairing\'s known_hosts is there');
});

test('collector: a device at the old address that never shows the pinned key does not end the search', { skip: NO_UCODE }, () => {
	const arp = 'IP address HW type Flags HW address Mask Device\n192.0.2.77 0x1 0x2 ' + AP_MAC + ' * br-lan\n';
	const there = { '192.0.2.77': { out: apReport(1, 1000) } };
	/* what real dbclient writes for a version line of the other end's choosing, and for a disconnect sent before any key (it ends with 0) */
	for (const [ err, code ] of [ [ "Incompatible remote version 'SSH-1.5-Permission denied'", 1 ], [ "Incompatible remote version 'SSH-1.5-ash: /usr/libexec/vantage/report: not found'", 1 ], [ 'Disconnect received', 0 ] ]) {
		const { results, calls } = runCollector({ arp, hosts: Object.assign({ '192.0.2.10': { err: '\n' + DBC + err + '\n', code } }, there) }, [ ASK, wait(1), ASK, wait(3), ASK ]);
		assert.deepEqual([ results[2].aps[0].state, results[2].aps[0].error ], [ 'offline', 'unreachable' ], err);
		assert.deepEqual(calls.slice(0, 2).map(c => /root@(\S+)/.exec(c)[1]), [ '192.0.2.10', '192.0.2.77' ], err);
		assert.deepEqual([ results[4].aps[0].state, results[4].aps[0].addr ], [ 'ok', '192.0.2.77' ], err);
	}
	/* the access point itself, key shown, refusing this router: that is its answer, and it is looked for nowhere else */
	const refused = runCollector({ arp, hosts: Object.assign({ '192.0.2.10': { err: '\n' + DBC + 'No auth methods could be used.\n', code: 1 } }, there) }, [ ASK, wait(25), ASK ]);
	assert.deepEqual([ refused.results[2].aps[0].state, refused.results[2].aps[0].error ], [ 'error', 'denied' ]);
	assert.ok(refused.calls.every(c => c.includes('root@192.0.2.10 ')));
});

test('collector: the leases are read only as a plain file; a FIFO under their name does not hold the daemon', { skip: NO_UCODE }, () => {
	const leases = '1700000000 ' + AP_MAC + ' 192.0.2.78 ap-hall *\n', there = { '192.0.2.78': { out: apReport(1, 1000) } };
	const steps = [ ASK, wait(1), ASK, wait(12), ASK ];
	assert.equal(runCollector({ leases, hosts: there }, steps).results[4].aps[0].addr, '192.0.2.78', 'a plain file: found by its lease');
	for (const leasesAs of [ 'fifo', 'link' ]) {
		/* with the name opened as it comes, the FIFO never returns from open(): this run would end in the harness's timeout */
		const { results, calls } = runCollector({ leases, leasesAs, hosts: there }, steps);
		assert.deepEqual([ results[4].aps[0].state, results[4].aps[0].addr ], [ 'offline', '192.0.2.10' ], leasesAs);
		assert.ok(calls.length >= 2 && calls.every(c => c.includes('root@192.0.2.10 ')), leasesAs + ': no address from it');
	}
});

test('collector: a report is counted before it is parsed', { skip: NO_UCODE }, () => {
	/* 128 KiB of empty objects took 66 MB to parse, for a report normalize() then empties */
	const head = '{"v":1,"name":"x","ssids":[', objects = n => head + Array(n).fill('{}').join(',') + ']}';
	const hostile = objects(Math.floor((131072 - head.length - 2 + 1) / 3));
	assert.ok(hostile.length <= 131072 && hostile.length > 131000 && JSON.parse(hostile).v === 1, 'within the size limit, and JSON');
	for (const out of [ hostile, objects(2048), '{"v":1,"x":[' + Array(8194).fill('0').join(',') + ']}' ]) {
		const { results } = runCollector({ hosts: { '192.0.2.10': { out } } }, [ ASK, wait(2), ASK ]);
		assert.deepEqual([ results[2].aps[0].state, results[2].aps[0].error, results[2].aps[0].report ], [ 'error', 'invalid', null ], out.length + ' bytes');
	}
	/* the fullest report an access point can make, every free text of it nothing but braces or commas, still passes */
	const full = fill => JSON.stringify({ v: 1, name: fill.repeat(63), model: fill.repeat(64), uptime: 1, mac: MAC(99),
		ssids: Array.from({ length: 16 }, (_, i) => ({ ifname: 'w' + i, bssid: MAC(i), ssid: fill.repeat(32), freq: 5180, channel: 36 })),
		stations: Array.from({ length: 256 }, (_, i) => ({ mac: '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), ifname: 'w' + (i % 16),
			signal: -50, rx_rate: 866000, tx_rate: 650000, rx_bytes: 1, tx_bytes: 2, connected: 60 })),
		ports: Object.fromEntries(Array.from({ length: 32 }, (_, i) => [ 'lan' + i, { speed: 1000, rx_bytes: 1, tx_bytes: 1, hosts: 4 } ])),
		wired: Array.from({ length: 128 }, (_, i) => ({ mac: '02:00:5e:01:00:' + i.toString(16).padStart(2, '0'), port: 'lan' + (i % 32) })) });
	for (const fill of [ '{', '[', ',' ]) {
		const { results } = runCollector({ hosts: { '192.0.2.10': { out: full(fill) } } }, [ ASK, wait(2), ASK ]);
		const r = results[2].aps[0].report;
		assert.deepEqual([ results[2].aps[0].state, r.ssids.length, r.stations.length, r.wired.length, r.ssids[0].ssid ], [ 'ok', 16, 256, 128, fill.repeat(32) ], 'full of ' + fill);
	}
	/* the two counts, to the byte */
	const P = t => [ 'parseable', t ];
	assert.deepEqual(runModule([ P('{}'), P('['.repeat(2048)), P('['.repeat(2049)), P('{'.repeat(2049)), P('{'.repeat(1024) + 'x' + '['.repeat(1025)), P(','.repeat(8192)), P(','.repeat(8193)),
		P('{}\u0000' + '{'.repeat(3000)), P(null), P(7) ]), [ true, true, false, false, false, true, false, false, false, false ]);
});

test('collector: the paired list is read again when it changes, even within a second; 1024 stations in a reply', { skip: NO_UCODE }, () => {
	const many = n => JSON.stringify({ v: 1, name: 'x', ssids: [ { ifname: 'w0', freq: 2437 } ],
		stations: Array.from({ length: 256 }, (_, i) => ({ mac: '02:00:5e:' + n.toString(16).padStart(2, '0') + ':' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), ifname: 'w0' })) });
	const aps = Array.from({ length: 5 }, (_, i) => ({ id: (0xb0 + i).toString(16).padStart(16, '0'), name: 'ap' + i, key: key(60 + i), addr: '192.0.2.' + (20 + i), port: 22, mac: MAC(0x70 + i) }));
	const hosts = Object.fromEntries(aps.map((a, i) => [ a.addr, { out: many(i) } ]));
	const { results } = runCollector({ aps, hosts }, [ ASK, wait(2), ASK, { write: [ 'etc/vantage/aps.json', JSON.stringify(aps.slice(1)) ] }, ASK,
		{ write: [ 'etc/vantage/aps.json', JSON.stringify(aps.slice(1).concat([ AP2 ])) ] }, ASK ]);
	assert.deepEqual(results[2].aps.map(a => a.report.stations.length), [ 256, 256, 256, 256, 0 ], '1024 in all, the first access points first');
	assert.equal(results[2].aps[4].report.incomplete, true, 'the collector cut this list');
	assert.equal(results[4].aps[3].report.stations.length, 256, 'the same report is intact when the budget frees up');
	assert.deepEqual(results[4].aps.map(a => a.name), [ 'ap1', 'ap2', 'ap3', 'ap4' ], 'removed at once');
	assert.deepEqual(results[6].aps.map(a => a.name), [ 'ap1', 'ap2', 'ap3', 'ap4', 'ap-den' ], 'and added, in the same second');
	assert.equal(results[6].aps[4].state, 'waiting');
});

/* ------------------------------------------- switch counters (#156) */

/* On a DSA switch the kernel counts what passes the CPU only; the switch chip's own counters come from the dashboard's
   plugin luci.vantage.ports, which the report asks (it runs nothing itself), and travel beside the kernel's under names of
   their own: a router of an earlier version reads the kernel's as before, and the collector never takes a rate across the two */
const HW_ARP = [ [ '192.0.2.1', '0x1', '0x2', MAC(64), '*', 'br-lan' ] ];

test('report: a port\'s switch counters beside the kernel\'s, where the plugin has them; only asked when there are ports', { skip: NO_UCODE }, () => {
	const ubus = Object.assign({}, REPORT_UBUS, { 'luci.vantage.ports counters': { v: 1, state: 'ok', took: 9, more: false, ports: {
		lan2: { rx_bytes: 74382564128, tx_bytes: 131657591122 }, lan3: { error: 'unknown' }, lan1: { rx_bytes: 1, tx_bytes: 2 } } } });
	const { out, calls } = reportRun({ ubus, arp: HW_ARP });
	assert.deepEqual(out.ports, {
		lan2: { speed: 100, rx_bytes: 300, tx_bytes: 400, hosts: 1, hw_rx_bytes: 74382564128, hw_tx_bytes: 131657591122 },
		lan3: { speed: null, rx_bytes: 500, tx_bytes: 600, hosts: 2 }
	}, 'lan1 is the uplink: not in the report, whatever the plugin says of it');
	assert.equal(calls.filter(c => c === 'luci.vantage.ports counters').length, 1, 'asked once');
	/* half a pair, a negative, a text, a number past 64 bits, a list: neither field */
	for (const bad of [ { rx_bytes: 5 }, { rx_bytes: -1, tx_bytes: 2 }, { rx_bytes: '5', tx_bytes: 6 }, { rx_bytes: 5, tx_bytes: 1e30 }, [ 5, 6 ], 'x', null ]) {
		const u = Object.assign({}, REPORT_UBUS, { 'luci.vantage.ports counters': { v: 1, state: 'ok', ports: { lan2: bad } } });
		assert.deepEqual(reportRun({ ubus: u, arp: HW_ARP }).out.ports.lan2, { speed: 100, rx_bytes: 300, tx_bytes: 400, hosts: 1 }, JSON.stringify(bad));
	}
	/* no such object (a dashboard before it), an answer of nothing to get, or another read running (busy): the report as before */
	for (const reply of [ null, { v: 1, state: 'none', ports: {} }, { v: 1, state: 'no-ethtool', ports: {} }, { v: 1, state: 'busy', took: 0, more: false, ports: {} }, 'x' ]) {
		const u = Object.assign({}, REPORT_UBUS, { 'luci.vantage.ports counters': reply });
		assert.deepEqual(reportRun({ ubus: u, arp: HW_ARP }).out, reportRun({ ubus: REPORT_UBUS, arp: HW_ARP }).out, JSON.stringify(reply));
	}
	/* no uplink found, so no ports: nothing to ask about */
	assert.ok(!reportRun({ ubus, arp: [] }).calls.includes('luci.vantage.ports counters'));
});

test('vantage.aps normalize: switch counters both or neither; a report from before them keeps its shape', { skip: NO_UCODE }, () => {
	const port = extra => ({ v: 1, ports: { lan2: Object.assign({ speed: 1000, rx_bytes: 1, tx_bytes: 2, hosts: 1 }, extra) } });
	const cases = [ {}, { hw_rx_bytes: 10, hw_tx_bytes: 20 }, { hw_rx_bytes: 10 }, { hw_rx_bytes: -1, hw_tx_bytes: 20 }, { hw_rx_bytes: 'x', hw_tx_bytes: 20 },
		{ hw_rx_bytes: 10, hw_tx_bytes: 1.5 }, { hw_rx_bytes: 10, hw_tx_bytes: 9007199254740991 } ];
	const r = runModule(cases.map(c => [ 'normalize', port(c) ]));
	const base = { speed: 1000, rx_bytes: 1, tx_bytes: 2, hosts: 1 };
	assert.deepEqual(r.map(x => x.ports.lan2), [ base, Object.assign({ hw_rx_bytes: 10, hw_tx_bytes: 20 }, base), base, base, base, base,
		Object.assign({ hw_rx_bytes: 10, hw_tx_bytes: 9007199254740991 }, base) ]);
	assert.deepEqual(Object.keys(r[0].ports.lan2), [ 'speed', 'rx_bytes', 'tx_bytes', 'hosts' ], 'an old-shape report: the old shape');
});

test('vantage.aps view: a port\'s rate from the switch\'s counters in both reports, the kernel\'s in neither, none across the two', { skip: NO_UCODE }, () => {
	const rep = (lan2, lan3) => ({ name: 'ap', model: '', uptime: 1, mac: null, ssids: [], stations: [],
		ports: { lan2: Object.assign({ speed: 1000, hosts: 1 }, lan2), lan3: Object.assign({ speed: 1000, hosts: 2 }, lan3) },
		wired: [ { mac: MAC(48), port: 'lan2' }, { mac: MAC(49), port: 'lan3' }, { mac: MAC(50), port: 'lan3' } ] });
	const k = (rx, tx) => ({ rx_bytes: rx, tx_bytes: tx }), h = (rx, tx, hrx, htx) => ({ rx_bytes: rx, tx_bytes: tx, hw_rx_bytes: hrx, hw_tx_bytes: htx });
	const rates = v => v.wired.map(w => [ w.port, w.rx, w.tx ]);
	const [ hw, kernel, lost, gained, first ] = runModule([
		/* both reports carry the chip's: its rate, not the kernel's (10 s apart) */
		[ 'view', rep(h(110, 120, 25000, 50000), h(0, 0, 0, 0)), rep(h(100, 100, 0, 0), h(0, 0, 0, 0)), 10 ],
		/* neither does (an access point without them, or before them): the kernel's, as before */
		[ 'view', rep(k(1100, 2100), k(0, 0)), rep(k(100, 100), k(0, 0)), 10 ],
		/* the chip's in the earlier one only, or in the later one only: no rate for that step */
		[ 'view', rep(k(110, 120), k(0, 0)), rep(h(100, 100, 0, 0), k(0, 0)), 10 ],
		[ 'view', rep(h(110, 120, 25000, 50000), k(0, 0)), rep(k(100, 100), k(0, 0)), 10 ],
		[ 'view', rep(h(110, 120, 25000, 50000), k(0, 0)), null, 0 ]
	]);
	assert.deepEqual(rates(hw), [ [ 'lan2', 20000, 40000 ], [ 'lan3', null, null ], [ 'lan3', null, null ] ], 'a shared port has no rate of its host\'s, as before');
	assert.deepEqual(rates(kernel)[0], [ 'lan2', 800, 1600 ]);
	assert.deepEqual(rates(lost)[0], [ 'lan2', null, null ]);
	assert.deepEqual(rates(gained)[0], [ 'lan2', null, null ]);
	assert.deepEqual(rates(first)[0], [ 'lan2', null, null ]);
});

test('collector: an access point that starts sending the switch\'s counters gives no rate for that step, then theirs', { skip: NO_UCODE }, () => {
	/* the access point is upgraded between two fetches: an old-shape report, then two of the new one */
	const hwReport = (bytes, hw) => apReport(1, bytes, { ports: { lan2: { speed: 1000, rx_bytes: bytes, tx_bytes: bytes, hosts: 1, hw_rx_bytes: hw, hw_tx_bytes: 2 * hw } } });
	const { results } = runCollector({ hosts: { '192.0.2.10': { out: apReport(1, 1000) } } }, [ ASK, wait(2), ASK,
		{ write: [ 'hosts/192.0.2.10/out', hwReport(2000, 5e9) ] }, wait(10), ASK,
		{ write: [ 'hosts/192.0.2.10/out', hwReport(3000, 5e9 + 1250000) ] }, wait(10), ASK ]);
	const at = i => results[i].aps[0].report.wired[0];
	assert.deepEqual([ at(2).rx, at(5).rx, at(5).tx ], [ null, null, null ], 'the kernel\'s, then the chip\'s: no rate across them');
	/* 1250000 bytes more in 10 s on the chip's counters: 1 Mbit/s, not the kernel's 800 bit/s */
	assert.deepEqual([ at(8).rx, at(8).tx ], [ 1000000, 2000000 ]);
});

/* The collector reads a report up to 256 KiB: twice what the fullest takes now (#156 review), so that a field an access
   point adds later is not refused; the shell's file limit lets dbclient write just over that, never far more */
test('collector: a report over 128 KiB is read, a field an access point may add later in it; one over 256 KiB is refused', { skip: NO_UCODE }, () => {
	for (const [ size, state, error ] of [ [ 200000, 'ok', null ], [ 261500, 'ok', null ], [ 300000, 'error', 'invalid' ] ]) {
		const out = apReport(1, 1000, { later: 'x'.repeat(size) });
		const { results, sb } = runCollector({ hosts: { '192.0.2.10': { out } } }, [ ASK, wait(2), ASK ]);
		const a = results[2].aps[0];
		assert.deepEqual([ a.state, a.error ], [ state, error ], out.length + ' bytes');
		if (state === 'ok') assert.deepEqual([ a.report.name, a.report.wired.length ], [ 'calls-itself-1', 1 ], 'the rest of it, as ever');
		/* what dbclient wrote is gone, and was never more than the file limit */
		assert.ok(!fs.existsSync(sb.p('run/' + AP1.id + '/out')));
	}
});

test('report: large sites fit the AP wire budget with native ucode spacing and keep every link', { skip: NO_UCODE }, () => {
	const bytes = Number.MAX_SAFE_INTEGER;
	const radio = { rate: 100000000, bytes, mhz: 160, mcs: 11, nss: 16, vht: true, short_gi: true,
		packets: 4294967295, retries: 4294967295, failed: 4294967295 };
	const mac = i => '02:00:5e:10:' + [ i >> 8, i & 255 ].map(v => v.toString(16).padStart(2, '0')).join(':');
	const devices = Array.from({ length: 16 }, (_, i) => 'radio' + String(i).padStart(10, '0'));
	const ports = Array.from({ length: 32 }, (_, i) => 'port' + String(i).padStart(11, '0'));
	const devs = Object.fromEntries(ports.map((p, i) => [ p, { address: mac(500 + i), speed: '1000000',
		'statistics/rx_bytes': String(bytes), 'statistics/tx_bytes': String(bytes) } ]));
	for (let i = 0; i < 32; i++) devs['own' + i] = mac(600 + i);
	const hosts = Array.from({ length: 128 }, (_, i) => ({ mac: mac(300 + i), port: ports[i % 32] }));
	const ubus = { ...REPORT_UBUS, 'system board': { model: ','.repeat(64) }, 'system info': { uptime: 2147483647 },
		'iwinfo devices': { devices }, 'luci.vantage wired': { truncated: true, hosts: [ { mac: MAC(64), port: 'lan1' }, ...hosts ] },
		'luci.vantage.ports counters': { ports: Object.fromEntries(ports.map(p => [ p, { rx_bytes: bytes, tx_bytes: bytes } ])) } };
	for (const [ i, dev ] of devices.entries()) {
		ubus['iwinfo info ' + dev] = { mode: 'Master', bssid: mac(800 + i), ssid: ','.repeat(32), frequency: 5180, channel: 36, htmode: 'VHT80+80', txpower: 23 };
		ubus['iwinfo assoclist ' + dev] = { results: Array.from({ length: i === 15 ? 17 : 16 }, (_, j) =>
			({ mac: mac(16 * i + j), signal: -120, connected_time: 2147483647, rx: radio, tx: radio })) };
	}
	const read = data => reportRun({ ubus: data, devs, arp: HW_ARP, hostname: ','.repeat(63) });
	for (const n of [ 104, 105 ]) {
		const partial = { ...ubus, 'iwinfo devices': { devices: devices.concat('extra') },
			'iwinfo info extra': { mode: 'Master', ssid: 'Extra', bssid: mac(900) } };
		for (const [ i, dev ] of devices.entries()) {
			const key = 'iwinfo assoclist ' + dev;
			partial[key] = { results: ubus[key].results.slice(0, Math.max(0, n - i * 16)) };
		}
		const { stdout, out } = read(partial);
		assert.deepEqual([ out.stations.length, out.incomplete, out.wired_incomplete ], [ n, true, true ]);
		assert.ok(stdout.match(/,/g).length <= 4096, n + ' stations fit the 1.1 comma limit');
		assert.ok(Buffer.byteLength(stdout) <= 131072);
		assert.equal(out.stations[0].rx_phy.ht, n === 104 ? false : undefined);
		assert.equal(out.stations[0].tx_phy.sgi, true);
	}
	const { stdout, out } = read(ubus);
	assert.deepEqual([ out.ssids.length, out.stations.length, out.wired.length, Object.keys(out.ports).length, out.macs.length ], [ 16, 256, 128, 32, 64 ]);
	assert.deepEqual([ out.incomplete, out.wired_incomplete ], [ true, true ]);
	assert.ok(Buffer.byteLength(stdout) <= 131072, Buffer.byteLength(stdout) + ' bytes on the wire');
	assert.ok(stdout.match(/,/g).length <= 8192);
	const actual = runCollector({ hosts: { '192.0.2.10': { out: stdout } } }, [ ASK, wait(2), ASK ]).results[2].aps[0];
	assert.deepEqual([ actual.state, actual.report.stations.length, actual.report.wired.length ], [ 'ok', 256, 128 ]);
	const [ received ] = runModule([ [ 'normalize', out ] ]);
	assert.equal(received.stations.length, 256);
	for (const s of received.stations) {
		assert.equal(s.tx_failed, 4294967295);
		assert.equal(s.rx_bytes, bytes);
		for (const link of [ s.rx_phy, s.tx_phy ])
			assert.deepEqual(link, { mhz: 160, mcs: 11, nss: 16, ht: false, vht: true, he: false, eht: false, sgi: true });
	}
});

/* Keep accepting the dense representation from older reports, even with both coverage flags.
   The fullest report since each station carries its link (#155) and each port the switch's counters (#156): 256 stations
   with rx_phy and tx_phy, 32 ports with hw_rx_bytes and hw_tx_bytes, 16 SSIDs, 128 wired hosts, every number at its
   longest, and the free text (name, model, SSIDs) full of braces or commas, which the counts take as they stand */
test('collector: the fullest report an access point can make now passes the counts, whatever its free text holds', { skip: NO_UCODE }, () => {
	const B = 9007199254740991, PHY = { mhz: 640, mcs: 31, nss: 16, ht: false, vht: false, he: false, eht: false, sgi: false };
	const full = fill => JSON.stringify({ v: 1, name: fill.repeat(63), model: fill.repeat(64), uptime: 2147483647, mac: MAC(99),
		ssids: Array.from({ length: 16 }, (_, i) => ({ ifname: 'w' + i, bssid: MAC(i), ssid: fill.repeat(32), freq: 5180, channel: 36 })),
		stations: Array.from({ length: 256 }, (_, i) => ({ mac: '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'), ifname: 'w' + (i % 16),
			signal: -120, rx_rate: 100000000, tx_rate: 100000000, rx_bytes: B, tx_bytes: B, connected: 2147483647, rx_phy: PHY, tx_phy: PHY })),
		ports: Object.fromEntries(Array.from({ length: 32 }, (_, i) => [ 'lan' + i, { speed: 1000000, rx_bytes: B, tx_bytes: B, hosts: 4, hw_rx_bytes: B, hw_tx_bytes: B } ])),
		wired: Array.from({ length: 128 }, (_, i) => ({ mac: '02:00:5e:01:00:' + i.toString(16).padStart(2, '0'), port: 'lan' + (i % 32) })) }) + '\n';
	/* Include the 64 own addresses and all optional fields together. Older
	   collectors count commas even inside strings before parsing JSON. */
	const max = JSON.parse(full(','));
	max.macs = Array.from({ length: 64 }, (_, i) => MAC(128 + i));
	for (const radio of max.ssids) radio.htmode = 'EHT80+80';
	for (const sta of max.stations) Object.assign(sta, { tx_packets: 4294967295, tx_retries: 4294967295, tx_failed: 4294967295 });
	const text = JSON.stringify(max);
	assert.equal(text.match(/,/g).length, 8163);
	assert.ok(Buffer.byteLength(text) < 262144);
	const { results: samples } = runCollector({ hosts: { '192.0.2.10': { out: text } } }, [ ASK, wait(2), ASK ]);
	const received = samples[2].aps[0];
	assert.equal(received.state, 'ok');
	assert.equal(received.report.macs.length, 64);
	assert.equal(received.report.ssids[15].htmode, 'EHT80+80');
	assert.equal(received.report.stations[255].txFailed, 4294967295);
	for (const radio of max.ssids) radio.txpower = 23;
	const extended = JSON.stringify(max);
	assert.equal(extended.match(/,/g).length, 8179);
	assert.ok(Buffer.byteLength(extended) < 262144);
	const withPower = runCollector({ hosts: { '192.0.2.10': { out: extended } } }, [ ASK, wait(2), ASK ]).results[2].aps[0];
	assert.equal(withPower.state, 'ok');
	assert.equal(withPower.report.ssids[15].txpower, 23);
	assert.equal(withPower.report.stations[255].txFailed, 4294967295);
	const marked = JSON.stringify({ ...max, incomplete: true });
	assert.equal(marked.match(/,/g).length, 8180, 'one optional bit still fits the v1 envelope');
	const flagged = runCollector({ hosts: { '192.0.2.10': { out: marked } } }, [ ASK, wait(2), ASK ]).results[2].aps[0];
	assert.deepEqual([ flagged.state, flagged.report.incomplete, flagged.report.stations.length ], [ 'ok', true, 256 ]);
	const both = JSON.stringify({ ...max, incomplete: true, wired_incomplete: true });
	assert.equal(both.match(/,/g).length, 8181);
	assert.ok(Buffer.byteLength(both) <= 131072, 'legacy collector byte budget');
	const covered = runCollector({ hosts: { '192.0.2.10': { out: both } } }, [ ASK, wait(2), ASK ]).results[2].aps[0];
	assert.deepEqual([ covered.state, covered.report.incomplete, covered.report.wiredIncomplete ], [ 'ok', true, true ]);
	for (const fill of [ 'x', '{', '[', ',' ]) {
		const out = full(fill);
		const { results } = runCollector({ hosts: { '192.0.2.10': { out } } }, [ ASK, wait(2), ASK ]);
		const a = results[2].aps[0], r = a.report;
		assert.deepEqual([ a.state, a.error ], [ 'ok', null ], 'full of ' + fill + ': ' + out.length + ' bytes, ' + out.replace(/[^[{]/g, '').length + ' opened, ' + out.replace(/[^,]/g, '').length + ' commas');
		assert.deepEqual([ r.ssids.length, r.stations.length, r.wired.length, r.stations[255].rxPhy.mhz ], [ 16, 256, 128, 640 ]);
	}
});

/* own_command() reads a command line only when it knows every option on
   it, so an option OpenWrt's own start script begins to pass would turn
   pairing off everywhere: hold the two tables to that script (the device
   rootfs dump; skipped without one, as in CI) */
test('listeners: every option OpenWrt\'s dropbear start script can pass is one own_command() knows', { skip: !process.env.VANTAGE_ROOTFS && 'no VANTAGE_ROOTFS' }, () => {
	const init = fs.readFileSync(path.join(process.env.VANTAGE_ROOTFS, 'etc/init.d/dropbear'), 'utf8');
	const src = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage-aps/root/usr/share/ucode/vantage/aps.uc'), 'utf8');
	const known = /const DROPBEAR_VALUE = '([A-Za-z0-9]+)';\nconst DROPBEAR_FLAG = '([A-Za-z0-9]+)';/.exec(src);
	assert.ok(known, 'the two tables');
	const passed = new Set();
	for (const m of init.matchAll(/procd_(?:append|set)_param command ([^;&|\n]*)/g))
		for (const w of m[1].split(/\s+/)) if (/^-[A-Za-z0-9]$/.test(w)) passed.add(w[1]);
	assert.ok(passed.has('p') && passed.has('c') && passed.has('w'), 'the script was read: ' + [ ...passed ].join(''));
	assert.deepEqual([ ...passed ].filter(l => !(known[1] + known[2]).includes(l)), [], 'options the tables do not know');
});

test('report: valid radio modes survive both checks, unknown modes stay absent (#307)', { skip: NO_UCODE }, () => {
	const ubus = structuredClone(REPORT_UBUS);
	ubus['iwinfo info phy0-ap0'].htmode = 'HE80';
	ubus['iwinfo info ra0'].htmode = 'HE80trailing';
	const { out, calls } = reportRun({ ubus });
	assert.equal(out.ssids[0].htmode, 'HE80');
	assert.equal(out.ssids[1].htmode, undefined);
	assert.deepEqual(calls, reportRun({ ubus: REPORT_UBUS }).calls);
	const modes = [ 'HE80', 'HT40+', 'VHT80+80', 'EHT320', 'NOHT', 'HE999', 'HT0', 'HE80bad', 'HE80\0x', 'HT20\n', true, null, {} ];
	const rows = runModule(modes.map(htmode => [ 'normalize', { ...out, ssids: [ { ...out.ssids[0], htmode } ] } ]));
	const views = runModule(rows.map(r => [ 'view', r, null, 10 ]));
	assert.deepEqual(views.map(v => v.ssids[0].htmode), modes.map((m, i) => i < 5 ? m : undefined));
});

test('report: per-station delivery counters stay optional and bounded at both ends (#309)', { skip: NO_UCODE }, () => {
	const ubus = structuredClone(REPORT_UBUS);
	const [ first, second ] = ubus['iwinfo assoclist phy0-ap0'].results;
	Object.assign(first.tx, { packets: 800, retries: 400, failed: 200 });
	Object.assign(second.tx, { packets: 0, retries: -1, failed: '200' });
	const { out, calls } = reportRun({ ubus });
	assert.deepEqual(calls, reportRun({ ubus: REPORT_UBUS }).calls);
	const raw = s => [ s.tx_packets, s.tx_retries, s.tx_failed ];
	assert.deepEqual(raw(out.stations[0]), [ 800, 400, 200 ]);
	assert.deepEqual(raw(out.stations[1]), [ 0, null, null ]);
	assert.deepEqual(raw(out.stations[2]), [ undefined, undefined, undefined ]);
	Object.assign(out.stations[2], { tx_packets: 4294967295, tx_retries: 4294967296, tx_failed: 1.5 });
	Object.assign(out.stations[3], { tx_packets: -1, tx_retries: 0, tx_failed: true });
	const [ checked ] = runModule([ [ 'normalize', out ] ]);
	const [ v ] = runModule([ [ 'view', checked, null, 10 ] ]);
	assert.deepEqual(v.stations.map(s => [ s.txPackets, s.txRetries, s.txFailed ]), [
		[ 800, 400, 200 ], [ 0, null, null ], [ 4294967295, null, null ], [ null, 0, null ]
	]);
});

test('report: AP transmit power is optional, bounded and independent of radio mode (#309)', { skip: NO_UCODE }, () => {
	const ubus = structuredClone(REPORT_UBUS);
	ubus['iwinfo info phy0-ap0'].txpower = 0;
	ubus['iwinfo info ra0'].txpower = 9999;
	const { out, calls } = reportRun({ ubus });
	assert.deepEqual(calls, reportRun({ ubus: REPORT_UBUS }).calls);
	assert.equal(out.ssids[0].txpower, 0);
	assert.equal(out.ssids[1].txpower, undefined);
	const powers = [ 0, 23, -2, -129, 128, null, 2.5, '20', false, {} ];
	const rows = runModule(powers.map(txpower => [ 'normalize', { ...out, ssids: [ { ...out.ssids[0], txpower } ] } ]));
	const views = runModule(rows.map(r => [ 'view', r, null, 10 ]));
	for (const result of [ rows, views ])
		assert.deepEqual(result.map(r => r.ssids[0].txpower), powers.map((v, i) => i < 3 ? v : undefined));
});

test('collector: recent moves infer AP-to-AP roams, ignore delayed stale overlap, pause/resume, incomplete/capped lists, ambiguous overlaps, reboots and unpairing (#310)', { skip: NO_UCODE }, () => {
	const AP3 = { id: '00000000000000a3', name: 'ap-loft', key: key(40), addr: '192.0.2.12', port: 22, mac: '00:00:5e:00:53:a3' };
	const sta = (mac, connected) => ({ mac, ifname: 'phy0-ap0', signal: -54, rx_rate: 866000, tx_rate: 650000, rx_bytes: 1000, tx_bytes: 2000, ...(connected === undefined ? {} : { connected }) });
	const rep = (n, stations, extra) => JSON.stringify(Object.assign({
		v: 1, name: 'ap-' + n, model: 'Example AP', uptime: 500, mac: MAC(90 + n),
		ssids: [ { ifname: 'phy0-ap0', bssid: MAC(16 + n), ssid: 'Home', freq: 5180, channel: 36 } ],
		stations, ports: {}, wired: []
	}, extra || {})) + '\n';

	/* 1. A -> B while A still lists the client, followed by a delayed report from A: one move, no bounce back */
	const m1 = MAC(32);
	const overlap = runCollector({
		aps: [ AP1, AP2 ],
		hosts: {
			'192.0.2.10': { out: rep(1, [ sta(m1, 50) ], { uptime: 100 }) },
			'192.0.2.11': { out: rep(2, [], { uptime: 100 }) }
		}
	}, [
		ASK, wait(2), ASK,
		/* t=12: M roamed to AP2 4 s ago (began=8), while AP1 still lists stale M (connected=60 -> began=-48) */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [ sta(m1, 60) ], { uptime: 110 }) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m1, 4) ], { uptime: 110 }) ] },
		wait(10), ASK,
		/* t=22: delayed / next report from AP1 still lists stale M (connected=70) -> must not bounce back */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [ sta(m1, 70) ], { uptime: 120 }) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m1, 14) ], { uptime: 120 }) ] },
		wait(10), ASK,
		/* Pause > 60 s and resume after M moved back to AP1 during the pause: zero moves across the pause, gap recorded */
		wait(120),
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [ sta(m1, 30) ], { uptime: 240 }) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [], { uptime: 240 }) ] },
		ASK, wait(2), ASK
	]);
	assert.deepEqual(overlap.results[2].moves, []);
	assert.deepEqual(overlap.results[6].moves.map(x => [ x.mac, x.from, x.to, x.band ]), [ [ m1, AP1.id, AP2.id, '5g' ] ]);
	assert.deepEqual(overlap.results[10].moves.map(x => [ x.mac, x.from, x.to ]), [ [ m1, AP1.id, AP2.id ] ], 'delayed stale report from AP1 produces no bounce back');
	const afterPause = overlap.results.at(-1);
	assert.deepEqual(afterPause.moves.map(x => [ x.mac, x.from, x.to ]), [ [ m1, AP1.id, AP2.id ] ], 'move across idle pause is not recorded');
	assert.equal(afterPause.moveGaps.length, 1, 'idle pause records a gap');
	assert.ok(afterPause.moveGaps[0].duration >= 50);

	/* 2. Failed radio read (incomplete: true) or legacy 256-station cap cannot prove departure for undated stations */
	const m2 = MAC(33), m3 = MAC(34);
	const undated = runCollector({
		aps: [ AP1, AP2 ],
		hosts: {
			'192.0.2.10': { out: rep(1, [ sta(m2, null), sta(m3, null) ]) },
			'192.0.2.11': { out: rep(2, []) }
		}
	}, [
		ASK, wait(2),
		/* AP1 has a failed radio read (incomplete: true) omitting m2 -> AP2 listing undated m2 cannot infer a move */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [ sta(m3, null) ], { incomplete: true }) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m2, null) ]) ] },
		wait(10), ASK,
		/* Legacy 256-station capped report without incomplete flag omitting m3 -> AP2 listing undated m3 cannot infer a move */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, Array.from({ length: 256 }, (_, i) => sta('02:00:5e:44:00:' + i.toString(16).padStart(2, '0'), 10))) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m2, null), sta(m3, null) ]) ] },
		wait(10), ASK,
		/* Complete report without m3 (< 256 stations, no incomplete flag) proves departure */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, []) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m3, null) ]) ] },
		wait(10), ASK
	]);
	assert.deepEqual(undated.results[5].moves, [], 'failed radio read (incomplete: true) gives no move');
	assert.deepEqual(undated.results[9].moves, [], '256-station capped legacy report gives no move');

	/* Complete departure followed by sighting on AP2 for a fresh undated station m4 DOES record one move */
	const m4 = MAC(35);
	const cleanUndated = runCollector({
		aps: [ AP1, AP2 ],
		hosts: {
			'192.0.2.10': { out: rep(1, [ sta(m4, null) ]) },
			'192.0.2.11': { out: rep(2, []) }
		}
	}, [
		ASK, wait(2),
		{ write: [ 'hosts/192.0.2.10/out', rep(1, []) ] },
		wait(10),
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m4, null) ]) ] },
		wait(10), ASK
	]);
	assert.deepEqual(cleanUndated.results.at(-1).moves.map(x => [ x.mac, x.from, x.to ]), [ [ m4, AP1.id, AP2.id ] ]);

	/* 3. Ambiguous overlap, same-AP return, AP reboot baseline reset, unpairing history drop, 64-move / 30-min / 1024-station caps */
	const amb = runCollector({
		aps: [ AP1, AP2, AP3 ],
		hosts: {
			'192.0.2.10': { out: rep(1, [ sta(m1, 2) ], { uptime: 500 }) },
			'192.0.2.11': { out: rep(2, [ sta(m1, 1) ], { uptime: 500 }) },
			'192.0.2.12': { out: rep(3, [], { uptime: 500 }) }
		}
	}, [
		ASK, wait(2), ASK,
		/* AP1 ages m1 out after ambiguous overlap: still 0 moves */
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [], { uptime: 510 }) ] },
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m1, 11) ], { uptime: 510 }) ] },
		wait(10), ASK,
		/* Leaving and returning to AP2: still 0 moves */
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [], { uptime: 520 }) ] },
		wait(10),
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m1, 2) ], { uptime: 530 }) ] },
		wait(10), ASK,
		/* Clear roam AP2 -> AP3 (while AP2 still lists stale m1 with connected=12) */
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [ sta(m1, 12) ], { uptime: 540 }) ] },
		{ write: [ 'hosts/192.0.2.12/out', rep(3, [ sta(m1, 1) ], { uptime: 540 }) ] },
		wait(10), ASK,
		/* AP3 reboots (uptime drops to 5): resets baseline without recording a move */
		{ write: [ 'hosts/192.0.2.11/out', rep(2, [], { uptime: 550 }) ] },
		{ write: [ 'hosts/192.0.2.12/out', rep(3, [], { uptime: 5 }) ] },
		{ write: [ 'hosts/192.0.2.10/out', rep(1, [ sta(m1, null) ], { uptime: 550 }) ] },
		wait(10), ASK,
		/* Unpairing AP3 drops its move history */
		{ write: [ 'etc/vantage/aps.json', JSON.stringify([ AP1, AP2 ]) ] },
		ASK
	]);
	assert.deepEqual(amb.results[2].moves, [], 'ambiguous overlap within tolerance skipped');
	assert.deepEqual(amb.results[6].moves, [], 'aging out ambiguous overlap records no move');
	assert.deepEqual(amb.results[11].moves, [], 'leaving and coming back to the same AP is no move');
	assert.deepEqual(amb.results[15].moves.map(x => [ x.from, x.to ]), [ [ AP2.id, AP3.id ] ]);
	assert.deepEqual(amb.results[20].moves.map(x => [ x.from, x.to ]), [ [ AP2.id, AP3.id ] ], 'AP3 reboot cleared its baseline without a false move');
	assert.deepEqual(amb.results.at(-1).moves, [], 'unpairing AP3 dropped moves involving it');

	/* Bounds: 64-move ring, 30-minute expiry and 1024-station cap */
	const bounds = JSON.parse(spawnSync(UCODE, ucodeArgs().concat([ '-e', `
		import * as vaps from 'vantage.aps';
		let trk = vaps.move_state();
		let a = '${AP1.id}', b = '${AP2.id}';
		vaps.move_resume(trk, { [a]: true, [b]: true }, 100);
		let big = [];
		for (let i = 0; i < 1100; i++)
			push(big, { mac: sprintf('02:00:5e:11:%02x:%02x', i / 256, i % 256), ifname: 'phy0-ap0', connected: 10 });
		for (let chunk = 0; chunk < 5; chunk++) {
			let r = vaps.normalize({ v: 1, ssids: [ { ifname: 'phy0-ap0', freq: 5180, channel: 36 } ], stations: slice(big, chunk * 220, (chunk + 1) * 220) });
			vaps.move_report(trk, a, r, null, 100 + chunk);
		}
		let tracked = length(keys(trk.places));
		for (let step = 0; step < 80; step++) {
			let t = 200 + step * 10;
			let ap = (step % 2 == 0) ? b : a;
			let r = vaps.normalize({ v: 1, ssids: [ { ifname: 'phy0-ap0', freq: 5180, channel: 36 } ], stations: [ { mac: '02:00:5e:99:00:01', ifname: 'phy0-ap0', connected: 1 } ] });
			vaps.move_report(trk, ap, r, null, t);
		}
		let capped = length(vaps.move_reply(trk, 1000).moves);
		let expired = length(vaps.move_reply(trk, 1000 + 1801).moves);
		printf('%J\\n', { tracked, capped, expired });
	` ]), { encoding: 'utf8' }).stdout);
	assert.deepEqual(bounds, { tracked: 1024, capped: 64, expired: 0 });
});

test('aps: a client no paired AP listed for more than five minutes joins anew, without a move (#310)', { skip: NO_UCODE }, () => {
	/* steps: [ time, AP, connected (null: undated, undefined: not listed) ]; answers [ from, to, at ] per move */
	const run = steps => {
		const r = spawnSync(UCODE, ucodeArgs().concat([ '-e', `
			import * as vaps from 'vantage.aps';
			let trk = vaps.move_state();
			for (let s in json('${JSON.stringify(steps.map(([ t, ap, c ]) => ({ t, ap: ap.id, listed: c !== undefined, c: c ?? null })))}')) {
				let sta = { mac: '02:00:5e:99:00:01', ifname: 'phy0-ap0' };
				if (s.c != null)
					sta.connected = s.c;
				vaps.move_report(trk, s.ap, vaps.normalize({ v: 1, ssids: [ { ifname: 'phy0-ap0', freq: 5180, channel: 36 } ], stations: s.listed ? [ sta ] : [] }), null, s.t);
			}
			printf('%J\\n', map(trk.ring, (m) => [ m.from, m.to, m.at ]));
		` ]), { encoding: 'utf8' });
		assert.equal(r.status, 0, r.stderr);
		return JSON.parse(r.stdout);
	};
	const A = AP1, B = AP2;

	for (const c of [ 0, null ]) {
		const kind = c === null ? 'undated' : 'dated';
		assert.deepEqual(run([ [ 1000, A, c ], [ 1010, A ], [ 1300, B, c ] ]), [ [ A.id, B.id, 1300 ] ], kind + ': five minutes is still a move');
		assert.deepEqual(run([ [ 1000, A, c ], [ 1010, A ], [ 1301, B, c ] ]), [], kind + ': longer is a new join');
		assert.deepEqual(run([ [ 1000, A, c ], [ 1010, A ], [ 30000, B, c ], [ 30010, B ], [ 30020, A, c ] ]), [ [ B.id, A.id, 30020 ] ],
			kind + ': the next move starts from the AP it came back on');
	}

	/* B answers late, but its association began ten seconds after A last listed the client */
	assert.deepEqual(run([ [ 1000, A, 100 ], [ 1010, A ], [ 1600, B, 590 ] ]), [ [ A.id, B.id, 1010 ] ], 'a late report keeps its move');

	/* A's older entry lingers after the move to B: the client is listed throughout */
	assert.deepEqual(run([ [ 1000, A, 100 ], [ 1010, B, 5 ], [ 1020, B ], [ 1300, A, 400 ], [ 1310, A ], [ 1400, { id: '00000000000000a3' }, 1 ] ]),
		[ [ A.id, B.id, 1005 ], [ B.id, '00000000000000a3', 1399 ] ], 'a listing on any paired AP counts');
});
