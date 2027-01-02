'use strict';
/* luci-app-vantage-tailscale (#188): the Tailscale tile, a provider tile
   (docs/TILES.md). Its module, vantage.tailnet, reads tailscaled's
   status (read) and makes the tile of it (tile), under a host ucode
   binary ($UCODE, else ucode on PATH; skipped otherwise): read() against
   a fake LocalAPI on a unix socket of the test's that answers as
   tailscaled does (or does not), the test swapping the socket's path in
   a copy of the module's text, as the other plugin tests swap theirs;
   the shipped module takes it from nowhere else. Then its service, which
   publishes vantage.tile.tailnet and answers from memory, under doubles
   of ubus and uloop; what the dashboard reads of the tile, from its poll
   to its model; the replay's stand-in. Addresses are documentation
   values, names invented. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const mkTmp = require('./tmpdir');
const { load, RES } = require('./luci-stub');

const ROOT = path.join(__dirname, '..');
const PKG = path.join(ROOT, 'luci-app-vantage-tailscale');
const SERVICE = path.join(PKG, 'root/usr/libexec/vantage/tailnet');
const MODULES = path.join(PKG, 'root/usr/share/ucode');
const MODULE = path.join(MODULES, 'vantage/tailnet.uc');
const HARNESS = path.join(__dirname, 'ucode/tailnet-harness.uc');
const ACL = path.join(PKG, 'root/usr/share/rpcd/acl.d/vantage-tile-tailnet.json');
const FIX = path.join(ROOT, 'dev/replay/fixtures/tailscale');
const STATUS = JSON.parse(fs.readFileSync(path.join(FIX, 'status.json'), 'utf8'));
const REQUEST = 'GET /localapi/v0/status HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n';
const model = load('vantage.model');

function findUcode() {
	for (const c of [ process.env.UCODE ].concat((process.env.PATH || '').split(path.delimiter).map(d => d && path.join(d, 'ucode')))) {
		if (!c) continue;
		try { fs.accessSync(c, fs.constants.X_OK); return c; } catch (e) {}
	}
	return null;
}
const UCODE = findUcode();
const NO_UCODE = UCODE ? false : 'no ucode binary (set UCODE=/path/to/ucode)';
/* the host's own modules (socket), then vantage.tailnet: the package's, or a copy's */
function ucodeArgs(modules) {
	const lib = UCODE && path.join(path.dirname(UCODE), '../lib/ucode');
	return (lib && fs.existsSync(lib) ? [ '-L', lib ] : []).concat([ '-L', modules || MODULES ]);
}
/* the module reads over ucode's socket module: a ucode built without it skips what runs the module */
const NO_SOCKET = NO_UCODE || (spawnSync(UCODE, ucodeArgs().concat([ '-e', 'require(\'socket\')' ])).status !== 0 ? 'ucode without its socket module (built with -DSOCKET_SUPPORT=OFF)' : false);

const clone = o => JSON.parse(JSON.stringify(o));
const status = edit => { const s = clone(STATUS); if (edit) edit(s); return s; };

/* The tile of the fixture's status (a router that sends
   its traffic through avocet, serves 192.0.2.0/24, one health warning,
   eight of eleven peers online, one with a host name that is no DNS label
   and no MagicDNS name, and shrike, online, a device of someone this
   router is shared to, which the tile leaves out): this router first,
   then the peers by name; then the subnets curlew and kestrel route,
   not offline plover's nor shrike's */
const RUNNING = {
	v: 1, title: 'Tailscale', icon: 'lock', every: 10, state: 'warn',
	items: [
		{ label: 'Peers online', value: 8, max: 11 },
		{ label: 'Warnings', value: 1, level: 'warn' },
		{ label: 'DERP region', text: 'fra' },
		{ label: 'Subnet routes', text: '192.0.2.0/24' },
		{ label: 'Exit node', text: 'avocet' },
		{ label: 'Devices online', total: 9, rows: [
			[ 'heron', '198.51.100.1', '2001:db8:7a::1' ],
			[ '198.51.100.19', '2001:db8:7a::13' ],
			[ 'avocet', '198.51.100.14', '2001:db8:7a::e' ],
			[ 'curlew', '198.51.100.15', '2001:db8:7a::f' ],
			[ 'godwit', '198.51.100.18', '2001:db8:7a::12' ],
			[ 'kestrel', '198.51.100.11', '2001:db8:7a::b' ],
			[ 'merlin', '198.51.100.17', '2001:db8:7a::11' ],
			[ 'osprey', '198.51.100.12', '2001:db8:7a::c' ]
		] },
		{ label: 'Routes from other devices', total: 3, rows: [ [ '198.51.100.128/25', 'curlew' ], [ '2001:db8:42::/48', 'curlew' ], [ '198.51.100.64/26', 'kestrel' ] ] }
	]
};
const answer = (state, note) => ({ v: 1, title: 'Tailscale', icon: 'lock', every: 10, state, note, items: [] });

/* Nothing of these, in the fixture's status, may reach the answer: the
   login link, keys, endpoints, the owners, the tailnet's name, the host
   name that is no label, the peers' systems, capabilities, the health
   text, the version */
const SECRETS = [ 'login.example.com', 'nodekey:', 'example.com', '203.0.113.', 'someone', 'Some One', 'example-tailnet', 'ts.net', '<img', 'onerror', 'shrike', '198.51.100.20',
	'macOS', 'iOS', 'android', 'windows', 'tag:server', 'file-sharing', 'accept-routes', '1.96.4', '40000', 'CNTRL', 'OpenWrt' ];
function noSecrets(text) {
	for (const s of SECRETS) assert.ok(!text.includes(s), 'the answer holds ' + JSON.stringify(s));
}

/* ------------------------------------------------- the fake LocalAPI */

/* A copy of the module in a directory of its own (mod/vantage/tailnet.uc),
   its socket ./ts.sock: relative, so that the path stays within what a
   unix socket may be called (108 bytes) under any TMPDIR; it runs in
   that directory */
function setup() {
	const dir = mkTmp('vantage-tailscale-');
	const src = fs.readFileSync(MODULE, 'utf8');
	const copy = src.replace(/^const SOCK = .*$/m, "const SOCK = './ts.sock';");
	assert.notEqual(copy, src, 'the socket swapped');
	assert.match(src, /^const SOCK = '\/var\/run\/tailscale\/tailscaled\.sock';$/m);
	fs.mkdirSync(path.join(dir, 'mod/vantage'), { recursive: true });
	fs.writeFileSync(path.join(dir, 'mod/vantage/tailnet.uc'), copy);
	return dir;
}

/* A LocalAPI on <dir>/ts.sock: answer(sock, request) once a request's
   head is in, or never when it is null. Every connection and what came
   on it is kept. Bound from <dir> (a relative path: see setup) */
function serve(dir, answer) {
	const conns = [];
	const server = net.createServer(sock => {
		const c = { data: '', sock, answered: false };
		conns.push(c);
		sock.on('error', () => {});
		sock.on('data', d => {
			c.data += d;
			if (!c.answered && c.data.includes('\r\n\r\n') && answer) { c.answered = true; answer(sock, c.data); }
		});
	});
	const cwd = process.cwd();
	process.chdir(dir);
	try { server.listen('ts.sock'); } finally { process.chdir(cwd); }
	return new Promise((resolve, reject) => {
		server.on('error', reject);
		server.on('listening', () => {
			assert.ok(fs.statSync(path.join(dir, 'ts.sock')).isSocket(), 'bound in the test\'s directory');
			resolve({ conns, close: () => new Promise(r => { conns.forEach(c => c.sock.destroy()); server.close(() => r()); }) });
		});
	});
}

/* the copy's tile(read()), as the service's refresh makes it */
function call(dir) {
	return new Promise(resolve => {
		const t0 = Date.now();
		const p = spawn(UCODE, ucodeArgs(path.join(dir, 'mod')).concat([ HARNESS ]), { cwd: dir, stdio: [ 'ignore', 'pipe', 'pipe' ] });
		let out = '', err = '';
		p.stdout.on('data', d => { out += d; });
		p.stderr.on('data', d => { err += d; });
		p.on('close', code => resolve({ code, out, err, ms: Date.now() - t0, reply: code === 0 ? JSON.parse(out) : null }));
	});
}

/* the LocalAPI's answers as tailscaled writes them to an HTTP/1.0 request: closed at the end */
const HEAD = 'HTTP/1.0 200 OK\r\nContent-Security-Policy: default-src \'none\'\r\nContent-Type: application/json\r\nTailscale-Cap: 130\r\nTailscale-Version: 1.96.4-r2 (OpenWrt)\r\n\r\n';
const json = st => (sock => sock.end(HEAD + JSON.stringify(st, null, '\t') + '\n'));

/* a read from a copy against a LocalAPI that answers so (undefined: none);
   edit(dir) before it listens, bound(dir) after */
async function ask(answer, edit, bound) {
	const dir = setup();
	if (edit) edit(dir);
	const api = answer === undefined ? null : await serve(dir, answer);
	if (bound) bound(dir);
	try { return Object.assign(await call(dir), { conns: api ? api.conns : [] }); }
	finally { if (api) await api.close(); }
}

test('tailscale read: one GET of the LocalAPI\'s status, as tailscale\'s client sends it, and the tile of the answer', { skip: NO_SOCKET }, async () => {
	const r = await ask(json(STATUS));
	assert.equal(r.code, 0, r.err);
	assert.deepEqual(r.reply, RUNNING);
	assert.equal(r.conns.length, 1, 'one connection');
	assert.equal(r.conns[0].data, REQUEST, 'that request and nothing else: no body, no Origin or Referer');
	noSecrets(r.out);
	/* the dashboard reads it all: the devices' eight rows, "+1 more", and the routes' three */
	const d = model.tile(r.reply);
	assert.deepEqual(d.items.map(x => x.label), [ 'Peers online', 'Warnings', 'DERP region', 'Subnet routes', 'Exit node', 'Devices online', 'Routes from other devices' ]);
	assert.deepEqual([ d.items[5].rows.length, d.items[5].more, d.state, d.note ], [ 8, 1, 'warn', null ]);
	assert.deepEqual([ d.items[6].rows.length, d.items[6].more ], [ 3, 0 ]);
});

test('tailscale read: logged out with a login link waiting, stopped, waiting for approval, starting, a state it does not know: the state in words, no link', { skip: NO_SOCKET }, async () => {
	const out = st => ask(json(status(s => Object.assign(s, st))));
	const logout = await out({ BackendState: 'NeedsLogin', AuthURL: 'https://login.example.com/a/0123456789abcdef', Peer: {}, Self: Object.assign(clone(STATUS.Self), { Online: false }) });
	assert.deepEqual(logout.reply, answer('warn', 'Logged out'));
	noSecrets(logout.out);
	assert.deepEqual((await out({ BackendState: 'Stopped' })).reply, answer('off', 'Stopped'));
	assert.deepEqual((await out({ BackendState: 'NeedsMachineAuth', AuthURL: 'https://login.example.com/admin/machines' })).reply, answer('warn', 'Waiting for approval in the admin console'));
	assert.deepEqual((await out({ BackendState: 'Starting' })).reply, answer('off', 'Starting'));
	assert.deepEqual((await out({ BackendState: 'NoState' })).reply, answer('off', 'Starting'));
	for (const s of [ 'InUseOtherUser', 'running', '', 7, null, [ 'Running' ] ])
		assert.deepEqual((await out({ BackendState: s })).reply, answer('warn', 'In a state this tile does not know'), JSON.stringify(s));
});

test('tailscale read: a socket this account may not open, or a 403, is "does not let this tile read"', { skip: NO_SOCKET }, async () => {
	/* tailscaled built without peer credentials makes its socket root's alone (0600) */
	const DENIED = answer('err', 'tailscaled does not let this tile read its status');
	if (process.getuid() !== 0) {
		const shut = await ask(json(STATUS), dir => {}, dir => fs.chmodSync(path.join(dir, 'ts.sock'), 0o000));
		assert.deepEqual([ shut.reply, shut.conns.length ], [ DENIED, 0 ]);
	}
	const r403 = await ask(sock => sock.end('HTTP/1.0 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nstatus access denied\n'));
	assert.deepEqual(r403.reply, DENIED);
});

test('tailscale read: no tailscaled (no socket file, or one no one listens on) is "not running"', { skip: NO_SOCKET }, async () => {
	assert.deepEqual((await ask()).reply, answer('off', 'tailscaled is not running'));
	/* a socket file left behind by a tailscaled that was killed */
	const stale = await ask(undefined, dir => {
		spawnSync(process.execPath, [ '-e', "require('net').createServer().listen('ts.sock', () => process.kill(process.pid, 'SIGKILL'))" ], { cwd: dir });
		assert.ok(fs.statSync(path.join(dir, 'ts.sock')).isSocket());
	});
	assert.deepEqual(stale.reply, answer('off', 'tailscaled is not running'));
});

test('tailscale read: a tailscaled that hangs, drips or floods costs the call 1.5 s at most; garbage is no answer', { skip: NO_SOCKET }, async () => {
	/* never answers */
	const hang = await ask(null);
	assert.deepEqual(hang.reply, answer('err', 'tailscaled did not answer in time'));
	assert.ok(hang.ms >= 1400 && hang.ms < 3000, hang.ms + ' ms');
	assert.equal(hang.conns[0].data, REQUEST);
	/* a byte every 100 ms, never the end */
	let timer;
	const drip = await ask(sock => { sock.write(HEAD); timer = setInterval(() => sock.write(' '), 100); });
	clearInterval(timer);
	assert.deepEqual(drip.reply, answer('err', 'tailscaled did not answer in time'));
	assert.ok(drip.ms < 3000, drip.ms + ' ms');
	/* more than 1 MiB: none read past it */
	const big = await ask(sock => sock.end(HEAD + JSON.stringify(Object.assign(clone(STATUS), { Pad: 'x'.repeat(1100000) }))));
	assert.deepEqual(big.reply, answer('err', 'tailscaled sent more than this tile reads'));
	/* just under it: read */
	const fits = await ask(sock => sock.end(HEAD + JSON.stringify(Object.assign(clone(STATUS), { Pad: 'x'.repeat(1048576 - 60000) }))));
	assert.deepEqual(fits.reply, RUNNING);
	/* garbage, not a 200, not an object, cut off, closed at once */
	const BAD = answer('err', 'tailscaled sent an answer that could not be read');
	for (const [ what, fn ] of [
		[ 'not HTTP', sock => sock.end('hello\r\n\r\n' + JSON.stringify(STATUS)) ],
		[ 'a 500', sock => sock.end('HTTP/1.0 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nserver has no local backend\n') ],
		[ 'a 200 of text', sock => sock.end(HEAD + '<html>' + JSON.stringify(STATUS)) ],
		[ 'a 200 of a list', sock => sock.end(HEAD + '[ ' + JSON.stringify(STATUS) + ' ]') ],
		[ 'a 200 of null', sock => sock.end(HEAD + 'null') ],
		[ 'cut off', sock => sock.end(HEAD + JSON.stringify(STATUS).slice(0, 5000)) ],
		[ 'no head', sock => sock.end(JSON.stringify(STATUS)) ],
		[ 'a head without its end', sock => sock.end(HEAD.slice(0, 40)) ],
		[ 'a head past 4 KiB', sock => sock.end(HEAD.replace('\r\n\r\n', '\r\nX-Pad: ' + 'x'.repeat(5000) + '\r\n\r\n') + JSON.stringify(STATUS)) ],
		[ 'closed at once', sock => sock.destroy() ],
		[ 'binary', sock => sock.end(Buffer.from([ 0, 255, 1, 254, 13, 10, 13, 10, 123, 125 ])) ]
	]) {
		const r = await ask(fn);
		assert.equal(r.code, 0, what + ': ' + r.err);
		assert.deepEqual(r.reply, BAD, what);
	}
	/* an HTTP/1.1 status line is as good */
	assert.deepEqual((await ask(sock => sock.end(HEAD.replace('HTTP/1.0', 'HTTP/1.1') + JSON.stringify(STATUS)))).reply, RUNNING);
});

/* -------------------------------------------- the tile of a status */

function tiles(cases) {
	const dir = mkTmp('vantage-tailscale-');
	const file = path.join(dir, 'cases.json');
	fs.writeFileSync(file, JSON.stringify(cases));
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-D', 'CASES=' + file, HARNESS ]), { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	return JSON.parse(r.stdout);
}
const item = (t, label) => t.items.find(x => x.label === label);

test('tailscale tile: the exit node, offered or in use and offline; routes, region, warnings and peers counted as they are', { skip: NO_SOCKET }, () => {
	const [ off, offered, plain, noRelay, routes, alone ] = tiles([
		{ status: status(s => { s.ExitNodeStatus.Online = false; s.Peer[Object.keys(s.Peer)[3]].Online = false; }) },
		{ status: status(s => { delete s.ExitNodeStatus; s.Self.ExitNodeOption = true; s.Health = null; }) },
		{ status: status(s => { delete s.ExitNodeStatus; s.Health = []; }) },
		{ status: status(s => { s.Self.Relay = ''; }) },
		{ status: status(s => { s.Self.PrimaryRoutes = [ '192.0.2.0/24', '0.0.0.0/0', '::/0', '2001:db8:1::/48', '198.51.100.0/33', '999.0.0.0/8', 'x/8', '192.0.2.0', 7, '2001:db8:2::/129', '198.51.100.128/25' ]; }) },
		{ status: status(s => { s.Peer = {}; s.Health = [ 'a', 'b', 'c' ]; }) }
	]);
	/* in use and offline: amber, said; the exit node is still named, and is no longer online */
	assert.deepEqual([ off.state, off.note, item(off, 'Exit node') ], [ 'warn', 'The exit node is offline', { label: 'Exit node', text: 'avocet', level: 'warn' } ]);
	assert.deepEqual(item(off, 'Peers online'), { label: 'Peers online', value: 7, max: 11 });
	assert.ok(!item(off, 'Devices online').rows.some(r => r[0] === 'avocet'));
	/* offered: a note; no warning left: green */
	assert.deepEqual([ offered.state, offered.note, item(offered, 'Exit node'), item(offered, 'Warnings') ], [ 'ok', 'Offered as an exit node', undefined, { label: 'Warnings', value: 0 } ]);
	assert.deepEqual([ plain.state, plain.note ], [ 'ok', undefined ]);
	/* no home relay: can't tell */
	assert.deepEqual(item(noRelay, 'DERP region'), { label: 'DERP region', text: '—' });
	/* the routes as prefixes, without the exit routes and what is no prefix */
	assert.deepEqual(item(routes, 'Subnet routes'), { label: 'Subnet routes', text: '192.0.2.0/24, 2001:db8:1::/48, 198.51.100.128/25' });
	assert.deepEqual(item(plain, 'Subnet routes'), { label: 'Subnet routes', text: '192.0.2.0/24' });
	assert.deepEqual(item(tiles([ { status: status(s => { delete s.Self.PrimaryRoutes; }) } ])[0], 'Subnet routes'), { label: 'Subnet routes', value: 0 });
	/* no peers: no meter, this router alone in the list */
	assert.deepEqual([ item(alone, 'Peers online'), item(alone, 'Warnings'), item(alone, 'Devices online') ],
		[ { label: 'Peers online', value: 0 }, { label: 'Warnings', value: 3, level: 'warn' }, { label: 'Devices online', total: 1, rows: [ [ 'heron', '198.51.100.1', '2001:db8:7a::1' ] ] } ]);
});

test('tailscale tile: a name is one DNS label or none, an address only an address; nothing of another form passes', { skip: NO_SOCKET }, () => {
	const peer = (o, i) => Object.assign({ ID: 'n' + i, Online: true, TailscaleIPs: [ '198.51.100.' + (20 + i) ] }, o);
	const odd = [
		{ DNSName: 'Bird-1.example-tailnet.ts.net.' },                 /* the first label, its case as it is */
		{ DNSName: '-bad.x.', HostName: 'gull' },                       /* a label may not start with - : the host name */
		{ DNSName: '', HostName: 'tern‮' },                        /* nothing to go by: the address */
		{ DNSName: '', HostName: 'a'.repeat(64) },                      /* 64 characters is no label */
		{ DNSName: 'x y.ts.net.', HostName: 'skua.local' },             /* a dot is not in a label */
		{ DNSName: 7, HostName: [ 'auk' ] },
		{ TailscaleIPs: [ '999.1.1.1', '2001:db8::g', '198.51.100.40', '2001:db8:0:0:0:0:0:41' ], DNSName: 'eider.ts.net.' },   /* the first of each family that is one, as ucode writes it */
		{ TailscaleIPs: 'x', DNSName: '' },                             /* no name, no address: no row, but counted */
		{ TailscaleIPs: [ 7, null, {} ], DNSName: 'smew.ts.net.' }
	].map(peer);
	/* a NUL, which ends a string for match() and for nobody else: no name and no region with more behind it */
	const [ nul ] = tiles([ { status: status(s => {
		s.Peer = { k: peer({ DNSName: 'knot\0<b>.ts.net.', HostName: 'knot\0<b>' }, 0) };
		s.Self = { DNSName: 'dunlin.ts.net.', Relay: 'ams\0<b>', TailscaleIPs: [ '198.51.100.1' ] };
	}) } ]);
	assert.deepEqual(item(nul, 'Devices online').rows, [ [ 'dunlin', '198.51.100.1' ], [ '198.51.100.20' ] ]);
	assert.doesNotMatch(JSON.stringify(nul), /knot|ams|<b>/);
	const [ t ] = tiles([ { status: status(s => {
		s.Peer = Object.fromEntries(odd.map((p, i) => [ 'k' + i, p ]).concat([ [ 'not a peer', 'x' ], [ 'nor this', [ 1 ] ] ]));
		s.Self = { DNSName: '', HostName: '', TailscaleIPs: [ '2001:db8:7a::1', '198.51.100.1' ] };
		s.TailscaleIPs = [ '203.0.113.99' ];
	}) } ]);
	const list = item(t, 'Devices online');
	/* this router by its own addresses, first; then by name, an address where there is none: seven of the eight with a row */
	assert.deepEqual(list.rows, [
		[ '198.51.100.1', '2001:db8:7a::1' ],
		[ '198.51.100.22' ], [ '198.51.100.23' ], [ '198.51.100.24' ], [ '198.51.100.25' ],
		[ 'Bird-1', '198.51.100.20' ],
		[ 'eider', '198.51.100.40', '2001:db8::41' ],
		[ 'gull', '198.51.100.21' ]
	]);
	assert.equal(list.total, 10, 'nine peers online, one without a name or an address, and this router');
	assert.deepEqual(item(t, 'Peers online'), { label: 'Peers online', value: 9, max: 9 }, 'every peer counted; what is no peer not');
	const flat = JSON.stringify(t);
	for (const bad of [ 'tern', 'aaaa', 'skua', 'auk', 'bad', '999.', '::g', '203.0.113.99', 'example-tailnet' ]) assert.ok(!flat.includes(bad), bad);
	assert.ok(model.tile(t));
});

test('tailscale tile: what read() could not have is said, never a number; a reply of no form is "could not be read"', { skip: NO_SOCKET }, () => {
	assert.deepEqual(tiles([ { error: 'down' }, { error: 'time' }, { error: 'big' }, { error: 'bad' }, { error: 'other' }, {}, null, { status: [] }, { status: 'Running' } ]), [
		answer('off', 'tailscaled is not running'), answer('err', 'tailscaled did not answer in time'), answer('err', 'tailscaled sent more than this tile reads'),
		answer('err', 'tailscaled sent an answer that could not be read'), answer('err', 'tailscaled sent an answer that could not be read'),
		answer('err', 'tailscaled sent an answer that could not be read'), answer('err', 'tailscaled sent an answer that could not be read'),
		answer('err', 'tailscaled sent an answer that could not be read'), answer('err', 'tailscaled sent an answer that could not be read')
	]);
	/* Running with nothing else: no peers, no router row, no list */
	assert.deepEqual(tiles([ { status: { BackendState: 'Running' } } ])[0], { v: 1, title: 'Tailscale', icon: 'lock', every: 10, state: 'ok', items: [
		{ label: 'Peers online', value: 0 }, { label: 'Warnings', value: 0 }, { label: 'DERP region', text: '—' }, { label: 'Subnet routes', value: 0 } ] });
});

test('tailscale tile: more peers online than the list shows: this router and seven, by name; the rest counted', { skip: NO_SOCKET }, () => {
	const many = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [ 'k' + i, { ID: 'n' + i, DNSName: 'p' + String(40 - i).padStart(2, '0') + '.ts.net.', Online: i % 4 !== 0, TailscaleIPs: [ '198.51.100.' + (100 + i) ] } ]));
	const [ t ] = tiles([ { status: status(s => { s.Peer = many; delete s.ExitNodeStatus; }) } ]);
	const list = item(t, 'Devices online');
	assert.deepEqual(list.rows.map(r => r[0]), [ 'heron', 'p01', 'p02', 'p03', 'p05', 'p06', 'p07', 'p09' ]);
	assert.equal(list.total, 31);
	assert.deepEqual(item(t, 'Peers online'), { label: 'Peers online', value: 30, max: 40 });
	assert.deepEqual(model.tile(t).items.find(x => x.rows).more, 23);
});

test('tailscale tile: a device of someone this router is shared to (ShareeNode) is not counted, named or listed, as tailscale status hides it', { skip: NO_SOCKET }, () => {
	const sharee = (o) => Object.assign({ ID: 'nSharee', DNSName: 'aardvark.other-tailnet.ts.net.', HostName: 'aardvark', Online: true, ShareeNode: true,
		TailscaleIPs: [ '198.51.100.99', '2001:db8:7a::99' ] }, o);
	const [ plain, shared, exitShared, notShared ] = tiles([
		{ status: status(s => { s.Peer = { a: { ID: 'n1', DNSName: 'kite.ts.net.', Online: true, TailscaleIPs: [ '198.51.100.31' ] } }; delete s.ExitNodeStatus; }) },
		{ status: status(s => { s.Peer = { a: { ID: 'n1', DNSName: 'kite.ts.net.', Online: true, TailscaleIPs: [ '198.51.100.31' ] }, z: sharee() }; delete s.ExitNodeStatus; }) },
		/* the exit node's id is the sharee's: no peer of the tailnet has it, so it goes unnamed */
		{ status: status(s => { s.Peer = { z: sharee() }; s.ExitNodeStatus = { ID: 'nSharee', Online: true }; }) },
		/* ShareeNode other than true is an ordinary peer */
		{ status: status(s => { s.Peer = { z: sharee({ ShareeNode: false }) }; delete s.ExitNodeStatus; }) }
	]);
	assert.deepEqual(shared, plain, 'as if it were not there');
	assert.deepEqual([ item(shared, 'Peers online'), item(shared, 'Devices online').total ], [ { label: 'Peers online', value: 1, max: 1 }, 2 ]);
	for (const t of [ shared, exitShared ]) for (const bad of [ 'aardvark', '198.51.100.99', '2001:db8:7a::99' ]) assert.ok(!JSON.stringify(t).includes(bad), bad);
	assert.deepEqual([ item(exitShared, 'Exit node'), item(exitShared, 'Peers online') ], [ { label: 'Exit node', text: '—' }, { label: 'Peers online', value: 0 } ]);
	assert.deepEqual(item(notShared, 'Devices online').rows[1], [ 'aardvark', '198.51.100.99', '2001:db8:7a::99' ]);
	/* the fixture has one: shrike, online */
	assert.ok(Object.values(STATUS.Peer).some(p => p.ShareeNode === true && p.Online === true && p.HostName === 'shrike'));
});

/* #194: the subnets other devices route for the tailnet, a second list
   after the devices: each prefix over the name of the device that serves
   it, the devices by name and a device's routes as it lists them. Of
   peers that are online only, as the devices' list; never a sharee's,
   an exit route or what is no prefix; and a name only where the device
   has one of the form (else its address, else the prefix alone) */
test('tailscale tile: the subnets other devices route, each over its device\'s name; online peers\' only, eight sent and the rest counted', { skip: NO_SOCKET }, () => {
	const peer = (o) => Object.assign({ ID: 'n' + o.DNSName, Online: true, TailscaleIPs: [ '198.51.100.40' ] }, o);
	const [ none, some, many ] = tiles([
		{ status: status(s => { for (const p of Object.values(s.Peer)) delete p.PrimaryRoutes; }) },
		{ status: status(s => { delete s.ExitNodeStatus; s.Peer = {
			a: peer({ DNSName: 'wren.ts.net.', PrimaryRoutes: [ '203.0.113.64/26', '0.0.0.0/0', '::/0', 'x/8', '2001:db8:9::/48' ] }),
			b: peer({ DNSName: 'Dove.ts.net.', PrimaryRoutes: [ '203.0.113.0/26' ] }),
			c: peer({ DNSName: 'gone.ts.net.', Online: false, PrimaryRoutes: [ '203.0.113.128/26' ] }),
			d: peer({ DNSName: 'guest.other.ts.net.', ShareeNode: true, PrimaryRoutes: [ '203.0.113.192/26' ] }),
			e: peer({ DNSName: '', HostName: '<img src=x onerror=alert(1)>', PrimaryRoutes: [ '2001:db8:8::/48' ] }),
			f: peer({ DNSName: '', HostName: '<b>', TailscaleIPs: [], PrimaryRoutes: [ '2001:db8:7::/48' ] }),
			g: peer({ DNSName: 'idle.ts.net.', PrimaryRoutes: null })
		}; }) },
		{ status: status(s => { delete s.ExitNodeStatus; s.Peer = { a: peer({ DNSName: 'wren.ts.net.', PrimaryRoutes: Array.from({ length: 12 }, (_, i) => '203.0.113.' + i * 16 + '/28') }) }; }) }
	]);
	assert.equal(item(none, 'Routes from other devices'), undefined, 'no list without one');
	assert.deepEqual(item(none, 'Subnet routes'), { label: 'Subnet routes', text: '192.0.2.0/24' }, 'this router\'s own stay where they were');
	assert.deepEqual(item(some, 'Routes from other devices'), { label: 'Routes from other devices', total: 5, rows: [
		[ '2001:db8:7::/48' ], [ '2001:db8:8::/48', '198.51.100.40' ], [ '203.0.113.0/26', 'Dove' ], [ '203.0.113.64/26', 'wren' ], [ '2001:db8:9::/48', 'wren' ] ] });
	for (const bad of [ '203.0.113.128/26', '203.0.113.192/26', 'gone', 'guest', '<', '0.0.0.0/0' ]) assert.ok(!JSON.stringify(item(some, 'Routes from other devices')).includes(bad), bad);
	/* the last of a tile's items, after the devices: a dashboard before 1.3.1 keeps its first list */
	assert.deepEqual(some.items.slice(-2).map(x => x.label), [ 'Devices online', 'Routes from other devices' ]);
	assert.deepEqual([ item(many, 'Routes from other devices').rows.length, item(many, 'Routes from other devices').total ], [ 8, 12 ]);
	/* the dashboard takes both lists, and counts what the second did not send */
	assert.deepEqual(model.tile(many).items.filter(x => x.rows).map(x => [ x.label, x.rows.length, x.more ]), [ [ 'Devices online', 2, 0 ], [ 'Routes from other devices', 8, 4 ] ]);
});

/* a device's routes past its sixteenth are still routes: every prefix of
   the form counts, wherever it is in the list, so "+n more" is what is
   left; eight are sent, and this router's own line stays as it was */
test('tailscale tile: every route of a device counts, past its sixteenth too; eight are sent', { skip: NO_SOCKET }, () => {
	const peer = (o) => Object.assign({ ID: 'n' + o.DNSName, Online: true, TailscaleIPs: [ '198.51.100.40' ] }, o);
	const hosts = (n, at) => Array.from({ length: n }, (_, i) => '203.0.113.' + ((at || 0) + i) + '/32');
	const [ one, late, two, own ] = tiles([
		{ status: status(s => { delete s.ExitNodeStatus; s.Peer = { a: peer({ DNSName: 'wren.ts.net.', PrimaryRoutes: hosts(17) }) }; }) },
		/* what is no route does not count, and does not take a route's place: 16 of those, then five routes */
		{ status: status(s => { delete s.ExitNodeStatus; s.Peer = { a: peer({ DNSName: 'wren.ts.net.',
			PrimaryRoutes: [ '0.0.0.0/0', '::/0', 'x/8', 7, null, '192.0.2.0', '198.51.100.0/33', '2001:db8:2::/129' ].concat([ '0.0.0.0/0', '::/0', 'x/8', 7, null, '192.0.2.0', '198.51.100.0/33', '2001:db8:2::/129' ], hosts(5)) }) }; }) },
		{ status: status(s => { delete s.ExitNodeStatus; s.Peer = {
			a: peer({ DNSName: 'wren.ts.net.', PrimaryRoutes: hosts(40, 100) }),
			b: peer({ DNSName: 'dove.ts.net.', PrimaryRoutes: hosts(3) }),
			c: peer({ DNSName: 'gone.ts.net.', Online: false, PrimaryRoutes: hosts(30, 50) })
		}; }) },
		{ status: status(s => { s.Peer = {}; s.Self.PrimaryRoutes = hosts(17); }) }
	]);
	const list = t => item(t, 'Routes from other devices');
	assert.deepEqual([ list(one).rows, list(one).total ], [ hosts(8).map(p => [ p, 'wren' ]), 17 ]);
	assert.deepEqual(model.tile(one).items.filter(x => x.rows).map(x => [ x.label, x.rows.length, x.more ]), [ [ 'Devices online', 2, 0 ], [ 'Routes from other devices', 8, 9 ] ], '+9 more: 17 less the eight shown');
	assert.deepEqual(list(late), { label: 'Routes from other devices', total: 5, rows: hosts(5).map(p => [ p, 'wren' ]) });
	assert.deepEqual([ list(two).rows, list(two).total ], [ hosts(3).map(p => [ p, 'dove' ]).concat(hosts(5, 100).map(p => [ p, 'wren' ])), 43 ], 'the devices by name; one that is offline has none');
	/* this router's own, on its line: as many as before */
	assert.deepEqual([ item(own, 'Subnet routes'), list(own) ], [ { label: 'Subnet routes', text: hosts(16).join(', ') }, undefined ]);
});

/* ------------------------------------------------------ the service */

/* The service as procd runs it, under doubles of ubus, uloop and
   vantage.tailnet (tests/ucode/tailnet-stubs: read() counts, tile() says
   which reading it was made of), its clock the uloop double's: the test
   swaps its now() in a copy's text. steps: the uloop double's */
function service(steps, defs) {
	const dir = mkTmp('vantage-tailscale-');
	const src = fs.readFileSync(SERVICE, 'utf8');
	const NOW = 'function now() {\n\tlet t = clock(true);\n\treturn t[0] * 1000 + int(t[1] / 1000000);\n}';
	assert.ok(src.includes(NOW), 'the clock swapped');
	fs.writeFileSync(path.join(dir, 'service.uc'), src.replace(NOW, 'function now() {\n\treturn global.NOW;\n}'));
	fs.writeFileSync(path.join(dir, 'steps.json'), JSON.stringify(steps));
	const r = spawnSync(UCODE, [ '-L', path.join(__dirname, 'ucode/tailnet-stubs'), '-D', 'CASES=' + path.join(dir, 'steps.json') ]
		.concat(...Object.entries(defs || {}).map(([ k, v ]) => [ '-D', k + '=' + v ]), [ path.join(dir, 'service.uc') ]), { encoding: 'utf8' });
	return { status: r.status, out: r.stdout ? JSON.parse(r.stdout) : null, err: r.stderr };
}

test('tailscale service: publishes vantage.tile.tailnet status alone; answers from memory, reads every 10 s while asked, a minute after the last call, then nothing', { skip: NO_UCODE }, () => {
	const call = { call: true }, wait = ms => ({ advance: ms });
	const r = service([ call, call, wait(10000), call, wait(120000), call, wait(30000), call, wait(600000) ]);
	assert.equal(r.status, 0, r.err);
	assert.deepEqual(r.out.published, [ { name: 'vantage.tile.tailnet', methods: [ 'status' ], args: [ { ubus_rpc_session: '' } ] } ], 'one object, one method; the session rpcd adds is named and never read');
	const answered = r.out.steps.filter(Boolean).map(x => x.reading);
	/* the first call reads; the second, at once, from memory; the ticks keep it fresh; after a minute without a call nothing more,
	   and a call then reads first (its reading was 60 s old) */
	assert.deepEqual(answered, [ 1, 1, 2, 9, 12 ]);
	assert.deepEqual(r.out.reads, [ 0, 10000, 20000, 30000, 40000, 50000, 60000, 70000, 130000, 140000, 150000, 160000, 170000, 180000, 190000, 200000, 210000, 220000 ]);
	assert.deepEqual([ r.out.made, r.out.live ], [ 2, 0 ], 'one timer each time someone looks, cancelled when nobody does');
	/* no one asks: nothing is read, no timer made */
	const idle = service([ wait(600000) ]);
	assert.deepEqual([ idle.out.reads, idle.out.made ], [ [], 0 ]);
	/* without ubus it ends, having read nothing */
	const none = spawnSync(UCODE, [ '-L', path.join(__dirname, 'ucode/tailnet-stubs'), '-D', 'NO_UBUS=1', '-D', 'CASES=/nonexistent', SERVICE ], { encoding: 'utf8' });
	assert.deepEqual([ none.status, none.stdout ], [ 1, '' ]);
});

test('tailscale service: one timer, armed again after each read, however long someone looks; cancelled when no one does, and one more when someone looks again', { skip: NO_UCODE }, () => {
	const call = { call: true }, wait = ms => ({ advance: ms }), timers = { timers: true };
	/* a dashboard open for two hours, asking every 10 s (360 reads), then on a Low-power router every 30 s */
	const steps = [ call, timers ];
	for (let i = 0; i < 720; i++) steps.push(wait(10000), call);
	steps.push(timers);
	for (let i = 0; i < 60; i++) steps.push(wait(30000), call);
	steps.push(timers, wait(120000), timers, call, timers, wait(30000), call, timers, wait(600000), timers);
	const r = service(steps);
	assert.equal(r.status, 0, r.err);
	const counts = r.out.steps.filter(x => x && x.made != null);
	assert.deepEqual(counts, [
		{ made: 1, live: 1 },     /* the first call arms it */
		{ made: 1, live: 1 },     /* two hours of ticks: the same one */
		{ made: 1, live: 1 },     /* and half an hour at 30 s */
		{ made: 1, live: 0 },     /* a minute without a call: cancelled */
		{ made: 2, live: 1 },     /* someone looks again: one new timer */
		{ made: 2, live: 1 },
		{ made: 2, live: 0 }
	]);
	/* it kept reading while asked: every 10 s, a read a call when a reading went stale */
	assert.ok(r.out.reads.length > 720, r.out.reads.length + ' reads');
	assert.ok(r.out.steps.filter(x => x && x.reading != null).every(x => x.at != null));
});

/* ------------------------------------- from the dashboard's poll to its model */

const REPLIES = {};
function loadView() {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const stubs = { view: { extend: p => p }, rpc: { declare: o => function(...args) { const f = REPLIES[o.object + ' ' + o.method]; return f ? f(o, ...args) : Promise.resolve(null); } },
		poll: { active: () => true }, ui: {}, dom: {} };
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	return new Function(...params, src)(...values);
}

test('tailscale tile: the dashboard finds it by the package\'s ACL group, asks it, and keeps its reading of the service\'s answer', { skip: NO_SOCKET }, async () => {
	const r = await ask(json(STATUS));
	const view = loadView(), self = Object.create(view);
	/* the session's ACL as rpcd answers it to root, from the package's group */
	const acl = JSON.parse(fs.readFileSync(ACL, 'utf8'));
	const asked = [];
	const saved = { L: global.L, setTimeout: global.setTimeout };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.setTimeout = () => 0;
	try {
		REPLIES['session access'] = () => Promise.resolve({ 'access-group': { 'vantage-tile-tailnet': [ 'read' ] }, ubus: acl['vantage-tile-tailnet'].read.ubus });
		REPLIES['vantage.tile.tailnet status'] = (o, ...args) => { asked.push([ o.params || null, args, o.nobatch, o.reject ]); return Promise.resolve(r.reply); };
		const got = await self.askTiles();
		assert.deepEqual(Object.keys(got), [ 'tailnet' ]);
		assert.deepEqual(asked, [ [ null, [], true, true ] ], 'asked once, without arguments, in a request of its own');
		assert.deepEqual(got.tailnet.data, model.tile(RUNNING));
		assert.equal(got.tailnet.data.every, 10, 'asked again no sooner than 10 s on');
	} finally {
		global.L = saved.L; global.setTimeout = saved.setTimeout;
		for (const k of Object.keys(REPLIES)) delete REPLIES[k];
	}
});

/* -------------------------------------------- the replay's stand-in */

test('tailscale tile: the replay\'s stand-in answers the tile of the fixture\'s status, and nothing but status', { skip: NO_SOCKET }, () => {
	const standIn = require('../dev/replay/fixtures/tailscale/vantage.tile.tailnet-plugin.js');
	assert.equal(standIn.OBJECT, 'vantage.tile.tailnet');
	assert.deepEqual(standIn.call({}, 'status', {}), { result: [ 0, tiles([ { status: STATUS } ])[0] ] });
	assert.deepEqual(standIn.call({}, 'status', {}).result[1], RUNNING);
	assert.deepEqual(standIn.call({}, 'set', {}), { result: [ 3 ] });
});
