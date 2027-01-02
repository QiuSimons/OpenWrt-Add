'use strict';
/* Pieces of the dashboard view (view/vantage/overview.js) that take input
   from outside the device replies: the URL hash (deep links) and the
   history kept in sessionStorage. The view is loaded with stub LuCI
   modules; only the methods under test run. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { load, RES } = require('./luci-stub');

const REPLIES = {};
/* the view's `ui`: tests set ui.menu; by default LuCI's menu without the UPnP page (a poll asks it: askUpnp) */
const UI = { menu: { load: () => Promise.resolve(null) } };
/* LuCI's poll: tests pause it */
const POLL = { on: true, active() { return this.on; } };

function loadView(dom, rpc, more) {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const stubs = Object.assign({
		view: { extend: p => p },
		/* replies come from REPLIES['object method'](...args) when set,
		   else from REPLIES['*'] (a device that answers nothing); or
		   an rpc module of the test's */
		rpc: rpc || { declare: o => function(...args) { const f = REPLIES[o.object + ' ' + o.method] || REPLIES['*']; return f ? f(...args) : Promise.resolve(null); } },
		poll: POLL, ui: UI, dom: dom || {}
	}, more);
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1], dom ? { dom } : null));
	}
	return new Function(...params, src)(...values);
}

const view = loadView();

function withLocation(hash, fn) {
	const cleared = [];
	const saved = { location: global.location, history: global.history };
	global.location = { hash, pathname: '/cgi-bin/luci/admin/dashboard', search: '' };
	global.history = { replaceState: (s, t, url) => cleared.push(url) };
	try { return fn(cleared); }
	finally { global.location = saved.location; global.history = saved.history; }
}

function openFor(hash) {
	const self = Object.create(view);
	self.m = { radios: [ { id: 'radio0' }, { id: 'radio1' } ] };
	self.opened = [];
	self.openDrawer = function(kind, id) { this.opened.push([ kind, id ]); };
	return withLocation(hash, cleared => {
		self.openFromHash();
		return { opened: self.opened, cleared };
	});
}

test('deep links: a station MAC or a known radio opens its drawer', () => {
	assert.deepEqual(openFor('#client=00-00-5E-00-53-21').opened, [ [ 'client', '00:00:5e:00:53:21' ] ]);
	assert.deepEqual(openFor('#client=00%3A00%3A5e%3A00%3A53%3A21').opened, [ [ 'client', '00:00:5e:00:53:21' ] ]);
	assert.deepEqual(openFor('#radio=radio1').opened, [ [ 'radio', 'radio1' ] ]);
	assert.deepEqual(openFor('#uplink=anything').opened, [ [ 'uplink', '' ] ], 'a name the device has no line of: the main line');
	assert.deepEqual(openFor('#uplink').opened, [ [ 'uplink', '' ] ], 'the main line, whichever it is');
	assert.deepEqual(openFor('#device=%3Cb%3E').opened, [ [ 'device', 'device' ] ], 'device takes no id');
});

test('deep links: arbitrary text, unknown radios and bad escapes are dropped, not shown', () => {
	const lure = '#radio=URGENT%3A%20firmware%20compromised%20-%20re-enter%20password%20at%20http%3A%2F%2Fevil.example';
	for (const hash of [ lure, '#client=URGENT%3A%20call%20support', '#radio=radio9', '#client=%E0%A4%A', '#radio=%E2%80%AEevil',
		'#client=01-00-5E-00-53-21x', '#client=' + 'a'.repeat(300) ]) {
		let r;
		assert.doesNotThrow(() => { r = openFor(hash); }, hash);
		assert.deepEqual(r.opened, [], hash);
		assert.deepEqual(r.cleared, [ '/cgi-bin/luci/admin/dashboard' ], `${hash}: cleared from the address bar`);
	}
	/* hashes that are not deep links are left alone */
	for (const hash of [ '', '#', '#tab=wifi' ]) assert.deepEqual(openFor(hash), { opened: [], cleared: [] }, hash);
});

test('stored history: keys from sessionStorage cannot replace a prototype', () => {
	const savedL = global.L;
	global.L = { env: {} };
	const stored = JSON.stringify({ net: JSON.parse('{"__proto__":[[1,2,3]],"constructor":[[1,2,3]],"radio0":[[1,2,3]]}'), clients: {} });
	const saved = global.window;
	global.window = {
		sessionStorage: { getItem: () => stored, setItem() {} },
		localStorage: { getItem: () => null, setItem() {} }
	};
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const net = self.st.hist.net;
		assert.equal(Object.getPrototypeOf(net), null);
		assert.ok(Object.prototype.hasOwnProperty.call(net, '__proto__'), 'kept as an ordinary key');
		assert.equal(typeof net.map, 'undefined', 'no Array methods through the prototype');
		assert.equal(self.st.rdnsOff, true, 'reverse DNS off without its group');
		for (const k of [ 'devRates', 'staRates', 'radioRates', 'ssidRates', 'isNew' ])
			assert.equal(Object.getPrototypeOf(self.st[k]), null, k);
	} finally {
		global.window = saved;
		global.L = savedL;
	}
});

test('saving a name: set_alias with the normalised MAC, names reloaded after every outcome', async () => {
	const calls = [];
	const self = Object.create(view);
	self.aliases = Object.create(null);
	let reloads = 0;
	self.loadAliases = () => { reloads++; return Promise.resolve({}); };
	const outcomes = [
		[ () => Promise.resolve({ ok: true, op: 'add', mac: '00:00:5e:00:53:21' }), true ],
		[ () => Promise.resolve({ ok: false, error: 'too-many' }), 'This device already stores 512 names; remove some first.' ],
		[ () => Promise.resolve({ ok: false, error: 'failed' }), 'The device could not write /etc/config/vantage.' ],
		[ () => Promise.resolve(6), false ],
		[ () => Promise.reject(new Error('RPCError')), false ]
	];
	for (const [ reply, want ] of outcomes) {
		REPLIES['luci.vantage set_alias'] = (...a) => { calls.push(a); return reply(); };
		const before = reloads;
		assert.deepEqual(await self.saveAlias('00-00-5E-00-53-21', 'TV', 'tv'), want);
		assert.equal(reloads, before + 1, 'aliases reloaded');
	}
	assert.deepEqual(calls[0], [ '00:00:5e:00:53:21', 'TV', 'tv' ]);
	/* removing a name, and an unknown icon: sent as empty strings */
	REPLIES['luci.vantage set_alias'] = (...a) => { calls.push(a); return Promise.resolve({ ok: true }); };
	await self.saveAlias('00:00:5e:00:53:21', 'TV', 'rocket');
	await self.saveAlias('00:00:5e:00:53:21', '', 'tv');
	assert.deepEqual(calls.slice(-2), [ [ '00:00:5e:00:53:21', 'TV', '' ], [ '00:00:5e:00:53:21', '', '' ] ]);
	/* refused before any call */
	const n = calls.length;
	assert.equal(typeof await self.saveAlias('01:00:5e:00:53:21', 'TV', null), 'string');
	assert.equal(typeof await self.saveAlias('00:00:5e:00:53:21', 'a\u202eb', null), 'string');
	assert.equal(calls.length, n);
	delete REPLIES['luci.vantage set_alias'];
});

test('wired-only: decided by an answered empty wireless status, never by a failed call', () => {
	const self = Object.create(view);
	self.st = { wireless: null };
	const m = radios => ({ radios: radios });
	let x = m([]);
	self.markWired(x, { wifi: null });
	assert.equal(x.wired, false, 'a failed call proves nothing');
	self.markWired(x = m([]), { wifi: {} });
	assert.equal(x.wired, true, 'answered, no radios');
	self.markWired(x = m([ { id: 'radio0' } ]), { wifi: { radio0: {} } });
	assert.equal(x.wired, false, 'radios appeared');
	self.markWired(x = m([]), { wifi: {} });
	assert.equal(x.wired, false, 'radios seen once keep the Wi-Fi layout');
	self.markWired(x = m([]), null);
	assert.equal(x.wired, false, 'a rebuild keeps the decision');
});

test('page links: a page LuCI keeps but marks unsatisfied (no block-mount) counts as absent', () => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const block = src.match(/var menuTree = null;\nfunction hasPage\(page\) \{[\s\S]*?\n\}\n/)[0];
	const hasPage = new Function('tree', block + 'menuTree = tree; return hasPage;');
	const node = (satisfied, children) => Object.assign({ satisfied }, children ? { children } : {});
	/* as LuCI's dispatcher serves it: every node carries satisfied */
	const tree = { children: { admin: node(true, {
		system: node(true, { system: node(true), mounts: node(false) }),
		network: node(false, { wireless: node(true) })
	}) } };
	const has = hasPage(tree);
	assert.equal(has([ 'admin', 'system', 'system' ]), true);
	assert.equal(has([ 'admin', 'system', 'mounts' ]), false, 'kept in the tree, but unsatisfied');
	assert.equal(has([ 'admin', 'network', 'wireless' ]), false, 'an unsatisfied parent hides its children');
	assert.equal(has([ 'admin', 'status', 'nowhere' ]), false, 'missing');
	/* no menu (the load failed): links stay */
	assert.equal(hasPage(null)([ 'admin', 'system', 'mounts' ]), true);
});

test('wired hosts: the path counts those downstream only; filters, search and sort', () => {
	const self = Object.create(view);
	const host = (mac, port, extra) => Object.assign({ mac, port, name: 'h' + mac.slice(-2), macLabel: mac.toUpperCase(), bridge: 'br-lan', network: 'lan',
		vlan: null, seen: 5, shared: false, peers: 1, speed: { mbps: 1000, duplex: 'full' }, ips: [], nameSourceLabel: 'MAC' }, extra);
	const hosts = [
		host('00:00:5e:00:53:01', 'lan2', { seen: 30 }),
		host('00:00:5e:00:53:02', 'lan1', { shared: true, peers: 2, seen: null }),
		host('00:00:5e:00:53:03', 'lan1', { shared: true, peers: 2, ips: [ '192.0.2.30' ] }),
		host('00:00:5e:00:53:04', 'eth0', { gateway: true })
	];
	self.m = { uplink: { dev: 'eth0', statsDev: 'eth0', port: 'eth0' }, wiredHosts: hosts, clients: [], radios: [ { id: 'radio0' } ] };
	self.st = { devRates: { lan2: { rx: 1000, tx: 3000 }, lan1: { rx: 5, tx: 5 } }, staRates: {}, radioInsights: {}, uplinkRate: null };
	self.el = { clients: { scrollIntoView() {} }, filter: {} };
	self.paintClients = () => {};
	self.ui = { kind: 'wired', chip: 'all', filter: '' };

	assert.deepEqual(self.wiredPorts(), [ 'lan1', 'lan2' ], 'the uplink\'s port leads to the gateway');
	/* the path's Wired branch: a node per downstream port, their hosts counted */
	const stub = () => ({ textContent: '', getAttribute() { return null; }, setAttribute() {} });
	const branch = { ssids: self.wiredPorts().map(port => ({ port, el: stub(), name: stub(), count: stub(), rate: stub() })), title: stub(), sub: stub() };
	self.updateWiredBranch(branch);
	assert.equal(branch.title.textContent, '3 devices');
	/* a bridge with several ports, the gateway's port unknown: the
	   counters' port is a guess, so only the gateway is left out */
	self.m.uplink = { dev: 'lan1', statsDev: 'lan1', port: null };
	assert.deepEqual(self.wiredPorts(), [ 'lan1', 'lan2' ]);
	hosts[3].gateway = false;
	assert.deepEqual(self.wiredPorts(), [ 'eth0', 'lan1', 'lan2' ]);
	hosts[3].gateway = true;

	assert.deepEqual(self.filterDefs().map(d => d.slice(0, 3)), [ [ 'all', 'All', 4 ], [ 'port:eth0', 'eth0', 1 ], [ 'port:lan1', 'lan1', 2 ], [ 'port:lan2', 'lan2', 1 ] ]);
	self.ui.chip = 'port:lan1';
	assert.deepEqual(hosts.filter(h => self.matches(h)).map(h => h.mac.slice(-2)), [ '02', '03' ]);
	self.ui.chip = 'all';
	self.ui.filter = '192.0.2.30';
	assert.deepEqual(hosts.filter(h => self.matches(h)).map(h => h.mac.slice(-2)), [ '03' ]);
	self.ui.filter = 'lan2';
	assert.deepEqual(hosts.filter(h => self.matches(h)).map(h => h.mac.slice(-2)), [ '01' ]);
	/* a VLAN as its tag says it (#232): that one's hosts, and "lan" finds no more than before */
	const found = q => { self.ui.filter = q; return hosts.filter(h => self.matches(h)).map(h => h.mac.slice(-2)); };
	const before = found('lan');
	hosts[1].vlan = 3; hosts[2].vlan = 30;
	assert.deepEqual([ 'vlan 3', 'VLAN3', 'vlan 30', 'vlan 4', 'vlan' ].map(found), [ [ '02' ], [ '02' ], [ '03' ], [], [] ]);
	assert.deepEqual(found('lan'), before);
	/* networks called after their VLANs: not every host on one of them with a 3 in it (its address, "lan3"); a name that says it is found, including UCI underscores and hyphens */
	const called = hosts.map(h => h.network), named = hosts[0].name;
	hosts[1].network = 'vlan3'; hosts[2].network = 'vlan30'; hosts[3].network = 'vlan10'; hosts[0].name = 'vlan 3 switch';
	assert.deepEqual([ 'vlan 3', 'vlan3', 'vlan  3', 'vlan 30', 'vlan 10' ].map(found), [ [ '01', '02' ], [ '01', '02' ], [ '01', '02' ], [ '03' ], [ hosts[3].mac.slice(-2) ] ]);
	hosts[1].network = 'vlan_3'; hosts[2].network = 'vlan_30'; hosts[0].name = 'switch-vlan-3';
	assert.deepEqual([ 'vlan 3', 'vlan_3', 'vlan 30' ].map(found), [ [ '01', '02' ], [ '01', '02' ], [ '03' ] ], 'UCI vlan_3 and hyphenated names match without pulling in vlan_30');
	hosts.forEach((h, i) => { h.network = called[i]; });
	hosts[0].name = named;
	hosts[1].vlan = hosts[2].vlan = null;
	/* a named port (config port): its chip goes by the name, and the name finds its hosts */
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan1', name: 'Upstairs access point' } ]);
	assert.deepEqual(self.filterDefs().map(d => d.slice(0, 2))[2], [ 'port:lan1', 'Upstairs access point' ]);
	self.ui.filter = 'upstairs';
	assert.deepEqual(hosts.filter(h => self.matches(h)).map(h => h.mac.slice(-2)), [ '02', '03' ]);
	self.portNames = null;
	self.ui.filter = '';

	assert.equal(self.portRate(hosts[0]).tx, 3000, 'alone on its port: the port\'s traffic is its own');
	assert.equal(self.portRate(hosts[1]), null, 'a shared port\'s traffic is nobody\'s');
	assert.equal(self.portRate(Object.assign({}, hosts[0], { mixed: true })), null, 'nor that of a port whose counters hold other networks\' traffic (#178)');
	assert.deepEqual([ self.sortValue(hosts[0], 'live'), self.sortValue(hosts[1], 'live') ], [ 4000, -1 ]);
	assert.deepEqual([ self.sortValue(hosts[0], 'link'), self.sortValue(hosts[1], 'link') ], [ 1000, -1 ]);
	assert.equal(self.sortValue(hosts[1], 'seen'), Infinity, 'a static entry sorts last');

	const saved = global.window;
	global.window = { matchMedia: () => ({ matches: true }) };
	try { self.showWired('lan1'); }
	finally { global.window = saved; }
	assert.deepEqual([ self.ui.kind, self.ui.chip, self.ui.filter ], [ 'wired', 'port:lan1', '' ]);
});

test('health checks about clients: several weak open their list, unless the layout hides it', () => {
	const self = Object.create(view);
	const opened = [];
	let shown = true;
	self.el = { clients: { scrollIntoView() {}, getClientRects: () => shown ? [ {} ] : [] }, filter: {} };
	self.paintClients = () => {};
	self.openDrawer = (kind, id) => opened.push(kind + ':' + id);
	self.ui = { kind: 'wired', chip: 'port:lan1', filter: 'x' };
	const saved = global.window;
	global.window = { matchMedia: () => ({ matches: true }) };
	try {
		self.openCheck({ client: 'aa', list: 'weak' });
		assert.deepEqual([ self.ui.kind, self.ui.chip, self.ui.filter, opened.length ], [ 'wifi', 'weak', '', 0 ]);
		shown = false;
		self.openCheck({ client: 'aa', list: 'weak' });
		self.openCheck({ client: 'bb', list: null });
	} finally { global.window = saved; }
	assert.deepEqual(opened, [ 'client:aa', 'client:bb' ]);
});

test('wired branch: each port node shows its traffic, all its hosts\' together', () => {
	const self = Object.create(view);
	const el = () => ({ textContent: '', attrs: {}, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = v; } });
	const node = port => ({ port, el: el(), name: el(), count: el(), rate: el() });
	const host = (mac, port, extra) => Object.assign({ mac, port, name: 'h' + mac.slice(-2), speed: { mbps: 1000 } }, extra);
	self.m = { wiredHosts: [
		host('00:00:5e:00:53:01', 'lan5', { shared: true, peers: 2 }),
		host('00:00:5e:00:53:02', 'lan5', { shared: true, peers: 2 }),
		host('00:00:5e:00:53:03', 'lan6')
	] };
	self.st = { devRates: { lan5: { rx: 3000, tx: 12345678 } } };
	const b = { ssids: [ node('lan5'), node('lan6') ], title: el(), sub: el() };
	self.updateWiredBranch(b);
	const [ shared, alone ] = b.ssids;
	/* full units: each its own where they differ */
	assert.deepEqual([ shared.name.textContent, shared.count.textContent, shared.rate.textContent ], [ 'lan5', '2 devices', '↓ 12.3 Mbit/s  ↑ 3 kbit/s' ]);
	assert.equal(shared.el.attrs.title, 'Show the devices on lan5\nPort total: ↓ 12.3 Mbit/s · ↑ 3 kbit/s');
	assert.deepEqual([ alone.name.textContent, alone.rate.textContent, alone.el.attrs.title ], [ 'lan6 · h03', '—', 'Show the devices on lan6' ], 'no counters yet: a dash, no total');
	assert.equal(b.sub.textContent, '↓ 12.3 Mbit/s  ↑ 3 kbit/s', 'both ways, as a port and an access point');
});

test('wired branch: hosts behind a paired access point count in its branch, not here; the access point itself goes by its pairing name', () => {
	const self = Object.create(view);
	const el = () => ({ textContent: '', attrs: {}, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = v; } });
	const node = port => ({ port, el: el(), name: el(), count: el(), rate: el() });
	const host = (mac, port, extra) => Object.assign({ mac, port, name: 'h' + mac.slice(-2), speed: { mbps: 1000 } }, extra);
	const behind = { id: '0123456789abcdef', name: 'ap-hall' };
	self.m = { wiredHosts: [
		host('00:00:5e:00:53:a1', 'lan1'),
		host('00:00:5e:00:53:31', 'lan1', { behind }),
		host('00:00:5e:00:53:32', 'lan1', { behind }),
		host('00:00:5e:00:53:a2', 'lan2'),
		host('00:00:5e:00:53:33', 'lan3')
	], apHosts: {
		'00:00:5e:00:53:a1': { id: '0123456789abcdef', name: 'ap-hall', port: 'lan1' },
		/* heard on another port than the one it was placed on: not named */
		'00:00:5e:00:53:a2': { id: 'fedcba9876543210', name: 'ap-den', port: 'lan4' }
	} };
	self.st = { devRates: {} };
	const b = { ssids: [ node('lan1'), node('lan2'), node('lan3') ], title: el(), sub: el() };
	self.updateWiredBranch(b);
	assert.deepEqual(b.ssids.map(n => n.name.textContent), [ 'lan1 · ap-hall', 'lan2 · ha2', 'lan3 · h33' ]);
	assert.equal(b.title.textContent, '3 devices', 'the two behind ap-hall are in its branch');
});

test('names beyond a poll: reverse DNS and the vendor table for wired hosts too', async () => {
	const self = Object.create(view);
	const asked = [];
	let ouiLoads = 0;
	REPLIES['network.rrdns lookup'] = (addrs) => { asked.push(...addrs); return Promise.resolve({ '192.0.2.40': 'nas.home.arpa' }); };
	const savedL = global.L;
	global.L = { require: () => { ouiLoads++; return Promise.resolve({}); }, resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	try {
		self.st = { rdns: {}, mdnsOff: true, mdnsAt: 0 };
		let rerendered = 0;
		self.rerender = () => { rerendered++; };
		/* no Wi-Fi clients at all: a router's wired hosts alone */
		self.resolveMore({ clients: [], wiredHosts: [ { mac: '00:00:5e:00:53:40', ips: [ '192.0.2.40' ], nameSource: 'mac' } ] });
		await new Promise(r => setTimeout(r, 0));
		assert.deepEqual(asked, [ '192.0.2.40' ], 'a wired host\'s address is looked up');
		assert.deepEqual(self.st.rdns['192.0.2.40'].name, 'nas.home.arpa');
		assert.equal(self.st.rdns['192.0.2.40'].mac, '00:00:5e:00:53:40', 'kept with the host it was asked for');
		assert.equal(ouiLoads, 1, 'a wired host known only by its MAC loads the vendor table');
		assert.ok(rerendered >= 1);
	}
	finally { global.L = savedL; delete REPLIES['network.rrdns lookup']; }
});

test('wired reply: hosts kept, a crowded bridge flagged, anything else read as none', async () => {
	const self = Object.create(view);
	const savedL = global.L;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	try {
		const host = { mac: '00:00:5e:00:53:01', port: 'lan1', bridge: 'br-lan', vlan: null, seen: 3 };
		const read = async reply => { REPLIES['luci.vantage wired'] = () => Promise.resolve(reply); const r = await self.fetch(); return [ r.fdb, r.fdbCrowded ]; };
		assert.deepEqual(await read({ hosts: [ host ] }), [ [ host ], false ]);
		assert.deepEqual(await read({ hosts: [], crowded: true }), [ [], true ]);
		assert.deepEqual(await read({ hosts: 'x', crowded: 'yes' }), [ [], false ]);
		assert.deepEqual(await read(null), [ [], false ]);
		REPLIES['luci.vantage wired'] = () => Promise.reject(new Error('ubus code 6'));
		const failed = await self.fetch();
		assert.deepEqual([ failed.fdb, failed.fdbCrowded ], [ [], false ], 'a failed call');
		assert.deepEqual(failed.neigh, []);
		/* the neighbours of the networks without a bridge (#178): kept, and handed to the model */
		const nb = { mac: '00:00:5e:00:53:61', dev: 'eth0', seen: 4 };
		REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [ host ], neighbours: [ nb ] });
		const raw = await self.fetch();
		assert.deepEqual([ raw.fdb, raw.neigh ], [ [ host ], [ nb ] ]);
		self.st = {};
		assert.equal(self.modelInput(raw).neigh, raw.neigh);
		REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [ host ], neighbours: 'x' });
		assert.deepEqual((await self.fetch()).neigh, [], 'anything else: none');
	}
	finally { global.L = savedL; delete REPLIES['luci.vantage wired']; }
});

/* iwinfo info costs the router 15-22 ms an interface: asked for a radio's
   first interface, and for another only until hostapd gives its BSSID;
   each reading stands for 30 s, unless the interface's state moves (its
   channel in hostapd's status, its radio in luci.vantage wireless) */
test('iwinfo info: once a radio, and for a network hostapd does not answer for; kept 30 s unless the state moves', async () => {
	const asked = [], hapdOff = new Set(), chan = {};
	let radioUp = true;
	const ifc = (ifname, mode) => ({ ifname, section: ifname, config: { mode: mode || 'ap', ssid: 'S-' + ifname } });
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({
		radio0: { up: true, config: { band: '2g' }, interfaces: [ ifc('wl0'), ifc('wl0-1'), ifc('wl0-sta', 'sta') ] },
		radio1: { up: radioUp, config: { band: '5g' }, interfaces: [ ifc('wl1') ] }
	});
	REPLIES['iwinfo info'] = device => { asked.push(device); return Promise.resolve({ channel: 6, bssid: '00:00:5E:00:53:0' + device.length }); };
	for (const ifn of [ 'wl0', 'wl0-1', 'wl0-sta', 'wl1' ])
		REPLIES['hostapd.' + ifn + ' get_status'] = () => (ifn === 'wl0-sta' || hapdOff.has(ifn)) ? Promise.reject(new Error('not found')) : Promise.resolve({ bssid: '00:00:5e:00:53:a' + ifn.length, ssid: 'S-' + ifn, channel: chan[ifn] || 1 });
	const self = Object.create(view);
	const savedL = global.L, now = Date.now;
	let t = 1e12;
	Date.now = () => t;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const poll = async ms => { t += ms; return self.fetch(); };
	try {
		let r = await poll(0);
		assert.deepEqual(asked.splice(0).sort(), [ 'wl0', 'wl0-1', 'wl0-sta', 'wl1' ], 'the first poll asks every interface');
		r = await poll(5e3);
		assert.deepEqual(asked.splice(0), [], 'then nothing for 30 s');
		assert.equal(r.iwinfo.wl0.channel, 6, 'the reading stands');
		assert.equal(r.hapdStatus['wl0-1'].bssid, '00:00:5e:00:53:a5', 'its BSSID comes from hostapd');
		assert.equal(r.iwinfo['wl0-1'], undefined, 'and not from its first poll\'s iwinfo, kept');
		assert.equal(r.iwinfo['wl0-sta'].channel, 6, 'one hostapd does not serve keeps its reading');
		await poll(25e3);
		assert.deepEqual(asked.splice(0).sort(), [ 'wl0', 'wl0-sta', 'wl1' ], 'after 30 s: a radio\'s first, and the one hostapd does not serve');
		/* hostapd reports wl1 on another channel: asked at the next poll */
		chan.wl1 = 44;
		await poll(5e3);
		assert.deepEqual(asked.splice(0), [], 'the new status is this poll\'s');
		await poll(5e3);
		assert.deepEqual(asked.splice(0), [ 'wl1' ], 'the channel moved: wl1 again');
		/* its radio goes down: asked at once */
		radioUp = false;
		await poll(5e3);
		assert.deepEqual(asked.splice(0), [ 'wl1' ], 'the radio went down: wl1 again');
		await poll(5e3);
		assert.deepEqual(asked.splice(0), [], 'and kept again');
		hapdOff.add('wl0-1');
		await poll(5e3);
		await poll(5e3);
		/* 30 s have passed for wl0 and wl0-sta as well */
		assert.deepEqual(asked.splice(0).sort(), [ 'wl0', 'wl0-1', 'wl0-sta' ], 'hostapd gone quiet: asked again');
	}
	finally {
		global.L = savedL; Date.now = now;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage wireless|iwinfo info|hostapd\.)/.test(k)) delete REPLIES[k];
	}
});

/* Low-power router (#101): the slow parts once every 30 s, their last
   replies in between; the rest every poll */
test('Low-power router: Wi-Fi state, temperatures, wired hosts, iwinfo and client capabilities once every 30 s', async () => {
	const count = {};
	const reply = (key, v) => { REPLIES[key] = (...a) => { count[key] = (count[key] || 0) + 1; return Promise.resolve(typeof v === 'function' ? v(...a) : v); }; };
	reply('luci.vantage wireless', { radio0: { up: true, config: { band: '2g' }, interfaces: [ { ifname: 'wl0', section: 'wl0', config: { mode: 'ap' } } ] } });
	reply('luci.vantage thermal', [ { zone: 'thermal_zone0', type: 'cpu', temp: 50000 } ]);
	reply('luci.vantage wired', { hosts: [ { mac: '00:00:5e:00:53:01', port: 'lan1', bridge: 'br-lan', seen: 1 } ] });
	reply('iwinfo info', { channel: 6 });
	reply('luci.vantage survey', [ { mhz: 2437, noise: -110 } ]);
	reply('iwinfo survey', [ { mhz: 2437, noise: 146 } ]);
	reply('hostapd.wl0 get_clients', { clients: {} });
	reply('hostapd.wl0 get_status', { bssid: '00:00:5e:00:53:aa' });
	reply('system info', {});
	const self = Object.create(view);
	const saved = { L: global.L, document: global.document, now: Date.now };
	let t = 1e12, power = 'low';
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: n => n === 'data-vt-power' ? power : null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const slowKeys = [ 'luci.vantage wireless', 'luci.vantage thermal', 'luci.vantage wired', 'luci.vantage survey', 'hostapd.wl0 get_clients' ];
	const slowCount = () => slowKeys.map(k => count[k] || 0);
	try {
		const first = await self.fetch();
		assert.deepEqual(slowCount(), [ 1, 1, 1, 1, 1 ]);
		t += 10e3;
		const kept = await self.fetch();
		assert.deepEqual(slowCount(), [ 1, 1, 1, 1, 1 ], 'not again within 30 s');
		assert.equal(count['system info'], 2, 'the rest every poll');
		assert.equal(count['hostapd.wl0 get_status'], 2);
		assert.deepEqual([ kept.wifi, kept.thermal, kept.fdb, kept.iwinfo, kept.hapd, kept.survey ], [ first.wifi, first.thermal, first.fdb, first.iwinfo, first.hapd, first.survey ], 'their last replies');
		assert.equal(count['iwinfo info'], 1);
		t += 20e3;
		await self.fetch();
		assert.deepEqual(slowCount(), [ 2, 2, 2, 2, 2 ], 'again after 30 s');
		assert.equal(count['iwinfo info'], 2);
		power = 'normal';
		t += 1e3;
		const off = await self.fetch();
		/* get_clients on its own rule: the same stations, asked a second ago */
		assert.deepEqual(slowCount(), [ 3, 3, 3, 3, 2 ], 'off: every poll, but get_clients (its stations did not change)');
		assert.deepEqual(off.hapd, first.hapd, 'client capabilities: the last answer');
		assert.equal(count['iwinfo info'], 2, 'iwinfo info on its own 30 s');
		assert.deepEqual(off.survey.wl0, [ { mhz: 2437, noise: -110 } ], 'the survey every poll');
		assert.equal(count['iwinfo survey'], undefined, 'never rpcd\'s iwinfo survey, which crashes rpcd on drivers other than nl80211\'s (#124)');
	}
	finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage (wireless|thermal|wired|survey)|iwinfo (info|survey)|hostapd\.|system info)/.test(k)) delete REPLIES[k];
	}
});

/* hostapd's get_clients gives what a station said when it joined (its
   capabilities, WPS name, MFP, WMM): asked again only when an interface's
   stations change, by the last poll's lists, or after HAPD_MS */
test('client capabilities: get_clients again only when an interface\'s stations change, or after 30 s', async () => {
	const count = {}, stations = { wl0: [], 'wl0.10': [], wl1: [] };
	let wl1Fails = false;
	const reply = (key, v) => { REPLIES[key] = (...a) => { count[key] = (count[key] || 0) + 1; return typeof v === 'function' ? v(...a) : Promise.resolve(v); }; };
	const sta = mac => ({ mac, signal: -50, rx: { bytes: 1, rate: 866700 }, tx: { bytes: 1, rate: 866700 } });
	let ifaces = [ { ifname: 'wl0', section: 'wl0', config: { mode: 'ap' }, vlans: [ 'wl0.10' ] } ];
	reply('luci.vantage wireless', () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: ifaces },
		radio1: { up: true, config: { band: '2g' }, interfaces: [ { ifname: 'wl1', section: 'wl1', config: { mode: 'ap' } } ] } }));
	reply('iwinfo assoclist', dev => Promise.resolve((stations[dev] || []).map(sta)));
	reply('hostapd.wl0 get_clients', { clients: {} });
	reply('hostapd.wl1 get_clients', () => wl1Fails ? Promise.reject(new Error('timeout')) : Promise.resolve({ clients: {} }));
	reply('hostapd.wl0 get_status', { bssid: '00:00:5e:00:53:aa' });
	reply('hostapd.wl1 get_status', { bssid: '00:00:5e:00:53:ab' });
	reply('system info', { uptime: 1 });
	const self = Object.create(view);
	const saved = { L: global.L, document: global.document, now: Date.now };
	let t = 1e12;
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const asked = () => [ count['hostapd.wl0 get_clients'] || 0, count['hostapd.wl1 get_clients'] || 0 ];
	const poll = async () => { t += 5e3; return self.fetch(); };
	try {
		const first = await self.fetch();
		assert.deepEqual(asked(), [ 1, 1 ], 'the first poll asks each interface');
		const same = await poll();
		assert.deepEqual(asked(), [ 1, 1 ], 'the same stations: not again');
		assert.deepEqual(same.hapd, first.hapd, 'their last answers');
		/* a station joins wl0's VLAN, whose capabilities come from wl0's answer (#164):
		   the poll that lists it, then wl0 at the next */
		stations['wl0.10'] = [ '00:00:5E:00:53:01' ];
		await poll();
		assert.deepEqual(asked(), [ 1, 1 ]);
		await poll();
		assert.deepEqual(asked(), [ 2, 1 ], 'wl0 again, for its VLAN\'s new station');
		await poll();
		assert.deepEqual(asked(), [ 2, 1 ], 'and kept again');
		/* after 30 s: both again */
		t += 20e3;
		await poll();
		assert.deepEqual(asked(), [ 3, 2 ]);
		/* a failed answer is not kept: asked again at the next poll */
		wl1Fails = true;
		await poll();
		await poll();
		assert.deepEqual(asked(), [ 3, 2 ], 'not due yet');
		stations.wl1 = [ '00:00:5E:00:53:02' ];
		await poll();
		await poll();
		assert.deepEqual(asked(), [ 3, 3 ], 'wl1\'s stations moved: asked, and it failed');
		wl1Fails = false;
		const back = await poll();
		assert.deepEqual(asked(), [ 3, 4 ], 'asked again at once');
		assert.deepEqual(back.hapd.wl1, { clients: {} });
		/* an interface that goes away is forgotten */
		await poll();
		assert.deepEqual(Object.keys(self.hapdAsk).sort(), [ 'wl0', 'wl1' ]);
		ifaces = [];
		await poll();
		assert.deepEqual(Object.keys(self.hapdAsk), [ 'wl1' ]);
	}
	finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage wireless|iwinfo assoclist|hostapd\.|system info)/.test(k)) delete REPLIES[k];
	}
});

/* an address handed to another client: its reverse DNS answer was the last holder's */
test('reverse DNS: an answer is its holder\'s for 10 minutes; an address that changed hands is asked again and a late answer dropped', async () => {
	const self = Object.create(view);
	const saved = { L: global.L, now: Date.now };
	let t = 1.8e12, rerendered = 0;
	Date.now = () => t;
	global.L = { require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const asked = [], answers = [];
	REPLIES['network.rrdns lookup'] = addrs => { asked.push(addrs.slice()); return new Promise(r => answers.push(r)); };
	const PRINTER = '00:00:5e:00:53:41', LAPTOP = '00:00:5e:00:53:42', IP = '192.0.2.44';
	const snap = mac => ({ clients: [ { mac, ips: [ IP ], nameSource: 'dhcp' } ], wiredHosts: [] });
	const answer = async v => { answers.shift()(v); await new Promise(r => setTimeout(r, 0)); };
	try {
		self.st = { rdns: Object.create(null), mdnsOff: true, mdnsAt: 0 };
		self.rerender = () => { rerendered++; };
		self.resolveMore(snap(PRINTER));
		assert.deepEqual(asked, [ [ IP ] ]);
		/* the laptop gets the address while the lookup is out */
		self.resolveMore(snap(LAPTOP));
		assert.equal(asked.length, 1, 'one lookup at a time');
		await answer({ [IP]: 'printer.lan' });
		assert.equal(self.st.rdns[IP], undefined, 'the late answer was for the last holder: dropped');
		assert.equal(rerendered, 0);
		self.resolveMore(snap(LAPTOP));
		assert.deepEqual(asked[1], [ IP ], 'and the address is asked for its new holder');
		await answer({ [IP]: 'laptop.lan' });
		assert.deepEqual([ self.st.rdns[IP].name, self.st.rdns[IP].mac, rerendered ], [ 'laptop.lan', LAPTOP, 1 ]);
		/* good for 10 minutes; asked again then, and shown while that call is out */
		const names = load('vantage.names');
		const shown = () => { const r = names.resolve({ mac: LAPTOP, ips: [ IP ], rdns: self.st.rdns, hint: { name: 'laptop-dhcp' } }); return [ r.source, r.name ]; };
		t += 9 * 60e3; self.resolveMore(snap(LAPTOP));
		assert.equal(asked.length, 2);
		t += 2 * 60e3; self.resolveMore(snap(LAPTOP));
		assert.equal(asked.length, 3, 'after 10 minutes');
		assert.deepEqual(shown(), [ 'dns', 'laptop' ], 'its name stays while it is asked');
		/* the call fails: the old name is not kept alive by it, the DHCP name shows,
		   and the address is asked again after 10 minutes, not at every poll */
		await answer(Promise.reject(new Error('XHR request timed out')));
		assert.deepEqual([ self.st.rdns[IP].name, self.st.rdnsOff, rerendered ], [ '', undefined, 2 ]);
		assert.deepEqual(shown(), [ 'dhcp', 'laptop-dhcp' ]);
		for (let i = 0; i < 9; i++) { t += 60e3; self.resolveMore(snap(LAPTOP)); }
		assert.equal(asked.length, 3, 'no lookup on the polls in between');
		t += 60e3; self.resolveMore(snap(LAPTOP));
		assert.equal(asked.length, 4);
		await answer({ [IP]: 'laptop.lan', '192.0.2.99': 'never-asked.lan' });
		assert.deepEqual([ shown(), rerendered ], [ [ 'dns', 'laptop' ], 3 ], 'with a fresh answer reverse DNS names it again, before DHCP');
		assert.equal(self.st.rdns['192.0.2.99'], undefined, 'only addresses that were asked');
		/* gone as well when the device answers and has no name for it any more */
		t += 10 * 60e3; self.resolveMore(snap(LAPTOP));
		await answer({});
		assert.deepEqual([ asked.length, shown(), rerendered ], [ 5, [ 'dhcp', 'laptop-dhcp' ], 4 ]);
		/* another holder with an answer kept: asked at once; "no name" does not last for the session either */
		t += 60e3; self.resolveMore(snap(PRINTER));
		assert.equal(asked.length, 6);
		assert.deepEqual([ self.st.rdns[IP].name, self.st.rdns[IP].mac ], [ '', PRINTER ]);
		await answer({});
		t += 60e3; self.resolveMore(snap(PRINTER));
		assert.equal(asked.length, 6);
		t += 10 * 60e3; self.resolveMore(snap(PRINTER));
		assert.equal(asked.length, 7);
		await answer({ [IP]: 'printer.lan' });
		assert.equal(self.st.rdns[IP].name, 'printer.lan');
	} finally { global.L = saved.L; Date.now = saved.now; delete REPLIES['network.rrdns lookup']; }
});

/* a dashboard on a device that stops answering (a reboot, a cable): every
   call fails, and LuCI's resolveDefault gives each its default */
test('a poll the device does not answer: the last snapshot stays with its age, the pill reconnects, and the next answer is live again', async () => {
	const saved = { L: global.L, document: global.document, window: global.window, now: Date.now };
	let t = 1.8e12, uptime = 20, reached = true, paints = 0;
	Date.now = () => t;
	const root = { attrs: {}, getAttribute: () => null, setAttribute(k, v) { this.attrs[k] = v; } };
	global.document = { hidden: false, documentElement: root };
	global.L = { env: { media: '/luci-static/bootstrap' }, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const calls = {
		'*': () => reached ? Promise.resolve(null) : Promise.reject(new Error('XHR request failed')),
		'system info': () => reached ? Promise.resolve({ uptime, localtime: t / 1000 }) : Promise.reject(new Error('XHR request failed'))
	};
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.paint = () => { paints++; };
		self.el = { live: { className: '', hidden: false, setAttribute(k, v) { this[k] = v; } }, liveText: { textContent: '' } };
		const poll = async ms => { t += ms; await self.refresh(); return [ self.el.live.className, self.el.liveText.textContent, self.m && self.m.device.uptime, paints ]; };
		assert.deepEqual(await poll(5000), [ '', '', 20, 1 ], 'a good poll: taken in and painted (paint, stubbed here, paints the pill)');
		const good = self.st.lastOk;
		assert.equal(good, t);
		/* every call fails */
		reached = false; uptime = 0;
		assert.deepEqual(await poll(5000), [ 'vt-livepill vt-live-err', 'Reconnecting… · 5 s ago', 20, 1 ], 'nothing is painted over the last snapshot');
		assert.equal(self.st.lastOk, good, 'not "Live": the last answer is as old as it is');
		assert.ok(self.st.lastErr instanceof Error);
		assert.equal(root.attrs['data-vt-live'], 'err');
		assert.deepEqual(await poll(60e3), [ 'vt-livepill vt-live-err', 'Reconnecting… · 1 min ago', 20, 1 ]);
		/* ubus' error code in the status' place is no answer either, nor is
		   an object without the uptime every answer carries */
		reached = true;
		for (const none of [ 6, {}, { localtime: t / 1000 }, { uptime: '20' }, { uptime: NaN }, [ 20 ], null ]) {
			calls['system info'] = REPLIES['system info'] = () => Promise.resolve(none);
			assert.deepEqual([ (await poll(5000))[0], self.m.device.uptime, self.st.lastOk ], [ 'vt-livepill vt-live-err', 20, good ], JSON.stringify(none));
		}
		/* back: the device restarted meanwhile */
		REPLIES['system info'] = () => Promise.resolve({ uptime: 3, localtime: t / 1000 });
		assert.deepEqual((await poll(5000)).slice(2), [ 3, 2 ]);
		assert.deepEqual([ self.st.lastOk, self.st.lastErr ], [ t, null ]);
		self.paintLive();
		assert.deepEqual([ self.el.live.className, self.el.liveText.textContent ], [ 'vt-livepill vt-live-ok', 'Live · just now' ]);

		/* a page opened on a device that does not answer its first poll is not live either */
		reached = false;
		REPLIES['system info'] = calls['*'];
		const cold = Object.create(view);
		const raw = await cold.fetch();
		assert.deepEqual([ raw.lost, raw.info ], [ true, {} ]);
		const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
		assert.ok(src.includes("if (data.raw && data.raw.lost) this.st.lastErr = new Error('no answer');\n\t\telse this.st.lastOk = Date.now();"), 'render() does not stamp it as answered');
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* what the last page saved must outlast a page opened while the device is away */
test('a page opened on a device that does not answer keeps the saved history and who is new; the first answer is the first poll', async () => {
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, reached = false, writes = 0;
	Date.now = () => t;
	const STA = '00:00:5e:00:53:01';
	/* this login's history, as the last page left it: a station's, the memory's, a line's last sample older than the chart shows */
	const kept = JSON.stringify({ sid: '', net: { 'up:wan': [ [ t - 6 * 60e3, 1000, 2000 ] ] }, cpu: [], mem: [ [ t - 10e3, 40 ] ],
		clients: { [STA]: [ [ t - 20e3, 50, 100, 200 ], [ t - 10e3, 52, 110, 210 ] ] } });
	const box = { v: kept };
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	global.window = { sessionStorage: { getItem: () => box.v, setItem(k, v) { writes++; box.v = v; } }, localStorage: { getItem: () => null, setItem() {} } };
	const answers = {
		'luci.vantage wireless': () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ { ifname: 'wl0', section: 'wl0', config: { mode: 'ap', ssid: 'S' } } ] } }),
		'system info': () => Promise.resolve({ uptime: 20, localtime: t / 1000 }),
		'iwinfo info': () => Promise.resolve({ channel: 36, bssid: '00:00:5E:00:53:A0' }),
		'iwinfo assoclist': () => Promise.resolve([ { mac: '00:00:5E:00:53:01', signal: -50, rx: { bytes: 1, rate: 866700 }, tx: { bytes: 1, rate: 866700 } } ]),
		'hostapd.wl0 get_clients': () => Promise.resolve({ clients: {} }),
		'hostapd.wl0 get_status': () => Promise.resolve({ bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 36, freq: 5180 })
	};
	const calls = { '*': () => reached ? Promise.resolve(null) : Promise.reject(new Error('XHR request failed')) };
	for (const k of Object.keys(answers)) calls[k] = (...a) => reached ? answers[k](...a) : Promise.reject(new Error('XHR request failed'));
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		assert.equal(self.st.clientHist[STA].length, 2, 'read back when the page opens');
		/* render() takes in the first poll's replies, whatever they are */
		const first = await self.fetch();
		assert.equal(first.lost, true);
		self.ingest(first);
		assert.deepEqual([ self.m.clients.length, self.m.device.uptime ], [ 0, null ], 'an empty page to show');
		assert.deepEqual([ writes, box.v === kept ], [ 0, true ], 'nothing written over what was saved');
		assert.deepEqual([ self.st.clientHist[STA].length, self.st.hist.net['up:wan'].length, self.st.hist.mem.length ], [ 2, 1, 1 ], 'nor dropped from what was read');
		assert.equal(self.st.presence, null, 'and nobody counted as there or not');
		/* the device answers: this poll is the first one */
		reached = true; t += 5000;
		self.ingest(await self.fetch());
		const c = self.m.clients[0];
		assert.deepEqual([ c.mac, c.isNew ], [ STA, false ], 'a station there at the first answer is not new');
		assert.equal(self.st.clientHist[STA].length, 3, 'its saved history goes on');
		assert.equal(writes, 1);
		assert.deepEqual(JSON.parse(box.v).clients[STA].map(p => p[0]), [ t - 25e3, t - 15e3 ], 'and is saved again (this poll\'s sample has no rate yet)');
		assert.equal(self.st.hist.net['up:wan'], undefined, 'an answered poll without that line drops its old history, as before');
		/* a station that arrives later is new */
		t += 5000;
		answers['iwinfo assoclist'] = () => Promise.resolve([ { mac: STA, signal: -50, rx: { bytes: 2 }, tx: { bytes: 2 } }, { mac: '00:00:5e:00:53:02', signal: -60, rx: { bytes: 1 }, tx: { bytes: 1 } } ]);
		self.ingest(await self.fetch());
		assert.deepEqual(self.m.clients.map(x => [ x.mac, x.isNew ]), [ [ STA, false ], [ '00:00:5e:00:53:02', true ] ]);
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* the history is read only by the next page load: it is written at the first answered poll, then at most every
   STORE_SAVE_MS, and when the page is hidden or left; never over what was saved with nothing new */
test('the saved history: written at the first answer, then every 30 s at most, and when the page is hidden or left', async () => {
	const saved = { L: global.L, window: global.window, document: global.document, now: Date.now };
	let t = 1.8e12, up = true, writes = 0;
	Date.now = () => t;
	const STA = '00:00:5e:00:53:01';
	const box = { v: null };
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	global.window = { sessionStorage: { getItem: () => box.v, setItem(k, v) { writes++; box.v = v; } }, localStorage: { getItem: () => null, setItem() {} } };
	let bytes = 1;
	const answers = {
		'luci.vantage wireless': () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ { ifname: 'wl0', section: 'wl0', config: { mode: 'ap', ssid: 'S' } } ] } }),
		'system info': () => Promise.resolve({ uptime: 20, localtime: t / 1000 }),
		'iwinfo info': () => Promise.resolve({ channel: 36, bssid: '00:00:5E:00:53:A0' }),
		'iwinfo assoclist': () => Promise.resolve([ { mac: '00:00:5E:00:53:01', signal: -50, rx: { bytes: bytes, rate: 866700 }, tx: { bytes: bytes, rate: 866700 } } ]),
		'hostapd.wl0 get_clients': () => Promise.resolve({ clients: {} }),
		'hostapd.wl0 get_status': () => Promise.resolve({ bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 36, freq: 5180 })
	};
	const calls = { '*': () => up ? Promise.resolve(null) : Promise.reject(new Error('XHR request failed')) };
	for (const k of Object.keys(answers)) calls[k] = (...a) => up ? answers[k](...a) : Promise.reject(new Error('XHR request failed'));
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const last = () => { const c = JSON.parse(box.v).clients[STA]; return c[c.length - 1][0]; };
		/* ten answered polls, 5 s apart: the first writes, and the one 30 s after it */
		for (let i = 0; i < 10; i++) {
			if (i) t += 5000;
			bytes += 125000;
			self.ingest(await self.fetch());
			if (i === 0) assert.equal(writes, 1, 'the first answer is written at once');
		}
		assert.equal(writes, 2, 'ten polls, two writes');
		const shown = last();
		assert.ok(self.st.clientHist[STA][self.st.clientHist[STA].length - 1][0] > shown, 'what came since is not saved yet');
		/* hidden or left: what came since */
		self.saveStore(true);
		assert.equal(writes, 3);
		assert.equal(last(), self.st.clientHist[STA][self.st.clientHist[STA].length - 1][0], 'the latest sample');
		self.saveStore(true);
		assert.equal(writes, 3, 'nothing new: nothing written');
		/* a lost poll adds nothing to save */
		up = false; t += 5000;
		self.ingest(await self.fetch());
		self.saveStore(true);
		assert.equal(writes, 3, 'a lost poll writes nothing');
		/* the page saves when it is hidden and when it is left, through the events themselves */
		const on = { window: {}, document: {} };
		global.window.addEventListener = (type, f) => { on.window[type] = f; };
		global.document = { hidden: false, addEventListener(type, f) { on.document[type] = f; } };
		self.watchStore();
		up = true; t += 5000; bytes += 125000;
		self.ingest(await self.fetch());
		assert.equal(writes, 3, 'within 30 s of the last write: not yet');
		on.document.visibilitychange();
		assert.equal(writes, 3, 'shown: nothing');
		global.document.hidden = true;
		on.document.visibilitychange();
		assert.equal(writes, 4, 'hidden: written');
		global.document.hidden = false;
		t += 5000; bytes += 125000;
		self.ingest(await self.fetch());
		on.window.pagehide();
		assert.equal(writes, 5, 'left: written');
		assert.equal(last(), self.st.clientHist[STA][self.st.clientHist[STA].length - 1][0]);
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* rpcd-mod-rrdns removed, or the grant taken away, while names are kept */
test('reverse DNS switched off mid-way: every kept answer is dropped, also those of earlier batches', async () => {
	const self = Object.create(view);
	const saved = { L: global.L, now: Date.now };
	let t = 1.8e12, rerendered = 0, gone = false;
	Date.now = () => t;
	global.L = { require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const asked = [];
	REPLIES['network.rrdns lookup'] = addrs => {
		asked.push(addrs.length);
		if (gone) return Promise.reject(new Error('RPC call to network.rrdns/lookup failed with ubus code 4: Object not found'));
		return Promise.resolve(Object.fromEntries(addrs.map(a => [ a, 'host-' + a.split('.')[3] + '.lan' ])));
	};
	const hex = n => n.toString(16).padStart(2, '0');
	/* more addresses than one lookup takes (64) */
	const m = { clients: Array.from({ length: 70 }, (x, i) => ({ mac: '00:00:5e:00:53:' + hex(i + 1), ips: [ '192.0.2.' + (i + 1) ], nameSource: 'dhcp' })), wiredHosts: [] };
	const flush = () => new Promise(r => setTimeout(r, 0));
	const names = load('vantage.names');
	const shown = i => { const r = names.resolve({ mac: m.clients[i].mac, ips: m.clients[i].ips, rdns: self.st.rdns, hint: { name: 'dhcp-' + (i + 1) } }); return [ r.source, r.name ]; };
	try {
		self.st = { rdns: Object.create(null), mdnsOff: true, mdnsAt: 0 };
		self.rerender = () => { rerendered++; };
		self.resolveMore(m); await flush();
		assert.deepEqual([ asked, Object.keys(self.st.rdns).length, shown(0), rerendered ], [ [ 64 ], 64, [ 'dns', 'host-1' ], 1 ]);
		/* the next poll asks for the rest, and the device has no such object any more */
		gone = true; t += 5000;
		self.resolveMore(m); await flush();
		assert.deepEqual(asked, [ 64, 6 ]);
		assert.equal(self.st.rdnsOff, true);
		assert.equal(Object.keys(self.st.rdns).length, 0, 'the first batch\'s names are not kept for ever');
		assert.deepEqual([ shown(0), shown(69), rerendered ], [ [ 'dhcp', 'dhcp-1' ], [ 'dhcp', 'dhcp-70' ], 2 ], 'the DHCP names show');
		t += 11 * 60e3; self.resolveMore(m); await flush();
		assert.deepEqual([ asked.length, Object.keys(self.st.rdns).length, rerendered ], [ 2, 0, 2 ], 'and nothing is asked or kept afterwards');
	} finally { global.L = saved.L; Date.now = saved.now; delete REPLIES['network.rrdns lookup']; }
});

/* Which failure of the lookup means "no object or no grant". The frames
   are what uhttpd sends back for a call: { result: [ status, data ] } or
   { error: { code, message } }; a function that throws is the request
   failing. Decoded twice: by the few lines of LuCI's rpc.js a declaration
   goes through, written out here, and by rpc.js itself from the rootfs
   dump (skipped without it), which must give the same. */
function frameRpc(frames) {
	const fail = (o, what) => Promise.reject(new Error('RPC call to ' + o.object + '/' + o.method + ' failed with ' + what));
	return { declare: o => function() {
		let f;
		try { f = frames[o.object + ' ' + o.method](); } catch (e) { return Promise.reject(e); }
		if (f.error) return fail(o, 'error ' + f.error.code + ': ' + f.error.message);
		if (o.reject && f.result[0] !== 0) return fail(o, 'ubus code ' + f.result[0] + ': ?');
		let ret = f.result.length > 1 ? f.result[1] : f.result[0];
		const want = o.expect ? Object.values(o.expect)[0] : undefined;
		if (o.expect && (ret == null || Object.prototype.toString.call(ret) !== Object.prototype.toString.call(want))) ret = want;
		return Promise.resolve(ret);
	} };
}
const RPC_JS = path.join(path.resolve(process.env.VANTAGE_ROOTFS || path.join(__dirname, '../../vantage-rootfs')), 'www/luci-static/resources/rpc.js');
const NO_RPC = fs.existsSync(RPC_JS) ? false : 'no rpc.js in the rootfs dump (set VANTAGE_ROOTFS)';
function luciRpc(frames) {
	const request = { post: (url, msg) => {
		let f;
		try { f = frames[msg.params[1] + ' ' + msg.params[2]](); } catch (e) { return Promise.reject(e); }
		return Promise.resolve({ ok: true, status: 200, json: () => Object.assign({ jsonrpc: '2.0', id: msg.id }, f) });
	} };
	return new Function('baseclass', 'request', fs.readFileSync(RPC_JS, 'utf8'))({ extend: p => p }, request);
}

async function rdnsFailures(makeRpc) {
	const saved = { L: global.L, now: Date.now };
	let t = 1.8e12;
	Date.now = () => t;
	/* the parts of LuCI's L rpc.js uses, and the view's */
	global.L = { env: {}, url: (...p) => '/' + p.join('/'), isObject: v => v != null && typeof v === 'object' && !Array.isArray(v),
		bind: (fn, self, ...args) => fn.bind(self, ...args), raise: (type, fmt, ...args) => { const e = new Error(fmt.format(...args)); e.name = type; throw e; },
		require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const frames = {}, flush = () => new Promise(r => setTimeout(r, 0));
	const A = { mac: '00:00:5e:00:53:41', ips: [ '192.0.2.41' ], nameSource: 'dhcp' }, B = { mac: '00:00:5e:00:53:42', ips: [ '192.0.2.42' ], nameSource: 'dhcp' };
	const jsonrpc = (code, message) => () => ({ error: { code, message } });
	try {
		const rview = loadView(null, makeRpc(frames));
		/* one client has a fresh name; the lookup for a second one fails */
		const run = async failure => {
			const self = Object.create(rview), asked = [];
			let rerendered = 0;
			self.st = { rdns: Object.create(null), mdnsOff: true, mdnsAt: 0 };
			self.rerender = () => { rerendered++; };
			frames['network.rrdns lookup'] = () => { asked.push('ok'); return { result: [ 0, { '192.0.2.41': 'a.lan', '192.0.2.42': 'b.lan' } ] }; };
			self.resolveMore({ clients: [ A ], wiredHosts: [] }); await flush();
			assert.deepEqual([ self.st.rdns['192.0.2.41'].name, rerendered ], [ 'a.lan', 1 ], 'an ordinary answer, as without the flag');
			t += 60e3;
			frames['network.rrdns lookup'] = () => { asked.push('failed'); return failure(); };
			self.resolveMore({ clients: [ A, B ], wiredHosts: [] }); await flush();
			const after = { off: self.st.rdnsOff === true, kept: Object.keys(self.st.rdns).sort().map(ip => ip + '=' + self.st.rdns[ip].name), rerendered };
			/* is it asked again: at the next poll, and once the answers are 10 minutes old */
			frames['network.rrdns lookup'] = () => { asked.push('again'); return { result: [ 0, {} ] }; };
			t += 60e3; self.resolveMore({ clients: [ A, B ], wiredHosts: [] }); await flush();
			const soon = asked.length;
			t += 10 * 60e3; self.resolveMore({ clients: [ A, B ], wiredHosts: [] }); await flush();
			return Object.assign(after, { asked: asked.join(' '), soon });
		};
		const OFF = { off: true, kept: [], rerendered: 2, asked: 'ok failed', soon: 2 };
		const SKIPPED = { off: false, kept: [ '192.0.2.41=a.lan', '192.0.2.42=' ], rerendered: 1, asked: 'ok failed again', soon: 2 };
		/* no object, no grant: off for the page, and no answer kept */
		assert.deepEqual(await run(() => ({ result: [ 4 ] })), OFF, 'ubus: not found');
		assert.deepEqual(await run(() => ({ result: [ 6 ] })), OFF, 'ubus: permission denied');
		assert.deepEqual(await run(jsonrpc(-32000, 'Object not found')), OFF, 'uhttpd: no such object');
		assert.deepEqual(await run(jsonrpc(-32002, 'Access denied')), OFF, 'uhttpd: access denied');
		/* anything else skips that batch: its name is cleared and asked again after 10 minutes,
		   the other client's fresh name stays, lookups stay on */
		assert.deepEqual(await run(jsonrpc(-32003, 'Timeout')), SKIPPED, 'uhttpd: the call timed out');
		assert.deepEqual(await run(jsonrpc(-32001, 'Session not found')), SKIPPED, 'uhttpd: no session');
		for (const status of [ 1, 2, 3, 5, 7, 9, 10 ])
			assert.deepEqual(await run(() => ({ result: [ status ] })), SKIPPED, 'ubus status ' + status + ' (7: timeout)');
		assert.deepEqual(await run(() => { throw new Error('XHR request timed out'); }), SKIPPED, 'the request itself');
	} finally { global.L = saved.L; Date.now = saved.now; }
}

test('reverse DNS: only "not found" and "permission denied" switch lookups off; a timeout or a network error skips that batch', () => rdnsFailures(frameRpc));
test('reverse DNS: the same through LuCI\'s own rpc.js', { skip: NO_RPC }, () => rdnsFailures(luciRpc));

/* the noise floor of the radio's channel, asked every poll (luci.vantage survey) */
test('the channel survey reaches the model: a radio\'s noise is the survey\'s, at the poll and when the page is rebuilt', async () => {
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, floor = -89;
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const calls = {
		'luci.vantage wireless': () => Promise.resolve({ radio0: { up: true, config: { band: '2g' }, interfaces: [ { ifname: 'wl0', section: 'wl0', config: { mode: 'ap', ssid: 'S' } } ] } }),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		/* iwinfo's own reading, older and another value */
		'iwinfo info': () => Promise.resolve({ channel: 6, frequency: 2437, noise: -95, bssid: '00:00:5E:00:53:A0' }),
		'iwinfo assoclist': () => Promise.resolve([]),
		'luci.vantage survey': () => Promise.resolve([ { mhz: 2412, noise: -70 }, { mhz: 2437, noise: floor } ]),
		'hostapd.wl0 get_clients': () => Promise.resolve({ clients: {} }),
		'hostapd.wl0 get_status': () => Promise.resolve({ bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 6, freq: 2437 })
	};
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.paint = () => {};
		const raw = await self.fetch();
		assert.deepEqual(raw.survey.wl0[1], { mhz: 2437, noise: -89 });
		assert.equal(self.modelInput(raw).survey, raw.survey, 'one input for both builds, the survey in it');
		self.ingest(raw);
		assert.equal(self.m.radios[0].noise, -89, 'the poll: the survey\'s, not iwinfo\'s -95');
		self.rerender();
		assert.equal(self.m.radios[0].noise, -89, 'and a rebuild (a name changed) keeps it');
		t += 5000; floor = -92;
		self.ingest(await self.fetch());
		assert.equal(self.m.radios[0].noise, -92, 'every poll');
		/* both builds through the one input */
		const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
		assert.equal(src.split('model.build(this.modelInput(raw))').length - 1, 2);
		assert.equal(src.split('model.build(').length - 1, 2, 'and no build beside them');
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

test('switch ports: LuCI is asked on the side for a switch with hosts behind it, at most every 30 s from the call; a failure is not known', async () => {
	const calls = [], STATE = [ { port: 1, link: true, speed: 1000, duplex: true } ];
	const lan = n => ({ num: n, role: 'lan', index: n + 1 });
	let answer = () => Promise.resolve({ result: STATE }), slow = 0;
	REPLIES['luci.vantage wired'] = () => Promise.resolve({
		hosts: [ { mac: '00:00:5e:00:53:11', port: 'eth1.1', bridge: 'br-lan', seen: 1 } ],
		switches: { 'eth1.1': { name: 'switch0', vlan: 1, ports: [ lan(0), lan(1) ] }, 'eth1.2': { name: 'switch1', vlan: 2, ports: [ lan(4) ] }, 'eth9': { name: 'bad name;', vlan: 3, ports: [] } }
	});
	REPLIES['luci getSwconfigPortState'] = name => { calls.push(name); return answer(); };
	/* the base replies take `slow` ms of the device's clock */
	REPLIES['system info'] = () => { t += slow; return Promise.resolve({}); };
	const flush = () => new Promise(r => setImmediate(r));
	const self = Object.create(view);
	const now = Date.now, savedL = global.L;
	let t = 1e12;
	Date.now = () => t;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const poll = async ms => { t += ms; const r = await self.fetch(); await flush(); return r; };
	try {
		const a = await poll(0);
		assert.deepEqual(calls, [ 'switch0' ], 'only the switch with hosts behind it');
		assert.equal(a.switches['eth1.1'].name, 'switch0');
		assert.equal(a.switchState.switch0, null, 'asked on the side: not waited for');
		assert.deepEqual((await poll(5e3)).switchState.switch0, STATE, 'the answer from the next poll');
		assert.deepEqual((await poll(24e3)).switchState.switch0, STATE, 'kept');
		assert.equal(calls.length, 1, 'not again within 30 s');
		await poll(1e3);
		assert.equal(calls.length, 2);

		/* 30 s from the call: base replies that took 10 s put the call 10 s
		   into the poll; 20 s after it, nothing is asked */
		slow = 10e3;
		await poll(30e3);
		slow = 0;
		assert.equal(calls.length, 3);
		await poll(20e3);
		assert.equal(calls.length, 3, 'counted from the call, not the poll');
		await poll(10e3);
		assert.equal(calls.length, 4);

		/* an error reply, no ports, or a failed call: not known (null), not
		   "every port down" */
		for (const bad of [ () => Promise.resolve({ error: 'No such switch' }), () => Promise.resolve({ result: [] }), () => Promise.reject(new Error('denied')) ]) {
			answer = bad;
			await poll(30e3);
			assert.equal((await poll(1e3)).switchState.switch0, null);
		}
		/* a call that never answers holds up no poll */
		answer = () => new Promise(() => {});
		const done = await Promise.race([ poll(30e3).then(() => 'polled'), new Promise(r => setTimeout(() => r('stuck'), 200)) ]);
		assert.equal(done, 'polled');
	} finally {
		Date.now = now;
		global.L = savedL;
		delete REPLIES['luci.vantage wired'];
		delete REPLIES['luci getSwconfigPortState'];
		delete REPLIES['system info'];
	}
});

test('switch ports: the first poll asks for a secondary PPPoE uplink without hosts on its switch', async () => {
	const calls = [];
	const route = metric => ({ target: '0.0.0.0', mask: 0, metric });
	const ifaces = [
		{ interface: 'wan', up: true, proto: 'dhcp', device: 'eth0', l3_device: 'eth0', route: [ route(10) ] },
		{ interface: 'backup', up: true, proto: 'pppoe', device: 'eth1.3', l3_device: 'pppoe-backup', route: [ route(20) ] },
		{ interface: 'lan', up: true, proto: 'static', device: 'eth1.1', l3_device: 'eth1.1', route: [] }
	];
	const state = [ { port: 0, link: true, speed: 1000, duplex: true } ];
	let reply;
	const pending = new Promise(resolve => { reply = resolve; });
	const reads = {
		'network.interface dump': () => Promise.resolve(ifaces),
		'network.device status': () => Promise.resolve({ 'eth1.3': { devtype: 'vlan', speed: '10000F' } }),
		'luci.vantage wired': () => Promise.resolve({ hosts: [], switches: {
			'eth1.1': { name: 'switch0', vlan: 1, ports: [ { num: 1 } ] },
			'eth1.3': { name: 'switch1', vlan: 3, ports: [ { num: 0 } ] }
		} }),
		'luci getSwconfigPortState': name => { calls.push(name); return pending; }
	};
	const self = Object.create(view), savedL = global.L;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	Object.assign(REPLIES, reads);
	try {
		const first = await self.fetch();
		assert.deepEqual(calls, [ 'switch1' ], 'the uplink switch is queued before there is a model');
		assert.equal(first.switchState.switch1, null, 'the first poll does not wait for the switch');
		reply({ result: state });
		await new Promise(resolve => setImmediate(resolve));
		const next = await self.fetch();
		assert.deepEqual(next.switchState.switch1, state, 'the reply is available on the second poll');
		assert.deepEqual(calls, [ 'switch1' ], 'the previous read is kept within the polling interval');
	} finally {
		global.L = savedL;
		for (const k of Object.keys(reads)) delete REPLIES[k];
	}
});

/* #83: with the Vantage theme installed but another one selected, the
   dashboard makes way for LuCI's own landing page. The dashboard alone
   (no theme package) works under any theme. */
test('neighbours: only those the last model took for wired hosts ask for a switch\'s state or a name (#178)', async () => {
	const calls = [], port = { num: 1, role: 'lan', index: 1 };
	/* the LAN on eth0.1 without a bridge; the WAN's gateway answers on eth0.2 */
	REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [],
		neighbours: [ { mac: '00:00:5e:00:53:21', dev: 'eth0.1', seen: 1 }, { mac: '00:00:5e:00:53:fe', dev: 'eth0.2', seen: 1 } ],
		switches: { 'eth0.1': { name: 'switch0', vlan: 1, ports: [ port ] }, 'eth0.2': { name: 'switch1', vlan: 2, ports: [ port ] } } });
	REPLIES['luci getSwconfigPortState'] = name => { calls.push(name); return Promise.resolve({ result: [] }); };
	const self = Object.create(view), savedL = global.L;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const flush = () => new Promise(r => setImmediate(r));
	try {
		await self.fetch(); await flush();
		assert.deepEqual([ calls, [ ...self.knownMacs ] ], [ [], [] ], 'before the first model: nothing asked for them');
		self.m = { routedDevs: [ 'eth0.1' ] };
		const raw = await self.fetch(); await flush();
		assert.deepEqual(calls, [ 'switch0' ], 'the switch the hosts are behind; not the one the gateway answers behind');
		assert.deepEqual([ ...self.knownMacs ], [ '00:00:5e:00:53:21' ], 'and a name only for a host of its own');
		assert.equal(raw.neigh.length, 2, 'the model still gets them all: it decides');
	} finally {
		global.L = savedL;
		delete REPLIES['luci.vantage wired'];
		delete REPLIES['luci getSwconfigPortState'];
	}
});

test('another theme: the dashboard steps aside only when the Vantage theme is installed', () => {
	const DASH = [ 'admin', 'status', 'dashboard' ], OVERVIEW = [ 'admin', 'status', 'overview' ];
	/* Vantage is the theme in use */
	assert.equal(view.asidePage('/luci-static/vantage', true, true, true), null);
	assert.equal(view.asidePage('/luci-static/vantage/', true, false, true), null, 'a trailing slash');
	/* another theme, Vantage's installed: LuCI's dashboard, else Status -> Overview */
	assert.deepEqual(view.asidePage('/luci-static/argon', true, true, true), DASH);
	assert.deepEqual(view.asidePage('/luci-static/argon', true, true, false), DASH);
	assert.deepEqual(view.asidePage('/luci-static/argon', true, false, true), OVERVIEW);
	assert.deepEqual(view.asidePage('/luci-static/bootstrap-dark', true, false, true), OVERVIEW);
	assert.deepEqual(view.asidePage('/luci-static/vantage-old', true, false, true), OVERVIEW, 'another name is another theme');
	/* neither page for this user: the dashboard, not an access error */
	assert.equal(view.asidePage('/luci-static/argon', true, false, false), null);
	/* the dashboard only: stays under any theme */
	assert.equal(view.asidePage('/luci-static/argon', false, true, true), null);
	assert.equal(view.asidePage('/luci-static/bootstrap', false, false, true), null);
	assert.equal(view.asidePage('/luci-static/argon', 'yes', true, true), null, 'only a yes from the probe counts');
	/* LuCI named no theme: no decision, as before */
	for (const media of [ undefined, null, '', '/', 42 ])
		assert.equal(view.asidePage(media, true, true, true), null, String(media));
	const a = view.asidePage('/luci-static/argon', true, true, true);
	a.push('x');
	assert.deepEqual(view.asidePage('/luci-static/argon', true, true, true), DASH, 'a fresh path each time');
});

const node = (satisfied, children) => Object.assign({ satisfied }, children ? { children } : {});
const menuWith = (dashboard, overview = node(true)) => ({ children: { admin: node(true, { status: node(true, Object.assign({ overview }, dashboard ? { dashboard } : {})) }) } });
const SCRIPT = { ok: true, status: 200, headers: { get: h => /^content-type$/i.test(h) ? 'application/javascript; charset=UTF-8' : null } };
const NOT_FOUND = { ok: false, status: 404, headers: { get: h => /^content-type$/i.test(h) ? 'text/html' : null } };
const HTML_200 = { ok: true, status: 200, headers: { get: h => /^content-type$/i.test(h) ? 'text/html; charset=UTF-8' : null } };

/* load() with media as L.env.media; theme: the reply to the theme probe
   (an object, or an Error to reject); menu: the menu tree, or null for a
   failed load. 'dashboard' when load() resolved, 'waiting' when it is
   still pending (it never resolves after location.replace) */
async function openDashboard(media, theme, menu) {
	const replaced = [], probes = [], asked = [];
	const saved = { L: global.L, fetch: global.fetch, window: global.window, menu: UI.menu };
	global.L = {
		env: { media, resource_version: '25.12-1' },
		resource: p => '/luci-static/resources/' + p,
		url: (...a) => '/cgi-bin/luci/' + a.join('/'),
		resolveDefault: (p, d) => Promise.resolve(p).catch(() => d)
	};
	global.fetch = (url, opts) => {
		if (url !== '/luci-static/resources/menu-vantage.js') return Promise.resolve({ ok: false, text: () => Promise.resolve('') });
		probes.push((opts && opts.method) || 'GET');
		return theme instanceof Error ? Promise.reject(theme) : Promise.resolve(theme);
	};
	global.window = { location: { replace: url => replaced.push(url) } };
	UI.menu = { load: () => menu ? Promise.resolve(menu) : Promise.reject(new Error('menu failed')) };
	REPLIES['system board'] = () => { asked.push('board'); return Promise.resolve({}); };
	try {
		const out = await Promise.race([ Object.create(view).load().then(() => 'dashboard'), new Promise(r => setTimeout(() => r('waiting'), 100)) ]);
		return { out, replaced, probes, asked };
	} finally {
		global.L = saved.L;
		global.fetch = saved.fetch;
		if (saved.window === undefined) delete global.window; else global.window = saved.window;
		UI.menu = saved.menu;
		delete REPLIES['system board'];
	}
}

test('another theme: load() decides before the dashboard asks for anything', async () => {
	const stays = { out: 'dashboard', replaced: [], asked: [ 'board' ] };
	const pick = r => ({ out: r.out, replaced: r.replaced, asked: r.asked });

	/* Vantage in use: no probe at all */
	let r = await openDashboard('/luci-static/vantage', SCRIPT, menuWith(node(true)));
	assert.deepEqual(pick(r), stays);
	assert.deepEqual(r.probes, [], 'nothing asked under Vantage');

	/* another theme with Vantage's installed: replaced, nothing of the dashboard loaded */
	r = await openDashboard('/luci-static/argon', SCRIPT, menuWith(node(true)));
	assert.deepEqual(pick(r), { out: 'waiting', replaced: [ '/cgi-bin/luci/admin/status/dashboard' ], asked: [] });
	assert.deepEqual(r.probes, [ 'HEAD' ]);
	r = await openDashboard('/luci-static/argon', SCRIPT, menuWith(null));
	assert.deepEqual(pick(r), { out: 'waiting', replaced: [ '/cgi-bin/luci/admin/status/overview' ], asked: [] }, 'no luci-mod-dashboard');
	r = await openDashboard('/luci-static/argon', SCRIPT, menuWith(node(false)));
	assert.deepEqual(r.replaced, [ '/cgi-bin/luci/admin/status/overview' ], 'luci-mod-dashboard, but not for this user');
	r = await openDashboard('/luci-static/argon', SCRIPT, null);
	assert.deepEqual(r.replaced, [ '/cgi-bin/luci/admin/status/overview' ], 'no menu: the page every LuCI has');
	assert.deepEqual(pick(await openDashboard('/luci-static/argon', SCRIPT, menuWith(null, node(false)))), stays, 'a user without Status -> Overview');

	/* the dashboard only, or no clear answer: the dashboard, as before */
	assert.deepEqual(pick(await openDashboard('/luci-static/argon', NOT_FOUND, menuWith(node(true)))), stays, '404');
	assert.deepEqual(pick(await openDashboard('/luci-static/bootstrap', HTML_200, menuWith(node(true)))), stays, 'an error page with 200');
	assert.deepEqual(pick(await openDashboard('/luci-static/argon', new TypeError('Failed to fetch'), menuWith(node(true)))), stays, 'no answer');
	r = await openDashboard(undefined, SCRIPT, menuWith(node(true)));
	assert.deepEqual([ pick(r), r.probes ], [ stays, [] ], 'no media');
});

test('another theme: the probed file is the theme package\'s alone, the target the app\'s menu entry', () => {
	const ROOT = path.join(__dirname, '..');
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /fetch\(L\.resource\('menu-vantage\.js'\)/);
	assert.ok(fs.existsSync(path.join(ROOT, 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js')), 'luci-theme-vantage ships it');
	assert.ok(!fs.existsSync(path.join(RES, 'menu-vantage.js')), 'luci-app-vantage must not');
	const menu = JSON.parse(fs.readFileSync(path.join(ROOT, 'luci-app-vantage/root/usr/share/luci/menu.d/zz-luci-app-vantage.json'), 'utf8'));
	assert.match(src, /var LUCI_DASHBOARD = \[ 'admin', 'status', 'dashboard' \];/);
	assert.equal(menu['admin/status/dashboard'].action.path, 'dashboard/index', 'luci-mod-dashboard\'s page');
	assert.equal(menu['admin/dashboard'].action.path, 'vantage/overview');
});

test('header: model and hostname once each, one of them when it holds the other', () => {
	const id = d => view.identity(d);
	assert.deepEqual(id({ model: 'Example AX3000', hostname: 'example-ax3000' }), [ 'Example AX3000' ]);
	assert.deepEqual(id({ model: 'Example AX3000', hostname: 'AX3000' }), [ 'Example AX3000' ], 'the model holds the hostname');
	assert.deepEqual(id({ model: 'AX3000', hostname: 'ax3000-attic' }), [ 'ax3000-attic' ], 'the hostname holds the model');
	assert.deepEqual(id({ model: 'Example AX3000', hostname: 'attic' }), [ 'Example AX3000', 'attic' ]);
	assert.deepEqual(id({ model: 'Example AX3000', hostname: null }), [ 'Example AX3000' ]);
	assert.deepEqual(id({ model: 'Example AX3000', hostname: '--' }), [ 'Example AX3000', '--' ], 'nothing to compare: both');
});

test('health: the theme\'s refresh dot hears a warning or an error, nothing else', () => {
	const saved = global.document;
	const root = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
	global.document = { documentElement: root };
	try {
		for (const [ level, want ] of [ [ 'ok', '' ], [ 'warn', 'warn' ], [ 'err', 'err' ], [ 'unknown', '' ], [ 'info', '' ] ]) {
			const self = Object.create(view);
			self.st = { summary: { level, headline: 'x' } };
			self.m = { clients: [], device: {}, wired: false };
			self.el = { orb: {}, headline: { textContent: '' }, subline: { textContent: '' } };
			self.identity = () => [];
			self.paintHead();
			assert.equal(self.el.orb.className, 'vt-orb vt-orb-' + level);
			assert.equal(root.attrs['data-vt-alert'], want, level);
		}
	} finally {
		if (saved === undefined) delete global.document; else global.document = saved;
	}
});

test('health: the theme\'s tab title hears how many checks warn or err, with the level and never without it', () => {
	const saved = global.document;
	const root = { attrs: {}, set: [], setAttribute(k, v) { this.attrs[k] = v; this.set.push(k); } };
	global.document = { documentElement: root };
	const insight = load('vantage.insight');
	const paint = summary => {
		const self = Object.create(view);
		self.st = { summary };
		self.m = { clients: [], device: {}, wired: false };
		self.el = { orb: {}, headline: { textContent: '' }, subline: { textContent: '' } };
		self.identity = () => [];
		root.set = [];
		self.paintHead();
		return [ root.attrs['data-vt-alert'], root.attrs['data-vt-alert-count'] ];
	};
	const check = level => ({ level });
	try {
		/* as insight.summary counts them: the warnings and the errors, not the notes */
		assert.deepEqual(paint(insight.summary([ check('ok'), check('warn'), check('info'), check('warn') ])), [ 'warn', '2' ]);
		assert.deepEqual(paint(insight.summary([ check('warn'), check('err'), check('err') ])), [ 'err', '3' ]);
		assert.deepEqual(paint(insight.summary([ check('err') ])), [ 'err', '1' ]);
		assert.deepEqual(root.set, [ 'data-vt-alert', 'data-vt-alert-count' ], 'both at every paint, so one never outlives the other');
		/* all fine: both empty, so the theme's title is the page's again */
		assert.deepEqual(paint(insight.summary([ check('ok'), check('info') ])), [ '', '' ]);
		assert.deepEqual(paint(insight.summary([])), [ '', '' ]);
		/* no count without a level, and none that is not above zero */
		assert.deepEqual(paint({ level: 'ok', count: 4, headline: 'x' }), [ '', '' ]);
		assert.deepEqual(paint({ level: 'warn', count: 0, headline: 'x' }), [ 'warn', '' ]);
		assert.deepEqual(paint({ level: 'warn', headline: 'x' }), [ 'warn', '' ]);
		assert.deepEqual(paint({ level: 'warn', count: '<b>', headline: 'x' }), [ 'warn', '' ]);
	} finally {
		if (saved === undefined) delete global.document; else global.document = saved;
	}
	/* the theme reads these two names (menu-vantage.js updateTitle, watchAlert) */
	const theme = fs.readFileSync(path.join(RES, '..', '..', '..', '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');
	assert.ok(theme.includes("alertMark(this.root.getAttribute('data-vt-alert'), this.root.getAttribute('data-vt-alert-count'))"));
	assert.ok(theme.includes("attributeFilter: [ 'data-vt-alert', 'data-vt-alert-count' ]"));
});

test('live pill: hidden age is idle, visible ages still update under either theme', () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	const api = Object.create(view);
	let now = 1800000000000;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { setAttribute() {} } };
	global.L = { env: { media: '/luci-static/vantage' } };
	api.st = { lastOk: now - 10000 };
	api.el = { live: { setAttribute(k, v) { this[k] = v; } }, liveText: { textContent: '' } };
	const render = () => { now += 1000; api.paintLive(); return [ api.el.liveText.textContent, api.el.live.title ]; };
	try {
		assert.deepEqual(render(), render(), 'no hidden one-second changes');
		assert.ok(api.el.live.hidden);
		api.st.lastErr = new Error('test');
		assert.notDeepEqual(render(), render(), 'reconnecting shows elapsed time');
		assert.equal(api.el.live.hidden, false);
		api.st.lastErr = null;
		global.L.env.media = '/luci-static/bootstrap';
		assert.notDeepEqual(render(), render(), 'Bootstrap shows elapsed time');
		assert.equal(api.el.live.hidden, false);
	} finally { global.L = saved.L; global.document = saved.document; Date.now = saved.now; }
});

test('live pill: under the Vantage theme only when not live; under another theme always', () => {
	const saved = { L: global.L, document: global.document };
	const pill = () => ({ className: '', hidden: false, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } });
	const root = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
	const run = (media, st) => {
		global.L = { env: { media } };
		global.document = { hidden: false, documentElement: root };
		const self = Object.create(view);
		self.st = Object.assign({ paused: false, lastErr: null, lastOk: Date.now() }, st);
		self.el = { live: pill(), liveText: { textContent: '' } };
		self.paintLive();
		return [ self.el.live.hidden, self.el.live.className ];
	};
	try {
		assert.deepEqual(run('/luci-static/vantage', {}), [ true, 'vt-livepill vt-live-ok' ], 'the theme\'s poll indicator says it');
		assert.deepEqual(run('/luci-static/vantage', { lastErr: new Error('x') }), [ false, 'vt-livepill vt-live-err' ]);
		assert.equal(root.attrs['data-vt-live'], 'err', 'the theme\'s refresh dot hears it');
		assert.deepEqual(run('/luci-static/vantage/', { paused: true }), [ false, 'vt-livepill vt-live-paused' ]);
		assert.deepEqual(run('/luci-static/bootstrap', {}), [ false, 'vt-livepill vt-live-ok' ]);
	} finally {
		global.L = saved.L;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

/* a dot animating out of sight is still ticked on the page's thread (the browser stops drawing it, not
   calculating it): the dots stand still while the network path is scrolled out of view */
test('flow dots: they stand still while the path is out of view, and the motion switch still rules', () => {
	const saved = { IntersectionObserver: global.IntersectionObserver };
	const anim = () => ({ state: 'running', play() { this.state = 'running'; }, pause() { this.state = 'paused'; } });
	const watchers = [];
	global.IntersectionObserver = class { constructor(cb) { this.cb = cb; watchers.push(this); } observe(el) { this.el = el; } disconnect() {} };
	try {
		const self = Object.create(view);
		const state = () => self.wireMap.a.anims.map(a => a.state);
		self.motionOn = true;
		self.el = { path: { id: 'path' }, root: { classList: { toggle() {} } } };
		self.wireMap = { a: { anims: [ anim(), anim() ], steps: [], speed: 1 } };
		self.clock = { raf: 0, timer: 0, last: 0 };
		self.watchPath();
		assert.equal(watchers.length, 1);
		assert.equal(watchers[0].el, self.el.path, 'it watches the path');
		watchers[0].cb([ { isIntersecting: false } ]);
		assert.deepEqual(state(), [ 'paused', 'paused' ], 'scrolled away');
		watchers[0].cb([ { isIntersecting: true } ]);
		assert.deepEqual(state(), [ 'running', 'running' ], 'seen again: from where they stood');
		/* the motion switch (paused page, another window's focus, Low-power router) still rules, in view or not */
		watchers[0].cb([ { isIntersecting: false } ]);
		self.setMotion(false);
		self.setMotion(true);
		assert.deepEqual(state(), [ 'paused', 'paused' ], 'motion on, still out of view: they stay put');
		watchers[0].cb([ { isIntersecting: true } ]);
		self.setMotion(false);
		assert.deepEqual(state(), [ 'paused', 'paused' ], 'in view, motion off');
		watchers[0].cb([ { isIntersecting: true } ]);
		assert.deepEqual(state(), [ 'paused', 'paused' ], 'coming into view does not start what the motion switch stopped');
		/* the last of several entries for the path is its state */
		self.setMotion(true);
		watchers[0].cb([ { isIntersecting: true }, { isIntersecting: false } ]);
		assert.deepEqual(state(), [ 'paused', 'paused' ]);
		/* a browser without the observer: the dots as they were */
		global.IntersectionObserver = undefined;
		const old = Object.create(view);
		old.el = { path: {} };
		old.watchPath();
		assert.equal(old.pathIo, undefined);
	} finally {
		if (saved.IntersectionObserver === undefined) delete global.IntersectionObserver; else global.IntersectionObserver = saved.IntersectionObserver;
	}
});

test('flow dots: dots built while the path is out of view start paused', () => {
	const saved = { E: global.E };
	const made = [];
	const anim = () => { const a = { state: 'running', playbackRate: 1, currentTime: 0, cancel() {}, pause() { this.state = 'paused'; }, play() { this.state = 'running'; } }; made.push(a); return a; };
	global.E = (tag, attrs) => ({ tag, attrs, animate: anim });
	try {
		const self = Object.create(view);
		self.motionOn = true;
		self.kickMotion = () => {};
		const wire = () => ({ d: 'M0', len: 160, samples: [ [ 0, 0, 0 ], [ 80, 0, 0 ], [ 160, 0, 0 ] ], dots: [], anims: [], steps: [],
			fw: { appendChild() {}, animate() {} } });
		self.pathSeen = false;
		self.buildDots(wire(), 1);
		assert.ok(made.length > 1, 'dots made');
		assert.ok(made.every(a => a.state === 'paused'), 'out of view: paused');
		made.length = 0;
		self.pathSeen = true;
		self.buildDots(wire(), 1);
		assert.ok(made.length > 1 && made.every(a => a.state === 'running'), 'in view: running');
		made.length = 0;
		self.pathSeen = undefined;
		self.buildDots(wire(), 1);
		assert.ok(made.every(a => a.state === 'running'), 'before the observer has said: in view');
	} finally {
		if (saved.E === undefined) delete global.E; else global.E = saved.E;
	}
});

/* a dot is a native animation like the pulses, stepped in the browser: about every 50 ms of wall time at its
   wire's speed, so it neither draws sixty frames a second nor wants a script to move it */
test('flow dots: native animations, a step every 50 ms of wall time at any speed, also after the wire changes speed', () => {
	const wires = load('vantage.wires');
	const saved = { E: global.E };
	const made = [];
	global.E = () => {
		const a = { playbackRate: 1, currentTime: 0, effect: { easing: null, updateTiming(t) { this.easing = t.easing; } }, cancel() {}, pause() {}, play() {} };
		return { animate: (kf, o) => { a.effect.easing = o.easing; a.opts = o; made.push(a); return a; } };
	};
	/* a dot's wall time between two steps, ms: its trip at the speed it plays, over its steps */
	const stepMs = (a, len) => wires.trip(len) / a.playbackRate / +/^steps\((\d+), jump-end\)$/.exec(a.effect.easing)[1];
	try {
		const self = Object.create(view);
		self.motionOn = true;
		self.kickMotion = () => {};
		const g = { d: 'M0', dotsFor: null, len: 160, samples: [ [ 0, 0, 0 ], [ 80, 0, 0 ], [ 160, 0, 0 ] ], dots: [], anims: [], steps: [], fw: { appendChild() {}, animate() {}, getAttribute() { return null; }, setAttribute() {} } };
		self.syncFlow(g, true, 1);
		assert.ok(made.length > 1);
		for (const a of made) {
			assert.equal(a.opts.iterations, Infinity);
			assert.ok(Math.abs(stepMs(a, 160) - 50) < 2, 'speed 1: about 50 ms a step, got ' + stepMs(a, 160));
		}
		/* busy: the same dots go faster, with the steps of their new speed */
		self.syncFlow(g, true, 3);
		assert.equal(made.length, g.anims.length, 'not rebuilt');
		for (const a of made) assert.ok(Math.abs(stepMs(a, 160) - 50) < 2, 'speed 3: about 50 ms a step, got ' + stepMs(a, 160));
		self.syncFlow(g, true, 2);
		for (const a of made) assert.ok(Math.abs(stepMs(a, 160) - 50) < 2, 'speed 2: about 50 ms a step, got ' + stepMs(a, 160));
	} finally {
		if (saved.E === undefined) delete global.E; else global.E = saved.E;
	}
});

/* the steps of every dot, on every wire, land on the same instants (multiples of 50 ms of the page's clock): one
   frame for all of them. Each dot's own phase would ask for a frame at nearly every refresh. */
test('flow dots: every dot of every wire steps on the same 50 ms grid, also after a speed change and a pause', () => {
	const savedE = global.E, savedDoc = global.document;
	/* 30 ms past a grid instant: the nearest one would be ahead of the clock */
	global.document = { timeline: { currentTime: 123480 } };
	const made = [];
	global.E = () => {
		const a = { playbackRate: 1, currentTime: 0, startTime: null, playState: 'running', effect: { updateTiming() {} },
			cancel() {}, pause() { this.playState = 'paused'; }, play() { this.playState = 'running'; this.startTime = 777.3; } };
		return { animate: () => { made.push(a); return a; } };
	};
	const wire = len => ({ d: 'M' + len, dotsFor: null, len, samples: [ [ 0, 0, 0 ], [ len / 2, 0, 0 ], [ len, 0, 0 ] ], dots: [], anims: [], steps: [],
		fw: { appendChild() {}, animate() {}, getAttribute() { return null; }, setAttribute() {} } });
	/* on the grid, and not ahead of the clock: the browser derives a dot's time as (clock - startTime) * rate, which
	   must not be below where the dot was put (a negative time draws nothing) */
	const onGrid = a => {
		const r = a.startTime % 50, now = global.document.timeline.currentTime;
		return (r < 1e-6 || 50 - r < 1e-6) && (now - a.startTime) * a.playbackRate >= a.currentTime - 1e-6;
	};
	try {
		const self = Object.create(view);
		self.motionOn = true;
		self.pathSeen = true;
		self.kickMotion = () => {};
		const g1 = wire(320), g2 = wire(700);
		self.syncFlow(g1, true, 1);
		self.syncFlow(g2, true, 3);
		assert.ok(g1.anims.length > 1 && g2.anims.length > 1);
		for (const a of g1.anims.concat(g2.anims)) assert.ok(onGrid(a), 'on the grid: ' + a.startTime);
		self.syncFlow(g1, true, 2);
		for (const a of g1.anims) assert.ok(onGrid(a), 'still, at the new speed: ' + a.startTime);
		/* a dot that is paused is left alone; playing it puts it back on the grid */
		self.wireMap = { a: g1, b: g2 };
		self.motionOn = false;
		self.syncDots();
		assert.ok(g1.anims.every(a => a.playState === 'paused'));
		self.motionOn = true;
		self.syncDots();
		for (const a of g1.anims.concat(g2.anims)) assert.ok(onGrid(a), 'playing again: ' + a.startTime);
		/* a wire without a finite length does not write NaN to playbackRate or easing */
		const badAnim = { playbackRate: 1, playState: 'running', play() {}, pause() {}, effect: { updateTiming() { throw new Error('must not update NaN steps'); } } };
		self.wireMap = { bad: { anims: [ badAnim ], steps: [], speed: 1 } };
		self.syncDots();
		assert.equal(badAnim.playbackRate, 1);
	} finally {
		if (savedE === undefined) delete global.E; else global.E = savedE;
		if (savedDoc === undefined) delete global.document; else global.document = savedDoc;
	}
});

test('motion clock: nothing to move, no frames asked; the backdrop alone keeps it running', () => {
	const frames = [], timers = [];
	const saved = global.window;
	global.window = { requestAnimationFrame: fn => frames.push(fn), setTimeout: fn => timers.push(fn), dispatchEvent() {} };
	try {
		const self = Object.create(view);
		self.motionOn = true;
		self.clock = { raf: 0, timer: 0, last: 0 };
		self.wireMap = {};
		self.backdrop = { drawing: false, wants() { return this.drawing; }, period() { return 50; }, frame() { return false; }, pause() {} };
		self.kickMotion();
		assert.equal(frames.length, 0, 'pulses and dots are the browser\'s: no clock for them');
		self.backdrop.drawing = true;
		self.kickMotion();
		assert.equal(frames.length, 1, 'a drawing backdrop starts it');
		frames.pop()(100);
		assert.equal(timers.length, 1, 'and it goes on');
	} finally { global.window = saved; }
});

test('paused from LuCI\'s indicator: the pill says so (once, under the Vantage theme) and nothing moves', () => {
	const saved = { L: global.L, document: global.document, window: global.window };
	const root = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
	/* the flow dots are native animations, paused and played with the motion;
	   the pulses (the ring, the beat) are CSS, stilled by .vt-still; the clock
	   (tickMotion) moves the backdrop while it draws, and stops when nothing
	   may move */
	const anim = () => ({ state: 'running', play() { this.state = 'running'; }, pause() { this.state = 'paused'; } });
	const frames = [], timers = [];
	global.window = { requestAnimationFrame: fn => frames.push(fn), setTimeout: fn => timers.push(fn), dispatchEvent() {} };
	const make = media => {
		global.L = { env: { media } };
		global.document = { hidden: false, documentElement: root };
		const self = Object.create(view);
		const cls = new Set();
		self.st = { paused: false, lastErr: null, lastOk: Date.now() };
		self.el = { live: { className: '', hidden: false, setAttribute() {} }, liveText: { textContent: '' },
			root: { classList: { toggle: (c, on) => on ? cls.add(c) : cls.delete(c) } } };
		self.wireMap = { a: { anims: [ anim(), anim() ], steps: [], speed: 1 } };
		self.clock = { raf: 0, timer: 0, last: 0 };
		self.backdrop = { paused: false, frames: 0, pause(on) { this.paused = on; }, wants() { return !this.paused; }, period() { return 50; }, frame() { this.frames++; return false; } };
		self.cls = cls;
		return self;
	};
	try {
		POLL.on = false;
		let self = make('/luci-static/vantage');
		self.paintLive();
		assert.equal(self.el.live.className, 'vt-livepill vt-live-paused');
		assert.equal(self.el.live.hidden, true, 'the theme\'s indicator already says Paused');
		assert.equal(self.el.liveText.textContent, 'Paused');
		assert.equal(root.attrs['data-vt-live'], 'paused');
		assert.ok(self.cls.has('vt-still'), 'the status circle stands still');
		assert.deepEqual(self.wireMap.a.anims.map(a => a.state), [ 'paused', 'paused' ], 'the flow dots stop where they are');
		assert.equal(frames.length, 0, 'the clock does not start');
		self.tickMotion(100);
		assert.deepEqual([ frames.length, timers.length, self.backdrop.frames ], [ 0, 0, 0 ], 'a tick moves nothing and asks for no frame');
		assert.equal(self.backdrop.paused, true, 'the backdrop keeps its last frame');
		POLL.on = true;
		self.paintLive();
		assert.equal(self.el.live.className, 'vt-livepill vt-live-ok');
		assert.ok(!self.cls.has('vt-still'));
		assert.deepEqual(self.wireMap.a.anims.map(a => a.state), [ 'running', 'running' ], 'and go on from there');
		assert.equal(frames.length, 1, 'the clock starts');
		frames.pop()(100);
		frames.pop() && assert.fail('a tick asks for its next frame through a timer, not at once');
		assert.equal(timers.length, 1, 'the next frame waits for the clock');
		self.tickMotion(150);
		assert.equal(self.backdrop.frames, 2, 'the backdrop goes on from there, a frame a tick');
		assert.equal(self.backdrop.paused, false);
		POLL.on = false;
		self = make('/luci-static/bootstrap');
		self.paintLive();
		assert.deepEqual([ self.el.live.hidden, self.el.liveText.textContent ], [ false, 'Paused' ], 'another theme: the pill says it');
	} finally {
		POLL.on = true;
		global.L = saved.L;
		if (saved.window === undefined) delete global.window; else global.window = saved.window;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

test('clients: a pick (filter, quick filter, Wi-Fi or wired) shows the new height at once; a poll keeps the hold', () => {
	const self = Object.create(view);
	let laid = 0;
	self.held = { clients: { h: 6000, since: 1 }, chart: { h: 300, since: 1 } };
	self.paintClients = () => {};
	self.scheduleLayout = () => { laid++; };
	self.el = { filter: { value: '' } };
	self.ui = { kind: 'wired', chip: 'all', filter: '' };
	self.setFilter('phone');
	assert.equal(self.held.clients, undefined, 'released');
	assert.ok(self.held.chart, 'other tiles keep theirs');
	assert.equal(laid, 1);
	self.held.clients = { h: 6000, since: 1 };
	self.pickClients();
	assert.equal(self.held.clients, undefined);
	/* the Wi-Fi/Wired switch and the quick filters go through pickClients */
	const src = dashboardSources();
	assert.match(src, /ui\.kind = k\[0\]; ui\.chip = 'all'; self\.pickClients\(\);/);
	assert.match(src, /ui\.chip = d\[0\]; self\.filterMenu\(false\); self\.pickClients\(\);/);
	assert.match(src, /'input': function\(ev\) \{ self\.ui\.filter = ev\.target\.value; self\.pickClients\(\); \}/);
});

test('deep links: moving from an open drawer to a client names the client', () => {
	const self = Object.create(view);
	self.ui = { drawer: { kind: 'radio', id: 'radio1' } };
	self.el = { drawer: { hidden: false } };
	let painted = 0;
	self.paintDrawer = () => { painted++; };
	self.paintClients = () => {};
	const cleared = withLocation('#radio=radio1', c => { self.openDrawer('client', '00:00:5e:00:53:21'); return c; });
	assert.deepEqual(cleared, [ '#client=00%3A00%3A5e%3A00%3A53%3A21' ]);
	assert.deepEqual(self.ui.drawer, { kind: 'client', id: '00:00:5e:00:53:21' });
	assert.equal(painted, 1);
});

/* a tree of { tag, attrs, children } from E() stubs, as text and classes */
function withDom(fn) {
	const saved = { E: global.E, document: global.document, L: global.L };
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/'), ...saved.L };
	const node = () => ({ setAttribute() {}, appendChild() {}, style: { setProperty() {} } });
	global.document = { createElementNS: node };
	global.E = (tag, attrs, children) => ({ tag, attrs: attrs || {}, children: [].concat(children == null ? [] : children), style: { setProperty() {} },
		classList: { add() {}, remove() {}, toggle() {} }, appendChild(c) { this.children.push(c); return c; } });
	try { return fn(); }
	finally {
		if (saved.E === undefined) delete global.E; else global.E = saved.E;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		if (saved.L === undefined) delete global.L; else global.L = saved.L;
	}
}
const texts = n => n == null || n === '' ? [] : typeof n === 'string' ? [ n ] : n.children ? n.children.flatMap(texts) : [];
const classes = n => n && typeof n === 'object' && n.children ? [ n.attrs && n.attrs['class'] ].concat(n.children.flatMap(classes)).filter(Boolean) : [];

test('names made up from the MAC: the plain name beside the MAC, no source badge; one line keeps the octets', () => {
	const self = Object.create(dview);
	const priv = { mac: '02:00:5e:00:53:11', macLabel: '02:00:5E:00:53:11', name: 'Private device 53:11', plainName: 'Private device',
		nameSource: 'private', nameSourceLabel: 'Private', secondary: '02:00:5E:00:53:11', icon: 'phone' };
	const named = Object.assign({}, priv, { name: 'phone', plainName: 'phone', nameSource: 'dhcp', nameSourceLabel: 'DHCP', secondary: '192.0.2.44' });
	const fTexts = n => n.text != null ? (n.text ? [ n.text ] : []) : n.childNodes.flatMap(c => typeof c === 'string' ? (c ? [ c ] : []) : fTexts(c));
	const fClasses = n => n.all().map(x => x.attrs.class).filter(Boolean);
	withFakeDom(() => {
		const row = self.whoCell(priv, []);
		assert.deepEqual(fTexts(row), [ 'Private device', '02:00:5E:00:53:11' ]);
		assert.ok(!fClasses(row).some(c => /vt-src/.test(c)), 'no PRIVATE badge');
		/* an address as the second line: the octets stay to tell it apart */
		assert.deepEqual(fTexts(self.whoCell(Object.assign({}, priv, { secondary: '192.0.2.50' }), [])), [ 'Private device 53:11', '192.0.2.50' ]);
		const who = self.drawerWho(priv);
		assert.deepEqual(fTexts(who[1]), [ 'Private device', '02:00:5E:00:53:11' ]);
		/* a real name keeps its source */
		assert.deepEqual(fTexts(self.whoCell(named, [])), [ 'phone', 'DHCP', '192.0.2.44' ]);
		assert.deepEqual(fTexts(self.drawerWho(named)[1]), [ 'phone', 'DHCP', '192.0.2.44' ]);
	});
});

/* other lines to the internet (#88): failover and mwan3 lines beside the main one */
const LINE = (iface, dev, metric) => ({ iface, l3dev: dev, dev, statsDev: dev, port: dev, proto: 'dhcp', up: true, carrier: true, speed: { mbps: 1000, duplex: 'full' },
	ipv4: [ '203.0.113.' + (metric + 2) + '/29' ], ipv6: [], gateway: '203.0.113.' + (metric + 1), defaultRoute: true, metric, dns: [], stats: { rx_bytes: 10, tx_bytes: 20 }, isWan: true, uptime: 60 });

test('other lines: in the path\'s key, one chart row each, every line\'s history by its interface', () => {
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10);
	self.m = { wired: true, networks: [ { name: 'lan', up: true } ], radios: [ { id: 'radio0', bandLabel: '5 GHz' } ], ssids: [], wiredHosts: [], uplink: wan, uplinks: [ wan ] };
	const one = self.heroKey();
	assert.deepEqual(self.extraLines(), []);
	assert.deepEqual(self.chartSeries().map(s => s.key), [ 'up:wan', 'radio0' ]);
	self.m.uplinks = [ wan, LINE('wanb', 'eth2', 20) ];
	assert.notEqual(self.heroKey(), one, 'a line that comes or goes rebuilds the path');
	assert.deepEqual(self.chartSeries().map(s => [ s.key, s.label, s.dn, s.up ]), [
		[ 'up:wan', 'Uplink eth1', 1, 2 ], [ 'up:wanb', 'Uplink eth2', 1, 2 ], [ 'radio0', '5 GHz radio', 2, 1 ] ]);
	self.m.wired = false;
	assert.match(self.heroKey(), /lines=wanb$/);
	/* the model caps the lines (model.MAX_LINES); no line: an empty row */
	assert.deepEqual(self.extraLines({ uplinks: null }), []);
	self.m.uplink = null;
	self.m.uplinks = [];
	assert.deepEqual(self.chartSeries().map(s => s.key), [ 'uplink', 'radio0' ]);
});

test('other lines: a deep link opens a line the device has, the main one by its name too; any other name opens the main one', () => {
	const at = (hash, uplinks) => {
		const self = Object.create(view);
		self.m = { radios: [], uplinks };
		self.opened = [];
		self.openDrawer = function(kind, id) { this.opened.push([ kind, id ]); };
		withLocation(hash, () => self.openFromHash());
		return self.opened;
	};
	const lines = [ LINE('wan', 'eth1', 10), LINE('wanb', 'eth2', 20) ];
	assert.deepEqual(at('#uplink=wanb', lines), [ [ 'uplink', 'wanb' ] ]);
	assert.deepEqual(at('#uplink=wan', lines), [ [ 'uplink', 'wan' ] ], 'the main line by its own name: that interface');
	assert.deepEqual(at('#uplink', lines), [ [ 'uplink', '' ] ]);
	assert.deepEqual(at('#uplink=%3Cb%3Ewanb', lines), [ [ 'uplink', '' ] ]);
	assert.deepEqual(at('#uplink=wanb', lines.slice(0, 1)), [ [ 'uplink', '' ] ], 'a line that is gone');
	/* the main line has an id no interface can have */
	const self = Object.create(view);
	self.ui = { drawer: { kind: 'radio', id: 'radio1' } };
	self.el = { drawer: { hidden: false } };
	self.paintDrawer = () => {};
	self.paintClients = () => {};
	assert.deepEqual(withLocation('', c => { self.openDrawer('uplink', ''); self.openDrawer('uplink', 'uplink'); return c; }), [ '#uplink', '#uplink=uplink' ]);
});

/* a node of the path as updateHero writes to it */
const pathEl = () => ({ textContent: '', attrs: {}, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; } });
const pathHero = lines => new Proxy({ lines: lines || [], radios: [] }, { get: (t, k) => k in t ? t[k] : (t[k] = pathEl()) });
const pathLine = id => ({ id, el: pathEl(), kicker: pathEl(), title: pathEl(),
	weight: pathEl(),
	dnVal: pathEl(), dnUnit: pathEl(), upVal: pathEl(), upUnit: pathEl(), linkMeta: pathEl() });
const LAN = { name: 'lan', proto: 'static', dev: 'br-lan', up: true, ipv4: '192.0.2.1/24' };

test('other lines: each node shows its name, its own address and live rates, wired into the device; the main one is marked', () => {
	const self = Object.create(view);
	const ln = pathLine;
	const wan = LINE('wan', 'eth1', 10), wanb = LINE('wanb', 'eth2', 20), lte = Object.assign(LINE('lte', 'wwan0', 30), { ipv4: [], gateway: null, carrier: false, speed: null });
	const h = pathHero([ ln('wanb'), ln('lte'), ln('gone') ]);
	self.hero = h;
	self.m = { wired: true, networks: [ LAN ], radios: [], ssids: [], wiredHosts: [], device: { model: 'Router', uptime: 1 }, uplink: wan, uplinks: [ wan, wanb, lte ] };
	self.st = { uplinkRate: { rx: 2e6, tx: 1e5 }, devRates: { eth2: { rx: 12345678, tx: 3000 }, wwan0: { rx: 0, tx: 0 } } };
	self.updateHero();
	assert.equal(h.gwKicker.textContent, 'wan', 'beside other lines the main one goes by its name');
	assert.deepEqual([ h.gwTitle.textContent, h.gw.attrs.title ], [ '203.0.113.12', 'Gateway 203.0.113.11' ], 'the main line: its own address, the gateway in the tooltip');
	const [ b, l ] = h.lines;
	assert.deepEqual([ b.kicker.textContent, b.title.textContent ], [ 'wanb', '203.0.113.22' ]);
	assert.deepEqual([ b.dnVal.textContent, b.dnUnit.textContent, b.upVal.textContent, b.upUnit.textContent ],
		[ '12.3', 'Mbit/s', '3', 'kbit/s' ], 'the label uses that line’s own download and upload');
	assert.equal(b.el.attrs.title, 'wanb · eth2 · 1 Gbit/s · full duplex · Gateway 203.0.113.21');
	assert.equal(b.el.attrs['class'], 'vt-node vt-node-gw vt-node-line');
	assert.deepEqual([ l.title.textContent, l.el.attrs.title ], [ 'wwan0', 'lte · wwan0' ], 'no address and no gateway: the device');
	assert.deepEqual([ l.dnVal.textContent, l.dnUnit.textContent, l.upVal.textContent, l.upUnit.textContent ],
		[ '0', 'bit/s', '0', 'bit/s' ], 'an idle line shows zero in both directions');
	assert.equal(l.el.attrs['class'], 'vt-node vt-node-gw vt-node-line vt-node-off', 'no carrier');
	assert.deepEqual([ b.active, l.active ], [ true, false ]);
	assert.equal(h.gwTag.textContent, 'default route');
	assert.equal(b.weight.hidden, true);
	wan.routeWeight = 2;
	wanb.routeWeight = 1;
	self.updateHero();
	assert.deepEqual([ h.gwTag.textContent, b.weight.textContent, b.weight.hidden, l.weight.hidden ],
		[ 'IPv4 weight 2', 'IPv4 weight 1', false, true ]);
	delete wan.routeWeight;
	delete wanb.routeWeight;
	self.updateHero();
	assert.deepEqual([ h.gwTag.textContent, b.weight.textContent, b.weight.hidden ], [ 'default route', '', true ]);
	/* one wire per line into the device, numbered for nesting */
	assert.deepEqual(self.wireList().filter(w => w.line != null).map(w => [ w.key, w.from === h.lines[w.line].el, w.to === h.ap, w.speed ]),
		[ [ 'l:wanb', true, true, 2 ], [ 'l:lte', true, true, 1 ], [ 'l:gone', true, true, 1 ] ]);
	/* a line with an address and no gateway (a point-to-point modem): its address, and no gateway in the tooltip */
	self.m.uplinks = [ wan, wanb, Object.assign({}, lte, { ipv4: [ '203.0.113.32/30' ] }) ];
	self.updateHero();
	assert.deepEqual([ l.title.textContent, l.el.attrs.title ], [ '203.0.113.32', 'lte · wwan0' ]);
	/* one line: the gateway's own kicker */
	h.lines = [];
	self.m.uplinks = [ wan ];
	self.updateHero();
	assert.equal(h.gwKicker.textContent, 'Internet');
});

test('the path: a line shows its own address and this device its LAN address; an access point shows its gateway as before (#88)', () => {
	const run = (m, lines) => {
		const self = Object.create(view), h = pathHero(lines);
		self.hero = h;
		self.m = Object.assign({ wired: true, networks: [ LAN ], radios: [], ssids: [], wiredHosts: [], device: { model: 'Router', uptime: 1 } }, m);
		self.st = { uplinkRate: null, devRates: {} };
		self.updateHero();
		return h;
	};
	const node = h => [ h.gwKicker.textContent, h.gwTitle.textContent, h.gwSub.textContent, h.gw.getAttribute('title'), h.apAddr.textContent ];
	const ln = pathLine;

	/* one line: its own address where the gateway was, the gateway in the tooltip, this device at its LAN address */
	const wan = Object.assign(LINE('wan', 'eth1', 10), { dns: [ '198.51.100.53' ] });
	assert.deepEqual(node(run({ uplink: wan, uplinks: [ wan ] })), [ 'Internet', '203.0.113.12', 'DNS 198.51.100.53', 'Gateway 203.0.113.11', '192.0.2.1' ]);

	/* two lines of one provider end at one gateway: told apart by their own addresses */
	const a = Object.assign(LINE('wan', 'pppoe-wan', 10), { proto: 'pppoe', ipv4: [ '198.51.100.7/32' ], gateway: '203.0.113.1' });
	const b = Object.assign(LINE('wan2', 'pppoe-wan2', 20), { proto: 'pppoe', ipv4: [ '198.51.100.9/32' ], gateway: '203.0.113.1' });
	const two = run({ uplink: a, uplinks: [ a, b ] }, [ ln('wan2') ]);
	assert.deepEqual([ two.gwTitle.textContent, two.lines[0].title.textContent ], [ '198.51.100.7', '198.51.100.9' ]);
	assert.deepEqual([ two.gw.attrs.title, two.lines[0].el.attrs.title ], [ 'Gateway 203.0.113.1', 'wan2 · pppoe-wan2 · 1 Gbit/s · full duplex · Gateway 203.0.113.1' ]);
	assert.equal(two.apAddr.textContent, '192.0.2.1');

	/* no network called lan: the first one that is up; none with an address: a dash, never the line's again */
	const nets = [ { name: 'guest', up: false, ipv4: '192.0.2.129/25' }, { name: 'home', up: true, ipv4: '192.0.2.65/26' } ];
	assert.equal(run({ uplink: wan, uplinks: [ wan ], networks: nets }).apAddr.textContent, '192.0.2.65');
	assert.equal(run({ uplink: wan, uplinks: [ wan ], networks: [] }).apAddr.textContent, '—');
	/* a LAN by another name beside a container bridge that sorts before it: the network the SSIDs and wired hosts are on */
	const beside = [ { name: 'docker', up: true, ipv4: '198.51.100.1/24' }, { name: 'home', up: true, ipv4: '192.0.2.65/26' }, { name: 'iot', up: true, ipv4: '192.0.2.129/26' } ];
	const at = extra => run(Object.assign({ uplink: wan, uplinks: [ wan ], networks: beside }, extra)).apAddr.textContent;
	assert.equal(at({}), '198.51.100.1', 'nothing known of any: the first that is up, as before');
	assert.equal(at({ wiredHosts: [ { mac: '00:00:5e:00:53:01', network: 'home' }, { mac: '00:00:5e:00:53:02', network: null } ] }), '192.0.2.65', 'its wired hosts');
	assert.equal(at({ ssids: [ { networks: [ 'home' ], clients: 0 } ] }), '192.0.2.65', 'an SSID on it, without clients');
	assert.equal(at({ ssids: [ { networks: [ 'iot' ], clients: 1 }, { networks: [ 'home' ], clients: 4 } ], wiredHosts: [ { network: 'iot' } ] }), '192.0.2.65', 'the one with more on it');
	assert.equal(at({ ssids: [ { networks: [ 'gone', 7 ], clients: 9 } ], wiredHosts: [ { network: 'gone' } ] }), '198.51.100.1', 'a network that is not there counts for nothing');
	assert.equal(at({ networks: beside.concat(LAN), wiredHosts: [ { network: 'home' } ] }), '192.0.2.1', 'lan by its name, whatever is on the others');

	/* a line without an IPv4 address of its own: its gateway, as before */
	const v6 = Object.assign(LINE('wan', 'eth1', 10), { ipv4: [], gateway: 'fe80::1' });
	assert.deepEqual(node(run({ uplink: v6, uplinks: [ v6 ] })), [ 'Internet', 'fe80::1', 'Reachability not probed', null, '—' ]);
	/* the same node over two polls: the line loses its address, and the tooltip goes with it */
	const again = Object.create(view), kept = pathHero();
	again.hero = kept;
	again.st = { uplinkRate: null, devRates: {} };
	again.m = { wired: true, networks: [ LAN ], radios: [], ssids: [], wiredHosts: [], device: { model: 'Router', uptime: 1 }, uplink: wan, uplinks: [ wan ] };
	again.updateHero();
	assert.equal(kept.gw.getAttribute('title'), 'Gateway 203.0.113.11');
	again.m = Object.assign({}, again.m, { uplink: v6, uplinks: [ v6 ] });
	again.updateHero();
	assert.deepEqual(node(kept), [ 'Internet', 'fe80::1', 'Reachability not probed', null, '—' ]);
	/* a gateway this device knows by name (a bridged WAN): the name under the line's own address, not instead of it */
	const named = { mac: '00:00:5e:00:53:fe', name: 'isp-box', nameSource: 'dhcp', port: 'wan', gateway: true };
	assert.deepEqual(node(run({ uplink: wan, uplinks: [ wan ], wiredHosts: [ named ] })).slice(0, 4), [ 'Internet', '203.0.113.12', 'isp-box', 'Gateway 203.0.113.11' ]);

	/* an access point: one line that is no WAN. The gateway by its name and address, its own address on its node, no tooltip */
	const lan = Object.assign(LINE('lan', 'br-lan', 0), { isWan: false, ipv4: [ '192.0.2.4/24' ], gateway: '192.0.2.1' });
	const gw = { mac: '00:00:5e:00:53:fe', name: 'home-router', nameSource: 'dhcp', port: 'lan1', gateway: true };
	assert.deepEqual(node(run({ wired: false, uplink: lan, uplinks: [ lan ], networks: [], wiredHosts: [ gw ] })), [ 'Gateway', 'home-router', '192.0.2.1', null, '192.0.2.4' ]);
	assert.deepEqual(node(run({ wired: false, uplink: lan, uplinks: [ lan ], networks: [], wiredHosts: [] })), [ 'Gateway', '192.0.2.1', 'Reachability not probed', null, '192.0.2.4' ]);

	/* Keep only an observed WAN role while that route survives. */
	const reserve = Object.assign(LINE('spare', 'eth2', 20), { isWan: false });
	const paint = (active, other) => {
		again.hero = pathHero(other ? [ ln(other.iface) ] : []);
		again.m = Object.assign({}, again.m, { uplink: active, uplinks: other ? [ active, other ] : [ active ] });
		again.updateHero();
		return node(again.hero);
	};
	assert.equal(paint(reserve)[0], 'Gateway', 'a lone gateway is not evidence of failover');
	for (const change of [ { up: false }, { defaultRoute: false }, { l3dev: 'eth3' }, { gateway: '203.0.113.29' }, { iface: 'another' } ]) {
		paint(wan, reserve);
		assert.equal(paint(reserve)[0], 'Internet');
		assert.equal(paint({ ...reserve, ipv4: [ '203.0.113.25/29' ] })[1], '203.0.113.25');
		assert.equal(paint({ ...reserve, ...change })[0], 'Gateway');
		assert.equal(paint(reserve)[0], 'Gateway', 'a former line does not stay marked');
	}
	paint(wan, lan);
	assert.deepEqual(paint(lan), [ 'Gateway', '192.0.2.1', 'Reachability not probed', null, '192.0.2.4' ]);

});

test('no Wi-Fi: the path has the Wired branch too, even beside a network called wired (#98)', t => {
	const self = Object.create(view);
	const host = (mac, port, extra) => Object.assign({ mac: '00:00:5e:00:53:' + mac, name: mac, nameSource: 'mac', port, shared: false, speed: null, gateway: false }, extra);
	const wan = LINE('wan', 'eth1', 10);
	const hosts = [ host('01', 'lan5'), host('02', 'lan5'), host('03', 'lan5'), host('04', 'lan6'), host('05', 'eth1', { gateway: true }) ];
	self.m = { wired: true, networks: [ { name: 'lan', proto: 'static', dev: 'br-lan', up: true, ipv4: '192.0.2.1/24' }, { name: 'wired', dev: 'br-wired', up: true } ],
		radios: [], ssids: [], wiredHosts: hosts, device: { model: 'Router', uptime: 1 }, uplink: wan, uplinks: [ wan ] };
	self.st = { uplinkRate: null, devRates: { lan5: { rx: 1000, tx: 3000 }, 'br-lan': { rx: 1, tx: 2 } } };
	const nodes = [];
	self.el = { path: { childNodes: [], classList: { toggle() {} }, setAttribute() {}, getAttribute() { return null; }, insertBefore(c) { nodes.push(c); return c; } }, wires: {}, flows: {} };
	const key = self.heroKey();
	assert.match(key, /\nwired=lan5,lan6\n/);
	const savedL = global.L;
	global.L = { url: () => '/network' };
	t.after(() => { if (savedL === undefined) delete global.L; else global.L = savedL; });
	withDom(() => {
		const bare = global.E;
		global.E = (...args) => Object.assign(bare(...args), { getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = v; } });
		self.buildHeroNodes(key);
		const h = self.hero;
		assert.deepEqual(h.radios.map(b => b.id), [ 'lan', 'wired', ':wired' ], 'beside the networks, and not mistaken for one');
		const b = h.radios[2];
		assert.deepEqual(b.ssids.map(sn => sn.port), [ 'lan5', 'lan6' ]);
		self.updateHero();
		assert.equal(b.title.textContent, '4 devices', 'the hosts on its ports, not the gateway');
		assert.deepEqual(b.ssids.map(sn => [ sn.name.textContent, sn.count.textContent ]), [ [ 'lan5', '3 devices' ], [ 'lan6 · 04', '—' ] ], 'one host alone on a port goes by its name');
		assert.equal(h.radios[0].title.textContent, 'lan', 'the networks still fill in');
		const keys = self.wireList().map(w => w.key);
		assert.equal(new Set(keys).size, keys.length, 'one wire per key');
		assert.ok(keys.includes('r:wired') && keys.includes('r::wired') && keys.includes('s::wired:port:lan6'));
	});
	/* a port that comes or goes rebuilds the path */
	hosts.push(host('06', 'lan7'));
	assert.notEqual(self.heroKey(), key);
});

test('a named port (config port) shows its name in the path, its device in the tooltip; named as an access point, it looks like a paired one', t => {
	const self = Object.create(view);
	const host = (mac, port) => ({ mac: '00:00:5e:00:53:' + mac, name: mac, nameSource: 'mac', port, shared: false, speed: null, gateway: false });
	const wan = LINE('wan', 'eth1', 10);
	self.m = { wired: true, networks: [ { name: 'wired', dev: 'br-wired', up: true } ],
		radios: [], ssids: [], wiredHosts: [ host('01', 'lan5'), host('02', 'lan5'), host('03', 'lan6') ], device: { model: 'Router', uptime: 1 }, uplink: wan, uplinks: [ wan ] };
	self.st = { uplinkRate: null, devRates: {} };
	self.el = { path: { childNodes: [], classList: { toggle() {} }, setAttribute() {}, getAttribute() { return null; }, insertBefore(c) { return c; } }, wires: {}, flows: {} };
	const plain = self.heroKey();
	self.portNames = load('vantage.names').portMap([
		{ '.type': 'port', device: 'lan5', name: 'Upstairs access point', icon: 'ap' },
		{ '.type': 'port', device: 'lan6', name: 'Desk switch' }
	]);
	const key = self.heroKey();
	assert.notEqual(key, plain, 'an icon given or taken away rebuilds the path');
	self.portNames.lan6 = { name: 'Renamed switch', icon: null };
	assert.equal(self.heroKey(), key, 'a new name alone repaints in place');
	self.portNames.lan6 = { name: 'Desk switch', icon: null };
	const savedL = global.L;
	global.L = { url: () => '/network' };
	t.after(() => { if (savedL === undefined) delete global.L; else global.L = savedL; });
	withDom(() => {
		const bare = global.E;
		global.E = (...args) => Object.assign(bare(...args), { getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = v; } });
		self.buildHeroNodes(key);
		self.updateHero();
		const [ ap, sw ] = self.hero.radios.filter(b => b.id === ':wired')[0].ssids;
		assert.deepEqual([ ap.name.textContent, sw.name.textContent ], [ 'Upstairs access point', 'Desk switch · 03' ], 'the name in place of the device');
		assert.deepEqual([ ap.count.textContent, sw.count.textContent ], [ 'lan5 · 2 devices', '—' ],
			'the port leads the data line of a named one its hosts share; one host keeps its link speed there (its port in the tooltip)');
		assert.match(ap.el.getAttribute('title'), /^Show the devices on lan5/, 'the device stays in the tooltip');
		assert.equal(ap.el.getAttribute('class'), 'vt-node vt-node-ssid vt-node-port-ap');
		assert.equal(sw.el.getAttribute('class'), 'vt-node vt-node-ssid');
		assert.equal(ap.el.children.filter(c => c.attrs && c.attrs.class === 'vt-node-ico').length, 1, 'an icon where one is named');
		assert.equal(sw.el.children.filter(c => c.attrs && c.attrs.class === 'vt-node-ico').length, 0);
		/* a paired access point heard on that port: its card is the one accent, the port keeps its icon only,
		   from the poll that hears it there */
		self.m.apHosts = { '00:00:5e:00:53:01': { name: 'ap-up', port: 'lan5' } };
		self.updateHero();
		const [ ap2, sw2 ] = self.hero.radios.filter(b => b.id === ':wired')[0].ssids;
		assert.equal(ap2.el.getAttribute('class'), 'vt-node vt-node-ssid', 'no second accent for one device');
		assert.equal(ap2.el.children.filter(c => c.attrs && c.attrs.class === 'vt-node-ico').length, 1, 'its icon stays');
		assert.equal(sw2.el.getAttribute('class'), 'vt-node vt-node-ssid');
		delete self.m.apHosts;
		self.updateHero();
		assert.equal(ap2.el.getAttribute('class'), 'vt-node vt-node-ssid vt-node-port-ap', 'and has it back without one');
	});
});

test('other lines: the uplink drawer shows the line asked for, its rates and route metric', () => {
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10), wanb = LINE('wanb', 'eth2', 20);
	self.m = { uplink: wan, uplinks: [ wan, wanb ] };
	self.st = { uplinkRate: { rx: 1e6, tx: 2e6 }, devRates: { eth2: { rx: 3e6, tx: 4e6 } }, hist: { net: { uplink: [], 'up:wanb': [] } } };
	withDom(() => {
		const d = self.drawerUplink('wanb'), all = texts({ children: d.title.concat(d.body) });
		assert.ok(all.includes('Uplink · wanb'));
		assert.ok(all.includes('3 Mbit/s') && all.includes('4 Mbit/s'), 'its own rates');
		assert.deepEqual(all.slice(all.indexOf('Route metric'), all.indexOf('Route metric') + 2), [ 'Route metric', '20' ]);
		const main = texts({ children: [].concat(self.drawerUplink('').title, self.drawerUplink('').body) });
		assert.ok(main.includes('Uplink · wan') && main.includes('1 Mbit/s') && main.includes('10'));
		/* a backup named "uplink" is that backup, not the main line */
		const named = LINE('uplink', 'eth3', 30);
		self.m.uplinks = [ wan, named ];
		assert.ok(texts({ children: self.drawerUplink('uplink').title }).includes('Uplink · uplink'));
		assert.ok(texts({ children: self.drawerUplink('').title }).includes('Uplink · wan'));
		/* failover: wanb is the main line now, its drawer still wanb's, at the fast lane's rate */
		self.m = { uplink: wanb, uplinks: [ wanb ] };
		const now = texts({ children: [].concat(self.drawerUplink('wanb').title, self.drawerUplink('wanb').body) });
		assert.ok(now.includes('Uplink · wanb') && now.includes('1 Mbit/s'));
		/* wan is down: said so under its own name, not wanb's details */
		const gone = texts({ children: [].concat(self.drawerUplink('wan').title, self.drawerUplink('wan').body) });
		assert.deepEqual(gone.filter(t => /Uplink|down/.test(t)), [ 'Uplink · wan', 'This line is down or has no default route now.' ]);
		assert.ok(!gone.some(t => /wanb|eth2/.test(t)));
		/* one line: no metric row */
		self.m.uplinks = [ wanb ];
		assert.ok(!texts({ children: self.drawerUplink('').body }).includes('Route metric'));
	});
});

test('uplink drawer: neither family hides the other gateway or route metric on a dual-stack line (#344)', () => withDom(() => {
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10);
	wan.gateway = '203.0.113.1';
	wan.families = [ { family: 4, gateway: wan.gateway, metric: 10 }, { family: 6, gateway: 'fe80::1', metric: 1024 } ];
	self.m = { uplink: wan, uplinks: [ wan, LINE('backup', 'eth2', 20) ] };
	self.st = { uplinkRate: null, devRates: {}, hist: { net: {} } };
	const shown = texts({ children: self.drawerUplink('').body });
	assert.ok(shown.includes('fe80::1') && shown.includes(wan.gateway), 'both gateways');
	assert.ok(shown.some(x => /IPv4 10.*IPv6 1024/.test(x)), 'both route preferences');
}));

test('uplink drawer: the delegated IPv6 prefix among the addresses, as text; no row where there is none', () => {
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10);
	self.m = { uplink: wan, uplinks: [ wan ] };
	self.st = { uplinkRate: null, devRates: {}, hist: { net: {} } };
	withDom(() => {
		/* the rows of the details: [ label, the text of its value ] */
		const rows = () => {
			const out = [];
			(function walk(n) {
				if (!n || typeof n !== 'object') return;
				if (n.attrs && n.attrs['class'] === 'vt-kv') out.push([ texts(n.children[0]).join(''), texts(n.children[1]).join('') ]);
				else (n.children || []).forEach(walk);
			})({ children: self.drawerUplink('').body });
			return out;
		};
		const labels = () => rows().map(r => r[0]);
		assert.ok(!labels().includes('IPv6 prefix'), 'a line the model gave no list');
		wan.prefix6 = [];
		assert.ok(!labels().includes('IPv6 prefix'));
		wan.prefix6 = [ '2001:db8:1200::/56', '2001:db8:3400::/48' ];
		assert.deepEqual(rows().filter(r => r[0] === 'IPv6 prefix'), [ [ 'IPv6 prefix', '2001:db8:1200::/56\n2001:db8:3400::/48' ] ]);
		const at = labels().indexOf('IPv6 prefix');
		assert.deepEqual(labels().slice(at - 1, at + 2), [ 'IPv6', 'IPv6 prefix', 'Gateway' ]);
	});
});

test('stored history: it belongs to one login', () => {
	const savedWindow = global.window, savedL = global.L, box = {};
	const hist = sid => JSON.stringify({ sid, cpu: [ [ 1, 2 ], [ 3, 4 ] ], clients: { '00:00:5E:00:53:01': [ [ 1, 2 ] ] } });
	global.window = {
		sessionStorage: { getItem: () => box.v || null, setItem(k, v) { box.v = v; } },
		localStorage: { getItem: () => null, setItem() {} }
	};
	global.L = { env: { sessionid: '0123456789abcdef0123456789abcdef' } };
	const load = () => { const self = Object.create(view); self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null }); return self; };
	const now = Date.now();
	try {
		box.v = hist('89abcdef').replace('[[1,2],[3,4]]', JSON.stringify([ [ now - 2000, 2 ], [ now - 1000, 4 ] ]));
		assert.equal(load().st.hist.cpu.length, 2, 'the same login keeps its history');
		box.v = hist('ffffffff');
		const other = load();
		assert.equal(other.st.hist.cpu.length, 0, 'another login starts empty');
		assert.deepEqual(Object.keys(other.st.clientHist), []);
	} finally {
		global.window = savedWindow;
		global.L = savedL;
	}
});

/* #101: the CPU tile shows the browser's last reading of this router
   (local storage, the router's origin's: every tab), if under ten
   minutes old, while the first measurement runs; not a dash */
/* the device's details, with LuCI's url() for its page links */
function deviceDrawer(t, st, device) {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const self = Object.create(view);
	self.m = { device: Object.assign({ model: 'Example AP', hostname: 'ap-hall', load: [ 65536, 32768, 0 ], memory: null }, device) };
	self.st = st;
	self.cpuShown = () => null;
	return withDom(() => texts({ children: self.drawerDevice().body }));
}

test('device drawer: every temperature sensor has a row, the hottest first; no section without one', t => {
	const model = load('vantage.model');
	const temps = model.temps([ { zone: 'thermal_zone0', type: 'cpu-thermal', temp: 52100 }, { zone: 'thermal_zone1', type: 'wifi-phy0', temp: 77800 }, { zone: 'thermal_zone2', temp: 41400 } ]);
	const all = deviceDrawer(t, { temps });
	assert.deepEqual(all.slice(all.indexOf('Temperature')), [ 'Temperature', 'wifi-phy0', '78\u00a0°C', 'cpu-thermal', '52\u00a0°C', 'thermal_zone2', '41\u00a0°C' ]);
	/* a sensor without a name still has its row */
	const unnamed = deviceDrawer(t, { temps: [ { name: '', celsius: 30 } ] });
	assert.deepEqual(unnamed.slice(unnamed.indexOf('Temperature')), [ 'Temperature', 'Sensor', '30\u00a0°C' ]);
	/* a device without sensors, or before the first answer: nothing */
	for (const st of [ { temps: [] }, {} ]) assert.ok(!deviceDrawer(t, st).includes('Temperature'));
	/* a long name without a hyphen breaks inside its column (app.css) */
	const src = dashboardSources(), css = fs.readFileSync(path.join(RES, 'vantage/app.css'), 'utf8');
	assert.match(src, /section\(_\('Temperature'\), [^\n]*\n[^\n]*\n[^\n]*\], 'vt-dsec-temps'\)/);
	assert.match(css, /\.vt-app \.vt-dsec-temps dt \{ overflow-wrap: anywhere; \}/);
});

/* luci.vantage crash as model.crash makes it */
const CRASH_LAST = { name: 'dmesg-ramoops-0', at: 1798000000, kind: 'oops', reason: 'Oops: Fatal exception', fn: 'mt7915_mac_tx_free', module: 'mt7915e', when: 1798003600, utc: false };
const crashOf = (last, sinceBoot) => ({ pstore: true, kept: last ? 1 : 0, last, sinceBoot });

test('device drawer: the last crash kept, its cause and where; a device without pstore says so; nothing without an answer', t => {
	const all = deviceDrawer(t, { crash: crashOf(CRASH_LAST, true) });
	assert.deepEqual(all.slice(all.indexOf('Last crash'), all.indexOf('Last crash') + 6),
		[ 'Last crash', '2026-12-23 05:26', 'Cause', 'Kernel oops · Oops: Fatal exception', 'In', 'mt7915_mac_tx_free [mt7915e]' ]);
	/* a clock not set: the drawer still has the row; UTC when the offset is not known */
	const old = deviceDrawer(t, { crash: crashOf(Object.assign({}, CRASH_LAST, { at: 120, when: 120, utc: true, reason: '', fn: '', module: '' }), null) });
	assert.deepEqual(old.slice(old.indexOf('Last crash'), old.indexOf('Last crash') + 6), [ 'Last crash', '1970-01-01 00:02 UTC', 'Cause', 'Kernel oops', 'In', '—' ]);
	const none = deviceDrawer(t, { crash: crashOf(null, null) });
	assert.deepEqual(none.slice(none.indexOf('Last crash'), none.indexOf('Last crash') + 2), [ 'Last crash', 'None' ]);
	const off = deviceDrawer(t, { crash: { pstore: false, kept: 0, last: null, sinceBoot: null } });
	assert.deepEqual(off.slice(off.indexOf('Last crash'), off.indexOf('Last crash') + 2), [ 'Last crash', 'Not kept on this device' ]);
	for (const st of [ { crash: null }, {} ]) assert.ok(!deviceDrawer(t, st).includes('Last crash'));
});

test('System tile: a hint with the last crash kept; nothing without one', () => {
	const self = Object.create(view);
	self.st = { crash: crashOf(CRASH_LAST, false) };
	assert.deepEqual(self.crashHint(), { text: 'Last crash: 2026-12-23 05:26 · Kernel oops in mt7915_mac_tx_free [mt7915e]', title: 'Oops: Fatal exception' });
	self.st.crash = crashOf(Object.assign({}, CRASH_LAST, { reason: '', fn: '', module: '', when: 120, utc: true }), null);
	assert.deepEqual(self.crashHint(), { text: 'Last crash: 1970-01-01 00:02 UTC · Kernel oops', title: '' });
	for (const c of [ crashOf(null, null), { pstore: false, kept: 0, last: null, sinceBoot: null }, null, undefined ]) {
		self.st.crash = c;
		assert.equal(self.crashHint(), null);
	}
	const src = dashboardSources();
	assert.match(src, /var hint = this\.crashHint\(\);/, 'paintSystem shows it');
});

test('CPU: the last reading stands in for ten minutes while the first is measured', () => {
	const savedWindow = global.window, savedL = global.L, box = {};
	global.window = {
		sessionStorage: { getItem: () => null, setItem() {} },
		localStorage: { getItem: k => k === 'vantage.cpu.v1' ? box.v || null : null, setItem(k, v) { if (k === 'vantage.cpu.v1') box.v = v; } }
	};
	global.L = { env: { sessionid: '0123456789abcdef0123456789abcdef' } };
	const load = () => { const self = Object.create(view); self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null }); return self; };
	const put = v => { box.v = JSON.stringify(v); };
	const now = Date.now();
	try {
		put({ pct: 12.5, cores: [ 10, null ], t: now - 9 * 60e3 });
		const held = load().st;
		assert.deepEqual(held.cpu, { pct: 12.5, cores: [ 10, null ], t: now - 9 * 60e3 });
		assert.equal(held.cores, 2);
		put({ pct: 12.5, cores: [ 10, 15 ], t: now - 11 * 60e3 });
		assert.equal(load().st.cpu, null, 'older than ten minutes');
		for (const bad of [ { pct: 120, cores: [], t: now }, { pct: 5, cores: [ 'x' ], t: now }, { pct: 5, cores: {}, t: now }, { pct: 5, cores: [], t: now + 60000 }, { pct: 5, cores: [] }, 'junk' ]) {
			put(bad);
			assert.equal(load().st.cpu, null, JSON.stringify(bad));
		}
		/* a reading is kept for the next page, at most every 10 s */
		box.v = null;
		const self = load();
		const stat = (busy, idle) => 'cpu  ' + busy + ' 0 0 ' + idle + ' 0 0 0 0 0 0\ncpu0 ' + busy + ' 0 0 ' + idle + ' 0 0 0 0 0 0\n';
		const raw = (t, st) => ({ at: t, info: { localtime: t / 1000 }, stat: st, ifaces: [], wifi: null, hints: {}, thermal: [], fdb: [], assoc: {}, hapd: {}, hapdStatus: {}, iwinfo: {}, devs: {} });
		self.ingest(raw(1.8e12, stat(100, 900)));
		assert.equal(box.v || null, null, 'nothing measured yet');
		self.ingest(raw(1.8e12 + 5000, stat(150, 1050)));
		const kept = JSON.parse(box.v);
		assert.deepEqual([ Math.round(kept.pct), kept.cores.map(Math.round) ], [ 25, [ 25 ] ]);
		assert.ok(Math.abs(kept.t - Date.now()) < 5000);
		self.ingest(raw(1.8e12 + 10000, stat(300, 1100)));
		assert.equal(Math.round(JSON.parse(box.v).pct), 25, 'not again within 10 s');
		assert.equal(Math.round(self.st.cpu.pct), 75, 'though shown');
		assert.deepEqual(load().st.cpu.pct, kept.pct, 'and shown on the next page');
	} finally {
		global.window = savedWindow;
		global.L = savedL;
	}
});

/* the first reading takes two samples a second apart: the second is
   asked 1.1 s after the first, not at the 2 s lane's next tick */
test('CPU: 0 % until the first reading, its second sample a second after the first', async () => {
	const savedWindow = global.window, savedL = global.L, savedDoc = global.document, timers = [];
	/* ticks a call: under a second's worth (100) gives no reading */
	let ticks = 100;
	const steps = [ 0, 60, 150, 150 ];
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} },
		setTimeout: (f, ms) => { timers.push(ms); return timers.length; } };
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { env: {}, resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	REPLIES['file read'] = () => { ticks += steps.shift() || 150; return Promise.resolve('cpu  ' + ticks + ' 0 0 0 0 0 0 0 0 0\ncpu0 ' + ticks + ' 0 0 0 0 0 0 0 0 0\n'); };
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.el = { root: {} };
		self.m = { uplink: null };
		self.fastLive = () => true;
		self.idle = () => false;
		self.paintFast = () => {};
		assert.equal(self.cpuShown(), null, 'no sample from the router: a dash');
		await self.refreshFast();
		assert.deepEqual(timers, [ 1100 ], 'the first sample: the second asked in 1.1 s');
		assert.deepEqual(self.cpuShown(), { pct: 0, cores: [ 0 ] }, 'until then 0 %, not a dash');
		await self.refreshFast();
		assert.deepEqual(timers, [ 1100 ], 'one timer at a time');
		self.cpuSoon = 0;
		await self.refreshFast();
		assert.ok(self.st.cpu && self.st.cpuMeasured, 'a reading');
		assert.equal(self.cpuShown(), self.st.cpu);
		/* the lane's tick and the early sample share a call in flight */
		let calls = 0;
		const saved = REPLIES['file read'];
		REPLIES['file read'] = (...a) => { calls++; return saved(...a); };
		await Promise.all([ self.refreshFast(), self.refreshFast() ]);
		assert.equal(calls, 1, 'one call for both');
		await self.refreshFast();
		assert.equal(calls, 2, 'and the next one after it');
		await self.refreshFast();
		assert.deepEqual(timers, [ 1100 ], 'and none once measured');
	} finally {
		global.window = savedWindow; global.L = savedL;
		if (savedDoc === undefined) delete global.document; else global.document = savedDoc;
		delete REPLIES['file read'];
	}
});

/* #164: the interfaces of a network's VLANs, as luci.vantage wireless names them */
test('a network\'s VLAN interfaces: their station lists every poll and nothing else; the network\'s and the radio\'s traffic count their stations', async () => {
	const asked = [];
	const ifc = (ifname, vlans) => Object.assign({ ifname, section: ifname, config: { mode: 'ap', ssid: 'S-' + ifname } }, vlans ? { vlans } : {});
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, bytes = 0;
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const sta = (mac, rx, tx) => ({ mac, signal: -50, rx: { bytes: rx, rate: 866700 }, tx: { bytes: tx, rate: 866700 } });
	const calls = { 'luci.vantage wireless': () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ ifc('wl0', [ 'wlan0.1', 'wlan0.3', 'wl1', 'bad name' ]), ifc('wl1') ] } }),
		'network.device status': () => Promise.resolve({ wl0: { statistics: { rx_bytes: bytes, tx_bytes: bytes } }, wl1: { statistics: { rx_bytes: 0, tx_bytes: 0 } } }),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		'iwinfo assoclist': device => { asked.push('assoclist ' + device); return Promise.resolve({ wl0: [ sta('00:00:5E:00:53:01', bytes, bytes) ], 'wlan0.1': [ sta('00:00:5E:00:53:05', bytes * 2, bytes * 4) ] }[device] || []); },
		'iwinfo info': device => { asked.push('info ' + device); return Promise.resolve({ channel: 36, bssid: '00:00:5E:00:53:A0' }); } };
	for (const ifn of [ 'wl0', 'wl1', 'wlan0.1', 'wlan0.3' ]) for (const m of [ 'get_clients', 'get_status' ])
		calls['hostapd.' + ifn + ' ' + m] = () => { asked.push(m + ' ' + ifn); return Promise.resolve(m === 'get_status' ? { bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 36, freq: 5180 } : { clients: {} }); };
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const first = await self.fetch();
		assert.deepEqual(asked.filter(a => /wlan0|bad/.test(a)).sort(), [ 'assoclist wlan0.1', 'assoclist wlan0.3' ],
			'a VLAN\'s interface: its stations, no hostapd object and no iwinfo info; a name that is no device is not asked');
		assert.equal(asked.filter(a => a === 'assoclist wl1').length, 1, 'and a network\'s own interface is asked once, as itself');
		assert.deepEqual(first.assoc['wlan0.1'].map(s => s.mac), [ '00:00:5E:00:53:05' ]);
		assert.deepEqual(first.assoc['wlan0.3'], []);
		/* 5 s on: 5000 bytes each way on wl0 itself, 10000 up and 20000 down for the station on wlan0.1 */
		self.ingest(first);
		t += 5000; bytes = 5000;
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.staRates['00:00:5e:00:53:05'], { rx: 16000, tx: 32000 });
		assert.deepEqual(self.st.ssidRates.wl0, { rx: 8000 + 16000, tx: 8000 + 32000 }, 'its interface\'s counters and the stations on its VLANs\' interfaces');
		assert.deepEqual(self.st.radioRates.radio0, { rx: 8000 + 16000, tx: 8000 + 32000 });
		assert.deepEqual(self.st.ssidRates.wl1, { rx: 0, tx: 0 }, 'another network\'s is its own');
		assert.deepEqual(self.m.clients.map(c => [ c.mac, c.vlanIf ]), [ [ '00:00:5e:00:53:01', null ], [ '00:00:5e:00:53:05', 'wlan0.1' ] ]);
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* hardware offload (e.g. mt76 WED) can bypass netdev counters while station counters still advance */
test('an AP interface whose netdev rate trails its stations: radio and network rates take the larger per direction', async () => {
	const ifc = ifname => ({ ifname, section: ifname, config: { mode: 'ap', ssid: 'S-' + ifname } });
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, step = 0;
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const sta = (mac, rx, tx) => ({ mac, signal: -50, rx: { bytes: rx, rate: 866700 }, tx: { bytes: tx, rate: 866700 } });
	const calls = {
		'luci.vantage wireless': () => Promise.resolve({ radio1: { up: true, config: { band: '5g' }, interfaces: [ ifc('phy1-ap0'), ifc('phy1-ap1') ] } }),
		'network.device status': () => Promise.resolve({
			'phy1-ap0': { statistics: { rx_bytes: step * 1000, tx_bytes: 0 } },
			'phy1-ap1': { statistics: { rx_bytes: step * 12500, tx_bytes: step * 2500 } }
		}),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		'iwinfo assoclist': device => Promise.resolve({
			'phy1-ap0': [ sta('00:00:5E:00:53:11', step * 10000, step * 50000), sta('00:00:5E:00:53:12', step * 5000, step * 30000) ],
			'phy1-ap1': [ sta('00:00:5E:00:53:13', step * 2500, step * 5000) ]
		}[device] || []),
		'iwinfo info': () => Promise.resolve({ channel: 36, bssid: '00:00:5E:00:53:A0' })
	};
	for (const ifn of [ 'phy1-ap0', 'phy1-ap1' ]) for (const m of [ 'get_clients', 'get_status' ])
		calls['hostapd.' + ifn + ' ' + m] = () => Promise.resolve(m === 'get_status' ? { bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 36, freq: 5180 } : { clients: {} });
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.ingest(await self.fetch());
		t += 5000; step = 1;
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.ssidRates['phy1-ap0'], { rx: 24000, tx: 128000 }, 'offloaded network falls back to local station sum');
		assert.deepEqual(self.st.ssidRates['phy1-ap1'], { rx: 20000, tx: 8000 }, 'asymmetric network takes max per direction');
		assert.deepEqual(self.st.radioRates.radio1, { rx: 44000, tx: 136000 }, 'radio sums per-interface max of netdev and local stations per direction');
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

test('an MLO interface under two radios: its traffic is the network\'s once, and no radio\'s (#425)', async () => {
	const ifc = ifname => ({ ifname, section: ifname, config: { mode: 'ap', ssid: 'S-' + ifname } });
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, step = 0;
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const sta = (mac, rx, tx) => ({ mac, signal: -50, rx: { bytes: rx, rate: 866700 }, tx: { bytes: tx, rate: 866700 } });
	const calls = {
		'luci.vantage wireless': () => Promise.resolve({
			radio0: { up: true, config: { band: '2g' }, interfaces: [ ifc('ap-mld0') ] },
			radio1: { up: true, config: { band: '5g' }, interfaces: [ ifc('ap-mld0'), ifc('phy1-ap1') ] }
		}),
		'network.device status': () => Promise.resolve({
			'ap-mld0': { statistics: { rx_bytes: step * 1000, tx_bytes: 0 } },
			'phy1-ap1': { statistics: { rx_bytes: step * 12500, tx_bytes: step * 2500 } }
		}),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		'iwinfo assoclist': device => Promise.resolve({
			'ap-mld0': [ sta('00:00:5E:00:53:11', step * 10000, step * 50000), sta('00:00:5E:00:53:12', step * 5000, step * 30000) ],
			'phy1-ap1': [ sta('00:00:5E:00:53:13', step * 2500, step * 5000) ]
		}[device] || []),
		'iwinfo info': () => Promise.resolve({ channel: 36, bssid: '00:00:5E:00:53:A0' })
	};
	for (const ifn of [ 'ap-mld0', 'phy1-ap1' ]) for (const m of [ 'get_clients', 'get_status' ])
		calls['hostapd.' + ifn + ' ' + m] = () => Promise.resolve(m === 'get_status' ? { bssid: '00:00:5e:00:53:a0', ssid: 'S', channel: 36, freq: 5180 } : { clients: {} });
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.ingest(await self.fetch());
		t += 5000; step = 1;
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.ssidRates['ap-mld0'], { rx: 24000, tx: 128000 });
		assert.equal(self.st.radioRates.radio0, undefined, 'nothing but the MLO network there: not known');
		assert.deepEqual(self.st.radioRates.radio1, { rx: 20000, tx: 8000 }, 'its other network\'s alone');
		assert.deepEqual(self.m.clients.map(c => [ c.mac, c.radio ]), [ [ '00:00:5e:00:53:11', null ], [ '00:00:5e:00:53:12', null ], [ '00:00:5e:00:53:13', 'radio1' ] ]);
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* Qualcomm's qcawificfg80211 (QSDK firmware such as QWRT): its driver answers no station dump, so iwinfo's
   assoclist has 0 bytes for every station; the plugin asks it for each station (luci.vantage stations) */
test('a qcawificfg80211 radio from the config: its stations\' traffic from luci.vantage stations; a counter going back starts the rate over', async () => {
	const asked = [];
	const ifc = ifname => ({ ifname, section: ifname, config: { mode: 'ap', ssid: 'Home' } });
	const sta = (mac, bytes) => ({ mac, signal: -50, rx: { bytes, packets: 0, rate: 866700 }, tx: { bytes, packets: 0, rate: 866700 } });
	const saved = { L: global.L, window: global.window, now: Date.now };
	let t = 1.8e12, own = 0, counters = { '00:00:5e:00:53:01': { rx_bytes: 1000, tx_bytes: 2000, rx_packets: 10, tx_packets: 20 } };
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const calls = {
		'luci.vantage wireless': () => Promise.resolve({
			wifi0: { up: false, pending: false, disabled: false, source: 'config', config: { band: '5g' }, interfaces: [ ifc('ath0') ] },
			radio1: { up: true, config: { band: '2g' }, interfaces: [ ifc('phy2g-ap0') ] } }),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		'iwinfo assoclist': device => Promise.resolve({ ath0: [ sta('00:00:5E:00:53:01', own), sta('00:00:5E:00:53:02', 0) ], 'phy2g-ap0': [ sta('00:00:5E:00:53:03', 0) ] }[device] || []),
		'iwinfo info': () => Promise.resolve({ channel: 36, frequency: 5180, bssid: '00:00:5E:00:53:A0', ssid: 'Home' }),
		'luci.vantage stations': (device, macs) => { asked.push([ device, macs ]); return counters === 'fail' ? Promise.reject(new Error('RPCError')) : Promise.resolve(counters); }
	};
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const first = await self.fetch();
		assert.deepEqual(asked, [ [ 'ath0', [ '00:00:5e:00:53:01', '00:00:5e:00:53:02' ] ] ], 'only the radio read from the config, its stations by MAC');
		assert.deepEqual(first.assoc.ath0.map(s => [ s.rx.bytes, s.tx.bytes, s.rx.packets, s.tx.packets, s.rx.rate ]), [ [ 1000, 2000, 10, 20, 866700 ], [ 0, 0, 0, 0, 866700 ] ],
			'the driver\'s counters where it has them; the rest of iwinfo\'s entry stays');
		assert.deepEqual(first.assoc['phy2g-ap0'][0].rx.bytes, 0, 'a radio netifd reports keeps iwinfo\'s');
		/* 5 s on: 5000 bytes up (rx) and 10000 down */
		self.ingest(first);
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 6000, tx_bytes: 12000, rx_packets: 60, tx_packets: 120 } };
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.staRates['00:00:5e:00:53:01'], { rx: 8000, tx: 16000 });
		assert.deepEqual(self.m.clients.filter(c => c.mac === '00:00:5e:00:53:01').map(c => [ c.rxBytes, c.txBytes ]), [ [ 6000, 12000 ] ]);
		/* a 32-bit counter wraps (or the station joined again): no rate for that step, never a negative one */
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 100, tx_bytes: 13000 } };
		self.ingest(await self.fetch());
		assert.equal(self.st.staRates['00:00:5e:00:53:01'], undefined);
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 5100, tx_bytes: 18000 } };
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.staRates['00:00:5e:00:53:01'], { rx: 8000, tx: 8000 }, 'and from there on as before');
		/* no answer: iwinfo's list as it was, and no rate of iwinfo's 0 against the driver's bytes */
		counters = 'fail';
		t += 5000;
		const failed = await self.fetch();
		assert.deepEqual(failed.assoc.ath0.map(s => s.rx.bytes), [ 0, 0 ]);
		self.ingest(failed);
		assert.equal(self.st.staRates['00:00:5e:00:53:01'], undefined, 'the failed poll: no rate');
		/* the next answer: the driver's again, a source the station did not have last poll: it starts over,
		   no rate of several Gbit/s from 0 */
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 4000000000, tx_bytes: 4100000000 } };
		self.ingest(await self.fetch());
		assert.equal(self.st.staRates['00:00:5e:00:53:01'], undefined, 'recovered: started over');
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 4000005000, tx_bytes: 4100010000 } };
		self.ingest(await self.fetch());
		assert.deepEqual(self.st.staRates['00:00:5e:00:53:01'], { rx: 8000, tx: 16000 }, 'and rated from there');
		/* the driver's answer leaves the station out: iwinfo's 0 for it, and it starts over again */
		t += 5000;
		counters = { '00:00:5e:00:53:02': { rx_bytes: 1, tx_bytes: 1 } };
		self.ingest(await self.fetch());
		assert.equal(self.st.staRates['00:00:5e:00:53:01'], undefined, 'left out: no rate');
		assert.deepEqual(self.m.clients.filter(c => c.mac === '00:00:5e:00:53:01').map(c => c.bytesFrom), [ null ]);
		t += 5000;
		counters = { '00:00:5e:00:53:01': { rx_bytes: 4000010000, tx_bytes: 4100020000 } };
		self.ingest(await self.fetch());
		assert.equal(self.st.staRates['00:00:5e:00:53:01'], undefined, 'back: started over');
		assert.deepEqual(self.m.clients.filter(c => c.mac === '00:00:5e:00:53:01').map(c => c.bytesFrom), [ 'driver' ]);
		counters = 'fail';
		/* a station iwinfo has bytes for: its list is iwinfo's, and nothing is asked */
		asked.length = 0;
		own = 7;
		assert.deepEqual((await self.fetch()).assoc.ath0.map(s => s.rx.bytes), [ 7, 0 ]);
		assert.deepEqual(asked, []);
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

test('a qcawificfg80211 station the driver answers for without its byte counters has no byte sample: no rate of iwinfo\'s 0, as 0 bit/s or against the driver\'s bytes', async () => {
	const ifc = ifname => ({ ifname, section: ifname, config: { mode: 'ap', ssid: 'Home' } });
	const sta = mac => ({ mac, signal: -50, rx: { bytes: 0, packets: 0, rate: 866700 }, tx: { bytes: 0, packets: 0, rate: 866700 } });
	const saved = { L: global.L, window: global.window, now: Date.now };
	const A = '00:00:5e:00:53:01', B = '00:00:5e:00:53:02';
	let t = 1.8e12, counters = {};
	Date.now = () => t;
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const calls = {
		'luci.vantage wireless': () => Promise.resolve({ wifi0: { up: false, pending: false, disabled: false, source: 'config', config: { band: '5g' }, interfaces: [ ifc('ath0') ] } }),
		'system info': () => Promise.resolve({ localtime: t / 1000 }),
		'iwinfo assoclist': device => Promise.resolve(device === 'ath0' ? [ sta(A), sta(B) ] : []),
		'iwinfo info': () => Promise.resolve({ channel: 36, frequency: 5180, bssid: '00:00:5E:00:53:A0', ssid: 'Home' }),
		'luci.vantage stations': () => Promise.resolve(counters)
	};
	Object.assign(REPLIES, calls);
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		/* one poll every 5 s with what the driver answers then -> [ A's rate, B's rate, whose A's bytes are ] */
		const poll = async reply => {
			counters = reply;
			const raw = await self.fetch();
			self.ingest(raw);
			t += 5000;
			return [ self.st.staRates[A], self.st.staRates[B], self.m.clients.filter(c => c.mac === A)[0].bytesFrom, raw.assoc.ath0[0] ];
		};
		const b = n => ({ rx_bytes: 1000 * n, tx_bytes: 1000 * n, rx_packets: n, tx_packets: n });
		await poll({ [A]: { rx_bytes: 1000, tx_bytes: 2000, rx_packets: 10, tx_packets: 20 }, [B]: b(1) });
		assert.deepEqual((await poll({ [A]: { rx_bytes: 6000, tx_bytes: 12000, rx_packets: 60, tx_packets: 120 }, [B]: b(2) })).slice(0, 3), [ { rx: 8000, tx: 16000 }, { rx: 1600, tx: 1600 }, 'driver' ]);
		/* the driver knows A's frames and gives no bytes for it: its packets are taken, its bytes are nobody's sample */
		let r = await poll({ [A]: { rx_packets: 110, tx_packets: 220 }, [B]: b(3) });
		assert.deepEqual([ r[3].rx.packets, r[3].tx.packets, r[3].counters ], [ 110, 220, 'none' ]);
		assert.deepEqual(r.slice(0, 3), [ undefined, { rx: 1600, tx: 1600 }, 'none' ], 'no rate for A; B as before');
		/* and again: still no rate, not 0 bit/s from iwinfo's 0 twice */
		r = await poll({ [A]: { rx_packets: 160, tx_packets: 320 }, [B]: b(4) });
		assert.deepEqual(r.slice(0, 3), [ undefined, { rx: 1600, tx: 1600 }, 'none' ]);
		assert.deepEqual(self.m.clients.filter(c => c.mac === A).map(c => [ c.rxBytes, c.txBytes, c.rxPackets, c.txPackets ]), [ [ null, null, 160, 320 ] ], 'no totals either: its frames, not 0 bytes');
		/* its bytes are back, 4 GB since it joined: a first sample, never several Gbit/s against a 0 the driver did not give */
		r = await poll({ [A]: { rx_bytes: 4000000000, tx_bytes: 4100000000 }, [B]: b(5) });
		assert.deepEqual(r.slice(0, 3), [ undefined, { rx: 1600, tx: 1600 }, 'driver' ]);
		r = await poll({ [A]: { rx_bytes: 4000005000, tx_bytes: 4100010000 }, [B]: b(6) });
		assert.deepEqual(r.slice(0, 3), [ { rx: 8000, tx: 16000 }, { rx: 1600, tx: 1600 }, 'driver' ], 'and rated from there');
		/* bytes one way only are no sample either */
		r = await poll({ [A]: { tx_bytes: 4100020000, rx_packets: 1, tx_packets: 1 }, [B]: b(7) });
		assert.deepEqual([ r[0], r[2], r[3].rx.bytes, r[3].tx.bytes ], [ undefined, 'none', 0, 0 ], 'half a pair is not mixed with iwinfo\'s 0');
		/* alone on the page without bytes: no rate at all, and the client lane leaves the interface to the poll */
		const lone = Object.create(view);
		lone.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		for (const p of [ 5, 9 ]) {
			counters = { [A]: { rx_packets: p, tx_packets: p } };
			lone.ingest(await lone.fetch());
			t += 5000;
			assert.equal(lone.st.staRates[A], undefined);
		}
		assert.deepEqual(lone.ratesWant(lone.m).ifs, [], 'iwinfo\'s 0 for ath0 are not traffic');
	} finally {
		global.L = saved.L; global.window = saved.window; Date.now = saved.now;
		for (const k of Object.keys(calls)) delete REPLIES[k];
	}
});

/* #166 at the full poll (no fast lane here): two lines, each on a device that carries a LAN's VLAN too */
test('a line with VLANs to take off: the poll\'s rate, each line\'s history and its details leave them out', () => {
	const saved = global.window, savedL = global.L;
	global.L = { env: {}, url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const net = (name, dev) => ({ interface: name, up: true, proto: 'static', device: dev, l3_device: dev, route: [] });
	const wan = { interface: 'wan', up: true, proto: 'dhcp', device: 'eth1', l3_device: 'eth1', metric: 10, route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] };
	const wanb = { ...wan, interface: 'wanb', device: 'eth2', l3_device: 'eth2', metric: 20, route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.9' } ] };
	const dev = (rx, tx, extra) => Object.assign({ statistics: { rx_bytes: rx, tx_bytes: tx } }, extra);
	const vlan = { type: 'VLAN', devtype: 'vlan' };
	/* bytes a millisecond: 10 each way on eth1, of which the LAN's VLAN takes 1 in and 9 out; 4 on eth2, its VLAN 1 and 3 */
	const raw = t => ({ at: t, info: { localtime: t / 1000 }, stat: '', ifaces: [ wan, wanb, net('lan', 'eth1.3'), net('lanb', 'eth2.3') ], wifi: null, hints: {}, thermal: [], fdb: [],
		assoc: {}, hapd: {}, hapdStatus: {}, iwinfo: {}, devs: { eth1: dev(t * 10, t * 10), 'eth1.3': dev(t, t * 9, vlan), eth2: dev(t * 4, t * 4), 'eth2.3': dev(t, t * 3, vlan) } });
	try {
		/* A fresh view keeps earlier menu loads from hiding the drawer links. */
		const self = Object.create(loadView());
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const t0 = 1.8e12;
		for (let k = 0; k < 3; k++) self.ingest(raw(t0 + k * 5000));
		assert.deepEqual(self.m.uplinks.map(x => [ x.iface, x.minus ]), [ [ 'wan', [ 'eth1.3' ] ], [ 'wanb', [ 'eth2.3' ] ] ]);
		assert.deepEqual(self.st.uplinkRate, { rx: 72000, tx: 8000 }, 'eth1 reads 80 kbit/s both ways');
		const last = k => self.st.hist.net[k].slice(-1)[0].slice(1);
		assert.deepEqual([ last('up:wan'), last('up:wanb') ], [ [ 72000, 8000 ], [ 24000, 8000 ] ], 'the chart of each');
		assert.deepEqual(self.st.extraRates['up:wanb'], { rx: 24000, tx: 8000 }, 'the live chart value also excludes its VLAN');
		withDom(() => {
			const d = self.drawerUplink('wanb'), all = texts({ children: d.title.concat(d.body) }).join(' | ');
			assert.deepEqual(d.body[0].children.map(a => a.attrs.href), [ '/cgi-bin/luci/admin/network/network', '/cgi-bin/luci/admin/status/realtime' ]);
			assert.ok(all.includes('| 24.0 kbit/s |') && all.includes('| 8 kbit/s |') && !all.includes('32.0 kbit/s'), 'the other line\'s details: ' + all.slice(0, 200));
		});
		/* and no place reads a line's device for its rate: all of them go through model.lineRate */
		const src = dashboardSources();
		assert.doesNotMatch(src, /devRates\[[^\]]*statsDev\]/);
		assert.equal([ ...src.matchAll(/model\.lineRate\(/g) ].length, 5, 'the poll, the other lines, the path, the details and the fast lane');
	} finally {
		global.window = saved;
		global.L = savedL;
	}
});

/* an untagged WAN on the device that carries the LAN's VLANs (#166): the
   lane samples those VLANs with it and shows the difference */
test('fast lane: a line with VLANs to take off reads them with its device', async () => {
	const saved = { window: global.window, L: global.L, doc: global.document, now: Date.now };
	let t = 1.8e12;
	const counters = { eth0: [ 0, 0 ], 'eth0.1': [ 0, 0 ] }, asked = [];
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} }, setTimeout: () => 1 };
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { env: {}, resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	Date.now = () => t;
	REPLIES['file read'] = () => Promise.resolve('');
	REPLIES['network.device status'] = name => { asked.push(name); return Promise.resolve({ statistics: { rx_bytes: counters[name][0], tx_bytes: counters[name][1] } }); };
	try {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.el = { root: {} };
		self.m = { uplink: { iface: 'wan', statsDev: 'eth0', minus: [ 'eth0.1' ] } };
		self.fastLive = () => true;
		self.idle = () => false;
		self.paintFast = () => {};
		await self.refreshFast();
		assert.deepEqual(asked, [ 'eth0', 'eth0.1' ]);
		assert.ok(!self.st.uplinkRate, 'one sample: no rate yet');
		/* 2 s on: a download of 1000 bytes passes eth0 twice, in from the line and out to the LAN */
		t += 2000;
		counters.eth0 = [ 1100, 1100 ]; counters['eth0.1'] = [ 100, 1000 ];
		await self.refreshFast();
		assert.deepEqual(self.st.uplinkRate, { rx: 4000, tx: 400 });
		assert.deepEqual(self.st.hist.net['up:wan'].map(p => p.slice(1)), [ [ 4000, 400 ] ]);
		/* the VLAN did not answer: no rate for the step, not the device's whole traffic */
		t += 2000;
		counters.eth0 = [ 2200, 2200 ];
		REPLIES['network.device status'] = name => name === 'eth0' ? Promise.resolve({ statistics: { rx_bytes: 2200, tx_bytes: 2200 } }) : Promise.reject(new Error('gone'));
		await self.refreshFast();
		assert.deepEqual(self.st.uplinkRate, { rx: 4000, tx: 400 }, 'the last one stays');
		assert.equal(self.st.hist.net['up:wan'].length, 1);
	} finally {
		global.window = saved.window; global.L = saved.L; Date.now = saved.now;
		if (saved.doc === undefined) delete global.document; else global.document = saved.doc;
		delete REPLIES['file read']; delete REPLIES['network.device status'];
	}
});

test('uplink drawer: a router\'s line with a private or a shared address says so in one plain note; no health check does', () => {
	const ip = (...o) => o.join('.');
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10);
	self.m = { uplink: wan, uplinks: [ wan ] };
	self.st = { uplinkRate: null, devRates: {}, hist: { net: {} } };
	withDom(() => {
		const notes = () => {
			const body = self.drawerUplink('').body, found = [];
			(function walk(n) {
				if (!n || typeof n !== 'object') return;
				if (n.attrs && /(^| )vt-note( |$)/.test(n.attrs['class'] || '')) found.push([ n.attrs['class'], texts(n).join('') ]);
				(n.children || []).forEach(walk);
			})({ children: body });
			return found;
		};
		assert.deepEqual(notes(), [], 'a documentation address, as in the demo');
		wan.ipv4 = [ ip(192, 168, 1, 2) + '/24' ];
		assert.deepEqual(notes(), [ [ 'vt-note vt-note-info', 'This line has a private address (' + ip(192, 168, 1, 2) + '): another router, or the provider, translates addresses in front of this one (double NAT). ' +
			'Port forwards can be reached from the internet only where that one passes them on.' ] ]);
		wan.ipv4 = [ ip(100, 64, 12, 34) + '/24' ];
		assert.deepEqual(notes(), [ [ 'vt-note vt-note-info', 'This line has a shared address (' + ip(100, 64, 12, 34) + '): the provider translates addresses for many customers (carrier-grade NAT). ' +
			'Port forwards cannot be reached from the internet over IPv4.' ] ]);
		/* an access point's uplink: nothing */
		wan.ipv4 = [ ip(192, 168, 1, 2) + '/24' ];
		wan.isWan = false;
		assert.deepEqual(notes(), []);
	});
	/* information only: the same line raises no check and no count */
	const insight = load('vantage.insight'), m = { device: { load: [ 0 ], storage: [] }, wired: true,
		uplink: Object.assign(LINE('wan', 'eth1', 10), { ipv4: [ ip(100, 64, 12, 34) + '/24' ] }) };
	const checks = insight.health(m, { cpu: { pct: 5, cores: [ 5 ] } });
	assert.deepEqual(checks.map(c => [ c.id, c.level ]), [ [ 'uplink', 'ok' ], [ 'cpu', 'ok' ] ]);
	assert.deepEqual([ insight.summary(checks).count, insight.summary(checks).level ], [ 0, 'ok' ]);
	assert.doesNotMatch(JSON.stringify(checks), /NAT|private|shared/);
});

test('other lines: a failover starts the new main line on its own history; a restored "uplink" of nobody is dropped', () => {
	const saved = global.window, savedL = global.L;
	const box = {};
	global.L = { env: {} };
	global.window = {
		sessionStorage: { getItem: () => box.v || null, setItem(k, v) { box.v = v; } },
		localStorage: { getItem: () => null, setItem() {} }
	};
	const wan = { interface: 'wan', up: true, proto: 'dhcp', device: 'eth1', l3_device: 'eth1', metric: 10, route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] };
	const wanb = { ...wan, interface: 'wanb', device: 'eth2', l3_device: 'eth2', metric: 20, route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.9' } ] };
	const raw = (t, ifaces) => ({ at: t, info: { localtime: t / 1000 }, stat: '', ifaces, wifi: null, hints: {}, thermal: [], fdb: [], assoc: {}, hapd: {}, hapdStatus: {}, iwinfo: {},
		devs: { eth1: { statistics: { rx_bytes: t * 10, tx_bytes: t } }, eth2: { statistics: { rx_bytes: t * 3, tx_bytes: t } } } });
	try {
		box.v = JSON.stringify({ net: { uplink: [ [ 1, 2, 3 ] ], 'up:wan': [ [ 1, 2, 3 ] ] } });
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		assert.deepEqual(Object.keys(self.st.hist.net), [ 'up:wan' ], 'whose "uplink" it was is unknown');
		self.st.hist.net['up:wan'] = [];
		const t0 = 1.8e12;
		for (let k = 0; k < 4; k++) self.ingest(raw(t0 + k * 5000, [ wan, wanb ]));
		const net = self.st.hist.net;
		assert.deepEqual([ net['up:wan'].length, net['up:wanb'].length ], [ 3, 3 ]);
		assert.equal(net['up:wan'][2][1], 5000 * 10 * 8 / 5, 'wan\'s own rate');
		/* wan fails: wanb is the main line and goes on in its own history */
		for (let k = 4; k < 6; k++) self.ingest(raw(t0 + k * 5000, [ wanb ]));
		assert.equal(self.m.uplink.iface, 'wanb');
		assert.deepEqual([ net['up:wan'].length, net['up:wanb'].length ], [ 3, 5 ]);
		assert.ok(net['up:wanb'].every(p => p[1] === 5000 * 3 * 8 / 5), 'wanb\'s rate only');
		assert.deepEqual(self.chartSeries().map(s => s.key), [ 'up:wanb' ]);
		/* gone longer than the chart shows: no history left */
		self.ingest(raw(t0 + 6 * 5000 + 5 * 60 * 1000, [ wanb ]));
		assert.ok(!('up:wan' in net));
		assert.ok(!('uplink' in JSON.parse(box.v).net));
	} finally {
		global.window = saved;
		global.L = savedL;
	}
});

test('other lines: hosts on a backup line\'s port are the way to its gateway, not wired clients', () => {
	const self = Object.create(view);
	const wan = LINE('wan', 'eth1', 10), wanb = Object.assign(LINE('wanb', 'br-lan.20', 20), { dev: 'lan4', statsDev: 'lan4', port: 'lan4' });
	self.m = { uplink: wan, uplinks: [ wan, wanb ], wiredHosts: [ { mac: '00:00:5e:00:53:c9', port: 'lan4' }, { mac: '00:00:5e:00:53:c1', port: 'lan1' } ] };
	assert.deepEqual(self.wiredPorts(), [ 'lan1' ]);
	assert.deepEqual([ self.linePort('lan4'), self.linePort('lan1'), self.linePort(null) ], [ true, false, false ]);
	/* the backup's port unknown (the VLAN's own counters): nothing left out */
	wanb.port = null;
	assert.deepEqual(self.wiredPorts(), [ 'lan1', 'lan4' ]);
});

test('nothing moves while another window has the focus or Low-power router is on; the numbers go on', () => {
	const saved = { L: global.L, document: global.document };
	let power = 'normal', unfocused = 'still';
	const root = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return k === 'data-vt-power' ? power : k === 'data-vt-unfocused' ? unfocused : null; } };
	global.L = { env: { media: '/luci-static/vantage' } };
	global.document = { hidden: false, documentElement: root };
	const cls = new Set();
	const self = Object.create(view);
	self.st = { paused: false, lastErr: null, lastOk: Date.now() };
	self.el = { live: { className: '', hidden: false, setAttribute() {} }, liveText: { textContent: '' },
		root: { classList: { toggle: (c, on) => on ? cls.add(c) : cls.delete(c) } } };
	self.backdrop = { paused: false, pause(on) { this.paused = on; } };
	try {
		POLL.on = true;
		self.paintLive();
		assert.ok(!cls.has('vt-still'));
		self.focused = false;
		self.paintLive();
		assert.ok(cls.has('vt-still'), 'another window has the focus');
		assert.equal(self.el.live.className, 'vt-livepill vt-live-ok', 'still live');
		/* Motion when not in focus (#131), the theme's Appearance */
		unfocused = 'moving';
		self.paintLive();
		assert.ok(!cls.has('vt-still'), 'on without the focus when picked');
		unfocused = 'still';
		self.paintLive();
		assert.ok(cls.has('vt-still'));
		self.focused = true;
		self.paintLive();
		assert.ok(!cls.has('vt-still'));
		power = 'low';
		self.paintLive();
		assert.ok(cls.has('vt-still'), 'Low-power router');
		assert.equal(self.backdrop.paused, true);
		unfocused = 'moving';
		self.focused = false;
		self.paintLive();
		assert.ok(cls.has('vt-still'), 'Low-power router stops it whatever the focus');
	} finally {
		global.L = saved.L;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});


test('Low-power router: the same still picture as reduced motion, no backdrop, and back with the pick kept', () => {
	const saved = { L: global.L, document: global.document };
	let power = 'low';
	const root = { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return k === 'data-vt-power' ? power : null; } };
	global.L = { env: { media: '/luci-static/vantage' } };
	global.document = { hidden: false, documentElement: root };
	const cls = new Set(), styles = [];
	const self = Object.create(view);
	self.st = { paused: false, lastErr: null, lastOk: Date.now() };
	self.el = { live: { className: '', hidden: false, setAttribute() {} }, liveText: { textContent: '' },
		root: { classList: { toggle: (c, on) => on ? cls.add(c) : cls.delete(c) } } };
	self.backdrop = { paused: false, pause(on) { this.paused = on; }, style(v) { styles.push(v); } };
	self.backdropStyle = 'stars';
	let wired = 0;
	self.paintWireState = () => { wired++; };
	try {
		POLL.on = true;
		self.applyPower();
		assert.ok(cls.has('vt-low') && cls.has('vt-still'));
		assert.deepEqual(styles.splice(0), [ 'none' ], 'no backdrop');
		assert.equal(wired, 1, 'the wires redrawn without flow dots');
		self.showBackdrop('grid');
		assert.deepEqual(styles.splice(0), [ 'none' ], 'a new pick waits');
		power = 'normal';
		self.applyPower();
		assert.ok(!cls.has('vt-low') && !cls.has('vt-still'));
		assert.deepEqual(styles, [ 'grid' ], 'the pick back');
	} finally {
		global.L = saved.L;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

test('Speed units: fmt reads the pick and a built page is painted again at once', () => {
	const fmt = load('vantage.fmt');
	const saved = { document: global.document };
	let units = 'bytes';
	global.document = { hidden: false, documentElement: { getAttribute: k => (k === 'data-vt-units' ? units : null) } };
	const self = Object.create(view);
	let painted = 0;
	self.rehealth = () => { painted++; };
	try {
		self.applyUnits();
		assert.equal(fmt.bits(8e6), '1 MB/s');
		assert.equal(painted, 0, 'before the first build there is nothing to paint');
		self.el = { root: {} };
		units = 'bits';
		self.applyUnits();
		assert.equal(fmt.bits(8e6), '8 Mbit/s');
		assert.equal(painted, 1, 'the health cards\' texts and the whole page: no wait for the next poll');
		units = 'nonsense';
		self.applyUnits();
		assert.equal(fmt.bits(8e6), '8 Mbit/s', 'anything but bytes reads as bits');
	} finally {
		fmt.setSpeedUnits('bits');
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
	/* every rate axis rounds in the unit its labels show, and the short
	   rates under a paired access point follow it */
	const src = dashboardSources();
	const rehealth = src.slice(src.indexOf('\trehealth: function() {'), src.indexOf('\n\t},', src.indexOf('\trehealth: function() {')));
	assert.ok(rehealth.includes('st.health = insight.health(') && rehealth.includes('this.paint();'), 'rehealth makes the cards\' texts again and paints');
	assert.equal(src.split('scale: bitsLabel').length, src.split('scale: bitsLabel, ceil: rateCeil').length, 'no rate sparkline without it');
	assert.equal(src.split('scale: bitsLabel, ceil: rateCeil').length, 5, 'the four of them: the radio tiles and the details of a client, a radio and the uplink');
	assert.ok(src.includes('series.chartGeom(style, sd.peak, su.peak, rateUnit())'));
	assert.ok(src.includes('bps /= rateUnit();'));
	/* the theme's event reaches the page, and a reload starts in the unit picked:
	   it is set before the first texts are made */
	assert.ok(src.includes("window.addEventListener('vantage:units', function() { self.applyUnits(); });"));
	assert.ok(src.indexOf('\t\tthis.applyUnits();\n\t\tthis.ingest(data.raw);') > 0, 'before the first ingest');
});

test('polls: the fast lane is registered before the full poll (#101: no second full poll on load)', () => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const fast = src.indexOf('poll.add(L.bind(this.refreshFast, this), FAST_S);'), full = src.indexOf('poll.add(L.bind(this.refresh, this), POLL_S);');
	assert.ok(fast > 0 && full > fast);
	assert.ok(src.indexOf('this.inputAt = this.fullAt = Date.now();') > 0 && src.indexOf('this.inputAt = this.fullAt = Date.now();') < fast, 'load() counts as the last full poll');
});

test('Low-power router: after 5 minutes without input, the full poll every 30 s and no fast lane; the next input is live at once', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let power = 'low', t = 1e12, reads = 0;
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? power : null, setAttribute() {} } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d), env: {} };
	REPLIES['file read'] = () => { reads++; return Promise.resolve({ data: '' }); };
	const self = Object.create(view);
	let fetches = 0;
	self.fetch = () => { fetches++; return Promise.resolve({}); };
	self.ingest = () => {}; self.paint = () => {}; self.paintLive = () => {};
	self.st = { lastOk: t, paused: false };
	self.el = {};
	self.m = { uplink: null };
	self.inputAt = t;
	try {
		t += 60e3;
		await self.refresh(); await self.refreshFast();
		assert.deepEqual([ fetches, reads ], [ 1, 1 ], 'watched: as always');
		t += 5 * 60e3;
		assert.equal(self.idle(), true);
		await self.refreshFast();
		assert.equal(reads, 1, 'idle: no fast lane');
		await self.refresh();
		assert.equal(fetches, 2, 'the first idle poll');
		t += 5e3; await self.refresh();
		t += 20e3; await self.refresh();
		assert.equal(fetches, 2, 'not within 30 s');
		t += 6e3; await self.refresh();
		assert.equal(fetches, 3, 'every 30 s');
		t += 4e3;
		self.noteInput();
		assert.equal(fetches, 4, 'input: at once');
		assert.equal(self.idle(), false);
		await self.refreshFast();
		assert.equal(reads, 2, 'and the fast lane again');
		power = 'normal';
		t += 60 * 60e3;
		assert.equal(self.idle(), false, 'never idle when Low-power router is off');
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		delete REPLIES['file read'];
	}
});

/* the full poll: one at a time, 2 s from the last one's start, idle (Low-power
   router) every 30 s, a clock stepped back as time gone; input while LuCI's
   refresh is paused asks nothing */
test('refresh: one at a time, spaced from the start, survives a clock step, input asks only while LuCI polls', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let t = 1e12, power = 'normal', release = null, fetches = 0;
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? power : null } };
	global.L = { env: {} };
	const self = Object.create(view);
	self.fetch = () => { fetches++; return new Promise(r => { release = r; }); };
	self.ingest = () => {}; self.paint = () => {}; self.paintLive = () => {};
	self.st = { lastOk: t, paused: false };
	self.inputAt = self.fullAt = t;
	const done = async () => { release({}); await new Promise(r => setImmediate(r)); };
	try {
		t += 1e3; self.refresh();
		assert.equal(fetches, 0, 'within 2 s of load()');
		t += 4e3; self.refresh();
		assert.equal(fetches, 1);
		t += 5e3; self.refresh();
		assert.equal(fetches, 1, 'one at a time');
		t += 1e3; await done();
		t += 1e3; self.refresh();
		assert.equal(fetches, 2, 'a slow fetch: spaced from its start, not its end');
		await done();
		t -= 3600e3; self.refresh();
		assert.equal(fetches, 3, 'a clock stepped back an hour: not stopped');
		await done();
		/* hidden, then shown within the idle spacing: not "Paused while hidden" */
		power = 'low'; self.inputAt = t - 10 * 60e3;
		t += 30e3; self.refresh(); await done();
		global.document.hidden = true; self.refresh();
		assert.equal(self.st.paused, true);
		global.document.hidden = false; t += 5e3; self.refresh();
		assert.equal(self.st.paused, false, 'shown again: not paused, though the idle spacing holds the fetch');
		/* LuCI's refresh paused: input asks nothing; resumed: it does */
		const n = fetches;
		POLL.on = false; t += 60e3; self.noteInput();
		assert.equal(fetches, n, 'paused from its indicator');
		self.inputAt = t - 10 * 60e3; POLL.on = true; self.noteInput();
		assert.equal(fetches, n + 1);
		await done();
	} finally {
		POLL.on = true;
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

test('Low-power router: a failed slow reply is asked again at the next poll; a radio read from the config keeps iwinfo on every interface', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let t = 1e12, fail = true;
	const count = {};
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? 'low' : null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const cnt = k => { count[k] = (count[k] || 0) + 1; };
	REPLIES['luci.vantage wireless'] = () => { cnt('wifi'); return fail ? Promise.reject(new Error('timeout')) : Promise.resolve({ radio0: { source: 'config', config: {}, interfaces: [ { ifname: 'ra0', config: {} }, { ifname: 'ra1', config: {} } ] } }); };
	REPLIES['luci.vantage thermal'] = () => { cnt('thermal'); return Promise.resolve([]); };
	REPLIES['luci.vantage wired'] = () => { cnt('wired'); return Promise.resolve({ hosts: [] }); };
	REPLIES['iwinfo info'] = d => { cnt('iw ' + d); return Promise.resolve({ channel: 36 }); };
	REPLIES['hostapd.ra0 get_status'] = () => Promise.resolve({ bssid: '00:00:5e:00:53:a0' });
	REPLIES['hostapd.ra1 get_status'] = () => Promise.resolve({ bssid: '00:00:5e:00:53:a1' });
	const self = Object.create(view);
	try {
		const first = await self.fetch();
		assert.equal(first.wifi, null, 'no answer is not "no radios"');
		t += 5e3; await self.fetch();
		assert.equal(count.wifi, 2, 'asked again at once, not kept for 30 s');
		fail = false;
		t += 5e3; await self.fetch();
		t += 5e3; await self.fetch();
		assert.equal(count.wifi, 3, 'an answer is kept');
		t += 30e3; await self.fetch();
		t += 30e3; await self.fetch();
		assert.deepEqual([ count['iw ra0'], count['iw ra1'] ], [ 3, 3 ], 'from the config: each interface says whether it is up');
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage (wireless|thermal|wired)|iwinfo info|hostapd\.)/.test(k)) delete REPLIES[k];
	}
});

test('#110: the weak filter leaves quiet stations out, as the card does; the quiet row keeps its error and busy state across rebuilds', async () => {
	const self = Object.create(view);
	self.quiet = { '00:00:5e:00:53:01': true };
	self.ui = { chip: 'weak', filter: '' };
	self.st = { staRates: {} };
	const far = { mac: '00:00:5e:00:53:01', signal: -84, name: 'Far' }, near = { mac: '00:00:5e:00:53:02', signal: -80, name: 'Near' };
	assert.equal(self.isWeak(far), false);
	assert.equal(self.isWeak(near), true);
	assert.equal(self.matches(far), false);
	assert.equal(self.matches(near), true);
	self.canWrite = true;
	self.loadAliases = () => Promise.resolve({});
	let painted = 0;
	self.rehealth = () => { painted++; };
	REPLIES['luci.vantage set_quiet'] = () => Promise.resolve({ ok: false, error: 'too-many' });
	const savedL = global.L;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	try {
		const busy = self.saveQuiet(near.mac, true);
		assert.equal(await self.saveQuiet(near.mac, true), false, 'one save at a time');
		await busy;
		assert.equal(painted, 1);
		assert.match(self.quietSaid['00:00:5e:00:53:02'], /already keeps 512/, 'the error waits for the rebuilt row');
		assert.ok(!self.quietBusy['00:00:5e:00:53:02']);
	} finally {
		global.L = savedL;
		delete REPLIES['luci.vantage set_quiet'];
	}
});

test('#110: the quiet row, once shown for a station, stays while its signal crosses the line', () => {
	const self = Object.create(view);
	const shown = [];
	self.quietRow = c => { shown.push(c.signal); return 'row'; };
	const body = c => {
		const quietOn = !!(self.quiet && self.quiet[c.mac]);
		if (quietOn || (c.signal != null && c.signal < insight.WEAK_DBM)) self.quietShown = c.mac;
		return !c.gone && (quietOn || self.quietShown === c.mac) ? self.quietRow(c, quietOn) : '';
	};
	/* the same rule as drawerClient, read from the source */
	const src = dashboardSources();
	assert.ok(src.includes("if (quietOn || (c.signal != null && c.signal < insight.WEAK_DBM)) this.quietShown = c.mac;"));
	assert.ok(src.includes("var quietRow = !c.gone && (quietOn || this.quietShown === c.mac) ? this.quietRow(c, quietOn) : '';"));
	const insight = load('vantage.insight');
	assert.equal(body({ mac: 'a', signal: -70 }), '', 'never weak: no row');
	assert.equal(body({ mac: 'a', signal: -80 }), 'row');
	assert.equal(body({ mac: 'a', signal: -70 }), 'row', 'kept');
	assert.equal(body({ mac: 'b', signal: -60 }), '', 'another station: its own rule');
});

test('#110: a rebuilt quiet row shows the last attempt\'s error and stays disabled while a save is under way', () => {
	const saved = { E: global.E };
	global.E = (tag, attrs, children) => ({ tag, attrs: attrs || {}, children: [].concat(children == null ? [] : children), addEventListener() {} });
	try {
		const self = Object.create(view);
		self.canWrite = true;
		const mac = '00:00:5e:00:53:02';
		self.quietSaid = { [mac]: 'The device could not write /etc/config/vantage.' };
		self.quietBusy = { [mac]: true };
		const row = self.quietRow({ mac: mac.toUpperCase() }, false);
		const [ box, , err ] = row.children;
		assert.equal(box.disabled, true, 'busy: disabled');
		assert.equal(box.checked, false);
		assert.deepEqual(err.children, [ 'The device could not write /etc/config/vantage.' ]);
		self.canWrite = false;
		assert.equal(self.quietRow({ mac }, false), '', 'no grant, not set: nothing');
	} finally {
		if (saved.E === undefined) delete global.E; else global.E = saved.E;
	}
});

/* luci-rpc getHostHints reads the leases and the ARP table: every 30 s,
   and for the three polls after a station or wired host first appears */
test('client details: the Radio row prints a dash for a channel that is not known and makes up no width', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const m = apModel(null), sta = m.clients[0], radio = m.radios[0];
	const self = Object.assign(Object.create(dview), { m, st: { staRates: {}, devRates: {}, clientHist: {}, gone: [] }, ui: {}, el: {}, quiet: {}, canWrite: false });
	const row = () => {
		const n = new FNode('x');
		append(n, self.drawerClient(sta.mac).body);
		return n.find('vt-kv').filter(r => r.children[0].textContent === 'Radio')[0].children[1].textContent;
	};
	assert.deepEqual([ radio.id, radio.channel, radio.width ], [ 'radio0', 36, 80 ]);
	assert.equal(row(), 'radio0 · channel 36 · 80 MHz', 'as before where both are known');
	/* the channel is not known (a radio that is down, a driver that gives none): the tiles' dash */
	for (const channel of [ null, 0, undefined ]) {
		radio.channel = channel;
		assert.equal(row(), 'radio0 · —', String(channel));
	}
	radio.width = null;
	assert.equal(row(), 'radio0 · —');
	/* the width alone is not known (an htmode the model cannot read) */
	radio.channel = 36;
	assert.equal(row(), 'radio0 · channel 36');
	assert.doesNotMatch(row(), /channel 0|20 MHz/);
	/* a radio the device no longer reports: its name, as before */
	sta.radio = 'radio9';
	assert.equal(row(), 'radio9');
}));

test('host hints: every 30 s, and again for three polls when a station or host is new', async () => {
	let hints = 0, stations = [ { mac: '00:00:5e:00:53:01' } ];
	REPLIES['luci-rpc getHostHints'] = () => { hints++; return Promise.resolve({ '00:00:5e:00:53:01': { name: 'one' } }); };
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({ radio0: { up: true, config: {}, interfaces: [ { ifname: 'wl0', config: { mode: 'ap' } } ] } });
	REPLIES['iwinfo assoclist'] = () => Promise.resolve(stations);
	const self = Object.create(view);
	const savedL = global.L, now = Date.now;
	let t = 1e12;
	Date.now = () => t;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const poll = async ms => { t += ms; return self.fetch(); };
	try {
		let r = await poll(0);
		assert.equal(hints, 1);
		r = await poll(5e3);
		assert.equal(hints, 1, 'kept');
		assert.equal(r.hints['00:00:5e:00:53:01'].name, 'one', 'the last reply');
		await poll(25e3);
		assert.equal(hints, 2, 'again after 30 s');
		stations = stations.concat([ { mac: '00:00:5e:00:53:02' } ]);
		await poll(5e3);
		assert.equal(hints, 2, 'the new station is this poll\'s');
		/* a failed call spends none of the three */
		const ok = REPLIES['luci-rpc getHostHints'];
		REPLIES['luci-rpc getHostHints'] = () => { hints++; return Promise.reject(new Error('timeout')); };
		const failed = await poll(5e3);
		assert.equal(failed.hints['00:00:5e:00:53:01'].name, 'one', 'the last reply kept');
		REPLIES['luci-rpc getHostHints'] = ok;
		await poll(5e3); await poll(5e3); await poll(5e3);
		assert.equal(hints, 6, 'then three answered polls in a row');
		await poll(5e3);
		assert.equal(hints, 6, 'and kept again');
	}
	finally {
		global.L = savedL; Date.now = now;
		for (const k of Object.keys(REPLIES)) if (/^(luci-rpc getHostHints|luci\.vantage wireless|iwinfo assoclist)/.test(k)) delete REPLIES[k];
	}
});

/* a pulse CSS cancelled since the last step (the dot's state changed) is
   dropped, not stepped: a time written to it would bring it back, paused,
   with nothing left to stop it (review of 1.0.19) */
test('device details: the firmware\'s build date with its age, where system board has a date; else no row', t => {
	const savedL = global.L, realNow = Date.now;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	/* 2026-11-19 12:00 UTC */
	Date.now = () => Date.UTC(2026, 10, 19, 12);
	t.after(() => { global.L = savedL; Date.now = realNow; });
	const self = Object.create(view);
	self.st = {};
	self.cpuShown = () => null;
	const rows = built => {
		self.m = { device: { model: 'Example AP', hostname: 'ap-hall', firmware: 'OpenWrt 25.12.3 r1', load: [ 0, 0, 0 ], memory: null, built } };
		return withDom(() => texts({ children: self.drawerDevice().body }));
	};
	/* built 2026-09-21 14:13:20 UTC: 58 days and some hours before */
	const all = rows(1790000000), at = all.indexOf('Firmware built');
	assert.deepEqual(all.slice(at - 2, at + 4), [ 'Firmware', 'OpenWrt 25.12.3 r1', 'Firmware built', '2026-09-21', '58 days ago', 'Kernel' ]);
	assert.deepEqual(rows(Date.UTC(2024, 2, 11) / 1000).filter((x, i, l) => l[i - 1] === 'Firmware built' || l[i - 2] === 'Firmware built'), [ '2024-03-11', '2 years ago' ]);
	assert.deepEqual(rows(Date.UTC(2026, 10, 19, 3) / 1000).filter((x, i, l) => l[i - 1] === 'Firmware built' || l[i - 2] === 'Firmware built'), [ '2026-11-19', 'today' ]);
	/* a build stamped ahead of this browser's clock: the date, no age */
	const ahead = rows(Date.UTC(2026, 11, 24) / 1000), i = ahead.indexOf('Firmware built');
	assert.deepEqual(ahead.slice(i, i + 3), [ 'Firmware built', '2026-12-24', 'Kernel' ]);
	/* no date (a custom build's other text is null in the model): no row, and nothing else moves */
	for (const none of [ null, undefined ]) {
		const bare = rows(none);
		assert.ok(!bare.includes('Firmware built'));
		assert.deepEqual(bare.slice(bare.indexOf('Firmware'), bare.indexOf('Firmware') + 3), [ 'Firmware', 'OpenWrt 25.12.3 r1', 'Kernel' ]);
	}
	/* the page asks nobody about it */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.doesNotMatch(src.slice(src.indexOf('builtRow: function'), src.indexOf('handleKey: function')), /fetch|XMLHttpRequest|rpc\.|call[A-Z]\w*\(/);
});

/* #132: by live traffic the rows changed places at every poll */
test('client table: by name until a header is clicked, and the pick is kept for this browser', () => {
	const savedWindow = global.window, savedL = global.L, box = {};
	global.L = { env: {} };
	global.window = {
		sessionStorage: { getItem: () => null, setItem() {} },
		localStorage: { getItem: k => k === 'vantage.sort.v1' ? box.v || null : null, setItem(k, v) { if (k === 'vantage.sort.v1') box.v = v; } }
	};
	const load = () => {
		const self = Object.create(view);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.paintClients = () => {};
		return self;
	};
	const byName = { wifi: { key: 'name', dir: 1 }, wired: { key: 'name', dir: 1 }, all: { key: 'name', dir: 1 } };
	try {
		let self = load();
		assert.deepEqual(self.ui.sorts, byName);
		self.setSort('live');
		assert.deepEqual(self.ui.sorts.wifi, { key: 'live', dir: -1 }, 'the busiest first');
		self.setSort('live');
		assert.deepEqual(self.ui.sorts.wifi, { key: 'live', dir: 1 }, 'a second click turns it round');
		self.ui.kind = 'wired';
		self.setSort('seen');
		assert.deepEqual(load().ui.sorts, { wifi: { key: 'live', dir: 1 }, wired: { key: 'seen', dir: 1 }, all: { key: 'name', dir: 1 } }, 'kept, each list its own');
		/* another tab, opened before those picks, changes one list: the other's pick stays */
		const other = load();
		box.v = JSON.stringify({ wifi: { key: 'signal', dir: -1 }, wired: { key: 'seen', dir: 1 } });
		other.ui.kind = 'wired';
		other.setSort('link');
		assert.deepEqual(load().ui.sorts, { wifi: { key: 'signal', dir: -1 }, wired: { key: 'link', dir: -1 }, all: { key: 'name', dir: 1 } });
		/* the header's click goes through setSort, the table is in the pick's order, and the
		   backdrop and a pick made while the page is open follow Motion when not in focus (#131) */
		const src = dashboardSources();
		assert.ok(src.includes("'click': function() { self.setSort(c[0]); }"));
		assert.ok(src.includes("var so = ui.sorts[ui.kind];") && src.includes("var va = self.sortValue(a, so.key), vb = self.sortValue(b, so.key);"));
		assert.ok(src.includes("{ external: true, unfocused: movesUnfocused, unit: unitPx }"));
		assert.ok(src.includes("window.addEventListener('vantage:unfocused', function() { self.paintLive(); });"));
		/* a stored pick the list has no column for, or no direction: by name */
		box.v = JSON.stringify({ wifi: { key: 'seen', dir: 1 }, wired: { key: 'link', dir: 2 } });
		assert.deepEqual(load().ui.sorts, byName);
		box.v = '[';
		assert.deepEqual(load().ui.sorts, byName, 'not JSON');
	} finally {
		global.window = savedWindow;
		global.L = savedL;
	}
});

/* ------------------------------------------- paired access points (#127) */

/* shared DOM stub from tests/dom-stub.js */
const { FNode, PNode, append, fdom, withFakeDom, withPatchDom, dashboardSources } = require('./dom-stub');
const dview = loadView(fdom);

test('Wireless networks: WPA2 that lets TKIP in has the lock and says why; the same network without it is a row of its own', () => withFakeDom(() => {
	const model = load('vantage.model');
	const ifc = (ifname, encryption) => ({ ifname, section: ifname, config: { mode: 'ap', ssid: 'Home', encryption } });
	const self = Object.create(dview);
	self.m = model.build({ wifi: { radio0: { up: true, config: { band: '2g' }, interfaces: [ ifc('wl0', 'psk2+tkip+ccmp') ] },
		radio1: { up: true, config: { band: '5g' }, interfaces: [ ifc('wl1', 'psk2+ccmp') ] } } });
	self.st = { ssidRates: {} };
	self.el = { ssids: new FNode('div') };
	self.paintSsids();
	const rows = () => self.el.ssids.children.map(r => { const sec = r.find('vt-sec')[0]; return [ sec.attrs.class, sec.attrs.title, sec.textContent, sec.children.length ]; });
	assert.deepEqual(rows(), [ [ 'vt-sec vt-t-warn', 'WPA2-Personal (TKIP allowed)', 'WPA2', 1 ], [ 'vt-sec', 'WPA2-Personal', 'WPA2', 0 ] ], 'amber with the lock icon, and none on the other');
	/* the older spelling, a slash before the ciphers, as luci.vantage wireless passes it on */
	self.m = model.build({ wifi: { radio0: { up: true, config: { band: '2g' }, interfaces: [ ifc('wl0', 'wpa2/tkip+aes') ] },
		radio1: { up: true, config: { band: '5g' }, interfaces: [ ifc('wl1', 'psk2/tkip') ] }, radio2: { up: true, config: { band: '6g' }, interfaces: [ ifc('wl2', 'psk2/ccmp') ] } } });
	self.el = { ssids: new FNode('div') };
	self.paintSsids();
	assert.deepEqual(rows(), [ [ 'vt-sec vt-t-warn', 'WPA2-Enterprise (TKIP allowed)', 'WPA2-Ent', 1 ], [ 'vt-sec vt-t-warn', 'WPA2-Personal (TKIP allowed)', 'WPA2', 1 ], [ 'vt-sec', 'WPA2-Personal', 'WPA2', 0 ] ]);
}));

/* the drawer says aria-modal: the keyboard must not reach the page behind it */
test('details drawer: Tab and Shift+Tab go round its controls, come back from the page behind, and closing returns the focus', () => withFakeDom(() => {
	const self = Object.create(dview);
	self.el = {};
	const layer = self.buildDrawer(), behind = E('button', {}), root = E('div', {}, [ behind, layer ]);
	self.el.root = root;
	self.ui = { drawer: { kind: 'client', id: '00:00:5e:00:53:21' }, editing: null };
	self.paintDrawer = () => {}; self.paintClients = () => {};
	global.document.body = { classList: { contains: () => false } };
	global.window.setTimeout = fn => fn();
	global.window.requestAnimationFrame = fn => fn();
	const close = self.el.drawerClose;
	const a = E('button', {}), b = E('input', {}), off = E('button', { disabled: 'disabled' }), skipped = E('a', { href: '#x', tabindex: '-1' }), c = E('a', { href: '#y' });
	fdom.content(self.el.drawerBody, [ E('p', {}, [ a ]), b, off, skipped, E('span', {}, [ 'text' ]), c ]);
	const tab = (shift, from, more) => {
		global.document.activeElement = from;
		const ev = Object.assign({ key: 'Tab', shiftKey: shift, target: from, stopped: false, preventDefault() { this.stopped = true; } }, more);
		self.handleKey(ev);
		return [ ev.stopped, global.document.activeElement ];
	};
	assert.deepEqual(tab(false, c), [ true, close ], 'Tab from the last control: the first');
	assert.deepEqual(tab(true, close), [ true, c ], 'Shift+Tab from the Close button: the last, not the page behind');
	assert.deepEqual([ tab(false, a), tab(true, b), tab(false, close), tab(true, c) ], [ [ false, a ], [ false, b ], [ false, close ], [ false, c ] ], 'in between the browser steps');
	assert.deepEqual([ tab(false, behind), tab(true, behind) ], [ [ true, close ], [ true, c ] ], 'from a control of the page behind: back into the drawer');
	assert.deepEqual(tab(false, null), [ true, close ], 'and from nowhere (the control that had the focus was repainted)');
	/* a poll repaints the body: the controls as they are now */
	const d = E('button', {});
	fdom.content(self.el.drawerBody, [ d ]);
	assert.deepEqual([ tab(false, d), tab(true, close) ], [ [ true, close ], [ true, d ] ]);
	fdom.content(self.el.drawerBody, []);
	assert.deepEqual(tab(false, close), [ true, close ], 'the Close button alone');
	/* another dialog over the drawer (the theme's command palette, LuCI's modal) keeps its own Tab; so do the browser's shortcuts */
	const inDialog = { closest: sel => sel === '[role="dialog"]' ? {} : null };
	assert.deepEqual(tab(false, inDialog), [ false, inDialog ]);
	global.document.body = { classList: { contains: cl => cl === 'modal-overlay-active' } };
	assert.deepEqual(tab(false, behind), [ false, behind ]);
	global.document.body = { classList: { contains: () => false } };
	assert.deepEqual(tab(false, behind, { ctrlKey: true }), [ false, behind ]);
	/* closing gives the focus back to what opened it, and Tab is the page's again */
	const opener = { isConnected: true, focus() { global.document.activeElement = this; } };
	self.ui.drawer = null;
	self.el.drawer.hidden = true;
	global.document.activeElement = opener;
	self.openDrawer('client', '00:00:5e:00:53:21');
	assert.equal(global.document.activeElement, close, 'opened: on its Close button');
	self.closeDrawer();
	assert.equal(global.document.activeElement, opener);
	assert.deepEqual(tab(false, behind), [ false, behind ]);

	/* Top talkers builds its rows anew at every poll: the device's row that had the focus has
	   it again, wherever it ranks now; a device no longer ranked leaves it to no other */
	{
		const at = () => (global.document.activeElement || { getAttribute: () => null }).getAttribute('data-mac');
		const A = '00:00:5e:00:53:a1', B = '00:00:5e:00:53:a2';
		const talker = mac => ({ mac, name: mac, wired: false, total: 4000, share: 0.5, down: 3000, up: 1000 });
		self.m = { clients: [], wiredHosts: [] };
		self.el.talkers = new FNode('div');
		self.tiles = { talk: self.el.talkers };
		const paint = list => { self.st = { talkers: list.map(talker) }; self.paintTalkers(); };
		paint([ A, B ]);
		self.el.talkers.children[1].focus();
		paint([ B, A ]);
		assert.deepEqual([ at(), global.document.activeElement === self.el.talkers.children[0] ], [ B, true ], 'the same device, now first');
		const had = global.document.activeElement;
		paint([ A ]);
		assert.equal(global.document.activeElement, had, 'gone from the list: not given to another row');
		global.document.activeElement = opener;
		paint([ A, B ]);
		assert.equal(global.document.activeElement, opener, 'a focus elsewhere stays there');
		/* a focused row that drops into a hidden overflow row must not call focus() on a hidden element */
		const C = '00:00:5e:00:53:a3', D = '00:00:5e:00:53:a4';
		self.tiles.talk.getBoundingClientRect = () => ({ bottom: 236 });
		global.window.getComputedStyle = () => ({ paddingBottom: '16px', borderBottomWidth: '1px' });
		const savedRect = FNode.prototype.getBoundingClientRect;
		FNode.prototype.getBoundingClientRect = function() {
			const i = (self.moreTalkers || []).indexOf(this);
			return { bottom: this.hidden || i < 0 ? 0 : 220 + 62 * (i + 1), height: this.hidden || i < 0 ? 0 : 60 };
		};
		try {
			paint([ A, B, C, D ]);
			const rowA = self.el.talkers.children[0];
			rowA.focus();
			paint([ B, C, D, A ]);
			const hiddenA = self.moreTalkers[0];
			assert.equal(hiddenA.hidden, true);
			assert.notEqual(global.document.activeElement, hiddenA, 'hidden overflow row is never focused');
		} finally { FNode.prototype.getBoundingClientRect = savedRect; }
	}

	/* Top talkers builds its rows anew at every poll: the row that opened the drawer is
	   gone by the time it closes, and the one that stands for the same client now gets the focus */
	const A = '00:00:5e:00:53:a1', B = '00:00:5e:00:53:a2';
	const talker = (mac, name) => ({ mac, name, wired: false, total: 4000, share: 0.5, down: 3000, up: 1000 });
	self.m = { clients: [ { mac: A, name: 'phone', icon: 'phone' }, { mac: B, name: 'laptop', icon: 'laptop' } ], wiredHosts: [] };
	self.el.talkers = new FNode('div');
	self.tiles = { clients: E('section', {}, [ E('tr', { 'data-mac': B, 'tabindex': '0' }) ]), talk: E('section', {}, [ self.el.talkers ]) };
	const rowOf = mac => self.el.talkers.children.filter(r => r.getAttribute('data-mac') === mac)[0];
	const paintTalk = list => { self.st = { talkers: list }; self.paintTalkers(); };
	const openFrom = (el, mac) => { self.el.drawer.hidden = true; global.document.activeElement = el; self.openDrawer('client', mac); };
	paintTalk([ talker(A, 'phone'), talker(B, 'laptop') ]);
	const first = rowOf(B);
	assert.equal(first.tag, 'button', 'a row says whose it is');
	openFrom(first, B);
	paintTalk([ talker(B, 'laptop'), talker(A, 'phone') ]);
	assert.notEqual(rowOf(B), first, 'the poll built another row');
	self.closeDrawer();
	assert.equal(global.document.activeElement, rowOf(B), 'the same client\'s row in the same tile, not the Clients tile\'s');
	/* the client is no talker any more: nothing in that tile stands for it, and the focus is left where it is */
	openFrom(rowOf(B), B);
	paintTalk([ talker(A, 'phone') ]);
	self.closeDrawer();
	assert.equal(global.document.activeElement, close);
	/* opened for something that is no client, from a control a poll replaced: as before */
	openFrom(rowOf(A), 'radio0');
	self.ui.drawer = { kind: 'radio', id: 'radio0' };
	paintTalk([ talker(A, 'phone') ]);
	self.closeDrawer();
	assert.equal(global.document.activeElement, close);
}));

test('rename: Enter saves once, and a save that finishes late does not close an editor opened since', async () => {
	const saved = { E: global.E, document: global.document, window: global.window };
	const A = '00:00:5e:00:53:21', B = '00:00:5e:00:53:22';
	const flush = () => new Promise(r => setTimeout(r, 0));
	/* withFakeDom's globals, kept over the awaits */
	withFakeDom(() => { Object.assign(saved, { fake: { E: global.E, document: global.document, window: global.window } }); });
	Object.assign(global, saved.fake);
	try {
		const self = Object.create(dview);
		self.aliases = Object.create(null);
		self.ui = { drawer: { kind: 'client', id: A }, editing: null };
		const saves = [], done = [];
		let rerenders = 0;
		self.saveAlias = (mac, name) => { saves.push([ mac, name ]); return new Promise(r => done.push(r)); };
		self.rerender = () => { rerenders++; };
		self.paintDrawer = () => {};
		const edit = (mac, name) => {
			const slot = self.el.renameSlot = new FNode('div');
			self.startRename({ mac, alias: '' });
			const input = slot.find('vt-rename-input')[0];
			input.value = name;
			return { is: self.ui.editing, enter: () => input.on.keydown({ key: 'Enter', preventDefault() {} }), save: slot.find('vt-btn-primary')[0], err: slot.find('vt-form-err')[0] };
		};
		self.el = {};
		const first = edit(A, 'Printer');
		first.enter(); first.enter(); first.save.on.click();
		assert.deepEqual(saves, [ [ A, 'Printer' ] ], 'Enter twice and a click: one save, the button says it is under way');
		assert.equal(first.save.disabled, true);
		/* the drawer moves on to another client, and its editor opens */
		self.ui.editing = null;
		const second = edit(B, 'Laptop');
		assert.notEqual(second.is, first.is);
		done.shift()(true); await flush();
		assert.equal(self.ui.editing, second.is, 'the first save came back: the second editor stays open');
		assert.equal(rerenders, 1, 'and the saved name is shown, for the client it was typed for');
		second.enter();
		assert.deepEqual(saves[1], [ B, 'Laptop' ]);
		/* the same client's editor closed and opened again while its save is out */
		self.ui.editing = null;
		const again = edit(B, 'Laptop 2');
		done.shift()(true); await flush();
		assert.equal(self.ui.editing, again.is, 'an earlier editor of the same client does not close it either');
		/* its own save closes it; a refused one leaves it open and lets Enter try again */
		again.enter();
		done.shift()(false); await flush();
		assert.deepEqual([ self.ui.editing, again.save.disabled, again.err.hidden, saves.length ], [ again.is, false, false, 3 ]);
		again.enter();
		assert.equal(saves.length, 4);
		done.shift()(true); await flush();
		assert.deepEqual([ self.ui.editing, rerenders ], [ null, 3 ]);
	} finally { Object.assign(global, { E: saved.E, document: saved.document, window: saved.window }); }
});

const AP_ID = '0123456789abcdef';
/* a router with one Wi-Fi network, two stations, a host on lan2 and one
   behind ap-hall on lan1, and its WAN */
function apModel(collector, heard) {
	const model = load('vantage.model');
	const m = model.build({
		ifaces: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'wan', up: true, l3_device: 'wan', device: 'wan', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.10' } ] }
		],
		devs: { 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'lan1', 'lan2', 'phy0-ap0' ] }, lan1: { devtype: 'ethernet', carrier: true, speed: '1000F' },
			lan2: { devtype: 'ethernet', carrier: true, speed: '1000F' }, wan: { devtype: 'ethernet', carrier: true, speed: '1000F' }, 'phy0-ap0': { devtype: 'wlan' } },
		wifi: { radio0: { up: true, config: { band: '5g', channel: '36', htmode: 'HE80' }, interfaces: [ { ifname: 'phy0-ap0', config: { ssid: 'Home', mode: 'ap', network: [ 'lan' ] } } ] } },
		assoc: { 'phy0-ap0': [ { mac: '00:00:5E:00:53:01', signal: -50 }, { mac: '00:00:5E:00:53:02', signal: -80 } ] },
		hints: { '00:00:5E:00:53:31': { name: 'printer', ipaddrs: [ '192.0.2.131' ] }, '00:00:5E:00:53:21': { name: 'phone', ipaddrs: [ '192.0.2.121' ] } },
		fdb: [ { mac: '02:00:5e:10:00:01', port: 'lan1', bridge: 'br-lan', seen: 1 }, { mac: '00:00:5e:00:53:31', port: 'lan1', bridge: 'br-lan', seen: 1 },
			{ mac: '00:00:5e:00:53:32', port: 'lan2', bridge: 'br-lan', seen: 1 } ].concat(heard || []),
		collector
	});
	m.wired = false;
	return m;
}
/* ap-hall at the gateway's address: a branch, never the gateway */
const hall = (extra, report) => Object.assign({ id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', state: 'ok', error: null, age: 3, report: Object.assign({
	name: 'OpenWrt', model: 'Example AP', uptime: 3600, mac: '02:00:5e:10:00:01',
	ssids: [ { ifname: 'phy1-ap0', bssid: '02:00:5e:10:00:11', ssid: 'Hall', freq: 5180, channel: 36, band: '5g' } ],
	stations: [ { mac: '00:00:5e:00:53:21', ifname: 'phy1-ap0', signal: -88, rxRate: 72200, txRate: 144400, rx: 8000, tx: 64000, connected: 60 } ],
	wired: [ { mac: '00:00:5e:00:53:31', port: 'lan2', speed: 1000 }, { mac: '00:00:5e:00:53:41', port: 'lan3', speed: 100, rx: 4000, tx: 9000 } ] }, report) }, extra);

test('paired access points: repeat reports keep one observation and lost coverage does not disconnect a named client', () => withFakeDom(() => {
	const old = Date.now, saved = global.L, start = 1800000000000;
	const mac = '00:00:5e:00:53:21', host = '00:00:5e:00:53:31', local = '00:00:5e:00:53:05';
	const self = Object.assign(Object.create(dview), { resolveMore() {}, saveStore() {}, aliases: {
		[mac]: { name: 'Phone' }, [host]: { name: 'Printer' }, [local]: { name: 'Local' }
	} });
	let tick = start;
	Date.now = () => tick;
	global.L = { env: {}, url: (...p) => '/' + p.join('/') };
	function poll(ms, ap, took = ms, asked = took) {
		tick = start + ms;
		return self.ingest({ at: tick, started: tick, info: { uptime: 100 + ms / 1000 },
			collector: ap ? { aps: [ ap ] } : null, collectorAt: start + took, collectorAsked: start + asked, wifi: {}, assoc: {}, devs: {}, ifaces: [] });
	}
	try {
		self.initState({ raw: {} });
		poll(0, hall({ age: 0 }));
		poll(5000, hall({ age: 0 }), 0);
		poll(8500, hall({ age: 5 }), 8500, 5000);
		poll(30150, hall({ age: 30, error: 'timeout' }));
		poll(60000, hall({ age: 60, error: 'timeout' }));
		assert.deepEqual(self.st.clientHist[mac].map(p => p[0]), [ start ], 'the same report, including subsecond jitter');
		assert.deepEqual([ self.st.named[mac].at, self.st.named[host].at ], [ start, start ]);
		const gone = poll(65000, hall({ age: 65, state: 'offline', error: 'timeout', report: null }));
		assert.deepEqual(gone.offline.map(c => c.mac), [ local ], 'keep ordinary local offline entries');
		assert.equal(gone.clientsPartial, true);
		assert.doesNotMatch(self.drawerClient(mac).body[0].textContent, /Not connected|not associated/);
		assert.deepEqual(poll(70000, null).offline.map(c => c.mac), [ local ]);
		const partial = poll(75000, hall({ age: 1 }, { incomplete: true, stations: [] }));
		assert.ok(!partial.offline.some(c => c.mac === mac));
		assert.equal(self.st.named[host].at, start + 74000);
		const clipped = poll(80000, hall({ age: 0 }, { wiredIncomplete: true, stations: [], wired: [] }));
		assert.ok(!clipped.offline.some(c => c.mac === host), 'missing wired coverage');
		assert.ok(clipped.offline.some(c => c.mac === mac), 'complete Wi-Fi list');
		const fresh = poll(85000, hall({ age: 2 }, { stations: [] }));
		assert.equal(fresh.offline.find(c => c.mac === mac).lastSeen, start);
		assert.equal(fresh.clientsPartial, false);
		poll(95000, hall({ age: 1 }));
		assert.equal(self.st.clientHist[mac].at(-1)[0], start + 94000);
		assert.equal(self.st.named[mac].at, start + 94000);
	} finally { Date.now = old; global.L = saved; }
}));

test('paired access points: an unnamed client drawer waits for complete coverage of its own list', () => withFakeDom(() => {
	const old = Date.now, saved = global.L, start = 1800000000000;
	let tick = start;
	Date.now = () => tick;
	global.L = { env: {}, url: (...p) => '/' + p.join('/') };
	try {
		for (const wired of [ false, true ]) {
			const mac = wired ? '00:00:5e:00:53:31' : '00:00:5e:00:53:21';
			const self = Object.assign(Object.create(dview), { resolveMore() {}, saveStore() {}, el: {}, aliases: {} });
			self.initState({ raw: {} });
			function poll(ms, ap) {
				tick = start + ms;
				self.ingest({ at: tick, started: tick, info: { uptime: 100 + ms / 1000 },
					collector: ap ? { aps: [ ap ] } : null, collectorAt: tick, collectorAsked: tick, wifi: {}, assoc: {}, devs: {}, ifaces: [] });
			}
			poll(0, hall({ age: 0 }));
			self.ui.drawer = { kind: 'client', id: mac };
			self.drawerClient(mac);
			const status = () => self.drawerClient(mac).body[0].textContent;
			poll(10000, null);
			assert.match(status(), /Client list incomplete/);
			assert.deepEqual(Object.keys(self.st.named), [], 'viewing a device adds no entry to the named history');
			assert.equal(self.m.clientsPartial, false, 'no blanket warning for unrelated local clients');
			poll(20000, hall({ age: 0 }, { wiredIncomplete: wired, incomplete: !wired, stations: [], wired: [] }));
			assert.match(status(), /Client list incomplete/);
			poll(30000, hall({ age: 0 }, { wiredIncomplete: !wired, incomplete: wired, stations: [], wired: [] }));
			assert.match(status(), /Not connected/);
		}
	} finally { Date.now = old; global.L = saved; }
}));

test('network path: visible family facts stay tied to their link and all identifiers are sensitive (#344)', () => withFakeDom(() => {
	const self = Object.create(dview);
	const line = { iface: 'fiber', families: [
		{ family: 4, iface: 'fiber', addresses: [ '203.0.113.2/24' ], prefixes: [], gateway: '203.0.113.1', dns: [ '192.0.2.53' ], proto: 'dhcp', uptime: 125 },
		{ family: 6, iface: 'fiber6', addresses: [ '2001:db8:1::a/64' ], prefixes: [ '2001:db8:2::/56' ], gateway: 'fe80::1', dns: [ '2001:db8::53' ], proto: 'dhcpv6', uptime: 67 }
	] };
	const e = self.el = { upstream: new FNode('div'), connections: new FNode('span'), connectionValue: new FNode('b'), connectionBar: new FNode('span') };
	self.m = { uplinks: [ line, { iface: 'backup', families: [ { ...line.families[0], iface: 'backup', addresses: [ '198.51.100.1/24' ] } ] } ] };
	self.connections = { count: 225, max: 200 };
	self.paintUpstreams();
	const rows = e.upstream.find('vt-upstream');
	assert.equal(rows.length, 3);
	assert.match(rows[0].textContent, /IPv4.*203\.0\.113\.2\/24/);
	assert.match(rows[1].textContent, /IPv6.*2001:db8:1::a\/64.*2001:db8:2::\/56/);
	assert.match(rows[2].textContent, /backup.*198\.51\.100\.1/);
	for (const text of [ 'fiber', 'fiber6', 'backup', '203.0.113.2', '2001:db8:1::a', '2001:db8:2::', 'fe80::1', '192.0.2.53', '2001:db8::53' ])
		assert.ok(e.upstream.find('vt-sens').some(n => n.textContent.includes(text)), text);
	assert.equal(e.connectionValue.textContent, '225 / 200');
	assert.equal(e.connectionBar.style.width, '100.00%');
	self.connections = null;
	self.m.uplinks = [];
	self.paintUpstreams();
	assert.equal(e.connections.hidden, true);
	assert.equal(e.upstream.hidden, true);
	assert.equal(e.upstream.textContent, '');
}));

function hero(m) {
	const self = Object.create(dview);
	self.m = m;
	self.st = { devRates: {}, radioRates: {}, ssidRates: {}, staRates: {}, uplinkRate: null };
	self.el = { path: new FNode('div'), wires: new FNode('svg'), flows: new FNode('div') };
	self.el.path.appendChild(self.el.wires);
	self.el.path.appendChild(self.el.flows);
	self.buildHeroNodes(self.heroKey());
	self.updateHero();
	return self;
}

/* #213: a router with a guest network, a lab and a VPN has an address on each; its node showed lan's and nothing of the others */
test('the path: this device\'s node counts its other addresses, and the label opens to list them with their networks (#213)', () => withFakeDom(() => {
	const self = hero(apModel(null));
	/* as model.addrNets lists them: each address with its network and that network's state */
	const net = (name, up, addrs) => ({ name, dev: 'br-' + name, up, addrs: addrs.map(addr => ({ addr, name, up })) });
	assert.deepEqual(self.m.networks.filter(n => n.name === 'lan')[0].addrs, [ '192.0.2.1/24' ]);
	const lan = self.m.addrNets.filter(n => n.name === 'lan')[0];
	assert.deepEqual(lan.addrs, [ { addr: '192.0.2.1/24', name: 'lan', up: true } ]);
	const ap = self.el.path.find('vt-node-ap')[0], one = cls => ap.find(cls)[0];
	const node = () => [ one('vt-node-addr').textContent, one('vt-node-more').textContent, !!one('vt-node-more').hidden, !!one('vt-node-nets').hidden,
		one('vt-node-nets').find('vt-node-net').map(n => n.children.map(c => c.textContent)) ];
	/* one network: its address as before, no label */
	assert.deepEqual(node(), [ '192.0.2.1', '', true, true, [] ]);
	/* three more on the networks that are up; the one shown is not among them, nor one of a network that is down */
	self.m.addrNets = [ net('guest', true, [ '198.51.100.1/24' ]), net('lab', true, [ '203.0.113.1/24', '203.0.113.129/25' ]), lan, net('off', false, [ '198.51.100.129/25' ]), net('bare', true, []) ];
	self.updateHero();
	assert.deepEqual(node(), [ '192.0.2.1', '+3 more', false, true, [] ]);
	assert.deepEqual([ one('vt-node-addr').tag, one('vt-node-more').tag, ap.tag ], [ 'span', 'span', 'button' ], 'no second control inside the node\'s button');
	/* the label's click is its own: it opens the list, not the device's details */
	let opened = 0, stopped = 0;
	self.openDrawer = () => { opened++; };
	const click = () => one('vt-node-more').on.click({ preventDefault() {}, stopPropagation() { stopped++; } });
	click();
	assert.deepEqual(node(), [ '192.0.2.1', 'Show fewer', false, false, [ [ 'guest', '198.51.100.1' ], [ 'lab', '203.0.113.1' ], [ 'lab', '203.0.113.129' ] ] ]);
	assert.deepEqual([ opened, stopped ], [ 0, 1 ]);
	/* a poll keeps it open, and follows a change */
	self.updateHero();
	assert.equal(one('vt-node-nets').find('vt-node-net').length, 3);
	self.m.addrNets = self.m.addrNets.slice(1);
	self.updateHero();
	assert.deepEqual(node()[4], [ [ 'lab', '203.0.113.1' ], [ 'lab', '203.0.113.129' ] ]);
	click();
	assert.deepEqual(node(), [ '192.0.2.1', '+2 more', false, true, [] ]);
	/* open, with more than the node lists: sixteen, and how many are left */
	self.m.addrNets = [ lan ].concat(Array.from({ length: 20 }, (_, i) => net('n' + String(i).padStart(2, '0'), true, [ '198.51.100.' + (i + 1) + '/24' ])));
	self.updateHero();
	click();
	const rows = one('vt-node-nets').find('vt-node-net');
	assert.deepEqual([ rows.length, rows[16].textContent ], [ 17, '+4 more' ]);
	/* nothing left to list: the open label shows nothing, and no label */
	self.m.addrNets = [ lan ];
	self.updateHero();
	assert.deepEqual(node(), [ '192.0.2.1', '', true, true, [] ]);
}));

/* review of 1.3.3, 7: an access point's LAN is its line to the internet, and the lists the node and the details read left the lines out */
test('a bridged access point with two addresses on its LAN: the node counts the second, the details list both; an alias that is up counts under a first network that is down', () => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	try {
		const a = (ip, mask) => ({ address: ip, mask: mask || 24 });
		const build = ifaces => {
			const m = load('vantage.model').build({ ifaces, devs: { 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'eth0', 'phy0-ap0' ] }, eth0: { devtype: 'ethernet', carrier: true, speed: '1000F' }, 'phy0-ap0': { devtype: 'wlan' } },
				wifi: { radio0: { up: true, config: { band: '5g', channel: '36', htmode: 'HE80' }, interfaces: [ { ifname: 'phy0-ap0', config: { ssid: 'Home', mode: 'ap', network: [ 'lan' ] } } ] } } });
			m.wired = false;
			return m;
		};
		const lan = { interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', proto: 'static', 'ipv4-address': [ a('192.0.2.2'), a('192.0.2.3') ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.0.2.1' } ] };
		const self = hero(build([ lan ]));
		assert.deepEqual([ self.m.uplink.iface, self.m.networks.length ], [ 'lan', 0 ], 'the LAN is the line: no other network');
		const ap = self.el.path.find('vt-node-ap')[0], one = cls => ap.find(cls)[0];
		const open = () => { if (one('vt-node-nets').hidden) one('vt-node-more').on.click({ preventDefault() {}, stopPropagation() {} }); };
		const node = () => { open(); return [ one('vt-node-addr').textContent, one('vt-node-nets').find('vt-node-net').map(n => n.children.map(c => c.textContent)) ]; };
		assert.equal(self.el.path.find('vt-node-gw')[0].find('vt-node-title')[0].textContent, '192.0.2.1', 'the gateway on the line\'s node');
		assert.equal(one('vt-node-more').textContent, '+1 more');
		assert.deepEqual(node(), [ '192.0.2.2', [ [ 'lan', '192.0.2.3' ] ] ]);
		/* the details: a Networks section with the LAN and both */
		Object.assign(self.st, { temps: [] });
		self.cpuShown = () => null;
		const rows = () => { const sec = self.drawerDevice().body.filter(n => n instanceof FNode && n.find('vt-dsec-nets').length)[0];
			return sec ? sec.find('vt-kv').map(kv => [ kv.children[0].textContent, kv.children[1].find('vt-copy-text').map(n => n.textContent).join(' ') || kv.children[1].textContent ]) : null; };
		assert.deepEqual(rows().map(r => r[0]), [ 'lanbr-lan' ]);
		assert.match(rows()[0][1], /192\.0\.2\.2\/24.*192\.0\.2\.3\/24/);

		/* iot is down and holds nothing; iot_b, on the same bridge, is up with an address: counted, under its own name */
		self.m = build([ lan, { interface: 'iot', up: false, l3_device: 'br-iot', proto: 'static', 'ipv4-address': [] },
			{ interface: 'iot_b', up: true, l3_device: 'br-iot', proto: 'static', 'ipv4-address': [ a('198.51.100.1') ] },
			{ interface: 'off', up: false, l3_device: 'br-off', proto: 'static', 'ipv4-address': [ a('203.0.113.1') ] } ]);
		self.updateHero();
		assert.equal(one('vt-node-more').textContent, 'Show fewer');
		assert.deepEqual(node(), [ '192.0.2.2', [ [ 'iot_b', '198.51.100.1' ], [ 'lan', '192.0.2.3' ] ] ], 'not the address of a network that is down');
		assert.deepEqual(rows().map(r => r[0]), [ 'iotbr-iot', 'lanbr-lan', 'offbr-off' ], 'one entry a device, under its first network; one that is down with an address too');

		/* a router: the line's own address is on the line's node, and is not counted on this device's; the details list the line among the networks */
		const router = hero(apModel(null));
		const rap = router.el.path.find('vt-node-ap')[0];
		assert.deepEqual([ router.el.path.find('vt-node-gw')[0].find('vt-node-title')[0].textContent, rap.find('vt-node-addr')[0].textContent, rap.find('vt-node-more')[0].textContent ], [ '203.0.113.2', '192.0.2.1', '' ]);
		/* a second address on the line is on no node: counted */
		router.m.addrNets.filter(n => n.name === 'wan')[0].addrs.push({ addr: '203.0.113.9/24', name: 'wan', up: true });
		router.updateHero();
		assert.equal(rap.find('vt-node-more')[0].textContent, '+1 more');
		Object.assign(router.st, { temps: [] });
		router.cpuShown = () => null;
		const sec = router.drawerDevice().body.filter(n => n instanceof FNode && n.find('vt-dsec-nets').length)[0];
		assert.deepEqual(sec.find('vt-kv').map(kv => kv.children[0].textContent), [ 'lanbr-lan', 'wan' ]);
	} finally { global.L = savedL; }
}));

test('the device\'s details list its networks with every address on each; none that is down without one, and no section without networks (#213)', () => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	try {
		const self = Object.create(dview);
		self.st = { temps: [] };
		self.cpuShown = () => null;
		/* as model.addrNets lists them: each address with its network and that network's state */
		const net = (name, dev, up, addrs) => ({ name, dev, up, addrs: addrs.map(addr => ({ addr, name, up })) });
		self.m = { device: { model: 'Router', hostname: 'gw', load: [ 0, 0, 0 ], memory: null }, addrNets: [
			net('guest', 'br-guest', true, [ '198.51.100.1/24' ]), net('lab', 'lab', true, [ '203.0.113.1/24', '203.0.113.129/25' ]),
			net('parked', 'br-parked', false, []), net('idle', 'br-idle', true, []), net('kept', 'br-kept', false, [ '192.0.2.1/24' ]) ] };
		const section = () => self.drawerDevice().body.filter(n => n instanceof FNode && n.find('vt-dsec-nets').length)[0];
		const sec = section();
		assert.equal(sec.find('vt-dsec-title')[0].textContent, 'Networks');
		const rows = sec.find('vt-kv').map(kv => [ kv.children[0].children.length ? kv.children[0].childNodes.map(c => typeof c === 'string' ? c : '(' + c.textContent + ')').join('') : kv.children[0].textContent, kv.children[1].textContent ]);
		assert.deepEqual(rows.map(r => r[0]), [ 'guest(br-guest)', 'lab', 'idle(br-idle)', 'kept(br-kept)' ], 'its device beside the name where it is another; "parked" is down and has none');
		assert.match(rows[0][1], /198\.51\.100\.1\/24/);
		assert.match(rows[1][1], /203\.0\.113\.1\/24.*203\.0\.113\.129\/25/, 'every address of one');
		assert.equal(rows[2][1], '—', 'up, without an address');
		assert.match(rows[3][1], /192\.0\.2\.1\/24/, 'down, with one');
		assert.equal(sec.find('vt-copy').length || sec.all().filter(n => n.tag === 'button').length, 4, 'a Copy for each address');
		self.m.addrNets = Array.from({ length: 20 }, (_, i) => ({ name: 'n' + i, dev: 'n' + i, up: true, addrs: [] }));
		assert.deepEqual([ section().find('vt-kv').length, section().find('vt-hint')[0].textContent ], [ 16, '+4 more' ]);
		self.m.addrNets = [];
		assert.equal(section(), undefined);
	} finally { global.L = savedL; }
}));

test('paired access points: without one the path has nothing new: no mesh class, no rows, no branch, no wider nodes', () => withFakeDom(() => {
	const self = hero(apModel(null));
	const path = self.el.path;
	assert.equal(path.getAttribute('class'), 'vt-path');
	assert.doesNotMatch(path.html(), /vt-leaf|vt-node-peer|vt-branches-label|vt-path-mesh|vt-path-sib/);
	const ssid = path.find('vt-node-ssid').filter(n => n.textContent.startsWith('Home'))[0];
	assert.equal(ssid.find('vt-node-body')[0].children.length, 2, 'the SSID node: its name and its dots, no rows');
	assert.doesNotMatch(self.heroKey(), /aps=/);
	assert.equal(self.wireList().filter(w => w.elbow).length, 0);
}));

/* #130: the router hears ap-den on ap-hall's port, and ap-hall lists it on its lan4 */
test('paired access points: one plugged into another is under it: its branch further in, its wire from that one, the port in its tooltip', () => withFakeDom(() => {
	const DEN_ID = 'fedcba9876543210', DEN_MAC = '02:00:5e:10:00:02';
	const den = hall({ id: DEN_ID, name: 'ap-den', addr: '192.0.2.11' }, { mac: DEN_MAC, stations: [], wired: [] });
	const heard = [ { mac: DEN_MAC, port: 'lan1', bridge: 'br-lan', seen: 1 } ];
	const self = hero(apModel({ aps: [ den, hall({}, { wired: [ { mac: DEN_MAC, port: 'lan4', speed: 1000 } ] }) ] }, heard));
	const path = self.el.path, peers = path.find('vt-node-peer');
	assert.deepEqual(path.find('vt-branch-peer').map(w => [ w.find('vt-node-title')[0].textContent, w.getAttribute('class') ]),
		[ [ 'ap-hall', 'vt-branch vt-branch-peer' ], [ 'ap-den', 'vt-branch vt-branch-peer vt-branch-d1' ] ], 'after its parent, whatever the pairing order');
	assert.match(peers[1].getAttribute('title'), /\nWired to ap-hall on lan4(\n|$)/);
	assert.doesNotMatch(peers[0].getAttribute('title'), /Wired to/);
	assert.deepEqual(self.wireList().filter(w => /^r::ap:/.test(w.key)).map(w => [ w.key, w.from === self.hero.ap, w.from === peers[0], !!w.elbow ]),
		[ [ 'r::ap:' + AP_ID, true, false, false ], [ 'r::ap:' + DEN_ID, false, true, false ] ], 'from the one it is plugged into');
	assert.match(self.heroKey(), new RegExp('aps=' + AP_ID + '=[^;]*;' + DEN_ID + '<' + AP_ID + '='), 'a change of parent rebuilds the path');
	/* not listed by ap-hall: a branch of this device, as before */
	const flat = hero(apModel({ aps: [ den, hall() ] }, heard));
	assert.doesNotMatch(flat.el.path.html(), /vt-branch-d\d|Wired to/);
	assert.deepEqual(flat.wireList().filter(w => /^r::ap:/.test(w.key)).map(w => w.from === flat.hero.ap), [ true, true ]);
	assert.doesNotMatch(flat.heroKey(), /</);
}));

/* The full path: the access points side by side under it, each with what
   it leads to under its card; the compact path keeps them as lines among
   the branches. The wires are told which card is which and which one it
   is plugged into, for the row's own geometry (wires.row) */
test('paired access points: in the full path a row of their own under it, the label first; in the compact path among the branches', () => withFakeDom(() => {
	const DEN_ID = 'fedcba9876543210', DEN_MAC = '02:00:5e:10:00:02';
	const den = hall({ id: DEN_ID, name: 'ap-den', addr: '192.0.2.11' }, { mac: DEN_MAC, stations: [], wired: [] });
	const model = () => apModel({ aps: [ den, hall({}, { wired: [ { mac: DEN_MAC, port: 'lan4', speed: 1000 } ] }) ] }, [ { mac: DEN_MAC, port: 'lan1', bridge: 'br-lan', seen: 1 } ]);
	const self = hero(model()), h = self.hero, path = self.el.path;
	assert.deepEqual(path.children.map(n => n.getAttribute('class') || n.tag), [ 'vt-node vt-node-gw', 'vt-link-label', 'vt-node vt-node-ap', 'vt-branches', 'vt-peers', 'svg', 'div' ], 'after the branches, before the wires');
	assert.equal(h.peers, path.find('vt-peers')[0]);
	assert.deepEqual(h.peers.children.map(n => n.getAttribute('class')), [ 'vt-branches-label', 'vt-branch vt-branch-peer', 'vt-branch vt-branch-peer vt-branch-d1' ]);
	assert.equal(h.peers.children[0].textContent, 'Access points');
	assert.equal(h.branches.find('vt-branch-peer').length + h.branches.find('vt-branches-label').length, 0, 'none of it among this device\'s own branches');
	assert.ok(h.branches.find('vt-node-radio').length > 0, 'which stay where they were');
	/* each access point's card, then what it leads to in a column of its own */
	assert.deepEqual(h.peers.children[1].children.map(n => n.getAttribute('class')), [ 'vt-node vt-node-peer', 'vt-branch-ssids' ]);
	assert.ok(h.watch.includes(h.peers), 'the row is measured again when a card moves to another row of it');
	assert.deepEqual(self.wireList().filter(w => w.card != null).map(w => [ w.key, w.card, w.under ]), [ [ 'r::ap:' + AP_ID, 0, -1 ], [ 'r::ap:' + DEN_ID, 1, 0 ] ], 'by the cards\' order; -1: from this device');
	assert.deepEqual(self.wireList().filter(w => w.card != null).map(w => w.card), h.radios.filter(b => b.ap).map((b, k) => k), 'listed in the cards\' order (drawWires relies on it)');
	assert.ok(self.wireList().filter(w => w.card == null).every(w => w.under === undefined), 'no other wire is the row\'s');
	/* the compact path: lines in the tree, no row */
	const compact = Object.create(dview);
	compact.m = model();
	compact.st = { devRates: {}, radioRates: {}, ssidRates: {}, staRates: {}, uplinkRate: null };
	compact.pathForm = 'compact';
	compact.el = { path: new FNode('div'), wires: new FNode('svg'), flows: new FNode('div') };
	compact.el.path.appendChild(compact.el.wires);
	compact.el.path.appendChild(compact.el.flows);
	compact.buildHeroNodes(compact.heroKey());
	assert.equal(compact.hero.peers, null);
	assert.equal(compact.el.path.find('vt-peers').length, 0);
	assert.equal(compact.hero.branches.find('vt-branch-peer').length, 2);
	assert.equal(compact.hero.branches.find('vt-branches-label').length, 1);
	/* none paired: no row */
	const none = hero(apModel(null));
	assert.equal(none.hero.peers, null);
	assert.equal(none.el.path.find('vt-peers').length, 0);
}));

test('paired access points: the row\'s cards hang from a line above it where it lies under this device and starts left of it; stacked under the device they are wired as the branches are', () => withFakeDom(() => {
	const wires = load('vantage.wires');
	const DEN_ID = 'fedcba9876543210', DEN_MAC = '02:00:5e:10:00:02';
	const den = hall({ id: DEN_ID, name: 'ap-den', addr: '192.0.2.11' }, { mac: DEN_MAC, stations: [], wired: [] });
	const LOFT_ID = '0011223344556677';
	const loft = hall({ id: LOFT_ID, name: 'ap-loft', addr: '192.0.2.12', state: 'offline', report: null }, {});
	const box = (l, t, w, hh) => ({ l, r: l + w, t, b: t + hh, cy: t + hh / 2 });
	const draw = (m, at) => {
		const self = hero(m), h = self.hero, path = self.el.path;
		const place = (el, b) => { el.getBoundingClientRect = () => ({ left: b.l, right: b.r, top: b.t, bottom: b.b, width: b.r - b.l, height: b.b - b.t }); };
		path.all().forEach(n => place(n, box(1200, 10, 80, 30)));
		path.isConnected = true;
		place(path, box(0, 0, 1300, 1000));
		place(h.gw, at.gw); place(h.ap, at.ap); place(h.peers, at.row);
		const cards = h.radios.filter(b => b.ap);
		cards.forEach((b, k) => place(b.el, at.cards[k]));
		self.wireMap = {};
		self.drawWires();
		return { self, d: id => self.wireMap['r::ap:' + id].d, cards: at.cards };
	};
	const m = () => apModel({ aps: [ den, hall({}, { wired: [ { mac: DEN_MAC, port: 'lan4', speed: 1000 } ] }), loft ] }, [ { mac: DEN_MAC, port: 'lan1', bridge: 'br-lan', seen: 1 } ]);
	/* on a router: from this device. Two columns, so the third card is in a second row */
	const router = m(), sib = m();
	sib.uplink = Object.assign({}, sib.uplink, { isWan: false });
	sib.accessPoints.forEach(a => { a.port = null; });
	const gw = box(0, 80, 150, 60), ap = box(300, 60, 200, 100), row = box(0, 360, 1300, 640);
	const two = [ box(20, 400, 398, 130), box(450, 400, 398, 130), box(20, 900, 398, 96) ];
	const r = draw(router, { gw, ap, row, cards: two });
	assert.equal(r.d(AP_ID), wires.row(ap, two, 0, [ -1, 0, -1 ], 0).d);
	assert.match(r.d(AP_ID), /^M400\.0 160\.0L400\.0 376\.0Q/, 'from the middle of this device\'s bottom edge');
	assert.equal(r.d(DEN_ID), wires.curve(two[0], two[1]).d, 'the one plugged into it: from its card, beside it');
	assert.equal(r.d(LOFT_ID), wires.row(ap, two, 2, [ -1, 0, -1 ], 0).d);
	assert.match(r.d(LOFT_ID), /L6\.0 876\.0Q6\.0 884\.0 14\.0 884\.0/, 'the second row: down the row\'s left edge');
	/* on an access point the others are the gateway's: the same row, from the gateway's node */
	const s = draw(sib, { gw, ap, row, cards: two });
	assert.match(s.self.el.path.getAttribute('class'), /vt-path-sib/);
	assert.equal(s.d(AP_ID), wires.row(gw, two, 0, [ -1, 0, -1 ], 0).d);
	assert.match(s.d(AP_ID), /^M75\.0 140\.0L/);
	assert.equal(s.d(DEN_ID), wires.curve(two[0], two[1]).d);
	/* but one on a port of its own ("via lan1") is wired from there; so are a router's while its line to the internet is down;
	   where both this device and the gateway feed cards in the row, their horizontal buses and trunks stay on separate lanes */
	const own = m();
	own.uplink = sib.uplink;
	const o = draw(own, { gw, ap, row, cards: two });
	assert.equal(own.accessPoints.filter(a => a.id === AP_ID)[0].port, 'lan1');
	assert.equal(o.d(AP_ID), r.d(AP_ID));
	assert.equal(o.d(LOFT_ID), wires.row(gw, two, 2, [ -1, 0, -1 ], 0, 1).d, 'not reporting: heard nowhere, on its own root lane');
	assert.match(o.d(AP_ID), /L392\.0 384\.0|Q400\.0 384\.0/);
	assert.match(o.d(LOFT_ID), /Q75\.0 376\.0 67\.0 376\.0L18\.0 376\.0Q10\.0 376\.0 10\.0 384\.0L10\.0 868\.0/, 'separate bus and trunk from this device\'s wire');
	/* flipping isWan or a.port on a sibling device changes heroKey() and paintWireState() redraws wires whose origin changed */
	const keyRouter = r.self.heroKey(), keyOwn = o.self.heroKey(), keySib = s.self.heroKey();
	assert.notEqual(keyRouter, keyOwn, 'isWan flip keys a rebuild so vt-path-sib and the peers label update');
	assert.notEqual(keyOwn, keySib, 'gaining/losing a local port on a non-WAN device keys a rebuild');
	own.accessPoints.filter(a => a.id === AP_ID)[0].port = null;
	o.self.paintWireState();
	assert.equal(o.d(AP_ID), wires.row(gw, two, 0, [ -1, 0, -1 ], 0).d, 'paintWireState redraws when a wire\'s origin changes');
	/* a phone: this device at the left edge, the cards under it and set in; wired as the branches, each from the node it hangs on */
	const dev = box(0, 200, 220, 90), stacked = [ box(34, 700, 200, 120), box(62, 1200, 200, 120), box(34, 1500, 200, 90) ];
	const p = draw(router, { gw: box(0, 60, 220, 60), ap: dev, row: box(0, 660, 374, 1000), cards: stacked });
	assert.equal(p.d(AP_ID), wires.curve(dev, stacked[0]).d);
	assert.equal(p.d(DEN_ID), wires.curve(stacked[0], stacked[1]).d);
	assert.equal(p.d(LOFT_ID), wires.curve(dev, stacked[2]).d);
	assert.match(p.d(AP_ID), /^M18\.0 290\.0V/, 'down this device\'s left side');
}));

test('paired access points: a branch each with the pairing name and the address as text, rows only under the mesh class; never the gateway or a relabel', () => withFakeDom(() => {
	const self = hero(apModel({ aps: [ hall() ] }));
	const path = self.el.path;
	assert.equal(path.getAttribute('class'), 'vt-path vt-path-mesh', 'a router (WAN uplink): no sibling layout');
	const peer = path.find('vt-node-peer')[0];
	assert.deepEqual(peer.find('vt-node-body')[0].children.map(n => n.textContent), [ 'ap-hall', '192.0.2.10 · 1 client · 2 wired', 'via lan1', '↓ 73.0  ↑ 12.0 kbit/s' ]);
	/* the port by the user's name for it, written at the next poll */
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan1', name: 'Office switch' } ]);
	self.updateHero();
	assert.equal(peer.find('vt-node-body')[0].children[2].textContent, 'via Office switch · lan1');
	self.portNames = null;
	assert.match(peer.getAttribute('title'), /Calls itself OpenWrt\nExample AP\n192\.0\.2\.10/, 'what it calls itself only as a detail');
	assert.ok(!path.all().some(n => n.tag === 'a' && /ap-hall|192\.0\.2\.10/.test(n.html())), 'no link to the access point');
	assert.deepEqual([ self.hero.gwKicker.textContent, self.hero.gwTitle.textContent, self.hero.gw.getAttribute('title') ], [ 'Internet', '203.0.113.2', 'Gateway 192.0.2.10' ],
		'the internet node stays the line\'s (its own address, the gateway in the tooltip: #88), with an access point at the gateway\'s address too');
	assert.equal(path.find('vt-node-ap')[0].find('vt-node-kicker')[0].textContent, 'This access point', 'no "This router"');
	/* its SSID: the station's row by this device's name for it */
	const rows = path.find('vt-leaf-row');
	assert.deepEqual(rows.map(r => r.children.map(c => c.textContent)), [
		/* this device's SSID: rows too, with an access point paired */
		[ 'Unknown device 53:01', '', '-50', '', '' ],
		[ 'Unknown device 53:02', '', '-80', '', '' ],
		/* ap-hall's SSID and its wired hosts, the busiest first */
		[ 'phone', '192.0.2.121', '-88', '↓64.0k', '↑8.00k' ],
		[ 'Unknown device 53:41', '', '100 Mbit/s', '↓9.00k', '↑4.00k' ],
		[ 'printer', '192.0.2.131', '1 Gbit/s', '', '' ]
	]);
	assert.match(self.heroKey(), new RegExp('\\naps=' + AP_ID + '=s:phy1-ap0,w$'));
}));

test('the full path: a network with a weak client says it in words beside its count; an access point\'s networks have their signal dots too', () => withFakeDom(() => {
	const self = hero(apModel({ aps: [ hall() ] }));
	const [ home, hallNet ] = self.el.path.find('vt-node-ssid').filter(n => n.find('vt-ssid-name')[0] && /Home|Hall/.test(n.find('vt-ssid-name')[0].textContent));
	const sub = n => n.find('vt-node-sub')[0];
	/* the router's own: -50 and -80, one weak */
	assert.equal(sub(home).textContent, '2 clients · 1 weak');
	assert.deepEqual(sub(home).find('vt-dot').map(d => d.getAttribute('class')), [ 'vt-dot vt-lvl-ok', 'vt-dot vt-lvl-crit' ]);
	/* ap-hall's: its one station at -88, a dot with its name and signal, and the word */
	assert.equal(sub(hallNet).textContent, '1 client · 1 weak');
	assert.deepEqual(sub(hallNet).find('vt-dot').map(d => [ d.getAttribute('class'), d.getAttribute('title') ]), [ [ 'vt-dot vt-lvl-crit', 'phone · −88 dBm' ] ]);
	/* set quiet: not weak in words either, as the Signal check */
	self.quiet = { '00:00:5e:00:53:21': true };
	self.updateHero();
	assert.equal(sub(hallNet).textContent, '1 client');
}));

test('paired access points: one not reporting is dimmed with its state, without SSIDs or rows', () => withFakeDom(() => {
	for (const [ extra, text, more ] of [ [ { state: 'waiting', age: null, report: null }, 'Waiting for its first report' ],
		/* offline: why, where the collector says; when it last reported in the tooltip */
		[ { state: 'offline', error: 'unreachable', age: 120, report: null }, 'Not reachable over SSH', 'Offline · last report 2 min ago' ],
		[ { state: 'offline', error: 'timeout', age: null, report: null }, 'Did not answer in time', 'Offline' ],
		[ { state: 'offline', age: 120 }, 'Offline · last report 2 min ago' ], [ { state: 'offline', age: null }, 'Offline' ],
		[ { state: 'error', error: 'hostkey' }, 'Host key changed: pair again' ], [ { state: 'error', error: 'denied' }, 'Refused this device\'s key' ],
		[ { state: 'error', error: 'missing', report: null }, 'Vantage add-on not installed on it', 'Vantage\'s access point add-on is not installed on it' ],
		[ { state: 'error', error: 'unreachable' }, 'Not reachable over SSH' ], [ { state: 'error', error: 'timeout' }, 'Did not answer in time' ],
		[ { state: 'error', error: 'invalid' }, 'Sent a report that could not be read' ] ]) {
		const self = hero(apModel({ aps: [ hall(extra) ] }));
		const peer = self.el.path.find('vt-node-peer')[0];
		assert.match(peer.getAttribute('class'), /vt-node-off/);
		assert.equal(peer.find('vt-node-body')[0].children[1].textContent, '192.0.2.10 · ' + text, 'its address stays');
		assert.deepEqual(peer.getAttribute('title').split('\n').slice(0, more ? 2 : 1), more ? [ text, more ] : [ text ]);
		assert.equal(peer.find('vt-node-body')[0].children[3].textContent, '', 'no rates');
		const branch = self.el.path.find('vt-branch-peer')[0];
		assert.equal(branch.find('vt-node-ssid').length + branch.find('vt-leaf-row').length, 0, extra.state);
		assert.equal(self.m.clients.filter(c => c.ap).length, 0);
	}
}));

test('paired access points: on an access point their wires come from the gateway, an elbow only where it passes below this device', () => withFakeDom(() => {
	const m = apModel({ aps: [ hall() ] });
	m.uplink = Object.assign({}, m.uplink, { isWan: false });
	m.accessPoints.forEach(a => { a.port = null; });
	const self = hero(m);
	assert.match(self.el.path.getAttribute('class'), /vt-path-sib/);
	const w = self.wireList().filter(x => x.elbow)[0];
	assert.ok(w && w.from === self.hero.gw && w.alt === self.hero.ap);
	const wires = load('vantage.wires');
	const at = { gw: { l: 0, r: 150, t: 50, b: 100, cy: 75 }, ap: { l: 300, r: 480, t: 50, b: 110, cy: 80 } };
	/* the choice drawWires makes, on the rects it measures */
	const pick = to => (to.l > at.gw.r && to.cy > at.ap.b) ? 'elbow' : 'curve';
	assert.equal(pick({ l: 600, r: 800, t: 200, b: 260, cy: 230 }), 'elbow');
	assert.equal(pick({ l: 600, r: 800, t: 50, b: 110, cy: 80 }), 'curve', 'beside the device: it would cross it');
	assert.equal(pick({ l: 34, r: 300, t: 400, b: 460, cy: 430 }), 'curve', 'stacked (a phone)');
	assert.match(wires.elbow(at.gw, { l: 600, t: 200, b: 260, cy: 230 }).d, /^M24\.0 100\.0V220\.0Q/);
	const src = dashboardSources();
	assert.ok(src.includes('var elbow = !!w.elbow && rect(w.to).l > rect(w.from).r && rect(w.to).cy > rect(w.alt).b;'), 'the same rule as drawWires');
}));

test('paired access points: chips per access point id and one for this device, by what each lists; a host noted behind one is still on its port', () => {
	const self = Object.create(view);
	const m = apModel({ aps: [ hall({}, { stations: [ { mac: '00:00:5e:00:53:21', ifname: 'phy1-ap0', signal: -88 }, { mac: '00:00:5e:00:53:22', ifname: 'phy1-ap0', signal: -60 } ] }),
		hall({ id: 'fedcba9876543210', name: 'ap-den', state: 'offline' }, { mac: '02:00:5e:10:00:02' }) ] });
	self.m = m;
	self.st = { staRates: {}, devRates: {} };
	self.el = { clients: { scrollIntoView() {} }, filter: {} };
	self.paintClients = () => {};
	self.ui = { kind: 'wifi', chip: 'all', filter: '' };
	const defs = () => self.filterDefs().map(d => d.slice(0, 3));
	assert.deepEqual(defs().filter(d => d[0] === 'here' || /^ap:/.test(d[0])), [ [ 'here', 'This device', 2 ], [ 'ap:' + AP_ID, 'Via ap-hall', 2 ] ], 'none for one without stations');
	const ids = list => list.filter(c => self.matches(c)).map(c => c.mac.slice(-2));
	self.ui.chip = 'ap:' + AP_ID;
	assert.deepEqual(ids(m.clients), [ '21', '22' ]);
	self.ui.chip = 'here';
	assert.deepEqual(ids(m.clients), [ '01', '02' ]);
	self.ui.chip = 'all';
	self.ui.filter = 'ap-hall';
	assert.deepEqual(ids(m.clients), [ '21', '22' ], 'found by the access point\'s name');
	self.ui.filter = '192.0.2.10';
	assert.deepEqual(ids(m.clients), [ '21', '22' ], 'and its address');
	self.ui.filter = '';

	self.ui.kind = 'wired';
	assert.deepEqual(defs(), [ [ 'all', 'All', 4 ], [ 'port:lan1', 'lan1', 2 ], [ 'port:lan2', 'lan2', 1 ], [ 'here', 'This device', 3 ], [ 'ap:' + AP_ID, 'Via ap-hall', 2 ] ],
		'the noted host counts on its port and here; the added one on no port');
	self.ui.chip = 'port:lan1';
	assert.deepEqual(ids(m.wiredHosts), [ '01', '31' ]);
	self.ui.chip = 'ap:' + AP_ID;
	assert.deepEqual(ids(m.wiredHosts), [ '31', '41' ], 'added, or heard here behind it');
	assert.deepEqual(self.wiredPorts(), [ 'lan1', 'lan2' ], 'no port for an added host');

	/* the branch opens the list it has entries in */
	const saved = global.window;
	global.window = { matchMedia: () => ({ matches: true }) };
	try {
		self.showAp(AP_ID);
		assert.deepEqual([ self.ui.kind, self.ui.chip ], [ 'wifi', 'ap:' + AP_ID ]);
		self.showAp('fedcba9876543210');
		assert.deepEqual([ self.ui.kind, self.ui.chip ], [ 'wired', 'ap:fedcba9876543210' ]);
	} finally { global.window = saved; }
});

test('paired access points: a host moved from the wired list to an access point\'s station: its branch, the chips and both lists agree', () => withFakeDom(() => {
	/* the printer, heard on lan1 behind ap-hall, is one of its stations */
	const stations = [ { mac: '00:00:5e:00:53:21', ifname: 'phy1-ap0', signal: -60 }, { mac: '00:00:5e:00:53:31', ifname: 'phy1-ap0', signal: -58, rx: 1000, tx: 2000 } ];
	const before = apModel({ aps: [ hall({}, { stations: stations.slice(0, 1) }) ] });
	const m = apModel({ aps: [ hall({}, { stations }) ] });
	assert.deepEqual([ m.clients.length, m.wiredHosts.length ], [ before.clients.length + 1, before.wiredHosts.length - 1 ]);
	const self = hero(m);
	self.ui = { kind: 'wifi', chip: 'all', filter: '' };
	const chip = id => self.filterDefs().filter(d => d[0] === id)[0];
	assert.deepEqual(chip('ap:' + AP_ID).slice(0, 3), [ 'ap:' + AP_ID, 'Via ap-hall', 2 ]);
	assert.deepEqual(chip('all')[2], m.clients.length);
	self.ui.chip = 'ap:' + AP_ID;
	assert.deepEqual(m.clients.filter(c => self.matches(c)).map(c => c.name), [ 'phone', 'printer' ]);
	/* its branch: 2 clients, the printer's row on its SSID by the router's name */
	const peer = self.el.path.find('vt-node-peer')[0];
	assert.equal(peer.find('vt-node-body')[0].children[1].textContent, '192.0.2.10 · 2 clients · 1 wired', 'as the chips: the printer is a client now');
	const ssid = self.el.path.find('vt-branch-peer')[0].find('vt-node-ssid')[0];
	assert.deepEqual(ssid.find('vt-leaf-name').map(n => n.textContent), [ 'printer', 'phone' ]);
	assert.equal(ssid.find('vt-node-sub')[0].textContent, '2 clients');
	/* the wired list: lan1 keeps ap-hall itself, the printer is gone from it */
	self.ui = { kind: 'wired', chip: 'all', filter: '' };
	assert.deepEqual(self.filterDefs().map(d => d.slice(0, 3)).filter(d => /^(all|port:|here|ap:)/.test(d[0])),
		[ [ 'all', 'All', 3 ], [ 'port:lan1', 'lan1', 1 ], [ 'port:lan2', 'lan2', 1 ], [ 'here', 'This device', 2 ], [ 'ap:' + AP_ID, 'Via ap-hall', 1 ] ]);
	assert.deepEqual(self.wiredPorts(), [ 'lan1', 'lan2' ]);
	assert.ok(!m.wiredHosts.some(h => h.mac === '00:00:5e:00:53:31'));
}));

/* review F2, F3: a branch shows what the model gave its access point, as
   the lists and the chips do, never what the access point reports */
test('paired access points: a MAC an access point claims that stayed this device\'s, or went to another, is no row or count of its branch', () => withFakeDom(() => {
	const claim = (mac, signal) => ({ mac, ifname: 'phy1-ap0', signal, rxRate: 72200, txRate: 144400, rx: 8000, tx: 64000 });
	/* this device's own station and a host on lan2 (ap-hall is on lan1), with strong signals */
	const m = apModel({ aps: [ hall({}, { stations: [ claim('00:00:5e:00:53:01', -20), claim('00:00:5e:00:53:32', -21), claim('00:00:5e:00:53:21', -60) ],
		wired: [ { mac: '00:00:5e:00:53:32', port: 'lan9', speed: 10, rx: 1, tx: 1 }, { mac: '00:00:5e:00:53:02', port: 'lan9' } ] }) ] });
	const self = hero(m);
	const branch = self.el.path.find('vt-branch-peer')[0], peer = branch.find('vt-node-peer')[0];
	assert.deepEqual(branch.find('vt-leaf-row').map(r => r.children.map(c => c.textContent)), [ [ 'phone', '192.0.2.121', '-60', '↓64.0k', '↑8.00k' ] ]);
	assert.equal(peer.find('vt-node-body')[0].children[1].textContent, '192.0.2.10 · 1 client');
	assert.equal(peer.find('vt-node-body')[0].children[3].textContent, '↓ 64.0  ↑ 8 kbit/s', 'its traffic: its one station\'s');
	assert.equal(branch.find('vt-node-ssid').length, 1, 'no wired node: no host is behind it');
	self.ui = { kind: 'wifi', chip: 'all', filter: '' };
	assert.deepEqual(self.filterDefs().filter(d => /^ap:/.test(d[0])).map(d => d.slice(1, 3)), [ [ 'Via ap-hall', 1 ] ], 'the chip agrees');
	assert.doesNotMatch(self.heroKey(), /,w$/);

	/* a station two list: under the one that hears it best, once */
	const two = apModel({ aps: [ hall({}, { stations: [ claim('00:00:5e:00:53:51', -70) ], wired: [] }),
		hall({ id: 'fedcba9876543210', name: 'ap-den' }, { mac: '02:00:5e:10:00:02', stations: [ claim('00:00:5e:00:53:51', -50) ], wired: [] }) ] });
	const both = hero(two);
	const branches = both.el.path.find('vt-branch-peer');
	assert.deepEqual(branches.map(b => b.find('vt-leaf-row').length), [ 0, 1 ]);
	assert.deepEqual(branches.map(b => b.find('vt-node-peer')[0].find('vt-node-body')[0].children[1].textContent.split(' · ').pop()), [ '0 clients', '1 client' ]);
	assert.deepEqual(branches.map(b => b.find('vt-node-ssid')[0].find('vt-node-sub')[0].textContent), [ '0 clients', '1 client' ]);
	both.ui = { kind: 'wifi', chip: 'all', filter: '' };
	assert.deepEqual(both.filterDefs().filter(d => /^ap:/.test(d[0])).map(d => d.slice(1, 3)), [ [ 'Via ap-den', 1 ] ]);
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.doesNotMatch(src, /\ba\.(sta|hosts)\b/, 'the view never reads a report\'s own lists');
}));

/* review F4: insight.presence (insight.test.js) needs to know which access
   points are reporting now */
test('paired access points: presence is told which ones report now', () => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const calls = [ ...src.matchAll(/insight\.presence\(([\s\S]*?)\);\n/g) ].map(m => m[1].replace(/\s+/g, ' '));
	assert.deepEqual(calls, [ "st.presence, m.clients, now, GONE_KEEP_MS, m.accessPoints.filter(function(a) { return a.state === 'ok'; }).map(function(a) { return a.id; })" ]);
});

/* review F5 */
test('paired access points: an SSID node and the wired node never share an id, whatever the interface is called', () => withFakeDom(() => {
	const ssid = ifname => ({ ifname, ssid: 'Hall', freq: 5180, channel: 36, band: '5g' });
	const key = report => Object.assign(Object.create(dview), { m: apModel({ aps: [ hall({}, report) ] }) }).heroKey();
	const two = key({ ssids: [ ssid('x'), ssid('w') ], stations: [], wired: [] });
	const wired = key({ ssids: [ ssid('x') ], stations: [], wired: [ { mac: '00:00:5e:00:53:61', port: 'lan3' } ] });
	assert.deepEqual([ two.split('\n').pop(), wired.split('\n').pop() ], [ 'aps=' + AP_ID + '=s:x,s:w', 'aps=' + AP_ID + '=s:x,w' ]);
	const self = hero(apModel({ aps: [ hall({}, { ssids: [ ssid('w'), ssid(':wired'), ssid('wired') ], stations: [], wired: [ { mac: '00:00:5e:00:53:61', port: 'lan3' } ] }) ] }));
	assert.deepEqual(self.m.accessPoints[0].nodes.map(n => n.id), [ 'w', 'wired' ], 'no interface has a colon in its name');
	const keys = self.wireList().map(w => w.key);
	assert.equal(new Set(keys).size, keys.length, 'one wire a key');
	assert.deepEqual(keys.filter(k => k.includes(':ap:')), [ 'r::ap:' + AP_ID, 's::ap:' + AP_ID + ':s:w', 's::ap:' + AP_ID + ':s:wired', 's::ap:' + AP_ID + ':w' ]);
	assert.deepEqual(self.el.path.find('vt-branch-peer')[0].find('vt-ssid-name').map(n => n.textContent), [ '5 GHz Hall', '5 GHz Hall', 'Wired' ]);
}));

/* #167: the addresses an access point reports as its own are left out of the wired list; its own row says how many,
   and its details name them */
test('paired access points: an access point\'s row counts its other addresses and its details name them', () => withFakeDom(() => {
	const OWN = '02:00:5e:10:00:77';
	const self = Object.assign(Object.create(dview), { st: { staRates: {}, devRates: {}, clientHist: {}, gone: [] }, ui: {}, el: {}, quiet: {}, canWrite: false });
	self.m = apModel({ aps: [ hall({}, { macs: [ '02:00:5e:10:00:01', OWN ] }) ] }, [ { mac: OWN, port: 'lan1', bridge: 'br-lan', seen: 1 } ]);
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	assert.ok(self.m.wiredHosts.every(h => h.mac !== OWN), 'not a host of its own');
	const me = self.m.wiredHosts.filter(h => h.mac === '02:00:5e:10:00:01')[0];
	const pill = tree(self.wiredCells(me, 0)).find('vt-pill-ap').filter(p => /more address/.test(p.textContent))[0];
	assert.deepEqual([ pill.textContent, pill.getAttribute('title') ], [ '1 more address', 'ap-hall reports these as addresses of its own too: 02:00:5E:10:00:77' ]);
	const row = tree(self.drawerWired(me).body).find('vt-kv').filter(r => r.children[0].textContent === 'Access point')[0];
	assert.match(row.children[1].textContent, /^ap-hall.*reports these as addresses of its own too: 02:00:5E:10:00:77$/);
	/* a host without them has neither */
	const plain = self.m.wiredHosts.filter(h => h.mac === '00:00:5e:00:53:32')[0];
	assert.ok(!tree(self.wiredCells(plain, 0)).find('vt-pill-ap').some(p => /more address/.test(p.textContent)));
	assert.ok(!tree(self.drawerWired(plain).body).find('vt-kv').some(r => r.children[0].textContent === 'Access point'));
}));

/* #164: a station on the interface of one of its network's VLANs says so in its details */
test('client details: the interface of a VLAN the station is on, and no row without one', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const m = apModel(null), sta = m.clients[0];
	const self = Object.assign(Object.create(dview), { m, st: { staRates: {}, devRates: {}, clientHist: {}, gone: [] }, ui: {}, el: {}, quiet: {}, canWrite: false });
	const rows = () => { const n = new FNode('x'); append(n, self.drawerClient(sta.mac).body); return n.find('vt-kv').filter(r => r.children[0].textContent === 'Interface').map(r => r.children[1].textContent); };
	assert.deepEqual(rows(), []);
	sta.vlanIf = 'wlan0.3';
	assert.deepEqual(rows(), [ 'wlan0.3' ]);
}));

/* review F8 (names): a pairing name has up to 63 characters */
test('paired access points: a long name is cut in the list\'s pill and link cell, whole in their titles', () => withFakeDom(() => {
	const long = 'a' + 'b'.repeat(62);
	const self = Object.create(dview);
	self.m = apModel({ aps: [ hall({ name: long }) ] });
	self.st = { staRates: {}, devRates: {} };
	const added = self.m.wiredHosts.filter(h => h.ap)[0], noted = self.m.wiredHosts.filter(h => h.behind)[0];
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const cells = tree(self.wiredCells(added, 0));
	const pill = cells.find('vt-pill-ap')[0], link = cells.find('vt-phy-ap')[0];
	assert.deepEqual([ pill.textContent, pill.getAttribute('title') ], [ 'via ' + long, 'Wired to ' + long + ', port lan3' ]);
	assert.equal(link.textContent, long + ' · lan3');
	assert.equal(cells.find('vt-td-link')[0].getAttribute('title'), 'Port lan3 of ' + long);
	assert.equal(tree(self.wiredCells(noted, 0)).find('vt-pill-ap')[0].getAttribute('title'), 'Behind ' + long + ', its port lan2');
	const css = fs.readFileSync(path.join(RES, 'vantage/app.css'), 'utf8');
	/* the link cell's line is a flex row elsewhere: a block here, or no ellipsis shows */
	assert.match(css, /\.vt-app \.vt-phy\.vt-phy-ap \{ display: block;/);
	for (const cls of [ 'vt-pill-ap', 'vt-phy.vt-phy-ap', 'vt-net-via' ]) {
		const body = (new RegExp('\\.vt-app \\.' + cls.replace(/\./g, '\\.') + ' \\{([^}]*)\\}').exec(css) || [])[1] || '';
		for (const decl of [ 'max-width: 9.375rem;', 'overflow: hidden;', 'text-overflow: ellipsis;' ]) assert.ok(body.includes(decl), cls + ': ' + decl);
	}
}));

test('paired access points: their stations in no warning, picture or head count, and their rates are theirs', () => withFakeDom(() => {
	const self = Object.create(dview);
	/* its station on 2.4 GHz, this device's on 5 GHz */
	const m = apModel({ aps: [ hall({}, { ssids: [ { ifname: 'phy1-ap0', ssid: 'Hall', freq: 2437, channel: 6, band: '2g' } ] }) ] });
	self.m = m;
	self.quiet = {};
	const remote = m.clients.filter(c => c.ap)[0];
	assert.equal(remote.signal, -88);
	assert.equal(self.isWeak(remote), false);
	assert.equal(self.isWeak(m.clients.filter(c => c.mac === '00:00:5e:00:53:02')[0]), true);
	assert.deepEqual(self.signalPicture()[0].children.map(n => [ n.getAttribute('class'), n.style.width ]), [ [ 'vt-dist-4', '50.00%' ], [ 'vt-dist-1', '50.00%' ] ]);
	assert.deepEqual(self.bandPicture()[0].children.map(n => [ n.getAttribute('class'), n.style.width ]), [ [ 'vt-chip-band vt-band-5g', '100.00%' ] ], 'no 2.4 GHz of the access point\'s');
	self.st = { summary: { level: 'ok', headline: 'x' } };
	self.el = { orb: {}, headline: new FNode('div'), subline: new FNode('div') };
	self.board = {};
	global.document.documentElement = { setAttribute() {} };
	self.paintHead();
	assert.match(self.el.subline.textContent, /2 local Wi-Fi clients$/, 'this device\'s two, not the access point\'s');
}));

/* #167: a mesh's other nodes are listed with the Wi-Fi clients, said to be peers, and are not counted as clients */
test('a mesh peer: a tag on its row, out of the device\'s client count, and its interface counts peers', () => withFakeDom(() => {
	const self = Object.assign(Object.create(dview), { st: { staRates: {}, devRates: {}, clientHist: {}, gone: [] }, ui: {}, el: {}, quiet: {}, canWrite: false });
	const m = self.m = load('vantage.model').build({ wifi: { radio0: { up: true, config: { band: '5g' }, interfaces: [
		{ ifname: 'phy0-mesh0', config: { mesh_id: 'bh', mode: 'mesh', network: [ 'lan' ] }, iwinfo: { ssid: 'bh' } }, { ifname: 'phy0-ap0', config: { ssid: 'Home', mode: 'ap', network: [ 'lan' ] } } ] } },
		assoc: { 'phy0-mesh0': [ { mac: '00:00:5E:00:53:41', signal: -60 }, { mac: '00:00:5E:00:53:43', signal: -61 } ], 'phy0-ap0': [ { mac: '00:00:5E:00:53:42', signal: -50 } ] } });
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const tags = c => tree(self.clientCells(c, 0)).find('vt-pill').map(p => [ p.textContent, p.getAttribute('title') ]).filter(p => /peer/i.test(p[0]));
	assert.deepEqual(tags(m.clients.filter(c => c.peer)[0]), [ [ 'Mesh peer', 'Another node of this mesh, not a client' ] ]);
	assert.deepEqual(tags(m.clients.filter(c => !c.peer)[0]), []);
	assert.deepEqual(m.ssids.map(s => self.ssidCount(s)), [ '2 peers', '1 client' ]);
	assert.deepEqual([ { mode: 'mesh', clients: 1 }, { mode: 'ap', clients: 2 }, { mode: 'ap', clients: 0 } ].map(s => self.ssidCount(s)), [ '1 peer', '2 clients', '0 clients' ]);
	self.st = { summary: { level: 'ok', headline: 'x' } };
	self.el = { orb: {}, headline: new FNode('div'), subline: new FNode('div') };
	self.board = {};
	global.document.documentElement = { setAttribute() {} };
	self.paintHead();
	assert.match(self.el.subline.textContent, /1 local Wi-Fi client$/, 'the access point interface\'s one');
	/* the path as updateHero writes it: the mesh's node counts peers, and says so on hover */
	assert.deepEqual(hero(m).el.path.find('vt-node-ssid').map(n => [ n.find('vt-tn').map(x => x.textContent).join(''), n.getAttribute('title').split('\n')[0] ]),
		[ [ '2 peers', 'Show the peers of bh' ], [ '1 client', 'Show the clients of Home' ] ]);
	/* the radio's own lists hold its clients, as its count does: its details, and the bands along the Wi-Fi card */
	Object.assign(self.st, { radioRates: {}, radioInsights: {}, hist: { net: {} } });
	assert.deepEqual(tree(self.drawerRadio('radio0').body).find('vt-dlist-name').map(n => n.textContent), [ m.clients.filter(c => !c.peer)[0].name ]);
	m.clients.forEach(c => { if (c.peer) c.band = '2g'; });
	assert.deepEqual(self.bandPicture()[0].children.map(n => n.getAttribute('class')), [ 'vt-chip-band vt-band-5g' ]);
	/* search says what the path says; a name that is a mesh here and a network there counts clients */
	const nets = [ [ 'bh', '5g', 2, 'mesh' ], [ 'Home', '5g', 1, 'ap' ], [ 'Both', '5g', 1, 'mesh' ], [ 'Both', '2g', 1, 'ap' ] ].map(n => ({ ssid: n[0], band: n[1], clients: n[2], mode: n[3] }));
	assert.deepEqual(says(searching({ ssids: nets }).searchEntries('').filter(e => e.kind === 'ssid')),
		[ [ 'ssid', 'bh', '5 GHz · 2 peers' ], [ 'ssid', 'Both', '2.4 GHz · 5 GHz · 2 clients' ], [ 'ssid', 'Home', '5 GHz · 1 client' ] ]);
}));

test('paired access points: the list and the drawers show the address as text and link to no other host', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const self = Object.create(dview);
	const m = apModel({ aps: [ hall() ] });
	self.m = m;
	self.st = { staRates: { '00:00:5e:00:53:21': { rx: 8000, tx: 64000 } }, devRates: {}, clientHist: {}, gone: [] };
	self.ui = {};
	self.el = {};
	self.quiet = {};
	self.canWrite = false;
	const remote = m.clients.filter(c => c.ap)[0];
	const added = m.wiredHosts.filter(h => h.ap)[0], noted = m.wiredHosts.filter(h => h.behind)[0];
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const client = tree(self.drawerClient(remote.mac).body);
	assert.match(client.textContent, /Connected to ap-hall, a paired access point/);
	assert.match(client.textContent, /Access pointap-hall192\.0\.2\.10/);
	assert.match(client.textContent, /To device144 Mbit\/sFrom device72\.2 Mbit\/s/);
	assert.doesNotMatch(client.html(), /vt-quiet/, 'no quiet row: it is in no warning');
	const wired = tree(self.drawerWired(added).body);
	assert.match(wired.textContent, /Access pointap-hall192\.0\.2\.10Portlan3/);
	const local = tree(self.drawerWired(noted).body);
	assert.match(local.textContent, /Portlan1/, 'heard here: its own port');
	assert.match(local.textContent, /Access pointap-hallits port lan2/);
	assert.ok(local.all().some(n => n.tag === 'a'), 'this device\'s own page link stays');
	for (const t of [ client, wired, tree(self.clientCells(remote, 0)), tree(self.wiredCells(added, 0)) ])
		assert.ok(!t.all().some(n => n.tag === 'a'), 'no link on a paired access point\'s entry');
	const cells = tree(self.wiredCells(noted, 0));
	assert.ok(cells.find('vt-pill').some(p => p.textContent === 'behind ap-hall' && p.getAttribute('title') === 'Behind ap-hall, its port lan2'));
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.doesNotMatch(src, /\.(hostname|host|port|protocol|pathname)\s*=[^=]/, 'no address put into a link');
	/* one link leaves the router, and it is a constant: the changelog ("What's new", below) */
	assert.deepEqual(src.match(/'href': [^,}]+, 'target': '_blank'/g), [ "'href': NEWS_URL, 'target': '_blank'" ]);
	assert.equal(src.split('_blank').length - 1, 1, 'no other link opens a new tab');
}));

/* #110: a host this device hears on a shared port, behind a paired access
   point that has it alone on a port of its own there: the rate the
   access point reports for that port is the host's in the list (Live,
   its sort, the bars' scale) and in its details, and Top talkers still
   does not rank it. One that shares its port there, and every host on a
   device without the add-on, are shown as before */
test('paired access points: a host behind one, alone on its port there, has the rate the access point reports, and Top talkers ranks it by that (#204)', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const fmt = load('vantage.fmt');
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	/* lan1: ap-hall and the printer; lan2: one host of this device's alone */
	const page = m => Object.assign(Object.create(dview), { m, st: { staRates: {}, devRates: { lan1: { rx: 7e6, tx: 7e6 }, lan2: { rx: 1000, tx: 3000 } }, clientHist: {}, gone: [] },
		ui: {}, el: {}, quiet: {}, canWrite: false });
	const printer = m => m.wiredHosts.filter(h => h.mac === '00:00:5e:00:53:31')[0];
	const asBefore = (self, h, why) => {
		const live = tree(self.wiredCells(h, 0)).find('vt-td-live')[0];
		assert.deepEqual([ live.textContent, live.children[0].getAttribute('title') ], [ fmt.DASH, 'Not counted per device on a shared port' ], why);
		assert.equal(self.sortValue(h, 'live'), -1, why);
		assert.ok(tree(self.drawerWired(h).body).textContent.includes('TrafficNot counted per device on a shared portthe port in total: '), why);
	};

	/* sharing its port there (no rate in the report), or no add-on: as before */
	const shared = apModel({ aps: [ hall() ] });
	assert.equal(printer(shared).behind.rate, null);
	asBefore(page(shared), printer(shared), 'it shares its port at ap-hall too');
	const none = apModel(null);
	assert.equal(printer(none).behind, undefined);
	asBefore(page(none), printer(none), 'no access point paired');

	/* ap-hall has the printer alone on its lan2: 50 kbit/s to it, 2 from it */
	const m = apModel({ aps: [ hall({}, { wired: [ { mac: '00:00:5e:00:53:31', port: 'lan2', speed: 1000, rx: 2000, tx: 50000 },
		{ mac: '00:00:5e:00:53:41', port: 'lan3', speed: 100, rx: 4000, tx: 9000 } ] }) ] });
	const self = page(m), host = printer(m);
	assert.deepEqual([ host.port, host.shared, host.peers, host.behind.port, host.behind.rate ], [ 'lan1', true, 2, 'lan2', { rx: 2000, tx: 50000 } ], 'heard here on a port it shares');
	const cells = tree(self.wiredCells(host, 52000));
	assert.notEqual(cells.find('vt-td-live')[0].textContent, fmt.DASH, 'a rate, not a shared port\'s dash');
	const total = cells.find('vt-live-total')[0], split = cells.find('vt-live-split')[0];
	assert.equal(total.textContent, fmt.bits(52000));
	assert.equal(total.getAttribute('title'), 'Counted by ap-hall on its port lan2');
	assert.equal(split.getAttribute('title'), 'To device ' + fmt.bits(50000) + ', from device ' + fmt.bits(2000));
	assert.equal(cells.find('vt-mini-fill')[0].style.width, '100.00%');
	assert.equal(cells.find('vt-td-link')[0].textContent, 'Shared portlan1 · 2 devices', 'its link stays this device\'s shared port');
	assert.equal(self.sortValue(host, 'live'), 52000);
	const own = m.wiredHosts.filter(h => h.mac === '00:00:5e:00:53:32')[0];
	assert.ok(!('title' in tree(self.wiredCells(own, 0)).find('vt-live-total')[0].attrs), 'no title on a row of this device\'s own');
	const details = tree(self.drawerWired(host).body).textContent;
	assert.ok(details.includes('Traffic↓ ' + fmt.bits(50000) + ' · ↑ ' + fmt.bits(2000) + 'Counted by ap-hall on its port lan2the port in total: ↓ ' + fmt.bits(7e6)), details);
	assert.ok(details.includes('Access pointap-hallits port lan2'), 'the note stays');
	const src = dashboardSources();
	assert.match(src, /all\.forEach\(function\(c\) \{ var r = wired \|\| \(mixed && typeof c\.port === 'string'\) \? self\.listRate\(c\) : st\.staRates\[c\.mac\];/, 'the bars are scaled by what the list shows');

	/* Top talkers ranks a wired host by ownRate: no port of its own here (portRate), one at ap-hall */
	assert.equal(self.portRate(host), null);
	assert.deepEqual(self.ownRate(host), { rx: 2000, tx: 50000 });
	assert.deepEqual(self.talkers(m).map(x => x.mac), [ '00:00:5e:00:53:31', '00:00:5e:00:53:41', '00:00:5e:00:53:32' ],
		'the printer as ap-hall counts it, the host only ap-hall has, the host alone on lan2 here');
	/* sharing its port there too it has no rate, and no row */
	assert.ok(!page(shared).talkers(shared).some(x => x.mac === '00:00:5e:00:53:31'));

	/* Left alone on its port here by ap-hall's stations (the model's mixed: their traffic is in the port's counters,
	   ap-hall itself on another VLAN of the wire): never the port's rate, which would count the stations twice */
	const lone = Object.assign({}, host, { shared: false, peers: 1, mixed: true });
	const at = Object.assign(page(m), { m: Object.assign({}, m, { wiredHosts: m.wiredHosts.map(h => h === host ? lone : h) }) });
	assert.equal(at.portRate(lone), null);
	assert.equal(at.theirs(lone), lone.behind);
	assert.deepEqual([ at.ownRate(lone), at.listRate(lone) ], [ { rx: 2000, tx: 50000 }, { rx: 2000, tx: 50000 } ], 'ap-hall\'s count, as on a shared port');
	assert.equal(tree(at.wiredCells(lone, 52000)).find('vt-live-total')[0].getAttribute('title'), 'Counted by ap-hall on its port lan2');
	assert.deepEqual(at.talkers(at.m).map(x => [ x.mac, x.total ]).filter(x => x[0] === lone.mac), [ [ lone.mac, 52000 ] ]);
	/* and where ap-hall does not count it either: no rate, said as on a shared port, and no row */
	const dark = Object.assign({}, lone, { behind: Object.assign({}, lone.behind, { rate: null }) });
	assert.deepEqual([ at.theirs(dark), at.ownRate(dark), at.listRate(dark) ], [ null, null, null ]);
	const cell = tree(at.wiredCells(dark, 0)).find('vt-td-live')[0];
	assert.deepEqual([ cell.textContent, cell.children[0].getAttribute('title') ], [ fmt.DASH, 'Not counted per device on a shared port' ]);
	assert.ok(tree(at.drawerWired(dark).body).textContent.includes('TrafficNot counted per device on a shared port'));
	at.m = Object.assign({}, m, { wiredHosts: m.wiredHosts.map(h => h === host ? dark : h) });
	assert.ok(!at.talkers(at.m).some(x => x.mac === dark.mac));
	/* a port to itself with nothing moved away: the port's rate, whatever ap-hall says */
	const plain = Object.assign({}, lone, { mixed: false, port: 'lan2' });
	assert.deepEqual([ at.theirs(plain), at.ownRate(plain) ], [ null, { rx: 1000, tx: 3000 } ]);

	/* On the port a line leaves by (this device an access point itself, the gateway and ap-hall both past lan1): the
	   host ap-hall counts is ranked as the same host is where this device does not hear it; the others there are not */
	const line = Object.assign(page(m), { m: Object.assign({}, m, { uplinks: [ { dev: 'lan1', statsDev: 'lan1', port: 'lan1' } ] }) });
	assert.equal(line.linePort('lan1'), true);
	assert.deepEqual([ line.talkHost(host), line.talkHost(Object.assign({}, host, { behind: Object.assign({}, host.behind, { rate: null }) })),
		line.talkHost(Object.assign({}, host, { gateway: true })) ], [ true, false, false ]);
	assert.ok(line.talkers(line.m).some(x => x.mac === host.mac && x.total === 52000));
}));

test('a device on a cable now opens its wired details, not the Wi-Fi it left a moment ago', () => {
	const self = Object.create(dview), mac = '00:00:5e:00:53:51';
	self.m = { clients: [], wiredHosts: [ { mac, port: 'lan2', name: 'laptop' } ], offline: [] };
	self.st = { gone: [ { client: { mac, name: 'laptop' }, at: 1 } ] };
	self.drawerWired = c => 'wired ' + c.port;
	assert.equal(self.drawerClient(mac), 'wired lan2');
	/* at a paired access point's port it has no port here ('') and is a wired host all the same */
	self.m.wiredHosts[0].port = '';
	assert.equal(self.drawerClient(mac), 'wired ');
});

/* the model keeps the other access points that list an entry on it (ap.also,
   behind.also): named in the entry's details, nowhere else */
test('paired access points: an entry another one reports too names it in its details only: one line, as text, not in the list or on the path', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const DEN_ID = 'fedcba9876543210', DEN = { id: DEN_ID, name: 'ap-den' };
	/* ap-den hears ap-hall's station too, weaker, and lists the same wired host */
	const den = hall({ id: DEN_ID, name: 'ap-den', addr: '192.0.2.11' }, { mac: '02:00:5e:10:00:02',
		ssids: [ { ifname: 'phy0-ap0', bssid: '00:00:5e:00:53:b0', ssid: 'Den', freq: 2437, channel: 6, band: '2g' } ],
		stations: [ { mac: '00:00:5e:00:53:21', ifname: 'phy0-ap0', signal: -95 } ], wired: [ { mac: '00:00:5e:00:53:41', port: 'lan9', speed: 10 } ] });
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const page = m => Object.assign(Object.create(dview), { m, st: { staRates: {}, devRates: {}, clientHist: {}, gone: [] }, ui: {}, el: {}, quiet: {}, canWrite: false });
	const parts = m => ({ remote: m.clients.filter(c => c.ap)[0], added: m.wiredHosts.filter(h => h.ap)[0], noted: m.wiredHosts.filter(h => h.behind)[0] });
	const drawers = (self, e) => [ tree(self.drawerClient(e.remote.mac).body), tree(self.drawerWired(e.added).body), tree(self.drawerWired(e.noted).body) ];
	const lines = n => n.all().filter(s => s.tag === 'small' && /^Also reported by /.test(s.textContent));
	const shape = s => s.childNodes.map(n => typeof n === 'string' ? n : [ n.attrs.class, n.childNodes ]);
	const rows = (self, e) => [ tree(self.clientCells(e.remote, 0)).html(), tree(self.wiredCells(e.added, 0)).html(), tree(self.wiredCells(e.noted, 0)).html() ];

	/* one access point: no line anywhere */
	const one = apModel({ aps: [ hall() ] });
	for (const d of drawers(page(one), parts(one))) assert.doesNotMatch(d.textContent, /Also reported/);

	const m = apModel({ aps: [ hall(), den ] }), e = parts(m), self = page(m);
	assert.deepEqual([ e.remote.ap.name, e.remote.ap.also, e.added.ap.name, e.added.ap.also ], [ 'ap-hall', [ DEN ], 'ap-hall', [ DEN ] ], 'placed as with one, the other kept by the model');
	/* a host of this device noted as behind ap-hall: the model's field for another that lists it there (tests/model.test.js) */
	e.noted.behind.also = [ DEN ];
	const [ client, wired, local ] = drawers(self, e);
	assert.match(client.textContent, /Access pointap-hall192\.0\.2\.10Also reported by ap-denBSSID/, 'under the access point it is on');
	assert.match(wired.textContent, /Access pointap-hall192\.0\.2\.10Also reported by ap-denPortlan3/);
	assert.match(local.textContent, /Access pointap-hallits port lan2Also reported by ap-den/);
	for (const d of [ client, wired, local ]) {
		/* the names as text, in one span Hide details for screenshots covers */
		assert.deepEqual(lines(d).map(shape), [ [ 'Also reported by ', [ 'vt-sens', [ 'ap-den' ] ] ] ], 'one line, the names a text node');
		assert.equal(d.textContent.split('Also reported').length, 2, 'once');
	}
	/* several: their names in the model's order, joined; a name is text whatever it holds */
	e.remote.ap.also = [ DEN, { id: '1111111111111111', name: 'ap-loft' }, { id: '2222222222222222', name: '<b>attic</b>' } ];
	const many = tree(self.drawerClient(e.remote.mac).body);
	assert.deepEqual(lines(many).map(shape), [ [ 'Also reported by ', [ 'vt-sens', [ 'ap-den, ap-loft, <b>attic</b>' ] ] ] ]);
	assert.ok(!many.all().some(n => n.tag === 'b'), 'no element made of a name');
	/* an empty or broken field: no line */
	for (const junk of [ [], null, 'ap-den', {} ]) {
		e.remote.ap.also = junk;
		assert.deepEqual(lines(tree(self.drawerClient(e.remote.mac).body)), [], JSON.stringify(junk));
	}

	/* the list rows and the path are as without the field */
	e.remote.ap.also = [ DEN ];
	const withAlso = rows(self, e), path = hero(m).el.path.html();
	for (const r of withAlso.concat([ path ])) assert.doesNotMatch(r, /Also reported/);
	delete e.remote.ap.also; delete e.added.ap.also; delete e.noted.behind.also;
	assert.deepEqual(rows(self, e), withAlso, 'the rows');
	assert.equal(hero(m).el.path.html(), path, 'the path');
}));

test('paired access points: the report rides the slow poll; a failed call is none, never the last answer', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let t = 1e12, reply = { aps: [ { id: AP_ID } ] }, low = false, asked = 0;
	Date.now = () => t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? (low ? 'low' : null) : null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({});
	REPLIES['luci.vantage thermal'] = () => Promise.resolve([]);
	REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [] });
	REPLIES['vantage.collector report'] = () => { asked++; return reply ? Promise.resolve(reply) : Promise.reject(new Error('XHR request timed out')); };
	REPLIES['session access'] = (scope, object, fn) => Promise.resolve(scope === 'access-group' && object === 'luci-app-vantage-aps-view' && fn === 'read');
	const self = Object.create(view);
	try {
		assert.deepEqual((await self.fetch()).collector, reply);
		reply = null;
		t += 5e3;
		assert.equal((await self.fetch()).collector, null, 'failed: no access points, not the last answer');
		reply = { aps: [] };
		low = true;
		t += 30e3;
		const a = await self.fetch();
		t += 5e3;
		const b = await self.fetch();
		assert.deepEqual([ a.collector, b.collector, asked ], [ reply, reply, 3 ], 'Low-power router: once a slow poll, kept until the next');
		reply = null;
		t += 30e3;
		assert.equal((await self.fetch()).collector, null);
		t += 5e3;
		assert.equal((await self.fetch()).collector, null, 'and none until the next slow poll answers');
		for (const junk of [ 'x', [ 1 ] ]) {
			reply = junk; low = false; t += 5e3;
			assert.equal((await self.fetch()).collector, null, JSON.stringify(junk));
		}
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage (wireless|thermal|wired)|vantage\.collector|session access)/.test(k)) delete REPLIES[k];
	}
});

/* The add-on's call must not be able to hold up the dashboard. fetch() with
   the test's timers and clock: nothing here waits for real */
async function collectorPolls(fn) {
	const saved = { L: global.L, document: global.document, now: Date.now, setTimeout: global.setTimeout, clearTimeout: global.clearTimeout };
	const c = { t: 1e12, timers: [], seq: 0, asked: 0, calls: [], assoc: 0, answer: null, may: true, probed: 0 };
	Date.now = () => c.t;
	global.setTimeout = (f, ms) => { const id = ++c.seq; c.timers.push({ id, f, at: c.t + ms }); return id; };
	global.clearTimeout = id => { c.timers = c.timers.filter(x => x.id !== id); };
	/* promise callbacks run, then the timers that are due ms later, then promise callbacks again */
	c.flush = () => new Promise(r => setImmediate(r));
	c.advance = async ms => {
		await c.flush();
		c.t += ms;
		for (const x of c.timers.filter(x => x.at <= c.t)) { c.timers = c.timers.filter(y => y !== x); x.f(); }
		await c.flush();
	};
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ { ifname: 'phy0-ap0', section: 'a', config: { mode: 'ap', ssid: 'Home' } } ] } });
	REPLIES['luci.vantage thermal'] = () => Promise.resolve([]);
	REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [ { mac: '00:00:5e:00:53:31', port: 'lan1', bridge: 'br-lan', seen: 1 } ] });
	REPLIES['iwinfo assoclist'] = () => { c.assoc++; return Promise.resolve([ { mac: '00:00:5E:00:53:01', signal: -50 } ]); };
	/* c.answer: a reply for a call that answers at once; null for one that stays out until the test settles it (c.calls) */
	REPLIES['vantage.collector report'] = () => {
		c.asked++;
		return c.answer ? c.answer() : new Promise((resolve, reject) => { c.calls.push({ resolve, reject }); });
	};
	/* c.may: whether the login has the add-on's read group (rpcd answers false for a group that is not there);
	   c.probed: the questions about that group (LuCI's WireGuard group is asked about too, once: its own tests) */
	REPLIES['session access'] = (scope, object, fn) => { if (object === 'luci-app-vantage-aps-view') c.probed++; return Promise.resolve(scope === 'access-group' && object === 'luci-app-vantage-aps-view' && fn === 'read' && c.may); };
	c.self = Object.create(view);
	/* a poll started now: [ its result once it has one, else null ] */
	c.poll = () => { const box = [ null ]; c.self.fetch().then(r => { box[0] = r; }, e => { box[0] = e; }); return box; };
	try { await fn(c); }
	finally {
		Object.assign(global, { L: saved.L, setTimeout: saved.setTimeout, clearTimeout: saved.clearTimeout });
		Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage (wireless|thermal|wired)|vantage\.collector|iwinfo assoclist|session access)/.test(k)) delete REPLIES[k];
	}
}

test('paired access points: the collector\'s call is a request of its own, and a poll waits 4 s for it at most', () => collectorPolls(async c => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	/* LuCI sends the calls of one moment as one request and answers them together, unless one says nobatch */
	const alone = [ ...src.matchAll(/rpc\.declare\(\{ object: '([^']+)', method: '([^']+)'[^\n]*\bnobatch: true[^\n]*\}\)/g) ].map(m => m[1] + ' ' + m[2]);
	/* and the switch chip's counters (#156), which start ethtool on the router; and LuCI's UPnP status (#185), whose
	   plugin runs nft inside rpcd */
	assert.deepEqual(alone, [ 'vantage.collector report', 'luci.vantage.traffic hosts', 'luci.vantage.ports counters', 'luci.wireguard getWgInstances', 'luci.upnp get_status' ]);

	/* it does not answer: the device's own calls are made and answered as always */
	const first = c.poll();
	await c.advance(0);
	assert.deepEqual([ c.asked, c.assoc, c.timers.length ], [ 1, 1, 1 ], 'asked once; the stations asked for meanwhile; one deadline');
	assert.equal(first[0], null, 'the poll waits');
	await c.advance(3999);
	assert.equal(first[0], null, 'up to the deadline');
	await c.advance(1);
	assert.ok(first[0] && !(first[0] instanceof Error), 'and then goes on');
	assert.deepEqual([ first[0].fdb.map(h => h.mac), first[0].assoc['phy0-ap0'].length, first[0].collector ], [ [ '00:00:5e:00:53:31' ], 1, null ],
		'with the poll\'s other data, and the access points it had: none');
	assert.deepEqual([ first[0].started, first[0].at ], [ 1e12, 1e12 ], 'stamped when the device answered, not when the wait ended');
	assert.equal(c.timers.length, 0);
}));

/* The dashboard without the add-on (every user of 1.0.x), and a login that has the dashboard alone: the add-on's
   read group is not theirs, and rpcd says so once */
test('paired access points: a login without the add-on\'s read group never calls the collector, and is asked about the group once', () => collectorPolls(async c => {
	c.may = false;
	c.answer = () => Promise.resolve({ aps: [ { id: AP_ID } ] });
	for (let i = 0; i < 30; i++) {
		const p = c.poll();
		await c.advance(0);
		assert.deepEqual([ p[0] && p[0].collector, c.asked, c.timers.length ], [ null, 0, 0 ], 'poll ' + i);
		await c.advance(5e3);
	}
	assert.equal(c.probed, 1, 'one question about the group for the whole page');
}));

test('paired access points: where no collector answers (nothing paired), it is asked again once a minute, not every poll', () => collectorPolls(async c => {
	const reply = { aps: [ { id: AP_ID } ] };
	c.answer = () => Promise.reject(new Error('RPC call to vantage.collector/report failed with error -32000: Object not found'));
	for (let i = 0; i < 12; i++) {
		const p = c.poll();
		await c.advance(0);
		assert.deepEqual([ p[0] && p[0].collector, c.asked ], [ null, 1 ], 'poll ' + i + ': not asked again');
		await c.advance(5e3);
	}
	/* a minute after that answer: again, and an access point paired meanwhile is there */
	c.answer = () => Promise.resolve(reply);
	const p = c.poll();
	await c.advance(0);
	assert.deepEqual([ p[0].collector, c.asked ], [ reply, 2 ]);
	/* any other failure (a timeout, a refusal) is asked again at the next poll, as before */
	for (const text of [ 'XHR request timed out', 'RPC call to vantage.collector/report failed with error -32002: Access denied' ]) {
		c.answer = () => Promise.reject(new Error(text));
		await c.advance(5e3);
		c.poll();
		await c.advance(0);
		const asked = c.asked;
		c.answer = () => Promise.resolve(reply);
		await c.advance(5e3);
		const q = c.poll();
		await c.advance(0);
		assert.deepEqual([ q[0].collector, c.asked ], [ reply, asked + 1 ], text);
	}
}));

test('paired access points: an answer from before a pause is not shown as this poll\'s', () => collectorPolls(async c => {
	const reply = { aps: [ { id: AP_ID } ] }, newer = { aps: [ { id: AP_ID, name: 'ap-hall' } ] };
	c.answer = () => Promise.resolve(reply);
	const ok = c.poll();
	await c.advance(0);
	assert.deepEqual(ok[0].collector, reply);
	/* the tab was hidden for ten minutes; the first call after it stays out past the deadline */
	c.answer = null;
	await c.advance(600e3);
	const back = c.poll();
	await c.advance(4e3);
	assert.deepEqual([ back[0] && back[0].collector, c.asked ], [ null, 2 ], 'no access points rather than those of ten minutes ago');
	/* its answer, late, is the next poll's */
	c.calls.shift().resolve(newer);
	c.answer = () => Promise.resolve(newer);
	await c.advance(5e3);
	const next = c.poll();
	await c.advance(0);
	assert.deepEqual(next[0].collector, newer);
}));

test('paired access points: while the collector\'s call is out no second one is made and no later poll waits; its late answer is the next poll\'s', () => collectorPolls(async c => {
	const reply = { aps: [ { id: AP_ID } ] }, newer = { aps: [ { id: AP_ID, name: 'ap-hall' } ] };
	/* an answer in time, as before */
	c.answer = () => Promise.resolve(reply);
	const ok = c.poll();
	await c.advance(0);
	assert.deepEqual([ ok[0].collector, c.asked, c.timers.length ], [ reply, 1, 0 ], 'no waiting, and no deadline left behind');
	/* the next call does not answer: the poll goes on with the answer it had */
	c.answer = null;
	await c.advance(5e3);
	const late = c.poll();
	await c.advance(4e3);
	assert.ok(late[0], 'the poll is over at the deadline');
	assert.deepEqual([ late[0].collector, c.asked ], [ reply, 2 ]);
	/* the polls after it: no second call beside the one that is out, and no wait. The answer it had stands for two
	   slow polls and the wait; older than that it says nothing of now, and no access points are shown */
	for (let i = 0; i < 3; i++) {
		await c.advance(5e3);
		const p = c.poll();
		await c.advance(0);
		assert.deepEqual([ p[0] && p[0].collector, c.asked, c.calls.length, c.timers.length ], [ i === 0 ? reply : null, 2, 1, 0 ], 'poll ' + i);
	}
	/* it answers after all: the next poll has that answer, and asks again */
	c.calls.shift().resolve(newer);
	await c.advance(5e3);
	const next = c.poll();
	await c.advance(0);
	assert.deepEqual([ next[0], c.asked, c.calls.length ], [ null, 3, 1 ], 'a new call, out again');
	await c.advance(4e3);
	assert.deepEqual(next[0] && next[0].collector, newer);
	/* Low-power router, between two slow polls: the late answer is not kept back for the next slow one */
	c.answer = () => Promise.resolve(newer);
	c.calls.shift().resolve(newer);
	global.document.documentElement.getAttribute = k => k === 'data-vt-power' ? 'low' : null;
	await c.advance(30e3);
	const slow = c.poll();
	await c.advance(0);
	assert.deepEqual([ slow[0].collector, c.asked ], [ newer, 4 ]);
	c.answer = null;
	await c.advance(30e3);
	const out = c.poll();
	await c.advance(4e3);
	assert.deepEqual([ out[0] && out[0].collector, c.asked ], [ newer, 5 ]);
	c.calls.shift().resolve(reply);
	await c.advance(5e3);
	const between = c.poll();
	await c.advance(0);
	assert.deepEqual([ between[0].collector, c.asked ], [ reply, 5 ], 'no call of its own, the answer that came in');
}));

test('paired access points: a failed collector call shows nothing, in time or late: no access points, no error, never the last answer', () => collectorPolls(async c => {
	const model = load('vantage.model'), reply = { aps: [ { id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', state: 'waiting', error: null, age: null, report: null } ] };
	/* no such object (the add-on not installed, nothing paired), the login may not read it, no answer in LuCI's time */
	const failures = [ 'RPC call to vantage.collector/report failed with error -32000: Object not found',
		'RPC call to vantage.collector/report failed with error -32002: Access denied', 'XHR request timed out' ];
	const shown = r => model.build({ ifaces: r.ifaces, devs: r.devs, fdb: r.fdb, collector: r.collector }).accessPoints.map(a => a.name);
	for (const text of failures) {
		c.answer = () => Promise.resolve(reply);
		await c.advance(5e3);
		const had = c.poll();
		await c.advance(0);
		assert.deepEqual(shown(had[0]), [ 'ap-hall' ], 'the control');
		/* refused at once */
		c.answer = () => Promise.reject(new Error(text));
		await c.advance(5e3);
		const p = c.poll();
		await c.advance(0);
		assert.ok(p[0] && !(p[0] instanceof Error), text + ': the poll itself does not fail');
		assert.deepEqual([ p[0].collector, shown(p[0]), c.timers.length ], [ null, [], 0 ], text);
		assert.deepEqual(model.build({ ifaces: p[0].ifaces, devs: p[0].devs, fdb: p[0].fdb, collector: p[0].collector }),
			model.build({ ifaces: p[0].ifaces, devs: p[0].devs, fdb: p[0].fdb }), text + ': as without the add-on');
		/* refused after the deadline: the poll that waited keeps what it had, the next one has none */
		c.answer = () => Promise.resolve(reply);
		await c.advance(60e3);
		c.poll();
		await c.advance(0);
		c.answer = null;
		await c.advance(5e3);
		const waited = c.poll();
		await c.advance(4e3);
		assert.ok(waited[0], text + ': the poll is over at the deadline');
		assert.deepEqual(shown(waited[0]), [ 'ap-hall' ], text + ': still out');
		c.calls.shift().reject(new Error(text));
		c.answer = () => new Promise(() => {});
		await c.advance(5e3);
		const after = c.poll();
		await c.advance(4e3);
		assert.ok(after[0], text + ': and the one after it');
		assert.deepEqual([ after[0].collector, shown(after[0]) ], [ null, [] ], text + ': late');
		/* that last call never settles: the next round starts as if it had */
		c.self.collectorCall = null;
		await c.advance(60e3);
	}
	/* an answer that is no report (LuCI gives {} for a ubus status without data) names none either */
	for (const junk of [ {}, 'x', [ 1 ], 7 ]) {
		c.answer = () => Promise.resolve(junk);
		await c.advance(5e3);
		const p = c.poll();
		await c.advance(0);
		assert.deepEqual(shown(p[0]), [], JSON.stringify(junk));
	}
}));

/* ------------------------------------------------------------ search */

/* the dashboard as the theme's palette asks it (vantage:palette): a model
   of its own, the Clients tile shown or hidden, and what its entries'
   functions call. A view of its own: the one above has kept the menu of
   an earlier test, and the Interfaces page with it */
const searchView = loadView();
function searching(m, shown) {
	const self = Object.create(searchView);
	self.m = Object.assign({ clients: [], wiredHosts: [], radios: [], ssids: [], accessPoints: [], uplinks: [], networks: [] }, m);
	self.el = { clients: { scrollIntoView() {}, getClientRects: () => shown === false ? [] : [ {} ] }, filter: {} };
	self.did = [];
	self.openDrawer = function(kind, id) { this.did.push([ 'drawer', kind, id ]); };
	self.closeDrawer = function() { this.did.push([ 'close' ]); };
	self.filterSsid = function(ssid) { this.did.push([ 'ssid', ssid ]); };
	return self;
}
const sta = (mac, name, extra) => Object.assign({ mac, name, secondary: mac.toUpperCase(), ssid: 'Harbor', ips: [] }, extra);
const says = list => list.map(e => [ e.kind, e.title, e.detail ]);

test('search: clients by name, MAC or address, a paired access point\'s with its name; Enter opens their details', () => {
	const self = searching({
		clients: [
			sta('00:00:5e:00:53:21', 'Living room TV', { secondary: '192.0.2.21', ips: [ '192.0.2.21', '2001:db8::21' ], ssid: 'Harbor-5G' }),
			sta('02:00:5e:00:53:0f', 'Private device 53:0F'),
			sta('00:00:5e:00:53:31', 'den-phone', { secondary: '192.0.2.31', ips: [ '192.0.2.31' ], ssid: 'Harbor-5G', ap: { id: 'a1', name: 'ap-den', node: 'phy1-ap0' } })
		],
		wiredHosts: [
			{ mac: '00:00:5e:00:53:41', name: 'office-printer', secondary: '192.0.2.41', ips: [ '192.0.2.41' ], port: 'lan2', network: 'lan', bridge: 'br-lan' },
			{ mac: '00:00:5e:00:53:42', name: 'den-nas', secondary: '192.0.2.42', ips: [ '192.0.2.42' ], port: '', network: null, bridge: null, ap: { id: 'a1', name: 'ap-den', port: 'lan1' } }
		]
	});
	const find = q => says(self.searchEntries(q));
	/* the name (an alias is the name), whatever its case */
	assert.deepEqual(find('living'), [ [ 'client', 'Living room TV', '192.0.2.21 · Harbor-5G' ] ]);
	assert.deepEqual(find('ROOM tv'), [ [ 'client', 'Living room TV', '192.0.2.21 · Harbor-5G' ] ]);
	/* a MAC fragment: of the made-up name, and of the words */
	assert.deepEqual(find('53:0f'), [ [ 'client', 'Private device 53:0F', '02:00:5E:00:53:0F · Harbor' ] ]);
	assert.deepEqual(find('5e:00:53:21'), [ [ 'client', 'Living room TV', '192.0.2.21 · Harbor-5G' ] ]);
	assert.equal(self.searchEntries('5e:00:53:21')[0].words, '00:00:5e:00:53:21 192.0.2.21 2001:db8::21');
	/* an address, IPv4 or IPv6 */
	assert.deepEqual(find('192.0.2.41'), [ [ 'client', 'office-printer', '192.0.2.41 · lan' ] ]);
	assert.deepEqual(find('2001:db8::21'), [ [ 'client', 'Living room TV', '192.0.2.21 · Harbor-5G' ] ]);
	/* a paired access point's station and wired host say whose they are, and are found by it */
	assert.deepEqual(find('den'), [ [ 'client', 'den-nas', '192.0.2.42 · via ap-den' ], [ 'client', 'den-phone', '192.0.2.31 · Harbor-5G · via ap-den' ] ]);
	assert.deepEqual(find('ap-den'), find('den'));
	assert.deepEqual(find('zzz'), []);
	/* a port's name (config port) finds the hosts on that port of this device */
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan2', name: 'Upstairs switch' }, { '.type': 'port', device: 'lan1', name: 'Cellar' } ]);
	assert.deepEqual(find('upstairs'), [ [ 'client', 'office-printer', '192.0.2.41 · lan' ] ]);
	assert.deepEqual(find('cellar'), [], 'lan1 is this device\'s port, not the one of the access point that den-nas is on');
	self.portNames = null;
	/* what a click on the row does: the client's details, by its MAC */
	self.searchEntries('living')[0].run();
	self.searchEntries('nas')[0].run();
	assert.deepEqual(self.did, [ [ 'drawer', 'client', '00:00:5e:00:53:21' ], [ 'drawer', 'client', '00:00:5e:00:53:42' ] ]);
	/* no query: every one, in name order; a query that is no text counts as none */
	assert.deepEqual(find('').map(e => e[1]), [ 'den-nas', 'den-phone', 'Living room TV', 'office-printer', 'Private device 53:0F' ]);
	for (const q of [ undefined, null, '   ' ]) assert.deepEqual(find(q), find(''), String(q));
	assert.deepEqual(says(Object.assign(Object.create(searchView), { m: null }).searchEntries('den')), [], 'before the first model');
});

test('search: radios by band, channel or name; Wi-Fi networks once a name; interfaces', () => {
	const savedL = global.L, savedW = global.window;
	const self = searching({
		radios: [
			{ id: 'radio0', bandLabel: '2.4 GHz', gen: 'Wi-Fi 6', channel: 6, width: 20, htmode: 'HE20' },
			{ id: 'radio1', bandLabel: '5 GHz', gen: 'Wi-Fi 6', channel: 36, width: 80, htmode: 'HE80' },
			{ id: 'radio2', bandLabel: '6 GHz', gen: null, channel: null, width: null, htmode: null }
		],
		ssids: [
			{ ssid: 'Harbor', band: '2g', clients: 1 }, { ssid: 'Harbor', band: '5g', clients: 2 },
			{ ssid: 'Harbor-IoT', band: '2g', clients: 0 }, { ssid: '', band: '5g', clients: 4 }
		],
		accessPoints: [ { id: 'a1', name: 'ap-den', nodes: [ { ssid: 'Harbor', band: '5g', clients: 3 }, { ssid: 'Harbor-Den', band: '6g', clients: 1 } ] }, { id: 'a2', name: 'ap-loft', nodes: [] } ],
		uplinks: [ { iface: 'wan', ipv4: [ '203.0.113.7/24' ], proto: 'pppoe', ifaces: [ 'wan', 'wan6' ], l3dev: 'pppoe-wan', dev: 'eth1' } ],
		networks: [ { name: 'guest', ipv4: '198.51.100.1/24', proto: 'static', dev: 'br-guest', up: true }, { name: 'lan', ipv4: '192.0.2.1/24', proto: 'static', dev: 'br-lan', up: true },
			{ name: 'vpn', ipv4: null, proto: 'wireguard', dev: 'vpn', up: false } ]
	});
	const find = q => says(self.searchEntries(q));
	const of = (kind, q) => says(self.searchEntries(q).filter(e => e.kind === kind));
	try {
		assert.deepEqual(of('radio', ''), [ [ 'radio', '2.4 GHz · Wi-Fi 6', 'Ch 6 · 20 MHz' ], [ 'radio', '5 GHz · Wi-Fi 6', 'Ch 36 · 80 MHz' ], [ 'radio', '6 GHz · radio2', '' ] ]);
		assert.deepEqual(of('radio', '5 GHz'), [ [ 'radio', '5 GHz · Wi-Fi 6', 'Ch 36 · 80 MHz' ] ]);
		assert.deepEqual(of('radio', '5ghz'), of('radio', '5 GHz'), 'as the palette matches a title: its letters in order');
		assert.deepEqual(of('radio', '36'), of('radio', '5 GHz'));
		assert.deepEqual(of('radio', 'channel 36'), of('radio', '5 GHz'));
		assert.deepEqual(of('radio', 'ch 20'), [ [ 'radio', '2.4 GHz · Wi-Fi 6', 'Ch 6 · 20 MHz' ] ]);
		/* loosely: each word somewhere ("6" in 36 too); the palette's own rule decides (tests/theme.test.js) */
		assert.deepEqual(of('radio', 'ch 6').map(e => e[1]), [ '2.4 GHz · Wi-Fi 6', '5 GHz · Wi-Fi 6' ]);
		assert.deepEqual(of('radio', 'radio1'), of('radio', '5 GHz'));
		assert.deepEqual(of('radio', 'he80'), of('radio', '5 GHz'));
		self.searchEntries('radio1')[0].run();
		assert.deepEqual(self.did.pop(), [ 'drawer', 'radio', 'radio1' ]);

		/* one entry a name: every band it is on, here and on the paired
		   access points, and their stations; a hidden one has no name */
		assert.deepEqual(of('ssid', ''), [ [ 'ssid', 'Harbor', '2.4 GHz · 5 GHz · 6 clients' ], [ 'ssid', 'Harbor-Den', '6 GHz · 1 client' ], [ 'ssid', 'Harbor-IoT', '2.4 GHz · 0 clients' ] ]);
		assert.deepEqual(of('ssid', 'iot'), [ [ 'ssid', 'Harbor-IoT', '2.4 GHz · 0 clients' ] ]);
		self.searchEntries('harbor-den')[0].run();
		assert.deepEqual(self.did.splice(0), [ [ 'close' ], [ 'ssid', 'Harbor-Den' ] ], 'the Clients list on that network, with no details open over it');
		/* the layout hides the Clients tile: nothing to show a network on */
		assert.deepEqual(says(searching(self.m, false).searchEntries('harbor')), []);
		assert.equal(searching(self.m, false).searchEntries('').filter(e => e.kind !== 'ssid').length, 7);

		/* lines to the internet and the other networks, by name, address,
		   the interfaces a line is made of and the device */
		assert.deepEqual(of('interface', ''), [ [ 'interface', 'guest', '198.51.100.1 · static' ], [ 'interface', 'lan', '192.0.2.1 · static' ],
			[ 'interface', 'vpn', 'wireguard' ], [ 'interface', 'wan', '203.0.113.7 · pppoe' ] ]);
		assert.deepEqual(find('wan6'), [ [ 'interface', 'wan', '203.0.113.7 · pppoe' ] ]);
		assert.deepEqual(find('br-guest'), [ [ 'interface', 'guest', '198.51.100.1 · static' ] ]);
		assert.deepEqual(find('203.0.113'), [ [ 'interface', 'wan', '203.0.113.7 · pppoe' ] ]);
		/* Enter: the page the dashboard's own links to interfaces go to */
		global.L = { url: (...a) => '/cgi-bin/luci/' + a.join('/') };
		global.window = { location: {} };
		self.searchEntries('guest')[0].run();
		assert.equal(global.window.location.href, '/cgi-bin/luci/admin/network/network');
	} finally {
		global.L = savedL;
		global.window = savedW;
	}
	/* ... and only where LuCI has that page */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /var page = insight\.PAGES\.network;\n\t\tfunction go\(\) \{ window\.location\.href = L\.url\.apply\(L, page\); \}\n\t\tgive\('interface', !hasPage\(page\) \? \[\] : /);
});

test('search: a network of hundreds of clients hands over eight, those the query names first', () => {
	const clients = [];
	for (let i = 0; i < 300; i++) {
		const mac = '02:00:5e:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0');
		clients.push(sta(mac, 'host-' + i, { secondary: '192.0.2.' + (i % 250 + 1), ips: [ '192.0.2.' + (i % 250 + 1) ] }));
	}
	clients.push(sta('02:00:5e:00:53:99', 'zz-printer 192', { secondary: '198.51.100.9', ips: [ '198.51.100.9' ] }));
	const self = searching({ clients });
	const titles = q => self.searchEntries(q).map(e => e.title);
	assert.deepEqual(titles(''), [ 'host-0', 'host-1', 'host-10', 'host-100', 'host-101', 'host-102', 'host-103', 'host-104' ]);
	assert.deepEqual(titles('host-2'), [ 'host-2', 'host-20', 'host-200', 'host-201', 'host-202', 'host-203', 'host-204', 'host-205' ]);
	/* every address holds "192": the two named so are not cut off behind the others */
	assert.deepEqual(titles('192'), [ 'host-192', 'zz-printer 192', 'host-0', 'host-1', 'host-10', 'host-100', 'host-101', 'host-102' ]);
	assert.deepEqual(titles('host-299'), [ 'host-299' ]);
	assert.deepEqual(titles('192.0.2.77'), [ 'host-76' ]);
	/* a query of any length is cut before it is used */
	assert.deepEqual(titles('host-299' + ' '.repeat(5000) + 'x'), [ 'host-299' ]);
});

test('search: what the dashboard hands over is what the theme\'s palette takes, on the same event', () => {
	const theme = fs.readFileSync(path.join(RES, '..', '..', '..', '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	/* one event name, one limit a kind */
	assert.equal(/^var SEARCH_EVENT = '([^']+)';$/m.exec(src)[1], /^const PALETTE_EVENT = '([^']+)';$/m.exec(theme)[1]);
	assert.equal(/^var SEARCH_MAX = (\d+);$/m.exec(src)[1], /^const PROVIDED_MAX = (\d+);$/m.exec(theme)[1]);
	/* answered while the dashboard is open (render), with nothing but the query read from the event */
	assert.match(src, /window\.addEventListener\(SEARCH_EVENT, function\(ev\) \{\n\t\t\tvar d = ev\.detail;\n\t\t\tif \(d && typeof d\.add === 'function'\) d\.add\(self\.searchEntries\(d\.query\)\);\n\t\t\}\);/);

	/* the theme's check (providedEntries) drops none of them, long names and all */
	const part = name => { const at = theme.indexOf('function ' + name + '('); return theme.slice(at, theme.indexOf('\n}\n', at) + 3); };
	const consts = [ 'PROVIDED_KINDS', 'PROVIDED_MAX', 'PROVIDED_SCAN', 'PROVIDED_TEXT' ].map(c => new RegExp('^const ' + c + ' = .*$', 'm').exec(theme)[0]).join('\n');
	const taken = new Function('window', consts + '\n' + part('kindTitle') + part('providedEntries') + '\nreturn providedEntries;')({});
	const long = '\u{1F4F1}'.repeat(48);                      /* a name of 48 characters, two code units each */
	const self = searching({
		clients: [ sta('00:00:5e:00:53:21', long, { secondary: '2001:db8:1234:5678:9abc:def0:1234:5678', ssid: '\u{1F4F6}'.repeat(32), ips: new Array(40).fill('2001:db8:1234:5678:9abc:def0:1234:5678'),
			ap: { id: 'a1', name: 'a'.repeat(63) } }) ],
		radios: [ { id: 'radio0', bandLabel: '5 GHz', gen: 'Wi-Fi 6', channel: 36, width: 80, htmode: 'HE80' } ],
		ssids: [ { ssid: '\u{1F4F6}'.repeat(32), band: '5g', clients: 1 } ],
		networks: [ { name: 'lan', ipv4: '192.0.2.1/24', proto: 'static', dev: 'br-lan', up: true } ]
	});
	const list = self.searchEntries('');
	assert.deepEqual(list.map(e => e.kind), [ 'client', 'radio', 'ssid', 'interface' ]);
	for (const e of list) assert.deepEqual(Object.keys(e), [ 'kind', 'title', 'detail', 'words', 'run' ]);
	assert.deepEqual(taken(list).map(e => [ e.kind, e.title ]), list.map(e => [ e.kind, e.title ]));
	assert.ok(list[0].detail.endsWith('…') && Array.from(list[0].detail).length === 64, 'a long second text is cut');
	assert.ok(list[0].words.length <= 512);
});

/* ---------------------------------------------------- WireGuard tile (#129) */

/* keys in a WireGuard key's form; a peer as LuCI's plugin lists one (numbers as text) */
const wgKey = c => c.repeat(43) + '=';
const wgPeer = (c, name, extra) => Object.assign({ name, public_key: wgKey(c), endpoint: '198.51.100.20:40321', allowed_ips: [ '192.0.2.200/32' ],
	latest_handshake: '0', transfer_rx: '0', transfer_tx: '0', persistent_keepalive: 'off' }, extra);
const wgReply = peers => ({ wg0: { name: 'wg0', public_key: wgKey('Z'), listen_port: '51820', fwmark: 'off', peers } });
const WG_GONE = 'RPC call to luci.wireguard/getWgInstances failed with error -32000: Object not found';
const WG_DENIED = 'RPC call to luci.wireguard/getWgInstances failed with error -32002: Access denied';

/* fetch() with LuCI's WireGuard call stubbed. c.may: the login holds LuCI's group for it; c.answer: what the call
   answers; c.took: how long the next answer takes; c.poll(ms): a poll ms later, its raw.wg */
async function wgPolls(fn) {
	const saved = { L: global.L, document: global.document, now: Date.now };
	const c = { t: 1e12, low: false, may: true, probed: 0, access: 0, asked: 0, args: null, took: 0, answer: () => Promise.resolve({}) };
	Date.now = () => c.t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? (c.low ? 'low' : null) : null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({});
	REPLIES['luci.vantage thermal'] = () => Promise.resolve([]);
	REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [] });
	REPLIES['session access'] = (scope, object, f) => {
		c.access++;
		if (object === 'luci-proto-wireguard') c.probed++;
		return Promise.resolve(scope === 'access-group' && object === 'luci-proto-wireguard' && f === 'read' && c.may);
	};
	REPLIES['luci.wireguard getWgInstances'] = (...args) => { c.asked++; c.args = args; c.t += c.took; c.took = 0; return c.answer(); };
	c.fresh = () => { c.self = Object.create(view); };
	c.fresh();
	c.poll = async ms => { c.t += ms || 0; return (await c.self.fetch()).wg; };
	try { await fn(c); }
	finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) if (/^(luci\.vantage (wireless|thermal|wired)|luci\.wireguard|session access)/.test(k)) delete REPLIES[k];
	}
}

/* every user of 1.0.x without luci-proto-wireguard, and a login that has the dashboard alone: rpcd says once that
   the group is not theirs, and nothing else is ever asked */
test('WireGuard: a login without LuCI\'s group for it never makes the call, and is asked about the group once', () => wgPolls(async c => {
	c.may = false;
	c.answer = () => Promise.resolve(wgReply([ wgPeer('A', 'phone') ]));
	for (let i = 0; i < 30; i++) assert.equal(await c.poll(5e3), null, 'poll ' + i);
	assert.deepEqual([ c.asked, c.probed ], [ 0, 1 ]);
	/* the question itself: that group's read side, as the dashboard asks about its own */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /callAccess\('access-group', 'luci-proto-wireguard', 'read'\)/);
	/* and a session that cannot be asked (the call fails) is a no */
	c.fresh();
	REPLIES['session access'] = () => Promise.reject(new Error('XHR request timed out'));
	for (let i = 0; i < 3; i++) assert.equal(await c.poll(5e3), null);
	assert.equal(c.asked, 0);
}));

test('WireGuard: asked with the slow poll, without arguments; the answer and when it came in; between slow polls the last one', () => wgPolls(async c => {
	const reply = wgReply([ wgPeer('A', 'phone') ]), next = wgReply([]);
	c.answer = () => Promise.resolve(reply);
	const a = await c.poll(0);
	assert.deepEqual(a, { reply, at: 1e12 });
	assert.deepEqual([ c.asked, c.args, c.probed ], [ 1, [], 1 ]);
	c.answer = () => Promise.resolve(next);
	assert.deepEqual(await c.poll(5e3), { reply: next, at: 1e12 + 5e3 }, 'every poll is a slow one');
	assert.deepEqual([ c.asked, c.probed ], [ 2, 1 ], 'the group is asked about once a page');
	/* Low-power router: with the Wi-Fi state and the wired hosts, once every 30 s */
	c.low = true;
	const first = await c.poll(30e3);
	c.answer = () => Promise.resolve(reply);
	for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), first, 'the same answer, with the time it came in');
	assert.equal(c.asked, 3);
	assert.deepEqual(await c.poll(5e3), { reply, at: c.t });
	assert.equal(c.asked, 4);
	/* its declaration: LuCI's own object and method, no parameters, a failed call rejected */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.ok(src.includes("var callWireguard = rpc.declare({ object: 'luci.wireguard', method: 'getWgInstances', expect: { '': {} }, reject: true, nobatch: true });"));
}));

test('WireGuard: where the first answer says the call is not there, it is never asked again on this page', () => wgPolls(async c => {
	for (const text of [ WG_GONE, WG_DENIED, 'RPC call to luci.wireguard/getWgInstances failed with ubus code 3: Method not found',
		'RPC call to luci.wireguard/getWgInstances failed with ubus code 4: Resource not found', 'RPC call to luci.wireguard/getWgInstances failed with ubus code 6: Permission denied' ]) {
		c.fresh();
		const asked = c.asked;
		c.answer = () => Promise.reject(new Error(text));
		for (let i = 0; i < 12; i++) assert.equal(await c.poll(5e3), null, text);
		/* not after a minute, not after an hour, and not when it would answer */
		c.answer = () => Promise.resolve(wgReply([ wgPeer('A', 'phone') ]));
		assert.equal(await c.poll(3600e3), null);
		assert.equal(c.asked, asked + 1, text);
	}
	/* a failure that says nothing about the call (no answer, a broken one) is asked again at the next poll */
	for (const fail of [ () => Promise.reject(new Error('XHR request timed out')), () => Promise.reject(new Error('RPC call to luci.wireguard/getWgInstances failed with ubus code 7: Request timeout')),
		() => Promise.reject(new Error('RPC call to luci.wireguard/getWgInstances failed with error -32003: ubus request timed out')), () => Promise.reject(null),
		() => Promise.resolve('x'), () => Promise.resolve([ 1 ]), () => Promise.resolve(null) ]) {
		c.fresh();
		const asked = c.asked, reply = wgReply([]);
		c.answer = fail;
		assert.equal(await c.poll(5e3), null);
		assert.equal(await c.poll(5e3), null);
		c.answer = () => Promise.resolve(reply);
		assert.deepEqual(await c.poll(5e3), { reply, at: c.t });
		assert.equal(c.asked, asked + 3);
	}
}));

test('WireGuard: an object that went away under an open page is asked for again after a minute; an answer that took long, after ten times as long', () => wgPolls(async c => {
	const reply = wgReply([ wgPeer('A', 'phone') ]);
	c.answer = () => Promise.resolve(reply);
	assert.deepEqual(await c.poll(0), { reply, at: c.t });
	/* rpcd restarted, the package removed: none now, and one question a minute */
	c.answer = () => Promise.reject(new Error(WG_GONE));
	assert.equal(await c.poll(5e3), null);
	for (let i = 0; i < 11; i++) assert.equal(await c.poll(5e3), null, 'poll ' + i);
	assert.equal(c.asked, 2, 'not asked again within the minute');
	c.answer = () => Promise.resolve(reply);
	assert.deepEqual(await c.poll(5e3), { reply, at: c.t }, 'and back when it is');
	assert.equal(c.asked, 3);

	/* an answer after 3 s (the router looked a peer's name up): the next question 30 s on, that answer until then */
	c.took = 3000;
	const slow = await c.poll(5e3);
	assert.deepEqual(slow, { reply, at: c.t });
	for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), slow, 'poll ' + i + ': the same answer, no new question');
	assert.equal(c.asked, 4);
	assert.deepEqual(await c.poll(5e3), { reply, at: c.t });
	assert.equal(c.asked, 5, 'a quick answer: every poll again');
	const good = await c.poll(5e3);
	assert.equal(c.asked, 6);

	/* no answer after 20 s (LuCI gives the call up): that is not "no tunnel". The last answer stands, and the
	   next question comes ten times that later, however long that is */
	c.took = 20000;
	c.answer = () => Promise.reject(new Error('XHR request timed out'));
	assert.equal(await c.poll(5e3), good, 'the answer of 25 s ago');
	c.answer = () => Promise.resolve(reply);
	for (let i = 0; i < 39; i++) assert.equal(await c.poll(5e3), good, 'poll ' + i + ': no new question for 200 s');
	assert.equal(c.asked, 7);
	const back = await c.poll(5e3);
	assert.deepEqual(back, { reply, at: c.t });
	assert.equal(c.asked, 8);
	/* a call that fails at once is asked again with every poll; the last answer stands for a minute, then there is none */
	c.answer = () => Promise.reject(new Error('RPC call to luci.wireguard/getWgInstances failed with error -32603: Internal error'));
	for (let i = 0; i < 11; i++) assert.equal(await c.poll(5e3), back, 'poll ' + i + ': ' + (i + 1) * 5 + ' s old');
	assert.equal(await c.poll(5e3), null, 'a minute old: no answer rather than an old one');
	assert.equal(c.asked, 20);
	c.answer = () => Promise.resolve(reply);
	assert.deepEqual(await c.poll(5e3), { reply, at: c.t });
	/* the browser's clock stepped back during a wait: time gone, not a wait without end */
	c.took = 3000;
	await c.poll(5e3);
	const asked = c.asked;
	c.t -= 3600e3;
	await c.poll(5e3);
	assert.equal(c.asked, asked + 1);
}));

test('WireGuard: after a slow answer the wait is four minutes at most; a call that was out while the computer slept makes none', () => wgPolls(async c => {
	const reply = wgReply([ wgPeer('A', 'phone') ]);
	c.answer = () => Promise.resolve(reply);
	await c.poll(0);
	/* 28 s: ten times as long would be 280 s */
	c.took = 28e3;
	const slow = await c.poll(5e3);
	for (let i = 0; i < 47; i++) assert.equal(await c.poll(5e3), slow, 'poll ' + i);
	assert.equal(c.asked, 2);
	await c.poll(5e3);
	assert.equal(c.asked, 3, 'four minutes on');
	/* an answer an hour after the question: the machine slept, the router did not take an hour */
	c.took = 3600e3;
	await c.poll(5e3);
	assert.equal(c.asked, 4);
	assert.deepEqual(await c.poll(5e3), { reply, at: c.t });
	assert.equal(c.asked, 5, 'asked again at the next poll');
}));

/* what a poll's answer becomes: this.st.wg, the rates, and whether the tile exists (m.wg) */
function wgState(self, reply, at, now) {
	const m = {};
	self.noteTunnels(m, reply ? { reply, at } : null, now == null ? at : now);
	return m;
}

test('WireGuard: no tile without a tunnel; a tunnel seen once keeps it for the session', () => {
	const self = Object.create(view);
	self.st = {};
	for (const r of [ null, {}, { wg0: 'x' }, 'x' ]) {
		assert.equal(wgState(self, r, 1e12).wg, false, JSON.stringify(r));
		assert.deepEqual(self.st.wg, []);
	}
	assert.equal(wgState(self, wgReply([]), 1e12 + 5e3).wg, true, 'a tunnel without peers is a tunnel');
	assert.deepEqual(self.st.wg.map(t => [ t.name, t.port, t.peers.length ]), [ [ 'wg0', 51820, 0 ] ]);
	/* the interface restarted, a failed call: the tile stays, with nothing in it; no reshuffle for one poll */
	assert.equal(wgState(self, {}, 1e12 + 10e3).wg, true);
	assert.equal(wgState(self, null, 1e12 + 15e3).wg, true);
	assert.deepEqual(self.st.wg, []);
	/* a rebuild of the model (names resolved) keeps it, as it keeps the wired-only decision */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /this\.markWired\(m, null\);\n\t\tm\.wg = st\.wgSeen === true;/);
});

test('WireGuard: a peer\'s rates between two answers; the same answer again is no sample; a handshake\'s age by the poll\'s clock', () => {
	const self = Object.create(view);
	self.st = {};
	const T = 1700000000, k = 'wg0 ' + wgKey('A');
	const reply = (rx, tx) => wgReply([ wgPeer('A', 'phone', { latest_handshake: String(T - 40), transfer_rx: String(rx), transfer_tx: String(tx) }), wgPeer('B', 'tablet') ]);
	wgState(self, reply(1000, 2000), T * 1000);
	assert.deepEqual(Object.keys(self.st.wgRates || {}), [], 'one answer: no rate yet');
	assert.deepEqual(self.st.wg[0].peers.map(p => [ p.label, p.state, p.age ]), [ [ 'phone', 'recent', 40 ], [ 'tablet', 'never', null ] ]);
	const second = reply(1000 + 6250, 2000 + 625);
	wgState(self, second, T * 1000 + 5000);
	assert.deepEqual(self.st.wgRates[k], { rx: 10000, tx: 1000 }, 'bit/s over the 5 s between the answers');
	assert.deepEqual(self.st.wgRates['wg0 ' + wgKey('B')], { rx: 0, tx: 0 });
	/* Low-power router, a long answer: the polls in between get that answer again. No sample, the rates stand,
	   and the age goes on counting */
	for (let i = 1; i <= 5; i++) {
		wgState(self, second, T * 1000 + 5000, T * 1000 + 5000 + i * 5000);
		assert.deepEqual(self.st.wgRates[k], { rx: 10000, tx: 1000 }, 'poll ' + i);
		assert.equal(self.st.wg[0].peers[0].age, 45 + i * 5);
	}
	/* 30 s after the second answer: the average since then */
	wgState(self, reply(7250 + 3750, 2625), T * 1000 + 35000);
	assert.deepEqual(self.st.wgRates[k], { rx: 1000, tx: 0 });
	/* the session ran out meanwhile: the peer is away, by the same clock */
	wgState(self, reply(11000, 2625), T * 1000 + 40000, (T + 141) * 1000);
	assert.equal(self.st.wg[0].peers[0].state, 'stale');
	/* no answer: no tunnels shown, and no rate across the gap */
	wgState(self, null, T * 1000 + 45000);
	assert.deepEqual([ self.st.wg, self.st.wgPrev && Object.keys(self.st.wgPrev) ], [ [], [] ]);
	wgState(self, reply(99000, 99000), T * 1000 + 50000);
	assert.deepEqual(Object.keys(self.st.wgRates), [], 'the first answer after it is a first sample again');
});

/* PNode and withPatchDom come from ./dom-stub (above) */

const WG_T = 1700000000;
/* a tile over what one poll's answer holds (reply), as of WG_T + after seconds */
function wgTile(reply, after, self) {
	self = self || Object.assign(Object.create(dview), { st: {}, ui: { wgOpen: Object.create(null) }, el: { wg: new PNode('div') }, held: { wg: { h: 300, since: null }, sys: { h: 500, since: null } } });
	self.m = wgState(self, reply, (WG_T + (after || 0)) * 1000);
	self.paintWireguard();
	return self;
}
const wgRows = self => self.el.wg.find('vt-wg-peer').map(r => ({
	name: r.find('vt-wg-peer-name')[0].textContent, endpoint: r.find('vt-wg-ep')[0].textContent, rate: r.find('vt-wg-rate')[0].textContent,
	when: r.find('vt-wg-side')[0].children[1].textContent, dot: r.find('vt-status')[0].getAttribute('class'), away: r.classList.contains('vt-wg-away'), title: r.getAttribute('title')
}));
/* seven peers: three with a session, two whose last handshake is old, two without one (one of them unnamed) */
const WG_SEVEN = () => wgReply([
	wgPeer('A', 'never came', { endpoint: '(none)', allowed_ips: [] }),
	wgPeer('B', 'tablet', { latest_handshake: String(WG_T - 100), transfer_rx: '5000', transfer_tx: '9000' }),
	wgPeer('C', 'an hour ago', { latest_handshake: String(WG_T - 3600), endpoint: '203.0.113.9:51820' }),
	wgPeer('D', 'Laptop', { latest_handshake: String(WG_T - 5), endpoint: '[2001:db8::7]:51820', allowed_ips: [ '192.0.2.201/32', '2001:db8:2::201/128' ] }),
	wgPeer('E', 'days ago', { latest_handshake: String(WG_T - 3 * 86400 - 2 * 3600) }),
	wgPeer('F', undefined, { endpoint: '(none)', allowed_ips: [] }),
	wgPeer('G', 'phone', { latest_handshake: String(WG_T - 47) })
]);

test('WireGuard tile: nothing is painted without a tunnel; with one, the tunnel\'s name, port and peers', () => withPatchDom(() => {
	const none = wgTile(null);
	assert.equal(none.m.wg, false);
	assert.deepEqual(none.el.wg.childNodes, [], 'no tunnel: the tile is off (vantage.layout) and stays empty');
	assert.deepEqual(wgTile({}).el.wg.childNodes, []);

	const self = wgTile(WG_SEVEN());
	assert.equal(self.m.wg, true);
	const tuns = self.el.wg.find('vt-wg-tun');
	assert.equal(tuns.length, 1);
	assert.deepEqual(tuns[0].find('vt-wg-head')[0].children.map(n => n.textContent), [ 'wg0', 'UDP port 51820 · 7 peers' ]);
	/* those with a session first, by name; then the latest handshake first; five until the rest is opened */
	const rows = wgRows(self);
	assert.deepEqual(rows.map(r => r.name), [ 'Laptop', 'phone', 'tablet', 'an hour ago', 'days ago' ]);
	assert.deepEqual(rows.map(r => r.when), [ 'Handshake 5 s ago', 'Handshake 47 s ago', 'Handshake 1 min ago', 'Handshake 1 h ago', 'Handshake 3d 2h ago' ]);
	assert.deepEqual(rows.map(r => [ r.dot, r.away ]), [ [ 'vt-status vt-status-ok', false ], [ 'vt-status vt-status-ok', false ], [ 'vt-status vt-status-ok', false ],
		[ 'vt-status vt-status-off', true ], [ 'vt-status vt-status-off', true ] ], 'a dot for a session now, grey without: never a warning');
	assert.deepEqual(rows.map(r => r.endpoint), [ '[2001:db8::7]:51820', '198.51.100.20:40321', '198.51.100.20:40321', '203.0.113.9:51820', '198.51.100.20:40321' ]);
	assert.deepEqual(rows.map(r => r.rate), [ '—', '—', '—', '—', '—' ], 'no rate from one answer');
	assert.equal(rows[0].title, 'Laptop\nPublic key DDDDD…DDDDD=\n[2001:db8::7]:51820\nAllowed IPs: 192.0.2.201/32, 2001:db8:2::201/128');
	const more = self.el.wg.find('vt-wg-more');
	assert.deepEqual(more.map(b => [ b.tag, b.textContent, b.getAttribute('aria-expanded'), b.getAttribute('data-tunnel') ]), [ [ 'button', '+2 more', 'false', 'wg0' ] ]);

	/* the next answer, 5 s on: rates, ↓ what this device received from the peer and ↑ what it sent */
	const next = WG_SEVEN();
	Object.assign(next.wg0.peers[1], { transfer_rx: String(5000 + 6250), transfer_tx: String(9000 + 625000) });
	wgTile(next, 5, self);
	const tablet = wgRows(self)[2], rate = self.el.wg.find('vt-wg-rate')[2];
	assert.deepEqual([ tablet.name, tablet.rate, rate.getAttribute('title') ], [ 'tablet', '↓ 10.0 kbit/s  ↑ 1 Mbit/s', 'Received 10.0 kbit/s, sent 1 Mbit/s' ]);
	assert.equal(wgRows(self)[0].rate, 'idle');

	/* a public key is on the page only as the model shortened it */
	const html = self.el.wg.html();
	for (const c of 'ABCDEFGZ') assert.ok(!html.includes(c.repeat(8)), 'the key of ' + c);
	assert.ok(html.includes('DDDDD…DDDDD='));
}));

test('WireGuard tile: "+n more" opens a tunnel\'s other peers and "Show fewer" folds them; a poll keeps the choice', () => withPatchDom(() => {
	const two = () => Object.assign(WG_SEVEN(), { wg1: { listen_port: '51821', peers: Array.from('HIJKLMNO', (c, i) => wgPeer(c, 'site ' + i, { latest_handshake: String(WG_T - 10 * i - 1) })) } });
	const self = wgTile(two());
	assert.deepEqual(self.el.wg.find('vt-wg-tun').map(t => t.find('vt-wg-peer').length), [ 5, 5 ]);
	const [ b0, b1 ] = self.el.wg.find('vt-wg-more');
	assert.deepEqual([ b0.textContent, b1.textContent ], [ '+2 more', '+3 more' ]);
	/* the handler finds its tunnel on the button the click came from: a poll keeps the button (patch) */
	b0.on.click({ currentTarget: b0 });
	assert.deepEqual(self.el.wg.find('vt-wg-tun').map(t => t.find('vt-wg-peer').length), [ 7, 5 ], 'that tunnel only');
	assert.deepEqual(wgRows(self).slice(5, 7).map(r => [ r.name, r.endpoint, r.when, r.title ]), [
		[ 'FFFFF…FFFFF=', '—', 'No handshake yet', 'FFFFF…FFFFF=' ], [ 'never came', '—', 'No handshake yet', 'never came\nPublic key AAAAA…AAAAA=' ]
	], 'a peer without a description goes by its shortened key; one that never came has no endpoint');
	const open = self.el.wg.find('vt-wg-more')[0];
	assert.deepEqual([ open.textContent, open.getAttribute('aria-expanded') ], [ 'Show fewer', 'true' ]);
	assert.ok(open !== b0 && PNode.focused === open, 'the button was built anew, and the keyboard is on the new one');
	assert.deepEqual(Object.keys(self.held), [ 'sys' ], 'the tile shows its new height at once, the others keep their hold');
	/* polls go on: open stays open */
	wgTile(two(), 5, self);
	wgTile(two(), 10, self);
	assert.deepEqual(self.el.wg.find('vt-wg-tun').map(t => t.find('vt-wg-peer').length), [ 7, 5 ]);
	const again = self.el.wg.find('vt-wg-more')[0];
	assert.equal(again, open, 'a poll keeps the button it finds');
	again.on.click({ currentTarget: again });
	assert.deepEqual(self.el.wg.find('vt-wg-tun').map(t => t.find('vt-wg-peer').length), [ 5, 5 ]);
	assert.deepEqual(self.el.wg.find('vt-wg-more').map(b => [ b.textContent, b.getAttribute('aria-expanded') ]), [ [ '+2 more', 'false' ], [ '+3 more', 'false' ] ]);
	/* five or fewer: nothing to fold */
	const few = wgTile(wgReply(Array.from('ABCDE', c => wgPeer(c, 'p' + c))));
	assert.deepEqual([ few.el.wg.find('vt-wg-peer').length, few.el.wg.find('vt-wg-more').length ], [ 5, 0 ]);
}));

test('WireGuard tile: a tunnel gone or without peers says so in words; names and endpoints reach the page as text', () => withPatchDom(() => {
	const self = wgTile(wgReply([ wgPeer('A', '<img src=x onerror=alert(1)>', { latest_handshake: String(WG_T - 1), endpoint: 'javascript:alert(1)' }),
		wgPeer('B', 'x‮y', { endpoint: '<b>' }) ]));
	const rows = wgRows(self);
	assert.deepEqual(rows.map(r => [ r.name, r.endpoint ]), [ [ '<img src=x onerror=alert(1)>', '—' ], [ 'x�y', '—' ] ], 'what is no endpoint is none');
	const nodes = self.el.wg.all();
	assert.ok(nodes.every(n => n.innerHTML === undefined), 'no markup from data');
	assert.ok(nodes.every(n => !Object.keys(n.attrs).some(a => /^(on|href|src|style)/.test(a))), 'no handler, link or style from data');
	assert.deepEqual(nodes.filter(n => Object.keys(n.on).length).map(n => [ n.tag, Object.keys(n.on) ]), [], 'two peers: nothing to click');
	/* the interface went down (or the call failed): the tile stays for the session and says so */
	wgTile({}, 5, self);
	assert.deepEqual(self.el.wg.children.map(n => [ n.tag, n.getAttribute('class'), n.textContent ]), [ [ 'p', 'vt-empty-inline', 'No WireGuard tunnel is reported right now.' ] ]);
	wgTile(null, 10, self);
	assert.equal(self.el.wg.textContent, 'No WireGuard tunnel is reported right now.');
	/* and back; a tunnel nobody is configured on */
	wgTile(Object.assign(wgReply([]), { wg1: { listen_port: 'x', peers: [ wgPeer('C', 'only', { latest_handshake: String(WG_T - 2 * 86400) }) ] } }), 15, self);
	assert.deepEqual(self.el.wg.find('vt-wg-tun').map(t => [ t.find('vt-wg-head')[0].children.map(n => n.textContent), t.find('vt-wg-peer').length, t.find('vt-empty-inline').map(n => n.textContent) ]), [
		[ [ 'wg0', 'UDP port 51820 · 0 peers' ], 0, [ 'No peers configured.' ] ], [ [ 'wg1', '1 peer' ], 1, [] ]
	]);
	assert.equal(wgRows(self)[0].when, 'Handshake 2d 0h ago');
}));

test('WireGuard tile: built once like any tile, named for Customize, its link LuCI\'s own status page', () => withPatchDom(() => {
	const self = Object.assign(Object.create(dview), { el: {} });
	const tile = self.buildWireguard();
	assert.deepEqual([ tile.tag, tile.getAttribute('class'), tile.getAttribute('aria-label') ], [ 'section', 'vt-tile vt-wg-tile', 'WireGuard' ]);
	assert.equal(tile.find('vt-tile-title')[0].textContent, 'WireGuard');
	assert.deepEqual(tile.find('vt-link').map(a => [ a.getAttribute('href'), a.textContent ]), [ [ '/cgi-bin/luci/admin/status/wireguard', 'Status' ] ]);
	assert.equal(tile.children[1], self.el.wg);
	const src = dashboardSources();
	assert.match(src, /ssids: this\.buildSsids\(\), wg: this\.buildWireguard\(\)\n/);
	assert.match(src, /ssids: _\('Wireless networks', 'vantage'\), wg: _\('WireGuard'\)\n/);
	/* painted with the other tiles, after the device's own */
	assert.match(src, /this\.paintSsids\(\);\n\t\tthis\.paintWireguard\(\);\n/);
	/* the layout is told whether a tunnel was seen, and stores under the same keys as before
	   (the Ports tile's condition follows the tunnel's in both calls: its own test; the UPnP tile's, last: in upnp.test.js) */
	assert.match(src, /wired = !!this\.m\.wired, wg = !!this\.m\.wg, ports = !!this\.m\.portsTile, extra = this\.m\.extra, upnp = !!this\.m\.upnp;\n\t\tvar list = this\.drag \? this\.drag\.list : this\.layoutFor\(tier, wired, wg, ports, extra, upnp\);/);
	assert.match(src, /layout\.same\(list, layout\.defaults\(l\.tier, l\.wired, l\.wg, l\.ports, l\.extra, l\.upnp\)\)/);
}));

/* ------------------------------------------------------------ Ports tile */

const pmodel = load('vantage.model');
const P_MODES = [ '10baseT-H', '10baseT-F', '100baseT-H', '100baseT-F', '1000baseT-F' ];
const pEth = extra => Object.assign({ devtype: 'ethernet', up: true, carrier: true, speed: '1000F', 'link-supported': P_MODES }, extra);
const pDsa = extra => Object.assign({ devtype: 'dsa', up: true, carrier: true, speed: '1000F', conduit: 'eth0', 'link-supported': P_MODES }, extra);
/* a router: wan and four LAN ports of a switch (one unplugged, one at 100 Mbit/s half duplex), a host alone on lan1, three on lan3 */
const P_DEVS = () => ({
	eth0: pEth({ speed: '2500F' }), wan: pDsa({ speed: '2500F' }), lan1: pDsa(), lan2: pDsa({ carrier: false, speed: undefined }), lan3: pDsa(), lan4: pDsa({ speed: '100H' }),
	'br-lan': { devtype: 'bridge', 'link-supported': [], 'bridge-members': [ 'lan1', 'lan2', 'lan3', 'lan4' ] }
});
const P_HOSTS = [ { mac: '00:00:5e:00:53:11', port: 'lan1' }, { mac: '00:00:5e:00:53:12', port: 'lan3' }, { mac: '00:00:5e:00:53:13', port: 'lan3' }, { mac: '00:00:5e:00:53:14', port: 'lan3' } ];
const P_WAN = { iface: 'wan', port: 'wan', l3dev: 'wan', dev: 'wan', statsDev: 'wan' };

/* the tile over one poll's model: ports as model.ports gives them, the rates the poll counted (st.devRates) */
function portsTile(o, self) {
	o = o || {};
	self = self || Object.assign(Object.create(dview), { st: { devRates: Object.create(null) }, el: { ports: new PNode('div'), portsSum: new PNode('span') }, shown: [] });
	self.showWired = function(port) { this.shown.push(port); };
	/* a cell opens its port's details (drawerPort) */
	self.opened = self.opened || [];
	self.openDrawer = function(kind, id) { this.opened.push([ kind, id ]); };
	self.st.devRates = Object.assign(Object.create(null), o.rates || {});
	const lines = o.lines || [ P_WAN ];
	self.m = { uplinks: lines, ports: o.ports || pmodel.ports(o.devs || P_DEVS(), o.switches || {}, o.states || {}, [], o.hosts || P_HOSTS, lines) };
	self.notePorts(self.m);
	self.paintPorts();
	return self;
}
const portCells = self => self.el.ports.find('vt-port').map(c => ({
	tag: c.tag, cls: c.getAttribute('class'), name: c.find('vt-port-name')[0].textContent, dot: c.find('vt-status')[0].getAttribute('class'),
	mark: c.find('vt-pill').map(x => x.textContent), link: c.find('vt-port-link')[0].textContent, rates: c.find('vt-port-rates').map(r => r.children.map(x => x.textContent)),
	hosts: c.find('vt-port-hosts').map(x => x.textContent), notes: c.find('vt-port-note').map(x => x.textContent), title: c.getAttribute('title')
}));

test('Ports: no tile with one port; two seen once keep it for the session', () => {
	const self = Object.create(view);
	self.st = {};
	const note = ports => { const m = { ports }; self.notePorts(m); return m.portsTile; };
	const port = id => ({ id });
	assert.equal(note([]), false);
	assert.equal(note([ port('eth0') ]), false, 'an access point with one port: it is on the path already');
	assert.equal(self.st.portsSeen, undefined);
	assert.equal(note([ port('eth0'), port('eth1') ]), true);
	/* the device status failed for a poll (no devices), a USB adapter was pulled: the page is not rearranged */
	assert.equal(note([]), true);
	assert.equal(note([ port('eth0') ]), true);
	/* a poll's model and its rebuild (names resolved) both carry it, after the tunnel's */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /this\.noteTunnels\(m, raw\.wg, now\);\n\t\tthis\.notePorts\(m\);\n/);
	assert.match(src, /this\.markWired\(m, null\);\n\t\tm\.wg = st\.wgSeen === true;\n\t\tthis\.markOffline\(m, raw, null\);\n\t\tthis\.notePorts\(m\);\n/);
	/* the model the poll builds lists them: build() -> m.ports, from the replies the poll has anyway */
	const m = pmodel.build({ devs: P_DEVS(), ifaces: [] });
	assert.deepEqual(m.ports.map(p => p.id), [ 'lan1', 'lan2', 'lan3', 'lan4', 'wan' ]);
	assert.equal(note(m.ports), true);
	assert.equal(note(pmodel.build({ devs: { eth0: pEth() }, ifaces: [] }).ports), true, 'kept');
	self.st = {};
	assert.equal(note(pmodel.build({ devs: { eth0: pEth(), 'br-lan': { devtype: 'bridge', 'link-supported': [] }, 'phy0-ap0': { devtype: 'wlan' } }, ifaces: [] }).ports), false);
});

test('Ports: a named port (config port) shows its name, with its device in the tooltip', () => withPatchDom(() => {
	const self = Object.assign(Object.create(dview), { st: { devRates: Object.create(null) }, el: { ports: new PNode('div'), portsSum: new PNode('span') }, shown: [] });
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan3', name: 'Upstairs access point', icon: 'ap' } ]);
	const cells = portCells(portsTile({}, self));
	assert.deepEqual(cells.map(c => c.name), [ 'lan1', 'lan2', 'Upstairs access point', 'lan4', 'wan' ]);
	assert.equal(cells[2].title.split('\n')[0], 'Upstairs access point · lan3');
	assert.equal(cells[0].title.split('\n')[0], 'lan1');
}));

test('Ports: no request of its own: the tile is painted from the device status and the wired hosts the poll already has', () => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const body = /\n\tpaintPorts: function\(\) \{[\s\S]*?\n\t\},\n/.exec(src)[0] + /\n\tbuildPorts: function\(\) \{[\s\S]*?\n\t\},\n/.exec(src)[0] + /\n\tnotePorts: function\(m\) \{[\s\S]*?\n\t\},\n/.exec(src)[0];
	assert.doesNotMatch(body, /\bcall[A-Z]\w*\(|rpc\.|L\.resolveDefault|fetch\(/);
	/* the model lists the ports from what build() is handed for the path and the wired hosts */
	const mod = fs.readFileSync(path.join(RES, 'vantage/model.js'), 'utf8');
	assert.match(mod, /ports: this\.ports\(devs, raw\.switches, raw\.switchState, wlNames, wired, uplinks\),/);
	const fn = mod.slice(mod.indexOf('\tports: function(devs, switches, states, wirelessNames, hosts, lines) {'), mod.indexOf('/* ------------------------------------------------------------ model */'));
	assert.ok(fn.length > 500);
	assert.doesNotMatch(fn, /\brpc\b|\bL\.|XMLHttpRequest|fetch\(/);
});

test('Ports tile: nothing is painted without the tile; with it, a cell a port: name, link, traffic, hosts and the uplink\'s mark', () => withPatchDom(() => {
	const none = portsTile({ devs: { eth0: pEth() } });
	assert.equal(none.m.portsTile, false);
	assert.deepEqual([ none.el.ports.childNodes, none.el.portsSum.textContent ], [ [], '' ], 'one port: the tile is off (vantage.layout) and stays empty');

	const rates = { wan: { rx: 364e6, tx: 2.92e6 }, lan1: { rx: 2.75e6, tx: 18.3e6 }, lan2: { rx: 0, tx: 0 }, lan3: { rx: 791e3, tx: 4.9e6 }, lan4: { rx: 0, tx: 0 }, eth0: { rx: 9e9, tx: 9e9 } };
	const self = portsTile({ rates });
	assert.equal(self.m.portsTile, true);
	assert.equal(self.el.portsSum.textContent, '4 of 5 connected');
	const cells = portCells(self);
	assert.deepEqual(cells.map(c => c.name), [ 'lan1', 'lan2', 'lan3', 'lan4', 'wan' ], 'the conduit eth0 is no cell');
	/* the link: a dot in the status colours, grey without one (never a warning), and the negotiated speed; half duplex said */
	assert.deepEqual(cells.map(c => [ c.dot, c.link ]), [ [ 'vt-status vt-status-ok', '1 Gbit/s' ], [ 'vt-status vt-status-off', 'No link' ], [ 'vt-status vt-status-ok', '1 Gbit/s' ],
		[ 'vt-status vt-status-ok', '100 Mbit/s · half duplex' ], [ 'vt-status vt-status-ok', '2.5 Gbit/s' ] ]);
	assert.deepEqual(cells.map(c => c.cls), [ 'vt-port', 'vt-port vt-port-off', 'vt-port', 'vt-port', 'vt-port' ]);
	assert.ok(self.el.ports.find('vt-status').every(d => d.getAttribute('aria-hidden') === 'true' && d.textContent === ''), 'the dot is no text: the words beside it say it');
	/* traffic: ↓ to the devices on the port and ↑ from them (the port sends what they download), as the path's port nodes;
	   on the line's port ↓ is what comes from the internet. Two items, so a narrow cell wraps them. None without a link */
	assert.deepEqual(cells.map(c => c.rates), [ [ [ '↓ 18.3', '↑ 2.75 Mbit/s' ] ], [], [ [ '↓ 4.9 Mbit/s', '↑ 791 kbit/s' ] ], [ [ 'idle' ] ], [ [ '↓ 364', '↑ 2.92 Mbit/s' ] ] ]);
	/* the hosts learned on it, and the mark on the port the line leaves through */
	assert.deepEqual(cells.map(c => c.hosts), [ [ '1 device' ], [], [ '3 devices' ], [], [] ]);
	assert.deepEqual(cells.map(c => c.mark), [ [], [], [], [], [ 'Uplink' ] ]);
	assert.deepEqual(self.el.ports.find('vt-pill').map(p => p.getAttribute('class')), [ 'vt-pill vt-pill-accent' ]);
	/* nothing counted wrong since boot: no note in any cell */
	assert.deepEqual(cells.map(c => c.notes), [ [], [], [], [], [] ]);
	/* the tooltip: the same in sentences, with the duplex and the port's own counting of its traffic */
	assert.deepEqual(cells.map(c => c.title), [
		'lan1\n1 Gbit/s · full duplex\nReceived 2.75 Mbit/s, sent 18.3 Mbit/s',
		'lan2\nNo link',
		'lan3\n1 Gbit/s · full duplex\nReceived 791 kbit/s, sent 4.9 Mbit/s',
		'lan4\n100 Mbit/s · half duplex\nReceived 0 bit/s, sent 0 bit/s',
		'wan\n2.5 Gbit/s · full duplex\nUplink · wan\nReceived 364 Mbit/s, sent 2.92 Mbit/s'
	]);
	/* no check mark, no colour of its own: classes of the app's stylesheet only (a .vt-status dot is the ok colour by itself) */
	const css = fs.readFileSync(path.join(RES, 'vantage/app.css'), 'utf8');
	for (const n of self.el.ports.all().slice(1)) for (const c of (n.getAttribute('class') || '').split(' ').filter(Boolean)) assert.ok(c === 'vt-status-ok' || css.includes('.' + c), c);
	assert.ok(!self.el.ports.html().includes('✓') && self.el.ports.find('vt-ico').length === 0);
	const rules = css.split('\n').filter(l => /\.vt-port/.test(l)).join('\n') + css.slice(css.indexOf('.vt-app .vt-port {'), css.indexOf('.vt-app button.vt-port {'));
	assert.doesNotMatch(rules, /#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(/, 'tokens only');
	assert.doesNotMatch(rules, /vt-seg\b/);
}));

test('Ports tile: the first answer has no rates yet; a second line names each port\'s; counters only where they count something', () => withPatchDom(() => {
	/* one answer: nothing to say about traffic */
	assert.deepEqual(portCells(portsTile()).map(c => c.rates), [ [ [ '—' ] ], [], [ [ '—' ] ], [ [ '—' ] ], [ [ '—' ] ] ]);
	assert.ok(portCells(portsTile()).every(c => !/Received/.test(c.title)));
	/* a backup line on lan4 (a modem in bridge mode): each line's port says which line, and counts as a line does */
	const lines = [ P_WAN, { iface: 'wanb', port: 'lan4', l3dev: 'lan4', dev: 'lan4', statsDev: 'lan4' } ];
	const two = portCells(portsTile({ lines, rates: { lan4: { rx: 30e6, tx: 4e6 }, wan: { rx: 1e6, tx: 2e6 } } }));
	assert.deepEqual(two.map(c => c.mark), [ [], [], [], [ 'wanb' ], [ 'wan' ] ]);
	assert.deepEqual([ two[3].rates, two[4].rates ], [ [ [ '↓ 30.0', '↑ 4 Mbit/s' ] ], [ [ '↓ 1', '↑ 2 Mbit/s' ] ] ]);
	assert.match(two[3].title, /\nUplink · wanb\n/);
	/* errors, drops and collisions since boot: a line each, in the cell and in its tooltip in the same words */
	const devs = P_DEVS();
	devs.lan1.statistics = { rx_errors: 12, tx_errors: 0, rx_dropped: 0, tx_dropped: 0, collisions: 0 };
	devs.lan3.statistics = { rx_errors: 0, tx_errors: 3, rx_dropped: 20224239, tx_dropped: 4, collisions: 0 };
	devs.lan4.statistics = { rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0, collisions: 7 };
	devs.wan.statistics = { rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0, collisions: 0, rx_bytes: 1e12 };
	const cells = portCells(portsTile({ devs }));
	assert.deepEqual(cells.map(c => c.notes), [ [ 'Errors: 12 in · 0 out' ], [], [ 'Errors: 0 in · 3 out', 'Dropped: 20 224 239 in · 4 out' ], [ 'Collisions: 7' ], [] ]);
	for (const c of cells) for (const n of c.notes) assert.ok(c.title.split('\n').includes(n), n + ': in the tooltip too');
	assert.equal(cells[2].title, 'lan3\n1 Gbit/s · full duplex\nErrors: 0 in · 3 out\nDropped: 20 224 239 in · 4 out');
	assert.ok(!/Errors|Dropped|Collisions/.test(cells[4].title + cells[1].title), 'and nowhere where they are zero');
}));

test('Ports tile: every port\'s cell opens its details, with hosts or without; a poll keeps the cell', () => withPatchDom(() => {
	const self = portsTile();
	const cells = portCells(self);
	assert.deepEqual(cells.map(c => [ c.name, c.tag ]), [ [ 'lan1', 'button' ], [ 'lan2', 'button' ], [ 'lan3', 'button' ], [ 'lan4', 'button' ], [ 'wan', 'button' ] ]);
	const all = self.el.ports.find('vt-port'), btn = all[2];
	assert.equal(btn.getAttribute('type'), 'button');
	btn.on.click();
	all[1].on.click();
	assert.deepEqual(self.opened, [ [ 'port', 'lan3' ], [ 'port', 'lan2' ] ], 'the port\'s drawer, by its id: one without a link or a host too');
	assert.deepEqual(self.shown, [], 'not the wired list: the drawer has it one step on');
	/* the next polls: every cell is the element it was, though its numbers and its tooltip moved: a cell under the
	   keyboard keeps the focus, one under the pointer its tooltip */
	const devs = P_DEVS();
	devs.lan3.statistics = { rx_dropped: 5 };
	portsTile({ devs, rates: { lan3: { rx: 1e3, tx: 2e3 } } }, self);
	devs.lan3.statistics = { rx_dropped: 9 };
	portsTile({ devs, rates: { lan3: { rx: 5e3, tx: 9e3 } } }, self);
	assert.deepEqual(self.el.ports.find('vt-port'), all);
	assert.equal(btn.find('vt-port-rates')[0].textContent, '↓ 9↑ 5 kbit/s');
	assert.equal(btn.getAttribute('title'), 'lan3\n1 Gbit/s · full duplex\nReceived 5 kbit/s, sent 9 kbit/s\nDropped: 9 in · 0 out');
	assert.deepEqual(btn.find('vt-port-note').map(n => n.textContent), [ 'Dropped: 9 in · 0 out' ]);
	/* #168: its label and its counts are two items, so a narrow cell breaks between them and not before the last word */
	assert.deepEqual(btn.find('vt-port-note')[0].children.map(n => n.textContent), [ 'Dropped: ', '9 in · 0 out' ]);
	/* a link going down is written to the same cell */
	devs.lan3.carrier = false;
	portsTile({ devs }, self);
	assert.deepEqual([ self.el.ports.find('vt-port')[2], btn.getAttribute('class'), btn.find('vt-port-link')[0].textContent, btn.find('vt-port-rates').length ], [ btn, 'vt-port vt-port-off', 'No link', 0 ]);
	/* its hosts left, others came on another port: the same ports, so the same cells */
	portsTile({ hosts: [ { mac: '00:00:5e:00:53:15', port: 'lan4' } ] }, self);
	assert.deepEqual(self.el.ports.find('vt-port'), all);
	/* another set of ports: the cells are built anew */
	const fewer = P_DEVS();
	delete fewer.lan4;
	portsTile({ devs: fewer }, self);
	assert.deepEqual(portCells(self).map(c => c.name), [ 'lan1', 'lan2', 'lan3', 'wan' ]);
	assert.ok(!self.el.ports.find('vt-port').includes(btn));
	/* the uplink's port lists what is heard on it too (an access point's whole network is behind its one port) */
	const up = portsTile({ hosts: [ { mac: '00:00:5e:00:53:01', port: 'wan' } ] });
	assert.deepEqual(portCells(up).filter(c => c.hosts.length).map(c => [ c.name, c.hosts, c.mark ]), [ [ 'wan', [ '1 device' ], [ 'Uplink' ] ] ]);
}));

test('Ports tile: a swconfig switch\'s ports: a link and no counters; unknown until the switch has answered', () => withPatchDom(() => {
	const lan = n => ({ num: n, role: 'lan', index: n });
	const switches = { 'eth0.1': { name: 'switch0', vlan: 1, ports: [ lan(1), lan(2), lan(3) ] }, 'eth0.2': { name: 'switch0', vlan: 2, ports: [ { num: 5, role: 'wan', index: null } ] } };
	const devs = { eth0: pEth(), eth1: pEth({ speed: '2500F' }), 'eth0.1': { devtype: 'vlan', up: true, carrier: true, 'link-supported': P_MODES }, 'eth0.2': { devtype: 'vlan', up: true, carrier: true, 'link-supported': P_MODES } };
	const hosts = [ { mac: '00:00:5e:00:53:21', port: 'eth0.1' }, { mac: '00:00:5e:00:53:22', port: 'eth0.1' } ];
	const lines = [ { iface: 'wan', port: 'eth0.2', l3dev: 'eth0.2', dev: 'eth0.2', statsDev: 'eth0.2' } ];
	const rates = { eth1: { rx: 8e3, tx: 16e3 }, 'eth0.1': { rx: 1e6, tx: 2e6 }, 'eth0.2': { rx: 3e6, tx: 4e6 }, eth0: { rx: 5e6, tx: 6e6 } };
	/* not asked yet */
	const quiet = portsTile({ devs, switches, hosts, lines, rates });
	assert.equal(quiet.el.portsSum.textContent, '', 'no count while some links are not known');
	assert.deepEqual(portCells(quiet).map(c => [ c.name, c.tag, c.dot, c.link, c.rates, c.hosts, c.mark ]), [
		[ 'eth1', 'button', 'vt-status vt-status-ok', '2.5 Gbit/s', [ [ '↓ 16.0', '↑ 8 kbit/s' ] ], [], [] ],
		[ 'LAN 1', 'button', 'vt-status vt-status-off', '—', [], [], [] ], [ 'LAN 2', 'button', 'vt-status vt-status-off', '—', [], [], [] ], [ 'LAN 3', 'button', 'vt-status vt-status-off', '—', [], [], [] ],
		[ 'Port 5', 'button', 'vt-status vt-status-off', '—', [], [], [ 'Uplink' ] ]
	]);
	assert.equal(portCells(quiet)[1].title, 'LAN 1 · Port 1 of switch0');
	/* answered: one LAN port has a link, so the VLAN's hosts are behind it */
	const st = (n, link, speed, duplex) => ({ port: n, link, speed, duplex });
	const self = portsTile({ devs, switches, hosts, lines, rates, states: { switch0: [ st(0, true, 1000, true), st(1, false, 0, false), st(2, true, 100, false), st(3, false, 0, false), st(5, true, 1000, true) ] } }, quiet);
	assert.equal(self.el.portsSum.textContent, '3 of 5 connected');
	const cells = portCells(self);
	assert.deepEqual(cells.slice(1).map(c => [ c.name, c.tag, c.link, c.rates, c.hosts ]), [
		[ 'LAN 1', 'button', 'No link', [], [] ], [ 'LAN 2', 'button', '100 Mbit/s · half duplex', [], [ '2 devices' ] ], [ 'LAN 3', 'button', 'No link', [], [] ],
		[ 'Port 5', 'button', '1 Gbit/s', [], [] ]
	], 'no traffic of a switch port: the VLAN device\'s is every port\'s together');
	assert.equal(cells[2].title, 'LAN 2 · Port 2 of switch0\n100 Mbit/s · half duplex');
	assert.equal(cells[4].title, 'Port 5 · Port 5 of switch0\n1 Gbit/s · full duplex\nUplink · wan');
	/* its details by the switch port's own id; they list the VLAN device's hosts (drawerPort) */
	self.el.ports.find('vt-port')[2].on.click();
	assert.deepEqual(self.opened, [ [ 'port', 'switch0 2' ] ]);
}));

test('Ports tile: no ports in a poll says so in words; names reach the page as text', () => withPatchDom(() => {
	const self = portsTile();
	/* the device status failed: the tile stays for the session and says so */
	portsTile({ devs: {} }, self);
	assert.equal(self.m.portsTile, true);
	assert.deepEqual(self.el.ports.children.map(n => [ n.tag, n.getAttribute('class'), n.textContent ]), [ [ 'p', 'vt-empty-inline', 'No Ethernet ports are reported right now.' ] ]);
	assert.equal(self.el.portsSum.textContent, '');
	/* and back */
	portsTile({}, self);
	assert.equal(self.el.ports.find('vt-port').length, 5);
	/* names from the device and of a line: text, never markup, a handler, a link or a style */
	const hostile = '<img src=x onerror=alert(1)>';
	const odd = portsTile({ devs: { [hostile]: pEth(), 'javascript:alert(1)': pDsa(), 'x‮y': pDsa() }, hosts: [ { mac: '00:00:5e:00:53:31', port: hostile } ],
		lines: [ { iface: hostile, port: hostile, l3dev: hostile, dev: hostile, statsDev: hostile }, { iface: 'b', port: 'x‮y', l3dev: 'x‮y', dev: 'x‮y', statsDev: 'x‮y' } ] });
	assert.deepEqual(portCells(odd).map(c => [ c.name, c.mark ]), [ [ hostile, [ hostile ] ], [ 'javascript:alert(1)', [] ], [ 'x�y', [ 'b' ] ] ]);
	const nodes = odd.el.ports.all();
	assert.ok(nodes.every(n => n.innerHTML === undefined), 'no markup from data');
	assert.ok(nodes.every(n => !Object.keys(n.attrs).some(a => /^(on|href|src|style)/.test(a))), 'no handler, link or style from data');
	assert.deepEqual(nodes.filter(n => Object.keys(n.on).length).map(n => [ n.tag, Object.keys(n.on) ]), [ [ 'button', [ 'click' ] ], [ 'button', [ 'click' ] ], [ 'button', [ 'click' ] ] ]);
	nodes.filter(n => n.tag === 'button')[0].on.click();
	assert.deepEqual(odd.opened, [ [ 'port', hostile ] ], 'the port\'s name goes to its drawer as a value, nowhere else');
}));

/* a port's drawer over portsTile's model, as paintDrawer takes it: its title, its body, the details' rows by their label */
function portDrawer(self, id) {
	const c = self.drawerPort(id), title = new PNode('div'), body = new PNode('div');
	for (const x of [].concat(c.title)) if (x instanceof FNode) title.appendChild(x);
	for (const x of [].concat(c.body)) if (x instanceof FNode) body.appendChild(x);
	return { name: title.find('vt-drawer-name')[0].textContent, sub: (title.find('vt-drawer-sub')[0] || {}).textContent, body,
		kv: Object.fromEntries(body.find('vt-kv').map(k => [ k.children[0].textContent, k.children[1].textContent ])),
		hosts: body.find('vt-dlist-row'), actions: body.find('vt-dactions')[0].children.filter(n => n.tag === 'button') };
}

test('a port\'s drawer (#196): what its cell says and the hosts on it; its name to set by a login that may name things, none for a switch chip\'s port', () => withPatchDom(() => {
	const devs = P_DEVS();
	devs.lan3.statistics = { tx_errors: 3 };
	const hosts = P_HOSTS.map((h, i) => Object.assign({ name: 'host' + i }, h)).concat([ { mac: '00:00:5e:00:53:19', name: 'far', port: 'lan3', ap: { id: 'x' } } ]);
	const self = portsTile({ devs, hosts, rates: { lan3: { rx: 1e3, tx: 2e3 }, wan: { rx: 5e6, tx: 9e3 } } });
	Object.assign(self, { canWrite: true, renamed: [], closed: 0, startPortRename(dev) { this.renamed.push(dev); }, closeDrawer() { this.closed++; } });
	self.m.wiredHosts = hosts;
	const d = portDrawer(self, 'lan3');
	assert.deepEqual([ d.name, d.sub ], [ 'lan3', 'Port' ]);
	assert.deepEqual(d.kv, { Link: '1 Gbit/s · full duplex', Traffic: '↓ 2 kbit/s · ↑ 1 kbit/s' }, 'as the cell counts: ↓ to the devices on the port');
	assert.deepEqual(d.body.find('vt-dline').map(n => n.textContent), [ 'Errors: 0 in · 3 out' ]);
	assert.deepEqual(d.hosts.map(n => n.textContent), [ 'host1', 'host2', 'host3' ], 'the hosts learned on it here, not a paired access point\'s');
	d.hosts[1].on.click();
	assert.deepEqual(self.opened, [ [ 'client', '00:00:5e:00:53:13' ] ]);
	/* its name: one control, which hands the port's device to the form; the slot the form fills */
	assert.deepEqual(d.actions.map(b => b.textContent), [ 'Name this port' ]);
	d.actions[0].on.click();
	assert.deepEqual(self.renamed, [ 'lan3' ]);
	assert.equal(self.el.renameSlot, d.body.find('vt-rename-slot')[0]);
	/* and the wired list on its hosts, where a click on the cell led before */
	const show = d.body.find('vt-dactions')[1].children[0];
	assert.equal(show.textContent, 'Show the devices on lan3');
	show.on.click();
	assert.deepEqual([ self.closed, self.shown ], [ 1, [ 'lan3' ] ]);
	/* named: the name leads, the device under it, its icon in the title */
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan3', name: 'Upstairs access point', icon: 'ap' } ]);
	const named = portDrawer(self, 'lan3');
	assert.deepEqual([ named.name, named.sub, named.actions.map(b => b.textContent) ], [ 'Upstairs access point', 'lan3', [ 'Rename' ] ]);
	/* a port without a link or a host; the line's port: ↓ from the internet, and whose line */
	assert.deepEqual([ portDrawer(self, 'lan2').kv, portDrawer(self, 'lan2').body.find('vt-empty-inline').map(n => n.textContent) ], [ { Link: 'No link', Traffic: '—' }, [ 'No devices heard on this port' ] ]);
	assert.deepEqual(portDrawer(self, 'wan').kv, { Link: '2.5 Gbit/s · full duplex', Traffic: '↓ 5 Mbit/s · ↑ 9 kbit/s', Uplink: 'wan' });
	/* a login that may not name things: no control, the name still shown */
	self.canWrite = false;
	assert.deepEqual([ portDrawer(self, 'lan3').name, portDrawer(self, 'lan3').actions ], [ 'Upstairs access point', [] ]);
	self.canWrite = true;
	/* a port that is gone, or was never one: said of that port (the others are still listed), with no control */
	const gone = self.drawerPort('lan9');
	assert.deepEqual(gone.body.map(n => n.textContent), [ 'This port is not reported right now.' ]);

	/* a swconfig switch: a chip's port lists its VLAN device's hosts and has no name; the VLAN's device has, by itself */
	const lan = n => ({ num: n, role: 'lan', index: n });
	const st = (n, link, speed, duplex) => ({ port: n, link, speed, duplex });
	const sw = portsTile({ devs: { eth0: pEth(), 'eth0.1': { devtype: 'vlan', up: true, carrier: true, 'link-supported': P_MODES } }, switches: { 'eth0.1': { name: 'switch0', vlan: 1, ports: [ lan(1), lan(2) ] } },
		hosts: [ { mac: '00:00:5e:00:53:21', port: 'eth0.1' } ], lines: [], rates: { 'eth0.1': { rx: 1e6, tx: 2e6 } }, states: { switch0: [ st(1, false, 0, false), st(2, true, 100, false) ] } });
	sw.canWrite = true;
	sw.m.wiredHosts = [ { mac: '00:00:5e:00:53:21', name: 'nas', port: 'eth0.1' } ];
	const chip = portDrawer(sw, 'switch0 2');
	assert.deepEqual([ chip.name, chip.sub, chip.kv, chip.hosts.map(n => n.textContent), chip.actions ], [ 'LAN 2', 'Port 2 of switch0', { Link: '100 Mbit/s · half duplex' }, [ 'nas' ], [] ]);
	assert.deepEqual([ portDrawer(sw, 'switch0 1').hosts, portDrawer(sw, 'switch0 1').body.textContent.includes('No devices heard') ], [ [], false ], 'hosts that cannot be told apart by port: none said');
	const vlan = portDrawer(sw, 'eth0.1');
	assert.deepEqual([ vlan.name, vlan.sub, vlan.kv, vlan.hosts.map(n => n.textContent), vlan.actions.map(b => b.textContent) ], [ 'eth0.1', 'Port', { Traffic: '↓ 2 Mbit/s · ↑ 1 Mbit/s' }, [ 'nas' ], [ 'Name this port' ] ]);
	/* a deep link: a port of the tile or a device a host is on, nothing else */
	assert.deepEqual([ 'switch0 2', 'eth0.1', 'eth0', 'eth0.2', '<b>' ].map(id => sw.portKnown(id)), [ true, true, false, false, false ], 'not the switch\'s CPU side, which is no port and has no host');
	/* the line's VLAN device, opened from its gateway's details: no port of the tile, and the line's all the same: ↓ from the internet, and whose line */
	sw.m.uplinks = [ { iface: 'wan', dev: 'eth0.2', statsDev: 'eth0.2' } ];
	sw.m.wiredHosts.push({ mac: '00:00:5e:00:53:22', name: 'gateway', port: 'eth0.2' });
	sw.st.devRates['eth0.2'] = { rx: 9e6, tx: 1e6 };
	assert.deepEqual([ sw.portKnown('eth0.2'), portDrawer(sw, 'eth0.2').kv ], [ true, { Traffic: '↓ 9 Mbit/s · ↑ 1 Mbit/s', Uplink: 'wan' } ]);
	assert.deepEqual(portDrawer(sw, 'eth0.1').kv, { Traffic: '↓ 2 Mbit/s · ↑ 1 Mbit/s' }, 'the LAN side as before');
	/* names and devices reach the drawer as text */
	const hostile = '<img src=x onerror=alert(1)>';
	const odd = portsTile({ devs: { [hostile]: pEth(), lan1: pDsa() }, hosts: [ { mac: '00:00:5e:00:53:31', port: hostile } ] });
	odd.m.wiredHosts = [ { mac: '00:00:5e:00:53:31', name: hostile, port: hostile } ];
	const o = portDrawer(odd, hostile);
	assert.deepEqual([ o.name, o.hosts.map(n => n.textContent) ], [ hostile, [ hostile ] ]);
	assert.ok(o.body.all().every(n => n.innerHTML === undefined), 'no markup from data');
	assert.deepEqual(o.actions, [], 'no name for what is no device\'s name');
}));

test('a port\'s drawer: a swconfig trunk port lists the hosts of every VLAN device it is the one port of, each with its way to the wired list', () => withPatchDom(() => {
	const lan = n => ({ num: n, role: 'lan', index: n });
	const vlan = { devtype: 'vlan', up: true, carrier: true, 'link-supported': P_MODES };
	const hosts = [ { mac: '00:00:5e:00:53:41', name: 'printer', port: 'eth0.10' }, { mac: '00:00:5e:00:53:42', name: 'camera', port: 'eth0.20' } ];
	const sw = portsTile({ devs: { eth0: pEth(), eth1: pEth(), 'eth0.10': vlan, 'eth0.20': vlan, 'eth0.30': vlan }, lines: [], hosts,
		switches: { 'eth0.10': { name: 'switch0', vlan: 10, ports: [ lan(3) ] }, 'eth0.20': { name: 'switch0', vlan: 20, ports: [ lan(3) ] }, 'eth0.30': { name: 'switch0', vlan: 30, ports: [ lan(3) ] } } });
	Object.assign(sw, { closed: 0, closeDrawer() { this.closed++; } });
	sw.m.wiredHosts = hosts;
	assert.deepEqual(portCells(sw).map(c => [ c.name, c.hosts ]), [ [ 'eth1', [] ], [ 'LAN 3', [ '2 devices' ] ] ], 'the cell counts both');
	const d = portDrawer(sw, 'switch0 3');
	assert.deepEqual(d.hosts.map(n => n.textContent), [ 'printer', 'camera' ], 'the host on the second VLAN device too');
	assert.ok(!d.body.textContent.includes('No devices heard'));
	/* the wired list filters by one device: a control for each device with hosts, none for the VLAN without */
	const show = d.body.find('vt-dactions')[1].children.filter(n => n.tag === 'button');
	assert.deepEqual(show.map(b => b.textContent), [ 'Show the devices on eth0.10', 'Show the devices on eth0.20' ]);
	show[1].on.click();
	assert.deepEqual([ sw.closed, sw.shown ], [ 1, [ 'eth0.20' ] ]);
	/* each VLAN device's own details are its own hosts, as before */
	assert.deepEqual(portDrawer(sw, 'eth0.20').hosts.map(n => n.textContent), [ 'camera' ]);
}));

test('a port\'s drawer: a crowded forwarding table is said, not "No devices heard"; with the Clients tile hidden the rest of the hosts open in the drawer', () => withPatchDom(() => {
	const empty = d => d.body.find('vt-empty-inline').map(n => n.textContent);
	const CROWDED = [ 'Too many devices to list', 'The bridges have learned so many addresses that listing them here would strain this device.' ];
	/* luci.vantage wired dumped nothing (crowded: true): what is on a bridge's port is not known */
	const crowded = portsTile({ hosts: [] });
	crowded.m.wiredHosts = [];
	crowded.lastRaw = { fdbCrowded: true };
	assert.deepEqual(empty(portDrawer(crowded, 'lan2')), CROWDED, 'the Clients list\'s own words');
	/* a network's own port (no bridge) has its hosts from the neighbour table: what is said of it stays true */
	crowded.m.routedDevs = [ 'lan2' ];
	assert.deepEqual(empty(portDrawer(crowded, 'lan2')), [ 'No devices heard on this port' ]);
	assert.deepEqual(empty(portDrawer(crowded, 'lan1')), CROWDED);
	crowded.lastRaw = { fdbCrowded: false };
	assert.deepEqual(empty(portDrawer(crowded, 'lan1')), [ 'No devices heard on this port' ]);

	/* thirteen hosts on lan3: twelve listed, and the way to the rest */
	const hosts = Array.from({ length: 13 }, (x, i) => ({ mac: '00:00:5e:00:53:' + (0x40 + i).toString(16), name: 'host' + (i + 1), port: 'lan3' }));
	const self = portsTile({ hosts });
	const rows = [];
	Object.assign(self, { ui: { drawer: { kind: 'port', id: 'lan3' } }, closed: 0, painted: 0, closeDrawer() { this.closed++; }, paintDrawer() { this.painted++; } });
	self.m.wiredHosts = hosts;
	/* the Clients tile is laid out: its wired list has them all */
	self.el.clients = { getClientRects: () => [ {} ] };
	self.el.drawerBody = { querySelectorAll: () => rows };
	let d = portDrawer(self, 'lan3');
	let acts = d.body.find('vt-dactions')[1].children;
	assert.deepEqual([ d.hosts.length, acts.map(n => [ n.tag, n.textContent ]) ], [ 12, [ [ 'button', 'Show the devices on lan3' ], [ 'span', '+1 more' ] ] ]);
	acts[0].on.click();
	assert.deepEqual([ self.closed, self.shown, self.painted ], [ 1, [ 'lan3' ], 0 ]);
	/* the layout hides the Clients tile: no control leads to it; "+1 more" is one, and opens the rest here */
	self.el.clients = { getClientRects: () => [] };
	d = portDrawer(self, 'lan3');
	acts = d.body.find('vt-dactions')[1].children;
	assert.deepEqual([ d.hosts.length, acts.map(n => [ n.tag, n.getAttribute('type'), n.textContent ]) ], [ 12, [ [ 'button', 'button', '+1 more' ] ] ]);
	const focused = [];
	for (let i = 0; i < 13; i++) rows.push({ focus() { focused.push(i); } });
	acts[0].on.click();
	assert.deepEqual([ self.closed, self.shown, self.painted, self.ui.drawer ], [ 1, [ 'lan3' ], 1, { kind: 'port', id: 'lan3', all: true } ], 'the drawer stays open and is painted again; nothing is asked of the hidden list');
	assert.deepEqual(focused, [ 12 ], 'the keyboard goes on to the first host that was not listed');
	d = portDrawer(self, 'lan3');
	assert.deepEqual([ d.hosts.map(n => n.textContent).slice(11), d.body.find('vt-dactions').length ], [ [ 'host12', 'host13' ], 1 ], 'all thirteen, and nothing more to open');
	/* a poll's repaint keeps them open; another port's details, or this one's opened again, start at twelve */
	assert.equal(portDrawer(self, 'lan3').hosts.length, 13);
	self.ui.drawer = { kind: 'port', id: 'lan3' };
	assert.equal(portDrawer(self, 'lan3').hosts.length, 12);
	/* twelve or fewer with the tile hidden: all are listed, and there is no control to nowhere */
	self.m.wiredHosts = hosts.slice(0, 12);
	d = portDrawer(self, 'lan3');
	assert.deepEqual([ d.hosts.length, d.body.find('vt-dactions').length ], [ 12, 1 ]);
}));

test('a port\'s name (#196): the form a device\'s name has, with an access point among its icons; saved by set_port, the names read again after every outcome', async () => {
	const calls = [];
	const self = Object.create(view);
	let reloads = 0;
	self.loadAliases = () => { reloads++; return Promise.resolve({}); };
	const outcomes = [
		[ () => Promise.resolve({ ok: true, op: 'add', device: 'lan3' }), true ],
		[ () => Promise.resolve({ ok: false, error: 'too-many' }), 'This device already stores 64 names; remove some first.' ],
		[ () => Promise.resolve({ ok: false, error: 'failed' }), 'The device could not write /etc/config/vantage.' ],
		[ () => Promise.resolve({ ok: false, error: 'invalid-device' }), false ],
		[ () => Promise.reject(new Error('RPCError')), false ]
	];
	for (const [ reply, want ] of outcomes) {
		REPLIES['luci.vantage set_port'] = (...a) => { calls.push(a); return reply(); };
		const before = reloads;
		assert.deepEqual(await self.savePort('lan3', '  Upstairs   access point ', 'ap'), want);
		assert.equal(reloads, before + 1, 'the names read again');
	}
	assert.deepEqual(calls[0], [ 'lan3', 'Upstairs access point', 'ap' ], 'the name as it will be stored');
	/* a station's icon, an unknown one and a removed name: the last two sent as empty strings */
	REPLIES['luci.vantage set_port'] = (...a) => { calls.push(a); return Promise.resolve({ ok: true }); };
	await self.savePort('lan3', 'Printer', 'printer');
	await self.savePort('lan3', 'Printer', 'rocket');
	await self.savePort('lan3', '', 'ap');
	assert.deepEqual(calls.slice(-3), [ [ 'lan3', 'Printer', 'printer' ], [ 'lan3', 'Printer', '' ], [ 'lan3', '', '' ] ]);
	/* refused before any call: what is no device's name, a name that would not be stored */
	const n = calls.length;
	assert.equal(await self.savePort('switch0 2', 'x', null), false);
	assert.equal(await self.savePort('x'.repeat(16), 'x', null), false);
	assert.equal(typeof await self.savePort('lan3', 'a‮b', null), 'string');
	assert.equal(calls.length, n);
	delete REPLIES['luci.vantage set_port'];

	/* the form: startPortRename fills the drawer's slot with the stored name and icon, and saves through savePort */
	const saved = { E: global.E, document: global.document, window: global.window };
	withFakeDom(() => { Object.assign(saved, { fake: { E: global.E, document: global.document, window: global.window } }); });
	Object.assign(global, saved.fake);
	try {
		const f = Object.create(dview);
		f.ui = { drawer: { kind: 'port', id: 'lan3' }, editing: null };
		f.el = {};
		f.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan3', name: 'Upstairs access point', icon: 'ap' } ]);
		const saves = [];
		let rerenders = 0;
		f.savePort = (dev, name, ic) => { saves.push([ dev, name, ic ]); return Promise.resolve(true); };
		f.rerender = () => { rerenders++; };
		f.paintDrawer = () => {};
		const slot = f.el.renameSlot = new FNode('div');
		f.startPortRename('lan3');
		assert.deepEqual(f.ui.editing, { port: 'lan3' });
		const input = slot.find('vt-rename-input')[0], picks = slot.find('vt-icon-pick');
		assert.deepEqual([ input.value, input.getAttribute('aria-label'), input.getAttribute('placeholder') ], [ 'Upstairs access point', 'Port name', 'e.g. Upstairs access point' ]);
		assert.deepEqual(picks.map(b => b.getAttribute('data-icon')), load('vantage.names').PORT_ICONS);
		assert.deepEqual(picks.map(b => b.getAttribute('aria-label')), [
			'ap', 'phone', 'laptop', 'tablet', 'desktop', 'tv', 'speaker', 'printer', 'camera', 'console', 'watch', 'iot', 'router', 'device',
			'NAS', 'Robot vacuum', 'Humidifier', '3D printer', 'Media server', 'Home Assistant', 'Refrigerator', 'Oven',
			'Network switch', 'Rack server', 'Single-board computer', 'Satellite dish', 'Security camera', 'Video doorbell', 'Smart plug', 'Thermostat', 'Air conditioner', 'Washing machine', 'Solar panel', 'Car', 'Headphones', 'E-reader'
		]);
		assert.ok(picks.every(b => b.getAttribute('title') === b.getAttribute('aria-label')));
		assert.deepEqual(picks.filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.getAttribute('aria-label')), [ 'ap' ], 'the stored icon is the pressed one');
		assert.ok(slot.find('vt-btn-ghost').some(b => b.textContent === 'Remove name'), 'a stored name can be removed');
		picks.find(b => b.getAttribute('aria-label') === '3D printer').on.click();
		assert.deepEqual(picks.filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.getAttribute('data-icon')), [ 'printer3d' ]);
		const caption = slot.find('vt-icon-name')[0];
		assert.equal(caption.textContent, '3D printer');
		const pick = picks.find(b => b.getAttribute('data-icon') === 'plug');
		pick.on.focus();
		assert.equal(caption.textContent, 'Smart plug');
		pick.on.blur();
		assert.equal(caption.textContent, '3D printer');
		pick.on.click();
		assert.equal(caption.textContent, 'Smart plug');
		pick.on.click();
		assert.equal(caption.textContent, 'Automatic');
		picks.find(b => b.getAttribute('aria-label') === 'router').on.click();
		input.value = 'Desk switch';
		input.on.keydown({ key: 'Enter', preventDefault() {} });
		await new Promise(r => setTimeout(r, 0));
		assert.deepEqual([ saves, f.ui.editing, rerenders ], [ [ [ 'lan3', 'Desk switch', 'router' ] ], null, 1 ]);
		/* a port without a name: an empty form, nothing to remove */
		const bare = f.el.renameSlot = new FNode('div');
		f.startPortRename('lan4');
		assert.deepEqual([ bare.find('vt-rename-input')[0].value, bare.find('vt-btn-ghost').length, bare.find('vt-icon-pick').filter(b => b.getAttribute('aria-pressed') === 'true').length ], [ '', 0, 0 ]);
	} finally { Object.assign(global, { E: saved.E, document: saved.document, window: saved.window }); }
	/* one way to save a port's name */
	const src = dashboardSources();
	assert.equal([ ...src.matchAll(/callSetPort\(/g) ].length, 1);
	assert.equal([ ...src.matchAll(/\.savePort\(/g) ].length, 2, 'the form saves, and the removal of a name whose port is not here');
	assert.match(src, /\n\tdropPortName: function\(dev\) \{[\s\S]*?\n\t\tthis\.savePort\(dev, '', null\)\.then\(/, 'an empty name, nothing else');
});

test('a name kept for a port that is not reported any more: the Ports tile leads to that port\'s details, which say so of that port and remove the name', async () => {
	const NAMES = () => [ { '.type': 'port', device: 'lan3', name: 'Upstairs access point', icon: 'ap' },
		{ '.type': 'port', device: 'eth5', name: 'Workshop' }, { '.type': 'port', device: 'eth0.7', name: 'Camera VLAN' } ];
	const portMap = list => load('vantage.names').portMap(list);
	const body = c => { const b = new PNode('div'); for (const x of [].concat(c.body)) if (x instanceof FNode) b.appendChild(x); return b; };
	const title = c => { const t = new PNode('div'); for (const x of [].concat(c.title)) if (x instanceof FNode) t.appendChild(x); return [ t.find('vt-drawer-name')[0].textContent, t.find('vt-drawer-sub')[0].textContent ]; };
	const calls = [];
	let self, done;
	withPatchDom(() => {
		/* lan3 is a port of the tile; the adapter eth5 was unplugged, and nobody is heard on eth0.7: nothing leads to their details */
		self = Object.assign(Object.create(dview), { st: { devRates: Object.create(null) }, el: { ports: new PNode('div'), portsSum: new PNode('span') }, shown: [], canWrite: true, portNames: portMap(NAMES()) });
		portsTile({}, self);
		const foot = () => self.el.ports.find('vt-ports-foot');
		assert.deepEqual(self.portsGone(), [ 'eth0.7', 'eth5' ]);
		assert.equal(foot().length, 1, 'one last line in the tile');
		assert.deepEqual(foot()[0].children.map(n => [ n.tag, n.getAttribute('class'), n.textContent ]), [
			[ 'span', null, 'Named ports not reported right now:' ], [ 'button', 'vt-port-ref', 'Camera VLAN · eth0.7' ], [ 'button', 'vt-port-ref', 'Workshop · eth5' ] ]);
		assert.equal(self.el.ports.children[self.el.ports.children.length - 1], foot()[0], 'after the cells');
		assert.deepEqual(portCells(self).map(c => c.name), [ 'lan1', 'lan2', 'Upstairs access point', 'lan4', 'wan' ], 'the cells as they were');
		foot()[0].children[2].on.click();
		assert.deepEqual(self.opened, [ [ 'port', 'eth5' ] ], 'its details, as a cell opens a port\'s');
		/* a poll with the same ports and names keeps the line and its controls; a host heard on eth0.7 takes it off the line */
		const kept = foot()[0];
		portsTile({}, self);
		assert.equal(foot()[0], kept);
		self.m.wiredHosts = [ { mac: '00:00:5e:00:53:51', name: 'camera', port: 'eth0.7' } ];
		self.paintPorts();
		assert.deepEqual(foot()[0].children.slice(1).map(n => n.textContent), [ 'Workshop · eth5' ]);
		/* nothing where no such name exists, for a login that may not name things, or while a poll lists no port at all (nothing can be told then) */
		self.portNames = portMap(NAMES().slice(0, 1));
		portsTile({}, self);
		assert.deepEqual([ self.portsGone(), foot().length ], [ [], 0 ]);
		self.portNames = portMap(NAMES());
		self.canWrite = false;
		portsTile({}, self);
		assert.equal(foot().length, 0);
		self.canWrite = true;
		portsTile({ devs: {} }, self);
		assert.deepEqual([ self.portsGone(), self.el.ports.children.map(n => n.textContent) ], [ [], [ 'No Ethernet ports are reported right now.' ] ]);
		portsTile({}, self);
		assert.equal(foot().length, 1);
		const css = fs.readFileSync(path.join(RES, 'vantage/app.css'), 'utf8');
		assert.match(css, /\.vt-app \.vt-ports > \.vt-empty-inline, \.vt-app \.vt-ports > \.vt-ports-foot \{ grid-column: 1 \/ -1; \}/, 'the full width of the grid, as the tile\'s other line');

		/* the details of a port that is not here: about that port, not "no ports" while four others are listed */
		self.m.wiredHosts = [];
		const gone = self.drawerPort('eth5');
		assert.deepEqual(title(gone), [ 'Workshop', 'eth5' ], 'its name, and the device it was given to');
		assert.deepEqual(body(gone).find('vt-empty-inline').map(n => n.textContent), [ 'This port is not reported right now.' ]);
		/* removal only: one control, no form and no way to rename */
		const controls = body(gone).all().filter(n => n.tag === 'button' || n.tag === 'input' || n.tag === 'a');
		assert.deepEqual(controls.map(n => [ n.tag, n.getAttribute('type'), n.textContent ]), [ [ 'button', 'button', 'Remove name' ] ]);
		assert.ok(body(gone).textContent.includes('Stored on this device in /etc/config/vantage'));
		assert.equal(body(gone).find('vt-rename-slot').length, 0);
		/* a port that never had a name, and a login that may not name things: said, with no control */
		assert.deepEqual([ title(self.drawerPort('lan9')), body(self.drawerPort('lan9')).all().filter(n => n.tag === 'button').length ], [ [ 'lan9', 'Port' ], 0 ]);
		self.canWrite = false;
		assert.equal(body(self.drawerPort('eth5')).all().filter(n => n.tag === 'button').length, 0);
		self.canWrite = true;
		/* a port that is here keeps its details and its form */
		assert.deepEqual(portDrawer(self, 'lan3').actions.map(b => b.textContent), [ 'Rename' ]);

		/* removed through set_port with an empty name, as the form's "Remove name" sends it; the names are read again */
		let reloads = 0, rerenders = 0, focused = 0;
		Object.assign(self, { ui: { drawer: { kind: 'port', id: 'eth5' }, editing: null }, rerender() { rerenders++; },
			loadAliases() { reloads++; return Promise.resolve({}); } });
		self.el.drawerClose = { focus() { focused++; } };
		const replies = [ () => Promise.resolve({ ok: false, error: 'failed' }), () => Promise.reject(new Error('RPCError')), () => Promise.resolve({ ok: true, op: 'delete', device: 'eth5' }) ];
		REPLIES['luci.vantage set_port'] = (...a) => { calls.push(a); return replies[calls.length - 1](); };
		const click = async () => { controls[0].on.click(); await new Promise(r => setTimeout(r, 0)); };
		const said = () => withPatchDom(() => body(self.drawerPort('eth5')).find('vt-form-err').map(n => [ n.getAttribute('role'), n.textContent ]));
		done = (async () => {
			/* the device refused: said in the details, the name and its control stay */
			/* a second click while the first is out sends nothing */
			controls[0].on.click();
			await click();
			assert.deepEqual([ calls, reloads, rerenders ], [ [ [ 'eth5', '', '' ] ], 1, 1 ]);
			assert.deepEqual(said(), [ [ 'alert', 'The device could not write /etc/config/vantage.' ] ]);
			await click();
			assert.deepEqual(said(), [ [ 'alert', 'Could not save the name (no permission or the device refused it).' ] ]);
			assert.equal(focused, 0);
			/* removed: nothing said, and the keyboard is on the details' Close (the control is gone with the name) */
			self.loadAliases = () => { reloads++; self.portNames = portMap(NAMES().filter(s => s.device !== 'eth5')); return Promise.resolve({}); };
			await click();
			assert.deepEqual([ calls, reloads, rerenders, focused ], [ [ [ 'eth5', '', '' ], [ 'eth5', '', '' ], [ 'eth5', '', '' ] ], 3, 3, 1 ]);
			assert.deepEqual(said(), []);
			withPatchDom(() => {
				assert.deepEqual([ title(self.drawerPort('eth5')), body(self.drawerPort('eth5')).all().filter(n => n.tag === 'button').length ], [ [ 'eth5', 'Port' ], 0 ]);
				portsTile({}, self);
				assert.deepEqual(self.el.ports.find('vt-ports-foot')[0].children.slice(1).map(n => n.textContent), [ 'Camera VLAN · eth0.7' ], 'and off the tile\'s line');
			});
		})();
	});
	try { await done; } finally { delete REPLIES['luci.vantage set_port']; }
	/* no call and no poll of its own: the names the page has, against the ports and hosts of the poll */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const fn = /\n\tportsGone: function\(\) \{[\s\S]*?\n\t\},\n/.exec(src)[0];
	assert.doesNotMatch(fn, /\bcall[A-Z]\w*\(|rpc\.|L\.resolveDefault|fetch\(|poll\./);
	assert.equal([ ...src.matchAll(/callSetPort\(/g) ].length, 1, 'one way to set_port: savePort');
});

test('a saved name is offered for removal only for a device the poll does not report: none a port carries, a line\'s, one the switch map or netifd names; none while the ports cannot be told; checked again at the click', async () => {
	const portMap = list => load('vantage.names').portMap(list);
	const body = c => { const b = new PNode('div'); for (const x of [].concat(c.body)) if (x instanceof FNode) b.appendChild(x); return b; };
	const buttons = c => body(c).all().filter(n => n.tag === 'button');
	const lan = n => ({ num: n, role: 'lan', index: n });
	const vlan = { devtype: 'vlan', up: true, carrier: true, 'link-supported': P_MODES };
	const NAMED = [ 'eth0.7', 'eth0.8', 'eth0.9', 'tap0', 'eth5', 'eth6' ];
	/* two adapters and a swconfig switch: eth0.7 is the VLAN of LAN 3 alone (its hosts are that port's), eth0.8 that of LAN 1 and LAN 2,
	   both linked (no one port's), the line leaves on eth0.9. Nobody is heard on any of them */
	const devs = () => ({ eth0: pEth(), eth1: pEth(), 'eth0.7': vlan, 'eth0.8': vlan });
	const switches = { 'eth0.7': { name: 'switch0', vlan: 7, ports: [ lan(3) ] }, 'eth0.8': { name: 'switch0', vlan: 8, ports: [ lan(1), lan(2) ] } };
	const poll = { lines: [ { iface: 'wan', port: 'eth0.9', l3dev: 'eth0.9', dev: 'eth0.9', statsDev: 'eth0.9' } ], hosts: [], switches,
		states: { switch0: [ 1, 2, 3 ].map(n => ({ port: n, link: true, speed: 1000, duplex: true })) } };
	const calls = [];
	let self, done;
	withPatchDom(() => {
		self = Object.assign(Object.create(dview), { st: { devRates: Object.create(null) }, el: { ports: new PNode('div'), portsSum: new PNode('span') }, shown: [], canWrite: true,
			portNames: portMap(NAMED.map(device => ({ '.type': 'port', device, name: 'Name of ' + device }))) });
		const at = (o, raw) => { portsTile(Object.assign({ devs: devs() }, poll, o), self); self.m.wiredHosts = []; self.lastRaw = raw || null; self.paintPorts(); return self.portsGone(); };
		const foot = () => (self.el.ports.find('vt-ports-foot')[0] || { children: [] }).children.slice(1).map(n => n.textContent);
		/* by the model alone: the VLAN device of a linked switch port (in its devs) and the line's device are here */
		assert.deepEqual(at({}), [ 'eth0.8', 'eth5', 'eth6', 'tap0' ]);
		assert.deepEqual(self.m.ports.filter(p => p.sw).map(p => [ p.id, p.link, p.devs ]), [ [ 'switch0 1', true, [] ], [ 'switch0 2', true, [] ], [ 'switch0 3', true, [ 'eth0.7' ] ] ]);
		/* a VLAN device the switch map names, whatever its ports */
		assert.deepEqual(at({}, { switches }), [ 'eth5', 'eth6', 'tap0' ]);
		/* a device netifd lists as there: a tap nobody is heard on. One it lists as absent (an adapter the config names, unplugged) is not here */
		const raw = () => ({ switches, devs: Object.assign(devs(), { tap0: { devtype: 'tap', present: true, up: true, 'link-supported': [] }, eth5: { external: false, present: false, type: 'Network device' } }) });
		assert.deepEqual(at({}, raw()), [ 'eth5', 'eth6' ]);
		assert.deepEqual(foot(), [ 'Name of eth5 · eth5', 'Name of eth6 · eth6' ]);

		/* the details of eth0.7, a device that is reported with nobody on it: its own, with the form for its name; no "not reported", no removal at one click */
		const here = self.drawerPort('eth0.7');
		assert.ok(!body(here).textContent.includes('This port is not reported right now.'));
		assert.deepEqual(body(here).find('vt-empty-inline').map(n => n.textContent), [ 'No devices heard on this port' ]);
		assert.deepEqual(buttons(here).map(n => n.textContent), [ 'Rename' ]);
		for (const d of [ 'eth0.8', 'eth0.9', 'tap0' ]) assert.deepEqual(buttons(self.drawerPort(d)).map(n => n.textContent), [ 'Rename' ], d);
		/* one that is not: removal, as before */
		assert.deepEqual(buttons(self.drawerPort('eth5')).map(n => n.textContent), [ 'Remove name' ]);

		let rerenders = 0;
		Object.assign(self, { ui: { drawer: { kind: 'port', id: 'eth6' }, editing: null }, rerender() { rerenders++; }, loadAliases() { return Promise.resolve({}); } });
		self.el.drawerClose = { focus() {} };
		REPLIES['luci.vantage set_port'] = (...a) => { calls.push(a); return Promise.resolve({ ok: true, op: 'delete', device: a[0] }); };
		const tick = () => new Promise(r => setTimeout(r, 0));
		done = (async () => {
			/* asked to remove the name of a device that is here: nothing is sent */
			for (const d of [ 'eth0.7', 'eth0.8', 'eth0.9', 'tap0' ]) self.dropPortName(d);
			await tick();
			assert.deepEqual(calls, []);
			/* the control was built while eth6 was away; the next poll has it again before the click: nothing is sent, and the page is drawn anew */
			const stale = withPatchDom(() => buttons(self.drawerPort('eth6'))[0]);
			withPatchDom(() => at({ devs: Object.assign(devs(), { eth6: pEth() }) }, raw()));
			const before = rerenders;
			stale.on.click();
			await tick();
			assert.deepEqual([ calls, rerenders - before ], [ [], 1 ]);
			/* a poll that lists no port at all tells nothing: said, nothing offered, nothing sent */
			withPatchDom(() => {
				assert.deepEqual(at({ devs: {}, switches: {}, lines: [] }, { switches: {}, devs: {} }), []);
				const blind = self.drawerPort('eth5');
				assert.deepEqual([ body(blind).find('vt-empty-inline').map(n => n.textContent), buttons(blind).length ], [ [ 'This port is not reported right now.' ], 0 ]);
			});
			self.dropPortName('eth5');
			await tick();
			assert.deepEqual(calls, []);
			/* nor for a login that may not name things */
			withPatchDom(() => at({}, raw()));
			self.canWrite = false;
			self.dropPortName('eth5');
			await tick();
			assert.deepEqual(calls, []);
			/* gone, the ports told, a login that may: removed */
			self.canWrite = true;
			withPatchDom(() => buttons(self.drawerPort('eth5'))[0]).on.click();
			await tick();
			assert.deepEqual(calls, [ [ 'eth5', '', '' ] ]);
		})();
	});
	try { await done; } finally { delete REPLIES['luci.vantage set_port']; }
	/* one check, in the three places */
	const src = dashboardSources();
	for (const fn of [ 'portsGone: function() {', 'dropPortName: function(dev) {', 'drawerPort: function(id) {' ])
		assert.match(src.slice(src.indexOf('\n\t' + fn)).split('\n\t},\n')[0], /\.portAway\(/, fn);
});

test('a port\'s drawer: a deep link opens a port the device has or a wired host is on; a wired host\'s details lead to its port\'s', () => withPatchDom(() => {
	const at = hash => {
		const self = portsTile();
		self.m.radios = [];
		self.m.wiredHosts = [ { mac: '00:00:5e:00:53:21', name: 'nas', port: 'eth0.1' } ];
		self.opened = [];
		withLocation(hash, () => self.openFromHash());
		return self.opened;
	};
	assert.deepEqual(at('#port=lan3'), [ [ 'port', 'lan3' ] ]);
	assert.deepEqual(at('#port=eth0.1'), [ [ 'port', 'eth0.1' ] ], 'no port of the tile, but a host\'s');
	assert.deepEqual(at('#port=lan9'), [], 'no port here: nothing opens');
	assert.deepEqual(at('#port=%3Cb%3Ex'), [], 'nor a crafted name');
	/* the wired host's own port, in its details: a control, named where the port is */
	const self = portsTile();
	const ref = self.portRef('lan3');
	assert.deepEqual([ ref.tag, ref.getAttribute('type'), ref.getAttribute('class'), ref.textContent ], [ 'button', 'button', 'vt-port-ref', 'lan3' ]);
	ref.on.click();
	assert.deepEqual(self.opened, [ [ 'port', 'lan3' ] ]);
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan3', name: 'Upstairs access point' } ]);
	assert.equal(self.portRef('lan3').textContent, 'Upstairs access point · lan3');
	const src = dashboardSources();
	assert.match(src, /kv\(_\('Port'\), typeof c\.port === 'string' && c\.port \? this\.portRef\(c\.port\) : c\.port, true\),/);
	assert.match(src, /else if \(d\.kind === 'port'\) content = this\.drawerPort\(d\.id\);/);
}));

test('Ports tile: built once like any tile, named for Customize, laid out by the layout\'s rule for it', () => withPatchDom(() => {
	const self = Object.assign(Object.create(dview), { el: {} });
	const tile = self.buildPorts();
	assert.deepEqual([ tile.tag, tile.getAttribute('class'), tile.getAttribute('aria-label') ], [ 'section', 'vt-tile vt-ports-tile', 'Ports' ]);
	assert.equal(tile.find('vt-tile-title')[0].textContent, 'Ports');
	assert.deepEqual(tile.find('vt-link').map(a => [ a.getAttribute('href'), a.textContent ]), [ [ '/cgi-bin/luci/admin/network/network', 'Interfaces' ] ]);
	assert.deepEqual([ tile.children[0].find('vt-tile-extra')[0].children[0], tile.children[1] ], [ self.el.portsSum, self.el.ports ]);
	/* Customize names a tile by tileNames (its handle bar, its buttons, the list of hidden tiles): a translated name */
	self.tileNames = { ports: 'Ports' };
	self.ov = {};
	const ov = self.buildOverlay('ports');
	assert.equal(ov.getAttribute('aria-label'), 'Ports');
	assert.equal(ov.find('vt-ov-name')[0].textContent, 'Ports');
	assert.deepEqual(ov.find('vt-ov-btn').map(b => b.getAttribute('aria-label')), [ 'Move Ports up', 'Move Ports down', 'Move Ports left', 'Move Ports right', 'Make Ports narrower', 'Make Ports wider', 'Hide Ports' ]);
	const src = dashboardSources();
	assert.match(src, /clients: this\.buildClients\(\),\n\t\t\tports: this\.buildPorts\(\),\n/);
	assert.match(src, /clients: _\('Clients'\),\n\t\t\tports: _\('Ports'\),\n/, 'through _(): the catalogues translate it');
	/* every tile the layout knows is built and named: one more tile in layout.TILES needs both */
	const layout = load('vantage.layout');
	const built = /this\.tiles = \{([\s\S]*?)\};/.exec(src)[1], named = /this\.tileNames = \{([\s\S]*?)\};/.exec(src)[1];
	for (const id of layout.TILES) {
		assert.match(built, new RegExp('\\b' + id + ': this\\.build[A-Z]\\w+\\(\\)'), id);
		assert.match(named, new RegExp('\\b' + id + ': _\\('), id);
	}
	/* painted with the other tiles, after the WireGuard tile */
	assert.match(src, /this\.paintWireguard\(\);\n\t\tthis\.paintPorts\(\);\n/);
	/* the layout is told whether two ports were seen, and stores under the same keys as before */
	assert.match(src, /wg = !!this\.m\.wg, ports = !!this\.m\.portsTile, extra = this\.m\.extra, upnp = !!this\.m\.upnp;\n\t\tvar list = this\.drag \? this\.drag\.list : this\.layoutFor\(tier, wired, wg, ports, extra, upnp\);/);
	assert.match(src, /return layout\.normalize\(this\.layouts\[k\] \|\| null, tier, wired, wg, ports, extra, upnp\);/);
	assert.match(src, /layout\.same\(list, layout\.defaults\(l\.tier, l\.wired, l\.wg, l\.ports, l\.extra, l\.upnp\)\)/);
	assert.match(src, /this\.laidPorts !== !!this\.m\.portsTile/);
}));

/* ------------------------------------- Top talkers with wired hosts (#129) */

/* a router: one host alone on lan2, two sharing lan1, the gateway alone on
   the WAN port, a host alone on a backup line's port, one alone on lan3
   without counters yet; ap-hall adds one alone on its lan3 and one on a
   port it shares there */
function talkModel(extra) {
	const host = (n, port, more) => Object.assign({ mac: '00:00:5e:00:53:0' + n, port, name: 'h' + n, plainName: 'h' + n, macLabel: '00:00:5E:00:53:0' + n, secondary: '192.0.2.' + n,
		icon: 'desktop', nameSource: 'dhcp', nameSourceLabel: 'DHCP', bridge: 'br-lan', network: 'lan', vlan: null, seen: 5, shared: false, peers: 1,
		speed: { mbps: 1000, duplex: 'full' }, carrier: true, ips: [ '192.0.2.' + n ] }, more);
	const ap = { id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', port: 'lan3', speed: null };
	return Object.assign({
		wired: true, radios: [], clients: [],
		uplink: { dev: 'eth0', statsDev: 'eth0', port: 'eth0' },
		uplinks: [ { dev: 'eth0', statsDev: 'eth0', port: 'eth0' }, { dev: 'eth1', statsDev: 'eth1', port: 'eth1' } ],
		wiredHosts: [
			host(1, 'lan2'),
			host(2, 'lan1', { shared: true, peers: 2 }), host(3, 'lan1', { shared: true, peers: 2 }),
			host(4, 'eth0', { gateway: true }),
			host(5, 'eth1'),
			host(6, '', { ap: Object.assign({ rate: { rx: 4000, tx: 9000 } }, ap) }),
			host(7, '', { ap: Object.assign({ rate: null }, ap) }),
			host(8, 'lan3')
		]
	}, extra);
}
const TALK_RATES = { lan2: { rx: 1000, tx: 3000 }, lan1: { rx: 7e6, tx: 7e6 }, eth0: { rx: 9e6, tx: 1e6 }, eth1: { rx: 5e6, tx: 5e6 } };

test('top talkers: wired hosts with a port to themselves rank with the stations, a paired access point\'s clients among them (#204); a shared port, the gateway and a line\'s port stay out', () => {
	const self = Object.create(view);
	const m = talkModel({ clients: [ { mac: '00:00:5e:00:53:a1', name: 'phone' }, { mac: '00:00:5e:00:53:a2', name: 'theirs', ap: { id: AP_ID, rate: { rx: 9e9, tx: 9e9 } } } ] });
	self.st = { devRates: TALK_RATES, staRates: { '00:00:5e:00:53:a1': { rx: 500, tx: 1500 }, '00:00:5e:00:53:a2': { rx: 9e9, tx: 9e9 } } };
	/* the model in hand, before it is the view's (ingest, rerender) */
	self.m = { uplinks: [], wiredHosts: [] };
	const t = self.talkers(m);
	assert.deepEqual(t.map(x => [ x.name, x.down, x.up, !!x.wired ]), [ [ 'theirs', 9e9, 9e9, false ], [ 'h6', 9000, 4000, true ], [ 'h1', 3000, 1000, true ], [ 'phone', 1500, 500, false ] ],
		'by live total: a paired access point\'s station and its host alone on a port there as it reports them, the host alone on lan2 by its port');
	/* without the access point's: this device's own, as before */
	const own = Object.assign({}, m, { clients: [ m.clients[0] ], wiredHosts: m.wiredHosts.filter(c => !c.ap) });
	assert.deepEqual(self.talkers(own).map(x => [ x.name, x.down, x.up, !!x.wired ]), [ [ 'h1', 3000, 1000, true ], [ 'phone', 1500, 500, false ] ]);
	/* what the Clients list shows for each is what ranks it */
	const h = n => m.wiredHosts[n - 1];
	assert.deepEqual([ self.portRate(h(1)), self.portRate(h(6)) ], [ TALK_RATES.lan2, { rx: 4000, tx: 9000 } ]);
	assert.deepEqual([ self.portRate(h(2)), self.portRate(h(7)), self.portRate(h(8)) ], [ null, null, null ], 'shared here, shared there, not measured yet: no rate, no row');
	/* the port's rate is the line's, not theirs, however much it is */
	self.m = m;
	assert.deepEqual([ 4, 5 ].map(n => [ self.portRate(h(n)) !== null, self.talkHost(h(n)) ]), [ [ true, false ], [ true, false ] ]);
	assert.deepEqual(m.wiredHosts.filter(c => self.talkHost(c)).map(c => c.name), [ 'h1', 'h2', 'h3', 'h6', 'h7', 'h8' ]);
	/* a backup line whose port is unknown leaves nobody out, as on the path */
	m.uplinks[1].port = null;
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'theirs', 'h5', 'h6', 'h1', 'phone' ]);
	assert.deepEqual(self.talkers(Object.assign({}, own, { uplinks: m.uplinks })).map(x => x.name), [ 'h5', 'h1', 'phone' ]);
	assert.deepEqual(self.wiredPorts(), [ 'eth1', 'lan1', 'lan2', 'lan3' ]);
	/* three have their place, ten at most are ranked (#230) */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.match(src, /var TALKERS = 3;/);
	assert.match(src, /var TALKERS_MAX = 10;/);
	assert.equal([ ...src.matchAll(/st\.talkers = this\.talkers\(m\);/g) ].length, 2, 'a poll and a rebuild rank alike');
});

test('top talkers: a wired host\'s row is a station\'s, to and from the device the same way round, and opens the host\'s details', () => withFakeDom(() => {
	const self = Object.create(dview);
	const sta = { mac: '00:00:5e:00:53:a1', name: 'phone', icon: 'desktop' };
	const m = talkModel({ wired: false, radios: [ { id: 'radio0' } ], clients: [ sta ] });
	/* this device's own: a paired access point's are in the next test */
	m.wiredHosts = m.wiredHosts.filter(h => !h.ap);
	self.m = m;
	/* the same counters on the radio and on the port */
	self.st = { devRates: TALK_RATES, staRates: { '00:00:5e:00:53:a1': { rx: 1000, tx: 3000 } } };
	self.st.talkers = self.talkers(m);
	self.el = { talkers: new FNode('div') };
	const opened = [];
	self.openDrawer = (kind, id) => opened.push([ kind, id ]);
	self.paintTalkers();
	const rows = self.el.talkers.children;
	assert.deepEqual(rows.map(r => r.getAttribute('class')), [ 'vt-talk-row', 'vt-talk-row', 'vt-talk-row vt-talk-slot' ], 'two to show, the third place kept');
	const name = r => r.find('vt-talk-name')[0].textContent, sub = r => r.find('vt-talk-sub')[0];
	assert.deepEqual(rows.slice(0, 2).map(name), [ 'h1', 'phone' ]);
	const wired = rows[0], wifi = rows[1];
	/* one row style: the same parts in the same order, no radio facts on either */
	const shape = r => r.all().map(n => n.tag + '.' + (n.getAttribute('class') || '')).join(' ');
	assert.equal(shape(wired), shape(wifi));
	assert.doesNotMatch(rows.map(r => r.html()).join(''), /vt-band|vt-signal|dBm|GHz/);
	/* the port sent the host 3 kbit/s and the radio sent the station 3 kbit/s: both downloads */
	assert.equal(sub(wired).getAttribute('title'), 'To device 3 kbit/s, from device 1 kbit/s');
	assert.equal(sub(wifi).getAttribute('title'), sub(wired).getAttribute('title'));
	assert.equal(sub(wired).textContent, sub(wifi).textContent);
	assert.equal(sub(wired).textContent, '4 kbit/s50%↓ 3  ↑ 1 kbit/s', 'total, share of the two, down then up');
	/* as the Clients list has it for the same host */
	const live = new FNode('x');
	append(live, self.wiredCells(m.wiredHosts[0], 0));
	assert.equal(live.find('vt-live-split')[0].getAttribute('title'), sub(wired).getAttribute('title'));
	/* a click: the details a click on the host's row in the Clients list opens */
	wired.on.click();
	wifi.on.click();
	assert.deepEqual(opened, [ [ 'client', '00:00:5e:00:53:01' ], [ 'client', '00:00:5e:00:53:a1' ] ]);
	self.st.gone = [];
	self.st.clientHist = {};
	self.ui = {};
	self.canWrite = false;
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	try {
		const body = new FNode('x');
		append(body, self.drawerClient('00:00:5e:00:53:01').body);
		assert.match(body.textContent, /Portlan2/);
		assert.match(body.textContent, /Traffic↓ 3 kbit\/s · ↑ 1 kbit\/s/, 'the wired details, the same way round');
	} finally { global.L = savedL; }
}));

test('top talkers: a paired access point\'s client is a row like the others, and says whose it is (#204)', () => withFakeDom(() => {
	const self = Object.create(dview);
	const ap = { id: AP_ID, name: 'ap-hall', addr: '192.0.2.10' };
	const m = talkModel({ wired: false, radios: [ { id: 'radio0' } ], clients: [ { mac: '00:00:5e:00:53:a1', name: 'phone', icon: 'desktop' },
		{ mac: '00:00:5e:00:53:a2', name: 'tablet', icon: 'desktop', ap: Object.assign({ rate: { rx: 2000, tx: 8000 } }, ap) } ] });
	self.m = m;
	self.st = { devRates: TALK_RATES, staRates: { '00:00:5e:00:53:a1': { rx: 500, tx: 1500 }, '00:00:5e:00:53:a2': { rx: 2000, tx: 8000 } } };
	self.st.talkers = self.talkers(m);
	self.el = { talkers: new FNode('div') };
	const opened = [];
	self.openDrawer = (kind, id) => opened.push([ kind, id ]);
	/* which rows past the third the tile has room for: its own test, below */
	self.fitTalkers = () => {};
	self.paintTalkers();
	const rows = self.el.talkers.children.slice(0, 3), via = r => (r.find('vt-talk-via')[0] || { textContent: null }).textContent;
	assert.deepEqual(rows.map(r => [ r.getAttribute('class'), r.find('vt-talk-name')[0].textContent, via(r) ]),
		[ [ 'vt-talk-row', 'h6', 'via ap-hall' ], [ 'vt-talk-row', 'tablet', 'via ap-hall' ], [ 'vt-talk-row', 'h1', null ] ], 'ap-hall\'s wired host and its station, then this device\'s own');
	assert.equal(rows[1].find('vt-talk-sub')[0].getAttribute('title'), 'To device 8 kbit/s, from device 2 kbit/s', 'the same way round');
	rows[0].on.click();
	rows[1].on.click();
	assert.deepEqual(opened, [ [ 'client', '00:00:5e:00:53:06' ], [ 'client', '00:00:5e:00:53:a2' ] ], 'each opens its details');
	/* one this device hears on a shared port and ap-hall has alone on one of its own */
	const behind = Object.assign({}, m.wiredHosts[1], { behind: Object.assign({ port: 'lan2', rate: { rx: 1e6, tx: 3e6 } }, ap) });
	self.m = Object.assign({}, m, { wiredHosts: [ behind ].concat(m.wiredHosts.filter(h => h.name !== 'h2')) });
	self.st.talkers = self.talkers(self.m);
	self.paintTalkers();
	assert.deepEqual([ self.el.talkers.children[0] ].map(r => [ r.find('vt-talk-name')[0].textContent, via(r) ]), [ [ 'h2', 'via ap-hall' ] ]);
}));

test('top talkers: the shares shown never add up to more than 100 %', () => withFakeDom(() => {
	const self = Object.create(dview);
	const sta = (n, name) => ({ mac: '00:00:5e:00:53:a' + n, name, plainName: name, icon: 'phone', macLabel: '00:00:5E:00:53:A' + n });
	self.m = talkModel({ wired: false, wiredHosts: [], clients: [ sta(1, 'phone'), sta(2, 'tablet'), sta(3, 'laptop') ] });
	/* 33.5, 33.5 and 33 % of what the three move */
	self.st = { devRates: {}, staRates: { '00:00:5e:00:53:a1': { rx: 35e3, tx: 300e3 }, '00:00:5e:00:53:a2': { rx: 0, tx: 335e3 }, '00:00:5e:00:53:a3': { rx: 30e3, tx: 300e3 } } };
	self.st.talkers = self.talkers(self.m);
	self.el = { talkers: new FNode('div') };
	self.paintTalkers();
	const rows = self.el.talkers.children;
	const shown = rows.map(r => r.find('vt-talk-share')[0].textContent);
	assert.deepEqual(rows.map(r => r.find('vt-talk-name')[0].textContent), [ 'phone', 'tablet', 'laptop' ]);
	assert.deepEqual(shown, [ '34%', '33%', '33%' ], 'not 34, 34 and 33');
	assert.equal(shown.reduce((n, t) => n + parseInt(t, 10), 0), 100);
	/* the bars are the shares themselves */
	assert.deepEqual(rows.map(r => r.find('vt-talk-fill')[0].style.width), [ '33.50%', '33.50%', '33.00%' ]);
}));

test('top talkers: past the third, as many rows as the tile\'s height holds whole, ten at most (#230)', () => withFakeDom(() => {
	const self = Object.create(dview), macs = Array.from({ length: 12 }, (_, i) => '00:00:5e:00:53:' + (0xa0 + i).toString(16));
	self.m = talkModel({ wired: false, wiredHosts: [], clients: macs.map((mac, i) => ({ mac, name: 'sta' + (i + 1), icon: 'phone' })) });
	self.st = { devRates: {}, staRates: Object.fromEntries(macs.map((mac, i) => [ mac, { rx: 0, tx: (20 - i) * 1e5 } ])) };
	self.st.talkers = self.talkers(self.m);
	assert.deepEqual(self.st.talkers.map(x => x.name), [ 'sta1', 'sta2', 'sta3', 'sta4', 'sta5', 'sta6', 'sta7', 'sta8', 'sta9', 'sta10' ]);
	self.el = { talkers: new FNode('div') };
	/* the tile's three rows end at 220, its padding at 236; the rows after them are 62 apart, the second of those 16 taller (its numbers took two lines) */
	let bottom = 236;
	self.tiles = { talk: { getBoundingClientRect: () => ({ bottom }) } };
	global.window.getComputedStyle = () => ({ paddingBottom: '16px' });
	FNode.prototype.getBoundingClientRect = function() {
		const i = self.moreTalkers.indexOf(this);
		return { bottom: this.hidden || i < 0 ? 0 : 220 + 62 * (i + 1) + (i > 0 ? 16 : 0) };
	};
	const names = () => self.el.talkers.find('vt-talk-row').filter(r => !r.hidden).map(r => r.find('vt-talk-name')[0].textContent);
	const shown = h => { bottom = h; self.fitTalkers(); return names().length; };
	try {
		self.paintTalkers();
		assert.deepEqual(names(), [ 'sta1', 'sta2', 'sta3' ], 'a tile no taller than its three rows');
		const [ a, b, c, more ] = self.el.talkers.children;
		assert.deepEqual([ a, b, c ].map(r => r.getAttribute('class')), [ 'vt-talk-row', 'vt-talk-row', 'vt-talk-row' ]);
		assert.equal(more.getAttribute('class'), 'vt-talk-more', 'the others in a box of their own (no height: app.css)');
		assert.deepEqual(more.children.map(r => r.find('vt-talk-rank')[0].textContent), [ '4', '5', '6', '7', '8', '9', '10' ]);
		/* the layout made it taller, and less tall again */
		assert.deepEqual([ 297, 298, 375, 376, 438, 2000, 376, 236 ].map(shown), [ 3, 4, 4, 5, 6, 10, 5, 3 ], 'a row only where all of it fits');
		/* a poll keeps what fits */
		bottom = 376;
		self.paintTalkers();
		assert.deepEqual(names(), [ 'sta1', 'sta2', 'sta3', 'sta4', 'sta5' ]);
		/* a tile that is not shown has no place for any */
		self.tiles.talk.getBoundingClientRect = () => ({ bottom: 0 });
		FNode.prototype.getBoundingClientRect = () => ({ bottom: 0, height: 0 });
		assert.equal(shown(0), 3);
		/* folded on a phone: tile header is visible (bottom > 0) while talkers has display:none (height 0) */
		self.tiles.talk.getBoundingClientRect = () => ({ bottom: 500 });
		assert.equal(shown(500), 3, 'folded tile hides all overflow rows');
		/* detached (render() before mount): empty computed paddingBottom does not leave overflow rows visible */
		global.window.getComputedStyle = () => ({ paddingBottom: '' });
		assert.equal(shown(500), 3, 'detached tile hides all overflow rows');
		/* border-bottom-width reduces the inner bottom edge */
		global.window.getComputedStyle = () => ({ paddingBottom: '16px', borderBottomWidth: '1px' });
		self.tiles.talk.getBoundingClientRect = () => ({ bottom });
		FNode.prototype.getBoundingClientRect = function() {
			const i = self.moreTalkers.indexOf(this);
			return { bottom: this.hidden || i < 0 ? 0 : 220 + 62 * (i + 1) + (i > 0 ? 16 : 0), height: this.hidden || i < 0 ? 0 : 60 };
		};
		assert.deepEqual([ 298, 299 ].map(shown), [ 3, 4 ], '1px bottom border counted in end');
		/* connected tile with rAF defers fitTalkers out of paintTalkers (no mid-paint sync reflow) */
		let reads = 0, rafs = [];
		self.tiles.talk.isConnected = true;
		self.tiles.talk.getBoundingClientRect = () => { reads++; return { bottom: 377 }; };
		global.window.requestAnimationFrame = fn => { rafs.push(fn); return rafs.length; };
		self.paintTalkers();
		assert.equal(reads, 0, 'paintTalkers does not force a synchronous layout');
		assert.equal(rafs.length, 1, 'deferred to a single frame');
		rafs.shift()();
		assert.equal(reads, 1);
		assert.equal(names().length, 5);
		self.tiles.talk.isConnected = undefined;
		delete global.window.requestAnimationFrame;
		/* three or fewer: nothing to fit, and nothing left of those that were */
		self.st.talkers = self.st.talkers.slice(0, 2);
		self.paintTalkers();
		assert.deepEqual(self.el.talkers.children.map(r => r.getAttribute('class')), [ 'vt-talk-row', 'vt-talk-row', 'vt-talk-row vt-talk-slot' ]);
		self.st.talkers = [];
		self.paintTalkers();
		assert.deepEqual([ self.moreTalkers, self.el.talkers.find('vt-talk-more') ], [ [], [] ]);
	} finally { delete FNode.prototype.getBoundingClientRect; }
}));

test('top talkers: without Wi-Fi the empty tile says why, and never names Wi-Fi', () => withFakeDom(() => {
	const self = Object.create(dview);
	const note = (m, rates, staRates) => {
		self.m = m;
		self.st = { devRates: rates || {}, staRates: staRates || {} };
		self.st.talkers = self.talkers(m);
		self.el = { talkers: new FNode('div') };
		self.paintTalkers();
		const all = self.el.talkers.children;
		assert.equal(all.filter(n => n.classList.contains('vt-talk-slot')).length, 3 - self.st.talkers.length, 'the tile keeps its three rows');
		return self.st.talkers.length ? null : all[0].textContent;
	};
	const every = talkModel().wiredHosts, shared = every.filter(h => h.shared), said = [];
	/* nothing heard on the ports */
	said.push(note(talkModel({ wiredHosts: [] })));
	assert.equal(said[0], 'No clients connected.');
	/* only the way to the gateway: no client either */
	said.push(note(talkModel({ wiredHosts: [ every[3], every[4] ] }), TALK_RATES));
	assert.equal(said[1], 'No clients connected.');
	/* every host shares its port here: none can be measured (one an access point lists without a rate may have a port
	   to itself there: the next test) */
	said.push(note(talkModel({ wiredHosts: shared }), TALK_RATES));
	assert.equal(said[2], 'No device has a port to itself; traffic on a shared port is not counted per device.');
	/* one has a port to itself and is idle: its port's rate was measured, and is zero. Before the port has a rate (the first poll) nobody is
	   known to be idle: no rates, not "nobody" */
	said.push(note(talkModel({ wiredHosts: shared.concat(every[0]) }), { lan2: { rx: 0, tx: 0 }, lan1: { rx: 7e6, tx: 7e6 } }));
	said.push(note(talkModel({ wiredHosts: shared.concat(every[0]) })));
	assert.deepEqual(said.slice(3), [ 'Nobody is moving data right now.', 'No traffic rates for the connected devices right now.' ]);
	for (const s of said) assert.doesNotMatch(s, /Wi-?Fi|wireless|station|radio/i);
	/* with stations it is the same: idle by a measured rate of zero, no rates before one */
	const phone = { wired: false, wiredHosts: shared, clients: [ { mac: '00:00:5e:00:53:a1', name: 'phone' } ] };
	assert.equal(note(talkModel(phone), {}, { '00:00:5e:00:53:a1': { rx: 0, tx: 0 } }), 'Nobody is moving data right now.');
	assert.equal(note(talkModel(phone)), 'No traffic rates for the connected devices right now.');
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [] })), 'No clients connected.');
	/* and a host that moves data is a row */
	assert.equal(note(talkModel(), TALK_RATES), null);
}));

test('top talkers: the empty tile says no more than it knows: an access point\'s host without a rate may share its port there or wait for a second sample, and a paired access point itself is nobody to rank', () => withFakeDom(() => {
	const self = Object.create(dview);
	const note = (m, staRates) => {
		self.m = m;
		self.st = { devRates: {}, staRates: staRates || {} };
		self.st.talkers = self.talkers(m);
		self.el = { talkers: new FNode('div') };
		self.paintTalkers();
		return self.st.talkers.length ? null : self.el.talkers.children[0].textContent;
	};
	const NO_RATES = 'No traffic rates for the connected devices right now.', SHARED = 'No device has a port to itself; traffic on a shared port is not counted per device.';
	const IDLE = 'Nobody is moving data right now.', NONE = 'No clients connected.';
	const every = talkModel().wiredHosts, shared = every.filter(h => h.shared), unrated = every[6];
	assert.deepEqual([ unrated.name, unrated.ap.rate ], [ 'h7', null ]);
	/* ap-hall's one wired host on its first report: the report has no rate before its second counter sample, and none for a shared port either */
	assert.equal(note(talkModel({ wiredHosts: [ unrated ] })), NO_RATES, 'not "no device has a port to itself": it may have');
	assert.equal(note(talkModel({ wiredHosts: shared.concat(unrated) })), NO_RATES, 'nor beside hosts that do share a port here');
	/* a host on a shared port here that ap-hall lists without a rate: the same doubt */
	const behind = Object.assign({}, shared[0], { behind: { id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', port: 'lan2', speed: null, rate: null } });
	assert.equal(note(talkModel({ wiredHosts: [ behind, shared[1] ] })), NO_RATES);
	/* hosts that share a port of this device and nothing else: none can be measured, as before */
	assert.equal(note(talkModel({ wiredHosts: shared })), SHARED);
	/* the second sample is in: the host has its port there alone, and is idle */
	const rated = Object.assign({}, unrated, { ap: Object.assign({}, unrated.ap, { rate: { rx: 0, tx: 0 } }) });
	assert.equal(note(talkModel({ wiredHosts: shared.concat(rated) })), IDLE);

	/* a paired access point that is the only station here (a wireless link): it is not ranked, so nobody is; its busy link says nothing of "nobody" */
	const link = { mac: '00:00:5e:00:53:b0', name: 'ap-hall radio' }, phone = { mac: '00:00:5e:00:53:a1', name: 'phone' };
	const paired = [ { id: AP_ID, name: 'ap-hall', mac: '00:00:5e:00:53:b0', macs: [] } ];
	const busy = { '00:00:5e:00:53:b0': { rx: 40e6, tx: 9e6 } };
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ link ], accessPoints: paired }), busy), NONE);
	/* its wired host without a rate yet: the doubt again, not "nobody is moving data" */
	assert.equal(note(talkModel({ wired: false, wiredHosts: [ unrated ], clients: [ link ], accessPoints: paired }), busy), NO_RATES);
	/* a station of this device's own beside it, idle (its rate was measured: zero), and before it has a rate */
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ link, phone ], accessPoints: paired }), Object.assign({ [phone.mac]: { rx: 0, tx: 0 } }, busy)), IDLE);
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ link, phone ], accessPoints: paired }), busy), NO_RATES);
	/* a station by another address the access point calls its own is the access point too */
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ link ], accessPoints: [ { id: AP_ID, name: 'ap-hall', mac: '00:00:5e:00:53:b9', macs: [ link.mac ] } ] }), busy), NONE);
	/* the ranking is as SPEC has it: the access point itself in no row, however busy */
	assert.deepEqual(self.st.talkers, []);
}));

/* review of 1.3.3, 8: a station whose counters cannot be read (bytesFrom 'none', a paired access point's report without its bytes) has no rate */
test('top talkers: "Nobody is moving data" is said of measured rates only: a client without a byte sample is not idle, and its row shows no rate', () => withFakeDom(() => {
	const self = Object.assign(Object.create(dview), { ui: {}, quiet: {}, canWrite: false });
	const note = (m, staRates, devRates) => {
		self.m = m;
		self.st = { devRates: devRates || {}, staRates: staRates || {}, clientHist: {}, gone: [] };
		self.st.talkers = self.talkers(m);
		self.el = { talkers: new FNode('div') };
		self.paintTalkers();
		return self.st.talkers.length ? null : self.el.talkers.children[0].textContent;
	};
	const NO_RATES = 'No traffic rates for the connected devices right now.', IDLE = 'Nobody is moving data right now.';
	const sta = (n, more) => Object.assign({ mac: '00:00:5e:00:53:a' + n, name: 'sta' + n, plainName: 'sta' + n, icon: 'phone', macLabel: '00:00:5E:00:53:A' + n, ips: [], level: { level: 'good' } }, more);
	/* this device's one station, on a Qualcomm radio whose driver gives no bytes for it: no sample, so no rate (ingest leaves it out of staRates) */
	const none = sta(1, { bytesFrom: 'none', rxBytes: null, txBytes: null, ifname: 'ath0' });
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ none ] })), NO_RATES, 'it is there, and nothing says it is idle');
	/* a paired access point's station whose report has no bytes for it: its rate is null (c.ap.rate), so none here either */
	const theirs = sta(2, { ap: { id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', node: 'ath1', rate: null } });
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ theirs ] })), NO_RATES);
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ none, theirs ] })), NO_RATES);
	/* beside one that is measured and idle the sentence is true of the measured one; one that moves data is a row */
	const idle = sta(3);
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ none, theirs, idle ] }), { [idle.mac]: { rx: 0, tx: 0 } }), IDLE);
	assert.equal(note(talkModel({ wired: false, wiredHosts: [], clients: [ none, theirs, idle ] }), { [idle.mac]: { rx: 0, tx: 4000 } }), null);
	assert.deepEqual(self.st.talkers.map(x => x.name), [ 'sta3' ], 'and the two without a sample are in no row');
	/* a wired host alone on its port: idle once the port has a rate of zero, no rates before */
	const alone = talkModel().wiredHosts[0];
	assert.deepEqual([ note(talkModel({ wiredHosts: [ alone ] })), note(talkModel({ wiredHosts: [ alone ] }), {}, { lan2: { rx: 0, tx: 0 } }) ], [ NO_RATES, IDLE ]);
	/* a host an access point reports with a rate of zero beside the station without one: measured, idle */
	const rated = Object.assign({}, talkModel().wiredHosts[5], { ap: Object.assign({}, talkModel().wiredHosts[5].ap, { rate: { rx: 0, tx: 0 } }) });
	assert.equal(note(talkModel({ wired: false, wiredHosts: [ rated ], clients: [ none ] })), IDLE);

	/* their rows in the Clients list: a dash for the rate, not 0 bit/s */
	note(talkModel({ wired: false, wiredHosts: [], clients: [ none, theirs, idle ] }), { [idle.mac]: { rx: 0, tx: 0 } });
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const live = c => tree(self.clientCells(Object.assign({ signal: -50, rx: null, tx: null, exp: null }, c), 0)).find('vt-live-total')[0].textContent;
	assert.deepEqual([ live(none), live(theirs), live(idle) ], [ '—', '—', '0 bit/s' ]);
}));

/* ------------------------------------------ named devices that are offline */

/* a router with a laptop on its Wi-Fi and a NAS on lan2, both named; two
   more names for devices in no list: a speaker the host hints still give
   an address, and a camera they do not */
const OFF_NAMES = {
	'00:00:5e:00:53:01': { sid: 'cfg01', name: 'Laptop', icon: 'laptop' },
	'00:00:5e:00:53:32': { sid: 'cfg02', name: 'NAS', icon: null },
	'00:00:5e:00:53:c1': { sid: 'cfg03', name: 'Den speaker', icon: 'speaker' },
	'00:00:5e:00:53:c2': { sid: 'cfg04', name: 'attic camera', icon: 'camera' }
};
function offRaw(more) {
	return Object.assign({
		ifaces: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'wan', up: true, l3_device: 'wan', device: 'wan', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] }
		],
		devs: { 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'lan1', 'lan2', 'phy0-ap0' ] }, lan1: { devtype: 'ethernet', carrier: true, speed: '1000F' },
			lan2: { devtype: 'ethernet', carrier: true, speed: '1000F' }, wan: { devtype: 'ethernet', carrier: true, speed: '1000F' }, 'phy0-ap0': { devtype: 'wlan' } },
		wifi: { radio0: { up: true, config: { band: '5g', channel: '36', htmode: 'HE80' }, interfaces: [ { ifname: 'phy0-ap0', config: { ssid: 'Home', mode: 'ap', network: [ 'lan' ] } } ] } },
		assoc: { 'phy0-ap0': [ { mac: '00:00:5E:00:53:01', signal: -50 }, { mac: '00:00:5E:00:53:02', signal: -60 } ] },
		hints: { '00:00:5E:00:53:01': { name: 'laptop-7', ipaddrs: [ '192.0.2.101' ] }, '00:00:5E:00:53:32': { name: 'nas', ipaddrs: [ '192.0.2.132' ] },
			'00:00:5E:00:53:C1': { ipaddrs: [ '192.0.2.61' ] } },
		fdb: [ { mac: '00:00:5e:00:53:32', port: 'lan2', bridge: 'br-lan', seen: 20 }, { mac: '00:00:5e:00:53:33', port: 'lan1', bridge: 'br-lan', seen: 3 } ],
		aliases: OFF_NAMES
	}, more);
}
function offModel(more) {
	const m = load('vantage.model').build(offRaw(more));
	m.wired = false;
	return m;
}
/* the two named devices that were connected are gone, and the laptop's lease with it */
const OFF_LEFT = { assoc: { 'phy0-ap0': [ { mac: '00:00:5E:00:53:02', signal: -60 } ] }, fdb: [ { mac: '00:00:5e:00:53:33', port: 'lan1', bridge: 'br-lan', seen: 3 } ],
	hints: { '00:00:5E:00:53:32': { name: 'nas', ipaddrs: [ '192.0.2.132' ] }, '00:00:5E:00:53:C1': { ipaddrs: [ '192.0.2.61' ] } } };

test('offline: what the page still knows of a named device: when it was last listed and the address it had, for the names there are', () => {
	const self = Object.create(view);
	self.aliases = OFF_NAMES;
	self.st = { named: Object.create(null) };
	const info = m => m.offline.map(c => [ c.name, c.lastSeen, c.ips ]);
	/* the page opens: two named devices in no list, never seen by it */
	let m = offModel();
	self.markOffline(m, {}, 100000);
	assert.deepEqual(info(m), [ [ 'attic camera', null, [] ], [ 'Den speaker', null, [ '192.0.2.61' ] ] ], 'an address from the host hints, no last seen');
	assert.deepEqual(Object.assign({}, self.st.named), { '00:00:5e:00:53:01': { at: 100000, ip: '192.0.2.101' }, '00:00:5e:00:53:32': { at: 80000, ip: '192.0.2.132' } },
		'the named devices this poll lists: a station now, a wired host when its bridge last heard it; nobody without a name');
	/* a later poll: still there */
	self.markOffline(m = offModel(), {}, 105000);
	assert.equal(self.st.named['00:00:5e:00:53:01'].at, 105000);
	/* both leave */
	self.markOffline(m = offModel(OFF_LEFT), {}, 110000);
	assert.deepEqual(info(m), [ [ 'attic camera', null, [] ], [ 'Den speaker', null, [ '192.0.2.61' ] ], [ 'Laptop', 105000, [ '192.0.2.101' ] ], [ 'NAS', 85000, [ '192.0.2.132' ] ] ],
		'last seen at the last poll that listed each; the laptop\'s address from then, the hints having none now');
	/* a rebuild between polls (a name resolved) notes nothing and keeps what is known */
	self.markOffline(m = offModel(OFF_LEFT), {}, null);
	assert.deepEqual(info(m).slice(2), [ [ 'Laptop', 105000, [ '192.0.2.101' ] ], [ 'NAS', 85000, [ '192.0.2.132' ] ] ]);
	/* much later: still known, while the page is open */
	self.markOffline(m = offModel(OFF_LEFT), {}, 110000 + 6 * 3600 * 1000);
	assert.equal(m.offline[2].lastSeen, 105000);
	/* a name removed: nothing is kept for its device, and it is in no list */
	const fewer = Object.assign({}, OFF_NAMES);
	delete fewer['00:00:5e:00:53:01'];
	self.aliases = fewer;
	self.markOffline(m = offModel(Object.assign({ aliases: fewer }, OFF_LEFT)), {}, 120000);
	assert.deepEqual([ Object.keys(self.st.named), m.offline.map(c => c.name) ], [ [ '00:00:5e:00:53:32' ], [ 'attic camera', 'Den speaker', 'NAS' ] ]);
	/* a bridge with too many entries to list: who is on its ports is not known, nobody is said to be offline */
	self.markOffline(m = offModel(OFF_LEFT), { fdbCrowded: true }, 125000);
	assert.deepEqual(m.offline, []);
	/* the neighbours of a network without a bridge at the plugin's cap (#178): the same */
	assert.ok(offModel(OFF_LEFT).offline.length > 0);
	self.markOffline(m = Object.assign(offModel(OFF_LEFT), { neighFull: true }), {}, 126000);
	assert.deepEqual(m.offline, []);
	/* both the poll and a rebuild go through it, the poll with its time */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.ok(src.includes('this.markOffline(m, raw, now);') && src.includes('this.markOffline(m, raw, null);'));
	assert.match(src, /presence: null, isNew: Object\.create\(null\), gone: \[\], named: Object\.create\(null\),/, 'kept in the page only: no storage');
	assert.doesNotMatch(src.slice(src.indexOf('function writeStore'), src.indexOf('function writeStore') + 600), /named/);
});

/* the Clients tile's elements, enough to paint the list */
function clientsPage(m, ui) {
	const self = Object.create(dview);
	const el = { kinds: new FNode('div'), filter: new FNode('input'), filterBtn: new FNode('button'), filterMenu: new FNode('div'), filterTag: new FNode('button'),
		filterClear: new FNode('button'), count: new FNode('span'), thead: new FNode('thead'), tbody: new FNode('tbody'), clientsEmpty: new FNode('div') };
	/* as a document does it: a row put in again moves */
	const insert = el.tbody.insertBefore.bind(el.tbody);
	el.tbody.insertBefore = (n, ref) => { if (el.tbody.childNodes.includes(n)) el.tbody.removeChild(n); n.parentNode = el.tbody; return insert(n, ref); };
	el.filterMenu.hidden = true;
	Object.assign(self, { m, el, ui: Object.assign({ sorts: { wifi: { key: 'name', dir: 1 }, wired: { key: 'name', dir: 1 }, all: { key: 'name', dir: 1 } }, kind: 'wifi', chip: 'all', filter: '', drawer: null }, ui),
		st: { staRates: {}, devRates: {}, gone: [], named: Object.create(null) }, rowMap: new Map(), aliases: OFF_NAMES, quiet: {}, lastRaw: {} });
	m.clients.forEach(c => { c.exp = { score: 90, level: 'ok', grade: 'Excellent', reason: '', short: '' }; });
	self.picked = 0;
	self.pickClients = function() { this.picked++; this.paint1(); };
	/* a paint as the page makes one; the menu is rebuilt, not updated in place */
	self.paint1 = function() { this.filterIds = null; this.rowSig = new Map(); this.paintClients(); return this; };
	return self;
}
/* rows are patched into what the last paint left, so with what patch() reads of a node; a style
   set goes into the style attribute, as in a browser, where patch() sees it */
function withClientsDom(fn) {
	return withFakeDom(() => withPatchDom(() => {
		const make = global.E;
		global.E = (...a) => {
			const n = make(...a), set = {};
			n.style = new Proxy(set, {
				get: (o, k) => k === 'setProperty' ? (p, v) => { n.style[p] = v; } : o[k],
				set: (o, k, v) => { o[k] = v; n.attrs.style = Object.keys(o).map(p => p + ': ' + o[p] + ';').join(' '); return true; }
			});
			return n;
		};
		const savedL = global.L;
		global.L = { bind: (f, o) => f.bind(o), url: (...p) => '/cgi-bin/luci/' + p.join('/') };
		global.window.setTimeout = () => 0;
		try { return fn(); }
		finally { global.L = savedL; }
	}));
}
const menuOf = self => self.el.filterMenu.children.map(i => i.find('vt-fmenu-label')[0].textContent + ' ' + i.find('vt-fmenu-n')[0].textContent + (i.getAttribute('aria-checked') === 'true' ? '*' : ''));
const rowsOf = self => self.el.tbody.children.map(tr => tr.children.map(td => td.textContent));
const pickFilter = (self, label) => self.el.filterMenu.children.filter(i => i.find('vt-fmenu-label')[0].textContent === label)[0].on.click();

test('All clients: Seen orders station durations and wired ages together in both directions', () => withClientsDom(() => {
	const m = offModel();
	for (const c of m.clients) c.connected = c.mac.endsWith('01') ? 120 : 10;
	const self = clientsPage(m, { kind: 'all' }).paint1();
	const order = () => self.el.tbody.children.map(tr => tr.getAttribute('data-mac').slice(-2));
	const seen = () => self.el.thead.find('vt-sort')[4].on.click();
	seen();
	assert.deepEqual(order(), [ '33', '02', '32', '01' ], '3, 10, 20 and 120 seconds');
	seen();
	assert.deepEqual(order(), [ '01', '32', '02', '33' ]);
	self.ui.filter = 'wifi';
	assert.deepEqual(rowsOf(self.paint1()).map(row => row.length), [ 5, 5 ]);
	assert.deepEqual(order(), [ '01', '02' ]);
	seen();
	assert.deepEqual(order(), [ '02', '01' ]);
	assert.deepEqual(self.ui.sorts.wifi, { key: 'name', dir: 1 });
	assert.deepEqual(self.ui.sorts.wired, { key: 'name', dir: 1 });
}));

test('All clients: wifi and wired filter by kind even when names and networks contain those words', () => withClientsDom(() => {
	const m = offModel(OFF_LEFT);
	Object.assign(m.clients[0], { name: 'wired-printer', ssid: 'wired', network: 'lab' });
	Object.assign(m.wiredHosts[0], { name: 'wifi-bridge', network: 'wi-fi' });
	const self = clientsPage(m, { kind: 'all' });
	const hits = q => {
		self.ui.filter = q;
		return self.paint1().el.tbody.children.map(tr => tr.getAttribute('data-mac').slice(-2));
	};
	assert.deepEqual(hits('wifi'), [ '02' ]);
	assert.deepEqual(hits('Wi-Fi'), [ '02' ]);
	assert.deepEqual(hits('WIRED'), [ '33' ]);
	assert.deepEqual(hits('wifi wired'), []);
	assert.deepEqual(hits('wired printer'), []);
	assert.deepEqual(hits('printer  WiFi'), [ '02' ]);
	assert.deepEqual(hits('wired 0000.5e00.5333'), [ '33' ]);
	assert.deepEqual(hits('wifi lab'), [ '02' ]);
	assert.deepEqual(hits('wifi-bridge'), [ '33' ]);
	assert.deepEqual(hits('wired-printer'), [ '02' ]);
	self.ui.kind = 'wifi';
	assert.deepEqual(hits('wired'), [ '02' ]);
	self.ui.kind = 'wired';
	assert.deepEqual(hits('wifi'), [ '33' ]);
}));

test('All clients: Link orders the displayed downlink alongside wired port speeds', () => withClientsDom(() => {
	const m = offModel();
	for (const c of m.clients) {
		c.tx = { rate: c.mac.endsWith('01') ? 25000 : 2400000 };
		c.rx = { rate: 1500000 };
	}
	const self = clientsPage(m, { kind: 'all' }).paint1();
	const link = () => self.el.thead.find('vt-sort')[1].on.click();
	const order = () => self.el.tbody.children.map(tr => tr.getAttribute('data-mac').slice(-2));
	link();
	assert.deepEqual(order(), [ '02', '32', '33', '01' ], '2.4 Gbit/s, two 1 Gbit/s ports, 25 Mbit/s');
	link();
	assert.deepEqual(order(), [ '01', '32', '33', '02' ]);
}));

test('Clients sort bar on narrow cards: order, direction, By network grouping and saved sorts per list', () => withClientsDom(() => {
	const box = { v: null };
	const savedStorage = global.window.localStorage, savedDocListen = global.document.addEventListener;
	global.window.localStorage = { getItem: k => k === 'vantage.sort.v1' ? box.v : null, setItem: (k, v) => { if (k === 'vantage.sort.v1') box.v = String(v); } };
	global.document.addEventListener = () => {};
	try {
		const m = offModel();
		/* two distinct networks on Wi-Fi and two on Wired */
		m.clients[0].network = 'lan'; m.clients[0].signal = -50;
		m.clients[1].network = 'guest'; m.clients[1].signal = -78;
		m.wiredHosts[0].network = 'lan'; m.wiredHosts[0].vlan = 3;
		m.wiredHosts[1].network = 'iot'; m.wiredHosts[1].vlan = 20;
		const self = Object.create(dview);
		self.el = {};
		self.ui = { sorts: { wifi: { key: 'name', dir: 1 }, wired: { key: 'name', dir: 1 }, all: { key: 'name', dir: 1 } }, kind: 'wifi', chip: 'all', filter: '', drawer: null };
		self.st = { staRates: {}, devRates: {}, gone: [], named: Object.create(null) };
		self.m = m;
		self.aliases = OFF_NAMES;
		self.quiet = {};
		self.lastRaw = {};
		m.clients.forEach(c => { c.exp = { score: 90, level: 'ok', grade: 'Excellent', reason: '', short: '' }; });
		self.buildClients();
		const insert = self.el.tbody.insertBefore.bind(self.el.tbody);
		self.el.tbody.insertBefore = (n, ref) => { if (self.el.tbody.childNodes.includes(n)) self.el.tbody.removeChild(n); n.parentNode = self.el.tbody; return insert(n, ref); };
		self.paintClients();

		const macs = () => self.el.tbody.children.filter(tr => !tr.classList.contains('vt-group')).map(tr => tr.getAttribute('data-mac').slice(-2));
		const groups = () => self.el.tbody.children.filter(tr => tr.classList.contains('vt-group')).map(tr => tr.find('vt-group-name')[0].textContent);

		assert.equal(self.el.sortBar.hidden, false);
		assert.deepEqual(self.el.sortSelect.children.map(o => o.getAttribute('value')), [ 'name', 'signal', 'ssid', 'rate', 'live', 'exp', 'time' ]);
		assert.equal(self.el.sortSelect.value, 'name');
		assert.equal(self.el.sortGroup.hidden, false, 'two Wi-Fi networks: By network shown');
		assert.equal(self.el.sortGroup.getAttribute('aria-pressed'), 'false');

		/* polling with the same columns does not rebuild the select options */
		const optsBefore = self.el.sortSelect.children.slice();
		self.paintClients();
		assert.ok(self.el.sortSelect.children.every((o, i) => o === optsBefore[i]), 'options preserved across polls');

		/* choose Signal from select -> strongest first (-50 before -78) */
		self.el.sortSelect.value = 'signal';
		self.el.sortSelect.on.change({ target: self.el.sortSelect });
		assert.deepEqual(self.ui.sorts.wifi, { key: 'signal', dir: -1 });
		assert.deepEqual(macs(), [ '01', '02' ]);
		assert.equal(self.el.sortDir.getAttribute('aria-label'), 'Descending, reverse order');

		/* flip direction -> weakest first */
		self.el.sortDir.on.click();
		assert.deepEqual(self.ui.sorts.wifi, { key: 'signal', dir: 1 });
		assert.deepEqual(macs(), [ '02', '01' ]);
		assert.equal(self.el.sortDir.getAttribute('aria-label'), 'Ascending, reverse order');

		/* toggle By network ON -> groups appear, select reflects Network, persisted to localStorage */
		self.el.sortGroup.on.click();
		assert.deepEqual(self.ui.sorts.wifi, { key: 'ssid', dir: 1 });
		assert.equal(self.el.sortSelect.value, 'ssid');
		assert.equal(self.el.sortGroup.getAttribute('aria-pressed'), 'true');
		assert.deepEqual(groups(), [ 'guest', 'lan' ]);
		assert.deepEqual(JSON.parse(box.v).wifi, { key: 'ssid', dir: 1 });

		/* flip direction while grouped -> reverses group order */
		self.el.sortDir.on.click();
		assert.deepEqual(groups(), [ 'lan', 'guest' ]);
		assert.equal(self.el.sortGroup.getAttribute('aria-pressed'), 'true');

		/* toggle By network OFF -> restores previous Signal ascending sort */
		self.el.sortGroup.on.click();
		assert.deepEqual(self.ui.sorts.wifi, { key: 'signal', dir: 1 });
		assert.equal(self.el.sortSelect.value, 'signal');
		assert.equal(self.el.sortGroup.getAttribute('aria-pressed'), 'false');
		assert.deepEqual(groups(), []);
		assert.deepEqual(macs(), [ '02', '01' ]);

		/* switch to Wired: options rebuild for Wired columns and Wired keeps its own sort */
		self.ui.kind = 'wired';
		self.paintClients();
		assert.deepEqual(self.el.sortSelect.children.map(o => o.getAttribute('value')), [ 'name', 'link', 'net', 'live', 'seen' ]);
		assert.equal(self.el.sortSelect.value, 'name');
		assert.equal(self.el.sortGroup.hidden, false);
		self.el.sortGroup.on.click();
		assert.deepEqual(self.ui.sorts.wired, { key: 'net', dir: 1 });
		assert.deepEqual(groups(), [ 'iot', 'lan' ]);
		assert.deepEqual(JSON.parse(box.v).wifi, { key: 'signal', dir: 1 }, 'Wi-Fi sort preserved in storage');

		/* single-network list hides By network */
		m.wiredHosts[1].network = 'lan'; m.wiredHosts[1].vlan = 3;
		self.paintClients();
		assert.equal(self.el.sortGroup.hidden, true);
		assert.deepEqual(groups(), []);

		/* Offline list hides the whole sort bar */
		self.markOffline(m, {}, null);
		self.ui.chip = 'offline';
		self.paintClients();
		assert.equal(self.el.sortBar.hidden, true);
	} finally {
		global.window.localStorage = savedStorage;
		global.document.addEventListener = savedDocListen;
	}
}));

test('offline: a quick filter beside the others, only while a named device is in neither list; its rows by name with the alias\'s name, icon and MAC', () => withClientsDom(() => {
	const m = offModel(OFF_LEFT);
	const self = clientsPage(m);
	self.el.filterBtn.focus = () => {};
	self.markOffline(m, {}, null);
	self.st.named['00:00:5e:00:53:01'] = { at: Date.now() - 90000, ip: '192.0.2.101' };
	self.markOffline(m, {}, null);
	self.paint1();
	assert.deepEqual(menuOf(self), [ 'All 1*', '5 GHz 1', 'Active 0', 'Weak signal 0', 'New 0', 'Offline 4' ], 'last in the menu, with how many; the Wi-Fi count is its own');
	assert.deepEqual(self.el.kinds.children.map(k => [ k.textContent, k.getAttribute('aria-pressed') ]), [ [ 'All2', 'false' ], [ 'Wi-Fi1', 'true' ], [ 'Wired1', 'false' ] ], 'in neither count');
	assert.equal(rowsOf(self).length, 1);
	/* All: the station and the wired host in one list, five cells each, as the header has them */
	self.el.kinds.children[0].on.click();
	assert.equal(self.ui.kind, 'all');
	assert.deepEqual(self.el.thead.find('vt-sort').map(n => n.children[0].textContent), [ 'Device', 'Link', 'Network', 'Live', 'Seen' ]);
	assert.equal(self.el.tbody.children.length, 2, 'both');
	assert.ok(self.el.tbody.children.every(tr => tr.children.length === 5));
	/* the cards' two extra lines for a station (app.css), on its rate and time cells only */
	assert.deepEqual(self.el.tbody.children.map(tr => tr.children.filter(td => td.classList.contains('vt-td-all')).map(td => td.classList.contains('vt-td-rate') ? 'rate' : 'time')),
		self.el.tbody.children.map(tr => tr.find('vt-td-rate').length ? [ 'rate', 'time' ] : []));
	assert.equal(self.el.count.textContent, '2 devices');
	self.ui.filter = '53:33';
	assert.equal(rowsOf(self.paint1()).length, 1, 'one search over both');
	/* an address without its colons, with dashes or in dotted groups; the kind as a word; a network a station is on */
	const hits = q => { self.ui.filter = q; return self.paint1().el.tbody.children.map(tr => tr.getAttribute('data-mac').slice(-2)); };
	assert.deepEqual([ '00005e005333', '00-00-5E-00-53-33', '0000.5e00.5333', '5e00 5333' ].map(hits), [ [ '33' ], [ '33' ], [ '33' ], [ '33' ] ]);
	assert.deepEqual([ '5333z', '00005e', '5e5' ].map(hits), [ [], [ '02', '33' ], [] ], 'digits of an address, four at least: three across a colon stay unfound, as before');
	assert.deepEqual([ 'wired', 'wifi', 'Wi-Fi', 'wired wifi' ].map(hits), [ [ '33' ], [ '02' ], [ '02' ], [] ]);
	const iot = Object.assign({}, m.clients[0], { network: 'iot' });
	self.ui.filter = 'iot';
	assert.equal(self.matches(iot), true, 'a station is found by its network too');
	self.ui.kind = 'wifi';
	assert.equal(hits('wired').length, 0, 'the kind words are the list of both');
	self.ui.kind = 'all';
	self.ui.filter = '';
	self.el.kinds.children[2].on.click();
	assert.equal(self.paint1().el.tbody.children.length, 1);
	Object.assign(self, { picked: 0 }).ui.kind = 'wifi';
	self.paint1();
	/* picked: the named devices that are in neither list */
	pickFilter(self, 'Offline');
	assert.deepEqual([ self.ui.chip, self.picked ], [ 'offline', 1 ]);
	assert.deepEqual(rowsOf(self), [
		[ 'attic cameraAlias00:00:5E:00:53:C2', '—', '—' ],
		[ 'Den speakerAlias00:00:5E:00:53:C1', '192.0.2.61', '—' ],
		[ 'LaptopAlias00:00:5E:00:53:01', '192.0.2.101', '1 min ago' ],
		[ 'NASAlias00:00:5E:00:53:32', '192.0.2.132', '—' ]
	], 'by name; the address and the last seen only where still known');
	const rows = self.el.tbody.children;
	assert.deepEqual(rows.map(tr => tr.getAttribute('data-mac')), [ '00:00:5e:00:53:c2', '00:00:5e:00:53:c1', '00:00:5e:00:53:01', '00:00:5e:00:53:32' ]);
	assert.ok(rows.every(tr => tr.classList.contains('vt-row-off') && !tr.classList.contains('vt-row-gone')));
	/* the alias's icon, or the one guessed from its name as for a connected device; dimmed like one that left */
	assert.deepEqual(m.offline.map(c => c.icon), [ 'camera', 'speaker', 'laptop', 'device' ]);
	assert.ok(rows.every(tr => tr.find('vt-av')[0].classList.contains('vt-av-gone')));
	/* what is not known is marked, so a card leaves its line out (app.css) */
	assert.deepEqual(rows.map(tr => tr.children.slice(1).map(td => td.classList.contains('vt-td-none'))), [ [ true, true ], [ false, true ], [ false, false ], [ false, true ] ]);
	assert.deepEqual(rows[0].children.map(td => td.getAttribute('data-title')), [ 'Device', 'Last address', 'Last seen' ]);
	/* its header: labels, no sorting (the list is by name), whatever the lists' own picks are */
	assert.deepEqual(self.el.thead.find('vt-label').map(n => n.textContent), [ 'Device', 'Last address', 'Last seen' ]);
	assert.equal(self.el.thead.all().filter(n => n.tag === 'button').length, 0);
	self.ui.sorts.wifi = { key: 'signal', dir: -1 };
	assert.deepEqual(rowsOf(self.paint1()).map(r => r[0].split('Alias')[0]), [ 'attic camera', 'Den speaker', 'Laptop', 'NAS' ]);
	assert.deepEqual(self.ui.sorts.wifi, { key: 'signal', dir: -1 }, 'the Wi-Fi list keeps its own');
	/* the tag in the search box, its own count, and neither Wi-Fi nor Wired pressed */
	assert.deepEqual([ self.el.filterTag.hidden, self.el.filterTag.textContent, self.el.count.textContent, self.el.count.hidden ], [ false, 'Offline', '4 devices', false ]);
	assert.deepEqual(self.el.kinds.children.map(k => k.getAttribute('aria-pressed')), [ 'false', 'false', 'false' ]);
	assert.deepEqual(menuOf(self).slice(-1), [ 'Offline 4*' ]);
	/* the search finds them by name, MAC and address */
	for (const [ q, want ] of [ [ 'den', [ 'Den speaker' ] ], [ '53:c2', [ 'attic camera' ] ], [ '192.0.2.1', [ 'Laptop', 'NAS' ] ], [ 'nothing', [] ] ]) {
		self.ui.filter = q;
		assert.deepEqual(rowsOf(self.paint1()).map(r => r[0].split('Alias')[0]), want, q);
	}
	assert.equal(self.el.count.textContent, '0 of 4');
	assert.equal(self.el.clientsEmpty.hidden, false);
	assert.match(self.el.clientsEmpty.textContent, /No clients match “nothing”/);
	self.ui.filter = '';
	/* a row opens the device's details */
	const opened = [];
	self.openDrawer = (kind, id) => opened.push([ kind, id ]);
	self.paint1().el.tbody.children[1].on.click();
	assert.deepEqual(opened, [ [ 'client', '00:00:5e:00:53:c1' ] ]);
	/* a click on Wi-Fi, the list it came from, goes back to it */
	self.el.kinds.children[1].on.click();
	assert.deepEqual([ self.ui.kind, self.ui.chip, rowsOf(self).length, self.el.kinds.children[1].getAttribute('aria-pressed') ], [ 'wifi', 'all', 1, 'true' ]);
	/* the wired list has the filter too */
	self.ui.kind = 'wired';
	assert.deepEqual(menuOf(self.paint1()), [ 'All 1*', 'Offline 4' ]);
	/* the last one comes back: no filter, and a page that was on it is on the whole list again */
	self.ui.chip = 'offline';
	self.m = offModel({ aliases: { '00:00:5e:00:53:01': OFF_NAMES['00:00:5e:00:53:01'], '00:00:5e:00:53:32': OFF_NAMES['00:00:5e:00:53:32'] } });
	self.m.clients.forEach(c => { c.exp = { score: 90, level: 'ok', grade: 'Excellent', reason: '', short: '' }; });
	assert.deepEqual(self.m.offline, []);
	self.paint1();
	assert.deepEqual([ self.ui.chip, menuOf(self) ], [ 'all', [ 'All 2*', 'lan1 1', 'lan2 1' ] ]);
	assert.ok(rowsOf(self).every(r => r.length === 5), 'the wired list\'s own rows');
	/* a port named meanwhile: the menu that is there takes the name, as it takes new counts */
	const items = self.el.filterMenu.children.slice();
	for (const n of items) n.querySelector = sel => n.find(sel.slice(1))[0];
	self.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan1', name: 'Office' } ]);
	self.paintClients();
	assert.deepEqual(menuOf(self), [ 'All 2*', 'Office 1', 'lan2 1' ]);
	assert.ok(self.el.filterMenu.children.every((n, i) => n === items[i]), 'in place: not rebuilt');
}));

/* a poll changes a row's rate, its time and when it was last heard: only those parts are built again,
   not every cell of every row */
test('clients: a poll that changes only a rate keeps the row\'s other cells; its Live cell has the new rate', () => withClientsDom(() => {
	const self = clientsPage(offModel(OFF_LEFT));
	self.paint1();
	const tr = self.el.tbody.children[0], cells = tr.children.slice(), live = () => tr.find('vt-live-total')[0].textContent;
	const bar = () => tr.find('vt-mini-fill')[0].style.width;
	assert.deepEqual([ live(), bar() ], [ '—', '0.00%' ]);
	self.st.staRates[tr.getAttribute('data-mac')] = { rx: 8000, tx: 16000 };
	self.paint1();
	assert.equal(self.el.tbody.children[0], tr, 'the row');
	assert.deepEqual(tr.children.map((td, i) => td === cells[i]), [ true, true, true, true, true, true, true ], 'every cell kept');
	assert.deepEqual([ live(), bar() ], [ '24.0 kbit/s', '100.00%' ], 'the new rate, and its bar as wide as the busiest');
}));

test('offline: counted nowhere else: not as a client, in no health check, in no talker', () => withFakeDom(() => {
	const insight = load('vantage.insight');
	const m = offModel(OFF_LEFT), bare = offModel(Object.assign({ aliases: {} }, OFF_LEFT));
	assert.equal(m.offline.length, 4);
	assert.deepEqual([ m.clients.length, m.wiredHosts.length ], [ bare.clients.length, bare.wiredHosts.length ]);
	const live = { cpu: { pct: 5, cores: [ 1 ] } };
	assert.deepEqual(insight.health(m, live), insight.health(bare, live));
	const self = Object.create(dview);
	self.m = m;
	self.st = { summary: { level: 'ok', headline: 'x' }, staRates: { '00:00:5e:00:53:01': { rx: 9e6, tx: 9e6 }, '00:00:5e:00:53:c1': { rx: 9e6, tx: 9e6 } },
		devRates: { lan2: { rx: 9e6, tx: 9e6 }, lan1: { rx: 1000, tx: 1000 } } };
	assert.deepEqual(self.talkers(m).map(x => x.mac), [ '00:00:5e:00:53:33' ], 'the host that is there, not the names that are not');
	self.el = { orb: {}, headline: new FNode('div'), subline: new FNode('div') };
	self.board = {};
	global.document.documentElement = { setAttribute() {} };
	self.paintHead();
	assert.match(self.el.subline.textContent, /1 local Wi-Fi client$/);
}));

test('offline: its details show what is known, in the drawer\'s style, and rename or remove the name with the control a connected client has', () => withFakeDom(() => {
	const savedL = global.L;
	const required = [];
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/'), require: name => { required.push(name); return new Promise(() => {}); } };
	try {
		const vendor = k => k === '00:00:5E' ? 'Example Corp' : null;
		const m = offModel(Object.assign({ vendor }, OFF_LEFT));
		const self = Object.create(dview);
		Object.assign(self, { m, st: { staRates: {}, devRates: {}, clientHist: {}, gone: [], named: Object.create(null), oui: { lookup: vendor } }, ui: {}, el: {}, quiet: {}, aliases: OFF_NAMES, canWrite: true });
		self.st.named['00:00:5e:00:53:01'] = { at: Date.now() - 125000, ip: '192.0.2.101' };
		self.markOffline(m, {}, null);
		const tree = list => { const n = new FNode('x'); append(n, list); return n; };
		const renamed = [];
		self.startRename = c => renamed.push(c);
		/* seen while the page was open */
		const d = self.drawerClient('00:00:5e:00:53:01'), body = tree(d.body), title = tree(d.title);
		assert.equal(title.find('vt-drawer-name')[0].textContent, 'Laptop');
		assert.equal(title.find('vt-drawer-sub')[0].textContent, 'Alias00:00:5E:00:53:01');
		assert.ok(title.find('vt-av')[0].classList.contains('vt-av-gone'));
		assert.equal(body.find('vt-banner')[0].textContent, 'Not connected right now. A wired device that stays quiet is forgotten after about five minutes.');
		assert.deepEqual(body.find('vt-kv').map(k => k.children[0].textContent), [ 'MAC address', 'Address type', 'Last address', 'Last seen', 'Name from' ]);
		const value = label => body.find('vt-kv').filter(k => k.children[0].textContent === label)[0].children[1].textContent;
		assert.deepEqual([ value('MAC address'), value('Address type'), value('Last address'), value('Name from') ],
			[ '00:00:5E:00:53:01', 'Globally unique · Example Corp', '192.0.2.101', 'Your name for this device' ]);
		assert.match(value('Last seen'), /^2 min ago\d/, 'how long ago, and the time');
		assert.equal(body.find('vt-rename-slot').length, 1);
		assert.equal(self.el.renameSlot, body.find('vt-rename-slot')[0], 'the slot the rename control fills');
		/* the one rename control: the button hands the device to startRename, as a connected client's does */
		const btn = body.find('vt-dactions')[0].children.filter(n => n.tag === 'button');
		assert.deepEqual(btn.map(b => b.textContent), [ 'Rename' ]);
		btn[0].on.click();
		assert.deepEqual(renamed.map(c => [ c.mac, c.alias ]), [ [ '00:00:5e:00:53:01', 'Laptop' ] ], 'with its MAC and its name: Save renames, Remove name removes');
		/* never seen by this page, no address: only what the name gives */
		const camera = tree(self.drawerClient('00:00:5e:00:53:c2').body);
		assert.deepEqual(camera.find('vt-kv').map(k => k.children[0].textContent), [ 'MAC address', 'Address type', 'Name from' ]);
		/* no link to any page, nothing of a station or a port */
		for (const t of [ body, camera ]) {
			assert.ok(!t.all().some(n => n.tag === 'a'));
			assert.doesNotMatch(t.textContent, /Signal|Port|Traffic|Experience|dBm/);
		}
		/* a login that may not name devices: no button */
		self.canWrite = false;
		assert.deepEqual(tree(self.drawerClient('00:00:5e:00:53:c2').body).find('vt-dactions')[0].children, []);
		/* the vendor table is asked for when these details need it, once, and not behind a private address */
		assert.deepEqual(required, []);
		self.st.oui = null;
		const priv = offModel(Object.assign({}, OFF_LEFT, { aliases: { '02:00:5e:00:53:c9': { sid: 'x', name: 'Guest phone' } } }));
		self.m = priv;
		self.markOffline(priv, {}, null);
		assert.match(tree(self.drawerClient('02:00:5e:00:53:c9').body).textContent, /Private address \(randomised by the device\)/);
		assert.deepEqual(required, []);
		self.m = offModel(OFF_LEFT);
		self.markOffline(self.m, {}, null);
		assert.match(tree(self.drawerClient('00:00:5e:00:53:c2').body).textContent, /Address typeGlobally uniqueName from/, 'until it is there: no vendor');
		self.drawerClient('00:00:5e:00:53:c2');
		assert.deepEqual(required, [ 'vantage.oui' ]);
		/* a station that left a moment ago keeps the details of its last sample (as before), its name's rename with them */
		self.st.gone = [ { client: { mac: '00:00:5e:00:53:c1', name: 'Den speaker', plainName: 'Den speaker', alias: 'Den speaker', nameSource: 'alias', nameSourceLabel: 'Alias', secondary: '192.0.2.61', macLabel: '00:00:5E:00:53:C1',
			signal: -60, level: { word: 'Good' }, exp: { score: 90, level: 'ok', grade: 'Excellent', reason: '', factors: [] }, band: '5g', ssid: 'Home', ips: [] }, at: Date.now() - 5000 } ];
		assert.match(tree(self.drawerClient('00:00:5e:00:53:c1').body).textContent, /^Disconnected/);
		/* a MAC with no name and in no list: as before */
		assert.match(tree(self.drawerClient('00:00:5e:00:53:ee').body).textContent, /Not connected/);
		/* one way to save a name */
		const src = dashboardSources();
		assert.equal([ ...src.matchAll(/callSetAlias\(/g) ].length, 1);
		assert.equal([ ...src.matchAll(/self\.saveAlias\(/g) ].length, 1, 'only the rename control saves');
		assert.equal([ ...src.matchAll(/self\.startRename\(c\)/g) ].length, 3, 'a station\'s, a wired host\'s and an offline device\'s button');
	} finally { global.L = savedL; }
}));

/* ---------------------------------- "What's new", once after an upgrade */

const NEWS_SRC = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
/* the version this dashboard has, whatever a release makes it, one from before and one from after */
const NEWS_NOW = /^var VERSION = '([^']+)';/m.exec(NEWS_SRC)[1], NEWS_OLD = '0.9.9', NEWS_LATER = '9999.0.0';
const NEWS_KEY = 'vantage.seen.v1';
const NEWS_LINK = 'https://github.com/anothaDev/luci-theme-vantage/blob/v' + NEWS_NOW + '/CHANGELOG.md';
/* this browser's localStorage, over what it keeps */
const kept = store => ({
	getItem: k => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
	setItem: (k, v) => { store[k] = String(v); }
});
/* one load of the dashboard (inside withFakeDom): the line as render() gets it, '' for none */
function newsLoad(storage) {
	const self = Object.create(dview);
	self.el = { layoutBtn: { focused: 0, focus() { this.focused++; } } };
	global.window.localStorage = storage;
	const line = self.buildNews();
	return { self, line, link: line && line.all().find(n => n.tag === 'a'), close: line && line.all().find(n => n.tag === 'button') };
}

test('what\'s new: nothing on a first visit; once another version was kept, one line at every load until it is closed', () => withFakeDom(() => {
	const store = {};
	/* a first visit only notes the version */
	assert.equal(newsLoad(kept(store)).line, '');
	assert.deepEqual(store, { [NEWS_KEY]: NEWS_NOW });
	assert.equal(newsLoad(kept(store)).line, '', 'the same version at the next load: nothing');
	/* after an upgrade */
	store[NEWS_KEY] = NEWS_OLD;
	let p = newsLoad(kept(store));
	assert.equal(p.line.getAttribute('class'), 'vt-banner vt-banner-muted vt-news', 'in the look of the details\' notes');
	assert.equal(p.line.textContent, 'Vantage ' + NEWS_NOW + ': what\'s new', 'one line');
	assert.equal(p.link.textContent, p.line.textContent, 'all of it the link');
	assert.deepEqual(p.link.attrs, { 'class': 'vt-link', 'href': NEWS_LINK, 'target': '_blank', 'rel': 'noopener noreferrer' });
	assert.deepEqual(Object.keys(p.link.on).sort(), [ 'auxclick', 'click' ]);
	assert.equal(p.close.getAttribute('type'), 'button');
	assert.equal(p.close.getAttribute('aria-label'), 'Close');
	/* an info sign and a cross; no check mark */
	const drawn = p.line.all().filter(n => n.tag === 'path').map(n => n.getAttribute('d'));
	assert.equal(drawn.length, 4, 'the info sign\'s three strokes and the cross');
	assert.ok(!drawn.includes('M5 12.5l4.5 4.5L19 7.5'));
	assert.equal(store[NEWS_KEY], NEWS_OLD, 'showing it keeps nothing');
	/* left alone: there again at the next load */
	p = newsLoad(kept(store));
	assert.ok(p.line && !p.line.hidden);
	/* closed: gone at once, and for good */
	p.close.on.click();
	assert.equal(p.line.hidden, true);
	assert.equal(store[NEWS_KEY], NEWS_NOW);
	assert.equal(p.self.el.layoutBtn.focused, 1, 'the focus moves on to Customize, not to nowhere');
	assert.equal(newsLoad(kept(store)).line, '', 'never again');
	/* until the version changes again; a later one kept (a downgrade) differs too */
	store[NEWS_KEY] = NEWS_LATER;
	assert.ok(newsLoad(kept(store)).line);
}));

test('what\'s new: following the link is reading it, by a click or a middle click; the context menu\'s button is not', () => withFakeDom(() => {
	for (const [ on, button, read ] of [ [ 'click', 0, true ], [ 'auxclick', 1, true ], [ 'auxclick', 2, false ] ]) {
		const store = { [NEWS_KEY]: NEWS_OLD }, p = newsLoad(kept(store)), what = on + ' ' + button;
		let stopped = 0;
		p.link.on[on]({ type: on, button, preventDefault() { stopped++; } });
		assert.equal(stopped, 0, what + ': the browser opens the link itself');
		assert.equal(p.line.hidden === true, read, what);
		assert.equal(store[NEWS_KEY], read ? NEWS_NOW : NEWS_OLD, what);
		assert.equal(p.self.el.layoutBtn.focused, 0, what);
		assert.equal(newsLoad(kept(store)).line === '', read, what + ': at the next load');
	}
}));

test('what\'s new: what is kept is a version or counts as nothing kept; a browser that keeps nothing never shows the line', () => withFakeDom(() => {
	for (const junk of [ '', '1', 'v1.0.20', '1.0.20-r1', '1.0.20 ', ' 1.0.20', '1.0.20\n', '1..20', '1.2.3.4.5', '12345.0', 'null', '{"v":"1.0.20"}', '<b>1.0.20</b>', 'javascript:1.0' ]) {
		const store = { [NEWS_KEY]: junk };
		assert.equal(newsLoad(kept(store)).line, '', JSON.stringify(junk));
		assert.equal(store[NEWS_KEY], NEWS_NOW, JSON.stringify(junk) + ': this version is kept in its place');
	}
	/* no storage, or one that refuses: no line and no error, at any load */
	const refuse = () => { throw new Error('SecurityError'); };
	for (const storage of [ undefined, null, {}, { getItem: refuse, setItem: refuse }, { getItem: () => null, setItem: refuse } ])
		for (let load = 0; load < 2; load++) assert.equal(newsLoad(storage).line, '');
	Object.defineProperty(global.window, 'localStorage', { get: refuse, set() {}, configurable: true });
	assert.equal(Object.assign(Object.create(dview), { el: {} }).buildNews(), '', 'storage switched off in the browser');
	delete global.window.localStorage;
	/* it reads but cannot write: the line closes for this page and comes back with the next */
	const store = { [NEWS_KEY]: NEWS_OLD }, readOnly = { getItem: kept(store).getItem, setItem: refuse };
	const p = newsLoad(readOnly);
	assert.doesNotThrow(() => p.close.on.click());
	assert.equal(p.line.hidden, true);
	assert.ok(newsLoad(readOnly).line);
}));

test('what\'s new: the link is a constant, the changelog as tagged for this version; nothing is asked for it', () => {
	const src = NEWS_SRC;
	/* written out, as check_dom_sinks.js takes no URL put together from parts: a release bumps it with VERSION */
	assert.equal(/^var NEWS_URL = '([^']+)';$/m.exec(src)[1], NEWS_LINK, 'NEWS_URL is not this VERSION\'s: bump the two together');
	/* a version is plain digits and dots, this one and a kept one alike, or there is no line */
	const form = new RegExp(/^var VERSION_FORM = \/(.+)\/;$/m.exec(src)[1]);
	assert.ok(form.test(NEWS_NOW), 'VERSION is two to four dotted numbers');
	for (const odd of [ '1', '1.', '.1', '1.0.21-r1', '1.0.21rc1', '1.0.21/../..', '1.0.21#x', '1.0.21?x', '1.0 .21', '1.0.21.0.0', '12345.1', '１.０' ])
		assert.ok(!form.test(odd), odd);
	assert.match(src, /function newsDue\(\) \{\n\tif \(!VERSION_FORM\.test\(VERSION\)\) return false;/);
	assert.match(src, /return typeof v === 'string' && VERSION_FORM\.test\(v\) \? v : null;/);
	/* the constant is used once, as it is, and what is kept never reaches the page: it is only compared */
	assert.equal(src.split('NEWS_URL').length - 1, 2, 'defined, and the link\'s href');
	assert.equal(src.split('readSeen()').length - 1, 2, 'defined, and read by newsDue');
	assert.match(src, /var seen = readSeen\(\);\n\tif \(seen === null\) writeSeen\(VERSION\);\n\treturn seen !== null && seen !== VERSION;/);
	/* nothing is asked of anyone: the dashboard fetches its own package's files, as before */
	assert.deepEqual([ ...src.matchAll(/(?<![.\w])fetch\(([^,)]+)/g) ].map(m => m[1]), [ "L.resource('vantage/app.css'", "L.resource('menu-vantage.js'" ]);
	assert.doesNotMatch(src, /XMLHttpRequest|sendBeacon|new Image\b|EventSource|WebSocket|'ping'/);
});

test('what\'s new: above the head and outside the grid, which is all the layout measures', () => {
	const src = dashboardSources();
	/* the first thing in the page's body, before the head, the health cards, Customize's bar and the grid */
	assert.match(src, /E\('div', \{ 'class': 'vt-body' \}, \[\n\t\t\t\tthis\.buildNews\(\),\n\t\t\t\tthis\.buildHead\(\),\n\t\t\t\tthis\.el\.health = [^\n]+\n\t\t\t\tthis\.buildEditBar\(\),\n\t\t\t\tthis\.el\.grid = E\('div', \{ 'class': 'vt-grid vt-grid-wait' \}, \[\]\.concat\(this\.buildTiles\(\)\)\)\n/);
	assert.equal(src.split('this.buildNews()').length - 1, 1);
	/* the layout, the drag and the resize watch read the grid and its tiles, never the line */
	const part = (from, to) => { const a = src.indexOf(from), b = src.indexOf(to, a); assert.ok(a > 0 && b > a, from.trim()); return src.slice(a, b); };
	const layoutCode = part('\tdoLayout: function() {', '\tsetLayout: function(list) {') + part('\tdragStart: function(id, ev) {', '\tdragEnd: function(cancel) {');
	assert.doesNotMatch(layoutCode, /news|vt-body|\.el\.root\.(getBoundingClientRect|client|offset)/);
	assert.match(layoutCode, /var width = grid\.clientWidth;/);
	assert.match(layoutCode, /var nat = tiles\[e\.id\]\.getBoundingClientRect\(\)\.height;/);
	assert.match(src, /var ro = new ResizeObserver\(function\(\) \{ self\.scheduleLayout\(\); \}\);\n\t\t\tro\.observe\(this\.el\.grid\);/);
	/* the banner as it is, at the height of its close button: no colour of its own */
	const css = fs.readFileSync(path.join(RES, 'vantage/app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
	const own = [ ...css.matchAll(/([^{}]+)\{([^{}]*)\}/g) ].map(m => ({ sel: m[1].trim(), body: m[2] })).filter(r => /\.vt-news\b/.test(r.sel));
	assert.deepEqual(own.map(r => r.sel), [ '.vt-app .vt-banner.vt-news', '.vt-app .vt-news .vt-link', '.vt-app .vt-news .vt-icon-action' ]);
	for (const r of own) assert.doesNotMatch(r.body, /(^|[;\s])(color|background(-color)?|border(-color)?|box-shadow|fill|stroke|height)\s*:/, r.sel);
});

/* ------------------------------------------- Copy buttons in the details */

test('copy: the clipboard in a secure context, else the value selected and execCommand, else left selected to copy by hand', async () => {
	/* Node has a navigator of its own, as a getter */
	const NAMES = [ 'window', 'navigator', 'document' ];
	const saved = NAMES.map(n => Object.getOwnPropertyDescriptor(globalThis, n));
	const put = (n, value) => Object.defineProperty(globalThis, n, { value, configurable: true, writable: true });
	const run = async (secure, clip, exec) => {
		const used = [], node = { id: 'value' };
		const sel = { ranges: [], removeAllRanges() { used.push('clear'); this.ranges = []; }, addRange(r) { used.push('select ' + r.of.id); this.ranges.push(r); } };
		put('window', { isSecureContext: secure, getSelection: () => sel });
		put('navigator', clip ? { clipboard: { writeText: t => { used.push('clip ' + t); return clip === 'ok' ? Promise.resolve() : Promise.reject(new Error('denied')); } } } : {});
		put('document', { createRange: () => ({ selectNodeContents(n) { this.of = n; } }), execCommand: c => { used.push('exec ' + c); if (exec === 'throw') throw new Error('no'); return exec; } });
		const ok = await view.copyText('192.0.2.7', node);
		return { ok, used, selected: sel.ranges.length };
	};
	try {
		assert.deepEqual(await run(true, 'ok', true), { ok: true, used: [ 'clip 192.0.2.7' ], selected: 0 }, 'nothing selected, the focus never moved');
		/* plain HTTP: no clipboard API; the value's own text is selected, copied, and let go */
		assert.deepEqual(await run(false, 'ok', true), { ok: true, used: [ 'clear', 'select value', 'exec copy', 'clear' ], selected: 0 });
		assert.deepEqual(await run(true, null, true), { ok: true, used: [ 'clear', 'select value', 'exec copy', 'clear' ], selected: 0 }, 'a secure page without the API');
		/* the clipboard refuses: the same way out */
		assert.deepEqual(await run(true, 'no', true), { ok: true, used: [ 'clip 192.0.2.7', 'clear', 'select value', 'exec copy', 'clear' ], selected: 0 });
		/* neither works: said so, and the text stays selected */
		assert.deepEqual(await run(false, null, false), { ok: false, used: [ 'clear', 'select value', 'exec copy' ], selected: 1 });
		assert.deepEqual(await run(false, null, 'throw'), { ok: false, used: [ 'clear', 'select value', 'exec copy' ], selected: 1 });
		assert.equal((await run(false, null, 'yes')).ok, false, 'only true is a copy');
	} finally {
		NAMES.forEach((n, i) => { if (saved[i]) Object.defineProperty(globalThis, n, saved[i]); else delete globalThis[n]; });
	}
});

/* the fake DOM for a test that awaits: put back when the test ends */
function fakeDom(t) {
	const fake = withFakeDom(() => ({ E: global.E, document: global.document, window: global.window }));
	const saved = { E: global.E, document: global.document, window: global.window, L: global.L, now: Date.now };
	Object.assign(global, fake, { L: { url: (...p) => '/cgi-bin/luci/' + p.join('/') } });
	t.after(() => { Date.now = saved.now; delete saved.now; Object.assign(global, saved); });
	return fake.window;
}

test('copy button: a real button named after what it copies; it reads "Copied" for a moment, on a button a poll rebuilt too, and a screen reader is told', async t => {
	const win = fakeDom(t), timers = [], copied = [];
	let now = 1e12, result = true;
	Date.now = () => now;
	win.setTimeout = (fn, ms) => { timers.push({ fn, ms }); };
	const fire = ms => timers.splice(0).filter(x => x.ms === ms || (timers.push(x), false)).forEach(x => x.fn());
	const settle = () => new Promise(r => setImmediate(r));
	const self = Object.create(dview);
	const body = new FNode('div'), say = new FNode('span');
	body.querySelectorAll = sel => body.find(sel.slice(1));
	self.el = { drawerBody: body, drawerSay: say };
	self.copyText = (text, node) => { copied.push([ text, node.textContent ]); return Promise.resolve(result); };
	/* the details as a poll builds them: an address with its prefix length, and a MAC */
	const build = () => { body.childNodes = []; body.appendChild(self.addrLine('192.0.2.7/24')); body.appendChild(self.copyLine('00:00:5E:00:53:01')); return body.find('vt-copy'); };
	let [ addr, mac ] = build();
	assert.deepEqual([ addr.tag, addr.getAttribute('type'), addr.getAttribute('class') ], [ 'button', 'button', 'vt-btn vt-btn-ghost vt-copy' ]);
	assert.deepEqual([ addr.textContent, mac.textContent ], [ 'Copy 192.0.2.7', 'Copy 00:00:5E:00:53:01' ], 'the name says what is copied');
	assert.deepEqual(addr.children.map(n => [ n.getAttribute('class'), n.textContent ]), [ [ 'vt-copy-label', 'Copy' ], [ 'vt-sr', ' 192.0.2.7' ] ], 'the label, and the value for a screen reader');
	assert.equal(body.children[0].textContent, '192.0.2.7/24Copy 192.0.2.7', 'the line shows the prefix length');
	assert.equal(say.textContent, '');

	addr.on.click();
	await settle();
	assert.deepEqual(copied, [ [ '192.0.2.7', '192.0.2.7' ] ], 'the address without its prefix length, from a node that holds just that');
	assert.deepEqual([ addr.textContent, mac.textContent ], [ 'Copied 192.0.2.7', 'Copy 00:00:5E:00:53:01' ]);
	fire(30);
	assert.equal(say.textContent, 'Copied', 'the drawer\'s status line');
	/* a poll rebuilds the details within the moment: the new button reads the same */
	now += 1500;
	[ addr, mac ] = build();
	assert.deepEqual([ addr.textContent, mac.textContent ], [ 'Copied 192.0.2.7', 'Copy 00:00:5E:00:53:01' ]);
	/* the moment is over: the button on the page, rebuilt or not, reads Copy again */
	now += 500;
	fire(2000);
	assert.deepEqual([ addr.textContent, mac.textContent, self.copied ], [ 'Copy 192.0.2.7', 'Copy 00:00:5E:00:53:01', null ]);
	assert.equal(build()[0].textContent, 'Copy 192.0.2.7');

	/* a poll rebuilt the details between the click and the clipboard's answer: the button that is there now says it,
	   not only the one that was clicked and is gone */
	now += 5000;
	let answer;
	self.copyText = () => new Promise(r => { answer = r; });
	[ addr, mac ] = build();
	mac.on.click();
	const gone = mac;
	[ addr, mac ] = build();
	assert.equal(mac.textContent, 'Copy 00:00:5E:00:53:01', 'no answer yet');
	answer(true);
	await settle();
	assert.deepEqual([ gone.textContent, mac.textContent, addr.textContent ], [ 'Copied 00:00:5E:00:53:01', 'Copied 00:00:5E:00:53:01', 'Copy 192.0.2.7' ]);
	now += 2000;
	fire(2000);
	fire(30);
	assert.equal(mac.textContent, 'Copy 00:00:5E:00:53:01');
	self.copyText = (text, node) => { copied.push([ text, node.textContent ]); return Promise.resolve(result); };

	/* a copy that did not work says so, with no mark either */
	result = false;
	[ addr, mac ] = build();
	mac.on.click();
	await settle();
	fire(30);
	assert.deepEqual([ mac.textContent, say.textContent ], [ 'Not copied 00:00:5E:00:53:01', 'Not copied' ]);
	/* a second copy before the first one's moment is over keeps its own moment */
	result = true;
	now += 1000;
	addr.on.click();
	await settle();
	now += 1000;
	timers.splice(0).filter(x => x.ms === 2000)[0].fn();
	assert.equal(addr.textContent, 'Copied 192.0.2.7', 'the first copy\'s timer leaves the second alone');
	assert.deepEqual(copied.map(c => c[0]), [ '192.0.2.7', '00:00:5E:00:53:01', '192.0.2.7' ]);
	for (const word of [ 'Copy', 'Copied', 'Not copied' ]) assert.doesNotMatch(word, /[✓✔✅☑]/);
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.doesNotMatch(src.slice(src.indexOf('copyText: function'), src.indexOf('drawerWho: function')), /[✓✔✅☑]|icon\(/, 'no check mark, no icon');
});

test('copy buttons: the MAC and each IP address in a client\'s, a wired host\'s and the uplink\'s details; none where there is no value', t => {
	fakeDom(t);
	const m = apModel(null);
	const self = Object.assign(Object.create(dview), { m, st: { staRates: {}, devRates: {}, clientHist: {}, gone: [], uplinkRate: null, hist: { net: {} } }, ui: {}, el: {}, quiet: {}, canWrite: false });
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const names = n => n.find('vt-copy').map(b => b.textContent);
	const sta = m.clients[0], host = m.wiredHosts.filter(h => h.ips.length)[0];
	/* a station the host hints give no address: its MAC only */
	assert.deepEqual(names(tree(self.drawerClient(sta.mac).body)), [ 'Copy 00:00:5E:00:53:01' ]);
	sta.ips = [ '192.0.2.50', '2001:db8::50' ];
	const client = tree(self.drawerClient(sta.mac).body);
	assert.deepEqual(names(client), [ 'Copy 00:00:5E:00:53:01', 'Copy 192.0.2.50', 'Copy 2001:db8::50' ]);
	assert.match(client.textContent, /MAC address00:00:5E:00:53:01Copy 00:00:5E:00:53:01Address type/, 'on the value\'s own line');
	assert.deepEqual(names(tree(self.drawerWired(host).body)), [ 'Copy 00:00:5E:00:53:31', 'Copy 192.0.2.131' ]);
	/* the uplink: its addresses without their prefix lengths, the gateway, each DNS server */
	Object.assign(m.uplink, { ipv6: [ '2001:db8:7::5/64' ], dns: [ '203.0.113.53', '2001:db8::53' ] });
	const up = tree(self.drawerUplink('').body);
	assert.deepEqual(names(up), [ 'Copy 203.0.113.2', 'Copy 2001:db8:7::5', 'Copy 192.0.2.10', 'Copy 203.0.113.53', 'Copy 2001:db8::53' ]);
	assert.match(up.textContent, /IPv4203\.0\.113\.2\/24Copy 203\.0\.113\.2IPv62001:db8:7::5\/64Copy/, 'shown with the length');
	Object.assign(m.uplink, { ipv4: [], ipv6: [], gateway: null, dns: [] });
	const bare = tree(self.drawerUplink('').body);
	assert.deepEqual(names(bare), []);
	assert.match(bare.textContent, /IPv4—IPv6—/, 'a dash as before');
	for (const d of [ client, up ]) assert.ok(d.find('vt-copy').every(b => b.tag === 'button' && b.getAttribute('type') === 'button'));
});

/* --------------------------- from the review of the 1.1 batch: the wiring */

test('WireGuard: a poll\'s answer reaches the tile through the page\'s own state', () => {
	const saved = { window: global.window, L: global.L, document: global.document };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} }, setTimeout: () => 0 };
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { env: {}, resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	try {
		const self = Object.create(dview);
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		const raw = t => ({ at: t, info: { localtime: t / 1000 }, stat: '', ifaces: [], wifi: null, hints: {}, thermal: [], fdb: [], assoc: {}, hapd: {}, hapdStatus: {}, iwinfo: {}, devs: {},
			wg: { reply: WG_SEVEN(), at: t } });
		self.ingest(Object.assign(raw(WG_T * 1000 - 5000), { wg: null }));
		assert.equal(self.m.wg, false, 'a page that has seen no tunnel has no tile');
		self.ingest(raw(WG_T * 1000));
		assert.equal(self.m.wg, true, 'the poll\'s answer makes the tile exist');
		assert.deepEqual(self.st.wg.map(t => [ t.name, t.peers.length ]), [ [ 'wg0', 7 ] ]);
		withPatchDom(() => {
			self.el = Object.assign(self.el || {}, { wg: new PNode('div') });
			self.paintWireguard();
			assert.equal(wgRows(self).length, 5, 'painted from the state the page itself made (ui.wgOpen)');
		});
	} finally { global.window = saved.window; global.L = saved.L; if (saved.document === undefined) delete global.document; else global.document = saved.document; }
});

test('copy: the drawer itself has the status line the Copy button speaks through', t => {
	fakeDom(t);
	const self = Object.create(dview);
	self.el = {};
	const layer = self.buildDrawer();
	const say = self.el.drawerSay;
	assert.ok(say, 'built with the drawer');
	assert.deepEqual([ say.getAttribute('role'), say.classList.contains('vt-sr') ], [ 'status', true ]);
	assert.ok(layer.all().includes(say), 'and in the drawer');
});

test('top talkers: the gateway stays out by its own mark, where the line\'s port is not known', () => {
	const self = Object.create(view);
	const m = talkModel();
	self.st = { devRates: TALK_RATES, staRates: {} };
	self.m = m;
	m.uplinks[0].port = null;
	m.uplink.port = null;
	assert.ok(!self.talkers(m).some(x => x.name === 'h4'), 'the gateway carries the line\'s traffic, not its own');
	assert.equal(self.talkHost(m.wiredHosts[3]), false);
});

test('offline: a rebuild with named devices listed notes nothing', () => {
	const self = Object.create(view);
	self.aliases = OFF_NAMES;
	self.st = { named: Object.create(null) };
	self.markOffline(offModel(), {}, 105000);
	const before = JSON.stringify(self.st.named);
	self.markOffline(offModel(), {}, null);
	assert.equal(JSON.stringify(self.st.named), before);
	assert.deepEqual([ self.st.named['00:00:5e:00:53:01'].at, self.st.named['00:00:5e:00:53:32'].at ], [ 105000, 85000 ]);
});

test('WireGuard: the wait starts past one second, not before', () => wgPolls(async c => {
	const reply = wgReply([ wgPeer('A', 'phone') ]);
	c.answer = () => Promise.resolve(reply);
	await c.poll(0);
	c.took = 1000;
	await c.poll(5e3);
	let n = c.asked;
	await c.poll(5e3);
	assert.equal(c.asked, n + 1, 'an answer within the second: asked again at the next poll');
	c.took = 1001;
	await c.poll(5e3);
	n = c.asked;
	await c.poll(5e3);
	await c.poll(5e3);
	assert.equal(c.asked, n, 'just over it: not for 10.01 s');
	await c.poll(5e3);
	assert.equal(c.asked, n + 1);
}));

test('offline: an address the host hints give now comes before the one remembered', () => {
	const self = Object.create(view);
	self.aliases = OFF_NAMES;
	self.st = { named: Object.create(null) };
	self.markOffline(offModel(), {}, 105000);
	const hints = Object.assign({}, OFF_LEFT.hints, { '00:00:5E:00:53:01': { ipaddrs: [ '192.0.2.150' ] } });
	const m = offModel(Object.assign({}, OFF_LEFT, { hints }));
	self.markOffline(m, {}, 110000);
	assert.deepEqual(m.offline.filter(c => c.name === 'Laptop').map(c => c.ips), [ [ '192.0.2.150' ] ]);
});

/* --------------------------- from the review of the 1.1 batch: what it found wrong */

test('the chart\'s time axis: a minute\'s label that runs into an end or into the one kept before it is hidden; the ends stay (#208)', () => {
	const at = (left, width) => ({ style: {}, getBoundingClientRect: () => ({ left, right: left + width, width }) });
	const shown = ns => ns.map(n => n.style.visibility !== 'hidden');
	/* room for all: "5 min ago" 0..50, minutes around 100, 160 and 220, "now" from 280 */
	let first = at(0, 50), last = at(280, 20), ticks = [ at(205, 30), at(145, 30), at(85, 30) ];
	dview.fitTicks(first, ticks, last);
	assert.deepEqual(shown(ticks), [ true, true, true ]);
	/* a narrow axis with larger text: the middle label reaches into both ends */
	first = at(0, 72); last = at(98, 40); ticks = [ at(60, 44) ];
	dview.fitTicks(first, ticks, last);
	assert.deepEqual(shown(ticks.concat(first, last)), [ false, true, true ]);
	/* minutes that run into each other: from the left, each next to the one kept; in whatever order they were made */
	first = at(0, 40); last = at(300, 20); ticks = [ at(220, 60), at(180, 60), at(110, 60), at(60, 60) ];
	dview.fitTicks(first, ticks, last);
	assert.deepEqual(shown(ticks), [ false, true, false, true ], '60..120 kept, 110 hits it, 180..240 kept, 220 hits it');
	/* closer than 4 px counts as touching; a label the layout hides (no width) is no neighbour */
	first = at(0, 40); last = at(200, 20); ticks = [ at(43, 30), at(100, 0), at(100, 30), at(168, 30) ];
	dview.fitTicks(first, ticks, last);
	assert.deepEqual(shown(ticks), [ false, true, true, false ]);
	/* and so between two minutes: 2 px after the one kept is too close, 4 px is not */
	first = at(0, 40); last = at(300, 20); ticks = [ at(60, 30), at(92, 30), at(126, 30) ];
	dview.fitTicks(first, ticks, last);
	assert.deepEqual(shown(ticks), [ true, false, true ]);
	/* nothing to measure with (no layout): nothing is hidden */
	ticks = [ { style: {} } ];
	dview.fitTicks({ style: {} }, ticks, { style: {} });
	assert.deepEqual(shown(ticks), [ true ]);
});

const WINDOW = 5 * 60 * 1000;
/* fitting the axis measures its labels, which makes the browser lay the page out: the span (always the
   window) gives the same labels at every paint, so they are built and fitted once, and fitted again when
   the layout changes (doLayout), where a narrower chart or larger text can make them collide */
test('the chart\'s time axis: built and measured once for its span; fitted again, from all shown, when the layout changes', () => withFakeDom(() => {
	let px = 1, measured = 0;
	/* a label's box from its place (style.left) on an axis 100 * px wide; the ends at either edge */
	FNode.prototype.getBoundingClientRect = function() {
		measured++;
		const cls = this.attrs.class || '', left = cls.includes('vt-mx-0') ? 0 : cls.includes('vt-mx-1') ? 100 * px - 20 : parseFloat(this.style.left) * px;
		return { left, right: left + 20, width: 20 };
	};
	try {
		const self = Object.create(dview);
		self.el = { chartX: new FNode('div') };
		const shown = () => self.el.chartX.children.map(n => n.style.visibility !== 'hidden');
		self.paintAxis(WINDOW);
		const labels = self.el.chartX.children.slice();
		assert.deepEqual([ labels.length, measured ], [ 5, 0 ], 'the ends and three minutes built without a synchronous layout read');
		self.fitAxis();
		assert.equal(measured, 5, 'fitAxis measures all five labels');
		assert.deepEqual(shown(), [ true, false, false, true, true ], 'a narrow axis: the minutes that touch are hidden');
		self.paintAxis(WINDOW);
		assert.ok(self.el.chartX.children.every((n, i) => n === labels[i]), 'the same span: the labels it has');
		assert.equal(measured, 5, 'and nothing measured');
		px = 10;
		self.fitAxis();
		assert.deepEqual([ shown(), measured ], [ [ true, true, true, true, true ], 10 ], 'wider: fitted again, every label shown');
		const src = fs.readFileSync(path.join(RES, 'vantage/grid.js'), 'utf8');
		const doLay = src.slice(src.indexOf('\tdoLayout: function'), src.indexOf('\tsetLayout: function'));
		assert.match(doLay, /\n\t\tthis\.fitAxis\(\);\n/, 'doLayout fits it');
		assert.ok(doLay.indexOf('this.fitAxis()') < doLay.indexOf('this.fitTalkers()'), 'fitAxis measures before fitTalkers writes');
	} finally {
		delete FNode.prototype.getBoundingClientRect;
	}
}));

test('top talkers: a paired access point itself is not ranked, alone on its port with its clients\' traffic', () => {
	const self = Object.create(view);
	const m = talkModel();
	self.st = { devRates: TALK_RATES, staRates: {} };
	self.m = m;
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'h6', 'h1' ]);
	/* h1 is ap-hall: its stations went to their own list, which left it alone on lan2 with the port's whole rate */
	m.accessPoints = [ { id: AP_ID, name: 'ap-hall', mac: m.wiredHosts[0].mac } ];
	assert.equal(self.talkHost(m.wiredHosts[0]), false);
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'h6' ], 'its client is a row, it is not');
	/* nor where it is a station here (a wireless link to this device), by the radio's address, which is not the one it
	   was paired by but one it calls its own: what it moves is its clients' */
	const RADIO = '02:00:5e:10:00:21';
	m.clients = [ { mac: RADIO, name: 'ap-hall radio' }, { mac: '00:00:5e:00:53:a1', name: 'phone' } ];
	self.st.staRates = { [RADIO]: { rx: 9e6, tx: 9e6 }, '00:00:5e:00:53:a1': { rx: 500, tx: 1500 } };
	m.accessPoints[0].macs = [ m.wiredHosts[0].mac, RADIO ];
	assert.equal(self.pairedAp(m.clients[0], m), true);
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'h6', 'phone' ]);
	/* an address it does not name is a station like any other */
	m.accessPoints[0].macs = [ m.wiredHosts[0].mac ];
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'ap-hall radio', 'h6', 'phone' ]);
	/* an access point that is not reporting has no MAC to tell it by: nothing else is left out for it */
	m.accessPoints = [ { id: AP_ID, name: 'ap-hall', mac: null, macs: [] } ];
	assert.deepEqual(self.talkers(m).map(x => x.name), [ 'ap-hall radio', 'h6', 'h1', 'phone' ]);
});

test('search: a named device that is offline is found, said to be offline, and opens its details', () => {
	const self = searching({ offline: [ { mac: '00:00:5e:00:53:c2', name: 'workshop camera', secondary: '00:00:5E:00:53:C2', ips: [], offline: true } ],
		clients: [ sta('00:00:5e:00:53:21', 'camera bag tracker') ] });
	assert.deepEqual(says(self.searchEntries('camera')), [ [ 'client', 'camera bag tracker', '00:00:5E:00:53:21 · Harbor' ], [ 'client', 'workshop camera', '00:00:5E:00:53:C2 · Offline' ] ]);
	assert.deepEqual(says(self.searchEntries('53:c2')), [ [ 'client', 'workshop camera', '00:00:5E:00:53:C2 · Offline' ] ]);
	self.searchEntries('workshop')[0].run();
	assert.deepEqual(self.did, [ [ 'drawer', 'client', '00:00:5e:00:53:c2' ] ]);
});

test('layout: a tile that does not exist right now keeps its stored entry when the others are arranged', () => {
	const self = Object.create(view);
	const e = (id, c, w, hide) => Object.assign({ id, c, w }, hide ? { hide: true } : {});
	const ids = l => l.map(x => x.id + (x.hide ? '(hidden)' : ''));
	/* the WireGuard tile was hidden and put second; the tunnel is down, so the list being arranged has no such tile */
	const stored = [ e('hero', 0, 4), e('wg', 0, 2, true), e('chart', 0, 2), e('clients', 0, 4) ];
	assert.deepEqual(ids(self.keepAbsent([ e('clients', 0, 4), e('hero', 0, 4), e('chart', 0, 2) ], stored)), [ 'clients', 'hero', 'wg(hidden)', 'chart' ], 'after the tile it followed');
	assert.deepEqual(ids(self.keepAbsent([ e('chart', 0, 2), e('clients', 0, 4) ], [ e('wg', 0, 2), e('chart', 0, 2) ])), [ 'wg', 'chart', 'clients' ], 'first, where it was first');
	/* a tile in the list is taken as arranged; nothing stored, junk, or an unknown tile adds nothing */
	const now = [ e('clients', 0, 4), e('hero', 0, 4), e('wg', 0, 1), e('chart', 0, 2) ];
	assert.deepEqual(self.keepAbsent(now, stored), now);
	for (const junk of [ null, undefined, 'x', {}, [ null, 7, { id: 'nope', c: 0, w: 1 }, { c: 0, w: 1 } ] ]) assert.deepEqual(self.keepAbsent(now, junk), now, JSON.stringify(junk));
	/* and setLayout stores it so */
	const src = dashboardSources();
	assert.match(src, /else this\.layouts\[k\] = layout\.compact\(this\.keepAbsent\(list, this\.layouts\[k\]\)\);/);
});

test('details: a poll rebuilds them, but not under a selected text, and the focused control has the focus again', () => {
	const saved = { window: global.window, document: global.document };
	const self = Object.create(dview);
	const made = [];
	const button = () => ({ focused: 0, focus() { this.focused++; } });
	/* the body's controls are other elements after each rebuild (dom.content replaces its children) */
	let controls = [ button(), button() ], selection = null, next = () => controls.map(button);
	const body = { contains: n => n === 'in the details', querySelectorAll: () => controls, get childNodes() { return []; }, set childNodes(v) { controls = next(); } };
	self.ui = { drawer: { kind: 'device', id: 'device' }, editing: null };
	self.el = { drawer: { hidden: false }, drawerTitle: {}, drawerBody: body };
	self.drawerDevice = () => { made.push(1); return { title: [], body: [] }; };
	global.window = { getSelection: () => selection };
	global.document = { activeElement: null };
	try {
		self.paintDrawer();
		assert.equal(made.length, 1);
		assert.deepEqual(controls.map(c => c.focused), [ 0, 0 ], 'nothing had the focus: nothing gets it');
		/* the second control (a Copy button) has the focus when the poll comes */
		global.document.activeElement = controls[1];
		self.paintDrawer();
		assert.deepEqual([ made.length, controls.map(c => c.focused) ], [ 2, [ 0, 1 ] ], 'the control in its place has it again');
		/* the details changed shape (a row came or went): no guess at which control it was */
		global.document.activeElement = controls[1];
		next = () => [ button() ];
		self.paintDrawer();
		assert.deepEqual(controls.map(c => c.focused), [ 0 ]);
		next = () => controls.map(button);
		/* a text selected in the details: left as it is until the selection is gone */
		selection = { isCollapsed: false, anchorNode: 'in the details' };
		self.paintDrawer();
		assert.equal(made.length, 3, 'not rebuilt');
		selection = { isCollapsed: false, anchorNode: 'elsewhere on the page' };
		self.paintDrawer();
		selection = { isCollapsed: true, anchorNode: 'in the details' };
		self.paintDrawer();
		assert.equal(made.length, 5);
	} finally { global.window = saved.window; if (saved.document === undefined) delete global.document; else global.document = saved.document; }
});

test('details: after a poll the focus is on the same host\'s row, wherever it is now, and on no other host\'s', () => {
	const saved = { window: global.window, document: global.document };
	const self = Object.create(dview);
	const A = '00:00:5e:00:53:a1', B = '00:00:5e:00:53:b2', C = '00:00:5e:00:53:c3';
	const ctl = mac => ({ mac: mac || null, focused: 0, focus() { this.focused++; }, getAttribute(k) { return k === 'data-mac' ? this.mac : null; } });
	/* a link, then a row a host (a port's or a radio's list) */
	let controls = [ ctl(), ctl(A), ctl(B) ], next = () => controls;
	const body = { contains: () => false, querySelectorAll: () => controls, get childNodes() { return []; }, set childNodes(v) { controls = next(); } };
	const focus = () => controls.map(c => [ c.mac, c.focused ]);
	self.ui = { drawer: { kind: 'device', id: 'device' }, editing: null };
	self.el = { drawer: { hidden: false }, drawerTitle: {}, drawerBody: body };
	self.drawerDevice = () => ({ title: [], body: [] });
	global.window = {};
	global.document = { activeElement: null };
	try {
		/* the keyboard is on A's row; the poll lists B first: as many rows as before, in another order */
		global.document.activeElement = controls[1];
		next = () => [ ctl(), ctl(B), ctl(A) ];
		self.paintDrawer();
		assert.deepEqual(focus(), [ [ null, 0 ], [ B, 0 ], [ A, 1 ] ], 'Enter still opens A, not the host that took its place');
		/* A left and C came: as many rows again, none of them A's. No host has the focus rather than another one */
		global.document.activeElement = controls[2];
		next = () => [ ctl(), ctl(B), ctl(C) ];
		self.paintDrawer();
		assert.deepEqual(focus(), [ [ null, 0 ], [ B, 0 ], [ C, 0 ] ]);
		/* a row came before it: the count changed, the host is the same */
		global.document.activeElement = controls[2];
		next = () => [ ctl(), ctl(A), ctl(B), ctl(C) ];
		self.paintDrawer();
		assert.deepEqual(focus(), [ [ null, 0 ], [ A, 0 ], [ B, 0 ], [ C, 1 ] ]);
		/* a control that is no host's row keeps its place, as before */
		global.document.activeElement = controls[0];
		next = () => [ ctl(), ctl(C), ctl(B), ctl(A) ];
		self.paintDrawer();
		assert.deepEqual(focus(), [ [ null, 1 ], [ C, 0 ], [ B, 0 ], [ A, 0 ] ]);
	} finally { global.window = saved.window; if (saved.document === undefined) delete global.document; else global.document = saved.document; }
	/* the rows say whose they are: a port's hosts and a radio's clients */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.equal([ ...src.matchAll(/'class': 'vt-dlist-row', 'data-mac': \w\.mac, /g) ].length, [ ...src.matchAll(/'class': 'vt-dlist-row'/g) ].length);
	withPatchDom(() => {
		const hosts = P_HOSTS.map((h, i) => Object.assign({ name: 'host' + i }, h));
		const port = portsTile({ hosts });
		port.m.wiredHosts = hosts;
		assert.deepEqual(portDrawer(port, 'lan3').hosts.map(n => n.getAttribute('data-mac')), [ '00:00:5e:00:53:12', '00:00:5e:00:53:13', '00:00:5e:00:53:14' ]);
	});
});

test('a name\'s form: Escape anywhere in it closes the form and not the details, and the keyboard is back on the control that opened it', () => withFakeDom(() => {
	const f = Object.create(dview);
	let painted = 0;
	f.ui = { drawer: { kind: 'port', id: 'lan3' }, editing: null };
	f.portNames = load('vantage.names').portMap([ { '.type': 'port', device: 'lan3', name: 'Upstairs access point', icon: 'ap' } ]);
	/* the details as a poll or a cancelled form paints them: a control for the name and the form's slot, both built anew */
	f.paintDrawer = function() { painted++; this.el.renameBtn = new FNode('button'); this.el.renameSlot = new FNode('div'); };
	const open = () => {
		const slot = new FNode('div');
		f.el = { renameBtn: new FNode('button'), renameSlot: slot };
		f.startPortRename('lan3');
		return slot;
	};
	const key = (node, k) => { const ev = { key: k, target: node, stopped: 0, prevented: 0, stopPropagation() { this.stopped++; }, preventDefault() { this.prevented++; } }; return ev; };
	/* from an icon's button, from Save, from Cancel and from the text field: the form's own handler has the key (a keydown bubbles to it) */
	for (const pick of [ s => s.find('vt-icon-pick')[2], s => s.find('vt-btn-primary')[0], s => s.find('vt-btn')[1], s => s.find('vt-rename-input')[0] ]) {
		const slot = open(), form = slot.find('vt-rename')[0], from = pick(slot), before = painted;
		assert.ok(from instanceof FNode);
		assert.equal(typeof form.on.keydown, 'function', 'one handler on the whole form');
		const ev = key(from, 'Escape');
		form.on.keydown(ev);
		assert.deepEqual([ f.ui.editing, slot.children.length, painted - before ], [ null, 0, 1 ], 'the form is gone and the details are painted again');
		assert.deepEqual([ ev.stopped, ev.prevented ], [ 1, 1 ], 'the key goes no further: the page\'s handler would close the details');
		assert.equal(global.document.activeElement, f.el.renameBtn, 'on Rename, as it is now');
		assert.deepEqual(f.ui.drawer, { kind: 'port', id: 'lan3' }, 'the details stay open');
	}
	/* any other key is the control's own */
	const slot = open(), form = slot.find('vt-rename')[0], other = key(slot.find('vt-icon-pick')[0], 'Enter');
	form.on.keydown(other);
	assert.deepEqual([ f.ui.editing, other.stopped, other.prevented ], [ { port: 'lan3' }, 0, 0 ]);
	/* the text field's own handler leaves Escape to the form's (it would stop the key there, and run this twice) */
	const input = slot.find('vt-rename-input')[0], esc = key(input, 'Escape');
	input.on.keydown(esc);
	assert.deepEqual([ f.ui.editing, esc.stopped ], [ { port: 'lan3' }, 0 ]);
	/* Cancel's click ends the same way */
	slot.find('vt-btn')[1].on.click();
	assert.equal(f.ui.editing, null);
	assert.equal(global.document.activeElement, f.el.renameBtn);
	/* every details view that has the form names its control */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.equal([ ...src.matchAll(/var rename = this\.el\.renameBtn = /g) ].length, [ ...src.matchAll(/this\.el\.renameSlot = E\(/g) ].length);
}));

test('leaf rows: five, then "+n more" opens the rest and "Show fewer" closes them again', () => withFakeDom(() => {
	const v = loadView({ content: (el, kids) => { el.kids = kids; } });
	const self = Object.create(v);
	const el = { vtSig: null, kids: [] };
	const list = [ 1, 2, 3, 4, 5, 6, 7 ].map(n => ({ mac: '00:00:5e:00:53:0' + n, name: 'h' + n, ips: [ '192.0.2.' + n ], signal: -50, rate: { rx: 1, tx: 1 } }));
	const rows = () => el.kids.filter(k => k.classList.contains('vt-leaf-row')).length;
	const last = () => el.kids[el.kids.length - 1];
	self.paintLeaf(el, list, false);
	assert.equal(rows(), 5);
	assert.equal(last().textContent, '+2 more');
	last().on.click({ preventDefault() {}, stopPropagation() {} });
	assert.equal(rows(), 7);
	assert.equal(last().textContent, 'Show fewer');
	last().on.click({ preventDefault() {}, stopPropagation() {} });
	assert.equal(rows(), 5);
}));

/* ------------------------------------- networks without a bridge (#178) */

/* the replay's --routed device (dev/replay/routed.js) as the page reads
   it: lan on eth0 with five hosts, lan1 on eth2 with three, PPPoE on
   eth1, no Wi-Fi. edit(raw) changes the replies before the model */
function routedModel(edit) {
	const routed = require('../dev/replay/routed');
	const reply = (object, method, data) => routed.transform(object, method, {}, { result: [ 0, data ] }).result[1];
	const wired = reply('luci.vantage', 'wired', {});
	const raw = {
		ifaces: reply('network.interface', 'dump', { interface: [ { interface: 'loopback', up: true, proto: 'static', device: 'lo', l3_device: 'lo', 'ipv4-address': [], route: [] } ] }).interface,
		devs: reply('network.device', 'status', {}), wifi: reply('luci.vantage', 'wireless', {}), hints: reply('luci-rpc', 'getHostHints', {}),
		fdb: wired.hosts, neigh: wired.neighbours
	};
	if (edit) edit(raw);
	const m = load('vantage.model').build(raw);
	m.wired = true;
	return m;
}
const branchOf = (self, id) => self.hero.radios.filter(b => b.id === id)[0];

test('the path: a network on an adapter of its own leads to that port and its hosts, not the Wired node (#178)', () => withClientsDom(() => {
	const m = routedModel();
	assert.deepEqual([ m.networks.map(n => [ n.name, n.dev ]), m.routedDevs.slice().sort() ], [ [ [ 'lan', 'eth0' ], [ 'lan1', 'eth2' ] ], [ 'eth0', 'eth2' ] ]);
	const self = hero(m);
	assert.match(self.heroKey(), /^w\nlan>eth0\nlan1>eth2\n/, 'which network leads to which port is in the key');
	assert.deepEqual(self.hero.radios.map(b => [ b.id, b.ssids.map(sn => sn.port) ]), [ [ 'lan', [ 'eth0' ] ], [ 'lan1', [ 'eth2' ] ] ], 'no Wired node: every port is a network\'s');
	const lan = branchOf(self, 'lan'), port = lan.ssids[0];
	assert.deepEqual(lan.wrap.children.map(n => n.getAttribute('class')), [ 'vt-node vt-node-radio vt-node-net', 'vt-branch-ssids' ], 'the network\'s node, its port beside it');
	assert.deepEqual(lan.el.find('vt-node-body')[0].children.map(n => n.textContent), [ 'static', 'lan', '192.0.2.1', '—' ], 'the network\'s node as it was');
	assert.deepEqual(port.el.find('vt-node-body')[0].children.map(n => n.textContent), [ 'eth0', '5 devices' ], 'the port: its name and hosts; its traffic is the network\'s');
	assert.equal(branchOf(self, 'lan1').ssids[0].el.find('vt-node-body')[0].textContent, 'eth23 devices');
	const keys = self.wireList().map(w => w.key);
	assert.deepEqual(keys.filter(k => /^[rs]:/.test(k)), [ 'r:lan', 's:lan:port:eth0', 'r:lan1', 's:lan1:port:eth2' ]);
	/* a poll's traffic: on the network, the port's total in the port's tooltip, its wire busy */
	self.st.devRates = { eth0: { rx: 6e6, tx: 36e6 }, eth2: { rx: 1000, tx: 2000 } };
	self.updateHero();
	assert.equal(lan.sub.textContent, '↓ 36.0  ↑ 6 Mbit/s');
	assert.equal(port.el.getAttribute('title'), 'Show the devices on eth0\nPort total: ↓ 36.0 Mbit/s · ↑ 6 Mbit/s');
	assert.deepEqual([ port.active, branchOf(self, 'lan1').ssids[0].active ], [ true, false ]);
	/* a click opens the wired list on the port; the network's node is LuCI's page, as before */
	const shown = [];
	self.showWired = p => shown.push(p);
	port.el.on.click();
	assert.deepEqual([ shown, lan.el.tag, lan.el.getAttribute('href') ], [ [ 'eth0' ], 'a', '/cgi-bin/luci/admin/network/network' ]);
}));

test('the path: a bridge\'s ports stay under Wired, beside a network on an adapter of its own; one that has no host yet stands alone (#178)', () => withClientsDom(() => {
	/* lan on a bridge over eth0: the bridge's table has its hosts */
	const m = routedModel(raw => {
		raw.ifaces = raw.ifaces.map(i => i.interface === 'lan' ? Object.assign({}, i, { device: 'br-lan', l3_device: 'br-lan' }) : i);
		raw.devs['br-lan'] = { up: true, devtype: 'bridge', 'bridge-members': [ 'eth0' ] };
		raw.fdb = raw.neigh.filter(h => h.dev === 'eth0').map(h => ({ mac: h.mac, port: 'eth0', bridge: 'br-lan', vlan: null, seen: h.seen }));
	});
	const self = hero(m);
	assert.deepEqual(self.hero.radios.map(b => [ b.id, b.ssids.map(sn => sn.port) ]), [ [ 'lan', [] ], [ 'lan1', [ 'eth2' ] ], [ ':wired', [ 'eth0' ] ] ]);
	assert.deepEqual(branchOf(self, 'lan').wrap.children.length, 1, 'a network alone, as before');
	assert.equal(branchOf(self, ':wired').title.textContent, '5 devices', 'the Wired node counts its own ports\' hosts');
	assert.deepEqual(branchOf(self, ':wired').ssids[0].el.find('vt-node-body')[0].children.length, 3, 'its port with its traffic, as before');
	assert.match(self.heroKey(), /^w\nlan\nlan1>eth2\n/);
	/* lan1 with nobody on it yet: no port node; the first host rebuilds the path */
	const quiet = routedModel(raw => { raw.neigh = raw.neigh.filter(h => h.dev === 'eth0'); });
	const q = hero(quiet);
	assert.deepEqual(q.hero.radios.map(b => [ b.id, b.ssids.length, b.wrap.children.length ]), [ [ 'lan', 1, 2 ], [ 'lan1', 0, 1 ] ]);
	assert.notEqual(q.heroKey(), self.heroKey());
	assert.equal(hero(routedModel()).heroKey().split('\n').slice(0, 3).join('\n'), 'w\nlan>eth0\nlan1>eth2');
}));

test('the path: two networks on VLANs of one adapter lead each to its own VLAN\'s device; with Wi-Fi the ports stay under Wired (#178)', () => withClientsDom(() => {
	const vlans = routedModel(raw => {
		const on = { lan: 'eth0.10', lan1: 'eth0.20' };
		raw.ifaces = raw.ifaces.map(i => on[i.interface] ? Object.assign({}, i, { device: on[i.interface], l3_device: on[i.interface] }) : i);
		delete raw.devs.eth2;
		raw.devs['eth0.10'] = { up: true, devtype: 'vlan', parent: 'eth0' };
		raw.devs['eth0.20'] = { up: true, devtype: 'vlan', parent: 'eth0' };
		raw.neigh = raw.neigh.map(h => Object.assign({}, h, { dev: h.dev === 'eth0' ? 'eth0.10' : 'eth0.20' }));
	});
	assert.deepEqual(vlans.wiredHosts.map(h => [ h.port, h.network, h.mixed ]).filter((x, i, a) => a.findIndex(y => y[0] === x[0]) === i),
		[ [ 'eth0.10', 'lan', false ], [ 'eth0.20', 'lan1', false ] ], 'each VLAN\'s counters its own');
	const self = hero(vlans);
	assert.deepEqual(self.hero.radios.map(b => [ b.id, b.ssids.map(sn => sn.port) ]), [ [ 'lan', [ 'eth0.10' ] ], [ 'lan1', [ 'eth0.20' ] ] ]);
	/* a device with Wi-Fi shows radios, not networks: the Wired branch as before */
	const wifi = routedModel();
	wifi.wired = false;
	const w = hero(wifi);
	assert.deepEqual(w.hero.radios.map(b => [ b.id, b.ssids.map(sn => sn.port) ]), [ [ ':wired', [ 'eth0', 'eth2' ] ] ]);
	assert.doesNotMatch(w.heroKey(), />/);
	assert.deepEqual(Object.keys(w.ownPorts()), []);
	/* only a device the model took for a network's own leads from it: hosts on a port of that name otherwise stay under Wired */
	const other = Object.create(dview);
	other.m = { wired: true, networks: [ { name: 'lan', dev: 'eth3', up: true } ], wiredHosts: [ { mac: '00:00:5e:00:53:01', port: 'eth3' } ], routedDevs: [], uplinks: [] };
	assert.deepEqual([ Object.keys(other.ownPorts()), other.wiredPorts() ], [ [], [ 'eth3' ] ]);
	other.m.routedDevs = [ 'eth3' ];
	assert.deepEqual(Object.assign({}, other.ownPorts()), { lan: 'eth3' });
}));

test('the path, compact: a network\'s line, its port\'s under it with how many and the rate (#178)', () => withClientsDom(() => {
	const self = Object.create(dview);
	self.m = routedModel();
	self.pathForm = 'compact';
	self.st = { devRates: { eth0: { rx: 6e6, tx: 36e6 } }, radioRates: {}, ssidRates: {}, staRates: {}, uplinkRate: null };
	self.el = { path: new FNode('div'), wires: new FNode('svg'), flows: new FNode('div') };
	self.el.path.appendChild(self.el.wires);
	self.el.path.appendChild(self.el.flows);
	self.paintWireState = () => {};
	self.paintHero();
	assert.deepEqual(self.hero.branches.find('vt-node').map(n => n.children.map(c => c.textContent)), [
		[ 'lan 192.0.2.1', '', '↓ 36.0 Mbit/s↓36.0M', '↑ 6 Mbit/s' ],
		[ 'eth0', '5 devices', '↓ 36.0 Mbit/s↓36.0M', '↑ 6 Mbit/s' ],
		[ 'lan1 198.51.100.1', '', '——', '' ],
		[ 'eth2', '3 devices', '——', '' ]
	]);
	assert.equal(self.hero.radios[0].ssids[0].el.getAttribute('aria-label'), 'eth0, 5 devices, ↓ 36.0  ↑ 6 Mbit/s');
}));

/* the list as a reader sees it: a heading's parts, else the row's name */
const outline = self => self.el.tbody.children.map(tr => tr.classList.contains('vt-group')
	? '# ' + tr.find('vt-group-head')[0].children.map(n => n.textContent).join(' | ') : tr.find('vt-who-label')[0].textContent);

test('clients: sorted by Network, a list of two networks or more is grouped under a heading a network, each by name (#178)', () => withClientsDom(() => {
	const self = clientsPage(routedModel(), { kind: 'wired' });
	/* a header's click paints at once: the menu rebuilt, as paint1 does */
	const paint = self.paintClients;
	self.paintClients = function() { this.filterIds = null; return paint.call(this); };
	assert.deepEqual(outline(self.paint1()), [ 'backup', 'camera', 'desktop', 'laptop', 'nas', 'printer', 'tv', 'Unknown device 53:C5' ], 'by name: no heading');
	self.setSort('net');
	const lan = [ 'desktop', 'laptop', 'printer', 'tv', 'Unknown device 53:C5' ], lan1 = [ 'backup', 'camera', 'nas' ];
	assert.deepEqual(outline(self.paint1()), [ '# lan | 192.0.2.1/24 | 5 devices' ].concat(lan, '# lan1 | 198.51.100.1/24 | 3 devices', lan1),
		'the network, the address this device has on it, how many; then its devices by name');
	const head = self.el.tbody.children[0];
	assert.deepEqual([ head.children.length, head.children[0].tag, head.children[0].getAttribute('colspan'), head.children[0].getAttribute('scope'), head.getAttribute('tabindex') ],
		[ 1, 'th', '5', 'colgroup', null ], 'one heading cell across the columns, no control');
	/* the other way round: the networks turn, their devices stay by name */
	self.setSort('net');
	assert.deepEqual(outline(self), [ '# lan1 | 198.51.100.1/24 | 3 devices' ].concat(lan1, '# lan | 192.0.2.1/24 | 5 devices', lan));
	self.setSort('net');
	/* the filter box and a quick filter: the networks that still have a row, with what is shown of them */
	self.ui.filter = 'nas';
	assert.deepEqual(outline(self.paint1()), [ '# lan1 | 198.51.100.1/24 | 1 device', 'nas' ]);
	assert.equal(self.el.count.textContent, '1 of 8');
	self.ui.filter = '';
	self.ui.chip = 'port:eth0';
	assert.deepEqual(outline(self.paint1()), [ '# lan | 192.0.2.1/24 | 5 devices' ].concat(lan));
	self.ui.chip = 'all';
	/* another column: the headings go */
	self.setSort('live');
	assert.equal(outline(self).filter(x => x[0] === '#').length, 0);
	assert.equal(self.el.tbody.children.length, 8);
	/* one network: nothing extra, as before, the rows in the order they had */
	const one = clientsPage(routedModel(raw => { raw.neigh = raw.neigh.filter(h => h.dev === 'eth0'); }), { kind: 'wired', sorts: { wifi: { key: 'name', dir: 1 }, wired: { key: 'net', dir: 1 } } });
	assert.deepEqual(outline(one.paint1()), one.m.wiredHosts.slice().sort((a, b) => a.mac < b.mac ? -1 : 1).map(h => h.name), 'by MAC within the network, as before');
}));

test('clients: the groups of VLANs on a bridge, of a station\'s SSID, of a paired access point\'s clients by their address; one that left is last in its own (#178)', () => withClientsDom(() => {
	/* VLAN filtering on br-lan: lan on VLAN 10, guest on VLAN 20, a host each, and one in a VLAN no network is on */
	const vl = load('vantage.model').build({
		ifaces: [
			{ interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan.10', device: 'br-lan.10', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'guest', up: true, proto: 'static', l3_device: 'br-lan.20', device: 'br-lan.20', 'ipv4-address': [ { address: '198.51.100.1', mask: 24 } ], route: [] },
			{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] }
		],
		devs: { 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'lan1', 'lan2' ] }, lan1: { devtype: 'ethernet', carrier: true }, lan2: { devtype: 'ethernet', carrier: true }, eth1: { devtype: 'ethernet', carrier: true } },
		fdb: [ { mac: '00:00:5e:00:53:01', port: 'lan1', bridge: 'br-lan', vlan: 10, seen: 1 }, { mac: '00:00:5e:00:53:02', port: 'lan1', bridge: 'br-lan', vlan: 20, seen: 1 },
			{ mac: '00:00:5e:00:53:03', port: 'lan2', bridge: 'br-lan', vlan: 30, seen: 1 } ],
		hints: { '00:00:5E:00:53:01': { name: 'pc' }, '00:00:5E:00:53:02': { name: 'visitor' }, '00:00:5E:00:53:03': { name: 'camera' } }
	});
	vl.wired = true;
	const v = clientsPage(vl, { kind: 'wired', sorts: { wifi: { key: 'name', dir: 1 }, wired: { key: 'net', dir: 1 } } });
	assert.deepEqual(outline(v.paint1()), [ '# br-lan | VLAN 30 | 1 device', 'camera', '# guest | VLAN 20 | 198.51.100.1/24 | 1 device', 'visitor',
		'# lan | VLAN 10 | 192.0.2.1/24 | 1 device', 'pc' ], 'by network, else the bridge, with the VLAN its rows show');
	/* Wi-Fi: this device's stations by their SSID's network, a paired access point's by the network their address is in */
	const m = load('vantage.model').build({
		ifaces: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'guest', up: true, l3_device: 'br-guest', device: 'br-guest', 'ipv4-address': [ { address: '198.51.100.1', mask: 24 } ], route: [] },
			{ interface: 'wan', up: true, l3_device: 'wan', device: 'wan', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] }
		],
		devs: { 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'phy0-ap0' ] }, 'br-guest': { devtype: 'bridge', 'bridge-members': [ 'phy0-ap1' ] }, wan: { devtype: 'ethernet', carrier: true },
			'phy0-ap0': { devtype: 'wlan' }, 'phy0-ap1': { devtype: 'wlan' } },
		wifi: { radio0: { up: true, config: { band: '5g', channel: '36', htmode: 'HE80' }, interfaces: [
			{ ifname: 'phy0-ap0', config: { ssid: 'Home', mode: 'ap', network: [ 'lan' ] } }, { ifname: 'phy0-ap1', config: { ssid: 'Guest', mode: 'ap', network: [ 'guest' ] } } ] } },
		assoc: { 'phy0-ap0': [ { mac: '00:00:5E:00:53:01', signal: -50 } ], 'phy0-ap1': [ { mac: '00:00:5E:00:53:02', signal: -50 } ] },
		hints: { '00:00:5E:00:53:21': { name: 'phone', ipaddrs: [ '198.51.100.121' ] } },
		collector: { aps: [ hall() ] }
	});
	m.wired = false;
	m.clients.forEach(c => { c.exp = { score: 90, level: 'ok', grade: 'Excellent', reason: '', short: '' }; });
	assert.deepEqual(m.clients.map(c => [ c.mac.slice(-2), c.network || c.groupNet, !!c.ap ]), [ [ '01', 'lan', false ], [ '02', 'guest', false ], [ '21', 'guest', true ] ]);
	const self = clientsPage(m, { sorts: { wifi: { key: 'ssid', dir: 1 }, wired: { key: 'name', dir: 1 } } });
	/* a station that left the lan, whose name comes first: after the lan's connected ones */
	self.st.gone = [ { client: Object.assign({}, m.clients[0], { mac: '00:00:5e:00:53:09', name: 'aaa' }), at: Date.now() - 60000 } ];
	const macs = self => outline(self).map((x, i) => x[0] === '#' ? x : self.el.tbody.children[i].getAttribute('data-mac').slice(-2));
	self.paint1();
	assert.deepEqual(macs(self), [ '# guest | 198.51.100.1/24 | 2 clients', '02', '21', '# lan | 192.0.2.1/24 | 1 client', '01', '09' ],
		'the access point\'s station counted in its network beside this device\'s, its SSID\'s order kept within');
	assert.ok(self.el.tbody.children[5].classList.contains('vt-row-gone'));
	/* by name: the one that left at the end of the list, as before */
	self.ui.sorts.wifi = { key: 'name', dir: 1 };
	self.paint1();
	assert.deepEqual(macs(self), [ '21', '01', '02', '09' ]);
	/* all on one network (an address in the lan, as apModel's): no heading */
	const one = clientsPage(apModel({ aps: [ hall() ] }), { sorts: { wifi: { key: 'ssid', dir: 1 }, wired: { key: 'name', dir: 1 } } });
	one.m.clients.forEach(c => { c.exp = { score: 90, level: 'ok', grade: 'Excellent', reason: '', short: '' }; });
	assert.deepEqual([ one.m.clients.map(c => c.network || c.groupNet), outline(one.paint1()).filter(x => x[0] === '#') ], [ [ 'lan', 'lan', 'lan' ], [] ]);
	/* nothing tells the network: not known, apart */
	assert.deepEqual(self.groupOf({ ssid: 'Home', network: null, vlanIf: 'wlan0.1' }), { key: '1', label: 'Network not known', net: null, vlan: null });
}));

/* a router whose LAN is called home, an IoT network beside it with more hosts of this device's own, and an access point
   reporting three wired hosts at addresses in home's subnet */
function homeModel() {
	const net = (name, address) => ({ interface: name, up: true, proto: 'static', l3_device: 'br-' + name, device: 'br-' + name, 'ipv4-address': [ { address, mask: 24 } ], route: [] });
	const m = load('vantage.model').build({
		ifaces: [ net('home', '192.0.2.1'), net('iot', '198.51.100.1'),
			{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] } ],
		devs: { 'br-home': { devtype: 'bridge', 'bridge-members': [ 'lan1' ] }, 'br-iot': { devtype: 'bridge', 'bridge-members': [ 'lan2' ] },
			lan1: { devtype: 'ethernet', carrier: true }, lan2: { devtype: 'ethernet', carrier: true }, eth1: { devtype: 'ethernet', carrier: true } },
		fdb: [ { mac: '00:00:5e:00:53:01', port: 'lan1', bridge: 'br-home', seen: 1 },
			{ mac: '00:00:5e:00:53:02', port: 'lan2', bridge: 'br-iot', seen: 1 }, { mac: '00:00:5e:00:53:03', port: 'lan2', bridge: 'br-iot', seen: 1 } ],
		hints: { '00:00:5E:00:53:01': { name: 'pc', ipaddrs: [ '192.0.2.11' ] }, '00:00:5E:00:53:02': { name: 'plug-a', ipaddrs: [ '198.51.100.12' ] },
			'00:00:5E:00:53:03': { name: 'plug-b', ipaddrs: [ '198.51.100.13' ] }, '00:00:5E:00:53:41': { name: 'cam-a', ipaddrs: [ '192.0.2.41' ] },
			'00:00:5E:00:53:42': { name: 'cam-b', ipaddrs: [ '192.0.2.42' ] }, '00:00:5E:00:53:43': { name: 'cam-c', ipaddrs: [ '192.0.2.43' ] } },
		collector: { aps: [ hall({}, { stations: [], wired: [ { mac: '00:00:5e:00:53:41', port: 'lan3' }, { mac: '00:00:5e:00:53:42', port: 'lan3' }, { mac: '00:00:5e:00:53:43', port: 'lan3' } ] }) ] }
	});
	m.wired = true;
	return m;
}

test('clients: the network an access point\'s host is guessed to be on only places it under that heading; its row, its details and the path are as in 1.2.3 (#178)', () => withClientsDom(() => {
	const m = homeModel(), cams = m.wiredHosts.filter(h => h.ap);
	assert.deepEqual(cams.map(h => [ h.name, h.network, h.groupNet ]), [ [ 'cam-a', null, 'home' ], [ 'cam-b', null, 'home' ], [ 'cam-c', null, 'home' ] ]);
	/* by name (the default): every row as before, an access point's host without a network */
	const self = clientsPage(m, { kind: 'wired' });
	const net = self => self.el.tbody.children.filter(tr => !tr.classList.contains('vt-group')).map(tr => tr.find('vt-who-label')[0].textContent + ' ' + tr.find('vt-net-ssid')[0].textContent);
	assert.deepEqual(net(self.paint1()), [ 'cam-a —', 'cam-b —', 'cam-c —', 'pc home', 'plug-a iot', 'plug-b iot' ]);
	/* grouped: under home, its own cell still a dash */
	self.ui.sorts.wired = { key: 'net', dir: 1 };
	assert.deepEqual(outline(self.paint1()), [ '# home | 192.0.2.1/24 | 4 devices', 'cam-a', 'cam-b', 'cam-c', 'pc', '# iot | 198.51.100.1/24 | 2 devices', 'plug-a', 'plug-b' ]);
	assert.deepEqual(net(self).slice(0, 3), [ 'cam-a —', 'cam-b —', 'cam-c —' ]);
	/* the address this device shows on the path counts the hosts of its own networks only: iot has more of them, as in 1.2.3 */
	const h = hero(m);
	assert.equal(h.hero.apAddr.textContent, '198.51.100.1');
}));

test('clients: live polls mutate keyed Wi-Fi, wired and group rows in place without replacing cells or inner elements', () => withClientsDom(() => {
	const m = apModel({ aps: [ hall() ] });
	const self = clientsPage(m);
	const c0 = m.clients[0], c1 = m.clients[1];
	self.st.staRates[c0.mac] = { rx: 10000, tx: 20000 };
	self.st.staRates[c1.mac] = { rx: 5000, tx: 5000 };
	self.paintClients();

	const tr0 = self.rowMap.get(c0.mac);
	const tds0 = tr0.children.slice();
	const av0 = tr0.find('vt-av')[0], svg0 = av0.children[0], sigSvg0 = tr0.find('vt-sig')[0], sigBar0 = sigSvg0.children[0];
	const liveTotal0 = tr0.find('vt-live-total')[0], liveBar0 = tr0.find('vt-mini-fill')[0], whoId0 = tr0.find('vt-who-id')[0];

	/* poll changes live rates (and maxRate), signal level + bars, experience score, connected duration, and secondary IP */
	self.st.staRates[c0.mac] = { rx: 80000, tx: 120000 };
	c0.signal = -82;
	c0.level = { level: 'warn', bars: 1, word: 'Weak' };
	c0.exp = { score: 42, level: 'warn', grade: 'Fair', reason: 'Weak signal', short: 'Weak signal' };
	c0.connected = 3700;
	c0.secondary = '192.0.2.222';
	self.paintClients();

	assert.equal(self.rowMap.get(c0.mac), tr0, 'same <tr>');
	assert.deepEqual(tr0.children, tds0, 'every <td> keeps identity');
	assert.equal(tr0.find('vt-av')[0], av0, 'same avatar wrapper');
	assert.equal(tr0.find('vt-av')[0].children[0], svg0, 'same avatar icon SVG when icon unchanged');
	assert.equal(tr0.find('vt-sig')[0], sigSvg0, 'same signal SVG across bar count change');
	assert.equal(tr0.find('vt-sig')[0].children[0], sigBar0, 'same signal bar <rect>');
	assert.equal(sigSvg0.getAttribute('class'), 'vt-sig vt-lvl-warn');
	assert.deepEqual(sigSvg0.children.map(r => r.getAttribute('class')), [ 'vt-sig-on', 'vt-sig-off', 'vt-sig-off', 'vt-sig-off' ]);
	assert.equal(tr0.find('vt-live-total')[0], liveTotal0, 'same live total element');
	assert.equal(tr0.find('vt-mini-fill')[0], liveBar0, 'same mini bar element');
	assert.equal(liveBar0.style.width, '100.00%');
	assert.equal(tr0.find('vt-who-id')[0], whoId0, 'same secondary address span');
	assert.equal(whoId0.textContent, '192.0.2.222');
	assert.equal(tr0.find('vt-td-time')[0].textContent, '1h 1m');

	/* wired: shared -> dedicated flips live cell content in place and keeps every <td> and title removal clean */
	self.ui.kind = 'wired';
	self.paintClients();
	const host = m.wiredHosts.filter(h => !h.ap && h.shared)[0];
	const wtr = self.rowMap.get('wired:' + host.mac);
	const wtds = wtr.children.slice();
	assert.ok(wtr.find('vt-td-live')[0].find('vt-muted').length === 1, 'starts muted on shared port');
	host.shared = false;
	host.peers = 1;
	self.st.devRates[host.port] = { rx: 4000, tx: 6000 };
	self.paintClients();
	assert.deepEqual(wtr.children, wtds, 'wired row keeps all <td> nodes across shared -> dedicated');
	const wTotal = wtr.find('vt-live-total')[0];
	assert.ok(wTotal && !('title' in wTotal.attrs), 'dedicated port has no title attribute');

	/* group heading row mutates count in place without replacing <th> or inner spans */
	const gm = homeModel();
	const gself = clientsPage(gm, { kind: 'wired', sorts: { wifi: { key: 'name', dir: 1 }, wired: { key: 'net', dir: 1 } } });
	gself.paintClients();
	const gtr = gself.el.tbody.children[0];
	const gth = gtr.children[0], gname = gtr.find('vt-group-name')[0], gn = gtr.find('vt-group-n')[0];
	assert.equal(gn.textContent, '4 devices');
	gm.wiredHosts = gm.wiredHosts.filter(h => h.name !== 'cam-c');
	gself.paintClients();
	assert.equal(gself.el.tbody.children[0], gtr, 'same group <tr>');
	assert.equal(gtr.children[0], gth, 'same group <th>');
	assert.equal(gtr.find('vt-group-name')[0], gname, 'same group name span');
	assert.equal(gtr.find('vt-group-n')[0], gn, 'same group count span');
	assert.equal(gn.textContent, '3 devices');
}));

test('chart reuses tooltip rows between samples and refreshes the same point after a new poll', () => withFakeDom(() => {
	const now = Date.now(), points = [ [ now - 5000, 1000, 500 ], [ now, 2000, 250 ] ];
	const nodes = [ 'chartRows', 'chartX', 'chartSub', 'chartOver', 'chartCursor', 'chartTip', 'chartLive' ];
	const p = Object.assign(Object.create(dview), { m: { uplink: null, uplinks: [], radios: [] },
		st: { hist: { net: { uplink: points } } }, ui: {}, chartStyle: 'overlay',
		el: Object.fromEntries(nodes.map(k => [ k, new FNode('div') ])) });
	p.paintChart();
	p.chartShow({ t: now });
	const tip = p.el.chartTip, first = tip.find('vt-tip-link')[0], spoken = p.el.chartLive.textContent;
	assert.ok(first && spoken);
	p.chartShow({ t: now - 5000 });
	assert.equal(tip.find('vt-tip-link')[0] === first, true, 'keep the row');
	assert.notEqual(spoken, p.el.chartLive.textContent, 'keyboard announces a different reading');
	assert.match(first.textContent, /1 kbit\/s/);
	p.chartHide();
	points[0] = [ now - 5000, 3000, 500 ];
	p.paintChart();
	p.chartShow({ t: now - 5000 });
	assert.equal(tip.hidden, false);
	assert.match(tip.textContent, /3 kbit\/s/);
	assert.match(p.el.chartLive.textContent, /3 kbit\/s/);
	p.chartShow({ x: 0.1 });
	assert.ok(tip.hidden, 'no tooltip over a gap');
}));

test('chart pointer moves share one frame and leaving cancels a queued tooltip', () => withFakeDom(() => {
	const now = Date.now(), queue = new Map(), nodes = [ 'chartRows', 'chartX', 'chartSub', 'chartOver', 'chartCursor', 'chartTip', 'chartLive' ];
	const p = Object.assign(Object.create(dview), { m: { uplink: null, uplinks: [], radios: [] },
		st: { hist: { net: { uplink: [ [ now - 5000, 1000, 500 ], [ now, 2000, 250 ] ] } } }, ui: {}, chartStyle: 'overlay',
		el: Object.fromEntries(nodes.map(k => [ k, new FNode('div') ])) });
	p.paintChart();
	let measures = 0;
	p.el.chartOver.getBoundingClientRect = () => { measures++; return { width: 300, left: 10 }; };
	window.requestAnimationFrame = fn => { queue.set(1, fn); return 1; };
	window.cancelAnimationFrame = id => queue.delete(id);
	for (const clientX of [ 10, 305, 310 ]) p.chartPointer({ clientX });
	assert.equal(measures, 0);
	assert.equal(queue.size, 1);
	queue.get(1)(); queue.clear();
	assert.equal(measures, 1);
	assert.match(p.el.chartTip.textContent, /2 kbit\/s/);
	p.chartPointer({ clientX: 305 });
	p.chartHide();
	assert.equal(queue.size, 0);
	assert.equal(p.el.chartTip.hidden, true);
}));

test('Low-power chart allows jitter around ten-second samples without changing normal freshness', () => withFakeDom(() => {
	const now = Date.now();
	const nodes = [ 'chartRows', 'chartX', 'chartSub', 'chartOver', 'chartCursor', 'chartTip', 'chartLive' ];
	const p = Object.assign(Object.create(dview), {
		m: { uplink: null, uplinks: [], radios: [ { id: 'radio0', bandLabel: '5 GHz' }, { id: 'radio1', bandLabel: '6 GHz' } ] },
		st: { radioRates: { radio0: { rx: 100, tx: 50 }, radio1: { rx: 100, tx: 50 } }, hist: { net: {
			uplink: Array.from({ length: 29 }, (_, i) => [ now - (28 - i) * 10025, 100, 50 ]),
			radio0: [ [ now - 5100, 100, 50 ] ],
			radio1: [ [ now - 20100, 100, 50 ] ]
		} } },
		el: Object.fromEntries(nodes.map(k => [ k, new FNode('div') ])), ui: {}, chartStyle: 'overlay'
	});
	for (const power of [ 'normal', 'low' ]) {
		global.document.documentElement.getAttribute = name => name === 'data-vt-power' ? power : null;
		p.ui.hover = null;
		p.paintChart();
		p.chartShow({ t: now });
		assert.equal(p.el.chartSub.textContent === 'last 5 min', power === 'low');
		assert.equal(p.chartMeta.rows[1].dotD.hidden, power !== 'low');
		assert.equal(p.el.chartRows.find('vt-mult-now')[4].textContent.includes('—'), power !== 'low');
	}
}));

test('throughput chart: clearing a rate removes its live value and marker, preserving the history and other lines', () => withFakeDom(() => {
	const now = Date.now(), wan = LINE('wan', 'eth1', 10), backup = LINE('wanb', 'eth2', 20);
	const samples = () => [ [ now - 5000, 1000, 500 ], [ now, 2000, 1000 ] ];
	const net = { 'up:wan': samples(), 'up:wanb': samples(), radio0: samples() };
	const rate = { rx: 2000, tx: 1000 };
	const p = Object.assign(Object.create(dview), {
		m: { uplink: wan, uplinks: [ wan, backup ], radios: [ { id: 'radio0', bandLabel: '5 GHz' } ] },
		st: { hist: { net }, uplinkRate: rate, extraRates: { 'up:wanb': rate }, radioRates: { radio0: rate } },
		ui: {}, chartStyle: 'mirrored',
		el: { chartRows: new FNode('div'), chartX: new FNode('div'), chartSub: new FNode('span') }
	});
	function check(live) {
		p.paintChart();
		assert.deepEqual(p.el.chartRows.find('vt-mult-now').map(n => !n.textContent.includes('—')), live.flatMap(v => [ v, v ]));
		assert.equal(p.el.chartRows.find('vt-sk-dot').length, live.filter(Boolean).length * 2);
		assert.deepEqual(p.chartMeta.rows.map(row => row.d.length), [ 2, 2, 2 ]);
	}
	check([ true, true, true ]);
	p.st.uplinkRate = null;
	check([ false, true, true ]);
	delete p.st.extraRates['up:wanb'];
	delete p.st.radioRates.radio0;
	check([ false, false, false ]);
	p.st.uplinkRate = { rx: 0, tx: 0 };
	net['up:wan'][1] = [ now, 0, 0 ];
	check([ true, false, false ]);
}));

test('chart time axis: built once per span, fitted on layout/unfold/font load, and widens back cleanly', () => withFakeDom(() => {
	const at = (left, width) => ({ style: {}, getBoundingClientRect: () => ({ left, right: left + width, width }) });
	/* narrowing hides colliding ticks; widening clears visibility back to shown */
	let width = 100;
	const first = { style: {}, getBoundingClientRect: () => ({ left: 0, right: 50, width: 50 }) };
	const last = { style: {}, getBoundingClientRect: () => ({ left: width - 20, right: width, width: 20 }) };
	const tick = { style: {}, getBoundingClientRect: () => ({ left: width / 2 - 15, right: width / 2 + 15, width: 30 }) };
	dview.fitTicks(first, [ tick ], last);
	assert.equal(tick.style.visibility, 'hidden', 'hidden when narrow');
	width = 300;
	dview.fitTicks(first, [ tick ], last);
	assert.equal(tick.style.visibility, '', 'restored when widened');
	/* detached/folded (zero-width ends): skipped without hiding ticks */
	const zero = { style: {}, getBoundingClientRect: () => ({ left: 0, right: 0, width: 0 }) };
	const t2 = at(0, 0);
	dview.fitTicks(zero, [ t2 ], zero);
	assert.notEqual(t2.style.visibility, 'hidden');

	/* paintAxis builds the axis nodes once per span; subsequent calls keep exact DOM nodes */
	const self = Object.assign(Object.create(dview), { el: { chartX: new FNode('div') }, folds: {}, foldEls: {}, foldBtns: {}, lay: null });
	self.paintAxis(300000);
	const nodes = self.el.chartX.children.slice();
	assert.ok(nodes.length >= 3, 'start, ticks and end');
	self.paintAxis(300000);
	assert.deepEqual(self.el.chartX.children, nodes, 'same span leaves axis DOM untouched');

	/* toggleFold('chart') fits on unfold only, never on fold, without repainting chart SVGs */
	let fits = 0, paints = 0;
	self.fitAxis = () => { fits++; };
	self.paintChart = () => { paints++; };
	self.folds = { chart: false };
	self.toggleFold('chart');
	assert.deepEqual([ self.folds.chart, fits, paints ], [ true, 0, 0 ], 'folding does not measure or repaint');
	self.toggleFold('chart');
	assert.deepEqual([ self.folds.chart, fits, paints ], [ false, 1, 0 ], 'unfolding measures existing axis without repainting');

	/* paintChart delegates to paintAxis and defers hover refresh via rAF */
	const savedRaf = global.window.requestAnimationFrame;
	const rafs = [];
	global.window.requestAnimationFrame = fn => { rafs.push(fn); return rafs.length; };
	try {
		const p = Object.assign(Object.create(dview), {
			m: { uplink: null, uplinks: [], radios: [] },
			st: { hist: { net: { uplink: [ [ Date.now() - 10000, 100, 50 ], [ Date.now(), 200, 80 ] ] } } },
			ui: { hover: { x: 0.5 } },
			el: { chartRows: new FNode('div'), chartX: new FNode('div'), chartSub: new FNode('span') },
			chartStyle: 'mirrored'
		});
		let shown = 0, fitCalls = 0;
		p.chartShow = () => { shown++; };
		p.fitTicks = () => { fitCalls++; };
		p.paintChart();
		assert.equal(fitCalls, 0, 'paintChart never runs fitTicks synchronously');
		assert.equal(shown, 0, 'paintChart defers hover refresh to rAF');
		assert.equal(rafs.length, 1);
		rafs[0]();
		assert.equal(shown, 1, 'deferred rAF updates hover tooltip');
	} finally {
		global.window.requestAnimationFrame = savedRaf;
	}
}));

test('presence: nonzero ubus frames and malformed results do not become empty successful samples', { skip: NO_RPC }, async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let now = 1.8e12, low = true;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' && low ? 'low' : null } };
	global.L = { env: {}, url: (...p) => '/' + p.join('/'), isObject: v => v != null && typeof v === 'object' && !Array.isArray(v),
		bind: (fn, self, ...args) => fn.bind(self, ...args), raise: (type, fmt, ...args) => { throw new Error(fmt.format(...args)); },
		resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	try {
		const fixture = offRaw(), model = load('vantage.model');
		const answers = {
			'system info': { uptime: 42 }, 'network.interface dump': { interface: fixture.ifaces }, 'network.device status': fixture.devs,
			'luci.vantage wireless': fixture.wifi, 'luci.vantage thermal': { zones: [] }, 'luci.vantage wired': { hosts: fixture.fdb },
			'hostapd.phy0-ap0 get_clients': { clients: {} }, 'iwinfo assoclist': { results: fixture.assoc['phy0-ap0'] }, 'luci-rpc getHostHints': fixture.hints
		};
		for (const [ key, failure, partial ] of [
			[ 'luci.vantage wireless', [ 7 ], true ], [ 'luci.vantage wired', [ 7 ], true ], [ 'luci.vantage thermal', [ 7 ], false ],
			[ 'luci-rpc getHostHints', [ 7 ], false ], [ 'iwinfo assoclist', [ 7 ], true ], [ 'iwinfo assoclist', [ 0, {} ], true ],
			[ 'hostapd.phy0-ap0 get_clients', [ 7 ], false ], [ 'hostapd.phy0-ap0 get_clients', [ 0, {} ], false ]
		]) {
			low = !key.startsWith('hostapd');
			let tries = 0;
			const frames = Object.fromEntries(Object.entries(answers).map(([ k, value ]) =>
				[ k, () => ({ result: k === key && ++tries === 1 ? failure : [ 0, value ] }) ]));
			const self = Object.create(loadView(null, luciRpc(frames)));
			self.aliases = OFF_NAMES;
			self.st = { named: {} };
			const first = await self.fetch(), m = model.build({ ...first, aliases: OFF_NAMES });
			self.markWired(m, first);
			self.markOffline(m, first, now);
			assert.equal(first.lost, false, key);
			assert.equal(m.wired, false, key);
			assert.equal(m.clientsPartial, partial, key);
			if (partial) assert.deepEqual(m.offline, [], key);
			now += 5000;
			const next = await self.fetch();
			assert.equal(tries, 2, key + ' retried on next eligible poll');
			assert.equal(next.clientsPartial, false);
			assert.equal(next.assoc['phy0-ap0'].length, 2);
		}
	} finally {
		global.L = saved.L;
		Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

test('wireguard: skip hidden polls, bound a delayed request and consume its late reply', async () => wgPolls(async c => {
	await c.poll(0);
	c.self.lay = { list: [ { id: 'wg', hide: true } ] };
	for (let i = 0; i < 12; i++) await c.poll(5000);
	assert.equal(c.asked, 1);
	c.self.lay.list[0].hide = false;
	let finish;
	c.answer = () => new Promise(resolve => { finish = resolve; });
	const original = global.setTimeout;
	let deadline;
	try {
		global.setTimeout = (fn, ms, ...args) => {
			if (ms === 2000) { deadline = fn; return 0; }
			return original(fn, ms, ...args);
		};
		const pending = c.self.askWireguard();
		await new Promise(r => setImmediate(r));
		deadline();
		assert.equal(await pending, null);
		assert.equal(await c.poll(5000), null);
		assert.equal(c.asked, 2, 'one in flight');
		finish({ wg0: { peers: [] } });
		await new Promise(r => setImmediate(r));
		assert.deepEqual((await c.poll(5000)).reply, { wg0: { peers: [] } });
		/* hiding clears slow backoff too, so unhiding reads on the next poll */
		c.self.wgWait = { from: c.t, until: c.t + 60000 };
		c.self.lay.list[0].hide = true;
		assert.equal(await c.poll(5000), null);
		c.self.lay.list[0].hide = false;
		c.answer = () => Promise.resolve({ wg0: { peers: [] } });
		assert.deepEqual((await c.poll(5000)).reply, { wg0: { peers: [] } });
		assert.equal(c.asked, 3, 'unhidden tile does not wait out cleared backoff');
	} finally { global.setTimeout = original; }
}));

test('network drill-down uses exact local, paired and aggregate identities', () => {
	const self = Object.create(view);
	const a = { ssid: 'Home', ssidId: 'w0' }, b = { ssid: 'Home', ssidId: 'w1' };
	const via = (id, node) => ({ ssid: 'Home', ap: { id, node } });
	const data = [ a, b, { ssid: 'Home-5G', ssidId: 'w2' }, via('hall', 'w0'), via('hall', 'w1'), via('den', 'w0') ];
	self.ui = { filter: '', chip: 'ssid' };
	self.showClients = chip => assert.equal(chip, 'ssid');
	const shown = () => data.filter(c => self.matches(c));
	self.filterSsid('Home', '2g', 'w0');
	assert.deepEqual(shown(), [ a ]);
	self.filterSsid('Home', '2g', 'w0', 'hall');
	assert.deepEqual(shown(), [ data[3] ]);
	self.filterSsid('Home');
	assert.deepEqual(shown(), [ a, b, ...data.slice(3) ]);
	self.ui = { filter: 'home', chip: 'all' };
	assert.equal(shown().length, data.length, 'typed search remains broad');
});

test('presence: a clipped bridge keeps positive sightings and suppresses offline claims until coverage returns', async () => {
	const savedL = global.L, fixture = offRaw(), model = load('vantage.model');
	const self = Object.create(view);
	self.st = { named: {} };
	self.aliases = OFF_NAMES;
	global.L = { resolveDefault: (p, fallback) => Promise.resolve(p).catch(() => fallback) };
	let wired = { hosts: fixture.fdb, truncated: true };
	const answers = {
		'system info': () => ({ uptime: 1 }), 'network.interface dump': () => fixture.ifaces,
		'network.device status': () => fixture.devs, 'luci.vantage wireless': () => ({}), 'luci.vantage wired': () => wired
	};
	for (const [ key, fn ] of Object.entries(answers)) REPLIES[key] = () => Promise.resolve(fn());
	const poll = async () => {
		const raw = await self.fetch(), m = model.build({ ...raw, aliases: OFF_NAMES });
		self.markOffline(m, raw, raw.at);
		return m;
	};
	try {
		const partial = await poll();
		assert.ok(partial.wiredHosts.some(c => c.name === 'NAS'));
		assert.deepEqual(partial.offline, []);
		wired = { hosts: [], unavailable: true };
		assert.deepEqual((await poll()).offline, []);
		wired = { hosts: [] };
		assert.ok((await poll()).offline.some(c => c.name === 'NAS' && c.lastSeen));
	} finally {
		global.L = savedL;
		for (const key of Object.keys(answers)) delete REPLIES[key];
	}
});

test('older devices: a newer client whose last frames were legacy or HT ones is not marked as one', () => {
	const model = load('vantage.model'), self = Object.create(view), A = '00:00:5E:00:53:01', B = '00:00:5E:00:53:02', C = '00:00:5E:00:53:03';
	self.st = { bestStd: Object.create(null) };
	const poll = (a, b) => {
		const link = f => Object.assign({ rate: 13000, mhz: 20 }, f);
		const m = model.build({ wifi: { radio0: { up: true, config: { band: '5g', htmode: 'HE80' }, interfaces: [
			{ ifname: 'phy0-mesh0', config: { mesh_id: 'bh', mode: 'mesh' } } ] } },
		iwinfo: { 'phy0-mesh0': { htmode: 'HE80' } },
		assoc: { 'phy0-mesh0': [ { mac: A, signal: -60, rx: link(a), tx: link(a) }, { mac: B, signal: -60, rx: link(b), tx: link(b) } ] } });
		/* as the model lists a paired access point's station */
		m.clients.push({ mac: C, band: '5g', std: a.he ? 'HE' : 'HT', gen: a.he ? 'Wi-Fi 6' : 'Wi-Fi 4', legacyOnRadio: !a.he, ap: { radioGen: 'Wi-Fi 6' } });
		self.stickyGen(m);
		return [ [ A, B, C ].map(mac => m.clients.filter(c => c.mac.toUpperCase() === mac).map(c => [ c.gen, c.legacyOnRadio ])[0]), m.radios[0].legacy ];
	};
	assert.deepEqual(poll({ he: true }, { ht: true }), [ [ [ 'Wi-Fi 6', false ], [ 'Wi-Fi 4', true ], [ 'Wi-Fi 6', false ] ], 1 ]);
	assert.deepEqual(poll({ ht: true }, {}), [ [ [ 'Wi-Fi 6', false ], [ 'Wi-Fi 4', true ], [ 'Wi-Fi 6', false ] ], 1 ],
		'a Wi-Fi 4 device stays one');
});

test('older devices: a Wi-Fi 5 client that moves to 2.4 GHz is shown and marked as the Wi-Fi 4 one it is there', () => {
	const model = load('vantage.model'), self = Object.create(view), A = '00:00:5E:00:53:01';
	self.st = { bestStd: Object.create(null) };
	const ap = (ifname, band, htmode) => ({ up: true, config: { band, htmode }, interfaces: [ { ifname, config: { ssid: 'home', mode: 'ap' } } ] });
	const sta = f => f ? [ { mac: A, signal: -60, rx: Object.assign({ rate: 72200, mhz: 20 }, f), tx: Object.assign({ rate: 72200, mhz: 20 }, f) } ] : [];
	const poll = (on5, on2) => {
		const m = model.build({ wifi: { radio0: ap('phy0-ap0', '5g', 'HE80'), radio1: ap('phy1-ap0', '2g', 'HE20') },
			iwinfo: { 'phy0-ap0': { htmode: 'HE80' }, 'phy1-ap0': { htmode: 'HE20' } },
			assoc: { 'phy0-ap0': sta(on5), 'phy1-ap0': sta(on2) } });
		self.stickyGen(m);
		return [ m.clients.map(c => [ c.band, c.gen, c.legacyOnRadio ]), m.radios.map(r => r.legacy) ];
	};
	assert.deepEqual(poll({ vht: true }, null), [ [ [ '5g', 'Wi-Fi 5', false ] ], [ 0, 0 ] ]);
	/* the radio it left can list it for a while yet */
	assert.deepEqual(poll({}, { ht: true }), [ [ [ '5g', 'Wi-Fi 5', false ], [ '2g', 'Wi-Fi 4', true ] ], [ 0, 1 ] ]);
	assert.deepEqual(poll(null, {}), [ [ [ '2g', 'Wi-Fi 4', true ] ], [ 0, 1 ] ]);
	assert.deepEqual(poll({ ht: true }, null), [ [ [ '5g', 'Wi-Fi 5', false ] ], [ 0, 0 ] ], 'back on 5 GHz');
});

test('presence: partial reads preserve the last baseline without growing unbounded client history', () => {
	const self = Object.create(view), before = { firstSeen: { original: 10 } };
	self.st = { presence: before, hist: { net: {} }, clientHist: { original: [] }, bestStd: { 'original 5g': 'HE' } };
	self.saveStore = () => {};
	for (let i = 0; i < 100; i++) {
		const mac = 'test-' + i;
		self.st.clientHist[mac] = [];
		self.st.bestStd[mac + ' 5g'] = 'HE';
		self.keepSeen({ uplinks: [] }, { firstSeen: { [mac]: 20 + i } }, 20 + i, true);
	}
	assert.equal(self.st.presence, before);
	assert.deepEqual(Object.keys(self.st.clientHist), [ 'original', 'test-99' ]);
	assert.deepEqual(Object.keys(self.st.bestStd), [ 'original 5g', 'test-99 5g' ]);
	self.keepSeen({ uplinks: [] }, { firstSeen: {} }, 130, false);
	assert.deepEqual(Object.keys(self.st.clientHist), []);
	assert.deepEqual(Object.keys(self.st.bestStd), []);
});

test('clients: unmeasured experience has no number and sorts last either way', () => withClientsDom(() => {
	const m = offModel(), self = clientsPage(m);
	m.clients[0].exp = load('vantage.insight').experience({});
	for (const dir of [ 1, -1 ]) {
		self.ui.sorts.wifi = { key: 'exp', dir };
		self.paint1();
		const last = self.el.tbody.children.at(-1);
		assert.equal(last.getAttribute('data-mac'), m.clients[0].mac);
		assert.equal(last.find('vt-score')[0].hidden, true);
		assert.match(last.textContent, /Not enough data/);
	}
}));

test('clients: selecting an offline AP keeps an empty filter even with other wired hosts', () => withClientsDom(() => {
	const m = offModel(), self = clientsPage(m, { kind: 'wired', chip: 'ap:' + AP_ID });
	m.accessPoints = [ { name: 'hall', id: AP_ID, state: 'offline', nodes: [] } ];
	self.paint1();
	assert.equal(rowsOf(self).length, 0);
	assert.match(self.el.clientsEmpty.textContent, /No current report/);
	assert.equal(self.ui.chip, 'ap:' + AP_ID);
	self.el.clientsEmpty.children.at(-1).on.click();
	assert.equal(rowsOf(self).length, m.wiredHosts.length, 'all hosts only after the explicit click');
}));

test('clients: empty scoped online AP offers Show all clients, and partial empty states stay per tab', () => withClientsDom(() => {
	const m = offModel();
	m.wired = true;
	m.clients = [];
	m.accessPoints = [ { name: 'hall', id: AP_ID, state: 'ok', nodes: [ { id: 'w0', ssid: 'Guest', band: '5g' } ] } ];
	const self = clientsPage(m, { kind: 'wifi', chip: 'ssid', scope: { ssid: 'Guest', band: '5g', node: 'w0', ap: AP_ID } });
	self.paint1();
	assert.equal(rowsOf(self).length, 0);
	assert.match(self.el.clientsEmpty.textContent, /Show all clients/);
	self.el.clientsEmpty.children.at(-1).on.click();
	assert.equal(self.ui.kind, 'wired', 'clicking Show all clients leaves empty Wi-Fi scope for wired hosts');
	assert.equal(rowsOf(self).length, m.wiredHosts.length);

	/* truncated wired dump does not label an empty Wi-Fi tab incomplete */
	const m2 = offModel();
	m2.clients = [];
	m2.wiredHosts = [];
	m2.wifiMissing = false;
	m2.wiredPartial = true;
	m2.clientsPartial = true;
	const s2 = clientsPage(m2, { kind: 'wifi', chip: 'all' });
	s2.paint1();
	assert.match(s2.el.clientsEmpty.textContent, /No clients connected/);
	m2.wired = true;
	s2.ui.kind = 'wired';
	s2.paint1();
	assert.match(s2.el.clientsEmpty.textContent, /Client list incomplete/);
}));

test('presence: disabled, down, monitor, and removed dynamic-VLAN interfaces do not mark the client list incomplete', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let now = 1.8e12;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const fail = () => Promise.reject(new Error('ubus code 4'));
	let devs = {
		'br-lan': { devtype: 'bridge', 'bridge-members': [ 'phy0-ap0' ] },
		'phy0-ap0': { devtype: 'wlan', up: true },
		'phy1-ap0': { devtype: 'wlan', up: false }
	};
	let wifi = {
		radio0: { up: true, disabled: false, config: { band: '5g' }, interfaces: [
			{ ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'Home' }, vlans: [ 'phy0-ap0.20' ] },
			{ ifname: 'phy0-mon0', config: { mode: 'monitor' } },
			{ ifname: 'phy0-off', config: { mode: 'ap', disabled: '1' } }
		] },
		radio1: { up: false, disabled: true, config: { band: '2g', disabled: '1' }, interfaces: [ { ifname: 'phy1-ap0', config: { mode: 'ap', ssid: 'Off' } } ] },
		radio2: { up: false, disabled: false, pending: true, config: { band: '6g' }, interfaces: [ { ifname: 'phy2-ap0', config: { mode: 'ap', ssid: 'DFS' } } ] },
		/* config-fallback vendor radios: disabled or absent/down interfaces are not failed reads */
		wifi0: { disabled: true, source: 'config', config: { band: '2g', disabled: '1' }, interfaces: [ { ifname: 'ath0', config: { mode: 'ap' } } ] },
		wifi1: { disabled: false, source: 'config', config: { band: '5g' }, interfaces: [ { ifname: 'ath1', config: { mode: 'ap' } } ] }
	};
	let assocErr = { 'phy0-mon0': true, 'phy0-off': true, 'phy1-ap0': true, 'phy2-ap0': true, 'phy0-ap0.20': true, ath0: true, ath1: true };
	const answers = {
		'system info': () => Promise.resolve({ uptime: 100 }),
		'network.interface dump': () => Promise.resolve([]),
		'network.device status': () => Promise.resolve(devs),
		'luci.vantage wireless': () => Promise.resolve(wifi),
		'luci.vantage wired': () => Promise.resolve({ hosts: [] }),
		'iwinfo assoclist': dev => assocErr[dev] ? fail() : Promise.resolve([ { mac: '00:00:5E:00:53:01', signal: -52 } ])
	};
	Object.assign(REPLIES, answers);
	try {
		const self = Object.create(view);
		const r1 = await self.fetch();
		assert.deepEqual([ r1.wifiMissing, r1.clientsPartial ], [ false, false ], 'disabled/down/monitor/removed-VLAN failures stay complete');

		/* when a dynamic VLAN interface IS still present in network.device status, failing assoclist marks incomplete */
		devs['phy0-ap0.20'] = { devtype: 'wlan', up: true };
		now += 5000;
		const r2 = await self.fetch();
		assert.deepEqual([ r2.wifiMissing, r2.clientsPartial ], [ true, true ], 'live VLAN interface failure marks incomplete');
		delete devs['phy0-ap0.20'];

		/* when a config-only vendor interface IS up in network.device status, failing assoclist marks incomplete */
		devs.ath1 = { devtype: 'wlan', up: true };
		now += 5000;
		const r3 = await self.fetch();
		assert.deepEqual([ r3.wifiMissing, r3.clientsPartial ], [ true, true ], 'live config-only interface failure marks incomplete');
		delete devs.ath1;

		/* failing an active netifd radio still marks incomplete */
		assocErr['phy0-ap0'] = true;
		now += 5000;
		const r4 = await self.fetch();
		assert.deepEqual([ r4.wifiMissing, r4.clientsPartial ], [ true, true ], 'active radio failure marks incomplete');
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(answers)) delete REPLIES[k];
	}
});

test('radios: spectrum bar renders when placed and omits the empty track when unknown (#259)', () => withClientsDom(() => {
	const self = Object.create(dview);
	self.el = { radioCount: E('span'), radioSum: E('div'), radioList: E('div') };
	self.m = {
		radios: [
			{ id: 'radio1', band: '5g', gen: 'Wi-Fi 7', up: true, disabled: false, channel: 64, width: 160, clients: 2, txpower: 23,
				spectrum: { from: 0.0268, to: 0.2416, lo: 5170, hi: 5330, centre: 5250, bandLo: 5150, bandHi: 5895 } },
			{ id: 'radio3', band: '6g', gen: 'Wi-Fi 7', up: false, disabled: true, channel: null, width: null, clients: 0, txpower: null,
				spectrum: null }
		],
		clients: []
	};
	self.st = { radioRates: {}, radioInsights: {}, hist: { net: {} } };
	self.paintRadios();
	const cards = self.el.radioList.children;
	assert.equal(cards.length, 2);
	assert.equal(cards[0].find('vt-spectrum').length, 1);
	assert.equal(cards[0].find('vt-spectrum-blk').length, 1);
	assert.match(cards[0].find('vt-spectrum')[0].attrs.title, /5170–5330 MHz/);
	assert.equal(cards[1].find('vt-spectrum').length, 0, 'unknown spectrum renders no empty bar track');
}));

test('presence: empty ubus tables serialized as [] normalize to {} on wired-only devices, host hints and idle SSIDs (#265)', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let now = 1.8e12, hintsCalls = 0, hapdCalls = 0;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	const model = load('vantage.model');
	let wifiAns = () => Promise.resolve([]);
	const answers = {
		'system info': () => Promise.resolve({ uptime: 120 }),
		'network.interface dump': () => Promise.resolve([
			{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] }
		]),
		'network.device status': () => Promise.resolve({ 'br-lan': { devtype: 'bridge', 'bridge-members': [ 'eth0' ] }, eth0: { devtype: 'ethernet', carrier: true } }),
		'luci.vantage wireless': () => wifiAns(),
		'luci.vantage thermal': () => Promise.resolve([]),
		'luci.vantage wired': () => Promise.resolve({ hosts: [ { mac: '00:00:5e:00:53:33', port: 'eth0', bridge: 'br-lan', seen: 2 } ] }),
		'luci-rpc getHostHints': () => { hintsCalls++; return Promise.resolve([]); },
		'iwinfo assoclist': () => Promise.resolve([]),
		'hostapd.phy0-ap0 get_clients': () => { hapdCalls++; return Promise.resolve({ freq: 5180, clients: [] }); },
		'hostapd.phy0-ap0 get_status': () => Promise.resolve({ bssid: '00:00:5e:00:53:aa' })
	};
	Object.assign(REPLIES, answers);
	try {
		const self = Object.create(view);
		self.st = {};
		const raw = await self.fetch();
		const m = model.build(raw);
		self.markWired(m, raw);
		assert.deepEqual([ raw.wifiMissing, raw.clientsPartial, m.wired, m.radios.length ], [ false, false, true, 0 ],
			'wired-only [] reply stays complete and switches to wired-only layout');
		assert.deepEqual(self.slowCache.wifi, {}, 'slowCache stores normalized empty object');
		assert.deepEqual(self.hintsCache, {});
		assert.equal(hintsCalls, 1);

		/* next poll within hints window does not re-ask empty [] hints */
		now += 5000;
		await self.fetch();
		assert.equal(hintsCalls, 1, 'empty [] hints reply was cached');

		/* idle SSID returning { clients: [] } caches cleanly for 30 s */
		wifiAns = () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ { ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'Idle' } } ] } });
		now += 5000;
		const rIdle1 = await self.fetch();
		assert.deepEqual(rIdle1.hapd['phy0-ap0'], { freq: 5180, clients: {} });
		assert.equal(hapdCalls, 1);
		now += 5000;
		await self.fetch();
		assert.equal(hapdCalls, 1, 'empty [] hostapd clients cached without repolling');

		/* non-empty array reply is still rejected as a failed wireless read */
		wifiAns = () => Promise.resolve([ 7 ]);
		now += 5000;
		const rBad = await self.fetch();
		assert.deepEqual([ rBad.wifi, rBad.wifiMissing, rBad.clientsPartial ], [ null, true, true ]);
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(answers)) delete REPLIES[k];
	}
});

test('presence: payload-free ubus [0] replies (resolved to 0 or undefined) normalize to {} for wireless and hints while rejecting errors (#271)', async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let now = 1.8e12, hintsCalls = 0;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	/* Match real LuCI L.resolveDefault: only rejections turn into the fallback. */
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).catch(() => d) };
	const model = load('vantage.model');
	let wifiAns = () => Promise.resolve(0);
	let hintsAns = () => { hintsCalls++; return Promise.resolve(0); };
	const answers = {
		'system info': () => Promise.resolve({ uptime: 120 }),
		'network.interface dump': () => Promise.resolve([
			{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', 'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 0 } ] },
			{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', 'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ], route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ] }
		]),
		'network.device status': () => Promise.resolve({
			eth1: { devtype: 'ethernet', up: true, carrier: true },
			'br-lan': { devtype: 'bridge', 'bridge-members': [ 'eth0' ] },
			eth0: { devtype: 'ethernet', carrier: true },
			wg0: { devtype: 'wireguard', up: true, carrier: true }
		}),
		'luci.vantage wireless': () => wifiAns(),
		'luci.vantage thermal': () => Promise.resolve([]),
		'luci.vantage wired': () => Promise.resolve({ hosts: [ { mac: '00:00:5e:00:53:33', port: 'eth0', bridge: 'br-lan', seen: 2 } ] }),
		'luci-rpc getHostHints': () => hintsAns(),
		'iwinfo assoclist': () => Promise.resolve([]),
		'hostapd.phy0-ap0 get_clients': () => Promise.resolve({ freq: 5180, clients: 0 }),
		'hostapd.phy0-ap0 get_status': () => Promise.resolve({ bssid: '00:00:5e:00:53:aa' })
	};
	Object.assign(REPLIES, answers);
	try {
		for (const okEmpty of [ 0, undefined ]) {
			hintsCalls = 0;
			wifiAns = () => Promise.resolve(okEmpty);
			hintsAns = () => { hintsCalls++; return Promise.resolve(okEmpty); };
			const self = Object.create(view);
			self.st = {};
			const raw = await self.fetch();
			const m = model.build(raw);
			self.markWired(m, raw);
			self.m = m;
			assert.deepEqual([ raw.wifi, raw.wifiMissing, raw.clientsPartial, m.wired ], [ {}, false, false, true ],
				'wired-only reply ' + String(okEmpty) + ' stays complete and selects wired layout');
			assert.deepEqual(self.pathNets().map(n => n.name), [ 'lan', 'wg0' ], 'wired-only path lists lan and wg0');
			assert.deepEqual(self.hintsCache, {});
			assert.equal(hintsCalls, 1);
			now += 5000;
			await self.fetch();
			assert.equal(hintsCalls, 1, 'empty hints reply ' + String(okEmpty) + ' is cached');
		}

		/* malformed payloads and rejections must still fail wireless reads */
		for (const bad of [ null, 1, 'oops', [ 7 ], { radio0: 'bad' } ]) {
			wifiAns = () => Promise.resolve(bad);
			const self = Object.create(view);
			self.st = {};
			const raw = await self.fetch();
			assert.deepEqual([ raw.wifi, raw.wifiMissing, raw.clientsPartial ], [ null, true, true ],
				'malformed wireless reply ' + JSON.stringify(bad) + ' fails');
		}
		wifiAns = () => Promise.reject(new Error('ubus code 7'));
		const selfErr = Object.create(view);
		selfErr.st = {};
		const rawErr = await selfErr.fetch();
		assert.deepEqual([ rawErr.wifi, rawErr.wifiMissing, rawErr.clientsPartial ], [ null, true, true ], 'rejected wireless call fails');

		/* nested hostapd.clients field: numeric 0 is still rejected (only top-level RPC [0] is 0) */
		wifiAns = () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ { ifname: 'phy0-ap0', config: { mode: 'ap', ssid: 'Idle' } } ] } });
		const selfHapd = Object.create(view);
		selfHapd.st = {};
		const rHapd = await selfHapd.fetch();
		assert.equal(rHapd.hapd['phy0-ap0'], null, 'hostapd get_clients with clients: 0 is rejected');
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(answers)) delete REPLIES[k];
	}
});

test('presence: real LuCI rpc.js frame { result: [0] } normalizes to {} for wireless and hints, while nonzero frames still fail (#271)', { skip: NO_RPC }, async () => {
	const saved = { L: global.L, document: global.document, now: Date.now };
	let now = 1.8e12;
	Date.now = () => now;
	global.document = { hidden: false, documentElement: { getAttribute: () => null } };
	global.L = {
		env: {}, url: (...p) => '/' + p.join('/'),
		isObject: v => v != null && typeof v === 'object' && !Array.isArray(v),
		bind: (fn, self, ...args) => fn.bind(self, ...args),
		raise: (type, fmt, ...args) => { throw new Error(fmt.format(...args)); },
		resolveDefault: (p, d) => Promise.resolve(p).catch(() => d)
	};
	try {
		const model = load('vantage.model');
		let hintsCalls = 0;
		const baseFrames = {
			'system info': () => ({ result: [ 0, { uptime: 42 } ] }),
			'network.interface dump': () => ({ result: [ 0, { interface: [
				{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'eth1', device: 'eth1', 'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 0 } ] },
				{ interface: 'lan', up: true, l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
				{ interface: 'wg0', up: true, proto: 'wireguard', l3_device: 'wg0', device: 'wg0', 'ipv4-address': [ { address: '198.51.100.40', mask: 24 } ], route: [ { target: '198.51.100.0', mask: 24, nexthop: '0.0.0.0', metric: 0 } ] }
			] } ] }),
			'network.device status': () => ({ result: [ 0, {
				eth1: { devtype: 'ethernet', up: true, carrier: true },
				'br-lan': { devtype: 'bridge', 'bridge-members': [ 'eth0' ] },
				eth0: { devtype: 'ethernet', carrier: true },
				wg0: { devtype: 'wireguard', up: true, carrier: true }
			} ] }),
			'luci.vantage wireless': () => ({ result: [ 0 ] }),
			'luci.vantage thermal': () => ({ result: [ 0, { zones: [] } ] }),
			'luci.vantage wired': () => ({ result: [ 0, { hosts: [ { mac: '00:00:5e:00:53:33', port: 'eth0', bridge: 'br-lan', seen: 2 } ] } ] }),
			'luci-rpc getHostHints': () => { hintsCalls++; return { result: [ 0 ] }; }
		};
		const self = Object.create(loadView(null, luciRpc(baseFrames)));
		self.st = {};
		const raw = await self.fetch();
		const m = model.build(raw);
		self.markWired(m, raw);
		self.m = m;
		assert.deepEqual([ raw.wifi, raw.wifiMissing, raw.clientsPartial, m.wired ], [ {}, false, false, true ],
			'real rpc.js { result: [0] } switches cleanly to wired-only layout');
		assert.deepEqual(self.pathNets().map(n => n.name), [ 'lan', 'wg0' ]);
		assert.deepEqual(self.hintsCache, {});
		assert.equal(hintsCalls, 1);
		now += 5000;
		await self.fetch();
		assert.equal(hintsCalls, 1, 'real rpc.js { result: [0] } hints cached');

		/* Non-zero ubus error frames and malformed payloads still fail through real rpc.js */
		for (const badFrame of [ [ 4 ], [ 6 ], [ 7 ], [ 0, 1 ], [ 0, [ 7 ] ], [ 0, null ], [ 0, 'bad' ] ]) {
			const badSelf = Object.create(loadView(null, luciRpc({ ...baseFrames, 'luci.vantage wireless': () => ({ result: badFrame }) })));
			badSelf.st = {};
			const r = await badSelf.fetch();
			assert.deepEqual([ r.wifi, r.wifiMissing, r.clientsPartial ], [ null, true, true ],
				'real rpc.js frame ' + JSON.stringify(badFrame) + ' fails');
		}
	} finally {
		global.L = saved.L; Date.now = saved.now;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
	}
});

/* ------------------------------------------ hide details for screenshots */

/* The whole dashboard as a browser builds it, from the e2e harness's
   synthetic router (dev/e2e/harness.js, its answers through a stand-in
   of LuCI's rpc): load(), render(), two polls, then every drawer it can
   open and the name form. Every name, address, MAC and SSID of the
   fixture must sit inside a vt-sens element, so a new field that
   forgets the class fails here; with the setting on, no tooltip may
   carry one either. */
const harness = require('../dev/e2e/harness.js');
const PRIVATE_KEY = 'vantage.private.v1';

/* what the fixture holds that names the network or the people on it */
function secretsOf(scenario) {
	const fx = harness.makeFixtures({ tick: 1 }, { scenario });
	const out = new Set([ fx.board.hostname ]);
	const mac = m => { out.add(m); out.add(m.replace(/:/g, '-')); };
	const addr = a => { if (a) out.add(String(a)); };
	Object.keys(fx.hints).forEach(m => { mac(m); out.add(fx.hints[m].name); fx.hints[m].ipaddrs.forEach(addr); });
	Object.values(fx.assoc).forEach(l => (l || []).forEach(s => mac(s.mac)));
	fx.fdbHosts.forEach(h => mac(h.mac));
	Object.values(fx.devs).forEach(d => { if (d.macaddr) mac(d.macaddr); });
	Object.values(fx.iwinfo).forEach(i => { out.add(i.ssid); mac(i.bssid); });
	Object.values(fx.wifi || {}).forEach(r => r.interfaces.forEach(i => out.add(i.config.ssid)));
	fx.ifaces.forEach(i => {
		(i['ipv4-address'] || []).concat(i['ipv6-address'] || []).forEach(a => addr(a.address));
		(i.route || []).forEach(r => { if (r.nexthop !== '0.0.0.0') addr(r.nexthop); });
		(i['dns-server'] || []).forEach(addr);
	});
	fx.aps.forEach(a => {
		out.add(a.name); addr(a.addr); out.add(a.report.hostname); mac(a.report.mac);
		a.report.ssids.forEach(s => out.add(s.ssid));
		a.report.stations.concat(a.report.wired).forEach(s => mac(s.mac));
	});
	Object.values(fx.wg).forEach(t => t.peers.forEach(p => { out.add(p.name); addr(p.endpoint.split(':')[0]); p.allowed_ips.forEach(a => addr(a.split('/')[0])); }));
	fx.upnp.rules.forEach(r => { addr(r.intaddr); out.add(r.host_hint); });
	return [ ...out ].filter(Boolean).map(s => s.toLowerCase());
}

/* rpc.declare over the harness's ubus answers: reject, expect and filter as LuCI's rpc.js applies them */
function harnessRpc(scenario) {
	const state = { tick: 0 }, opts = { scenario };
	let id = 0;
	return { declare: o => function(...args) {
		const a = {};
		(o.params || []).forEach((p, i) => { if (args[i] !== undefined) a[p] = args[i]; });
		const r = harness.handleUbus({ id: ++id, params: [ 'sid', o.object, o.method, a ] }, state, opts).result;
		if (o.reject && r[0] !== 0) return Promise.reject(new Error('RPC call to ' + o.object + '/' + o.method + ' failed with ubus code ' + r[0]));
		let ret = r.length > 1 ? r[1] : r[0];
		if (o.expect) {
			const k = Object.keys(o.expect)[0], want = o.expect[k];
			if (k && ret != null && typeof ret === 'object') ret = ret[k];
			if (ret == null || Object.prototype.toString.call(ret) !== Object.prototype.toString.call(want)) ret = want;
		}
		return Promise.resolve(o.filter ? o.filter(ret, a) : ret);
	} };
}

/* every text outside a vt-sens element, every tooltip and every field
   value that names something, each with a short path to it */
function leaks(node, secrets) {
	const out = [];
	const bad = s => { s = String(s).toLowerCase(); return secrets.some(x => s.indexOf(x) >= 0); };
	(function walk(n, sens, where) {
		if (n == null || n === '') return;
		if (!(n instanceof FNode)) {
			const s = typeof n === 'string' ? n : n.data;
			if (!sens && s != null && bad(s)) out.push(where + ': ' + JSON.stringify(s));
			return;
		}
		const cls = n.attrs.class || '', here = where + ' > ' + n.tag + (cls ? '.' + cls.split(' ').join('.') : '');
		/* vt-sr: words for a screen reader alone, never on the screen */
		const mine = sens || n.classList.contains('vt-sens') || n.classList.contains('vt-sr');
		if (n.text != null && !mine && bad(n.text)) out.push(here + ': ' + JSON.stringify(n.text));
		if (n.attrs.title != null && bad(n.attrs.title)) out.push(here + ' title: ' + JSON.stringify(n.attrs.title));
		if (n.tag === 'input' && !mine && n.value && bad(n.value)) out.push(here + ' value: ' + JSON.stringify(n.value));
		n.childNodes.forEach(c => walk(c, mine, here.split(' > ').slice(-3).join(' > ')));
	})(node, false, '');
	return out;
}

/* the dashboard of one scenario (the harness's, or 'compact': its
   router with the compact path), its storage as given: the view, its
   root, what each place it shows leaks, and flush() for a mutation;
   then(that) runs while the page is still set up */
async function privateDashboard(scenario, stored, then) {
	const saved = { now: Date.now };
	for (const k of [ 'E', 'document', 'window', 'L', 'fetch' ]) saved[k] = global[k];
	/* the polls 5 s apart: rates, and Top talkers with them */
	let now = Date.now();
	Date.now = () => now;
	let fake;
	withFakeDom(() => { fake = { E: global.E, document: global.document, window: global.window }; });
	const observers = [];
	const store = Object.assign(scenario === 'compact' ? { 'vantage.path.v1': 'compact' } : {}, stored);
	const fixture = scenario === 'compact' ? undefined : scenario;
	Object.assign(global, fake);
	Object.assign(global.window, {
		localStorage: { getItem: k => Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null, setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } },
		sessionStorage: { getItem: () => null, setItem() {} },
		addEventListener() {}, setInterval() {}, setTimeout: () => 0, requestAnimationFrame() {}, cancelAnimationFrame() {}, dispatchEvent: () => true,
		/* the browser's: what it watches gets a call at flush() */
		MutationObserver: class { constructor(cb) { this.cb = cb; this.on = false; observers.push(this); } observe() { this.on = true; } disconnect() { this.on = false; } }
	});
	Object.assign(global.document, { hidden: false, createElement: t => new FNode(t), body: new FNode('body'), hasFocus: () => true,
		documentElement: { getAttribute() { return null; }, setAttribute() {} } });
	global.L = { env: { media: '/luci-static/vantage', sessionid: 'x' }, url: (...p) => '/' + p.join('/'), resource: p => '/' + p,
		bind: (fn, s, ...a) => fn.bind(s, ...a), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d),
		isObject: v => v != null && typeof v === 'object' && !Array.isArray(v), require: n => Promise.resolve(load(n, { dom: fdom })) };
	global.fetch = () => Promise.resolve({ ok: false });
	FNode.prototype.getClientRects = () => [ {} ];
	FNode.prototype.scrollIntoView = () => {};
	const flush = () => observers.forEach(o => { if (o.on) o.cb([]); });
	try {
		/* LuCI's menu with the UPnP page: the tile asks */
		const menu = { satisfied: true, children: { admin: { satisfied: true, children: { services: { satisfied: true, children: { upnp: { satisfied: true } } } } } } };
		const v = loadView(fdom, harnessRpc(fixture), { poll: { add() {}, active: () => true }, ui: { menu: { load: () => Promise.resolve(menu) } } });
		const self = Object.create(v);
		/* no canvas here, so no backdrop to start or stop */
		self.motionOn = true;
		const root = self.render(await self.load());
		for (let i = 0; i < 3; i++) { now += 5000; await self.refresh(); await new Promise(r => setImmediate(r)); }
		flush();
		const secrets = secretsOf(fixture);
		const found = { page: leaks(root, secrets) };
		self.el.drawer.hidden = false;
		const open = (kind, id) => { self.ui.drawer = { kind, id }; self.ui.editing = null; self.paintDrawer(); flush(); found[kind + ' ' + id] = leaks(self.el.drawer, secrets); };
		self.m.clients.concat(self.m.wiredHosts || [], self.m.offline || []).forEach(c => open('client', c.mac));
		self.m.radios.forEach(r => open('radio', r.id));
		open('uplink', '');
		(self.m.uplinks || []).forEach(u => open('uplink', u.iface));
		open('device', 'device');
		(self.m.ports || []).forEach(p => open('port', p.id));
		/* both lists, grouped by network, under each quick filter (an access point's among them), and each SSID's */
		const list = () => leaks(self.tiles.clients, secrets);
		self.ui.sorts = { wifi: { key: 'ssid', dir: 1 }, wired: { key: 'net', dir: 1 } };
		for (const kind of [ 'wifi', 'wired' ]) {
			self.ui.kind = kind;
			for (const d of self.filterDefs()) { self.ui.chip = d[0]; self.paintClients(); flush(); found[kind + ' list ' + d[0]] = list(); }
		}
		(self.m.ssids || []).forEach(s => { self.filterSsid(s.ssid, s.band, s.id); flush(); found['ssid ' + s.id] = list(); });
		/* the name form, a name in it */
		const named = self.m.clients[0] || self.m.wiredHosts[0];
		open('client', named.mac);
		self.startRename(Object.assign({}, named, { alias: named.name }));
		flush();
		found.rename = leaks(self.el.drawer, secrets);
		const out = { self, root, found, store, flush, secrets };
		if (then) await then(out);
		return out;
	} finally {
		delete FNode.prototype.getClientRects;
		delete FNode.prototype.scrollIntoView;
		Date.now = saved.now;
		for (const k of [ 'E', 'document', 'window', 'L', 'fetch' ]) if (saved[k] === undefined) delete global[k]; else global[k] = saved[k];
	}
}

for (const scenario of [ 'router', 'compact', 'wired', 'sibling', 'mlo', 'shared-offload', 'apmoves', 'uplinks' ]) {
	test(`hide details (${scenario}): every name, address, MAC and SSID is inside a vt-sens element, and no tooltip names one`, async () => {
		const { root, found } = await privateDashboard(scenario === 'router' ? undefined : scenario, { [PRIVATE_KEY]: '1' });
		assert.ok(root.classList.contains('vt-private'), 'the stored setting is on at load');
		/* by the place shown (the page, a drawer, the name form) */
		assert.deepEqual(Object.entries(found).filter(e => e[1].length).map(e => e[0] + ' | ' + e[1].join('\n')), []);
	});
}

test('hide details: the toggle in the head switches the root, is kept for this browser, and hands the tooltips back', async () => {
	await privateDashboard(undefined, {}, ({ self, root, store, flush, secrets }) => {
		const btn = self.el.privateBtn;
		assert.equal(root.classList.contains('vt-private'), false, 'off by default');
		assert.equal(btn.getAttribute('aria-pressed'), 'false');
		assert.ok(btn.getAttribute('aria-label') && btn.getAttribute('title'), 'named for a screen reader and in its tooltip');
		assert.equal(btn.parent, self.el.layoutBtn.parent, 'in the head, beside Customize');
		const titled = () => root.all().filter(n => n.attrs.title != null && secrets.some(x => n.attrs.title.toLowerCase().indexOf(x) >= 0)).length;
		const before = titled();
		assert.ok(before > 0, 'off: the tooltips name things as before');
		btn.on.click();
		assert.equal(root.classList.contains('vt-private'), true);
		assert.equal(btn.getAttribute('aria-pressed'), 'true');
		assert.equal(store[PRIVATE_KEY], '1', 'kept for the next load');
		assert.equal(titled(), 0, 'on: no tooltip names anything');
		/* a poll that writes a tooltip again: held at once */
		const tip = root.all().filter(n => n.attrs['data-vt-title'] != null)[0];
		tip.setAttribute('title', tip.attrs['data-vt-title']);
		flush();
		assert.equal(tip.attrs.title, undefined);
		btn.on.click();
		assert.equal(root.classList.contains('vt-private'), false);
		assert.equal(btn.getAttribute('aria-pressed'), 'false');
		assert.equal(store[PRIVATE_KEY], undefined, 'off: nothing kept');
		assert.equal(titled(), before, 'off: every tooltip is back');
		assert.equal(root.all().filter(n => n.attrs['data-vt-title'] != null).length, 0);
	});
});

/* last in the file: load() sets the view's menu, which the tests above leave as it is */
test('crash: asked once, at load, never by the poll; a failed call is no answer', async () => {
	const saved = { L: global.L, menu: UI.menu, window: global.window, fetch: global.fetch };
	global.L = { env: { media: '/luci-static/vantage', resource_version: '25.12-1' }, resource: p => '/luci-static/resources/' + p,
		url: (...a) => '/cgi-bin/luci/' + a.join('/'), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.fetch = () => Promise.resolve({ ok: false, text: () => Promise.resolve('') });
	const store = { getItem: () => null, setItem() {}, removeItem() {} };
	global.window = { sessionStorage: store, localStorage: store };
	UI.menu = { load: () => Promise.resolve(null) };
	const reply = { pstore: true, now: 1798000000, crashes: [ { name: 'dmesg-ramoops-0', at: 1797996400, kind: 'panic', reason: 'Fatal exception', fn: 'mt7915_mac_tx_free', module: 'mt7915e' } ] };
	let asked = 0;
	try {
		REPLIES['system info'] = () => Promise.resolve({ localtime: 1798000000, uptime: 3000 });
		for (const [ answer, want ] of [ [ () => Promise.resolve(reply), reply ], [ () => Promise.reject(new Error('Access denied')), null ] ]) {
			REPLIES['luci.vantage crash'] = () => { asked++; return answer(); };
			const data = await Object.create(view).load();
			assert.deepEqual(data.crash, want);
			const self = Object.create(view);
			self.initState(Object.assign({ board: {}, canWrite: false, canRdns: false, mdns: null }, data));
			assert.deepEqual(self.st.crash, want && { pstore: true, kept: 1, sinceBoot: true,
				last: Object.assign({}, reply.crashes[0], { when: 1797996400, utc: false }) });
		}
		assert.equal(asked, 2, 'once a page');
	} finally {
		global.L = saved.L; UI.menu = saved.menu; global.fetch = saved.fetch;
		if (saved.window === undefined) delete global.window; else global.window = saved.window;
		for (const k of Object.keys(REPLIES)) delete REPLIES[k];
	}
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	assert.equal(src.split('callCrash(').length - 1, 1, 'one call, in load()');
	assert.ok(/load: function\(\) \{[\s\S]*?L\.resolveDefault\(callCrash\(\), null\)[\s\S]*?\n\t\},/.test(src));
	/* the health checks see it on every repaint */
	assert.equal(src.split('insight.health(').length - 1, src.split('crash: st.crash').length - 1);
});

test('paired AP: observed link warning and frame counts reach the row and drawer (#307, #309)', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const self = Object.create(dview);
	self.st = { staRates: {}, devRates: {}, clientHist: {}, gone: [] };
	self.ui = {};
	self.el = {};
	self.quiet = {};
	self.canWrite = false;
	const tree = list => { const n = new FNode('x'); append(n, list); return n; };
	const accessPoint = hall();
	accessPoint.report.ssids[0].htmode = 'HE80';
	const station = accessPoint.report.stations[0];
	Object.assign(station, { rxPhy: { ht: true }, txPhy: { ht: true }, txPackets: 800, txFailed: 200, txRetries: 400 });
	const draw = () => {
		self.m = apModel({ aps: [ accessPoint ] });
		const c = self.m.clients.find(c => c.ap);
		return { row: tree(self.clientCells(c, 0)), body: tree(self.drawerClient(c.mac).body) };
	};
	const { row, body } = draw();
	assert.ok(row.find('vt-pill').some(n => n.getAttribute('title') === 'Wi-Fi 4 link observed on a Wi-Fi 6 radio'));
	assert.match(body.textContent, /Wi-Fi 4 link observed on a Wi-Fi 6 radio/);
	assert.match(body.textContent, /800 sent · 400 retries · 200 failed/);
	assert.match(body.textContent, /80 MHz/);
	assert.doesNotMatch(body.textContent, /Tx power/);
	Object.assign(accessPoint.report.ssids[0], { htmode: 'HE80+80', txpower: 0 });
	const wide = draw().body.textContent;
	assert.ok(wide.includes('80+80 MHz'));
	assert.ok(wide.includes('Tx power0 dBm'));
	Object.assign(station, { txPackets: 0, txRetries: null, txFailed: 0, rxPhy: null });
	const partial = draw();
	assert.doesNotMatch(partial.body.textContent, /link observed/);
	assert.match(partial.body.textContent, /0 sent · — retries · 0 failed/);
	delete station.txPackets;
	delete station.txFailed;
	assert.doesNotMatch(draw().body.textContent, /Frames to device/);

	/* #310: older collector (no moves array) hides Recent moves; newer collector renders moves, pause gap and Roaming mark */
	const secondAp = {
		...hall(), id: '00000000000000b2', name: 'ap-den', addr: '192.0.2.11',
		report: { ...accessPoint.report, mac: '02:00:5e:10:00:02', stations: [] }
	};
	self.m = apModel({ aps: [ accessPoint, secondAp ] });
	assert.doesNotMatch(tree(self.drawerClient(station.mac).body).textContent, /Recent moves/, 'hidden when collector has no moves field');

	self.m = apModel({
		aps: [ accessPoint, secondAp ],
		moves: [
			{ mac: station.mac, from: secondAp.id, to: accessPoint.id, band: '5g', age: 20 },
			{ mac: station.mac, from: accessPoint.id, to: secondAp.id, band: '5g', age: 90 },
			{ mac: station.mac, from: secondAp.id, to: accessPoint.id, band: '5g', age: 200 }
		],
		moveGaps: [ { age: 500, duration: 120 } ]
	});
	const bouncing = self.m.clients.find(x => x.mac === station.mac);
	const bRow = tree(self.clientCells(bouncing, 0));
	const bBody = tree(self.drawerClient(station.mac).body);
	assert.ok(bRow.find('vt-pill').some(n => n.textContent === 'Roaming' && /At least 3 moves/.test(n.getAttribute('title'))));
	assert.match(bBody.textContent, /Recent moves/);
	assert.match(bBody.textContent, /Inferred between paired access points/);
	assert.match(bBody.textContent, /At least 3 moves between paired access points in the last 5 minutes\./);
	assert.match(bBody.textContent, /ap-den → ap-hall/);
	assert.match(bBody.textContent, /Paused for 2m 0s while no dashboard was open/);
}));

test('Support summary: includes versions, sampling, capabilities and counts, excludes sensitive/provider/error text, and marks hidden data unavailable', t => {
	const savedL = global.L;
	global.L = { env: { media: '/luci-static/vantage' }, url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });

	/* deep links: #support and #support=<arbitrary> open support without taking arbitrary id */
	assert.deepEqual(openFor('#support').opened, [ [ 'support', 'support' ] ]);
	assert.deepEqual(openFor('#support=%3Cb%3Eevil').opened, [ [ 'support', 'support' ] ]);

	withFakeDom(() => {
		global.window.setTimeout = () => 0;
		const self = Object.create(dview);
		self.el = { drawerSay: new FNode('span'), drawerBody: new FNode('div') };
		self.chartStyle = 'mirror';
		self.pathForm = 'compact';
		self.lay = { tier: 'wide' };
		self.canWrite = true;
		self.collectorPerm = true;
		self.wgAnswered = true;
		self.upnpAnswered = true;
		self.statusRead = true;
		self.connections = { count: 142, max: 16384 };
		self.hwGot = true;
		self.tileAll = [ 'tailnet', 'dns' ];
		self.lastRaw = {};
		self.m = {
			wired: false,
			device: {
				model: 'Secret-Hardware-Model-9000',
				hostname: 'my-private-router',
				firmware: 'OpenWrt 25.12.6 r28427-6df0e3d02a',
				kernel: '6.6.86',
				target: 'mediatek/filogic',
				system: 'Secret Board SoC'
			},
			uplinks: [ { iface: 'wan_secret', ipv4: [ '203.0.113.10/24' ], gateway: '203.0.113.1', dns: [ '198.51.100.53' ], tunnel: { iface: 'wg_priv', proto: 'wireguard' } } ],
			networks: [ { name: 'lan_secret', ipv4: '192.0.2.1/24' }, { name: 'guest_secret', ipv4: '198.51.100.1/24' } ],
			radios: [ { id: 'radio0', up: true }, { id: 'radio1', up: false } ],
			ssids: [ { id: 'phy0-ap0', ssid: 'MySecretSSID-5G' } ],
			clients: [
				{ mac: '00:00:5e:00:53:01', name: 'Alices-Phone', ssid: 'MySecretSSID-5G', ips: [ '192.0.2.44' ] },
				{ mac: '00:00:5e:00:53:02', name: 'Bobs-Laptop', ssid: 'MySecretSSID-5G', ips: [ '2001:db8::45' ], ap: { id: 'ap1', name: 'Hallway-AP', addr: '192.0.2.10' } }
			],
			wiredHosts: [ { mac: '00:00:5e:00:53:31', name: 'Basement-NAS', port: 'lan1', ips: [ '192.0.2.50' ] } ],
			ports: [ { name: 'lan1', link: true }, { name: 'lan2', link: false } ],
			accessPoints: [
				{ id: 'ap1', name: 'Hallway-AP', addr: '192.0.2.10', state: 'ok' },
				{ id: 'ap2', name: 'Attic-AP', addr: '192.0.2.11', state: 'offline', error: 'ssh-secret-error-detail' }
			],
			extra: [ 'xtailnet' ]
		};
		self.st = {
			rdnsOff: false,
			mdnsOff: false,
			traffic: { acct: true },
			wg: [ { name: 'wg_priv', peers: [ { name: 'peer-secret' }, { name: 'peer-two' } ] } ],
			upnp: { maps: [ { extPort: 443, intClient: '192.0.2.99', descr: 'secret-forward' } ] },
			temps: [ { name: 'cpu-secret-sensor', celsius: 55 } ],
			crash: { pstore: true, last: { kind: 'oops', reason: 'Oops: secret-panic-msg', fn: 'secret_kernel_fn', module: 'secret_mod' } },
			ext: { tailnet: { data: { title: 'SecretTailnet', summary: 'tailnet-secret.ts.net', rows: [ { label: 'node', value: 'secret-node' } ] } } },
			lastErr: 'RPC secret failure message'
		};

		const text = self.supportSummary();
		assert.match(text, /^Vantage: \d+\.\d+\.\d+/m);
		assert.ok(text.includes('Firmware: OpenWrt 25.12.6 r28427-6df0e3d02a'));
		assert.ok(text.includes('Kernel: 6.6.86'));
		assert.ok(text.includes('Target: mediatek/filogic'));
		assert.ok(text.includes('Theme: vantage'));
		assert.ok(text.includes('- Power mode: standard'));
		assert.ok(text.includes('- Client rates: 5s'));
		assert.ok(text.includes('- Network path: compact'));
		assert.ok(text.includes('- Chart style: mirror'));
		assert.ok(text.includes('- Layout tier: wide'));
		assert.ok(text.includes('- Device naming: available'));
		assert.ok(text.includes('- Reverse DNS: available'));
		assert.ok(text.includes('- Per-device traffic: active'));
		assert.ok(text.includes('- Paired access points: active'));
		assert.ok(text.includes('- WireGuard: active'));
		assert.ok(text.includes('- UPnP: active'));
		assert.ok(text.includes('- Status counters: active'));
		assert.ok(text.includes('- Switch counters: active'));
		assert.ok(text.includes('- Provider tiles: 1 active of 2 permitted'));
		assert.ok(text.includes('- Uplinks: 1 (1 full-tunnel)'));
		assert.ok(text.includes('- Radios: 2 (1 up)'));
		assert.ok(text.includes('- Wi-Fi clients: 1 local, 1 via APs'));
		assert.ok(text.includes('- Wired devices: 1'));
		assert.ok(text.includes('- Ports: 2 (1 up)'));
		assert.ok(text.includes('- Paired APs: 1 of 2 reporting'));
		assert.ok(text.includes('- WireGuard: 1 tunnels, 2 peers'));
		assert.ok(text.includes('- UPnP: 1 maps'));
		assert.ok(text.includes('- Active connections: 142 of 16384'));
		assert.ok(text.includes('- Provider tiles: 1 of 2'));
		assert.ok(text.includes('- Thermal zones: 1'));

		/* none of the sensitive identifiers, names, addresses, errors or provider text may appear */
		for (const forbidden of [
			'Secret-Hardware-Model-9000', 'my-private-router', 'Secret Board SoC',
			'wan_secret', '203.0.113.10', '203.0.113.1', '198.51.100.53', 'wg_priv',
			'lan_secret', 'guest_secret', '192.0.2.', '2001:db8::45', '00:00:5e',
			'MySecretSSID-5G', 'Alices-Phone', 'Bobs-Laptop', 'Basement-NAS',
			'Hallway-AP', 'Attic-AP', 'ssh-secret-error-detail',
			'peer-secret', 'secret-forward', 'cpu-secret-sensor',
			'secret-panic-msg', 'secret_kernel_fn', 'secret_mod',
			'tailnet', 'SecretTailnet', 'secret-node', 'RPC secret failure message'
		]) assert.ok(!text.includes(forbidden), `summary leaked "${forbidden}"`);

		/* Copy button copies the preview text and updates button + screen-reader status */
		let copied = null;
		self.copyText = (s, node) => { copied = { s, node }; return { then: cb => { cb(true); } }; };
		const drawer = self.drawerSupport();
		const root = new FNode('div');
		append(root, drawer.body);
		self.el.drawerBody = root;
		const copyBtn = root.find('vt-support-copy')[0];
		assert.equal(copyBtn.textContent, 'Copy summary');
		copyBtn.on.click();
		assert.equal(copied.s, text);
		assert.equal(copied.node.tag, 'pre');
		assert.equal(copyBtn.textContent, 'Copied');

		/* restricted login: every permission-hidden capability and count says unavailable, never 0 */
		const restricted = Object.create(dview);
		restricted.canWrite = false;
		restricted.collectorPerm = false;
		restricted.wgAnswered = false;
		restricted.upnpAnswered = false;
		restricted.statusRead = false;
		restricted.tileAll = null;
		restricted.m = { wired: true, device: {}, uplinks: [], networks: [], radios: [], ssids: [], clients: [], wiredHosts: [], ports: [], accessPoints: [], extra: [] };
		restricted.st = { rdnsOff: true, mdnsOff: true, wg: [], upnp: null, crash: null, temps: [] };
		const rText = restricted.supportSummary();
		for (const line of [
			'- Device naming: unavailable',
			'- Reverse DNS: unavailable',
			'- Per-device traffic: unavailable',
			'- Paired access points: unavailable',
			'- WireGuard: unavailable',
			'- UPnP: unavailable',
			'- Status counters: unavailable',
			'- Provider tiles: unavailable',
			'- mDNS: unavailable',
			'- Kernel pstore: unavailable',
			'- Paired APs: unavailable',
			'- WireGuard: unavailable',
			'- UPnP: unavailable',
			'- Active connections: unavailable',
			'- Provider tiles: unavailable'
		]) assert.ok(rText.includes(line), `restricted summary missing "${line}"`);
		/* builds locally without any RPC or fetch calls */
		const drawerSrc = fs.readFileSync(path.join(RES, 'vantage/drawer.js'), 'utf8');
		const block = drawerSrc.slice(drawerSrc.indexOf('supportSummary: function'), drawerSrc.indexOf('deviceNets: function'));
		assert.doesNotMatch(block, /fetch|XMLHttpRequest|rpc\.|call[A-Z]\w*\(/);
	});
});

test('Proxies in the network path and uplink drawer: running/stopped badges, menu-gated links and poll stability (#7)', t => withFakeDom(() => {
	const savedL = global.L;
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; });
	const self = Object.create(dview);
	self.hasPage = page => Array.isArray(page) && page[2] === 'openclash';
	self.pageLink = (page, label) => self.hasPage(page) ? E('a', { 'class': 'vt-btn', 'href': L.url.apply(L, page) }, [ label ]) : '';
	const h = { proxies: new FNode('span'), proxySig: '' };
	h.proxies.hidden = true;

	/* empty: stays hidden */
	self.paintProxies(h, []);
	assert.equal(h.proxies.hidden, true);
	assert.equal(h.proxies.children.length, 0);

	/* suites: OpenClash linked (in menu), PassWall plain span (not in menu), sing-box plain span (no page) */
	const suites = [
		{ id: 'openclash', name: 'OpenClash', running: true, page: [ 'admin', 'services', 'openclash' ] },
		{ id: 'passwall', name: 'PassWall', running: false, page: [ 'admin', 'services', 'passwall' ] },
		{ id: 'sing-box', name: 'sing-box', running: true, page: null }
	];
	self.paintProxies(h, suites);
	assert.equal(h.proxies.hidden, false);
	assert.equal(h.proxies.children.length, 3);
	assert.deepEqual(h.proxies.children.map(n => [ n.tag, n.getAttribute('href'), n.classList.contains('vt-link-proxy-on'), n.textContent ]), [
		[ 'a', '/cgi-bin/luci/admin/services/openclash', true, 'OpenClashrunning' ],
		[ 'span', null, false, 'PassWallstopped' ],
		[ 'span', null, true, 'sing-boxrunning' ]
	]);

	/* unchanged poll preserves badge DOM nodes */
	const firstKids = h.proxies.children.slice();
	self.paintProxies(h, suites);
	assert.ok(h.proxies.children.every((n, i) => n === firstKids[i]), 'unchanged proxies keep existing nodes');

	/* Uplink drawer lists the suites and links only menu-permitted ones */
	self.m = {
		uplink: { iface: 'wan', dev: 'eth1', l3dev: 'eth1', up: true, carrier: true, proto: 'dhcp', ipv4: [ '203.0.113.10/24' ], ipv6: [], dns: [], stats: {} },
		uplinks: [],
		proxies: suites
	};
	self.m.uplinks = [ self.m.uplink ];
	self.st = { uplinkRate: null, devRates: {}, hist: { net: {} } };
	const root = new FNode('div');
	append(root, self.drawerUplink('').body);
	const rows = root.find('vt-dproxy');
	assert.equal(rows.length, 3);
	assert.equal(rows[0].children[0].tag, 'a');
	assert.equal(rows[0].children[0].getAttribute('href'), '/cgi-bin/luci/admin/services/openclash');
	assert.equal(rows[1].children[0].tag, 'span');
	assert.match(rows[1].textContent, /PassWall.*stopped/);
	assert.match(rows[2].textContent, /sing-box.*running/);
}));

test('shared WAN and LAN port UI (#166): Unavailable with explanation, measured zero upload, cleared stale chart/sparkline live markers and sessionStorage reload', t => withFakeDom(() => {
	const savedL = global.L, savedNow = Date.now;
	let now = 1.8e12;
	Date.now = () => now;
	global.document.createElement = tag => new FNode(tag);
	global.L = { env: { sessionid: '0123456789abcdef' }, url: (...p) => '/cgi-bin/luci/' + p.join('/') };
	t.after(() => { global.L = savedL; Date.now = savedNow; });

	const sess = Object.create(null);
	global.window.sessionStorage = {
		getItem: k => Object.prototype.hasOwnProperty.call(sess, k) ? sess[k] : null,
		setItem: (k, v) => { sess[k] = String(v); }
	};

	const insight = load('vantage.insight');
	const self = Object.create(dview);
	self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
	self.el = {};
	self.foldEls = {};
	self.foldBtns = {};
	self.folds = {};
	const chartTile = self.buildChart();
	const heroTile = self.buildHero();

	/* Prior history with both directions measured, then software offload enabled with measured 0 bit/s upload */
	const up = {
		iface: 'wan', dev: 'eth0', l3dev: 'eth0', statsDev: 'eth0', minus: [ 'eth0.1' ],
		unreliable: { rx: 'sw', tx: null }, isWan: true, up: true, carrier: true,
		speed: { mbps: 1000, duplex: 'full' }, proto: 'dhcp', uptime: 120,
		ipv4: [ '203.0.113.10/24' ], ipv6: [], dns: [ '203.0.113.1' ], gateway: '203.0.113.1',
		defaultRoute: true, stats: { rx_bytes: 50000, tx_bytes: 20000 }
	};
	self.m = {
		wired: false, device: { model: 'Router', uptime: 120, load: [ 0.1, 0.1, 0.1 ], storage: [] },
		uplink: up, uplinks: [ up ], networks: [], addrNets: [], radios: [], ssids: [], clients: [], wiredHosts: [], accessPoints: [], ports: []
	};
	self.st.hist.net['up:wan'] = [
		[ now - 20000, 40e6, 5e6 ],
		[ now - 15000, 42e6, 6e6 ],
		[ now - 10000, null, null ],
		[ now - 5000, null, 0 ],
		[ now, null, 0 ]
	];
	self.st.uplinkRate = { rx: null, tx: 0 };

	/* 1. Network path: Download says Unavailable with explanation; measured 0 bit/s Upload stays visible */
	self.paintHero();
	assert.equal(self.hero.dnVal.textContent, 'Unavailable');
	assert.equal(self.hero.dnUnit.textContent, '');
	assert.ok(self.hero.dnEl.classList.contains('vt-link-na'));
	assert.match(self.hero.dnEl.getAttribute('title'), /software flow offloading is on: upload is counted as download too/);
	assert.equal(self.hero.upVal.textContent, '0', 'measured zero upload kept visible');
	assert.equal(self.hero.upUnit.textContent, 'bit/s');
	assert.equal(self.hero.linkNote.hidden, false);
	assert.equal(self.hero.linkNote.textContent, 'shared port · flow offload');

	/* 2. Health summary: keeps 0 bit/s upload headline and notes Download Unavailable */
	const h = insight.health(self.m, { uplinkRate: self.st.uplinkRate, byChip: false })[0];
	assert.equal(h.value, '↑ 0 bit/s');
	assert.match(h.reason, /↓\u00a0Unavailable/);
	assert.match(h.detail, /now 0 bit\/s up; download unavailable/);

	/* 3. Throughput chart: Download readout is Unavailable with NO stale live dot; Upload readout is 0 bit/s WITH its live dot */
	self.paintChart();
	const nowEls = chartTile.find('vt-mult-now');
	assert.match(nowEls[0].textContent, /↓ Unavailable/);
	assert.match(nowEls[0].getAttribute('title'), /software flow offloading/);
	assert.match(nowEls[1].textContent, /↑ 0 bit\/s/);
	const liveDots = chartTile.find('vt-sk-dot');
	assert.equal(liveDots.length, 1, 'stale Download live dot cleared; only Upload live dot remains');
	assert.ok(liveDots[0].classList.contains('vt-dir-up'), 'remaining live dot belongs to Upload');

	/* 4. Uplink drawer: From network says Unavailable, To network says 0 bit/s, explanation note shown, sparkline has 1 live dot */
	const drw = new FNode('div');
	append(drw, self.drawerUplink('').body);
	const cards = drw.find('vt-dcard');
	assert.match(cards[0].textContent, /From networkUnavailable/);
	assert.match(cards[1].textContent, /To network0 bit\/s/);
	assert.match(drw.find('vt-notes')[0].textContent, /software flow offloading is on: upload is counted as download too/);
	assert.equal(drw.find('vt-sk-dot').length, 1);

	/* 5. sessionStorage reload preserves partial [t, null, tx] and break [t, null, null] history */
	self.storeDirty = true;
	self.saveStore(true);
	const reloaded = Object.create(dview);
	reloaded.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
	assert.deepEqual(reloaded.st.hist.net['up:wan'], self.st.hist.net['up:wan']);
	assert.ok(heroTile);
}));

test('paired access points: Wired count stays stable when a Wi-Fi client leaves an AP before its bridge FDB entry ages out (#406)', () => withFakeDom(() => {
	const AP_MAC = '00:00:5e:00:53:10', PRINTER = '00:00:5e:00:53:32', PHONE = '00:00:5e:00:53:31';
	const start = 1_700_000_000_000;
	let tick = start;
	const oldNow = Date.now, savedL = global.L;
	Date.now = () => tick;
	global.L = { url: (...a) => '/' + a.join('/'), resolveDefault: p => p };
	const apReport = (age, stations, extra, repExtra) => Object.assign({
		id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', state: 'ok', age,
		report: Object.assign({
			mac: AP_MAC,
			ssids: [ { ifname: 'phy1-ap0', ssid: 'Home', bssid: '02:00:5e:00:53:11', freq: 5180, channel: 36, band: '5g' } ],
			stations, wired: []
		}, repExtra)
	}, extra);
	const baseDevs = {
		wan: { devtype: 'ethernet', up: true, carrier: true, speed: 1000, statistics: { rx_bytes: 1000, tx_bytes: 1000 } },
		'br-lan': { devtype: 'bridge', up: true, 'bridge-members': [ 'lan1' ] },
		lan1: { devtype: 'ethernet', up: true, carrier: true, speed: 1000, statistics: { rx_bytes: 5000, tx_bytes: 5000 } }
	};
	const baseIfaces = [
		{ interface: 'wan', up: true, proto: 'dhcp', l3_device: 'wan', device: 'wan', 'ipv4-address': [ { address: '203.0.113.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 0 } ] },
		{ interface: 'lan', up: true, proto: 'static', l3_device: 'br-lan', device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] }
	];
	const baseHints = {
		[AP_MAC]: { name: 'ap-hall', ipaddrs: [ '192.0.2.10' ], ip6addrs: [] },
		[PRINTER]: { name: 'printer', ipaddrs: [ '192.0.2.32' ], ip6addrs: [] },
		[PHONE]: { name: 'phone', ipaddrs: [ '192.0.2.31' ], ip6addrs: [] }
	};
	try {
		const self = Object.assign(Object.create(dview), {
			resolveMore() {}, saveStore() {}, paint() {}, el: {},
			aliases: { [PHONE]: { name: 'My Phone', sid: 'c1' } }
		});
		self.initState({ raw: {} });
		const poll = (ms, ap, fdb) => {
			tick = start + ms;
			return self.ingest({
				at: tick, started: tick,
				info: { uptime: 1000 + ms / 1000, localtime: Math.floor(tick / 1000) },
				ifaces: baseIfaces, devs: baseDevs, wifi: {}, assoc: {}, hints: baseHints,
				fdb, neigh: [], routes: [ { family: 4, dev: 'wan', metric: 0 } ],
				collector: ap === null ? null : { aps: [ ap ] }, collectorAt: tick, collectorAsked: tick
			});
		};
		const fdbWith = phoneSeen => [
			{ mac: AP_MAC, port: 'lan1', bridge: 'br-lan', seen: 1 },
			{ mac: PRINTER, port: 'lan1', bridge: 'br-lan', seen: 12 },
			...(phoneSeen != null ? [ { mac: PHONE, port: 'lan1', bridge: 'br-lan', seen: phoneSeen } ] : [])
		];

		/* Poll 1: AP + printer + phone on lan1; phone associated with AP -> 2 wired hosts */
		const m1 = poll(0, apReport(2, [ { mac: PHONE, ifname: 'phy1-ap0', signal: -58, rxRate: 72200, txRate: 144400, connected: 30 } ]), fdbWith(85));
		assert.deepEqual(m1.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ]);
		assert.equal(m1.offline.length, 0);

		/* Poll 2a: incomplete AP report without phone -> still 2 wired hosts, and NOT falsely offline */
		const mInc = poll(10_000, apReport(2, [], null, { incomplete: true }), fdbWith(90));
		assert.deepEqual(mInc.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ]);
		assert.equal(mInc.offline.length, 0, 'incomplete AP report does not declare named phone offline');
		assert.equal(mInc.clientsPartial, true);

		/* Poll 2b: fresh, complete AP report without phone; lingering FDB (seen: 95) -> still 2 wired hosts, named phone cleanly offline */
		const m2 = poll(20_000, apReport(2, []), fdbWith(95));
		assert.deepEqual(m2.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ], 'Wired stays at 2 (AP + printer)');
		assert.deepEqual(m2.offline.map(c => c.mac), [ PHONE ], 'named phone moves cleanly to Offline instead of Wired');
		assert.equal(m2.clientsPartial, false);

		/* rerender() on Poll 2 stays idempotent */
		self.rerender();
		assert.deepEqual(self.m.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ], 'rerender preserves suppression');

		/* Poll 3: phone FDB entry ages out -> Wired stays at 2 */
		const m3 = poll(30_000, apReport(2, []), fdbWith(null));
		assert.deepEqual(m3.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ]);

		/* Poll 4: phone later plugs into Ethernet on the same switch -> Wired rises to 3 */
		const m4 = poll(40_000, apReport(2, []), fdbWith(2));
		assert.deepEqual(m4.wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER, PHONE ]);

		/* Also verify fresh Ethernet traffic BEFORE FDB ages out supersedes suppression immediately */
		const self2 = Object.assign(Object.create(dview), { resolveMore() {}, saveStore() {}, paint() {}, el: {}, aliases: {} });
		self2.initState({ raw: {} });
		const poll2 = (ms, ap, fdb) => {
			tick = start + 100_000 + ms;
			return self2.ingest({
				at: tick, started: tick,
				info: { uptime: 1100 + ms / 1000, localtime: Math.floor(tick / 1000) },
				ifaces: baseIfaces, devs: baseDevs, wifi: {}, assoc: {}, hints: baseHints,
				fdb, neigh: [], routes: [ { family: 4, dev: 'wan', metric: 0 } ],
				collector: { aps: [ ap ] }, collectorAt: tick, collectorAsked: tick
			});
		};
		assert.deepEqual(poll2(0, apReport(2, [ { mac: PHONE, ifname: 'phy1-ap0', signal: -58, rxRate: 72200, txRate: 144400, connected: 30 } ]), fdbWith(85)).wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ]);
		assert.deepEqual(poll2(10_000, apReport(2, []), fdbWith(95)).wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER ]);
		assert.deepEqual(poll2(20_000, apReport(2, []), fdbWith(2)).wiredHosts.map(h => h.mac), [ AP_MAC, PRINTER, PHONE ], 'fresh Ethernet activity after departure shows immediately');
	} finally { Date.now = oldNow; global.L = savedL; }
}));
