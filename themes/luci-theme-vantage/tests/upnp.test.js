'use strict';
/* The dashboard's UPnP tile (#185): model.upnp, which checks the answer
   of LuCI's own luci.upnp get_status (luci-app-upnp's rpcd plugin, the
   call of its status page); the view, which asks only where LuCI's menu
   lets this login open the UPnP page (the entry the firewall overview
   looks for), with the slow part of the poll, normally every 30 s, in
   a request of its own that no poll waits on for more than 2 s, and
   draws the maps read-only (IPv4 ones: the plugin lists no others); the layout, where the tile exists only then;
   and the replay's --upnp scene. Without the package, or for a login
   without its group, nothing changes: no call, the same layouts. The
   view runs with stub LuCI modules, as in view.test.js; its helpers for
   a small DOM are repeated here so that this file stands alone. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { load, RES } = require('./luci-stub');

const model = load('vantage.model');
const layout = load('vantage.layout');

const REPLIES = {};
const UI = {};
/* as LuCI's rpc.js answers a declare: a ubus status other than 0 rejects
   only with reject set, else it is the expected default; a JSON-RPC error
   (-32000 no object, -32002 access denied) always rejects */
const declare = o => function(...args) {
	const f = REPLIES[o.object + ' ' + o.method], p = f ? f(...args) : Promise.resolve(null);
	return o.reject ? p : p.catch(e => { if (/ubus code [1-9]/.test(String(e && e.message))) return o.expect ? Object.values(o.expect)[0] : null; throw e; });
};
function loadView(dom) {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const stubs = { view: { extend: p => p }, rpc: { declare }, poll: { active() { return true; } }, ui: UI, dom: dom || {} };
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	return new Function(...params, src)(...values);
}
const VIEW_SRC = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');

const { FNode, withPatchDom, dashboardSources } = require('./dom-stub');
const withDom = fn => withPatchDom(fn, { restoreNow: true });

const view = loadView();

/* a rule as luci-app-upnp's plugin lists one: numbers from nft, num as text, descr '' without a lease line;
   expires and host_hint only where the lease file and the host hints have them */
const rule = (proto, ext, addr, to, extra) => Object.assign({ num: '1', proto, extport: ext, intaddr: addr, intport: to, descr: '' }, extra);
/* LuCI's menu tree, as ui.menu.load() gives it, with the UPnP page satisfied or not */
const tree = (sat, svc) => ({ satisfied: true, children: { admin: { satisfied: true, children: { services: { satisfied: svc !== false, children: {
	upnp: { satisfied: sat, title: 'UPnP IGD & PCP', action: { type: 'view', path: 'upnp/upnp' } } } } } } } });
const GONE = 'RPC call to luci.upnp/get_status failed with error -32000: Object not found';

/* ---------------------------------------------------------------- model */

test('model.upnp: the plugin\'s answer, checked: by external port, then protocol; the lease\'s end only where it has one', () => {
	const now = 1700000000;
	const r = model.upnp({ rules: [
		rule('UDP', 51413, '192.0.2.23', 51413, { num: '1', descr: ' Transmission at 51413 ', expires: -now, host_hint: 'laptop.lan' }),
		rule('TCP', 51413, '192.0.2.23', 51413, { num: '2', descr: 'Transmission at 51413', expires: -now, host_hint: 'laptop.lan' }),
		rule('udp', '3074', '192.0.2.41', '3074', { num: '3', descr: 'Game console', expires: 3480.6, host_hint: 'console' }),
		rule('TCP', 8443, '192.0.2.250', 443, { num: '4', descr: 'Camera', expires: 86400 }),
		/* a map no lease line names (24.10's plugin, or a lease file not read): no description, no end, no hint */
		rule('UDP', 9308, '192.0.2.88', 9308)
	] });
	assert.equal(r.more, false);
	assert.deepEqual(r.maps, [
		{ proto: 'UDP', extport: 3074, addr: '192.0.2.41', intport: 3074, descr: 'Game console', hint: 'console', expires: 3480 },
		{ proto: 'TCP', extport: 8443, addr: '192.0.2.250', intport: 443, descr: 'Camera', hint: null, expires: 86400 },
		{ proto: 'UDP', extport: 9308, addr: '192.0.2.88', intport: 9308, descr: '', hint: null, expires: null },
		{ proto: 'TCP', extport: 51413, addr: '192.0.2.23', intport: 51413, descr: 'Transmission at 51413', hint: 'laptop', expires: null },
		{ proto: 'UDP', extport: 51413, addr: '192.0.2.23', intport: 51413, descr: 'Transmission at 51413', hint: 'laptop', expires: null }
	]);
	/* an end below zero: the plugin's arithmetic for a map without one (0 less now), or one just run out */
	assert.deepEqual([ -1, 0, -now, 1, 604800, 2 ** 32, Infinity, NaN, '600', null ].map(e => model.upnp({ rules: [ rule('TCP', 80, '192.0.2.5', 80, { expires: e }) ] }).maps[0].expires),
		[ null, null, null, 1, 604800, null, null, null, null, null ]);
	/* no reply in the plugin's form is not "no maps" */
	for (const r of [ null, undefined, 'x', 7, [], [ rule('TCP', 80, '192.0.2.5', 80) ], {}, { rules: 'x' }, { rules: {} }, { result: 'OK' } ])
		assert.equal(model.upnp(r), null, JSON.stringify(r));
	assert.deepEqual(model.upnp({ rules: [] }), { maps: [], more: false });
	/* nor is an error text in the rules' place (#205: a build of the plugin that answers so when it could not read the
	   firewall): the plugin's own word that it could not tell, which is an answer of the plugin's all the same */
	assert.deepEqual(model.upnp({ rules: [], error: 'Unable to read port mapping firewall rules' }), { failed: true });
	/* rules of which none can be read stay no answer, with an error text or without */
	assert.equal(model.upnp({ rules: [ {} ], error: 'x' }), null);
	for (const e of [ '', null, 7, {} ]) assert.deepEqual(model.upnp({ rules: [], error: e }), { maps: [], more: false }, 'no text is no error: ' + JSON.stringify(e));
	/* and rules that came with one are read as ever */
	assert.equal(model.upnp({ rules: [ rule('TCP', 80, '192.0.2.5', 80) ], error: 'x' }).maps.length, 1);
	/* the answer of a real router (OpenWrt 24.10.8, luci-app-upnp 26.301), its form exactly: num as text, a lease
	   with its end, host_hint null where no hint names the address */
	const real = JSON.parse('{ "rules": [ { "num": "1", "proto": "TCP", "extport": 51413, "intaddr": "192.0.2.23", "intport": 51413, "descr": "Transmission at 51413", "expires": 592, "host_hint": null } ] }');
	assert.deepEqual(model.upnp(real), { maps: [ { proto: 'TCP', extport: 51413, addr: '192.0.2.23', intport: 51413, descr: 'Transmission at 51413', hint: null, expires: 592 } ], more: false });
});

test('model.upnp: junk is left out, one external port and protocol once, at most 256, text made safe', () => {
	const ok = rule('TCP', 80, '192.0.2.5', 8080);
	const junk = [ null, 'x', 7, [ ok ], rule('', 80, '192.0.2.5', 80), rule('T', 81, '192.0.2.5', 80), rule('TCP-IP', 82, '192.0.2.5', 80), rule(6, 83, '192.0.2.5', 80),
		rule('TCP', 0, '192.0.2.5', 80), rule('TCP', 65536, '192.0.2.5', 80), rule('TCP', 84.5, '192.0.2.5', 80), rule('TCP', '85x', '192.0.2.5', 80), rule('TCP', 86, '192.0.2.5', 0),
		rule('TCP', 87, '192.0.2.256', 80), rule('TCP', 88, '2001:db8::5', 80), rule('TCP', 89, null, 80), rule('TCP', 90, '192.0.2.05', 80), rule('TCP', 91, ' 192.0.2.5', 80) ];
	assert.deepEqual(model.upnp({ rules: junk.concat([ ok ]) }).maps.map(m => m.extport), [ 80 ]);
	/* rules of which none can be read say nothing: not "no maps" */
	assert.equal(model.upnp({ rules: junk }), null);
	assert.equal(model.upnp({ rules: [ null ] }), null);
	/* the same external port and protocol twice (nft and iptables both listing it): the first */
	const two = model.upnp({ rules: [ rule('TCP', 80, '192.0.2.5', 8080, { descr: 'first' }), rule('TCP', 80, '192.0.2.6', 80, { descr: 'second' }), rule('UDP', 80, '192.0.2.6', 80) ] });
	assert.deepEqual(two.maps.map(m => [ m.proto, m.extport, m.descr ]), [ [ 'TCP', 80, 'first' ], [ 'UDP', 80, '' ] ]);
	/* a router with thousands: the first 256 are read, and the answer says there were more */
	const many = n => Array.from({ length: n }, (x, i) => rule('UDP', 1000 + i, '192.0.2.7', 1000 + i));
	const read = model.upnp({ rules: many(3000) });
	assert.deepEqual([ read.maps.length, read.more ], [ 256, true ]);
	assert.deepEqual([ read.maps[0].extport, read.maps[255].extport ], [ 1000, 1255 ]);
	assert.deepEqual([ model.upnp({ rules: many(256) }).more, model.upnp({ rules: many(257) }).more ], [ false, true ]);
	/* and where none of those looked at can be read, nothing can be told, whatever lies past them */
	assert.equal(model.upnp({ rules: Array(256).fill(junk[4]).concat(many(10)) }), null);
	/* a client's description and a host hint are text, made safe and cut; an address is no name */
	const t = model.upnp({ rules: [ rule('TCP', 80, '192.0.2.5', 80, { descr: '<img src=x onerror=alert(1)>‮' + 'x'.repeat(100), host_hint: '192.0.2.5' }),
		rule('TCP', 81, '192.0.2.5', 80, { descr: 7, host_hint: { name: 'x' } }) ] });
	assert.equal(t.maps[0].descr, '<img src=x onerror=alert(1)>�' + 'x'.repeat(34) + '…');
	assert.equal(Array.from(t.maps[0].descr).length, 64);
	assert.deepEqual([ t.maps[0].hint, t.maps[1].descr, t.maps[1].hint ], [ null, '', null ]);
});

/* ---------------------------------------------------------------- polls */

/* fetch() with LuCI's UPnP call stubbed. c.menu: what ui.menu.load() gives (a function: its promise); c.answer: what
   the call answers; c.took: how long the next answer takes; c.poll(ms): a poll ms later, its raw.upnp */
async function upnpPolls(fn) {
	const saved = { L: global.L, document: global.document, now: Date.now, menu: UI.menu };
	const c = { t: 1e12, low: false, menu: tree(true), menus: 0, asked: 0, args: null, took: 0, groups: [], answer: () => Promise.resolve({ rules: [] }) };
	Date.now = () => c.t;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' ? (c.low ? 'low' : null) : null } };
	global.L = { env: {}, resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({});
	REPLIES['luci.vantage thermal'] = () => Promise.resolve([]);
	REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [] });
	REPLIES['session access'] = (...a) => { c.groups.push(a); return Promise.resolve(false); };
	REPLIES['luci.upnp get_status'] = (...args) => { c.asked++; c.args = args; c.t += c.took; c.took = 0; return c.answer(); };
	UI.menu = { load: () => { c.menus++; return typeof c.menu === 'function' ? c.menu() : Promise.resolve(c.menu); } };
	c.fresh = () => { c.self = Object.create(view); };
	c.fresh();
	c.poll = async ms => { c.t += ms || 0; return (await c.self.fetch()).upnp; };
	try { await fn(c); }
	finally {
		global.L = saved.L; Date.now = saved.now; UI.menu = saved.menu;
		if (saved.document === undefined) delete global.document; else global.document = saved.document;
		for (const k of Object.keys(REPLIES)) delete REPLIES[k];
	}
}

/* every router without luci-app-upnp, and every login without its group: LuCI's menu has no UPnP page for them, and
   nothing is asked, not even a question about the group */
test('UPnP: asked only where LuCI\'s menu lets this login open the UPnP page; elsewhere never, the menu read once', () => upnpPolls(async c => {
	const none = [ null, {}, { children: { admin: { satisfied: true, children: {} } } }, tree(false), tree(true, false), () => Promise.reject(new Error('menu failed')),
		{ children: { admin: { satisfied: true, children: { services: { satisfied: true, children: { upnp: 'x' } } } } } } ];
	for (const m of none) {
		c.fresh();
		c.menu = m;
		const menus = c.menus;
		for (let i = 0; i < 12; i++) assert.equal(await c.poll(5e3), null, JSON.stringify(m));
		assert.equal(c.menus - menus, 1, 'the menu once a page');
	}
	assert.equal(c.asked, 0);
	assert.ok(!c.groups.some(a => /upnp/.test(JSON.stringify(a))), 'no question about luci-app-upnp\'s group: the menu answers it');
	/* the same page, satisfied: asked */
	c.fresh();
	c.menu = tree(true);
	assert.deepEqual(await c.poll(5e3), { reply: { rules: [] }, at: c.t });
	assert.deepEqual([ c.asked, c.args ], [ 1, [] ]);
	/* that is the page the firewall overview looks for to say UPnP is installed, and the tile's link */
	const fw = fs.readFileSync(path.join(RES, 'view/vantage/firewall.js'), 'utf8');
	assert.match(fw, /\[ 'admin', 'services', 'upnp' \]/);
	assert.match(VIEW_SRC, /^var LUCI_UPNP = \[ 'admin', 'services', 'upnp' \];$/m);
	assert.match(VIEW_SRC, /pageLink\(LUCI_UPNP, _\('Status'\)\)/);
}));

test('UPnP: with the slow poll, without arguments, then not for 30 s; between, the last answer and when it came in', () => upnpPolls(async c => {
	const one = { rules: [ rule('TCP', 80, '192.0.2.5', 80) ] }, two = { rules: [] };
	c.answer = () => Promise.resolve(one);
	const a = await c.poll(0);
	assert.deepEqual(a, { reply: one, at: 1e12 });
	c.answer = () => Promise.resolve(two);
	for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), a, 'poll ' + i + ': the same answer');
	assert.equal(c.asked, 1);
	assert.deepEqual(await c.poll(5e3), { reply: two, at: 1e12 + 30e3 }, 'thirty seconds on');
	assert.deepEqual([ c.asked, c.menus ], [ 2, 1 ]);
	/* Low-power router: the slow part every 30 s, and the call with it */
	c.low = true;
	const low = await c.poll(30e3);
	assert.equal(c.asked, 3);
	for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), low);
	assert.equal(c.asked, 3);
	await c.poll(5e3);
	assert.equal(c.asked, 4);
	/* its declaration: LuCI's object and method, no parameters, a failed call rejected */
	assert.ok(VIEW_SRC.includes("var callUpnp = rpc.declare({ object: 'luci.upnp', method: 'get_status', expect: { '': {} }, reject: true, nobatch: true });"));
}));

test('UPnP: retry an unreadable answer at the next slow poll, then show the maps and resume the normal interval (#205)', () => upnpPolls(async c => {
	const one = { rules: [ rule('UDP', 12345, '192.0.2.5', 12345) ] };
	for (const bad of [ { rules: [], error: 'Unable to read port mapping firewall rules' }, {}, { rules: 'x' }, { rules: [ {} ] } ]) {
		c.fresh();
		c.self.st = {};
		const asked = c.asked;
		c.answer = () => Promise.resolve(bad);
		assert.equal(noted(c.self, await c.poll(0)), true);
		assert.deepEqual([ c.self.st.upnp, c.self.st.upnpReading ], [ null, false ], 'cannot tell');
		c.answer = () => Promise.resolve(one);
		const back = await c.poll(5e3);
		assert.equal(c.asked, asked + 2, JSON.stringify(bad));
		assert.equal(noted(c.self, back), true);
		assert.deepEqual(c.self.st.upnp, { ...model.upnp(one), at: c.t });
		for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), back);
		assert.equal(c.asked, asked + 2);
		await c.poll(5e3);
		assert.equal(c.asked, asked + 3);
	}
}));

test('UPnP: one early retry per run of unreadable replies, even after a good read', () => upnpPolls(async c => {
	const empty = { rules: [] }, partial = { rules: [ {}, rule('TCP', 80, '192.0.2.5', 80) ], error: 'partial' };
	c.self.st = {};
	for (const good of [ empty, partial ]) {
		const asked = c.asked;
		c.answer = () => Promise.resolve(good);
		const ok = await c.poll(30e3);
		assert.equal(noted(c.self, ok), true);
		assert.equal(c.self.st.upnp.maps.length, good === empty ? 0 : 1);
		c.answer = () => Promise.resolve({ rules: [], error: 'read failed' });
		for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), ok);
		assert.equal(c.asked, asked + 1, 'a readable reply still gets 30 s');
		assert.equal(noted(c.self, await c.poll(5e3)), true);
		assert.equal(c.self.st.upnp, null, 'the error replaces even an earlier empty list');
		c.answer = () => Promise.resolve({});
		let again = await c.poll(5e3);
		assert.equal(c.asked, asked + 3, 'one early retry');
		for (let n = 3; n <= 4; n++) {
			for (let i = 0; i < 5; i++) assert.equal(await c.poll(5e3), again);
			assert.equal(c.asked, asked + n, 'no more early retries until a good read');
			again = await c.poll(5e3);
			assert.equal(c.asked, asked + n + 1);
		}
	}
}));

test('UPnP: an unreadable reply keeps the slow-device and low-power limits', () => upnpPolls(async c => {
	for (const [ took, low, wait ] of [ [ 1500, false, 30 ], [ 5000, false, 50 ], [ 0, true, 30 ] ]) {
		c.fresh();
		c.low = low;
		/* A missing thermal reading makes the slow part run again even in low-power mode. */
		if (low) REPLIES['luci.vantage thermal'] = () => Promise.resolve(null);
		c.took = took;
		const asked = c.asked;
		c.answer = () => Promise.resolve({ rules: [], error: 'read failed' });
		const bad = await c.poll(0);
		c.answer = () => Promise.resolve({ rules: [] });
		for (let s = 5; s < wait; s += 5) assert.equal(await c.poll(5e3), bad, 'wait ' + wait + ' s');
		assert.equal(c.asked, asked + 1);
		assert.deepEqual(await c.poll(5e3), { reply: { rules: [] }, at: c.t });
		assert.equal(c.asked, asked + 2);
	}
}));

/* the call in a request of its own (nobatch), and no poll waits for it more than 2 s: here the wait is cut short */
test('UPnP: a slow call holds up no poll: the last answer meanwhile, no second call while it is out, its late answer kept for the next poll', () => upnpPolls(async c => {
	const saved = global.setTimeout;
	global.setTimeout = (f, ms) => saved(f, ms === 2000 ? 5 : ms);
	try {
		const one = { rules: [ rule('TCP', 80, '192.0.2.5', 80) ] }, two = { rules: [] };
		let late = null;
		c.answer = () => new Promise(r => { late = r; });
		/* the page's first poll: no answer in time, and it does not wait on; asked and not yet answered (at 0): the
		   tile is there and reading (#205), also between a low-power router's slow polls */
		assert.deepEqual(await c.poll(0), { reply: null, at: 0 });
		assert.deepEqual(await c.poll(5e3), { reply: null, at: 0 }, 'still out');
		c.low = true;
		assert.deepEqual(await c.poll(5e3), { reply: null, at: 0 }, 'a quick poll: the same');
		c.low = false;
		c.t -= 10e3;
		assert.equal(c.asked, 1);
		late(one);
		await new Promise(r => saved(r, 0));
		const a = await c.poll(5e3);
		assert.deepEqual(a, { reply: one, at: 1e12 }, 'the next poll has the late answer');
		assert.equal(c.asked, 1, 'and asks nothing then');
		/* thirty seconds on: out again; the last answer, and no second call beside it */
		c.answer = () => new Promise(r => { late = r; });
		assert.equal(await c.poll(30e3), a);
		assert.equal(await c.poll(5e3), a);
		assert.equal(c.asked, 2);
		c.t += 10e3;
		late(two);
		await new Promise(r => saved(r, 0));
		assert.deepEqual(await c.poll(0), { reply: two, at: c.t });
		/* it took 15 s: the next question ten times as late */
		c.answer = () => Promise.resolve(one);
		for (let i = 0; i < 29; i++) await c.poll(5e3);
		assert.equal(c.asked, 2);
		await c.poll(5e3);
		assert.equal(c.asked, 3);
	} finally { global.setTimeout = saved; }
	assert.match(VIEW_SRC, /^var UPNP_WAIT_MS = 2 \* 1000;$/m);
}));

/* #205: in the page a late answer waited up to five seconds more, for the next poll */
test('UPnP: a late answer is shown as it comes in, and a poll that was out meanwhile does not set it back to reading', () => upnpPolls(async c => {
	const saved = global.setTimeout, turn = () => new Promise(r => saved(r, 0));
	global.setTimeout = (f, ms) => saved(f, ms === 2000 ? 5 : ms);
	try {
		const one = { rules: [ rule('TCP', 80, '192.0.2.5', 80) ] };
		let late = null, fail = null, painted = [];
		const page = () => {
			c.fresh();
			painted = [];
			c.answer = () => new Promise((r, no) => { late = r; fail = no; });
			c.self.paintUpnp = function() { painted.push([ this.m.upnp, this.st.upnpReading, this.st.upnp && this.st.upnp.maps.length ]); };
		};
		const shown = () => Object.assign(c.self, { m: {}, st: {}, el: { root: {} } });
		page();
		assert.deepEqual(await c.poll(5e3), { reply: null, at: 0 });
		shown();
		/* the next poll is under way, its own calls not yet answered, when the answer comes */
		let wired = null;
		REPLIES['luci.vantage wired'] = () => new Promise(r => { wired = r; });
		const out = c.poll(5e3);
		await turn();
		late(one);
		await turn();
		assert.deepEqual(painted, [ [ true, false, 1 ] ], 'on the page at once');
		wired({ hosts: [] });
		assert.deepEqual(await out, { reply: one, at: c.t });
		REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [] });
		/* one that says the call is not there: nothing to show, the next poll takes the tile away */
		page();
		await c.poll(5e3);
		shown();
		fail(new Error(GONE));
		await turn();
		assert.deepEqual(painted, []);
		assert.equal(await c.poll(5e3), null);
		/* no poll is in yet: no page to show it on; render() still picks up the late answer before ingest() */
		page();
		const first = await c.poll(5e3);
		assert.deepEqual(first, { reply: null, at: 0 });
		late(one);
		await turn();
		assert.deepEqual(painted, []);
		const raw = { upnp: first };
		/* render() refreshes a pending placeholder from upnpHas() before ingest() */
		assert.match(VIEW_SRC, /if \(data\.raw && data\.raw\.upnp && !data\.raw\.upnp\.reply && !data\.raw\.upnp\.at && this\.upnpAsks === true\) data\.raw\.upnp = this\.upnpHas\(\);/);
		if (raw.upnp && !raw.upnp.reply && !raw.upnp.at && c.self.upnpAsks === true) raw.upnp = c.self.upnpHas();
		assert.deepEqual(raw.upnp, { reply: one, at: c.t }, 'late answer between fetch() and render() is not lost');
		/* late GONE between fetch() and render(): cleared to null so no phantom tile opens */
		page();
		const goneFirst = await c.poll(5e3);
		fail(new Error(GONE));
		await turn();
		assert.equal(c.self.upnpHas(), null);
		/* in time: the poll's own */
		page();
		shown();
		c.answer = () => Promise.resolve(one);
		assert.deepEqual(await c.poll(5e3), { reply: one, at: c.t });
		await turn();
		assert.deepEqual(painted, []);
	} finally { global.setTimeout = saved; }
}));

test('UPnP: a first call that fails and a second that says it is not there: no tile left behind', () => upnpPolls(async c => {
	c.answer = () => Promise.reject(new Error('XHR request timed out'));
	assert.deepEqual(await c.poll(5e3), { reply: null, at: c.t });
	c.answer = () => Promise.reject(new Error(GONE));
	for (let i = 0; i < 3; i++) assert.equal(await c.poll(5e3), null);
}));

test('UPnP: where the first answer says the call is not there, never again; any other failure is asked at the next poll', () => upnpPolls(async c => {
	for (const text of [ GONE, 'RPC call to luci.upnp/get_status failed with error -32002: Access denied', 'RPC call to luci.upnp/get_status failed with ubus code 3: Method not found',
		'RPC call to luci.upnp/get_status failed with ubus code 6: Permission denied' ]) {
		c.fresh();
		const asked = c.asked;
		c.answer = () => Promise.reject(new Error(text));
		for (let i = 0; i < 12; i++) assert.equal(await c.poll(5e3), null, text);
		c.answer = () => Promise.resolve({ rules: [] });
		assert.equal(await c.poll(3600e3), null);
		assert.equal(c.asked, asked + 1, text);
	}
	/* the same answer coming late: reading until it is in, then nothing, and the tile goes with it */
	const saved = global.setTimeout;
	global.setTimeout = (f, ms) => saved(f, ms === 2000 ? 5 : ms);
	try {
		c.fresh();
		const asked = c.asked;
		let late = null;
		c.answer = () => new Promise((r, no) => { late = no; });
		assert.deepEqual(await c.poll(5e3), { reply: null, at: 0 });
		const m = {};
		c.self.st = {};
		c.self.noteUpnp(m, c.self.upnpHas());
		assert.deepEqual([ m.upnp, c.self.st.upnpReading ], [ true, true ]);
		late(new Error(GONE));
		await new Promise(r => saved(r, 0));
		assert.equal(await c.poll(5e3), null);
		c.self.noteUpnp(m, null);
		assert.deepEqual([ m.upnp, c.self.st.upnpReading ], [ false, false ], 'the call is not there: no tile');
		c.answer = () => Promise.resolve({ rules: [] });
		assert.equal(await c.poll(3600e3), null);
		assert.equal(c.asked, asked + 1);
	} finally { global.setTimeout = saved; }
	/* a failure that says nothing of the call: the tile cannot tell (reply null), and the next poll asks again */
	for (const fail of [ () => Promise.reject(new Error('XHR request timed out')), () => Promise.reject(new Error('RPC call to luci.upnp/get_status failed with ubus code 7: Request timeout')),
		() => Promise.reject(null), () => Promise.resolve('x'), () => Promise.resolve([ 1 ]), () => Promise.resolve(null) ]) {
		c.fresh();
		const asked = c.asked;
		c.answer = fail;
		assert.deepEqual(await c.poll(5e3), { reply: null, at: c.t });
		assert.deepEqual(await c.poll(5e3), { reply: null, at: c.t });
		c.answer = () => Promise.resolve({ rules: [] });
		assert.deepEqual(await c.poll(5e3), { reply: { rules: [] }, at: c.t });
		assert.equal(c.asked, asked + 3);
	}
}));

test('UPnP: a call that fails is not "no maps": the last answer for a minute, then none; gone, a minute; slow, ten times as long', () => upnpPolls(async c => {
	const one = { rules: [ rule('TCP', 80, '192.0.2.5', 80) ] };
	c.answer = () => Promise.resolve(one);
	const a = await c.poll(0);
	c.answer = () => Promise.reject(new Error('RPC call to luci.upnp/get_status failed with error -32603: Internal error'));
	/* asked at 30 s, then with every poll: the answer stands while it is under a minute old */
	for (let i = 1; i <= 11; i++) assert.equal(await c.poll(5e3), a, (i * 5) + ' s');
	assert.equal(c.asked, 1 + 6);
	assert.deepEqual(await c.poll(5e3), { reply: null, at: c.t }, 'a minute old: none rather than an old one');
	c.answer = () => Promise.resolve(one);
	const back = await c.poll(5e3);
	assert.deepEqual(back, { reply: one, at: c.t });
	/* the package removed under the page (or rpcd reloading): none, and one question a minute */
	c.answer = () => Promise.reject(new Error(GONE));
	assert.deepEqual(await c.poll(30e3), { reply: null, at: c.t });
	const asked = c.asked;
	for (let i = 0; i < 11; i++) await c.poll(5e3);
	assert.equal(c.asked, asked, 'not within the minute');
	c.answer = () => Promise.resolve(one);
	assert.deepEqual(await c.poll(5e3), { reply: one, at: c.t });
	/* an answer after 5 s (nft on a busy router): the next question 50 s on */
	c.took = 5000;
	const slow = await c.poll(30e3);
	const n = c.asked;
	for (let i = 0; i < 9; i++) assert.equal(await c.poll(5e3), slow);
	assert.equal(c.asked, n);
	await c.poll(5e3);
	assert.equal(c.asked, n + 1);
}));

/* ------------------------------------------------------------- the tile */

/* what a poll's answer becomes: st.upnp, and whether the tile exists (m.upnp) */
function noted(self, u) { const m = {}; self.noteUpnp(m, u); return m.upnp; }

test('UPnP: the tile exists from the page\'s first question, reading until an answer is in, and stays for the session', () => {
	const self = Object.create(view);
	self.st = {};
	/* a page that does not ask (no UPnP page in LuCI's menu for this login): no tile */
	assert.equal(noted(self, null), false);
	assert.deepEqual([ self.st.upnp, self.st.upnpReading ], [ null, false ]);
	/* asked, not yet answered (#205: a slow first answer left the page without the tile, again on every reload) */
	assert.equal(noted(self, { reply: null, at: 0 }), true);
	assert.deepEqual([ self.st.upnp, self.st.upnpReading ], [ null, true ]);
	/* a first answer that cannot be read, or a call that failed: the tile stays and cannot tell; it is not reading */
	for (const u of [ { reply: null, at: 1 }, { reply: {}, at: 1 }, { reply: { rules: 'x' }, at: 1 }, { reply: { rules: [ 'x', {} ] }, at: 1 } ]) {
		const one = Object.assign(Object.create(view), { st: {} });
		assert.equal(noted(one, u), true, JSON.stringify(u));
		assert.deepEqual([ one.st.upnp, one.st.upnpReading ], [ null, false ], JSON.stringify(u));
	}
	/* the plugin's own error as the first answer (#205: it never read the firewall for this router): not "no maps" */
	const failing = Object.assign(Object.create(view), { st: {} });
	assert.equal(noted(failing, { reply: { rules: [], error: 'Unable to read port mapping firewall rules' }, at: 1 }), true);
	assert.equal(failing.st.upnp, null, 'not "no maps"');
	assert.equal(noted(self, { reply: { rules: [] }, at: 5 }), true, 'the service on with no map, or off: no map either way');
	assert.deepEqual([ self.st.upnp, self.st.upnpReading ], [ { maps: [], more: false, at: 5 }, false ]);
	/* a failed call, an answer that cannot be read: the tile stays and has nothing to read (not "no maps") */
	assert.equal(noted(self, { reply: null, at: 10 }), true);
	assert.equal(self.st.upnp, null);
	assert.equal(noted(self, { reply: { rules: {} }, at: 15 }), true);
	assert.equal(self.st.upnp, null);
	assert.equal(noted(self, null), true, 'a poll without it keeps the tile');
	/* it goes only where the page stopped asking: the first answer said the call is not there */
	self.upnpOff = true;
	assert.equal(noted(self, null), false);
	/* a rebuild of the model (names resolved) keeps it */
	assert.match(VIEW_SRC, /this\.notePorts\(m\);\n\t\tm\.upnp = st\.upnpSeen === true;\n/);
	assert.match(VIEW_SRC, /this\.notePorts\(m\);\n\t\tthis\.noteUpnp\(m, raw\.upnp\);\n/);
	/* and a poll that does not ask has what the last one had: the last answer, or that none is in yet */
	assert.match(VIEW_SRC, /var mapped = slow \? this\.askUpnp\(\) : Promise\.resolve\(this\.upnpHas\(\)\);/);
	assert.doesNotMatch(VIEW_SRC, /upnpLast \|\| null/);
});

const T = 1700000000;
/* the page's model: a station, a wired host and a named device not here now, each with the address the hints give */
const PAGE = () => ({
	upnp: true,
	clients: [ { mac: '00:00:5e:00:53:01', name: 'Living room console', icon: 'console', ips: [ '192.0.2.41' ] } ],
	wiredHosts: [ { mac: '00:00:5e:00:53:02', name: 'nas', icon: 'device', ips: [ '192.0.2.20', '2001:db8::20' ] } ],
	offline: [ { mac: '00:00:5e:00:53:03', name: 'Kid\'s laptop', icon: 'laptop', offline: true, ips: [ '192.0.2.77' ] } ]
});
const EIGHT = () => ({ rules: [
	rule('UDP', 3074, '192.0.2.41', 3074, { descr: 'Game console', expires: 3600, host_hint: 'xbox' }),
	rule('TCP', 3074, '192.0.2.41', 3074, { descr: 'Game console', expires: 3600, host_hint: 'xbox' }),
	rule('TCP', 51413, '192.0.2.20', 51413, { descr: 'Transmission at 51413', expires: -T, host_hint: 'nas' }),
	rule('UDP', 51413, '192.0.2.20', 51413, { descr: 'Transmission at 51413', expires: -T }),
	rule('TCP', 32400, '192.0.2.20', 32400, { descr: 'Media server', expires: 7200 }),
	rule('UDP', 41641, '192.0.2.77', 41641, { descr: 'NAT-PMP 41641 udp', expires: 7200 }),
	rule('UDP', 9308, '192.0.2.99', 9308, { host_hint: 'printer' }),
	rule('TCP', 8443, '192.0.2.250', 443, { descr: 'Camera', expires: 86400 })
] });

/* the tile over one poll's answer (reply, at T), painted `after` seconds later */
function tile(reply, after, self) {
	self = self || Object.assign(Object.create(loadView()), { st: {}, ui: { upnpOpen: false }, el: { upnp: new FNode('div'), upnpSum: new FNode('span') }, held: { upnp: { h: 300 }, sys: { h: 500 } } });
	self.m = Object.assign(PAGE(), { upnp: noted(self, reply === undefined ? null : { reply, at: T * 1000 }) });
	Date.now = () => (T + (after || 0)) * 1000;
	self.paintUpnp();
	return self;
}
const rows = self => self.el.upnp.find('vt-upnp-map').map(r => ({
	host: r.find('vt-upnp-host')[0].textContent, desc: r.find('vt-upnp-desc')[0].textContent, mono: r.find('vt-upnp-desc')[0].classList.contains('vt-mono'),
	port: r.find('vt-upnp-port')[0].textContent, left: r.find('vt-upnp-side')[0].children[1].textContent, icon: r.find('vt-av')[0].getAttribute('class'), title: r.getAttribute('title')
}));

test('UPnP tile: a row a map, by external port; the device by the dashboard\'s own name for its address, else LuCI\'s hint, else the address', () => withDom(() => {
	const self = tile(EIGHT(), 25);
	assert.equal(self.el.upnpSum.textContent, '8 IPv4 port maps');
	const r = rows(self);
	assert.deepEqual(r.map(x => [ x.port, x.host, x.desc, x.left ]), [
		[ 'TCP 3074', 'Living room console', 'Game console', 'Expires in 59m 35s' ],
		[ 'UDP 3074', 'Living room console', 'Game console', 'Expires in 59m 35s' ],
		[ 'TCP 8443 → 443', '192.0.2.250', 'Camera', 'Expires in 23h 59m' ],
		[ 'UDP 9308', 'printer', '192.0.2.99:9308', '' ],
		[ 'TCP 32400', 'nas', 'Media server', 'Expires in 1h 59m' ],
		[ 'UDP 41641', 'Kid\'s laptop', 'NAT-PMP 41641 udp', 'Expires in 1h 59m' ]
	], 'a station, a wired host, a named device not here now, LuCI\'s hint, the address; six before "+n more"');
	/* the dashboard's name wins over LuCI's hint (xbox), and so does its avatar; a device it does not know has the plain one */
	assert.equal(r[0].icon, 'vt-av vt-av-sm');
	assert.equal(r[5].icon, 'vt-av vt-av-sm vt-av-gone', 'a named device not here now, as the lists show it');
	assert.equal(r[3].mono, true, 'no description: the address and port, in the address type');
	assert.equal(r[2].title, '192.0.2.250\n192.0.2.250:443\nCamera\nExternal port TCP 8443');
	/* the time left runs on by this browser's clock, from when the answer came in */
	tile(EIGHT(), 3600 + 10, self);
	assert.deepEqual(rows(self).slice(0, 3).map(x => x.left), [ 'Expires in 0s', 'Expires in 0s', 'Expires in 22h 59m' ]);
	/* the rest behind "+n more" */
	const more = self.el.upnp.find('vt-upnp-more');
	assert.deepEqual(more.map(b => [ b.tag, b.getAttribute('type'), b.textContent, b.getAttribute('aria-expanded') ]), [ [ 'button', 'button', '+2 more', 'false' ] ]);
	/* last, quietly: what the tile cannot list */
	const last = self.el.upnp.children.slice(-1)[0];
	assert.deepEqual([ last.tag, last.getAttribute('class'), last.textContent ], [ 'p', 'vt-hint vt-upnp-foot', 'Ports opened for IPv6 addresses are not listed here.' ]);
}));

test('UPnP tile: a reply cut at the model\'s cap is counted as "or more", never as an exact number', () => withDom(() => {
	const many = n => ({ rules: Array.from({ length: n }, (x, i) => rule('UDP', 1000 + i, '192.0.2.7', 1000 + i)) });
	const self = tile(many(3000));
	assert.equal(self.el.upnpSum.textContent, '256 or more IPv4 port maps');
	assert.equal(self.el.upnp.find('vt-upnp-more')[0].textContent, '+250 more');
	assert.equal(tile(many(256)).el.upnpSum.textContent, '256 IPv4 port maps', 'all of them read: the count');
	/* a cut reply where some of those looked at cannot be read: those that can, "or more" */
	const mixed = many(300);
	mixed.rules[0].intaddr = 'x';
	assert.equal(tile(mixed).el.upnpSum.textContent, '255 or more IPv4 port maps');
}));

test('UPnP tile: "+n more" opens the other maps and "Show fewer" folds them; a poll keeps the choice; six or fewer fold nothing', () => withDom(() => {
	const self = tile(EIGHT(), 5);
	self.el.upnp.find('vt-upnp-more')[0].on.click({});
	assert.deepEqual(rows(self).slice(6).map(x => [ x.port, x.host ]), [ [ 'TCP 51413', 'nas' ], [ 'UDP 51413', 'nas' ] ]);
	const open = self.el.upnp.find('vt-upnp-more')[0];
	assert.deepEqual([ open.textContent, open.getAttribute('aria-expanded'), FNode.focused === open ], [ 'Show fewer', 'true', true ]);
	assert.deepEqual(Object.keys(self.held), [ 'sys' ], 'its new height at once, the others keep their hold');
	tile(EIGHT(), 10, self);
	assert.equal(rows(self).length, 8, 'a poll keeps it open');
	self.el.upnp.find('vt-upnp-more')[0].on.click({});
	assert.equal(rows(self).length, 6);
	const six = { rules: EIGHT().rules.slice(0, 6) };
	const few = tile(six, 5);
	assert.deepEqual([ rows(few).length, few.el.upnp.find('vt-upnp-more').length, few.el.upnpSum.textContent ], [ 6, 0, '6 IPv4 port maps' ]);
	assert.equal(tile({ rules: six.rules.slice(0, 1) }).el.upnpSum.textContent, '1 IPv4 port map');
}));

test('UPnP tile: no map, or nothing to read, said in words, never an all-clear for a failed call; only text from the data, nothing to delete', () => withDom(() => {
	/* no tile: nothing painted */
	const off = tile(undefined);
	assert.deepEqual([ off.m.upnp, off.el.upnp.childNodes.length, off.el.upnpSum.textContent ], [ false, 0, '' ]);
	/* asked and not yet answered: the tile, and that it is reading; no count, no footnote, no "can't tell" */
	const reading = tile(undefined);
	reading.m.upnp = noted(reading, { reply: null, at: 0 });
	reading.paintUpnp();
	assert.deepEqual([ reading.m.upnp, reading.el.upnp.children.map(n => [ n.tag, n.getAttribute('class'), n.textContent ]), reading.el.upnpSum.textContent ],
		[ true, [ [ 'p', 'vt-empty-inline', 'Reading the port maps…' ] ], '' ]);
	/* its answer: the maps in its place */
	tile(EIGHT(), 0, reading);
	assert.equal(rows(reading).length, 6);
	assert.doesNotMatch(reading.el.upnp.textContent, /Reading/);
	/* the plugin's own error from the first answer on (#205): the tile, and that it cannot tell */
	const failing = tile({ rules: [], error: 'Unable to read port mapping firewall rules' });
	assert.deepEqual([ failing.m.upnp, failing.el.upnp.textContent, failing.el.upnpSum.textContent ], [ true, 'Can\'t tell right now: the port maps could not be read.', '' ]);
	const self = tile({ rules: [] });
	/* none: of IPv4, which is all the reply lists; that IPv6 openings are not listed, said beside it */
	assert.deepEqual(self.el.upnp.children.map(n => [ n.tag, n.getAttribute('class'), n.textContent ]),
		[ [ 'p', 'vt-empty-inline', 'No IPv4 port maps right now.' ], [ 'p', 'vt-hint vt-upnp-foot', 'Ports opened for IPv6 addresses are not listed here.' ] ]);
	assert.equal(self.el.upnpSum.textContent, '');
	/* then the call fails long enough: the maps cannot be read, which is not "no maps" */
	tile(EIGHT(), 0, self);
	tile(null, 60, self);
	assert.equal(self.el.upnp.textContent, 'Can\'t tell right now: the port maps could not be read.');
	assert.equal(self.el.upnpSum.textContent, '', 'and no count');
	tile({ rules: 'x' }, 65, self);
	assert.equal(self.el.upnp.textContent, 'Can\'t tell right now: the port maps could not be read.');
	/* and rules of which none can be read: not "none" either */
	tile({ rules: [ rule('TCP', 0, '192.0.2.5', 80), rule('TCP', 80, 'x', 80) ] }, 70, self);
	assert.equal(self.el.upnp.textContent, 'Can\'t tell right now: the port maps could not be read.');
	/* what a client put in its description, and what the hints say, reach the page as text only */
	tile({ rules: [ rule('TCP', 80, '192.0.2.5', 80, { descr: '<img src=x onerror=alert(1)>', host_hint: '<b>x</b>' }) ] }, 0, self);
	assert.deepEqual(rows(self).map(x => [ x.host, x.desc ]), [ [ '<b>x</b>', '<img src=x onerror=alert(1)>' ] ]);
	const nodes = self.el.upnp.all();
	assert.ok(nodes.every(n => n.innerHTML === undefined), 'no markup from data');
	assert.ok(nodes.every(n => !Object.keys(n.attrs).some(a => /^(on|href|src)/.test(a))), 'no handler or link from data');
	assert.deepEqual(nodes.filter(n => Object.keys(n.on).length), [], 'read only: nothing to click with one map');
	/* neutral: no warning tone for any port, a privileged one either */
	tile({ rules: [ rule('TCP', 22, '192.0.2.5', 22), rule('TCP', 3389, '192.0.2.5', 3389) ] }, 0, self);
	assert.ok(!self.el.upnp.all().some(n => /warn|err|vt-t-/.test(n.getAttribute('class') || '')));
	assert.doesNotMatch(VIEW_SRC, /['"]delete_rule['"]/, 'the method that removes a map is named nowhere as a string');
}));

test('UPnP tile: built once like any tile, named for Customize, its link LuCI\'s UPnP page', () => withDom(() => {
	const self = Object.assign(Object.create(loadView()), { el: {} });
	const t = self.buildUpnp();
	assert.deepEqual([ t.tag, t.getAttribute('class'), t.getAttribute('aria-label') ], [ 'section', 'vt-tile vt-upnp-tile', 'UPnP' ]);
	assert.equal(t.find('vt-tile-title')[0].textContent, 'UPnP');
	assert.deepEqual(t.find('vt-link').map(a => [ a.getAttribute('href'), a.textContent ]), [ [ '/cgi-bin/luci/admin/services/upnp', 'Status' ] ]);
	assert.deepEqual([ t.find('vt-tile-extra')[0].children[0], t.children[1] ], [ self.el.upnpSum, self.el.upnp ]);
	const allSrc = dashboardSources();
	assert.match(allSrc, /\n\t\t\tupnp: this\.buildUpnp\(\),\n/);
	assert.match(allSrc, /\n\t\t\tupnp: _\('UPnP'\),\n/);
	assert.match(allSrc, /this\.paintPorts\(\);\n\t\tthis\.paintUpnp\(\);\n/);
	assert.match(allSrc, /this\.laidUpnp !== !!this\.m\.upnp/);
}));

/* fetch to model to tile: the poll's own answer, through the page's state */
test('UPnP: a poll\'s answer reaches the tile through the page\'s own state', () => upnpPolls(async c => {
	c.answer = () => Promise.resolve(EIGHT());
	const raw = await c.self.fetch();
	assert.deepEqual(raw.upnp, { reply: EIGHT(), at: c.t });
	const saved = global.window;
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} }, setTimeout: () => 0 };
	try {
		const self = c.self;
		self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null });
		self.ingest(Object.assign({ info: { localtime: T }, stat: '', ifaces: [], wifi: null, hints: {}, thermal: [], fdb: [], assoc: {}, hapd: {}, hapdStatus: {}, iwinfo: {}, devs: {} },
			{ at: c.t, upnp: raw.upnp }));
		assert.equal(self.m.upnp, true);
		assert.deepEqual(self.st.upnp.maps.map(m => m.proto + ' ' + m.extport), [ 'TCP 3074', 'UDP 3074', 'TCP 8443', 'UDP 9308', 'TCP 32400', 'UDP 41641', 'TCP 51413', 'UDP 51413' ]);
		withDom(() => {
			Date.now = () => c.t;
			self.el = { upnp: new FNode('div'), upnpSum: new FNode('span') };
			self.paintUpnp();
			assert.deepEqual(rows(self).map(x => x.host), [ 'xbox', 'xbox', '192.0.2.250', 'printer', '192.0.2.20', '192.0.2.77' ],
				'no device in this poll\'s lists: LuCI\'s hint, else the address');
		});
	} finally { if (saved === undefined) delete global.window; else global.window = saved; }
}));

/* --------------------------------------------------------------- layout */

test('layout: the UPnP tile only with LuCI\'s UPnP status; without it every layout is as it was', () => {
	const ids = l => l.map(e => e.id);
	assert.ok(layout.TILES.includes('upnp'));
	for (const wired of [ false, true ]) for (const wg of [ false, true ]) for (const ports of [ false, true ]) {
		assert.equal(layout.available('upnp', wired, wg, ports), false);
		assert.equal(layout.available('upnp', wired, wg, ports, [], false), false);
		assert.equal(layout.available('upnp', wired, wg, ports, [], true), true);
		assert.equal(layout.available('wg', wired, wg, ports, [], true), wg, 'UPnP is no tunnel');
		assert.equal(layout.available('ports', wired, wg, ports, [], true), ports);
		for (const tier of [ 'wide', 'mid', 'narrow' ]) {
			const without = layout.defaults(tier, wired, wg, ports), wth = layout.defaults(tier, wired, wg, ports, [], true);
			assert.ok(!ids(without).includes('upnp'));
			assert.deepEqual(layout.defaults(tier, wired, wg, ports, [ 'xdns' ], false), layout.defaults(tier, wired, wg, ports, [ 'xdns' ]));
			/* with it: the same tiles in the same places and order, and the UPnP tile among them */
			assert.deepEqual(wth.filter(e => e.id !== 'upnp'), without, tier);
			assert.equal(wth.length, without.length + 1);
			assert.deepEqual(layout.normalize(null, tier, wired, wg, ports, [], true), wth);
		}
	}
	/* where: after the WireGuard tile, before the Ports tile; under it on a wide screen, beside it on a mid one */
	assert.deepEqual(ids(layout.defaults('wide', false, true, true, [], true)).slice(-3), [ 'wg', 'upnp', 'ports' ]);
	const at = (tier, wired) => layout.defaults(tier, wired, false, false, [], true).filter(e => e.id === 'upnp')[0];
	assert.deepEqual([ at('wide', false), at('mid', false), at('narrow', false) ], [ { id: 'upnp', c: 0, w: 2, hide: false }, { id: 'upnp', c: 1, w: 1, hide: false }, { id: 'upnp', c: 0, w: 1, hide: false } ]);
	assert.deepEqual([ at('wide', true), at('mid', true), at('narrow', true) ], [ { id: 'upnp', c: 0, w: 2, hide: false }, { id: 'upnp', c: 0, w: 2, hide: false }, { id: 'upnp', c: 0, w: 1, hide: false } ]);
});

test('layout: a stored layout from before the tile loads as it was, and gets the tile where the default has it', () => {
	const ids = l => l.map(e => e.id);
	/* a 1.2 layout: every tile of then, rearranged, the WireGuard tile hidden; nothing about upnp */
	const old = [ { id: 'clients', c: 0, w: 4 }, { id: 'hero', c: 0, w: 4 }, { id: 'chart', c: 0, w: 2 }, { id: 'radios', c: 2, w: 2 },
		{ id: 'ssids', c: 0, w: 1 }, { id: 'sys', c: 1, w: 1 }, { id: 'talk', c: 2, w: 1 }, { id: 'wg', c: 0, w: 4, hide: true }, { id: 'ports', c: 0, w: 4 } ];
	assert.deepEqual(layout.normalize(old, 'wide', false, true, true), old.map(e => Object.assign({ hide: false }, e)), 'without UPnP: exactly the stored one');
	const n = layout.normalize(old, 'wide', false, true, true, [], true);
	assert.deepEqual(ids(n), [ 'clients', 'hero', 'chart', 'radios', 'ssids', 'sys', 'talk', 'wg', 'upnp', 'ports' ], 'after the tile that precedes it by default');
	assert.deepEqual(n[8], { id: 'upnp', c: 0, w: 2, hide: false });
	assert.deepEqual(n.filter(e => e.id !== 'upnp'), layout.normalize(old, 'wide', false, true, true), 'the others stay as stored');
	/* the router's form of one, from before (decode), and one that names the tile, read where it does not exist */
	const dec = layout.decode('wide=hero:0:4 clients:0:3 sys:3:1:h')['wide'];
	assert.deepEqual(ids(layout.normalize(dec, 'wide', false, false, false, [], true)).filter(id => id === 'upnp'), [ 'upnp' ]);
	const named = [ { id: 'upnp', c: 0, w: 4, hide: true }, { id: 'hero', c: 0, w: 4 } ];
	assert.deepEqual(layout.normalize(named, 'wide', false), layout.normalize(named.slice(1), 'wide', false), 'as if it were not named');
	assert.deepEqual(layout.normalize(named, 'wide', false, false, false, [], true)[0], { id: 'upnp', c: 0, w: 4, hide: true }, 'and with it: where and as the viewer left it');
	/* ten tiles of its own and three providers: what the theme's form keeps */
	const all = layout.encode(layout.defaults('wide', false, true, true, [ 'xa', 'xb', 'xc' ], true));
	assert.equal(all.split(' ').length, 13);
	const menu = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');
	assert.ok(new RegExp(/^const VIEW_LAYOUT = \/(.+)\/;$/m.exec(menu)[1]).test(all));
});

test('layout: arranging without the tile keeps its stored entry, hidden or not, where it was', () => {
	const self = Object.create(view);
	const e = (id, c, w, hide) => Object.assign({ id, c, w }, hide ? { hide: true } : {});
	const now = [ e('hero', 0, 4), e('clients', 0, 3), e('sys', 3, 1) ];
	const stored = [ e('hero', 0, 4), e('upnp', 0, 2, true), e('clients', 0, 3), e('sys', 3, 1) ];
	assert.deepEqual(self.keepAbsent(now, stored).map(x => x.id + (x.hide ? ':h' : '')), [ 'hero', 'upnp:h', 'clients', 'sys' ]);
	/* the view tells the layout, and stores under the same keys as before */
	const allSrc = dashboardSources();
	assert.match(allSrc, /upnp = !!this\.m\.upnp;\n\t\tvar list = this\.drag \? this\.drag\.list : this\.layoutFor\(tier, wired, wg, ports, extra, upnp\);/);
	assert.match(allSrc, /var k = layout\.key\(tier, wired\);\n\t\treturn layout\.normalize\(this\.layouts\[k\] \|\| null, tier, wired, wg, ports, extra, upnp\);/);
});

/* --------------------------------------------------------------- replay */

test('--upnp: eight maps in the form luci-app-upnp\'s plugin gives, for the replay\'s named hosts; documentation values only', () => {
	const upnp = require('../dev/replay/upnp');
	const now = Math.floor(Date.now() / 1000);
	const hints = { '00:00:5E:00:53:B3': { name: 'printer', ipaddrs: [ '198.51.100.21' ] }, '00:00:5E:00:53:B1': { name: 'desktop', ipaddrs: [ 'fe80::1', '198.51.100.10' ] },
		'00:00:5E:00:53:B4': { ipaddrs: [ '198.51.100.22' ] }, '00:00:5E:00:53:B2': { name: 'nas', ipaddrs: [ '198.51.100.20' ] } };
	assert.deepEqual(upnp.hosts(hints, 3), [ { addr: '198.51.100.10', name: 'desktop' }, { addr: '198.51.100.20', name: 'nas' }, { addr: '198.51.100.21', name: 'printer' } ], 'named hosts, by MAC');
	const r = upnp.status(hints, now);
	assert.equal(r.rules.length, 8);
	for (const x of r.rules) {
		assert.deepEqual(Object.keys(x).slice(0, 6), [ 'num', 'proto', 'extport', 'intaddr', 'intport', 'descr' ]);
		assert.ok(Object.keys(x).every(k => [ 'num', 'proto', 'extport', 'intaddr', 'intport', 'descr', 'expires', 'host_hint' ].includes(k)), Object.keys(x).join());
		assert.equal(typeof x.num, 'string');
		/* a map no lease line names has neither a description nor an end, as in the plugin */
		assert.equal('expires' in x, x.descr !== '');
		assert.match(x.intaddr, /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/);
	}
	assert.deepEqual(r.rules.map(x => x.host_hint || null), [ 'desktop', 'desktop', 'nas', 'nas', 'nas', 'printer', 'nas', null ]);
	/* what the dashboard makes of it: every map, ends that run down, none for the torrent client's */
	const m = model.upnp(r).maps;
	assert.equal(m.length, 8);
	assert.deepEqual(m.filter(x => x.expires == null).map(x => x.proto + ' ' + x.extport), [ 'UDP 9308', 'TCP 51413', 'UDP 51413' ]);
	assert.ok(m.every(x => x.expires == null || (x.expires > 0 && x.expires <= 86400)));
	for (const dt of [ 0, 1, 3599, 3600, 86400 ]) assert.equal(model.upnp(upnp.status(hints, now + dt)).maps.length, 8, '+' + dt);
	/* without named hosts (the recording in --demo): documentation addresses no hint names, and no host_hint */
	const bare = upnp.status({ 'AA:BB': { ipaddrs: [ '192.0.2.88' ] } }, now);
	assert.deepEqual([ ...new Set(bare.rules.map(x => x.intaddr)) ], [ '192.0.2.101', '192.0.2.102', '192.0.2.103', '192.0.2.250' ]);
	assert.ok(bare.rules.every(x => !('host_hint' in x)));
	/* the call and the package's menu entry */
	assert.deepEqual(upnp.transform('luci.upnp', 'get_status', {}, { result: [ 0, hints ] }).result[1].rules.length, 8);
	assert.equal(upnp.transform('luci.upnp', 'delete_rule', { token: '1' }, null).error.code, -32601);
	assert.equal(upnp.transform('luci.wireguard', 'getWgInstances', {}, null), null);
	assert.deepEqual(upnp.MENU, { 'admin/services/upnp': { title: 'UPnP IGD & PCP', action: { type: 'view', path: 'upnp/upnp' }, depends: { acl: [ 'luci-app-upnp' ], uci: { upnpd: true } } } });
	const src = fs.readFileSync(path.join(__dirname, '../dev/replay/upnp.js'), 'utf8');
	assert.doesNotMatch(src.replace(/192\.0\.2\.|198\.51\.100\.|203\.0\.113\./g, ''), /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);
});

test('UPnP: hidden after discovery, read again on reveal', async () => upnpPolls(async c => {
	await c.poll(0);
	c.self.lay = { list: [ { id: 'upnp', hide: true } ] };
	for (let i = 0; i < 12; i++) await c.poll(5000);
	assert.equal(c.asked, 1);
	c.self.lay.list[0].hide = false;
	await c.poll(5000);
	assert.equal(c.asked, 2);
}));
