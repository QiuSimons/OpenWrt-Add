'use strict';
/* Provider tiles (#129): tiles another package fills with data through
   its own ubus object, vantage.tile.<id> status, granted by its own ACL
   group. The data contract (model.tile), the layout's room for them
   (vantage.layout), what the view asks and when (askTiles), what it
   draws (paintTile), and the example provider in dev/replay/tiles, run
   for real when $UCODE (or ucode on PATH) is there. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { load, RES } = require('./luci-stub');
const mkTmp = require('./tmpdir');
const tiles = require('../dev/replay/tiles');

const model = load('vantage.model');
const layout = load('vantage.layout');
const ROOT = path.join(__dirname, '..');
const VIEW_SRC = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');

/* ---------------------------------------------------------- the view */

const REPLIES = {};
/* LuCI's menu without the UPnP page (a poll asks it: askUpnp) */
const UI = { menu: { load: () => Promise.resolve(null) } };
const POLL = { on: true, active() { return this.on; } };

const { FNode, withPatchDom, dashboardSources } = require('./dom-stub');
const withDom = fn => withPatchDom(fn, { skipEmptyText: true });

function loadView() {
	const stubs = {
		view: { extend: p => p },
		rpc: { declare: o => function(...args) { const f = REPLIES[o.object + ' ' + o.method]; return f ? f(o, ...args) : Promise.resolve(null); } },
		poll: POLL, ui: UI, dom: {}
	};
	const params = [], values = [];
	for (const m of VIEW_SRC.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	return new Function(...params, VIEW_SRC)(...values);
}
const view = loadView();

/* an ACL dump as rpcd answers session access without an object */
const dump = ubus => ({ 'access-group': { 'luci-app-vantage': [ 'read' ] }, ubus: Object.assign({ 'system': [ 'board', 'info' ], 'session': [ 'access', 'login' ] }, ubus) });
const DNS = () => tiles.dnsStatus({ dns_local_answered: 850, dns_queries_forwarded: 150, dns_unanswered: 2 });
const GONE = 'RPC call to vantage.tile.dns/status failed with error -32000: Object not found';

/* fetch()'s provider part with rpc stubbed. c.acl: the session's ACL;
   c.answer[id](): a provider's answer; c.took: how long the next one
   takes; c.poll(ms): askTiles ms later. c.calls: what was asked, in order */
async function tilePolls(fn) {
	const saved = { L: global.L, now: Date.now, setTimeout: global.setTimeout, clearTimeout: global.clearTimeout };
	const c = { t: 1e12, acl: dump({}), took: 0, calls: [], answer: {}, timers: [] };
	Date.now = () => c.t;
	global.L = { resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	/* the poll's deadline: run by hand (c.deadline()), not by the clock */
	global.setTimeout = (f, ms) => { c.timers.push({ f, ms }); return c.timers.length; };
	global.clearTimeout = () => {};
	REPLIES['session access'] = (o, ...args) => {
		c.calls.push([ 'acl', o.params || null, args ]);
		return Promise.resolve(args.length ? true : c.acl);
	};
	for (const id of [ 'dns', 'modem', 'abc', 'zzz', 'sqm', 'ups' ]) REPLIES['vantage.tile.' + id + ' status'] = (o, ...args) => {
		c.calls.push([ id, args, o.nobatch === true, o.reject === true, o.params || null ]);
		c.t += c.took; c.took = 0;
		return c.answer[id] ? c.answer[id]() : Promise.reject(new Error(GONE));
	};
	for (const id of [ 'lpool', 'mwan', 'oldlb' ]) REPLIES['vantage.uplink.' + id + ' status'] = (o, ...args) => {
		c.calls.push([ 'up:' + id, args, o.nobatch === true, o.reject === true, o.params || null ]);
		c.t += c.took; c.took = 0;
		return c.answer['up:' + id] ? c.answer['up:' + id]() : Promise.reject(new Error(GONE));
	};
	c.fresh = () => { c.self = Object.create(view); };
	c.fresh();
	/* as plain objects: the view's have no prototype */
	c.poll = async ms => { c.t += ms || 0; return JSON.parse(JSON.stringify(await c.self.askTiles())); };
	c.asked = id => c.calls.filter(x => x[0] === id).length;
	try { await fn(c); }
	finally {
		Object.assign(global, { L: saved.L, setTimeout: saved.setTimeout, clearTimeout: saved.clearTimeout });
		Date.now = saved.now;
		for (const k of Object.keys(REPLIES)) delete REPLIES[k];
	}
}

/* ----------------------------------------------------- data contract */

test('contract: an answer of version 1 with a title, read field by field; text made safe', () => {
	const d = model.tile(DNS());
	assert.deepEqual(d, {
		title: 'DNS', icon: 'globe', state: 'ok', note: 'dnsmasq, since it started', every: 10, page: [ 'admin', 'network', 'dhcp' ],
		items: [
			{ label: 'Queries', value: 1000, text: null, unit: '', rate: true, max: null, level: null, trend: true },
			{ label: 'Forwarded', value: 150, text: null, unit: '', rate: true, max: null, level: null, trend: false },
			{ label: 'From cache', value: 85, text: null, unit: '%', rate: false, max: 100, level: null, trend: false },
			{ label: 'Unanswered', value: 2, text: null, unit: '', rate: false, max: null, level: null, trend: false }
		]
	});
	/* no answer, another version, no title: none */
	for (const r of [ null, undefined, 'x', 7, [], {}, { v: 2, title: 'DNS' }, { v: '1', title: 'DNS' }, { v: 1 }, { v: 1, title: '   ' }, { v: 1, title: 7 } ])
		assert.equal(model.tile(r), null, JSON.stringify(r));
	/* a key it does not know is no harm: a later version may add one */
	assert.equal(model.tile({ v: 1, title: 'T', colour: 'red', html: '<b>x</b>', items: [ { label: 'a', value: 1, onclick: 'x' } ] }).items.length, 1);
	/* text: control and reordering characters marked, cut to its length */
	const t = model.tile({ v: 1, title: 'a‮b\u0000c' + 'x'.repeat(60), note: '<img src=x onerror=alert(1)>', items: [ { label: 'L​', text: 'y'.repeat(80) } ] });
	assert.equal(t.title, 'a�b�c' + 'x'.repeat(26) + '…');
	assert.equal(Array.from(t.title).length, 32);
	assert.equal(t.note, '<img src=x onerror=alert(1)>', 'kept as text: the page writes it as a text node');
	assert.deepEqual([ t.items[0].label, Array.from(t.items[0].text).length ], [ 'L�', 48 ]);
});

test('contract: a title, note, label or text with nothing to see is none; one with something to see keeps what it has', () => {
	/* alone, each shows nothing: zero-width joiners, the Braille blank, variation selectors, spaces, a combining mark */
	const blank = [ '\u200d', '\u200c', '\u2800', '\ufe0f', '\u{E0100}', '\u200d\u200c\u2800\ufe0f\u{E0100}', '\u00a0\u3000', '\u0301', '\u{1D173}', '\ue000' ];
	for (const s of blank) {
		const at = JSON.stringify(s);
		assert.equal(model.tile({ v: 1, title: s }), null, 'title ' + at);
		const t = model.tile({ v: 1, title: 'T', note: s, items: [ { label: s, value: 1 }, { label: 'a', text: s }, { label: 'b', value: 2 } ] });
		assert.equal(t.note, null, 'note ' + at);
		assert.deepEqual(t.items.map(x => x.label), [ 'b' ], 'label and text ' + at);
	}
	/* something to see: a letter, a digit, punctuation, a symbol (an emoji, the mark for what safeText replaced) */
	for (const s of [ 'a', '7', '-', '\u{1F600}', '\u200b', '\u0301a' ]) assert.ok(model.tile({ v: 1, title: s }), JSON.stringify(s));
	assert.equal(model.tile({ v: 1, title: '\u200b' }).title, '\ufffd', 'replaced, and that shows');
	/* invisible characters beside visible ones stay: two labels can look alike (TILES.md says so) */
	assert.deepEqual(model.tile({ v: 1, title: 'T', items: [ { label: 'Signal', value: 1 }, { label: 'Signal\u200d', value: 2 } ] }).items.map(x => x.value), [ 1, 2 ]);
});

test('contract: items of the form only, at most eight, one a label; units, rates, meters and levels from fixed lists', () => {
	const it = x => model.tile({ v: 1, title: 'T', items: [ x ] }).items[0] || null;
	assert.equal(it({ label: 'a' }), null, 'neither value nor text');
	assert.equal(it({ value: 1 }), null, 'no label');
	assert.equal(it({ label: 'a', value: 1, unit: 'px' }), null, 'a unit of its own');
	assert.equal(it({ label: 'a', value: 1, unit: 'kbit/s' }), null);
	assert.equal(it({ label: 'a', value: 1e15 }), null, 'past what any counter holds');
	assert.equal(it({ label: 'a', value: '12' }), null, 'a number is a number');
	assert.equal(it({ label: 'a', value: NaN }), null);
	assert.equal(it({ label: 'a', value: -1, rate: true }), null, 'a counter is never below zero');
	assert.equal(it({ label: 'a', value: 1, rate: true, unit: '%' }), null, 'a rate of a count or of bytes only');
	assert.equal(it({ label: 'a', text: 'x', rate: true }), null);
	assert.deepEqual(it({ label: 'a', value: 1, rate: true, unit: 'B', max: 10 }), { label: 'a', value: 1, text: null, unit: 'B', rate: true, max: null, level: null, trend: false }, 'no meter on a rate');
	assert.deepEqual(it({ label: 'a', value: 1, max: -5, level: 'crit', trend: 'yes' }), { label: 'a', value: 1, text: null, unit: '', rate: false, max: null, level: null, trend: false });
	assert.deepEqual(it({ label: 'a', text: 'B3', unit: 'dBm', trend: true, level: 'warn' }), { label: 'a', value: null, text: 'B3', unit: '', rate: false, max: null, level: 'warn', trend: false }, 'a text has no unit and no trend');
	for (const u of [ '', '%', 'ms', 's', 'dBm', 'dB', 'MHz', 'B', 'bit/s' ]) assert.equal(it({ label: 'a', value: 1, unit: u }).unit, u, u);
	const many = model.tile({ v: 1, title: 'T', items: Array.from({ length: 50 }, (_, i) => ({ label: 'n' + (i % 12), value: i })).concat([ 'x', null, [ 1 ] ]) }).items;
	assert.deepEqual(many.map(x => x.label), [ 'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7' ]);
	assert.deepEqual(model.tile({ v: 1, title: 'T', items: [ { label: 'Rx', value: 1 }, { label: 'rx', value: 2 } ] }).items.map(x => x.value), [ 1 ], 'one item a label');
	assert.deepEqual(model.tile({ v: 1, title: 'T', items: 'x' }).items, []);
	/* of the first 32 looked at: 32 not of the form, then good ones, give none */
	const late = Array.from({ length: 32 }, () => ({ label: 'x' })).concat([ { label: 'a', value: 1 }, { label: 'b', value: 2 } ]);
	assert.deepEqual(model.tile({ v: 1, title: 'T', items: late }).items, []);
	assert.deepEqual(model.tile({ v: 1, title: 'T', items: late.slice(1) }).items.map(x => x.label), [ 'a' ], 'the 32nd is looked at');
});

test('contract: a list (#188) instead of a value: rows of one to three texts, eight shown of the first 32, two lists a tile', () => {
	const read = (x, more) => model.tile({ v: 1, title: 'T', items: [ Object.assign({ label: 'Devices' }, x) ].concat(more || []) }).items;
	const row = i => [ 'host' + i, '192.0.2.' + i, '2001:db8::' + i ];
	assert.deepEqual(read({ rows: [ row(1), [ 'printer' ] ] }), [
		{ label: 'Devices', value: null, text: null, unit: '', rate: false, max: null, level: null, trend: false, rows: [ row(1), [ 'printer' ] ], more: 0 }
	]);
	/* a row: an array whose first text shows; its second and third where they show, nothing past them */
	assert.deepEqual(read({ rows: [ 'host', [ '' ], [ '\u200d', 'x' ], [ 7 ], null, {}, [ 'a', 'b', 'c', 'd' ], [ 'e', '', 7, 'f' ], [ 'g', ' ', 'h'.repeat(60) ] ] })[0].rows,
		[ [ 'a', 'b', 'c' ], [ 'e' ], [ 'g', 'h'.repeat(47) + '…' ] ]);
	/* eight shown, the rest counted: the rows of the form among the first 32, and every entry past it */
	const many = n => Array.from({ length: n }, (_, i) => row(i));
	assert.deepEqual(read({ rows: many(8) })[0].more, 0);
	assert.deepEqual(read({ rows: many(30) })[0].rows, many(8));
	assert.deepEqual([ 9, 30, 32, 33, 500 ].map(n => read({ rows: many(n) })[0].more), [ 1, 22, 24, 25, 492 ]);
	assert.equal(read({ rows: many(10).concat([ 'x', 'y' ]) })[0].more, 2, 'one not of the form is no row');
	/* a total: believed from the rows sent up to 10^6, as a whole number */
	assert.deepEqual([ 40, 10, 9, 7, 1e6, 1e6 + 1, 12.5, '40', -1 ].map(total => read({ rows: many(10), total })[0].more), [ 32, 2, 2, 2, 999992, 2, 2, 2, 2 ]);
	assert.equal(read({ rows: many(3), total: 3 })[0].more, 0);
	/* no list without a row to show; never a rate; a unit only of the list */
	for (const x of [ { rows: [] }, { rows: [ [], [ ' ' ], 'a' ] }, { rows: 'a' }, { rows: { 0: [ 'a' ] } }, { rows: [ [ 'a' ] ], rate: true }, { rows: [ [ 'a' ] ], unit: 'px' } ])
		assert.deepEqual(read(x).filter(i => i.rows), [], JSON.stringify(x));
	assert.deepEqual(read({ rows: 'a', value: 3 }), [], 'rows that are no list are no list, and no value either');
	/* rows win over a value or a text; value, unit, level, max and trend are not a list's */
	assert.deepEqual(read({ rows: [ [ 'a' ] ], value: 3, text: 't', unit: '%', max: 5, level: 'err', trend: true }),
		[ { label: 'Devices', value: null, text: null, unit: '', rate: false, max: null, level: null, trend: false, rows: [ [ 'a' ] ], more: 0 } ]);
	/* two lists a tile (#194; one before 1.3.1): a third is left out alone, and its label is free for an item */
	assert.deepEqual(read({ rows: [ [ 'a' ] ] }, [ { label: 'Other', rows: [ [ 'b' ] ] }, { label: 'Third', rows: [ [ 'c' ] ] }, { label: 'Third', value: 1 }, { label: 'devices', rows: [ [ 'd' ] ] } ])
		.map(x => [ x.label, x.value, x.rows || null ]), [ [ 'Devices', null, [ [ 'a' ] ] ], [ 'Other', null, [ [ 'b' ] ] ], [ 'Third', 1, null ] ]);
	assert.deepEqual(read({ rows: [] }, [ { label: 'Other', rows: [ [ 'b' ] ] } ]).map(x => x.rows), [ [ [ 'b' ] ] ], 'an empty list takes no place');
	/* it counts among the eight items */
	const items = model.tile({ v: 1, title: 'T', items: [ { label: 'L', rows: [ [ 'a' ] ] } ].concat(Array.from({ length: 9 }, (_, i) => ({ label: 'n' + i, value: i }))) }).items;
	assert.deepEqual(items.map(x => x.label), [ 'L', 'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6' ]);
});

test('contract: state and icon from fixed lists; every within 5-300 s; a page only as a LuCI menu path', () => {
	const t = x => model.tile(Object.assign({ v: 1, title: 'T' }, x));
	assert.deepEqual([ t({}).state, t({}).icon, t({}).every, t({}).page, t({}).note ], [ null, 'pulse', null, null, null ]);
	assert.equal(t({ state: 'warn' }).state, 'warn');
	assert.equal(t({ state: 'critical' }).state, null);
	assert.equal(t({ icon: 'signal' }).icon, 'signal');
	for (const i of [ 'rocket', '<svg>', 'constructor', '__proto__' ]) assert.equal(t({ icon: i }).icon, 'pulse', i);
	assert.deepEqual([ 5, 300, 4, 301, 7.5, '10', -10 ].map(e => t({ every: e }).every), [ 5, 300, null, null, null, null, null ]);
	assert.deepEqual(t({ page: 'admin/services/smartdns' }).page, [ 'admin', 'services', 'smartdns' ]);
	for (const p of [ 'https://example.com/', '//example.com', 'javascript:alert(1)', 'admin/../../x', 'admin', 'admin/', 'status/overview', 'admin/a/b/c/d/e',
		'admin/a b', 'admin/a?x=1', 'admin/a#b', '/admin/network', 'admin/%2e%2e' ])
		assert.equal(t({ page: p }).page, null, p);
});

/* ------------------------------------------------------------ layout */

test('layout: provider tiles go by x and their id, at most three, after every tile of the dashboard\'s own', () => {
	assert.deepEqual(layout.extras([ 'xzz', 'xdns', 'dns', 'xDNS', 'x', 'xabcdefgh', 'xdns', 'xmodem', 'xabc', 7, null ]), [ 'xabc', 'xdns', 'xmodem' ]);
	assert.equal(layout.EXTRA_MAX, 3);
	/* no tile of the dashboard's own is one */
	for (const id of layout.TILES) assert.equal(layout.isExtra(id), false, id);
	assert.equal(layout.available('xdns', false, false, false), false, 'not on a page that has none');
	assert.equal(layout.available('xdns', false, false, false, [ 'xdns' ]), true);
	assert.equal(layout.available('xdns', false, false, false, [ 'xmodem' ]), false);
	const ids = l => l.map(e => e.id + ':' + e.c + ':' + e.w);
	assert.deepEqual(ids(layout.defaults('wide', false, true, true, [ 'xdns', 'xmodem' ])).slice(-3), [ 'ports:0:3', 'xdns:3:1', 'xmodem:3:1' ]);
	assert.deepEqual(ids(layout.defaults('mid', true, false, false, [ 'xdns' ])).slice(-1), [ 'xdns:1:1' ]);
	assert.deepEqual(ids(layout.defaults('narrow', false, false, false, [ 'xdns' ])).slice(-1), [ 'xdns:0:1' ]);
	/* a stored layout that does not name one gets it where the default has it; one that names it keeps its place */
	const saved = [ { id: 'xdns', c: 0, w: 2 }, { id: 'hero', c: 0, w: 4 }, { id: 'xgone', c: 1, w: 1 } ];
	const n = layout.normalize(saved, 'wide', false, false, false, [ 'xdns', 'xmodem' ]);
	assert.deepEqual(ids(n).slice(0, 3), [ 'xdns:0:2', 'xmodem:3:1', 'hero:0:4' ], 'after the tile it follows by default');
	assert.ok(!n.some(e => e.id === 'xgone'), 'a provider this page does not have is not laid out');
});

test('layout: a page without providers lays out as before; every layout stays in the form and the count the theme keeps', () => {
	for (const tier of [ 'wide', 'mid', 'narrow' ]) for (const wired of [ false, true ]) for (const wg of [ false, true ]) for (const ports of [ false, true ]) {
		assert.deepEqual(layout.defaults(tier, wired, wg, ports, []), layout.defaults(tier, wired, wg, ports));
		assert.deepEqual(layout.normalize([ { id: 'sys', c: 0, w: 1 } ], tier, wired, wg, ports, []), layout.normalize([ { id: 'sys', c: 0, w: 1 } ], tier, wired, wg, ports));
		assert.deepEqual(layout.normalize([ { id: 'xdns', c: 0, w: 1 }, { id: 'sys', c: 0, w: 1 } ], tier, wired, wg, ports, []), layout.normalize([ { id: 'sys', c: 0, w: 1 } ], tier, wired, wg, ports));
	}
	/* the theme's form for a stored layout, in its script and its template: every tile and three providers fit */
	const menu = fs.readFileSync(path.join(ROOT, 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');
	const ut = fs.readFileSync(path.join(ROOT, 'luci-theme-vantage/ucode/template/themes/vantage/header.ut'), 'utf8');
	const forms = [ /^const VIEW_LAYOUT = \/(.+)\/;$/m.exec(menu)[1], /const form = \/(.+)\/;/.exec(ut)[1] ].map(s => new RegExp(s));
	const full = layout.encode(layout.defaults('wide', false, true, true, [ 'xabcdefg', 'xdns', 'xmodem', 'xsqm' ], true));
	assert.equal(full.split(' ').length, 13, 'ten of its own and three');
	for (const f of forms) assert.ok(f.test(full), full);
	assert.ok(layout.TILES.length + layout.EXTRA_MAX <= 13, 'a tile more needs the theme\'s form widened, in its script and its template together');
});

test('layout: arranging keeps the stored entry of a provider not there now, while there is room for it', () => {
	const self = Object.create(view);
	const e = (id, c, w, hide) => Object.assign({ id, c, w }, hide ? { hide: true } : {});
	const ids = l => l.map(x => x.id);
	const now = [ e('hero', 0, 4), e('xdns', 3, 1) ];
	assert.deepEqual(ids(self.keepAbsent(now, [ e('hero', 0, 4), e('xold', 0, 1, true), e('xdns', 3, 1) ])), [ 'hero', 'xold', 'xdns' ]);
	assert.deepEqual(ids(self.keepAbsent(now, [ e('xa', 0, 1), e('xb', 0, 1), e('xc', 0, 1), e('hero', 0, 4) ])), [ 'xa', 'xb', 'hero', 'xdns' ], 'three in all, those there now first');
	assert.deepEqual(ids(self.keepAbsent([ e('hero', 0, 4), e('xa', 0, 1), e('xb', 0, 1), e('xc', 0, 1) ], [ e('xold', 0, 1) ])), [ 'xold', 'hero', 'xa', 'xb', 'xc' ].filter(x => x !== 'xold'));
	assert.deepEqual(ids(self.keepAbsent(now, [ e('nope', 0, 1), e('x1', 0, 1), e('X', 0, 1) ])), ids(now));
});

/* --------------------------------------------------- asking providers */

test('a session that may ask no provider asks rpcd for its ACL once, and nothing else, ever', () => tilePolls(async c => {
	c.acl = dump({ 'luci.vantage': [ 'wireless' ], 'vantage.tile.*': [ 'status' ], 'vantage.tile.dns': [ 'read' ], 'vantage.tile.DNS': [ 'status' ],
		'vantage.tile.abcdefgh': [ 'status' ], 'xvantage.tile.dns': [ 'status' ], 'vantage.tile.dns.x': [ 'status' ] });
	for (let i = 0; i < 20; i++) assert.deepEqual(await c.poll(5e3), {}, 'poll ' + i);
	assert.deepEqual(c.calls, [ [ 'acl', null, [] ] ], 'one question, without an object: the whole ACL');
	assert.deepEqual(c.self.tileIds, []);
	/* an answer that is no ACL, or none */
	for (const a of [ null, 7, 'x', [], { ubus: [] }, { ubus: 'x' }, { ubus: { 'vantage.tile.dns': 'status' } } ]) {
		c.fresh(); c.calls = []; c.acl = a;
		assert.deepEqual(await c.poll(5e3), {});
		assert.deepEqual(c.calls.map(x => x[0]), [ 'acl' ], JSON.stringify(a));
	}
	c.fresh(); c.calls = [];
	REPLIES['session access'] = () => Promise.reject(new Error('XHR request timed out'));
	assert.deepEqual(await c.poll(5e3), {});
	assert.deepEqual(await c.poll(5e3), {});
	assert.deepEqual(c.calls, []);
}));

test('upstream summary: use the existing status group for two aggregate reads, never the connection table (#344)', () => tilePolls(async c => {
	const paths = [ 'count', 'max' ].map(x => '/proc/sys/net/netfilter/nf_conntrack_' + x);
	const calls = [];
	let counts = [ '0\n', '16384\n' ];
	REPLIES['file read'] = (o, path) => {
		calls.push(path);
		const x = counts[paths.indexOf(path)];
		return x == null ? Promise.reject(new Error('unavailable')) : Promise.resolve(x);
	};
	const grants = c.acl['access-group'];
	for (const bad of [ undefined, 'read', [], [ 'write' ] ]) {
		grants['luci-mod-status-index'] = bad;
		c.fresh();
		await c.poll();
		assert.equal(calls.length, 0, 'restricted login');
	}
	grants['luci-mod-status-index'] = [ 'read' ];
	c.fresh();
	await c.poll();
	assert.deepEqual(calls, paths);
	assert.deepEqual(c.self.connections, { count: 0, max: 16384 });
	await c.poll(5000); await c.poll(5000);
	assert.deepEqual(calls, paths, 'the count has its own budget');
	counts = [ '17321', '16384' ];
	await c.poll(5000);
	assert.deepEqual(c.self.connections, { count: 17321, max: 16384 }, 'keep the actual count when the limit is lowered');
	assert.equal(c.asked('acl'), 5, 'one ACL read per page, shared with providers');
	c.self.hiddenHero = true;
	await c.poll(15000);
	assert.equal(calls.length, 4, 'no new read for a hidden network path');
	c.self.hiddenHero = false;
	counts = [ '17', null ];
	await c.poll(5000);
	assert.equal(c.self.connections, null, 'a lost read clears the previous count');
	await c.poll(15000);
	assert.equal(calls.length, 6, 'unavailable counters back off for a minute');
	counts = [ '6', '1500' ];
	await c.poll(45000);
	assert.deepEqual(c.self.connections, { count: 6, max: 1500 });
	for (counts of [ [ '-1', '20' ], [ '3.2', '20' ], [ '42', '0' ], [ '7', null ], [ '7', '20\n30' ], [ '', '4' ], [ '4294967296', '1' ] ]) {
		c.fresh();
		await c.poll();
		assert.equal(c.self.connections, null);
	}
}));

test('the providers a session may ask: named exactly and granted status in its ACL, the first three by id; each asked without arguments, in a request of its own', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.zzz': [ 'status' ], 'vantage.tile.modem': [ 'status' ], 'vantage.tile.dns': [ 'status', 'other' ], 'vantage.tile.abc': [ 'status' ] });
	c.answer = { dns: () => Promise.resolve(DNS()), abc: () => Promise.resolve({ v: 1, title: 'A' }), modem: () => Promise.resolve(tiles.modemStatus(c.t / 1000)) };
	const a = await c.poll(0);
	assert.deepEqual(c.self.tileIds, [ 'abc', 'dns', 'modem' ]);
	assert.deepEqual(Object.keys(a), [ 'abc', 'dns', 'modem' ]);
	assert.deepEqual(a.dns, { data: JSON.parse(JSON.stringify(model.tile(DNS()))), at: 1e12, failed: false }, 'the dashboard\'s reading of the answer, not the answer');
	assert.deepEqual(c.calls.filter(x => x[0] !== 'acl').map(x => x.slice(1)), [ [ [], true, true, null ], [ [], true, true, null ], [ [], true, true, null ] ], 'no argument, nobatch, a failure rejected, no parameters');
	assert.equal(c.asked('zzz'), 0, 'the fourth is not asked');
	/* the ACL once a page */
	await c.poll(5e3);
	assert.equal(c.calls.filter(x => x[0] === 'acl').length, 1);
}));

/* four providers, as the replay's --tiles=four grants and answers them */
const FOUR = [ 'dns', 'modem', 'sqm', 'ups' ];
const four = (c, ids) => {
	c.acl = dump(Object.fromEntries((ids || FOUR).map(id => [ 'vantage.tile.' + id, [ 'status' ] ])));
	for (const id of FOUR) c.answer[id] = () => Promise.resolve(tiles.transform('vantage.tile.' + id, 'status', null, true).result[1]);
};
/* this browser's storage and what the theme's template handed over */
async function withPick(o, fn) {
	const saved = { window: global.window, document: global.document };
	const store = Object.assign({}, o.store), sent = [];
	global.window = { localStorage: { getItem: k => k in store ? store[k] : null, setItem: (k, v) => { store[k] = v; }, removeItem: k => { delete store[k]; } },
		dispatchEvent: ev => { sent.push(ev.detail); return !o.takes; } };
	global.document = { documentElement: { getAttribute: k => (o.attrs || {})[k] || null } };
	try { await fn(store, sent); }
	finally { Object.assign(global, saved); }
}
const SAVES = { 'data-vt-look-save': 'yes' };
/* pickProvider without a page around it: what it saves and asks */
async function pick(self, id, on) {
	const shown = [];
	Object.assign(self, { st: { ext: Object.create(null) }, rerender() {}, doLayout() {}, announce: t => shown.push(t), paintProviders() {} });
	self.pickProvider(id, on);
	await new Promise(r => setImmediate(r));
	await new Promise(r => setImmediate(r));
	return shown;
}

test('the pick (#308): four providers, the three picked are asked and no other; before a pick the first three by id', () => tilePolls(async c => {
	four(c);
	await withPick({}, async () => {
		assert.deepEqual(Object.keys(await c.poll(0)), [ 'dns', 'modem', 'sqm' ]);
		assert.deepEqual(c.self.tileAll, FOUR, 'all of them known for Customize');
		assert.equal(c.asked('ups'), 0);
	});
	for (const [ o, want ] of [
		[ { store: { 'vantage.providers.v1': 'dns sqm ups' } }, [ 'dns', 'sqm', 'ups' ] ],
		[ { attrs: { 'data-vt-look-providers': 'ups' } }, [ 'ups' ] ],
		[ { attrs: { 'data-vt-look-providers': '-' } }, [] ],
		/* the router's first for a login that may save, unless changed here and not saved yet; any other keeps its own */
		[ { attrs: Object.assign({ 'data-vt-look-providers': 'ups' }, SAVES), store: { 'vantage.providers.v1': 'dns' } }, [ 'ups' ] ],
		[ { attrs: Object.assign({ 'data-vt-look-providers': 'ups' }, SAVES), store: { 'vantage.providers.v1': 'dns', 'vantage.view.unsaved': '["providers"]' } }, [ 'dns' ] ],
		[ { attrs: { 'data-vt-look-providers': 'ups' }, store: { 'vantage.providers.v1': 'dns' } }, [ 'dns' ] ],
		/* a pick names no provider the ACL does not, and junk is no pick */
		[ { store: { 'vantage.providers.v1': 'dns zzz' } }, [ 'dns' ] ],
		[ { store: { 'vantage.providers.v1': 'dns modem sqm ups' } }, [ 'dns', 'modem', 'sqm' ] ],
		[ { store: { 'vantage.providers.v1': '"><img>' } }, [ 'dns', 'modem', 'sqm' ] ]
	]) await withPick(o, async () => {
		c.fresh(); c.calls = [];
		assert.deepEqual(Object.keys(await c.poll(0)), want, JSON.stringify(o));
		assert.deepEqual(c.calls.map(x => x[0]).filter(x => x !== 'acl'), want, 'asked');
	});
}));

test('the pick (#308): a provider swapped for another is asked no more and the other at once; Done saves one option', () => tilePolls(async c => {
	four(c);
	await withPick({ attrs: SAVES, takes: true }, async (store, sent) => {
		await c.poll(0);
		await pick(c.self, 'ups', true);
		assert.equal(store['vantage.providers.v1'], undefined, 'a fourth is refused');
		assert.equal(c.asked('ups'), 0);
		await pick(c.self, 'modem', false);
		assert.deepEqual([ ...c.self.tileIds ], [ 'dns', 'sqm' ]);
		const said = await pick(c.self, 'ups', true);
		assert.equal(store['vantage.providers.v1'], 'dns sqm ups');
		assert.deepEqual([ c.asked('ups'), c.asked('modem') ], [ 1, 1 ]);
		assert.equal(said.length, 1);
		assert.equal(said[0], 'ups shown');
		for (let i = 0; i < 20; i++) await c.poll(5e3);
		assert.equal(c.asked('modem'), 1, 'cleared: not polled');
		assert.ok(c.asked('ups') > 1);
		Object.assign(c.self, { layouts: {}, chartStyle: 'overlay', pathForm: 'full' });
		assert.equal(c.self.saveView(), true);
		assert.deepEqual(sent.map(d => Object.assign({}, d.values)), [ { providers: 'dns sqm ups' } ], 'the layouts are not touched');
		/* none of them */
		for (const id of [ 'dns', 'sqm', 'ups' ]) await pick(c.self, id, false);
		assert.equal(store['vantage.providers.v1'], '-');
		assert.deepEqual(await c.poll(60e3), {});
	});
}));

test('the pick (#308): one this login cannot ask keeps its place, through another change, until its own box is cleared', () => tilePolls(async c => {
	const attrs = Object.assign({ 'data-vt-look-providers': 'dns sqm ups' }, SAVES);
	four(c, [ 'dns', 'modem', 'ups' ]);
	await withPick({ attrs }, async store => {
		assert.deepEqual(Object.keys(await c.poll(0)), [ 'dns', 'ups' ], 'and no other takes its place');
		c.self.st = { ext: Object.create(null) };
		const rows = () => c.self.providerRows().map(r => [ r.id, r.on ]);
		assert.deepEqual(rows(), [ [ 'dns', true ], [ 'modem', false ], [ 'sqm', true ], [ 'ups', true ] ]);
		assert.match(c.self.providerRows()[2].text, /not available/);
		assert.deepEqual(store, {}, 'reading it writes nothing');
		await pick(c.self, 'modem', true);
		assert.deepEqual(store, {}, 'three with it: full');
		await pick(c.self, 'dns', false);
		assert.equal(store['vantage.providers.v1'], 'sqm ups');
		await pick(c.self, 'modem', true);
		assert.equal(store['vantage.providers.v1'], 'modem sqm ups', 'still there');
		assert.equal(c.asked('sqm'), 0);
		await pick(c.self, 'sqm', false);
		assert.equal(store['vantage.providers.v1'], 'modem ups');
		assert.deepEqual(rows(), [ [ 'dns', false ], [ 'modem', true ], [ 'ups', true ] ], 'cleared, it is listed no more');
	});
	/* the ACL not read: no list, so nothing to clear by mistake */
	REPLIES['session access'] = () => Promise.reject(new Error('XHR request timed out'));
	await withPick({ attrs }, async store => {
		c.fresh();
		assert.deepEqual(await c.poll(0), {});
		assert.deepEqual(c.self.providerRows(), []);
		assert.deepEqual(store, {});
	});
}));

async function openPicker(c) {
	c.fresh();
	await c.poll(0);
	return Object.assign(c.self, {
		layouts: {}, chartStyle: 'overlay', pathForm: 'full',
		setEditing() {}, chartHide() {}, paintChart() {}
	});
}

test('the pick (#315): Done in a second tab saves only its chart and leaves the first tab its provider change', () => tilePolls(async c => {
	four(c);
	const attrs = Object.assign({ 'data-vt-look-providers': 'dns modem sqm' }, SAVES);
	await withPick({ attrs, takes: true }, async (store, sent) => {
		/* Separate views share the same origin's storage. Both loaded before the edit. */
		const a = await openPicker(c), b = await openPicker(c);
		await pick(a, 'modem', false);
		await pick(a, 'ups', true);
		assert.equal(store['vantage.providers.v1'], 'dns sqm ups');

		b.setChartStyle('lanes');
		assert.equal(b.saveView(), true);
		sent[0].done(true);
		assert.deepEqual(JSON.parse(store['vantage.view.unsaved']), [ 'providers' ]);
		assert.equal(b.saveView(), false, 'closing after a successful save stops here');
		assert.equal(a.saveView(), true);
		assert.deepEqual(sent.map(d => ({ ...d.values })), [
			{ chart: 'lanes' },
			{ providers: 'dns sqm ups' }
		]);
		sent[1].done(true);
		assert.ok(!('vantage.view.unsaved' in store));
	});
}));

test('the pick (#315): a save in flight cannot clear a newer pick, and a reload can still save it', () => tilePolls(async c => {
	four(c);
	await withPick({ attrs: SAVES, takes: true }, async (store, sent) => {
		const a = await openPicker(c), b = await openPicker(c);
		await pick(a, 'modem', false);
		assert.equal(a.saveView(), true);
		assert.deepEqual(sent[0].values, { providers: 'dns sqm' });
		await pick(b, 'dns', false);
		sent[0].done(true);
		assert.deepEqual(JSON.parse(store['vantage.view.unsaved']), [ 'providers' ]);
		assert.equal(a.saveView(), false, 'the older tab must not send its stale pick again');
		const fresh = await openPicker(c);
		assert.equal(fresh.saveView(), true);
		assert.deepEqual(sent[1].values, { providers: 'modem sqm' });
		sent[1].done(true);
		assert.ok(!('vantage.view.unsaved' in store));
	});
}));

test('the pick (#315): an edit in this tab while saving is sent on the next close, including none', () => tilePolls(async c => {
	four(c);
	await withPick({ attrs: SAVES, takes: true }, async (store, sent) => {
		const a = await openPicker(c);
		await pick(a, 'modem', false);
		assert.equal(a.saveView(), true);
		await pick(a, 'dns', false);
		await pick(a, 'sqm', false);
		assert.equal(a.saveView(), true);
		assert.equal(sent.length, 1, 'one write at a time');
		sent[0].done(true);
		assert.equal(a.saveView(), true);
		assert.deepEqual(sent[1].values, { providers: '-' });
		sent[1].done(true);
		assert.ok(!('vantage.view.unsaved' in store));
	});
}));

test('the pick (#315): a missing provider has no tile and is never announced as shown', () => tilePolls(async c => {
	four(c);
	await withPick({ attrs: SAVES }, async () => {
		await c.poll(0);
		await pick(c.self, 'modem', false);
		const answer = c.answer.ups;
		c.answer.ups = () => Promise.reject(new Error(GONE.replace('.dns/', '.ups/')));
		const first = await pick(c.self, 'ups', true);
		const row = c.self.providerRows().find(r => r.id === 'ups');
		const m = {};
		c.self.noteTiles(m, c.self.tileAnswers(), c.t);
		assert.equal(m.extra.includes('xups'), false);

		/* The service returns. A first "not found" remains final for this page. */
		c.answer.ups = answer;
		await c.poll(3600e3);
		await pick(c.self, 'ups', false);
		const second = await pick(c.self, 'ups', true);
		assert.equal(c.asked('ups'), 1);
		assert.equal(c.self.tileAnswers().ups, undefined);
		c.fresh();
		const reloaded = await c.poll(0);
		assert.ok(reloaded.ups.data, 'the restored service answers after a reload');
		assert.equal(c.asked('ups'), 2);
		assert.deepEqual(first.concat(second).filter(s => s === 'ups shown'), []);
		assert.deepEqual(row, { id: 'ups', on: true, text: 'ups (not available)' });
		assert.deepEqual(first, [ row.text ]);
		assert.deepEqual(second, [ row.text ]);
	});
}));

test('the pick (#315): selecting a tile hidden in this layout does not announce it as shown', () => tilePolls(async c => {
	four(c);
	await withPick({}, async () => {
		await c.poll(0);
		await pick(c.self, 'modem', false);
		c.self.lay = { list: [ { id: 'xups', hide: true } ] };
		assert.deepEqual(await pick(c.self, 'ups', true), [ 'ups hidden' ]);
		assert.ok(c.self.tileAnswers().ups.data);
		assert.equal(c.self.providerRows().find(r => r.id === 'ups').text, 'ups');
	});
}));

test('the pick (#315): the poll deadline does not confirm a provider that later denies access', () => tilePolls(async c => {
	four(c);
	await withPick({}, async () => {
		await c.poll(0);
		await pick(c.self, 'modem', false);
		let reject;
		c.answer.ups = () => new Promise((resolve, fail) => { reject = fail; });
		const said = await pick(c.self, 'ups', true);
		c.timers.at(-1).f();
		await new Promise(r => setImmediate(r));
		assert.deepEqual(said, [], 'still waiting for the first answer');
		reject(new Error('RPC call to vantage.tile.ups/status failed with ubus code 6: Permission denied'));
		await new Promise(r => setImmediate(r));
		assert.equal(c.self.providerRows().find(r => r.id === 'ups').text, 'ups (not available)');
		assert.equal((await c.poll(5e3)).ups, undefined);
		assert.equal(c.asked('ups'), 1);
		assert.deepEqual(said, []);
	});
}));

test('a read of the ACL that failed is made again at the next slow poll; an answer is the page\'s, and its provider gets its tile then', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	c.answer.dns = () => Promise.resolve(DNS());
	const real = REPLIES['session access'];
	let fails = 2;
	REPLIES['session access'] = (o, ...args) => fails-- > 0 ? (c.calls.push([ 'acl failed' ]), Promise.reject(new Error('XHR request timed out'))) : real(o, ...args);
	const first = await c.poll(0);
	assert.deepEqual(first, {});
	/* the page as render() builds it: no provider tile */
	const self = c.self, observed = [];
	withDom(() => {
		self.st = { ext: Object.create(null) };
		self.m = { wired: false };
		self.noteTiles(self.m, first, c.t);
		self.tiles = {}; self.tileNames = {}; self.ov = {};
		self.tileList = layout.TILES.concat(self.buildProvided());
		assert.deepEqual(self.tileList, layout.TILES);
		self.el = { grid: new FNode('div') };
		self.tileRo = { observe: n => observed.push(n) };
	});
	assert.deepEqual(await c.poll(5e3), {}, 'failed again');
	const later = await c.poll(5e3);
	assert.deepEqual(c.calls.map(x => x[0]), [ 'acl failed', 'acl failed', 'acl', 'dns' ]);
	assert.ok(later.dns.data);
	/* the next paint makes its tile, as buildTiles makes them, and the page watches it */
	withDom(() => {
		self.noteTiles(self.m, later, c.t);
		assert.deepEqual(self.m.extra, [ 'xdns' ]);
		self.addProvided();
		const t = self.tiles.xdns;
		assert.ok(t && self.el.grid.childNodes.includes(t), 'in the grid');
		assert.ok(t.classList.contains('vt-cell') && t.find('vt-ov').length === 1, 'a cell with its Customize controls');
		assert.deepEqual(self.tileList.slice(-1), [ 'xdns' ]);
		assert.ok(observed.includes(t) && t.children.filter(n => !n.classList.contains('vt-ov')).every(n => observed.includes(n)), 'watched for its size');
		self.addProvided();
		assert.equal(self.tileList.length, layout.TILES.length + 1, 'once');
	});
	assert.match(VIEW_SRC, /\tpaint: function\(\) \{\n\t\tthis\.addProvided\(\);\n/);
	/* read, it is not read again */
	for (let i = 0; i < 20; i++) await c.poll(5e3);
	assert.equal(c.calls.filter(x => x[0] === 'acl').length, 1);
}));

test('a provider whose first answer says it is not there is never asked again on this page and has no tile', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	for (const e of [ GONE, 'RPC call to vantage.tile.dns/status failed with error -32002: Access denied', 'RPC call to vantage.tile.dns/status failed with ubus code 3: Method not found' ]) {
		c.fresh(); c.calls = [];
		c.answer.dns = () => Promise.reject(new Error(e));
		assert.deepEqual(await c.poll(0), {}, e);
		c.answer.dns = () => Promise.resolve(DNS());
		for (let i = 0; i < 20; i++) assert.deepEqual(await c.poll(3600e3), {});
		assert.equal(c.asked('dns'), 1, e);
	}
}));

test('a provider is asked with the slow poll, no more often than its data changes; a slow one ten times as late; one gone, once a minute', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	let n = 0;
	c.answer.dns = () => Promise.resolve(Object.assign(DNS(), { every: n++ < 3 ? 10 : undefined }));
	await c.poll(0);
	assert.equal(c.asked('dns'), 1);
	await c.poll(5e3);
	assert.equal(c.asked('dns'), 1, 'every 10 s: not at the next poll');
	await c.poll(5e3);
	assert.equal(c.asked('dns'), 2, 'at the one after');
	await c.poll(5e3); await c.poll(5e3);
	assert.equal(c.asked('dns'), 3);
	await c.poll(5e3); await c.poll(5e3); await c.poll(5e3);
	assert.equal(c.asked('dns'), 5, 'the last with every waited for; without it, each slow poll');
	/* an answer after 2 s: the next question 20 s on, the last answer until then */
	c.took = 2000;
	const slow = await c.poll(5e3);
	for (let i = 0; i < 3; i++) assert.deepEqual(await c.poll(5e3), slow, 'poll ' + i);
	assert.equal(c.asked('dns'), 6);
	await c.poll(5e3);
	assert.equal(c.asked('dns'), 7);
	/* uninstalled under an open page: none now, the last answer standing a minute, a question a minute */
	c.answer.dns = () => Promise.reject(new Error(GONE));
	const gone = await c.poll(5e3);
	assert.equal(gone.dns.failed, true);
	assert.ok(gone.dns.data, 'the last answer, marked as from a call that failed');
	for (let i = 0; i < 11; i++) await c.poll(5e3);
	assert.equal(c.asked('dns'), 8);
	c.answer.dns = () => Promise.resolve(DNS());
	assert.equal((await c.poll(5e3)).dns.failed, false);
	assert.equal(c.asked('dns'), 9);
}));

test('a provider is never asked sooner than its every after the last question: at the first poll after that', async () => {
	for (const took of [ 0, 300 ]) for (const every of [ 5, 6, 7, 8, 9, 10, 12, 13, 17, 23, 300 ]) await tilePolls(async c => {
		c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
		/* when each question was made: the call's answer comes `took` later */
		const at = [];
		c.answer.dns = () => { at.push(c.t - took); return Promise.resolve({ v: 1, title: 'T', every, items: [] }); };
		c.took = took;
		await c.poll(0);
		for (let i = 0; i < 200; i++) { c.took = took; await c.poll(5e3); }
		const gaps = at.slice(1).map((t, i) => t - at[i]);
		assert.ok(gaps.length >= 3, every + ' s: asked ' + at.length + ' times');
		for (const g of gaps) assert.ok(g >= every * 1000 && g < every * 1000 + 5e3 + took, every + ' s, calls of ' + took + ' ms: a question ' + g + ' ms after the last');
	});
});

test('a provider whose call fails is asked ever less often, four minutes apart at most, also while its tile is hidden; an answer ends that', async () => {
	const BROKEN = 'RPC call to vantage.tile.dns/status failed with ubus code 9: Unspecified error';
	for (const hide of [ false, true ]) await tilePolls(async c => {
		c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
		c.self.lay = { list: [ { id: 'hero', c: 0, w: 4 }, { id: 'xdns', c: 3, w: 1, hide } ] };
		const at = [];
		c.answer.dns = () => { at.push(c.t); return Promise.reject(new Error(BROKEN)); };
		await c.poll(0);
		for (let i = 0; i < 240; i++) await c.poll(5e3);
		/* 20 minutes: 10 s, then twice as long each time, up to four minutes */
		assert.deepEqual(at.slice(1).map((t, i) => (t - at[i]) / 1000), [ 10, 20, 40, 80, 160, 240, 240, 240 ], hide ? 'hidden' : 'shown');
		const shown = await c.poll(5e3);
		assert.deepEqual(shown.dns, { data: null, at: 0, failed: true }, 'no answer yet: "Did not answer in time"');
		/* it answers again: back to every slow poll */
		c.answer.dns = () => { at.push(c.t); return Promise.resolve({ v: 1, title: 'T', items: [] }); };
		const n = at.length;
		while (at.length === n) await c.poll(5e3);
		await c.poll(5e3);
		assert.equal(at.length, hide ? n + 1 : n + 2, hide ? 'hidden and answered: not asked' : 'every slow poll again');
	});
	/* a call that was out while the computer slept, then failed: the next question 10 s on, not ten hours */
	await tilePolls(async c => {
		c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
		c.answer.dns = () => Promise.resolve({ v: 1, title: 'T', items: [] });
		await c.poll(0);
		c.took = 3600e3;
		c.answer.dns = () => Promise.reject(new Error('XHR request timed out'));
		await c.poll(5e3);
		c.answer.dns = () => Promise.resolve({ v: 1, title: 'T', items: [] });
		await c.poll(5e3);
		assert.equal(c.asked('dns'), 2);
		assert.equal((await c.poll(5e3)).dns.failed, false);
		assert.equal(c.asked('dns'), 3);
	});
});

test('after a slow answer the wait is four minutes at most; a call that was out while the computer slept makes none', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	c.answer.dns = () => Promise.resolve({ v: 1, title: 'T', items: [ { label: 'a', value: c.t } ] });
	await c.poll(0);
	/* 28 s: ten times as long would be 280 s */
	c.took = 28e3;
	const slow = await c.poll(5e3);
	for (let i = 0; i < 47; i++) assert.deepEqual(await c.poll(5e3), slow, 'poll ' + i);
	assert.equal(c.asked('dns'), 2);
	await c.poll(5e3);
	assert.equal(c.asked('dns'), 3, 'four minutes on');
	/* an answer an hour after the question: the machine slept, the router did not take an hour */
	c.took = 3600e3;
	await c.poll(5e3);
	assert.equal(c.asked('dns'), 4);
	const next = await c.poll(5e3);
	assert.equal(c.asked('dns'), 5, 'asked again at the next poll');
	assert.equal(next.dns.at, c.t, 'the answer shown is the new one');
}));

/* the page's grid laid out over tiles made with E() (doLayout), in a window
   just big enough for it */
function layOut(self) {
	const saved = { window: global.window, se: global.document.scrollingElement };
	global.window = { getComputedStyle: () => ({ getPropertyValue: () => '14' }), setTimeout: () => 1, clearTimeout() {}, requestAnimationFrame: () => 1 };
	global.document.scrollingElement = { scrollTop: 0 };
	try { self.doLayout(); }
	finally { global.window = saved.window; global.document.scrollingElement = saved.se; }
}

test('a provider whose first answer comes after the poll\'s 2 s and says it is not there, before the page is built: the grid is laid out without it', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ], 'vantage.tile.abc': [ 'status' ] });
	let fail;
	c.answer.dns = () => new Promise((_, rej) => { fail = rej; });
	c.answer.abc = () => Promise.resolve({ v: 1, title: 'A' });
	/* load()'s poll: its answers at the deadline */
	const p = c.self.askTiles();
	await new Promise(r => setImmediate(r));
	c.timers[0].f();
	const provided = await p;
	assert.deepEqual(Object.keys(provided), [ 'abc', 'dns' ]);
	/* the answer comes in while the rest of load() is still out */
	fail(new Error(GONE));
	await new Promise(r => setImmediate(r));
	assert.equal(c.self.tileState.dns.off, true);
	/* render(): the model from that poll, then the tiles, then the layout */
	withDom(() => {
		const self = c.self;
		self.st = { ext: Object.create(null) };
		self.m = { wired: false };
		self.noteTiles(self.m, provided, c.t);
		assert.deepEqual(self.m.extra, [ 'xabc' ], 'the tiles this page has');
		self.tiles = {}; self.tileNames = {}; self.ov = {};
		layout.TILES.forEach(id => { self.tiles[id] = new FNode('section'); });
		assert.deepEqual(self.buildProvided(), [ 'xabc' ]);
		const grid = new FNode('div');
		grid.clientWidth = 1200;
		grid.setAttribute('class', 'vt-grid vt-grid-wait');
		self.el = { grid, ghost: new FNode('div') };
		self.layouts = Object.create(null); self.editing = false; self.drag = null;
		layOut(self);
		assert.equal(grid.getAttribute('class'), 'vt-grid', 'the grid is shown');
		assert.deepEqual(self.lay.list.filter(e => layout.isExtra(e.id)).map(e => e.id), [ 'xabc' ]);
		assert.deepEqual(self.lay.extra, [ 'xabc' ]);
	});
}));

test('a provider is asked with the slow part of the poll only: every 30 s on a Low-power router, its last answer between', () => tilePolls(async c => {
	const saved = global.document;
	let low = true;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' && low ? 'low' : null } };
	try {
		c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
		c.answer.dns = () => Promise.resolve({ v: 1, title: 'T', items: [ { label: 'a', value: c.t } ] });
		/* the slow part kept only where these three answered */
		REPLIES['luci.vantage wireless'] = () => Promise.resolve({});
		REPLIES['luci.vantage thermal'] = () => Promise.resolve([]);
		REPLIES['luci.vantage wired'] = () => Promise.resolve({ hosts: [] });
		const poll = async ms => { c.t += ms; return JSON.parse(JSON.stringify((await c.self.fetch()).provided)); };
		const first = await poll(0);
		for (let i = 1; i < 6; i++) assert.deepEqual(await poll(5e3), first, 'poll ' + i + ': the last answer');
		assert.equal(c.asked('dns'), 1);
		await poll(5e3);
		assert.equal(c.asked('dns'), 2, '30 s on');
		/* not Low-power: every poll is a slow one */
		low = false;
		await poll(5e3); await poll(5e3);
		assert.equal(c.asked('dns'), 4);
	} finally { global.document = saved; }
}));

test('a provider\'s call holds up a poll for 2 s at most; while it is out no second one is made and no later poll waits', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	let release;
	c.answer.dns = () => new Promise(r => { release = r; });
	let done = false;
	const first = c.poll(0).then(v => { done = true; return v; });
	await new Promise(r => setImmediate(r));
	assert.equal(done, false);
	assert.deepEqual(c.timers.map(t => t.ms), [ 2000 ], 'the deadline');
	c.timers[0].f();
	assert.deepEqual(await first, { dns: { data: null, at: 0, failed: false } }, 'no answer yet');
	/* the next poll: the call is still out */
	c.timers = [];
	assert.deepEqual(await c.poll(5e3), { dns: { data: null, at: 0, failed: false } });
	assert.equal(c.asked('dns'), 1);
	assert.deepEqual(c.timers, [], 'nothing to wait for');
	release(DNS());
	await new Promise(r => setImmediate(r));
	assert.deepEqual((await c.poll(5e3)).dns.data, JSON.parse(JSON.stringify(model.tile(DNS()))), 'the late answer is the next poll\'s');
}));

test('a provider whose tile the layout hides is not asked once it has answered', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	c.answer.dns = () => Promise.resolve(DNS());
	c.self.lay = { list: [ { id: 'hero', c: 0, w: 4 }, { id: 'xdns', c: 3, w: 1, hide: true } ] };
	await c.poll(0);
	assert.equal(c.asked('dns'), 1, 'asked once: whether it is there at all');
	for (let i = 0; i < 6; i++) await c.poll(15e3);
	assert.equal(c.asked('dns'), 1);
	c.self.lay.list[1].hide = false;
	await c.poll(15e3);
	assert.equal(c.asked('dns'), 2);
}));

/* ------------------------------------------------------------ drawing */

/* the view over a page with the given answers (tiles: tileAnswers' form) */
function page(answers, v) {
	const self = Object.create(v || view);
	self.st = { ext: Object.create(null), health: 'kept', summary: 'kept' };
	self.tileIds = Object.keys(answers);
	self.tiles = {}; self.tileNames = {}; self.el = {};
	self.m = {};
	self.noteTiles(self.m, answers, 1e12);
	self.buildProvided();
	self.paintTiles();
	return self;
}
/* an answer as tileAnswers hands it on: model.tile's reading of a reply */
const ans = (reply, extra) => Object.assign({ data: model.tile(reply), at: 1e12, failed: false }, extra);

test('a tile drawn from an answer: its name, icon, dot, link, note and items, all text', () => withDom(() => {
	const self = page({ dns: ans(DNS()) });
	assert.deepEqual(self.m.extra, [ 'xdns' ]);
	assert.deepEqual([ self.st.health, self.st.summary ], [ 'kept', 'kept' ], 'never a health check');
	const tile = self.tiles.xdns;
	assert.deepEqual([ tile.tag, tile.getAttribute('class'), tile.getAttribute('aria-label') ], [ 'section', 'vt-tile vt-ext-tile', 'DNS (dns)' ]);
	assert.equal(self.tileNames.xdns, 'DNS (dns)');
	assert.deepEqual([ tile.find('vt-ext-name')[0].textContent, tile.find('vt-ext-src')[0].textContent ], [ 'DNS', 'dns' ]);
	assert.deepEqual(tile.find('vt-status').map(s => s.getAttribute('class')), [ 'vt-status vt-status-ok' ]);
	assert.deepEqual(tile.find('vt-link'), [], 'no menu: no link');
	assert.equal(tile.find('vt-ext-note')[0].textContent, 'dnsmasq, since it started');
	const items = tile.find('vt-ext-item').map(x => [ x.find('vt-label')[0].textContent, x.find('vt-ext-val')[0].textContent ]);
	assert.deepEqual(items, [ [ 'Queries', '—' ], [ 'Forwarded', '—' ], [ 'From cache', '85%' ], [ 'Unanswered', '2' ] ], 'a counter has no rate after one answer');
	assert.equal(tile.find('vt-bar-fill')[0].style.width, '85.00%');
	/* the next answer, 10 s on: rates */
	const next = tiles.dnsStatus({ dns_local_answered: 1250, dns_queries_forwarded: 200, dns_unanswered: 2 });
	self.noteTiles(self.m, { dns: ans(next, { at: 1e12 + 10e3 }) }, 1e12 + 10e3);
	self.paintTiles();
	assert.deepEqual(tile.find('vt-ext-val').map(v => v.textContent).slice(0, 2), [ '45/s', '5/s' ]);
	assert.equal(tile.find('vt-sk').length, 1, 'the trend of Queries');
	assert.equal(self.st.ext.dns.hist.Queries.length, 1);
	/* the same answer again (between slow polls) is no sample */
	self.noteTiles(self.m, { dns: ans(next, { at: 1e12 + 10e3 }) }, 1e12 + 15e3);
	assert.equal(self.st.ext.dns.hist.Queries.length, 1);
	assert.deepEqual(Object.keys(self.st.ext.dns.rates), [ 'Queries', 'Forwarded' ]);
}));

test('a trend keeps five minutes, 90 points at most, and only for labels still sent', () => withDom(() => {
	const reply = labels => ({ v: 1, title: 'T', items: labels.map((l, i) => ({ label: l, value: i, trend: true })) });
	const self = page({ abc: ans(reply([ 'a', 'b' ])) });
	const feed = (n, step, labels) => { for (let k = 1; k <= n; k++) { const at = self.st.ext.abc.at + step; self.noteTiles(self.m, { abc: ans(reply(labels), { at }) }, at); } };
	/* an answer a second (faster than any poll): 90 points */
	feed(200, 1e3, [ 'a', 'b' ]);
	assert.equal(self.st.ext.abc.hist.a.length, 90);
	/* 15 s apart for ten minutes: the last five */
	feed(40, 15e3, [ 'a', 'b' ]);
	const h = self.st.ext.abc.hist.a;
	assert.ok(h.length === 21 && h[h.length - 1][0] - h[0][0] === 5 * 60e3, h.length + ' points');
	/* a label no longer sent takes its points with it */
	feed(1, 15e3, [ 'a' ]);
	assert.deepEqual(Object.keys(self.st.ext.abc.hist), [ 'a' ]);
}));

test('a provider\'s state and levels are never a health check, warn and err included', () => withDom(() => {
	for (const state of [ 'ok', 'warn', 'err', 'off' ]) {
		const self = page({ abc: ans({ v: 1, title: 'T', state, items: [ { label: 'a', value: 1, level: state }, { label: 'b', value: 2, level: 'err' } ] }) });
		self.noteTiles(self.m, { abc: ans({ v: 1, title: 'T', state: 'err', items: [] }, { at: 1e12 + 5e3 }) }, 1e12 + 5e3);
		self.paintTiles();
		assert.deepEqual([ self.st.health, self.st.summary ], [ 'kept', 'kept' ], state);
	}
}));

test('units are the dashboard\'s own formats; levels colour the value, and say so in words', () => withDom(() => {
	const self = page({ modem: ans({ v: 1, title: 'Mobile', state: 'warn', items: [
		{ label: 'RSRP', value: -103, unit: 'dBm', level: 'warn' }, { label: 'SINR', value: 4.5, unit: 'dB', level: 'err' }, { label: 'RTT', value: 23.456, unit: 'ms' },
		{ label: 'Up', value: 90061, unit: 's' }, { label: 'Data', value: 1536, unit: 'B' }, { label: 'Rate', value: 2.5e6, unit: 'bit/s' }, { label: 'Ch', value: 1800, unit: 'MHz' },
		{ label: 'Band', text: 'B3', level: 'off' } ] }) });
	const vals = self.tiles.xmodem.find('vt-ext-val');
	assert.deepEqual(vals.map(v => v.textContent), [ '−103 dBm Warning', '4.5 dB Error', '23.5 ms', '1d 1h', '1.50 KiB', '2.5 Mbit/s', '1800 MHz', 'B3' ]);
	assert.deepEqual(vals.map(v => v.getAttribute('class')), [ 'vt-ext-val vt-tn vt-t-warn', 'vt-ext-val vt-tn vt-t-err', 'vt-ext-val vt-tn', 'vt-ext-val vt-tn', 'vt-ext-val vt-tn', 'vt-ext-val vt-tn', 'vt-ext-val vt-tn', 'vt-ext-val vt-tn vt-muted' ]);
	assert.equal(self.tiles.xmodem.find('vt-status')[0].textContent, 'Warning');
}));

test('hostile text stays text: no markup, handler, style or link from an answer; a link only to a page this login\'s menu has, under LuCI\'s name', () => withDom(() => {
	const evil = '<img src=x onerror=alert(1)>';
	const reply = { v: 1, title: evil, icon: '"><script>', note: 'javascript:alert(1)', page: 'admin/network/dhcp', items: [ { label: evil, text: '<a href="//example.com">x</a>' } ] };
	const tree = { children: { admin: { satisfied: true, children: { network: { satisfied: true, title: 'Network', children: { dhcp: { satisfied: true, title: 'DHCP and DNS' }, hidden: { satisfied: false, title: 'Hidden' } } } } } } };
	const self = page({ dns: ans(reply) });
	const nodes = self.tiles.xdns.all();
	assert.ok(nodes.every(n => n.innerHTML === undefined), 'no markup');
	assert.ok(nodes.every(n => !Object.keys(n.attrs).some(a => /^(on|href|src|style)/.test(a))), 'no handler, link or style');
	assert.ok(nodes.every(n => !n.tag.includes('script') && n.tag !== 'a'));
	assert.equal(self.tiles.xdns.getAttribute('aria-label'), evil + ' (dns)', 'an attribute holds it as text');
	assert.ok(self.tiles.xdns.find('vt-ext-name')[0].textContent === evil);
	/* with the menu: the link is LuCI's own page, by its menu name */
	const menuView = viewWithMenu(tree);
	const withMenu = page({ dns: ans(reply) }, menuView);
	assert.deepEqual(withMenu.tiles.xdns.find('vt-link').map(a => [ a.getAttribute('href'), a.textContent ]), [ [ '/cgi-bin/luci/admin/network/dhcp', 'DHCP and DNS' ] ]);
	for (const p of [ 'admin/network/hidden', 'admin/network/nope', 'admin/network' ]) {
		const s = page({ dns: ans(Object.assign({}, reply, { page: p })) }, menuView);
		assert.deepEqual(s.tiles.xdns.find('vt-link').map(a => a.getAttribute('href')), p === 'admin/network' ? [ '/cgi-bin/luci/admin/network' ] : [], p);
	}
}));

test('a provider\'s page: no link to a menu node without a title; every step satisfied and the node\'s own child', () => withDom(() => {
	const tree = { children: { admin: { satisfied: true, children: { network: { satisfied: true, title: 'Network', children: { untitled: { satisfied: true } } } } } } };
	const self = page({ dns: ans({ v: 1, title: 'T', page: 'admin/network/untitled' }) }, viewWithMenu(tree));
	assert.deepEqual(self.tiles.xdns.find('vt-link'), [], 'no name to give it');
	/* menuPage itself, over trees the link's own check (hasPage) would let pass */
	const at = VIEW_SRC.indexOf('function menuPage(page) {');
	const menuPage = tree => new Function('menuTree', '_', VIEW_SRC.slice(at, VIEW_SRC.indexOf('\n}\n', at) + 3) + 'return menuPage;')(tree, s => s);
	const node = (title, satisfied, children) => Object.assign({ satisfied, title }, children ? { children } : {});
	const t = { children: { admin: node('Admin', true, { network: node('Network', true, { dhcp: node('DHCP', true), hidden: node('Hidden', false) }), off: node('Off', false, { x: node('X', true) }) }) } };
	assert.equal(menuPage(t)([ 'admin', 'network', 'dhcp' ]), 'DHCP');
	assert.equal(menuPage(t)([ 'admin', 'network', 'hidden' ]), null, 'the page not satisfied');
	assert.equal(menuPage(t)([ 'admin', 'off', 'x' ]), null, 'a step on the way not satisfied');
	/* a child the node does not have itself (inherited) is none */
	const inherited = { children: { admin: node('Admin', true, Object.create({ evil: node('Evil', true) })) } };
	assert.equal(menuPage(inherited)([ 'admin', 'evil' ]), null);
	assert.equal(menuPage(t)([ 'admin', 'constructor' ]), null);
}));

/* the view with LuCI's menu tree as load() leaves it (menuTree, a module variable) */
function viewWithMenu(tree) {
	const src = VIEW_SRC.replace('var menuTree = null;', 'var menuTree = ' + JSON.stringify(tree) + ';');
	assert.notEqual(src, VIEW_SRC);
	const stubs = { view: { extend: p => p }, rpc: { declare: () => () => Promise.resolve(null) }, poll: POLL, ui: UI, dom: {} };
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	return new Function(...params, src)(...values);
}

test('before an answer, after one it cannot read and when it does not answer, the tile says so in words', () => withDom(() => {
	const self = page({ dns: { data: null, at: 0, failed: false } });
	assert.equal(self.tiles.xdns.find('vt-ext')[0].textContent, 'Waiting for its first report');
	assert.equal(self.tiles.xdns.find('vt-tile-title')[0].textContent, 'dns', 'by its id until it has a name');
	assert.deepEqual([ self.tiles.xdns.find('vt-ext-name').length, self.tileNames.xdns ], [ 0, 'dns' ]);
	self.noteTiles(self.m, { dns: ans({ v: 2, title: 'DNS' }) }, 1e12);
	self.paintTiles();
	assert.equal(self.tiles.xdns.find('vt-ext')[0].textContent, 'Sent a report that could not be read');
	self.noteTiles(self.m, { dns: ans(DNS(), { at: 1e12 + 1 }) }, 1e12 + 1);
	self.noteTiles(self.m, { dns: ans(DNS(), { at: 1e12 + 1, failed: true }) }, 1e12 + 30e3);
	self.paintTiles();
	assert.equal(self.tiles.xdns.find('vt-ext-item').length, 4, 'a call that failed: the last answer stands');
	self.noteTiles(self.m, { dns: ans(DNS(), { at: 1e12 + 1, failed: true }) }, 1e12 + 61e3);
	self.paintTiles();
	assert.equal(self.tiles.xdns.find('vt-ext')[0].textContent, 'Did not answer in time');
	assert.equal(self.tiles.xdns.find('vt-ext-name')[0].textContent, 'DNS', 'the name it gave');
}));

test('the page keeps the dashboard\'s reading of an answer, never the answer: a reply of megabytes leaves a few hundred bytes', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.dns': [ 'status' ] });
	const big = 'x'.repeat(1 << 20);
	c.answer.dns = () => Promise.resolve(Object.assign(DNS(), { junk: big, note: big,
		items: DNS().items.concat(Array.from({ length: 40 }, (_, i) => ({ label: big + i, text: big, extra: big }))) }));
	const a = await c.poll(0);
	const kept = JSON.stringify(c.self.tileState) + JSON.stringify(c.self.tileAnswers());
	assert.ok(kept.length < 4096, kept.length + ' characters kept');
	assert.doesNotMatch(kept, /junk|extra|x{100}/);
	assert.equal(Array.from(a.dns.data.note).length, 64);
	assert.equal(a.dns.data.items.length, 5, 'its four, and one of the forty long labels: cut alike, one a label');
}));

test('a list (#188) is drawn as text: its label looked up, its rows as they came, "+n more" for the rest', () => withDom(() => {
	const saved = global._;
	const de = { 'Devices': 'Geräte', 'laptop': 'Klapprechner', '+%d more': '+%d weitere' };
	global._ = s => Object.prototype.hasOwnProperty.call(de, s) ? de[s] : s;
	try {
		const evil = '<img src=x onerror=alert(1)>';
		const rows = [ [ 'laptop', '192.0.2.10', '2001:db8::10' ], [ evil, 'javascript:alert(1)' ], [ 'phone' ] ];
		const self = page({ abc: ans({ v: 1, title: 'T', items: [ { label: 'Up', value: 3 }, { label: 'Devices', rows, total: 12 } ] }) });
		const tile = self.tiles.xabc;
		const list = tile.find('vt-ext-list');
		assert.equal(list.length, 1);
		assert.equal(list[0].find('vt-label')[0].textContent, 'Geräte');
		const ul = list[0].find('vt-ext-rows')[0];
		assert.equal(ul.tag, 'ul');
		assert.deepEqual(ul.children.map(li => [ li.tag, li.children.map(s => [ s.getAttribute('class'), s.textContent ]) ]), [
			[ 'li', [ [ 'vt-ext-row-main vt-sens', 'laptop' ], [ 'vt-ext-row-sub vt-sens', '192.0.2.10' ], [ 'vt-ext-row-sub vt-sens', '2001:db8::10' ] ] ],
			[ 'li', [ [ 'vt-ext-row-main vt-sens', evil ], [ 'vt-ext-row-sub vt-sens', 'javascript:alert(1)' ] ] ],
			[ 'li', [ [ 'vt-ext-row-main vt-sens', 'phone' ] ] ]
		], 'a value, even one that is a word LuCI translates; each covered by Hide details for screenshots');
		assert.equal(list[0].children[2].textContent, '+9 weitere');
		const nodes = tile.all();
		assert.ok(nodes.every(n => n.innerHTML === undefined), 'no markup');
		assert.ok(nodes.every(n => !Object.keys(n.attrs).some(a => /^(on|href|src|style)/.test(a))), 'no handler, link or style');
		/* the item beside it is drawn as before; all shown: no "more" */
		assert.deepEqual(tile.find('vt-ext-val').map(v => v.textContent), [ '3' ]);
		const all = page({ abc: ans({ v: 1, title: 'T', items: [ { label: 'Devices', rows } ] }) });
		assert.deepEqual(all.tiles.xabc.find('vt-ext-list')[0].children.map(n => n.tag), [ 'span', 'ul' ]);
		/* the next answer draws the new rows; the list keys no rate and no line */
		self.noteTiles(self.m, { abc: ans({ v: 1, title: 'T', items: [ { label: 'Devices', rows: [ [ 'tv' ] ] } ] }, { at: 1e12 + 10e3 }) }, 1e12 + 10e3);
		self.paintTiles();
		assert.deepEqual(tile.find('vt-ext-row').map(li => li.textContent), [ 'tv' ]);
		assert.deepEqual([ Object.keys(self.st.ext.abc.rates), Object.keys(self.st.ext.abc.hist) ], [ [], [] ]);
	} finally { global._ = saved; }
}));

test('a list from the poll to the model: rows of megabytes leave the page a few kilobytes', () => tilePolls(async c => {
	c.acl = dump({ 'vantage.tile.abc': [ 'status' ] });
	const big = 'x'.repeat(1 << 20);
	c.answer.abc = () => Promise.resolve({ v: 1, title: 'T', items: [ { label: 'Devices', total: 1e9, rows: Array.from({ length: 5000 }, () => [ big, big, big, big ]) } ] });
	const a = await c.poll(0);
	const kept = JSON.stringify(c.self.tileState) + JSON.stringify(c.self.tileAnswers());
	assert.ok(kept.length < 4096, kept.length + ' characters kept');
	assert.deepEqual(a.abc.data.items.map(x => [ x.rows.length, x.rows[0].length, Array.from(x.rows[0][0]).length, x.more ]), [ [ 8, 3, 48, 4992 ] ], 'a total past 10^6 is not believed');
}));

test('a trend is drawn between the lowest and the highest value of its window: levels in dBm make a line, not a flat one', () => withDom(() => {
	const at = k => 1e12 + k * 15e3;
	const ys = (values, unit) => {
		const reply = v => ({ v: 1, title: 'Modem', items: [ { label: 'Level', value: v, unit, trend: true } ] });
		const self = page({ modem: ans(reply(values[0])) });
		values.slice(1).forEach((v, k) => self.noteTiles(self.m, { modem: ans(reply(v), { at: at(k + 1) }) }, at(k + 1)));
		self.paintTiles();
		const d = self.tiles.xmodem.find('vt-spark-line')[0].getAttribute('d');
		return [ ...d.matchAll(/[ML][\d.]+ ([\d.]+)/g) ].map(m => +m[1]);
	};
	/* 26 units high: the lowest at the bottom, the highest at the top */
	assert.deepEqual(ys([ -97, -103, -91, -100 ], 'dBm'), [ 13, 26, 0, 19.5 ]);
	assert.deepEqual(ys([ 40, 46, 52 ], ''), [ 26, 13, 0 ], 'the same for values above zero');
	assert.deepEqual(ys([ -97, -97, -97 ], 'dBm'), [ 13, 13, 13 ], 'one that holds still: across the middle');
}));

test('a provider\'s dBm and MHz: 0 is a value, a fraction has three digits, in the dashboard\'s forms', () => withDom(() => {
	const self = page({ modem: ans({ v: 1, title: 'Modem', items: [
		{ label: 'TX', value: 0, unit: 'dBm' }, { label: 'RSRP', value: -97.123456, unit: 'dBm' }, { label: 'RSSI', value: -65, unit: 'dBm' },
		{ label: 'Ch', value: 1800.123456, unit: 'MHz' }, { label: 'Off', value: 0, unit: 'MHz' } ] }) });
	assert.deepEqual(self.tiles.xmodem.find('vt-ext-val').map(v => v.textContent), [ '0 dBm', '−97.1 dBm', '−65 dBm', '1800 MHz', '0 MHz' ]);
}));

test('Customize: a provider tile\'s controls are not made again while it is open (a new name waits for Done)', () => withDom(() => {
	const self = page({ dns: ans(DNS()) });
	const tile = self.tiles.xdns, before = self.tileNames.xdns;
	self.ov = {};
	tile.appendChild(self.buildOverlay('xdns'));
	const first = self.ov.xdns.root;
	self.editing = true;
	self.noteTiles(self.m, { dns: ans(Object.assign(DNS(), { title: 'Resolver' }), { at: 1e12 + 10e3 }) }, 1e12 + 10e3);
	self.paintTiles();
	assert.equal(self.ov.xdns.root, first, 'the controls under the pointer or the keyboard stay');
	assert.ok(tile.childNodes.includes(first));
	assert.equal(self.tileNames.xdns, before);
	self.editing = false;
	self.paintTiles();
	assert.notEqual(self.ov.xdns.root, first, 'closed: named again');
	assert.ok(!tile.childNodes.includes(first) && tile.childNodes.includes(self.ov.xdns.root));
	assert.match(self.tileNames.xdns, /^Resolver\b/);
	assert.equal(self.ov.xdns.root.find('vt-ov-name')[0].textContent, self.tileNames.xdns);
}));

test('an answer it cannot read leaves the tile its name, icon and page: it says so under them', () => withDom(() => {
	const self = page({ dns: ans(DNS()) });
	const head = () => self.tiles.xdns.find('vt-tile-title')[0];
	const name = self.tileNames.xdns;
	self.ov = {};
	self.tiles.xdns.appendChild(self.buildOverlay('xdns'));
	const ov = self.ov.xdns.root;
	for (const bad of [ { v: 2, title: 'DNS' }, { v: 1, title: '' }, {} ]) {
		self.noteTiles(self.m, { dns: ans(bad, { at: self.st.ext.dns.at + 10e3 }) }, self.st.ext.dns.at + 10e3);
		self.paintTiles();
		assert.equal(self.tiles.xdns.find('vt-ext')[0].textContent, 'Sent a report that could not be read');
		assert.equal(head().children[1].textContent, 'DNS', JSON.stringify(bad));
		assert.equal(self.tileNames.xdns, name);
		assert.equal(self.ov.xdns.root, ov, 'no new controls for a name that did not change');
	}
}));

test('provenance: a provider tile carries its provider\'s id from the session\'s ACL, whatever it answers; no tile of the dashboard\'s own has one', () => withDom(() => {
	/* a provider that names itself after a tile of the dashboard's own, with its icon, and claims another id */
	const self = page({ sys: ans({ v: 1, title: 'System', icon: 'cpu', id: 'hero', provider: 'luci.vantage', items: [ { label: 'CPU', value: 3, unit: '%' } ] }) });
	assert.deepEqual(self.m.extra, [ 'xsys' ], 'its layout id is x and the object\'s id');
	const tile = self.tiles.xsys, src = tile.find('vt-ext-src');
	assert.equal(src.length, 1);
	assert.deepEqual([ src[0].textContent, src[0].getAttribute('class'), src[0].getAttribute('title') ], [ 'sys', 'vt-src vt-ext-src', 'From another package: sys' ]);
	assert.equal(src[0].parent, tile.find('vt-tile-title')[0], 'in the head, after its name');
	assert.deepEqual(tile.find('vt-tile-title')[0].children.map(n => n.getAttribute('class')), [ 'vt-ico', 'vt-ext-name', 'vt-src vt-ext-src' ]);
	assert.deepEqual([ self.tileNames.xsys, tile.getAttribute('aria-label') ], [ 'System (sys)', 'System (sys)' ], 'Customize, the hidden list and the screen reader');
	/* the id is the object's: another provider with the same answer has its own */
	const other = page({ dns: ans({ v: 1, title: 'System', id: 'sys' }) });
	assert.deepEqual([ other.tiles.xdns.find('vt-ext-src')[0].textContent, other.tileNames.xdns ], [ 'dns', 'System (dns)' ]);
	/* before an answer, after one it cannot read and when it does not answer: the tag all the same */
	for (const a of [ { data: null, at: 0, failed: false }, ans({ v: 2 }), { data: null, at: 0, failed: true } ])
		assert.equal(page({ dns: a }).tiles.xdns.find('vt-ext-src')[0].textContent, 'dns', JSON.stringify(a));
	/* the dashboard's own tiles make none: the tag is made in one place */
	assert.equal((VIEW_SRC.match(/vt-ext-src/g) || []).length, 1);
	const head = VIEW_SRC.slice(VIEW_SRC.indexOf('function tileHead('), VIEW_SRC.indexOf('\n}\n', VIEW_SRC.indexOf('function tileHead(')));
	assert.doesNotMatch(head, /vt-src/);
}));

test('a model built again between polls (names changed: rerender) keeps the provider tiles, and takes no sample', () => withDom(() => {
	const self = page({ dns: ans(DNS()) });
	const laid = [];
	Object.assign(self, { lastRaw: { provided: { dns: ans(DNS()) } }, board: {}, aliases: {}, quiet: null,
		markWired() {}, markOffline() {}, notePorts() {}, stickyGen() {}, talkers() { return []; }, cpuShown() { return null; },
		paint() { laid.push((this.m.extra || []).join(' ')); } });
	self.st.hist = { cpu: [], mem: [], net: {} };
	const hist = JSON.stringify(self.st.ext.dns);
	self.rerender();
	assert.deepEqual(laid, [ 'xdns' ], 'the layout still has its tile');
	assert.equal(JSON.stringify(self.st.ext.dns), hist, 'the same answer again: no new sample, no new rate');
}));

test('a provider\'s words are looked up in LuCI\'s catalogues (title, note, labels); a text value is shown as it came', () => withDom(() => {
	const saved = global._;
	const de = { 'Mobile backup': 'Mobiles Backup', 'Standby: the main line is up': 'Bereitschaft: die Hauptleitung läuft', 'Operator': 'Betreiber', 'Home': 'Startseite' };
	global._ = s => Object.prototype.hasOwnProperty.call(de, s) ? de[s] : s;
	try {
		const self = page({ modem: ans({ v: 1, title: 'Mobile backup', note: 'Standby: the main line is up', items: [ { label: 'Operator', text: 'Home' } ] }) });
		const tile = self.tiles.xmodem;
		assert.equal(tile.find('vt-ext-name')[0].textContent, 'Mobiles Backup');
		assert.equal(tile.find('vt-ext-note')[0].textContent, 'Bereitschaft: die Hauptleitung läuft');
		assert.deepEqual([ tile.find('vt-label')[0].textContent, tile.find('vt-ext-val')[0].textContent ], [ 'Betreiber', 'Home' ], 'a value, even one that is a word LuCI translates');
	} finally { global._ = saved; }
}));

test('a page without providers builds, names and paints no tile beyond the dashboard\'s own', () => withDom(() => {
	const self = page({});
	assert.deepEqual([ self.m.extra, Object.keys(self.tiles), Object.keys(self.tileNames) ], [ [], [], [] ]);
	assert.match(dashboardSources(), /this\.tileList = layout\.TILES\.concat\(this\.buildProvided\(\)\);/);
}));

/* ----------------------------------------------- the example provider */

const PLUGIN = path.join(ROOT, 'dev/replay/tiles/root/usr/share/rpcd/ucode/vantage.tile.dns');
const ACL = path.join(ROOT, 'dev/replay/tiles/root/usr/share/rpcd/acl.d/vantage-tile-dns.json');

function findUcode() {
	for (const c of [ process.env.UCODE ].concat((process.env.PATH || '').split(path.delimiter).map(d => d && path.join(d, 'ucode')))) {
		if (!c) continue;
		try { fs.accessSync(c, fs.constants.X_OK); return c; } catch (e) {}
	}
	return null;
}
const UCODE = findUcode();
const NO_UCODE = UCODE ? false : 'no ucode binary (set UCODE=/path/to/ucode)';

const METRICS = [
	null,
	{ dns_local_answered: 850, dns_queries_forwarded: 150, dns_unanswered: 2, dns_auth_answered: 0, dns_stale_answered: 0 },
	{ dns_local_answered: 0, dns_queries_forwarded: 0 },
	{ dns_local_answered: 3, dns_queries_forwarded: 0, dns_auth_answered: 4, dns_stale_answered: 5, dns_unanswered: 0, dhcp_ack: 9 },
	{ dns_local_answered: 1, dns_queries_forwarded: 2 },
	tiles.metrics(Date.now() / 1000)
];

function runExample(cases) {
	const dir = mkTmp('vantage-tile-');
	const file = path.join(dir, 'cases.json');
	try {
		fs.writeFileSync(file, JSON.stringify(cases));
		const args = [ '-L', path.join(__dirname, 'ucode/tile-stubs') ];
		const lib = path.join(path.dirname(UCODE), '../lib/ucode');
		if (fs.existsSync(lib)) args.push('-L', lib);
		args.push('-D', 'PLUGIN=' + PLUGIN, '-D', 'CASES=' + file, path.join(__dirname, 'ucode/tile-harness.uc'));
		return spawnSync(UCODE, args, { encoding: 'utf8' });
	} finally {
		if (fs.existsSync(file)) fs.unlinkSync(file);
		fs.rmdirSync(dir);
	}
}

test('example provider: one object, one method without arguments; the same answers as the replay\'s stand-in, each of the contract', { skip: NO_UCODE }, () => {
	const r = runExample(METRICS);
	assert.equal(r.status, 0, r.stderr);
	const out = JSON.parse(r.stdout);
	assert.deepEqual([ out.objects, out.methods, out.args ], [ [ 'vantage.tile.dns' ], [ 'status' ], null ]);
	out.replies.forEach((reply, i) => {
		assert.deepEqual(reply, tiles.dnsStatus(METRICS[i]), 'case ' + i);
		assert.ok(model.tile(reply), 'case ' + i + ' reads');
	});
});

test('example provider: compiles as rpcd loads it, imports only ubus, and asks ubus for dnsmasq\'s metrics only', { skip: NO_UCODE }, () => {
	const r = spawnSync(UCODE, [ '-L', path.join(__dirname, 'ucode/tile-stubs'), '-c', '-o', '/dev/null', PLUGIN ], { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	const src = fs.readFileSync(PLUGIN, 'utf8');
	assert.deepEqual([ ...src.matchAll(/^.*\bimport\b.*$/gm) ].map(m => m[0]), [ 'import { connect } from \'ubus\';' ]);
	assert.deepEqual([ ...src.matchAll(/\.call\(([^)]*)\)/g) ].map(m => m[1]), [ "'dnsmasq', 'metrics'" ]);
	assert.doesNotMatch(src, /\b(system|popen|exec|writefile|unlink|require|loadfile)\b/);
});

test('example provider: its ACL group grants its one call to read, and nothing else', () => {
	const acl = JSON.parse(fs.readFileSync(ACL, 'utf8'));
	assert.deepEqual(Object.keys(acl), [ 'vantage-tile-dns' ]);
	assert.deepEqual(Object.keys(acl['vantage-tile-dns']).sort(), [ 'description', 'read' ]);
	assert.deepEqual(acl['vantage-tile-dns'].read, { ubus: { 'vantage.tile.dns': [ 'status' ] } });
	/* what the replay's session holds with --tiles: this group, and the modem stand-in's in the same form */
	assert.deepEqual(Object.keys(tiles.acl()).sort(), [ 'vantage-tile-dns', 'vantage-tile-modem' ]);
	assert.deepEqual(tiles.acl()['vantage-tile-modem'].read, { ubus: { 'vantage.tile.modem': [ 'status' ] } });
	/* the stand-ins answer the contract, and nothing but status */
	assert.deepEqual(Object.keys(tiles.acl(true)).sort(), FOUR.map(id => 'vantage-tile-' + id));
	for (const id of FOUR) assert.ok(model.tile(tiles.transform('vantage.tile.' + id, 'status', null, true).result[1]), id);
	assert.equal(tiles.transform('vantage.tile.ups', 'status').error.code, -32000, 'only with --tiles=four');
	assert.ok(model.tile(tiles.transform('vantage.tile.dns', 'status').result[1]));
	assert.ok(model.tile(tiles.transform('vantage.tile.modem', 'status').result[1]));
	/* the modem's cells show the list (#188): three rows of five */
	assert.deepEqual(model.tile(tiles.modemStatus(Date.now() / 1000)).items.filter(x => x.rows).map(x => [ x.label, x.rows.length, x.rows[0].length, x.more ]), [ [ 'Neighbour cells', 3, 3, 2 ] ]);
	assert.deepEqual(tiles.transform('vantage.tile.dns', 'set').result, [ 3 ]);
	assert.equal(tiles.transform('vantage.tile.x', 'status').error.code, -32000);
});

test('docs/TILES.md shows the example provider\'s two files as they are', () => {
	const doc = fs.readFileSync(path.join(ROOT, 'docs/TILES.md'), 'utf8');
	assert.ok(doc.includes('```json\n' + fs.readFileSync(ACL, 'utf8') + '```\n'), 'its ACL file');
	assert.ok(doc.includes('```js\n' + fs.readFileSync(PLUGIN, 'utf8') + '```\n'), 'its plugin');
});

test('uplink providers (#312): a share names its address family unless both are known and equal', () => withDom(() => {
	const show = ann => {
		const slot = { el: new FNode('div'), dot: new FNode('span'), text: new FNode('span') };
		const prov = { id: 'lpool', title: 'Linkpool', byIface: { wan: Object.assign({ interface: 'wan', role: null, share4: null, share6: null, health: null, note: null }, ann) } };
		view.paintUplinkProv.call(view, slot, { iface: 'wan' }, prov);
		const sec = view.uplinkProviderSection.call(view, { iface: 'wan' }, prov);
		return [ slot.text.textContent, slot.el.getAttribute('title'), sec.find('vt-kv')[0].all().find(n => n.tagName === 'DD').textContent ];
	};
	const by = ', reported by Linkpool (lpool)';
	assert.deepEqual(show({ share4: 70 }), [ '70% IPv4', '70% of new IPv4 connections' + by, '70% of new IPv4 connections' ]);
	assert.deepEqual(show({ share6: 70 }), [ '70% IPv6', '70% of new IPv6 connections' + by, '70% of new IPv6 connections' ]);
	assert.deepEqual(show({ share4: 70, share6: 70 }), [ '70%', '70% of new connections' + by, '70% of new connections' ]);
	assert.deepEqual(show({ share4: 70, share6: 0 }), [ '70% IPv4', '70% of new IPv4 connections · 0% of new IPv6 connections' + by, '70% of new IPv4 connections0% of new IPv6 connections' ]);
	assert.deepEqual(show({ share4: 0 })[0], '0% IPv4', 'a measured zero is a share');
}));

test('uplink providers (#312): active pick, unavailable fallback, immediate invalid clear, 3-interval/30s expiry and pendingView guard', async () => {
	const uplinks = require('../dev/replay/uplinks');
	assert.ok(model.uplinkProvider(uplinks.lpoolStatus()));
	assert.ok(model.uplinkProvider(uplinks.mwanStatus()));

	await tilePolls(async c => {
		c.acl = dump({ 'vantage.uplink.lpool': [ 'status' ], 'vantage.uplink.mwan': [ 'status' ] });
		c.answer['up:lpool'] = () => Promise.resolve(uplinks.lpoolStatus());
		c.answer['up:mwan'] = () => Promise.resolve(uplinks.mwanStatus());

		/* Default (no saved choice): polls only the first permitted provider by ID (lpool) */
		await c.poll(0);
		assert.equal(c.asked('up:lpool'), 1);
		assert.equal(c.asked('up:mwan'), 0);
		assert.equal(c.self.uplinkAnswer(c.t).id, 'lpool');
		assert.equal(c.self.uplinkAnswer(c.t).byIface.wan.share4, 70);

		/* Missing / failed answer keeps the last good one for 3 * max(10s, 5s) = 30s, then expires */
		c.answer['up:lpool'] = () => Promise.reject(new Error('XHR request timed out'));
		await c.poll(15000);
		assert.equal(c.asked('up:lpool'), 2);
		assert.equal(c.self.uplinkAnswer(c.t).id, 'lpool', 'still valid at 15 s');
		assert.equal(c.self.uplinkAnswer(c.t + 15000).id, 'lpool', 'still valid at 30 s boundary');
		assert.equal(c.self.uplinkAnswer(c.t + 15001), null, 'expired past 30 s');

		/* Low-power mode extends minimum refresh interval to 30 s -> 90 s expiry */
		const savedDoc = global.document;
		global.document = { documentElement: { getAttribute: k => k === 'data-vt-power' ? 'low' : null } };
		try {
			assert.equal(c.self.uplinkAnswer(c.t + 74000).id, 'lpool', 'valid at 89 s under Low-power 30 s slow poll');
			assert.equal(c.self.uplinkAnswer(c.t + 75001), null, 'expired past 90 s under Low-power');
		} finally { global.document = savedDoc; }

		/* Invalid answer clears annotation immediately */
		c.answer['up:lpool'] = () => Promise.resolve(uplinks.lpoolStatus());
		await c.poll(60000);
		assert.equal(c.self.uplinkAnswer(c.t).id, 'lpool');
		c.answer['up:lpool'] = () => Promise.resolve({ v: 1, title: 'Linkpool', uplinks: [ { interface: 'wan' }, { interface: 'wan' } ] });
		await c.poll(60000);
		assert.equal(c.self.uplinkAnswer(c.t), null, 'duplicate interface invalidates whole answer immediately');

		/* Saved unavailable ID does not switch to another provider */
		c.fresh();
		c.self.uplinkPick = 'oldlb';
		await c.poll(60000);
		assert.equal(c.self.uplinkId, null);
		assert.equal(c.self.uplinkAnswer(c.t), null);
		assert.deepEqual(c.self.uplinkRows(), [
			{ id: 'lpool', text: 'lpool' },
			{ id: 'mwan', text: 'mwan' },
			{ id: 'oldlb', text: 'oldlb (not available)' }
		]);

		/* None ('-') polls nobody */
		c.fresh();
		c.self.uplinkPick = '-';
		const beforeCount = c.calls.length;
		await c.poll(60000);
		assert.equal(c.calls.filter(x => String(x[0]).startsWith('up:')).length,
			c.calls.slice(0, beforeCount).filter(x => String(x[0]).startsWith('up:')).length);
		assert.equal(c.self.uplinkAnswer(c.t), null);
	});

	/* pendingView cross-tab guard for option uplink (#315) */
	const store = Object.create(null), savedWin = global.window, savedDoc = global.document;
	global.window = { localStorage: {
		getItem: k => Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null,
		setItem: (k, v) => { store[k] = String(v); },
		removeItem: k => { delete store[k]; }
	} };
	global.document = { documentElement: { getAttribute: k => k === 'data-vt-look-save' ? 'yes' : k === 'data-vt-look-uplink' ? 'oldlb' : '' } };
	try {
		const self = Object.create(view);
		self.layouts = {};
		self.chartStyle = 'overlay';
		self.pathForm = 'full';
		self.uplinkPick = 'oldlb';
		/* Changing chart alone never overwrites option uplink */
		self.viewChanged('chart');
		store['vantage.chart.v1'] = 'mirror';
		self.chartStyle = 'mirror';
		assert.deepEqual(self.pendingView(), { chart: 'mirror' });
		/* Changing uplink includes it only while localStorage still matches this tab */
		store['vantage.uplink_provider.v1'] = 'mwan';
		self.uplinkPick = 'mwan';
		self.viewChanged('uplink');
		assert.deepEqual(self.pendingView(), { chart: 'mirror', uplink: 'mwan' });
		store['vantage.uplink_provider.v1'] = '-';
		assert.deepEqual(self.pendingView(), { chart: 'mirror' }, 'another tab changed uplink: guarded');
	} finally {
		global.window = savedWin;
		global.document = savedDoc;
	}
});
