'use strict';
/* The Wi-Fi walk test (vantage/walk.js, #306): what is taken as a reading
   and what is shown as a gap, the rooms' numbers, the export, and the walk
   kept for a reload. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./luci-stub');
const { FNode, withFakeDom } = require('./dom-stub');

const walk = load('vantage.walk'), model = load('vantage.model');
const MAC = '00:00:5e:00:53:21', T0 = 1.8e12, SID = 'abcd1234';
const A = '0123456789abcdef', B = 'fedcba9876543210';
const local = (at, signal, band, more) => Object.assign({ at, began: T0 - 60000, signal, src: { ap: '', name: '', band: band || '5g', channel: 36, ssid: 'Home' } }, more);
const ap = (id, at, signal, began, band) => ({ at, began, signal, src: { ap: id, name: id === A ? 'ap-hall' : 'ap-den', band: band || '5g', channel: 44, ssid: 'Home' } });
const poll = (w, s, o) => walk.note(w, Object.assign({ now: T0 + s * 1000, local: [], aps: [] }, o));
const fresh = () => walk.create(MAC, SID, T0);

test('walk: a router client is read every poll, and a report of an access point once', () => {
	const w = fresh();
	for (const s of [ 1, 6, 11 ]) assert.equal(poll(w, s, { local: [ local(T0 + s * 1000, -50 - s) ] }), true);
	/* the same report, its time off by the second its age is cut to */
	const at = T0 + 16000;
	assert.equal(poll(w, 17, { aps: [ ap(A, at, -60, T0 + 13000) ] }), true);
	assert.equal(poll(w, 22, { aps: [ ap(A, at + 900, -60, T0 + 13000) ] }), false);
	assert.equal(poll(w, 27, { aps: [ ap(A, at + 10000, -61, T0 + 13000) ] }), true);
	assert.deepEqual(w.samples.map(s => s[0]), [ 1000, 6000, 11000, 16000, 26000 ]);
	assert.deepEqual([ w.gaps, w.open ], [ [], null ], 'a report that is still fresh is no gap');
	/* it ages: a gap from the last reading on */
	poll(w, 62, { aps: [ ap(A, at + 10000, -61, T0 + 13000) ] });
	assert.deepEqual(w.open, [ 26000, 'missing' ]);
	assert.equal(poll(w, 67, { aps: [ ap(A, T0 + 66000, -61, T0 + 13000) ] }), true);
	assert.deepEqual([ w.gaps, w.open ], [ [ [ 26000, 66000, 'missing' ] ], null ]);
});

test('walk: A still lists a client that moved to B: one change, no way back', () => {
	const w = fresh(), began = { a: T0 - 60000, b: T0 + 12000 };
	poll(w, 5, { aps: [ ap(A, T0 + 4000, -70, began.a) ] });
	/* A's stale entry is the stronger one; B's association is the later */
	poll(w, 16, { aps: [ ap(A, T0 + 14000, -50, began.a), ap(B, T0 + 15000, -62, began.b) ] });
	poll(w, 27, { aps: [ ap(A, T0 + 25000, -50, began.a), ap(B, T0 + 24500, -61, began.b) ] });
	assert.deepEqual(walk.summary(w).moves, [ { t: 15000, from: 'ap-hall', to: 'ap-den', gap: false } ]);
	/* a late report of A, read before B's last: not taken */
	assert.equal(poll(w, 28, { aps: [ ap(A, T0 + 20000, -50, began.a) ] }), false);
	assert.equal(w.samples.length, 3);
});

test('walk: an older association left on another list is no move once the client\'s own list is gone', () => {
	const old = T0 - 60000, now = T0 + 1000;
	const stale = { router: s => ({ local: [ local(T0 + s * 1000, -82, '5g', { began: old }) ] }), B: s => ({ aps: [ ap(B, T0 + s * 1000, -80, old) ] }) };
	for (const k of Object.keys(stale)) for (const missing of [ true, false ]) {
		const w = fresh(), on = stale[k](5);
		poll(w, 6, { local: on.local || [], aps: [ ap(A, T0 + 5000, -50, now) ].concat(on.aps || []) });
		assert.equal(poll(w, 70, Object.assign({ missing }, stale[k](70))), false);
		assert.deepEqual([ w.samples.length, walk.summary(w).moves, w.open ], [ 1, [], [ 5000, missing ? 'missing' : 'gone' ] ], k);
		/* A's report is back: read again, still no move */
		assert.equal(poll(w, 76, { aps: [ ap(A, T0 + 75000, -52, now) ] }), true);
		assert.deepEqual(walk.summary(w).moves, []);
	}
	/* it did move: A listed it a little longer, so its last reading there
	   is later than the new association. Taken, also with A's report gone */
	for (const o of [ { local: [ local(T0 + 20000, -60, '5g', { began: T0 + 12000 }) ] }, { aps: [ ap(B, T0 + 20000, -60, T0 + 12000) ] } ]) {
		const w = fresh();
		poll(w, 15, { aps: [ ap(A, T0 + 14000, -70, now) ] });
		assert.equal(poll(w, 20, Object.assign({ missing: true }, o)), true);
		assert.equal(walk.summary(w).moves.length, 1);
	}
});

test('walk: losing the current AP is no evidence for a move to an undated association', () => {
	const w = fresh();
	poll(w, 5, { aps: [ ap(A, T0 + 5000, -55, T0 - 70000) ] });
	poll(w, 15, { aps: [ ap(B, T0 + 15000, -60, T0 + 9000) ] });
	assert.equal(poll(w, 25, { missing: true, aps: [ ap(A, T0 + 25000, -41, null) ] }), false);
	assert.deepEqual(w.open, [ 15000, 'missing' ]);
	assert.equal(poll(w, 35, { aps: [ ap(B, T0 + 35000, -59, T0 + 9000) ] }), true);
	assert.equal(walk.summary(w).moves.length, 1);
});

test('walk: lists that cannot be told apart give no reading', () => {
	const w = fresh();
	poll(w, 5, { local: [ local(T0 + 5000, -50) ] });
	poll(w, 10, { aps: [ ap(A, T0 + 9000, -50, null), ap(B, T0 + 9000, -60, T0 + 8000) ] });
	assert.deepEqual([ w.samples.length, w.open ], [ 1, [ 5000, 'overlap' ] ]);
	assert.equal(walk.pick([ ap(A, T0, -50, T0 - 9000), ap(B, T0, -60, T0 - 8000) ]), null);
	/* the links of one Wi-Fi 7 association on this router: the stronger one */
	assert.equal(walk.pick([ local(T0, -60, '5g'), local(T0, -48, '6g') ]).src.band, '6g');
	assert.equal(walk.pick([ local(T0, -60, '5g', { began: null }), local(T0, -48, '6g', { began: null }) ]).src.band, '6g');
	assert.equal(walk.pick([]), null);
});

test('walk: not listed, not read and not answered are told apart', () => {
	const why = o => { const w = fresh(); poll(w, 1, { local: [ local(T0 + 1000, -50) ] }); poll(w, 6, o); return w.open[1]; };
	assert.equal(why({}), 'gone');
	assert.equal(why({ missing: true }), 'missing');
	assert.equal(why({ local: [ local(T0 + 6000, null) ] }), 'missing', 'listed without a signal');
	/* the router's own list failed: an access point's old entry is no reading */
	assert.equal(why({ missing: true, localMissing: true, aps: [ ap(A, T0 + 5000, -50, T0 - 9000) ] }), 'missing');
	/* polls that did not run leave a gap too */
	const w = fresh();
	poll(w, 1, { local: [ local(T0 + 1000, -50) ] });
	poll(w, 40, { local: [ local(T0 + 40000, -50) ] });
	assert.deepEqual(w.gaps, [ [ 1000, 40000, 'missing' ] ]);
});

test('walk: resumed, it waits for a reading made since, and shows the interruption', () => {
	const w = fresh();
	poll(w, 1, { aps: [ ap(A, T0 + 1000, -50, T0 - 9000) ] });
	walk.mark(w, 'Kitchen', T0 + 2000);
	walk.stop(w, T0 + 3000);
	assert.equal(poll(w, 5, { local: [ local(T0 + 5000, -50) ] }), false, 'paused: nothing is read');
	assert.equal(walk.mark(w, 'Office', T0 + 5000), false);
	walk.resume(w, T0 + 60000);
	assert.equal(poll(w, 61, { aps: [ ap(A, T0 + 55000, -50, T0 - 9000) ] }), false, 'a report from before');
	assert.equal(poll(w, 71, { aps: [ ap(A, T0 + 70000, -55, T0 - 9000) ] }), true);
	assert.deepEqual(w.gaps, [ [ 1000, 70000, 'paused' ] ]);
	assert.equal(walk.runs(w).length, 2, 'no line across it');
});

test('walk: a room has the readings made since it was marked, by band', () => {
	const w = fresh();
	const read = (s, dbm, band) => poll(w, s, { local: [ local(T0 + s * 1000, dbm, band) ] });
	read(1, -40);
	walk.mark(w, 'Kitchen', T0 + 2000);
	read(6, -50); read(11, -60); read(16, -54); read(21, -44, '2g');
	walk.mark(w, 'Bedroom', T0 + 22000);
	assert.equal(walk.mark(w, 'Bedroom', T0 + 23000), false, 'the same room again');
	read(26, -70, '2g'); read(31, -73, '2g');
	walk.mark(w, 'Kitchen', T0 + 32000);
	read(36, -52);
	const s = walk.summary(w);
	assert.deepEqual(s.rooms, [
		{ name: 'Kitchen', n: 5, aps: [ '' ], moves: 0, no5: false, bands: [ { band: '2g', n: 1, median: -44, weakest: -44 }, { band: '5g', n: 4, median: -53, weakest: -60 } ] },
		{ name: 'Bedroom', n: 2, aps: [ '' ], moves: 0, no5: true, bands: [ { band: '2g', n: 2, median: -71, weakest: -73 } ] } ]);
	/* a reading made before the tap belongs to the room before, whenever its report comes */
	walk.mark(w, 'Office', T0 + 50000);
	poll(w, 51, { aps: [ ap(A, T0 + 45000, -66, T0 + 40000) ] });
	const t = walk.summary(w);
	assert.deepEqual([ t.rooms[0].n, t.rooms[0].moves, t.rooms[2] ], [ 6, 1, { name: 'Office', n: 0, aps: [], moves: 0, no5: false, bands: [] } ]);
});

test('walk: a change of access point across a gap is in no room', () => {
	const w = fresh();
	walk.mark(w, 'Kitchen', T0);
	poll(w, 1, { local: [ local(T0 + 1000, -50) ] });
	poll(w, 6, {});
	poll(w, 12, { aps: [ ap(A, T0 + 11000, -50, T0 + 9000) ] });
	const s = walk.summary(w);
	assert.deepEqual([ s.moves.length, s.moves[0].gap, s.rooms[0].moves ], [ 1, true, 0 ]);
});

test('walk: its lists from the router and from the checked reports', () => {
	const m = { radios: [ { id: 'radio0', channel: 36 } ], ssids: [ { ifname: 'phy0-ap0', vlans: [ 'phy0-ap0-v7' ], radio: 'radio0', band: '5g', ssid: 'Home' } ] };
	const sta = { mac: MAC.toUpperCase(), signal: -51, connected_time: 30 };
	const src = { ap: '', name: '', band: '5g', channel: 36, ssid: 'Home' };
	assert.deepEqual(walk.localCands(MAC, m, { 'phy0-ap0': [ sta, null, {} ], 'phy9-ap0': [ sta ] }, T0), [ { at: T0, began: T0 - 30000, signal: -51, src } ]);
	assert.equal(walk.localCands(MAC, m, { 'phy0-ap0': null, 'phy0-ap0-v7': [ sta ] }, T0).length, 1, 'on a VLAN of it');
	const mld = { ifname: 'ap-mld0', vlans: [], ssid: 'Home', mlo: true };
	const two = { radios: m.radios, ssids: [ Object.assign({ radio: 'radio1', band: '2g' }, mld), Object.assign({ radio: 'radio0', band: '5g' }, mld) ] };
	assert.deepEqual(walk.localCands(MAC, two, { 'ap-mld0': [ sta ] }, T0).map(c => c.src), [ { ap: '', name: '', band: null, channel: null, ssid: 'Home' } ], 'on an MLO network: once, on no one band (#425)');
	const aps = model.collectorAps({ aps: [ { id: A, name: 'ap-hall', addr: '192.0.2.10', state: 'ok', error: null, age: 4, report: { mac: '02:00:5e:10:00:01',
		ssids: [ { ifname: 'phy1-ap0', ssid: 'Home', freq: 5220, channel: 44, band: '5g' } ], stations: [ { mac: MAC, ifname: 'phy1-ap0', signal: -60, connected: 20 } ] } },
		{ id: B, name: 'ap-den', state: 'offline', error: 'timeout', age: 90 } ] });
	assert.deepEqual(walk.apCands(MAC, aps, T0), [ { at: T0 - 4000, began: T0 - 24000, signal: -60, src: { ap: A, name: 'ap-hall', band: '5g', channel: 44, ssid: 'Home' } } ]);
});

test('walk: the export names neither the client nor the Wi-Fi unless asked', () => {
	const w = fresh();
	walk.mark(w, 'Kitchen', T0);
	poll(w, 1, { local: [ local(T0 + 1000, -50) ] });
	poll(w, 6, { aps: [ ap(A, T0 + 5000, -60, T0 + 4000) ] });
	const text = JSON.stringify(walk.exported(w, false, 'My phone'));
	assert.doesNotMatch(text, /00:00:5e|"Home"|My phone|ssid|"mac"|abcd1234|0123456789abcdef/i);
	const out = JSON.parse(text);
	assert.deepEqual(out.samples[1], { t: 5, signal: -60, band: '5g', channel: 44, accessPoint: 'ap-hall', room: 'Kitchen' });
	assert.equal(out.samples[0].accessPoint, 'router');
	const ids = walk.exported(w, true, 'My phone');
	assert.deepEqual([ ids.client, ids.samples[0].ssid ], [ { mac: MAC, name: 'My phone' }, 'Home' ]);
});

test('walk: bounded, and a full one stops', () => {
	const w = fresh();
	let s = 1;
	while (poll(w, s, { local: [ local(T0 + s * 1000, -50) ] }) && s < 1e6) s += 5;
	assert.equal(w.samples.length, walk.MAX_SAMPLES);
	assert.deepEqual([ walk.full(w), w.running ], [ true, false ]);
	walk.resume(w, T0 + s * 1000);
	assert.equal(w.running, false);
	assert.ok(JSON.stringify(w).length < 64 * 1024, 'and small enough to store');
	const r = fresh();
	for (let i = 0; i < 100; i++) walk.mark(r, 'Room ' + i, T0 + i);
	assert.equal(r.rooms.length, walk.MAX_ROOMS);
	assert.deepEqual([ r.running, walk.full(r), r.marks.length ], [ false, true, walk.MAX_ROOMS ]);
	assert.equal(walk.mark(r, 'Kitchen', T0 + 500), false);
	const restored = walk.parse(JSON.stringify(r), SID);
	walk.resume(restored, T0 + 1000);
	assert.equal(restored.running, false, 'a full walk stays available for export only');
	assert.equal(walk.exported(restored, false).rooms.length, walk.MAX_ROOMS);
	assert.equal(walk.mark(fresh(), '  ', T0), false);
});

test('walk: a stored one comes back paused, for the same login only, and only in its own form', () => {
	const w = fresh();
	walk.mark(w, 'Kitchen', T0);
	poll(w, 1, { local: [ local(T0 + 1000, -50) ] });
	const text = JSON.stringify(w), back = walk.parse(text, SID);
	assert.deepEqual([ back.running, back.open, back.samples, back.rooms ], [ false, [ 1000, 'paused' ], w.samples, w.rooms ]);
	assert.equal(walk.parse(text, 'other123'), null, 'another login');
	assert.equal(walk.parse(text, ''), null);
	const bad = edit => { const x = JSON.parse(text); edit(x); return walk.parse(JSON.stringify(x), SID); };
	for (const edit of [ x => { x.v = 2; }, x => { x.mac = '<b>'; }, x => { x.samples[0][2] = 9; }, x => { x.samples[0][1] = 5; }, x => { x.samples.push([ 0, -50, 0 ]); },
		x => { x.marks[0][1] = 3; }, x => { x.rooms = {}; }, x => { x.rooms[0] = 'a\u202eb'; }, x => { x.srcs[0].band = 'evil'; }, x => { x.srcs[0] = null; },
		x => { x.gaps = [ [ 5, 1, 'gone' ] ]; }, x => { x.open = [ 1, 'because' ]; }, x => { x.samples = Array(walk.MAX_SAMPLES + 1).fill([ 1, -50, 0 ]); } ])
		assert.equal(bad(edit), null, String(edit));
	for (const t of [ '', 'null', '[]', '{"v":1}', '{' ]) assert.equal(walk.parse(t, SID), null);
});

/* the view's side: storage, the 2 s lane, hiding the tab */
function page(fn, store) {
	const saved = { L: global.L, document: global.document, window: global.window, now: Date.now };
	const c = { t: T0, box: store || {}, low: false, hidden: false };
	Date.now = () => c.t;
	global.L = { env: { sessionid: 'ffff' + SID } };
	global.document = { get hidden() { return c.hidden; }, documentElement: { getAttribute: k => k === 'data-vt-power' && c.low ? 'low' : null } };
	const no = () => { throw new Error('no storage'); };
	global.window = { localStorage: { getItem: () => null }, sessionStorage: c.box === 'none' ? { getItem: no, setItem: no, removeItem: no } :
		{ getItem: k => k in c.box ? c.box[k] : null, setItem(k, v) { c.box[k] = v; }, removeItem(k) { delete c.box[k]; } } };
	c.self = Object.assign(Object.create(walk.methods), { idle: () => c.idle, paintWalk() {}, ui: { drawer: null }, el: { drawerBody: {}, drawerSay: { textContent: '' } },
		m: { radios: [ { id: 'r', channel: 36 } ], ssids: [ { up: true, ifname: 'wl0', vlans: [], radio: 'r', band: '5g', ssid: 'Home' } ], clients: [], accessPoints: [] } });
	c.assoc = dbm => ({ wl0: [ { mac: MAC, signal: dbm, connected_time: 99 } ] });
	c.poll = (s, raw) => { c.t = T0 + s * 1000; c.self.walkPoll(raw === undefined ? { assoc: c.assoc(-50), started: c.t, collector: null } : raw); };
	try { return fn(c); }
	finally { global.L = saved.L; global.document = saved.document; global.window = saved.window; Date.now = saved.now; }
}

test('walk: kept for a reload, cleared when finished or discarded, and in memory without storage', () => {
	const box = {};
	page(c => { c.self.walkDo('start', MAC); c.poll(1); c.self.walkMark('Kitchen'); }, box);
	page(c => {
		c.t = T0 + 30000;
		const w = c.self.walkNow();
		assert.deepEqual([ w.running, w.samples.length, w.rooms ], [ false, 1, [ 'Kitchen' ] ]);
		c.self.walkDo('resume', MAC);
		c.poll(31);
		assert.deepEqual(w.gaps, [ [ 1000, 31000, 'paused' ] ]);
		c.self.walkDo('finish', MAC);
		assert.deepEqual([ Object.keys(c.box), c.self.walk.samples.length ], [ [], 2 ], 'the results stay on the page');
	}, box);
	page(c => { c.self.walkDo('start', MAC); c.self.walkDo('discard', MAC); assert.deepEqual([ c.box, c.self.walk ], [ {}, null ]); });
	page(c => { global.L.env.sessionid = 'another-login'; assert.equal(c.self.walkNow(), null); assert.deepEqual(c.box, {}); }, { [walk.KEY]: JSON.stringify(fresh()) });
	page(c => { c.self.walkDo('start', MAC); c.poll(1); c.poll(6); assert.equal(c.self.walk.samples.length, 2); }, 'none');
});

test('walk: the export\'s opt-in to names and addresses never carries over to a new walk', () => page(c => {
	c.self.walkDo('start', MAC);
	c.self.walkIds = true;
	c.self.walkDo('finish', MAC);
	assert.equal(c.self.walkIds, true, 'kept for the finished walk\'s export');
	c.self.walkDo('start', MAC);
	assert.equal(c.self.walkIds, false, 'a new walk');
	c.self.walkIds = true;
	c.self.walkDo('discard', MAC);
	assert.equal(c.self.walkIds, false, 'a discarded one');
}));

test('walk: a hidden tab is a gap that ends with a reading made since; so is a router that does not answer', () => page(c => {
	c.self.walkDo('start', MAC);
	c.poll(1);
	c.t = T0 + 2000; c.self.walkHidden(true);
	c.t = T0 + 50000; c.self.walkHidden(false);
	const w = c.self.walk;
	c.self.walkPoll({ assoc: c.assoc(-50), started: T0 + 49000, collector: null });
	assert.equal(w.samples.length, 1, 'asked before the tab was shown');
	c.poll(51);
	assert.deepEqual(w.gaps, [ [ 1000, 51000, 'hidden' ] ]);
	c.poll(56, null);
	assert.equal(w.open, null);
	c.poll(71, null);
	assert.deepEqual(w.open, [ 51000, 'missing' ]);
}));

test('walk: an incomplete or full legacy station list cannot confirm a departure', () => {
	for (const report of [ { incomplete: true, stations: [] }, { stations: Array(256).fill({}) } ]) page(c => {
		c.self.walkDo('start', MAC);
		c.poll(1);
		c.poll(6, { started: T0 + 6000, assoc: {}, collectorAt: T0 + 6000, collectorAsked: T0 + 6000,
			collector: { aps: [ { id: A, state: 'ok', age: 1, report } ] } });
		assert.deepEqual(c.self.walk.open, [ 1000, 'missing' ]);
	});
});

test('walk: every 2 s only where asked, for a client on this router, and not on a Low-power router', () => page(c => {
	c.self.walkDo('start', MAC);
	const w = c.self.walk;
	c.poll(1);
	assert.deepEqual(c.self.walkWants(), []);
	w.fast = true;
	assert.deepEqual(c.self.walkWants(), [ 'wl0' ]);
	c.low = true; assert.deepEqual(c.self.walkWants(), []); c.low = false;
	c.hidden = true; assert.deepEqual(c.self.walkWants(), []); c.hidden = false;
	c.self.walkFast([ 'wl0' ], [ c.assoc(-51).wl0 ], T0 + 3000);
	c.self.walkFast([ 'wl0' ], [ [] ], T0 + 5000);
	assert.deepEqual([ w.samples.length, w.open ], [ 2, null ], 'not listed: the full poll\'s to say');
	walk.take(w, ap(A, T0 + 9000, -60, T0), 1e6);
	assert.deepEqual(c.self.walkWants(), []);
	c.self.walkPause();
	assert.deepEqual([ w.running, c.self.walkWants() ], [ false, [] ]);
}));

test('walk: a reply to a call made before the tab was hidden does not end the gap, nor one that comes while hidden', () => page(c => {
	c.self.walkDo('start', MAC);
	const w = c.self.walk;
	w.fast = true;
	c.poll(1);
	c.t = T0 + 4000; c.self.walkHidden(true);
	/* asked at 3 s, back at 5 s */
	c.t = T0 + 5000; c.self.walkFast([ 'wl0' ], [ c.assoc(-52).wl0 ], T0 + 3000);
	c.self.walkPoll({ assoc: c.assoc(-52), started: T0 + 3000, collector: null });
	assert.deepEqual([ w.samples.length, w.open ], [ 1, [ 1000, 'hidden' ] ]);
	c.t = T0 + 9000; c.self.walkHidden(false);
	c.self.walkFast([ 'wl0' ], [ c.assoc(-52).wl0 ], T0 + 3000);
	c.self.walkPoll({ assoc: c.assoc(-52), started: T0 + 8000, collector: null });
	assert.deepEqual([ w.samples.length, w.open ], [ 1, [ 1000, 'hidden' ] ], 'open until a reading asked since it was shown');
	c.poll(10);
	assert.deepEqual([ w.gaps, w.open ], [ [ [ 1000, 10000, 'hidden' ] ], null ]);
}));

test('walk: the last room mark there is room for stops the walk, as the last sample does', () => {
	const w = fresh();
	for (let i = 0; i < walk.MAX_MARKS; i++) assert.equal(walk.mark(w, 'Room ' + (i % 2), T0 + i * 1000), true);
	assert.deepEqual([ walk.full(w), w.running, w.open && w.open[1] ], [ true, false, 'paused' ]);
	assert.equal(poll(w, 300, { local: [ local(T0 + 300000, -50) ] }), false);
	walk.resume(w, T0 + 301000);
	assert.equal(w.running, false);
});

test('walk: keep an unchanged timeline through polls and redraw new gaps and readings', () => withFakeDom(() => {
	const w = fresh(), el = { rooms: [], line: new FNode('div'), sum: new FNode('div') };
	const view = Object.assign(Object.create(walk.methods), { el: { walk: el } });
	const paint = () => { view.walkLive(w); return el.line.find('vt-walk-plot')[0]; };
	poll(w, 1, { local: [ local(T0 + 1000, -50) ] });
	const first = paint();
	assert.ok(first);
	walk.stop(w, T0 + 3000);
	const paused = paint();
	assert.notEqual(paused, first);
	assert.equal(el.line.find('vt-walk-gap').length, 1);
	assert.equal(paint() === paused, true, 'unchanged paused graph');
	walk.resume(w, T0 + 10000);
	poll(w, 13, { local: [ local(T0 + 13000, -60) ] });
	assert.notEqual(paint(), paused);
	assert.equal(el.line.find('vt-walk-run').length, 2);
	assert.equal(el.line.find('vt-walk-gap').length, 1);
}));

test('walk: the room buttons keep their places when one is tapped', () => page(c => {
	const E = global.E;
	global.E = (tag, attrs, kids) => ({ tag, attrs, kids, setAttribute() {} });
	try {
		c.self.walk = walk.create(MAC, SID, T0);
		const names = () => { c.self.el.walk = {}; c.self.walkRooms(c.self.walk); return c.self.el.walk.rooms.map(r => r.name); };
		const first = names();
		c.self.walkMark('Kitchen');
		assert.deepEqual(names(), first);
		c.self.walkMark('Attic');
		assert.deepEqual(names(), first.concat('Attic'));
	} finally { global.E = E; }
}));

for (const idle of [ false, true ]) test('walk: on a stable Low-power dashboard ' + (idle ? 'left idle' : 'in use') + ' a reading every 10 s is no gap', () => page(c => {
	c.low = true;
	c.self.walkDo('start', MAC);
	const w = c.self.walk;
	for (const s of [ 1, 11, 21, 31 ]) c.poll(s);
	assert.deepEqual([ w.samples.length, w.gaps, w.open ], [ 4, [], null ]);
	c.idle = idle;
	const ok = idle ? 71 : 61;
	c.poll(ok, null);
	assert.equal(w.open, null, idle ? 'an idle poll a tick late' : 'three polls');
	c.poll(ok + 1, null);
	assert.deepEqual(w.open, [ 31000, 'missing' ], idle ? 'more than an idle poll and two ticks' : 'more than three polls');
}));

test('walk: a Low-power page touched again after idle keeps the idle allowance for the reading it missed', () => page(c => {
	c.low = true;
	c.self.walkDo('start', MAC);
	const w = c.self.walk;
	c.poll(1);
	c.t = T0 + 20000;
	c.self.idleEnd = c.t;
	c.poll(38);
	assert.deepEqual([ w.samples.length, w.gaps, w.open ], [ 2, [], null ]);
}));

test('walk: back on this router just after a report, the router\'s reading is taken', () => {
	const w = fresh();
	poll(w, 11, { aps: [ ap(A, T0 + 10500, -60, T0) ] });
	assert.equal(poll(w, 12, { local: [ local(T0 + 11800, -50, '5g', { began: T0 + 11000 }) ] }), true, 'no repeat of another list');
	assert.deepEqual([ w.gaps, w.open ], [ [], null ]);
	assert.equal(walk.summary(w).moves.length, 1);
});

test('walk: a failed poll is a gap for a client on an access point only after a report would be late', () => page(c => {
	c.self.walkDo('start', MAC);
	const w = c.self.walk;
	walk.take(w, ap(A, T0 + 1000, -60, T0), 1e6);
	c.poll(17, null);
	assert.equal(w.open, null, '16 s: a report is due every 10 s, late after 35 s');
	c.poll(40, null);
	assert.deepEqual(w.open, [ 1000, 'missing' ]);
}));

test('walk: every band is drawn in a colour app.css has', () => {
	const css = require('fs').readFileSync(require('path').join(__dirname, '../luci-app-vantage/htdocs/luci-static/resources/vantage/app.css'), 'utf8');
	const src = require('fs').readFileSync(require('path').join(__dirname, '../luci-app-vantage/htdocs/luci-static/resources/vantage/walk.js'), 'utf8');
	const lined = JSON.parse(/var LINED = (\[[^\]]*\]);/.exec(src)[1].replace(/'/g, '"'));
	for (const b of lined.concat('x')) assert.match(css, new RegExp('\\.vt-spark-' + b + ' \\{ --vt-sc:'), b);
});
