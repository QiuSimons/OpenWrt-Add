'use strict';
/* Health checks, experience score, top talkers, presence, radio insights. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./luci-stub');

const insight = load('vantage.insight');

function baseModel() {
	return {
		device: { load: [ 65536 ], memory: { usedPct: 40, available: 600, total: 1000 }, storage: [ { key: 'root', usedPct: 2, free: 1000 } ] },
		uplink: { dev: 'eth0', carrier: true, speed: { mbps: 2500, duplex: 'full' }, gateway: '192.0.2.1' },
		radios: [ { id: 'radio0', bandLabel: '2.4 GHz', up: true, disabled: false }, { id: 'radio1', bandLabel: '6 GHz', up: true, disabled: false } ],
		ssids: [ { up: true, clients: 0 }, { up: true, clients: 2 } ],
		clients: [ { mac: 'a', name: 'A', signal: -50 }, { mac: 'b', name: 'B', signal: -60 } ]
	};
}
const byId = (list, id) => list.filter(c => c.id === id)[0];

test('health: healthy AP is all ok; an idle SSID is counted, not excused', () => {
	const h = insight.health(baseModel(), { cpu: { pct: 7, cores: [ 1, 2, 3, 4 ] } });
	assert.deepEqual(h.map(c => c.id), [ 'uplink', 'cpu', 'memory', 'radios', 'signal', 'storage' ]);
	assert.ok(h.every(c => c.level === 'ok'), JSON.stringify(h.map(c => c.level)));
	assert.equal(byId(h, 'radios').reason, '2 SSIDs · 1 idle');
	assert.equal(byId(h, 'radios').detail, '2 SSIDs broadcasting, 1 idle');
	assert.doesNotMatch(JSON.stringify(h), /fine/);
	/* one SSID: singular */
	const one = Object.assign(baseModel(), { ssids: [ { up: true, clients: 2 } ] });
	assert.equal(byId(insight.health(one, {}), 'radios').reason, '1 SSID on air');
	assert.equal(byId(insight.health(one, {}), 'radios').detail, '1 SSID broadcasting');
	one.ssids[0].clients = 0;
	assert.equal(byId(insight.health(one, {}), 'radios').reason, '1 SSID · 1 idle');
	assert.match(byId(h, 'cpu').detail, /on 4 cores/);
	assert.ok(h.every(c => Array.isArray(c.page) && c.page[0] === 'admin'), 'every check links to a page');
	assert.equal(insight.summary(h).count, 0);
});

test('health: the CPU check adds the hottest sensor when there is one', () => {
	const live = { cpu: { pct: 7, cores: [ 1, 2 ] } };
	const plain = byId(insight.health(baseModel(), live), 'cpu');
	assert.doesNotMatch(plain.reason + plain.detail, /°C/);
	const hot = byId(insight.health(baseModel(), Object.assign({ temps: [ { name: 'cpu-thermal', celsius: 77.6 }, { name: 'gpu', celsius: 50 } ] }, live)), 'cpu');
	assert.equal(hot.reason, 'Load 1.00 · 2 cores · 78\u00a0°C');
	assert.equal(hot.detail, 'Load 1.00 on 2 cores · Temperature 78\u00a0°C');
	assert.equal(hot.level, 'ok', 'a temperature alone never raises the level');
	const single = byId(insight.health(baseModel(), { cpu: { pct: 7, cores: [ 1 ] }, temps: [] }), 'cpu');
	assert.deepEqual([ single.reason, single.detail ], [ 'Load 1.00 · 1 core', 'Load 1.00 on 1 core' ]);
	assert.match(byId(insight.health(baseModel(), { cpu: { pct: 95, cores: [ 1 ] } }), 'cpu').detail, /^Busy; load 1\.00 on 1 core;/);
});

test('health: several weak clients open the list of them, the weakest first in the chip', () => {
	const m = baseModel();
	m.clients.push({ mac: 'c', name: 'Weak one', signal: -79 }, { mac: 'd', name: 'Weaker', signal: -84 }, { mac: 'e', name: 'Third', signal: -77 });
	const s = byId(insight.health(m, { cpu: { pct: 7, cores: [ 1 ] } }), 'signal');
	assert.equal(s.value, '3 weak');
	assert.match(s.reason.replace(/\u00a0/g, ' '), /Weaker · −84 dBm/);
	assert.equal(s.list, 'weak');
	assert.equal(s.client, 'd', 'the weakest, for a layout without the list');
});

test('health: weak client, slow uplink, disabled radio, high memory', () => {
	const m = baseModel();
	m.clients.push({ mac: 'c', name: 'Weak one', signal: -81 });
	m.uplink.speed = { mbps: 100, duplex: 'full' };
	m.radios[1].disabled = true;
	m.device.memory.usedPct = 93;
	const h = insight.health(m, { cpu: { pct: 95, cores: [ 1 ] } });
	assert.equal(byId(h, 'signal').level, 'warn');
	assert.match(byId(h, 'signal').reason.replace(/\u00a0/g, ' '), /Weak one · −81 dBm/);
	assert.match(byId(h, 'signal').detail, /Weak one at −81 dBm; below −75 dBm/);
	assert.equal(byId(h, 'signal').client, 'c');
	assert.equal(byId(h, 'signal').list, null);
	assert.equal(byId(h, 'uplink').level, 'warn');
	/* switched off on purpose: shown, not counted (#110) */
	assert.equal(byId(h, 'radios').level, 'info');
	assert.equal(byId(h, 'radios').value, '1 radio off');
	assert.equal(byId(h, 'memory').level, 'err');
	assert.equal(byId(h, 'cpu').level, 'err');
	const s = insight.summary(h);
	assert.equal(s.level, 'err');
	assert.equal(s.count, 4);
});

test('health: the uplink card reads its traffic in the unit picked, its link speed in bits', () => {
	const fmt = load('vantage.fmt');
	const card = () => { const m = baseModel(); m.uplink.speed = { mbps: 2500, duplex: 'full' }; return byId(insight.health(m, { cpu: { pct: 7, cores: [ 1 ] }, uplinkRate: { rx: 16e6, tx: 8e5 } }), 'uplink'); };
	try {
		fmt.setSpeedUnits('bytes');
		const c = card();
		assert.equal(c.value, '↓ 2 MB/s');
		assert.match(c.reason, /↑\u00a0100\u00a0kB\/s/);
		assert.match(c.reason, /2\.5\u00a0?[ \u00a0]?Gbit\/s/, 'the link is a negotiated speed');
	} finally {
		fmt.setSpeedUnits('bits');
	}
	assert.equal(card().value, '↓ 16.0 Mbit/s');
});

test('health: a link under 1 Gbit/s warns only when the port and its partner offer more, or that is not known', () => {
	const up = (mbps, linkMax, duplex) => {
		const m = baseModel();
		m.uplink.speed = { mbps, duplex: duplex || 'full' };
		if (linkMax !== undefined) m.uplink.linkMax = linkMax;
		return byId(insight.health(m, { cpu: { pct: 7, cores: [ 1 ] }, uplinkRate: { rx: 2e6, tx: 1e6 } }), 'uplink');
	};
	/* as before where the lists say nothing: every wording and the level */
	for (const unknown of [ undefined, null, NaN, '100' ]) {
		const c = up(100, unknown);
		assert.deepEqual([ c.level, c.value, c.reason, c.detail ], [ 'warn', '100 Mbit/s', 'eth0 · slow link', 'eth0 negotiated only 100 Mbit/s; a cable pair or port may be faulty' ], String(unknown));
	}
	/* both ends offer more: the same warning */
	assert.deepEqual([ up(100, 1000).level, up(100, 2500).reason, up(10, 100).value ], [ 'warn', 'eth0 · slow link', '10 Mbit/s' ]);
	/* the best there is: an ordinary uplink, counted nowhere */
	const best = up(100, 100);
	assert.deepEqual([ best.level, best.value ], [ 'ok', '↓ 2 Mbit/s' ]);
	assert.equal(best.reason.replace(/\u00a0/g, ' '), '↑ 1 Mbit/s · 100 Mbit/s link');
	assert.equal(best.detail, 'eth0 up at 100 Mbit/s, gateway 192.0.2.1; now 2 Mbit/s down, 1 Mbit/s up');
	assert.equal(up(10, 10).level, 'ok');
	const m = baseModel();
	m.uplink.speed = { mbps: 100, duplex: 'full' };
	m.uplink.linkMax = 100;
	assert.deepEqual(insight.summary(insight.health(m, { cpu: { pct: 7, cores: [ 1 ] } })), { level: 'ok', count: 0, headline: 'Everything looks healthy' });
	/* half duplex is still its own warning, and 1 Gbit/s and up never warned */
	assert.equal(up(100, 100, 'half').value, 'Half duplex');
	assert.equal(up(1000, 2500).level, 'ok');
});

test('health: a radio switched off is no warning; one enabled but down is an error', () => {
	const m = baseModel();
	m.radios[1].disabled = true;
	let h = insight.health(m, { cpu: { pct: 5, cores: [ 1 ] } });
	assert.equal(byId(h, 'radios').level, 'info');
	assert.match(byId(h, 'radios').reason, /is disabled/);
	assert.deepEqual([ insight.summary(h).level, insight.summary(h).count ], [ 'ok', 0 ]);
	m.radios[0].up = false;
	h = insight.health(m, { cpu: { pct: 5, cores: [ 1 ] } });
	assert.equal(byId(h, 'radios').level, 'err');
	assert.equal(insight.summary(h).count, 1);
});

test('health: chip text is short, framed like the System tile, with the full sentence as detail', () => {
	const h = insight.health(baseModel(), { cpu: { pct: 7, cores: [ 1, 2, 3, 4 ] }, uplinkRate: { rx: 374e6, tx: 3.77e6 } });
	/* the uplink value is live traffic; the link speed is context */
	assert.equal(byId(h, 'uplink').value, '↓ 374 Mbit/s');
	/* the path already names the device: with a rate, the reason doesn't */
	/* the link speed spelled as everywhere else ('2.5 Gbit/s') */
	assert.equal(byId(h, 'uplink').reason.replace(/\u00a0/g, ' '), '↑ 3.77 Mbit/s · 2.5 Gbit/s link');
	assert.equal(byId(insight.health(baseModel(), {}), 'uplink').reason.replace(/\u00a0/g, ' '), 'eth0 · 2.5 Gbit/s link');
	assert.match(byId(h, 'uplink').detail, /eth0 up at 2\.5 Gbit\/s, gateway 192\.0\.2\.1/);
	/* memory is framed as available, like the System tile; storage says used */
	assert.equal(byId(h, 'memory').value, '60% available');
	assert.equal(byId(h, 'storage').value, '2% used');
	for (const c of h) {
		assert.ok(c.reason.length <= 34, c.id + ' reason too long for a chip: ' + c.reason);
		assert.ok(typeof c.detail === 'string' && c.detail.length >= c.reason.length, c.id + ' has a detail');
	}
	/* before the first rate the value is just "Up" */
	assert.equal(byId(insight.health(baseModel(), {}), 'uplink').value, 'Up');
});

test('health: all fine, Signal shows the weakest client and Wi-Fi counts radios', () => {
	const h = insight.health(baseModel(), { cpu: { pct: 7, cores: [ 1 ] } });
	assert.equal(byId(h, 'signal').value, '−60 dBm');
	assert.equal(byId(h, 'signal').reason, 'Weakest of 2 clients');
	assert.equal(byId(h, 'radios').value, '2 radios up');
	const one = baseModel();
	one.clients = [ { mac: 'a', name: 'A', signal: -52 } ];
	one.radios = [ one.radios[0] ];
	const h1 = insight.health(one, {});
	assert.equal(byId(h1, 'signal').reason, 'The only measured client');
	assert.equal(byId(h1, 'radios').value, '1 radio up');
	/* nobody there: no reason line that only repeats the value */
	const none = Object.assign(baseModel(), { clients: [] });
	assert.equal(byId(insight.health(none, {}), 'signal').value, 'No clients');
	assert.equal(byId(insight.health(none, {}), 'signal').reason, '');
	/* a driver without signal levels */
	const quiet = Object.assign(baseModel(), { clients: [ { mac: 'a', name: 'A' } ] });
	assert.equal(byId(insight.health(quiet, {}), 'signal').value, '—');
});

test('health: missing data degrades to info, never throws', () => {
	const h = insight.health({}, {});
	assert.equal(byId(h, 'uplink').level, 'err');
	assert.equal(byId(h, 'cpu').level, 'info');
	assert.equal(byId(h, 'signal').level, 'info');
	assert.equal(insight.summary([]).level, 'ok');
});

test('health: Storage is about the root filesystem, picked by its key; without one there is no check', () => {
	const live = { cpu: { pct: 7, cores: [ 1 ] } };
	const store = list => byId(insight.health(Object.assign(baseModel(), { device: Object.assign(baseModel().device, { storage: list }) }), live), 'storage');
	const root = { key: 'root', label: 'Root (overlay)', usedPct: 90, free: 5 * 1024 * 1024 }, tmp = { key: 'tmp', label: 'Temporary (RAM)', usedPct: 1, free: 400 * 1024 * 1024 };
	const c = store([ root, tmp ]);
	assert.deepEqual([ c.level, c.value, c.reason, c.detail ], [ 'warn', '90% used', '5.00 MiB free', '5.00 MiB free on the root filesystem (90% used)' ]);
	assert.doesNotMatch(c.detail, /overlay/, 'an ext4 root is no overlay');
	/* wherever it is in the list */
	assert.deepEqual(store([ tmp, root ]), c);
	/* system info without a root: /tmp is not taken for it, and nothing is said */
	for (const list of [ [ tmp ], [], undefined, [ { usedPct: 99, free: 1 } ], [ null, 'root' ] ]) assert.equal(store(list), undefined, JSON.stringify(list));
	assert.deepEqual(insight.health(Object.assign(baseModel(), { device: Object.assign(baseModel().device, { storage: [ tmp ] }) }), live).map(x => x.id), [ 'uplink', 'cpu', 'memory', 'radios', 'signal' ]);
	assert.equal(store([ Object.assign({}, root, { usedPct: 96 }) ]).level, 'err');
	assert.equal(store([ Object.assign({}, root, { usedPct: 50 }) ]).level, 'ok');
});

test('health: a wired-only device has no Wi-Fi or Signal check', () => {
	const m = Object.assign(baseModel(), { wired: true, radios: [], ssids: [], clients: [] });
	const ids = insight.health(m, { cpu: { pct: 7, cores: [ 1 ] } }).map(c => c.id);
	assert.deepEqual(ids, [ 'uplink', 'cpu', 'memory', 'storage' ]);
	/* no radios without the wired flag (unknown yet): the info checks stay */
	assert.equal(byId(insight.health(Object.assign(baseModel(), { radios: [], clients: [] }), {}), 'radios').level, 'info');
});

test('experience: strong active client is excellent with a positive reason', () => {
	const e = insight.experience({ signal: -48, rx: { rate: 576400 }, tx: { rate: 720600 }, txPackets: 1000, txFailed: 3, inactive: 0 });
	assert.equal(e.score, 100);
	assert.equal(e.grade, 'Excellent');
	assert.match(e.reason, /Strong signal −48 dBm, 721 Mbit\/s link/);
});

test('experience: weak signal dominates the explanation', () => {
	const e = insight.experience({ signal: -78, rx: { rate: 576400 }, txPackets: 1000, txFailed: 60, inactive: 0 });
	assert.equal(e.level, 'err');
	assert.equal(e.reason, 'Weak signal −78 dBm; may roam poorly');
	assert.equal(e.short, 'Weak signal');
	assert.equal(e.factors.length, 2);
	assert.equal(e.score, 100 - 55 - 10);
});

test('experience: low link rate despite good signal, retries, legacy note', () => {
	const e = insight.experience({ signal: -55, rx: { rate: 6000 }, tx: { rate: 1000 }, inactive: 200, txPackets: 900, txFailed: 100, legacyOnRadio: true, gen: 'Wi-Fi 4' });
	assert.equal(e.score, 100 - 20 - 25 - 5);
	assert.match(e.reason, /10% of frames to the device fail/);
	assert.ok(e.factors.some(f => /Wi-Fi 4 device on a newer radio/.test(f.text)));
	/* idle stations are not blamed for a low last-frame rate */
	assert.equal(insight.experience({ signal: -55, rx: { rate: 1000 }, inactive: 60000 }).score, 100);
});

test('topTalkers: ranked by live total, share of the sum, zero traffic left out', () => {
	const clients = [ { mac: 'a', name: 'A' }, { mac: 'b', name: 'B' }, { mac: 'c', name: 'C' }, { mac: 'd', name: 'D' } ];
	const rates = { a: { rx: 1e6, tx: 9e6 }, b: { rx: 0, tx: 30e6 }, c: { rx: 0, tx: 0 } };
	const t = insight.topTalkers(clients, rates, 5);
	assert.deepEqual(t.map(x => x.mac), [ 'b', 'a' ]);
	assert.equal(t[0].down, 30e6, 'AP transmit is the client download');
	assert.equal(t[1].up, 1e6);
	assert.equal(t[0].share, 0.75);
	assert.equal(insight.topTalkers(clients, rates, 1).length, 1);
	assert.deepEqual(insight.topTalkers([], {}), []);
	/* a mesh peer carries its node's traffic, not its own (#167): not ranked, and not in the sum */
	const peer = insight.topTalkers(clients.concat({ mac: 'p', name: 'P', peer: true }), Object.assign({ p: { rx: 0, tx: 90e6 } }, rates), 5);
	assert.deepEqual(peer.map(x => [ x.mac, x.share ]), [ [ 'b', 0.75 ], [ 'a', 0.25 ] ]);
});

test('topTalkers: the rows\' whole percentage points never add up to more than 100 (largest remainder)', () => {
	const talk = (totals, n) => insight.topTalkers(totals.map((t, i) => ({ mac: 'm' + i, name: 'M' + i })), Object.fromEntries(totals.map((t, i) => [ 'm' + i, { rx: 0, tx: t } ])), n || totals.length);
	const pcts = (totals, n) => talk(totals, n).map(x => x.pct);
	const sum = l => l.reduce((a, b) => a + b, 0);
	/* 33.5, 33.5 and 33 %: each rounded on its own they would read 34, 34 and 33 */
	assert.deepEqual(talk([ 335e3, 335e3, 330e3 ]).map(x => +(x.share * 100).toFixed(1)), [ 33.5, 33.5, 33 ]);
	assert.deepEqual(pcts([ 335e3, 335e3, 330e3 ]), [ 34, 33, 33 ], 'the point left over goes to the larger remainder, the first of two alike');
	/* thirds, and sixths: the points left go by the largest remainders, down the ranking */
	assert.deepEqual(pcts([ 1, 1, 1 ]), [ 34, 33, 33 ]);
	assert.deepEqual(pcts([ 1, 1, 1, 1, 1, 1 ]), [ 17, 17, 17, 17, 16, 16 ]);
	assert.deepEqual(pcts([ 665, 335 ]), [ 67, 33 ]);
	/* two remainders alike: the point is the higher row's, also where the shares are no round binary numbers: 23 and 17 Mbit/s are 57.5 and
	   42.5 %, and 0.575 * 100 is a hair under 57.5 as the machine counts */
	assert.deepEqual(pcts([ 23e6, 17e6 ]), [ 58, 42 ]);
	for (let a = 21; a < 40; a += 2) assert.deepEqual(pcts([ a * 1e6, (40 - a) * 1e6 ]), [ Math.ceil(a * 2.5), Math.floor((40 - a) * 2.5) ], a + ' and ' + (40 - a) + ' Mbit/s');
	assert.deepEqual(pcts([ 3e5, 3e5, 2e5 ]), [ 38, 37, 25 ]);
	assert.deepEqual(pcts([ 29, 71 ].reverse()), [ 71, 29 ]);
	/* nothing to hand out: as they are */
	assert.deepEqual([ pcts([ 30e6, 10e6 ]), pcts([ 5 ]), pcts([]) ], [ [ 75, 25 ], [ 100 ], [] ]);
	/* the rows shown are the first of all that are ranked: their points are part of the same hundred */
	assert.deepEqual(pcts([ 335, 335, 326, 4 ], 3), [ 34, 33, 33 ], '33.5, 33.5, 32.6 and 0.4 %: rounded each on its own, the three shown would read 34, 34 and 33');
	assert.deepEqual(pcts([ 335, 335, 326, 4 ]), [ 34, 33, 33, 0 ]);
	/* whatever the rates: every row within a point of its share, all of them exactly 100, any first rows no more */
	let seed = 7;
	const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
	for (let round = 0; round < 300; round++) {
		const totals = Array.from({ length: 1 + Math.floor(rnd() * 9) }, () => 1 + Math.floor(rnd() * (round % 3 ? 1e9 : 50)));
		const t = talk(totals);
		assert.equal(sum(t.map(x => x.pct)), 100, JSON.stringify(totals));
		assert.ok(sum(t.slice(0, 3).map(x => x.pct)) <= 100);
		for (const x of t) assert.ok(Number.isInteger(x.pct) && x.pct >= 0 && Math.abs(x.pct - x.share * 100) < 1, JSON.stringify([ totals, x ]));
	}
	/* the share itself (the bar's length) is as before */
	assert.equal(talk([ 30e6, 10e6 ])[0].share, 0.75);
});

/* #129: a wired host with a port to itself has the port's rate. A port's
   counters and a station's run the same way, as this device counts them:
   tx is what it sent to the device */
test('topTalkers: wired hosts with a rate of their own rank with the stations, in the same direction', () => {
	const clients = [ { mac: 'a', name: 'Phone' }, { mac: 'b', name: 'Laptop' } ];
	const hosts = [ { mac: 'w1', name: 'NAS' }, { mac: 'w2', name: 'Printer' }, { mac: 'w3', name: 'Idle' }, { mac: 'w4', name: 'Shared' } ];
	const same = { rx: 1e6, tx: 9e6 };
	const t = insight.topTalkers(clients, { a: same, b: { rx: 0, tx: 2e6 } }, 5, hosts, { w1: same, w2: { rx: 3e6, tx: 15e6 }, w3: { rx: 0, tx: 0 } });
	assert.deepEqual(t.map(x => [ x.mac, x.total, !!x.wired ]), [ [ 'w2', 18e6, true ], [ 'a', 10e6, false ], [ 'w1', 10e6, true ], [ 'b', 2e6, false ] ],
		'one ranking by live total; no traffic and no rate of its own stay out');
	const row = mac => t.filter(x => x.mac === mac)[0];
	assert.deepEqual([ row('a').down, row('a').up ], [ 9e6, 1e6 ], 'a station: the radio\'s transmit is its download');
	assert.deepEqual([ row('w1').down, row('w1').up ], [ 9e6, 1e6 ], 'a wired host: the port\'s transmit is its download, the same way round');
	assert.equal(t.reduce((n, x) => n + x.share, 0), 1, 'shares of one sum, stations and hosts together');
	assert.equal(row('w2').share, 0.45);
	assert.ok(!('wired' in row('a')), 'a station\'s row is as before');
	/* the top n of both kinds */
	assert.deepEqual(insight.topTalkers(clients, { a: same }, 2, hosts, { w1: same, w2: { rx: 3e6, tx: 15e6 } }).map(x => x.mac), [ 'w2', 'a' ]);
	/* each list has its own rates: a host is never ranked by a station's, nor a station by a port's */
	assert.deepEqual(insight.topTalkers(clients, { w1: same }, 5, hosts, { a: same }), []);
	/* without hosts, as before */
	assert.deepEqual(insight.topTalkers(clients, { a: same }, 5).map(x => [ x.mac, x.share ]), [ [ 'a', 1 ] ]);
	assert.deepEqual(insight.topTalkers(clients, { a: same }, 5, null, null).length, 1);
	assert.deepEqual(insight.topTalkers(null, null, 5, hosts, { w1: same }).map(x => [ x.mac, x.name, x.down, x.share ]), [ [ 'w1', 'NAS', 9e6, 1 ] ], 'a device without stations');
});

test('presence: baseline, new arrivals, gone kept for a while', () => {
	const A = { mac: 'a' }, B = { mac: 'b' }, C = { mac: 'c' };
	let p = insight.presence(null, [ A, B ], 1000, 60000);
	assert.deepEqual(Object.keys(p.isNew), [], 'nothing is new on the first poll');
	p = insight.presence(p.state, [ A, C ], 6000, 60000);
	assert.deepEqual(Object.keys(p.isNew), [ 'c' ]);
	assert.deepEqual(p.gone.map(g => [ g.client.mac, g.at ]), [ [ 'b', 6000 ] ]);
	assert.equal(p.state.firstSeen.c, 6000);
	assert.equal(p.state.firstSeen.a, 1000);
	p = insight.presence(p.state, [ A, C ], 30000, 60000);
	assert.equal(p.gone.length, 1, 'still listed');
	p = insight.presence(p.state, [ A, C ], 70000, 60000);
	assert.equal(p.gone.length, 0, 'forgotten after keepMs');
	p = insight.presence(p.state, [ A, B, C, { mac: 'd' } ], 71000, 60000);
	assert.equal(p.isNew.b, undefined, 'b was there when the page opened');
	assert.equal(p.isNew.d, true);
});

test('radioInsights: busiest radio and legacy; nothing that only repeats the radio\'s rows', () => {
	const radios = [
		{ id: 'r0', up: true, clients: 2, legacy: 1, noise: -90, noiseRaw: -90 },
		{ id: 'r1', up: true, clients: 2, legacy: 0, noise: null, noiseRaw: -121 },
		{ id: 'r2', up: true, clients: 0, legacy: 0, noise: null, noiseRaw: null }
	];
	const r = insight.radioInsights(radios, { r0: { rx: 1, tx: 1 }, r1: { rx: 10, tx: 88 } });
	assert.equal(r.r1.busiest, true);
	assert.equal(r.r0.busiest, false);
	assert.equal(r.r1.share, 0.98);
	assert.ok(r.r1.notes.some(n => /Busiest radio: 98%/.test(n.text)));
	assert.ok(r.r0.notes.some(n => /1 older device/.test(n.text)));
	/* an unreported noise floor and an idle radio are no notes (the drawer
	   says why there is no noise floor) */
	assert.deepEqual(r.r2.notes, []);
	assert.ok(!r.r1.notes.some(n => /not reported/.test(n.text)));
});

/* LuCI's N_() picks the form by the page language's rule even where no
   catalogue has the string: in a one-form language that is always the
   singular, so vantage.fmt's N_ falls back to English's rule */
test('fmt.N_: English plural when the page language has one form and no translation', () => {
	const fmt = load('vantage.fmt'), saved = global.N_;
	try {
		global.N_ = (n, s) => s;                 /* plural=0, no catalogue */
		assert.equal(fmt.N_(2, '%d radio up', '%d radios up'), '%d radios up');
		assert.equal(fmt.N_(1, '%d radio up', '%d radios up'), '%d radio up');
		global.N_ = () => '%d 个射频已上线';     /* translated */
		assert.equal(fmt.N_(2, '%d radio up', '%d radios up'), '%d 个射频已上线');
	} finally { global.N_ = saved; }
});

/* #110: a station set quiet (far away on purpose) is no warning */
/* #167: a mesh peer is no client. The lines that count clients leave it out; a weak one warns as any weak link does */
test('health: a mesh peer is out of Signal\'s client counts, and a weak one still warns', () => {
	const m = baseModel(), node = signal => ({ mac: 'peer', name: 'Node', signal, peer: true });
	const fine = byId(insight.health({ ...m, clients: m.clients.concat(node(-70)) }, {}), 'signal');
	assert.deepEqual([ fine.level, fine.value, fine.reason ], [ 'ok', '−60 dBm', 'Weakest of 2 clients' ]);
	assert.match(fine.detail, /^2 measured clients/);
	assert.deepEqual([ 'level', 'value' ].map(k => byId(insight.health({ ...m, clients: [ node(-70) ] }, {}), 'signal')[k]), [ 'info', 'No clients' ], 'peers alone');
	for (const clients of [ [ node(-80) ], m.clients.concat(node(-80)) ]) {
		const w = byId(insight.health({ ...m, clients }, {}), 'signal');
		assert.deepEqual([ w.level, w.value, w.client ], [ 'warn', '1 weak', 'peer' ]);
	}
	assert.equal(byId(insight.health({ ...m, clients: [ node(-80) ] }, { quiet: { peer: true } }), 'signal').value, 'No clients', 'set quiet, as a client is');
});

test('health: a quiet station\'s weak signal is left out of the warning and of the weakest', () => {
	const m = baseModel();
	m.clients.push({ mac: 'far', name: 'Garden camera', signal: -84 }, { mac: 'near', name: 'Phone', signal: -58 });
	const plain = byId(insight.health(m, {}), 'signal');
	assert.equal(plain.level, 'warn');
	const s = byId(insight.health(m, { quiet: { far: true } }), 'signal');
	assert.equal(s.level, 'ok');
	assert.ok(!/Garden camera|−84/.test(s.value + s.reason + s.detail), 'not named as the weakest either');
	/* another weak one still warns */
	m.clients.push({ mac: 'weak2', name: 'Laptop', signal: -80 });
	const w = byId(insight.health(m, { quiet: { far: true } }), 'signal');
	assert.equal(w.level, 'warn');
	assert.equal(w.value, '1 weak');
	assert.equal(w.client, 'weak2');
	/* every station set quiet: no warning, and not "No clients" */
	const all = byId(insight.health({ ...m, clients: [ m.clients[m.clients.length - 3] ] }, { quiet: { far: true } }), 'signal');
	assert.deepEqual([ all.level, all.value ], [ 'ok', '—' ]);
	assert.match(all.reason, /No warnings asked for/);
});

/* a paired access point's station (c.ap) is not this device's to help */
test('health: a weak station of a paired access point is no signal warning here, nor the weakest', () => {
	const m = Object.assign(baseModel(), { clients: [ { mac: '00:00:5e:00:53:01', name: 'Phone', signal: -50 },
		{ mac: '00:00:5e:00:53:02', name: 'Far laptop', signal: -88, ap: { id: '0123456789abcdef', name: 'ap-hall' } } ] });
	const sig = byId(insight.health(m, {}), 'signal');
	assert.equal(sig.level, 'ok');
	assert.doesNotMatch(String(sig.value) + sig.reason + sig.detail, /88|Far laptop/);
	assert.equal(sig.reason, 'The only measured client');
	/* only theirs: as no clients here */
	const theirs = byId(insight.health(Object.assign(baseModel(), { clients: [ m.clients[1] ] }), {}), 'signal');
	assert.deepEqual([ theirs.level, theirs.value ], [ 'info', 'No clients' ]);
});

/* #204: the Clients list has a paired access point's clients with their
   rates; until 1.3.2 Top talkers left them out */
test('top talkers: a paired access point\'s stations rank with this device\'s, by the rate it reports (#204)', () => {
	const clients = [ { mac: 'a', name: 'Here' }, { mac: 'b', name: 'There', ap: { id: '0123456789abcdef' } } ];
	const rates = { a: { rx: 1000, tx: 3000 }, b: { rx: 2000, tx: 10000 } };
	const t = insight.topTalkers(clients, rates, 5);
	assert.deepEqual(t.map(x => [ x.mac, x.down, x.up, x.share ]), [ [ 'b', 10000, 2000, 0.75 ], [ 'a', 3000, 1000, 0.25 ] ]);
	/* one its report has no rate for is no row */
	assert.deepEqual(insight.topTalkers(clients, { a: rates.a }, 5).map(x => [ x.mac, x.share ]), [ [ 'a', 1 ] ]);
	/* a mesh peer stays out there as here */
	const node = clients.concat({ mac: 'p', name: 'Node', peer: true, ap: { id: '0123456789abcdef' } });
	assert.deepEqual(insight.topTalkers(node, Object.assign({ p: { rx: 9e9, tx: 9e9 } }, rates), 5).map(x => x.mac), [ 'b', 'a' ]);
	/* and with wired hosts beside them */
	const w = insight.topTalkers(clients, rates, 5, [ { mac: 'c', name: 'Wired' } ], { c: { rx: 500, tx: 500 } });
	assert.deepEqual(w.map(x => x.mac), [ 'b', 'a', 'c' ]);
	/* a device once, whichever list has it twice (two interfaces' replies between which it moved): one row, counted once */
	const twice = insight.topTalkers(clients.concat({ mac: 'a', name: 'Here again' }), rates, 5, [ { mac: 'b', name: 'There, wired' } ], { b: rates.b });
	assert.deepEqual(twice.map(x => [ x.mac, x.name, x.share, !!x.wired ]), [ [ 'b', 'There', 0.75, false ], [ 'a', 'Here', 0.25, false ] ]);
});

/* review F4: the collector answers its first call before it has fetched
   anything; the stations of an access point's first report were there
   before the page opened */
test('presence: the stations of an access point\'s first report are not new; one that joins it later is', () => {
	const AP = '0123456789abcdef', DEN = 'fedcba9876543210';
	const here = { mac: 'a', name: 'Here' };
	const sta = (mac, id) => ({ mac, name: mac, ap: { id: id || AP } });
	/* the page opens: the access point still waiting */
	let p = insight.presence(null, [ here ], 0, 60000, []);
	assert.deepEqual(p.state.aps, []);
	p = insight.presence(p.state, [ here, sta('b'), sta('c') ], 5000, 60000, [ AP ]);
	assert.deepEqual(Object.keys(p.isNew), [], 'its first report: they were there');
	assert.deepEqual([ p.state.baseline, p.state.aps ], [ [ 'a', 'b', 'c' ], [ AP ] ]);
	p = insight.presence(p.state, [ here, sta('b'), sta('c'), sta('d') ], 10000, 60000, [ AP ]);
	assert.deepEqual(Object.keys(p.isNew), [ 'd' ], 'joined after');
	/* it stops reporting for a poll and comes back: nobody is new again, d still is */
	p = insight.presence(p.state, [ here ], 15000, 60000, []);
	p = insight.presence(p.state, [ here, sta('b'), sta('c'), sta('d') ], 20000, 60000, [ AP ]);
	assert.deepEqual(Object.keys(p.isNew), [ 'd' ]);
	/* another one's first report, later; a local arrival is new as ever */
	p = insight.presence(p.state, [ here, sta('b'), sta('e', DEN), { mac: 'f', name: 'Late' } ], 25000, 60000, [ AP, DEN ]);
	assert.deepEqual(Object.keys(p.isNew).sort(), [ 'f' ]);
	assert.deepEqual(p.state.aps, [ AP, DEN ]);
	/* reporting from the start without stations: its first one is new */
	let q = insight.presence(null, [ here ], 0, 60000, [ AP ]);
	q = insight.presence(q.state, [ here, sta('b') ], 5000, 60000, [ AP ]);
	assert.deepEqual(Object.keys(q.isNew), [ 'b' ]);
	/* without the fifth argument, as before */
	let r = insight.presence(null, [ here ], 0, 60000);
	r = insight.presence(r.state, [ here, { mac: 'z' } ], 5000, 60000);
	assert.deepEqual([ Object.keys(r.isNew), r.state.baseline ], [ [ 'z' ], [ 'a' ] ]);
});

/* review F3, F4, F8: what the access points list is theirs to say; none of
   it is kept after it is gone */
test('presence: an access point\'s station that is no longer listed is no "left" row, however many they are', () => {
	const AP = '0123456789abcdef';
	const sta = n => ({ mac: 'r' + n, name: 'r' + n, ap: { id: AP } });
	let p = insight.presence(null, [ { mac: 'a' }, { mac: 'b' }, sta(0), sta(1) ], 0, 300000, [ AP ]);
	/* the access point stops reporting; a station of this device leaves */
	p = insight.presence(p.state, [ { mac: 'a' } ], 5000, 300000, []);
	assert.deepEqual(p.gone.map(g => g.client.mac), [ 'b' ], 'this device\'s own station only');
	assert.deepEqual(Object.keys(p.state.firstSeen).sort(), [ 'a', 'b' ]);
	/* 1024 other stations on every report for five minutes */
	let n = 2, state = p.state;
	for (let i = 0; i < 30; i++) {
		const now = Array.from({ length: 1024 }, () => sta(n++));
		p = insight.presence(state, [ { mac: 'a' } ].concat(now), 10000 + i * 10000, 300000, [ AP ]);
		state = p.state;
	}
	assert.deepEqual(p.gone.map(g => g.client.mac), [ 'b' ]);
	assert.equal(Object.keys(state.present).length, 1025);
	assert.equal(Object.keys(state.firstSeen).length, 1026, 'nothing piles up');
	/* a station that roams from this device to the access point is still there */
	p = insight.presence(null, [ { mac: 'a' } ], 0, 300000, [ AP ]);
	p = insight.presence(p.state, [ Object.assign({ mac: 'a' }, { ap: { id: AP } }) ], 5000, 300000, [ AP ]);
	assert.deepEqual([ p.gone, Object.keys(p.isNew) ], [ [], [] ]);
});

test('experience: no measured link data cannot earn an excellent score', () => {
	for (const client of [ {}, { signal: null, tx: { rate: 0 }, legacyOnRadio: true, txPackets: 0, txFailed: 0 } ]) {
		const e = insight.experience(client);
		assert.equal(e.score, null);
		assert.equal(e.grade, 'Not enough data');
	}
	assert.equal(insight.experience({ signal: -82 }).score, 30);
	assert.ok(insight.experience({ txPackets: 400, txFailed: 100 }).score < 100);
});

test('health: incomplete Wi-Fi read keeps measured Signal when active radios report clients, and avoids "No clients" when none are seen', () => {
	const measured = Object.assign(baseModel(), { wifiMissing: true, clients: [ { mac: 'a', name: 'A', signal: -53 } ] });
	const s1 = byId(insight.health(measured, {}), 'signal');
	assert.deepEqual([ s1.level, s1.value, s1.reason ], [ 'ok', '−53 dBm', 'The only measured client' ]);

	const weak = Object.assign(baseModel(), { wifiMissing: true, clients: [ { mac: 'a', name: 'A', signal: -80 } ] });
	const s2 = byId(insight.health(weak, {}), 'signal');
	assert.deepEqual([ s2.level, s2.value ], [ 'warn', '1 weak' ]);

	const empty = Object.assign(baseModel(), { wifiMissing: true, clients: [] });
	const s3 = byId(insight.health(empty, {}), 'signal');
	assert.deepEqual([ s3.level, s3.value, s3.reason ], [ 'info', '—', 'Client list incomplete' ]);
});

test('health: a restart after a crash in the hour before boot warns for a day; otherwise no card', () => {
	const last = { name: 'dmesg-ramoops-0', at: 1, kind: 'oops', reason: 'Oops: Fatal exception', fn: 'mt7915_mac_tx_free', module: 'mt7915e', when: 1, utc: false };
	const up = s => Object.assign(baseModel(), { device: Object.assign(baseModel().device, { uptime: s }) });
	const crash = (sinceBoot, l) => ({ pstore: true, kept: 1, last: l === undefined ? last : l, sinceBoot });
	const r = byId(insight.health(up(3000), { crash: crash(true) }), 'restart');
	assert.deepEqual([ r.level, r.title, r.value, r.reason ], [ 'warn', 'Restart', 'After a crash', 'Kernel oops in mt7915_mac_tx_free' ]);
	assert.equal(r.detail, 'Restarted after a crash: Kernel oops in mt7915_mac_tx_free [mt7915e] (Oops: Fatal exception)');
	assert.deepEqual(r.page, [ 'admin', 'status', 'logs', 'syslog' ]);
	assert.deepEqual(insight.health(up(3000), { crash: crash(true) }).map(c => c.id), [ 'uplink', 'cpu', 'memory', 'radios', 'signal', 'storage', 'restart' ]);
	assert.equal(insight.summary(insight.health(up(3000), { cpu: { pct: 7, cores: [ 1 ] }, crash: crash(true) })).count, 1);
	/* without a function: the kind alone */
	assert.equal(byId(insight.health(up(60), { crash: crash(true, Object.assign({}, last, { kind: 'panic', fn: '', module: '' })) }), 'restart').reason, 'Kernel panic');
	/* a day up, a crash not before this boot or of unknown time, none, no reply: no card */
	for (const [ m, c ] of [ [ up(86400), crash(true) ], [ up(3000), crash(false) ], [ up(3000), crash(null) ], [ up(3000), crash(null, null) ], [ up(3000), null ], [ up(null), crash(true) ] ])
		assert.equal(byId(insight.health(m, { crash: c }), 'restart'), undefined, JSON.stringify(c));
	/* the words for each kind */
	assert.deepEqual([ 'panic', 'oops', 'bug', 'watchdog' ].map(k => insight.crashText(Object.assign({}, last, { kind: k }))),
		[ 'Kernel panic in mt7915_mac_tx_free [mt7915e]', 'Kernel oops in mt7915_mac_tx_free [mt7915e]', 'Kernel bug in mt7915_mac_tx_free [mt7915e]', 'Watchdog in mt7915_mac_tx_free [mt7915e]' ]);
	assert.equal(insight.crashText(Object.assign({}, last, { module: '' })), 'Kernel oops in mt7915_mac_tx_free');
});

test('health: wwan uplink with null speed does not warn about half duplex or slow link', () => {
	const m = Object.assign(baseModel(), {
		uplink: { dev: 'wwan0', carrier: true, speed: null, linkMax: null, gateway: '198.51.100.1' }
	});
	const up = byId(insight.health(m, { uplinkRate: { rx: 125000, tx: 25000 } }), 'uplink');
	assert.equal(up.level, 'ok');
});
