'use strict';
/* Client rates every 2 s (#178). The Vantage theme's Appearance sets
   data-vt-rates; picked '2', a lane of the dashboard's own rates this
   router's Wi-Fi clients and the wired hosts alone on a port the kernel
   counts every 2 s, by their counters alone (iwinfo assoclist, a port's
   network.device status), beside the fast lane. The full poll goes on as
   always; while the lane answers, its rates are the ones shown (staRates,
   devRates) and the poll's sums and histories keep the poll's own. Not
   picked, under another theme, under Low-power router, in a hidden tab
   or during the wait after a slow answer: no call, the poll's rates. The
   view runs with stub LuCI modules, as in view.test.js. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { load, RES } = require('./luci-stub');

const REPLIES = {};
function loadView() {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const stubs = {
		view: { extend: p => p },
		rpc: { declare: o => function(...args) { const f = REPLIES[o.object + ' ' + o.method]; return f ? f(...args) : Promise.resolve(null); } },
		/* LuCI's menu without the UPnP page (a poll asks it: askUpnp) */
		poll: { active() { return true; } }, ui: { menu: { load: () => Promise.resolve(null) } }, dom: {}
	};
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	return new Function(...params, src)(...values);
}
const view = loadView();

const A = '00:00:5e:00:53:01', B = '00:00:5e:00:53:02', HOST = '00:00:5e:00:53:31', S1 = '00:00:5e:00:53:32', S2 = '00:00:5e:00:53:33';
const flush = () => new Promise(r => setImmediate(r));

/* A router: one radio with two networks, wl0 and wl1, a station on each
   (A, B); a host alone on lan1 and two on lan2 (shared). c.bytes: each
   counter's bytes received (a station's rx, a port's rx_bytes; sent: twice
   that for a station, three times for a port). c.pick: data-vt-rates;
   c.low: Low-power router; c.slow: ms the next lane sample takes. c.asked:
   the lane's and the poll's single-device calls. o.wan: a line to the
   internet on eth0 as well (the LAN no line of its own); o.traffic: a login
   with luci-app-vantage-traffic's group, its plugin c.plugin, which reads
   anew when asked nine tenths of its every after its last read (S1, S2 on
   lan2: c.bytes of each from it, three times that to it), its answers
   counted in c.reads and its calls in c.calls */
async function router(fn, o) {
	o = o || {};
	const saved = { L: global.L, document: global.document, window: global.window, now: Date.now };
	const c = { t: 1.8e12, pick: '2', low: false, hidden: false, slow: 0, asked: [], fail: {}, painted: [],
		bytes: { [A]: 0, [B]: 0, lan1: 0, lan2: 0, wl0: 0, wl1: 0, eth0: 0, [S1]: 0, [S2]: 0 }, plugin: { at: null, every: 2000 }, calls: 0, reads: 0 };
	Date.now = () => c.t;
	global.document = { get hidden() { return c.hidden; }, documentElement: { getAttribute: k => k === 'data-vt-rates' ? c.pick : k === 'data-vt-power' ? (c.low ? 'low' : null) : null } };
	global.L = { env: {}, require: () => new Promise(() => {}), resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d) };
	global.window = { sessionStorage: { getItem: () => null, setItem() {} }, localStorage: { getItem: () => null, setItem() {} } };
	const sta = mac => ({ mac: mac.toUpperCase(), signal: -50, rx: { bytes: c.bytes[mac], rate: 866700 }, tx: { bytes: 2 * c.bytes[mac], rate: 866700 } });
	const dev = n => ({ statistics: { rx_bytes: c.bytes[n], tx_bytes: 3 * c.bytes[n] } });
	const ifc = n => ({ ifname: n, section: n, config: { mode: 'ap', ssid: 'S-' + n } });
	Object.assign(REPLIES, {
		'system info': () => Promise.resolve({ localtime: c.t / 1000, uptime: 1 }),
		'network.interface dump': () => Promise.resolve([ { interface: 'lan', up: true, proto: 'static', device: 'br-lan', l3_device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] } ].concat(o.wan ?
			[ { interface: 'wan', up: true, proto: 'dhcp', device: 'eth0', l3_device: 'eth0', 'ipv4-address': [ { address: '203.0.113.200', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' } ] } ] : [])),
		'network.device status': name => {
			if (!name) return Promise.resolve(Object.assign({ lan1: dev('lan1'), lan2: dev('lan2'), wl0: dev('wl0'), wl1: dev('wl1'), 'br-lan': { type: 'bridge', 'bridge-members': [ 'lan1', 'lan2' ] } }, o.wan ? { eth0: dev('eth0') } : {}));
			c.asked.push('dev ' + name);
			return c.fail[name] ? Promise.reject(new Error('timeout')) : Promise.resolve(dev(name));
		},
		'luci.vantage wireless': () => Promise.resolve({ radio0: { up: true, config: { band: '5g' }, interfaces: [ ifc('wl0'), ifc('wl1') ] } }),
		'luci.vantage wired': () => Promise.resolve({ hosts: [ { mac: HOST, port: 'lan1', bridge: 'br-lan', seen: 1 },
			{ mac: '00:00:5e:00:53:32', port: 'lan2', bridge: 'br-lan', seen: 1 }, { mac: '00:00:5e:00:53:33', port: 'lan2', bridge: 'br-lan', seen: 1 } ] }),
		'luci.vantage thermal': () => Promise.resolve([]),
		'iwinfo assoclist': device => {
			c.asked.push('assoc ' + device);
			if (c.slow) { c.t += c.slow; c.slow = 0; }
			if (c.fail[device]) return Promise.reject(new Error('timeout'));
			return Promise.resolve({ wl0: [ sta(A) ], wl1: [ sta(B) ] }[device] || []);
		},
		'luci.vantage.traffic hosts': () => {
			const p = c.plugin;
			c.calls++;
			if (p.at == null || c.t - p.at >= p.every - Math.min(500, p.every / 10)) {
				c.reads++;
				Object.assign(p, { at: c.t, hosts: [ S1, S2 ].map(mac => ({ mac, rx: c.bytes[mac], tx: 3 * c.bytes[mac] })) });
			}
			return Promise.resolve({ v: 1, at: p.at, took: p.every / 100, every: p.every, slow: p.every > 5000, low: false, acct: true, entries: 2, partial: false, offloaded: 0, hw: 0, zeroed: 0, dropped: 0, hosts: p.hosts });
		}
	});
	c.self = Object.create(view);
	c.self.initState({ board: {}, canWrite: false, canRdns: false, mdns: null, canTraffic: !!o.traffic });
	c.self.el = { root: {} };
	for (const k of [ 'paintClients', 'paintTalkers', 'paintDrawer' ]) c.self[k] = () => { c.painted.push(k); };
	/* a full poll, as refresh() makes and takes it in */
	c.poll = async () => { c.self.ingest(await c.self.fetch()); await flush(); c.asked = []; };
	/* a lane sample: what it asked */
	c.lane = async () => { c.asked = []; c.painted = []; await c.self.refreshRates(); await flush(); return c.asked; };
	c.client = mac => c.self.m.clients.find(x => x.mac === mac);
	c.host = mac => c.self.m.wiredHosts.find(x => x.mac === mac);
	try { await fn(c); }
	finally {
		global.L = saved.L; Date.now = saved.now;
		for (const k of [ 'document', 'window' ]) if (saved[k] === undefined) delete global[k]; else global[k] = saved[k];
		for (const k of Object.keys(REPLIES)) delete REPLIES[k];
	}
}

test('failover on one offload parent rejects the old line and its late reply in both samplers', async () => {
	for (const fast of [ true, false ]) await router(async c => {
		const v = c.self, st = v.st, start = c.t;
		global.window.setTimeout = () => 1;
		v.paintFast = () => {};
		const line = (name, device, up) => ({ interface: name, device, l3_device: device, proto: 'dhcp', up,
			route: up ? [ { target: '0.0.0.0', mask: 0 } ] : [] });
		const stats = rx_bytes => ({ rx_bytes, tx_bytes: 0 });
		const parent = () => ({ 'hw-tc-offload': true, up: true, statistics: stats(Math.min(c.t - start, 5000) * 1000) });
		const vlan = up => ({ up, type: '8021q', parent: 'sfp1', statistics: stats(0) });
		const poll = backup => v.ingest({ at: c.t, info: { localtime: c.t / 1000 }, stat: '',
			ifaces: [ line('wan', 'sfp1.200', !backup), line('wanb', 'sfp1.300', backup) ],
			devs: { sfp1: parent(), 'sfp1.200': vlan(!backup), 'sfp1.300': vlan(backup) } });
		REPLIES['file read'] = async () => 'cpu  100 0 0 200 0 0 0 0\n';
		REPLIES['network.device status'] = async () => parent();
		poll(false);
		if (fast) await v.refreshFast();
		c.t += 2000;
		if (fast) await v.refreshFast();
		else poll(false);
		assert.equal(st.uplinkRate.rx, 8e6);
		c.t += 2000;
		let release;
		if (fast) {
			const reply = parent();
			REPLIES['network.device status'] = () => new Promise(resolve => { release = () => resolve(reply); });
		}
		const pending = fast && v.refreshFast();
		c.t += 1000;
		poll(true);
		assert.equal(v.m.uplink.iface, 'wanb');
		assert.equal(st.uplinkRate, null, 'the backup needs its own baseline');
		if (fast) {
			c.t += 100;
			release();
			await pending;
			assert.equal(st.uplinkRate, null, 'do not let the late WAN reading through');
			REPLIES['network.device status'] = async () => parent();
			c.t = start + 6000;
			await v.refreshFast();
			assert.equal(st.uplinkRate, null);
		}
		assert.equal(st.hist.net['up:wan'].length, 1);
		assert.ok(!st.hist.net['up:wanb']);
		c.t = start + 8000;
		if (fast) await v.refreshFast();
		else poll(true);
		assert.equal(st.uplinkRate.rx, 0);
		assert.deepEqual(st.hist.net['up:wanb'].map(p => p[1]), [ 0 ]);
	});
});

/* One reset observed by the full poll and the faster samplers in either
   order. B keeps counting throughout. */
function overlappingRates(run) {
	return router(async c => {
		const v = c.self, st = v.st, start = c.t;
		REPLIES['file read'] = async () => 'cpu  ' + c.t / 100 + ' 0 0 ' + c.t / 10 + ' 0 0 0 0\n';
		global.window.setTimeout = () => 1;
		v.paint = v.paintLive = v.paintFast = () => {};
		function at(s, bytes) {
			c.t = start + s * 1000;
			c.bytes.eth0 = c.bytes[A] = c.bytes.lan1 = bytes;
			c.bytes[B] = 2000 * s;
		}
		const read = () => [ st.uplinkRate?.rx, st.staRates[A]?.rx, st.devRates.lan1?.rx ];
		const fast = () => Promise.all([ v.refreshFast(), v.refreshRates() ]);
		const holdFull = async () => {
			let release;
			REPLIES['luci.vantage.ports counters'] = () => new Promise(resolve => { release = resolve; });
			const pending = v.refresh();
			await flush();
			assert.equal(v.fetching, true);
			return async () => { release(null); await pending; assert.ifError(st.lastErr); };
		};
		at(0, 10000);
		await c.poll();
		await fast();
		at(2, 12000);
		await fast();
		assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
		await run({ at, read, fast, holdFull, st, poll: c.poll });
	}, { wan: true });
}

test('the full poll cannot reset an already recovered uplink, station or port a second time', () => overlappingRates(async ({ at, fast, poll, read, st }) => {
	at(4, 14000); await fast();
	at(5, 15000); await poll();
	at(6, 0); await fast();
	assert.deepEqual(read(), [ undefined, undefined, undefined ]);
	at(8, 2000); await fast();
	assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
	at(10, 4000); await fast(); await poll();
	assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
	assert.equal(st.staRates[B].rx, 16000);
	at(12, 7000); await fast();
	assert.deepEqual(read(), [ 12000, 12000, 12000 ]);
	at(14, 0); await fast();
	at(15, 500); await poll();
	assert.deepEqual(read(), [ undefined, undefined, undefined ]);
	at(16, 2000); await fast();
	assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
}));

test('a reset between full polls keeps a recovered rate even after the counter passes its old value', () => overlappingRates(async ({ at, fast, poll, read, st }) => {
	at(4, 14000); await fast();
	at(5, 15000); await poll();
	at(6, 0); await fast();
	at(8, 20000); await fast();
	at(10, 40000); await poll();
	assert.ok(Number.isNaN(st.clientHist[A].at(-1)[3]), 'no full-poll delta across the reset');
	assert.deepEqual(read(), [ 80000, 80000, 80000 ]);
}));

test('a full poll still waiting on the switch cannot undo a newer fast reset', () => overlappingRates(async ({ at, read, fast, holdFull, st }) => {
	at(4, 14000); await fast();
	at(5, 15000);
	const finish = await holdFull();
	at(6, 0); await fast();
	assert.deepEqual(read(), [ undefined, undefined, undefined ]);
	at(6.1, 100); await finish();
	assert.deepEqual(read(), [ undefined, undefined, undefined ]);
	assert.equal(st.staRates[B].rx, 16000);
	at(8, 2000); await fast();
	assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
}));

for (const order of [ 'fast first', 'full first' ]) test('late fast counters cannot override a reset or seed the next interval: ' + order, () =>
	overlappingRates(async ({ at, read, fast, holdFull, st }) => {
		let release;
		const held = new Promise(resolve => { release = resolve; });
		const device = REPLIES['network.device status'];
		REPLIES['network.device status'] = name => {
			const snapshot = device(name);
			return name ? held.then(() => snapshot) : snapshot;
		};
		at(4, 14000);
		const older = fast();
		at(5, 0);
		const finish = await holdFull();
		if (order === 'full first') await finish();
		at(5.1, 100); release(); await older;
		if (order === 'fast first') await finish();
		assert.deepEqual(read(), [ undefined, undefined, undefined ]);
		assert.ok(!st.fastPrev?.eth0 && !st.ratesPrev?.[A] && !st.ratesPrev?.['dev lan1']);
		assert.ok(st.staRates[B].rx > 0);
	}));

test('a full poll that sees a reset first cannot restore the old two-second rates', () => router(async c => {
	const v = c.self, st = v.st;
	REPLIES['file read'] = async () => 'cpu  ' + c.t / 100 + ' 0 0 ' + c.t / 10 + ' 0 0 0 0\n';
	global.window.setTimeout = () => 1;
	v.paintFast = () => {};
	const read = () => [ st.uplinkRate?.rx, st.staRates[A]?.rx, st.devRates.lan1?.rx ];
	const update = (ms, n) => {
		c.t += ms;
		c.bytes.eth0 = c.bytes[A] = c.bytes.lan1 = n;
	};
	update(0, 1000);
	await c.poll();
	for (const n of [ 3000, 5000 ]) {
		update(2000, n);
		await v.refreshFast(); await c.lane();
	}
	assert.deepEqual(read(), [ 8000, 8000, 8000 ]);
	update(1000, 0);
	await c.poll();
	assert.deepEqual(read(), [ undefined, undefined, undefined ]);
}, { wan: true }));

test('a half-reported port cannot seed a zero in the full or fast client poll', async () => {
	for (const fast of [ false, true ]) await router(async c => {
		const read = REPLIES['network.device status'];
		let partial = false;
		REPLIES['network.device status'] = async name => {
			const x = await read(name);
			if (partial && (!name || name === 'lan1')) delete (name ? x : x.lan1).statistics.tx_bytes;
			return x;
		};
		c.pick = fast ? '2' : '5';
		await c.poll();
		const step = async bytes => {
			c.t += fast ? 2000 : 5000;
			c.bytes.lan1 = bytes;
			if (fast) await c.lane(); else await c.poll();
			return fast ? c.self.st.laneRates['dev lan1'] : c.self.st.devRates.lan1;
		};
		await step(1000);
		assert.ok((await step(3000)).tx > 0);
		partial = true;
		assert.equal(await step(5000), undefined);
		partial = false;
		assert.equal(await step(7000), undefined, 'first complete reading is a baseline');
		assert.deepEqual(await step(9000), fast ? { rx: 8000, tx: 24000 } : { rx: 3200, tx: 9600 });
	});
});

test('a fast client reset clears station and port rates even when nobody else has a rate', async () => {
	for (const mixed of [ false, true ]) await router(async c => {
		await c.poll();
		const st = c.self.st;
		const step = async (ms, n) => {
			c.t += ms;
			c.bytes[A] = c.bytes.lan1 = n;
			c.bytes[B] = mixed ? c.bytes[B] + 3000 : n;
			await c.lane();
			return [ st.staRates[A]?.rx, c.self.listRate(c.host(HOST))?.rx, st.staRates[B]?.rx ];
		};
		await step(2000, 100);
		assert.deepEqual(await step(2000, 2100), [ 8000, 8000, mixed ? 12000 : 8000 ]);
		assert.deepEqual(await step(2000, 0), [ undefined, undefined, mixed ? 12000 : undefined ]);
		assert.deepEqual(c.painted, [ 'paintClients', 'paintTalkers' ]);
		assert.deepEqual(await step(2000, 0), [ 0, 0, mixed ? 12000 : 0 ]);
	});
});

test('a fast uplink reset clears the display without adding a chart point, including a subtracted VLAN', () => router(async c => {
	const v = c.self, st = v.st;
	await c.poll();
	v.paintFast = () => { c.painted.push('uplink'); };
	v.m.uplink.minus = [ 'eth0.1' ];
	REPLIES['file read'] = async () => 'cpu  ' + c.t / 100 + ' 0 0 ' + c.t / 10 + ' 0 0 0 0\n';
	global.window.setTimeout = () => 1;
	async function sample(dt, dev, vlan) {
		c.t += dt;
		Object.assign(c.bytes, { eth0: dev, 'eth0.1': vlan });
		await v.refreshFast();
		return st.uplinkRate?.rx;
	}
	await sample(2000, 1000, 500);
	assert.equal(await sample(2000, 4000, 1500), 8000);
	assert.equal(await sample(0, 4000, 1500), 8000, 'duplicate');
	c.painted = [];
	assert.equal(await sample(2000, 7000, 0), undefined, 'VLAN reset');
	assert.deepEqual(c.painted, [ 'uplink' ]);
	assert.equal(st.hist.net['up:wan'].length, 1);
	assert.equal(await sample(2000, 10000, 1000), 8000);
	assert.equal(await sample(2000, 0, 1200), undefined, 'device reset');
	assert.equal(st.hist.net['up:wan'].length, 2);
	assert.equal(await sample(2000, 0, 1200), 0);
}, { wan: true }));

test('a reset of every device, station and tunnel clears the old rates until the next sample', () => router(async c => {
	c.pick = '5';
	const st = c.self.st;
	const wg = require('../dev/e2e/harness').makeFixtures({ tick: 1 }, { scenario: 'router' }).wg;
	async function sample(dt, bytes) {
		c.t += dt;
		for (const k in c.bytes) c.bytes[k] = bytes;
		for (const peer of wg.wg0.peers) peer.transfer_rx = peer.transfer_tx = String(bytes);
		const raw = await c.self.fetch();
		c.self.ingest({ ...raw, wg: { at: c.t, reply: wg } });
		return [ st.devRates.eth0, st.staRates[A], st.uplinkRate, ...Object.values(st.wgRates) ].map(v => v?.rx);
	}
	await sample(0, 100);
	assert.deepEqual(await sample(5000, 5100), [ 8000, 8000, 8000, 8000 ]);
	assert.deepEqual(await sample(0, 5100), [ 8000, 8000, 8000, 8000 ], 'duplicate');
	assert.deepEqual(await sample(5000, 0), [ undefined, undefined, undefined ], 'no fabricated zero or old rate');
	assert.deepEqual(await sample(5000, 0), [ 0, 0, 0, 0 ], 'measured zero');
}, { wan: true }));

test('client rates every 2 s: from the poll\'s clients to the lane\'s rates, two networks and a port; the poll keeps its own sums and history', () => router(async c => {
	await c.poll();
	assert.deepEqual(c.self.m.clients.map(x => [ x.mac, x.ifname ]), [ [ A, 'wl0' ], [ B, 'wl1' ] ]);
	/* 2 s on: the lane's first sample, a baseline */
	c.t += 2000;
	Object.assign(c.bytes, { [A]: 2000, [B]: 4000, lan1: 1000, lan2: 5000 });
	assert.deepEqual(await c.lane(), [ 'assoc wl0', 'assoc wl1', 'dev lan1' ], 'the stations\' networks and the port with a host alone; not the shared port');
	assert.equal(c.self.ratesLive(), true);
	assert.deepEqual([ c.self.st.staRates[A], c.painted ], [ undefined, [] ], 'one sample: no rate, nothing painted');
	/* 2 s on: rates over the lane's own two samples */
	c.t += 2000;
	Object.assign(c.bytes, { [A]: 4000, [B]: 8000, lan1: 2000 });
	await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 });
	assert.deepEqual(c.self.st.staRates[B], { rx: 16000, tx: 32000 });
	assert.deepEqual(c.self.st.devRates.lan1, { rx: 4000, tx: 12000 });
	assert.deepEqual(c.self.listRate(c.host(HOST)), { rx: 4000, tx: 12000 }, 'the Clients list\'s rate of the host alone on lan1');
	assert.equal(c.self.sortValue(c.client(B), 'live'), 48000);
	assert.deepEqual(c.self.st.talkers.map(x => [ x.mac, x.total ]), [ [ B, 48000 ], [ A, 24000 ], [ HOST, 16000 ] ], 'Top talkers by the same rates');
	assert.deepEqual(c.painted, [ 'paintClients', 'paintTalkers' ], 'the list and Top talkers; no client\'s details are open');
	/* 1 s on: the full poll, over its own 5 s; A faster in that last second, B idle */
	c.t += 1000;
	Object.assign(c.bytes, { [A]: 7000, wl0: 8000 });
	await c.poll();
	const last = c.self.st.clientHist[A].slice(-1)[0];
	assert.deepEqual(last.slice(1), [ 50, 22400, 11200 ], 'the history: the poll\'s own rate, over its 5 s');
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'shown: the lane\'s, a second old');
	assert.deepEqual(c.self.st.ssidRates.wl0, { rx: 12800, tx: 38400 }, 'a network\'s traffic: its full-poll counters, not the lane\'s');
	assert.deepEqual(c.self.st.devRates.lan1, { rx: 4000, tx: 12000 }, 'the port: the lane\'s');
	assert.deepEqual(c.self.st.devRates.lan2, { rx: 8000, tx: 24000 }, 'a port the lane does not read: the poll\'s');
	/* a failed call: no rate across it; the other network goes on */
	c.t += 1000;
	c.fail.wl1 = true;
	Object.assign(c.bytes, { [A]: 9000, [B]: 10000 });
	await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 20000, tx: 40000 }, 'A: 5000 bytes since the lane\'s sample at 4 s');
	c.t += 2000;
	c.fail.wl1 = false;
	Object.assign(c.bytes, { [A]: 9000, [B]: 12000 });
	await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 0, tx: 0 });
	assert.deepEqual(c.self.st.staRates[B], { rx: 16000, tx: 32000 }, 'B\'s last stands: its first sample since');
	c.t += 2000;
	c.bytes[B] = 13000;
	await c.lane();
	assert.deepEqual(c.self.st.staRates[B], { rx: 4000, tx: 8000 }, 'then over two samples of its own');
	/* a client's details open: they follow too */
	c.self.ui.drawer = { kind: 'client', id: A };
	c.t += 2000;
	await c.lane();
	assert.deepEqual(c.painted, [ 'paintClients', 'paintTalkers', 'paintDrawer' ]);
	c.self.ui.drawer = { kind: 'radio', id: 'radio0' };
	c.t += 2000;
	await c.lane();
	assert.deepEqual(c.painted, [ 'paintClients', 'paintTalkers' ], 'a radio\'s are the poll\'s');
}));

test('client rates: not picked, under another theme, Low-power router or a hidden tab ask nothing; the poll\'s rates are shown at once; back, no rate over the gap', async () => {
	for (const [ what, set, undo ] of [ [ 'every 5 s', c => { c.pick = '5'; }, c => { c.pick = '2'; } ], [ 'another theme', c => { c.pick = null; }, c => { c.pick = '2'; } ],
		[ 'Low-power router', c => { c.low = true; }, c => { c.low = false; } ], [ 'a hidden tab', c => { c.hidden = true; }, c => { c.hidden = false; } ] ]) await router(async c => {
		await c.poll();
		c.t += 2000; c.bytes[A] = 2000; await c.lane();
		c.t += 2000; c.bytes[A] = 4000; await c.lane();
		assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, what + ': the lane rated');
		set(c);
		c.t += 1000; c.bytes[A] = 9000;
		assert.deepEqual(await c.lane(), [], what + ': no call');
		/* a hidden tab runs no full poll either (refresh) */
		if (what !== 'a hidden tab') {
			await c.poll();
			assert.deepEqual(c.self.st.staRates[A], { rx: 14400, tx: 28800 }, what + ': the poll\'s own rate, over its 5 s, at once');
		}
		undo(c);
		c.t += 6000; c.bytes[A] = 60000;
		assert.equal(c.self.ratesLive(), false);
		assert.equal((await c.lane()).length, 3, what + ': back');
		assert.equal(c.self.st.laneRates[A], undefined, what + ': a baseline first, not a rate over the gap');
		c.t += 2000; c.bytes[A] = 62000;
		await c.lane();
		assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, what + ': then the lane\'s');
	});
});

test('client rates: a slow answer makes the next wait ten times as long, the poll rates meanwhile; one call at a time', () => router(async c => {
	await c.poll();
	c.t += 2000; await c.lane();
	c.t += 2000; c.bytes[A] = 2000; await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 });
	/* asked 1.4 s on, the answer takes a second: the lane waits 10 s from it */
	c.t += 1400; c.slow = 1000; c.bytes[A] = 4000;
	await c.lane();
	assert.equal(Math.round(c.self.st.staRates[A].rx), 6667, 'that answer is still taken, by when it came');
	for (const ms of [ 2000, 2000 ]) {
		c.t += ms;
		assert.deepEqual(await c.lane(), [], 'waiting');
	}
	c.t += 2000;
	assert.equal(c.self.ratesLive(), false, 'three periods without an answer: the poll rates them');
	c.bytes[A] = 50000;
	await c.poll();
	assert.equal(Math.round(c.self.st.staRates[A].rx), Math.round(50000 * 8 / 12.4), 'the poll\'s own, over its last two');
	for (const ms of [ 2000, 1999 ]) {
		c.t += ms;
		assert.deepEqual(await c.lane(), [], 'still waiting');
	}
	c.t += 1;
	assert.deepEqual(await c.lane(), [ 'assoc wl0', 'assoc wl1', 'dev lan1' ], 'asked again once the wait is over');
	assert.equal(c.self.st.laneRates[A], undefined, 'starting over');
	/* an answer of 500 ms makes no wait */
	c.t += 2000; c.slow = 500; await c.lane();
	c.t += 2000;
	assert.equal((await c.lane()).length, 3);
	/* one call at a time */
	const held = [], assoc = REPLIES['iwinfo assoclist'];
	REPLIES['iwinfo assoclist'] = d => { c.asked.push('assoc ' + d); return new Promise(r => { held.push(r); }); };
	c.asked = [];
	c.t += 2000;
	const first = c.self.refreshRates(), second = c.self.refreshRates();
	assert.equal(first, second, 'the call out is the one');
	assert.deepEqual(c.asked.filter(a => /assoc/.test(a)), [ 'assoc wl0', 'assoc wl1' ]);
	held.forEach(r => r([]));
	await first;
	REPLIES['iwinfo assoclist'] = assoc;
	c.t += 2000;
	assert.equal((await c.lane()).length, 3, 'and the next after it');
}));

test('client rates: no port where a switch chip counts, nor a line\'s or a shared one; no paired access point\'s client; at most 16 calls', () => router(async c => {
	await c.poll();
	const want = () => c.self.ratesWant(c.self.m);
	assert.deepEqual([ want().ifs, want().ports ], [ [ 'wl0', 'wl1' ], [ 'lan1' ] ]);
	/* a switch chip's counters on this page: the ports are the poll's alone */
	c.self.hwGot = true;
	assert.deepEqual(want().ports, []);
	c.self.st.laneRates = { 'dev lan1': { rx: 1, tx: 1 } };
	c.self.st.ratesAt = c.t;
	const before = c.self.st.devRates.lan1;
	c.self.overRates(c.self.m);
	assert.equal(c.self.st.devRates.lan1, before, 'and none of the lane\'s is shown for them');
	c.self.hwGot = false;
	/* the port's counters the chip's in the last poll */
	c.self.st.devPrev.lan1 = Object.assign({}, c.self.st.devPrev.lan1, { src: 'switch' });
	assert.deepEqual(want().ports, []);
	c.self.st.devPrev.lan1 = Object.assign({}, c.self.st.devPrev.lan1, { src: null });
	/* a line's port, a host whose port carries other networks' traffic, a paired access point's */
	const m = c.self.m, host = c.host(HOST);
	m.uplinks = [ { port: 'lan1' } ];
	assert.deepEqual(want().ports, [], 'a line\'s port');
	m.uplinks = [];
	host.mixed = true;
	assert.deepEqual(want().ports, [], 'mixed');
	host.mixed = false;
	host.ap = { id: 'ap1', rate: null };
	c.client(A).ap = { id: 'ap1', rate: null };
	assert.deepEqual([ want().ifs, want().ports ], [ [ 'wl1' ], [] ], 'a paired access point\'s client: its own report');
	delete host.ap; delete c.client(A).ap;
	/* a station on a VLAN's interface: that interface */
	c.client(B).vlanIf = 'wl1.3';
	assert.deepEqual(want().ifs, [ 'wl0', 'wl1.3' ]);
	/* sixteen calls at most, interfaces first */
	for (let i = 0; i < 20; i++) m.clients.push({ mac: '02:00:5e:00:00:' + (16 + i).toString(16), ifname: 'w' + i, vlanIf: null });
	const w = want();
	assert.deepEqual([ w.ifs.length, w.ports.length ], [ 16, 0 ]);
	assert.equal(w.on[A], 'wl0');
}));

/* Qualcomm's qcawificfg80211 (stationCounters): iwinfo gives its stations
   0 bytes, and the poll takes the driver's from luci.vantage stations.
   Such a station is the poll's: the lane reads iwinfo alone, so it asks
   nothing of that interface and shows no 0 of iwinfo's for it, however
   many steps it runs, nor after a poll whose call for the driver's failed */
const Q = '00:00:5e:00:53:41';
function qualcomm(c) {
	const ifc = n => ({ ifname: n, section: n, config: { mode: 'ap', ssid: 'S-' + n } });
	REPLIES['luci.vantage wireless'] = () => Promise.resolve({
		wifi0: { up: false, pending: false, disabled: false, source: 'config', config: { band: '5g' }, interfaces: [ ifc('ath0') ] },
		radio0: { up: true, config: { band: '5g' }, interfaces: [ ifc('wl0') ] } });
	const iw = REPLIES['iwinfo assoclist'];
	REPLIES['iwinfo assoclist'] = device => {
		if (device !== 'ath0') return iw(device);
		c.asked.push('assoc ath0');
		return Promise.resolve([ { mac: Q.toUpperCase(), signal: -50, rx: { bytes: 0 }, tx: { bytes: 0 } } ]);
	};
	REPLIES['luci.vantage stations'] = () => c.fail.stations ? Promise.reject(new Error('RPCError')) : Promise.resolve({ [Q]: { rx_bytes: c.bytes[Q], tx_bytes: 2 * c.bytes[Q] } });
	c.bytes[Q] = 1000;
}
const assocs = asked => asked.filter(a => /^assoc /.test(a));

test('client rates: a station whose bytes the driver gives keeps the poll\'s rate; the lane leaves its interface alone, also after a poll whose call failed', () => router(async c => {
	qualcomm(c);
	const t0 = c.t;
	await c.poll();
	c.t = t0 + 5000; c.bytes[Q] = 11000; c.bytes[A] = 5000;
	await c.poll();
	assert.equal(c.client(Q).bytesFrom, 'driver');
	assert.deepEqual(c.self.st.staRates[Q], { rx: 16000, tx: 32000 }, 'the poll: the driver\'s counters');
	for (const ms of [ 6000, 8000 ]) {
		c.t = t0 + ms; c.bytes[A] += 2000;
		assert.deepEqual(assocs(await c.lane()), [ 'assoc wl0' ], 'its interface not asked');
	}
	c.t = t0 + 10000; c.bytes[Q] = 21000; c.bytes[A] += 2000;
	await c.poll();
	for (const ms of [ 12000, 14000 ]) {
		c.t = t0 + ms; c.bytes[A] += 2000;
		assert.deepEqual(assocs(await c.lane()), [ 'assoc wl0' ]);
	}
	assert.deepEqual([ c.self.st.staRates[Q], c.self.st.staRates[A] ], [ { rx: 16000, tx: 32000 }, { rx: 8000, tx: 16000 } ],
		'four steps of the lane on: the driver\'s station the poll\'s, the other the lane\'s');
	/* a poll whose call for the driver's counters failed: iwinfo's 0, from a source the station did not
	   have, so no rate (the poll's rule); the lane still leaves it alone: never iwinfo's 0 shown */
	c.fail.stations = true;
	c.t = t0 + 15000;
	await c.poll();
	assert.equal(c.client(Q).bytesFrom, null);
	for (const ms of [ 16000, 18000 ]) {
		c.t = t0 + ms; c.bytes[A] += 2000;
		assert.deepEqual(assocs(await c.lane()), [ 'assoc wl0' ], 'its interface the poll\'s for the page');
		assert.equal(c.self.st.staRates[Q], undefined, 'no rate, not 0 and 0');
	}
	c.fail.stations = false;
	c.t = t0 + 20000; c.bytes[Q] = 41000;
	await c.poll();
	c.t = t0 + 25000; c.bytes[Q] = 51000;
	await c.poll();
	assert.deepEqual(c.self.st.staRates[Q], { rx: 16000, tx: 32000 }, 'the driver\'s again, from its second poll');
}));

/* The other way round: the poll's first call for the driver's counters
   failed, so the station read iwinfo's (0) and the lane took it; the next
   poll has the driver's. The lane's rate of iwinfo's counters is not shown
   for it, and its interface is the poll's from then on */
test('client rates: a station whose counters change source between polls: the lane\'s rate of the old source is not shown, and the lane leaves it', () => router(async c => {
	qualcomm(c);
	const t0 = c.t;
	c.fail.stations = true;
	await c.poll();
	assert.equal(c.client(Q).bytesFrom, null);
	for (const ms of [ 2000, 4000 ]) {
		c.t = t0 + ms;
		assert.deepEqual(assocs(await c.lane()).sort(), [ 'assoc ath0', 'assoc wl0' ], 'iwinfo\'s, as the poll had them');
	}
	assert.deepEqual(c.self.st.laneRates[Q], { rx: 0, tx: 0 });
	c.fail.stations = false;
	c.t = t0 + 5000; c.bytes[Q] = 11000;
	await c.poll();
	assert.equal(c.client(Q).bytesFrom, 'driver');
	assert.equal(c.self.st.staRates[Q], undefined, 'the driver\'s from this poll: started over, and not the lane\'s 0 of iwinfo\'s');
	c.t = t0 + 6000;
	assert.deepEqual(assocs(await c.lane()), [ 'assoc wl0' ], 'its interface the poll\'s from now on');
	c.t = t0 + 10000; c.bytes[Q] = 21000;
	await c.poll();
	assert.deepEqual(c.self.st.staRates[Q], { rx: 16000, tx: 32000 });
}));

/* A station that goes to another interface of this router between two
   lane steps: a new association, whose counters are no continuation of
   the old one's. A lane sample is of one interface (counterId): the first
   on the new one starts over, the next gives a rate; and the lane's rate
   from the old one is not shown once the poll lists it on the new one */
test('client rates: a station that roams between wl0 and wl1 between two lane steps: no rate from two associations, then one from the new interface', () => router(async c => {
	const on = { [A]: 'wl0', [B]: 'wl1' };
	const sta = mac => ({ mac: mac.toUpperCase(), signal: -50, rx: { bytes: c.bytes[mac] }, tx: { bytes: 2 * c.bytes[mac] } });
	REPLIES['iwinfo assoclist'] = device => { c.asked.push('assoc ' + device); return Promise.resolve([ A, B ].filter(mac => on[mac] === device).map(sta)); };
	const t0 = c.t;
	await c.poll();
	c.t = t0 + 2000; c.bytes[A] = 2000; await c.lane();
	c.t = t0 + 4000; c.bytes[A] = 4000; await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'on wl0');
	/* to wl1, where this association's counters happen to be larger than the old one's */
	on[A] = 'wl1'; c.bytes[A] = 50000;
	c.t = t0 + 5000;
	await c.poll();
	assert.equal(c.client(A).ifname, 'wl1');
	c.t = t0 + 6000; c.bytes[A] = 52000;
	await c.lane();
	assert.equal(c.self.st.laneRates[A], undefined, 'no rate of wl1\'s counters against wl0\'s (192 kbit/s)');
	c.t = t0 + 8000; c.bytes[A] = 54000;
	await c.lane();
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'then one of two readings on wl1');
	/* back to wl0, a new association again, smaller: the poll has no rate for it, and the lane's of wl1 is not shown */
	for (const ms of [ 10000, 12000 ]) { c.t = t0 + ms; c.bytes[A] += 2000; await c.lane(); }
	assert.deepEqual(c.self.st.laneRates[A], { rx: 8000, tx: 16000 });
	on[A] = 'wl0'; c.bytes[A] = 300;
	c.t = t0 + 13000;
	await c.poll();
	assert.deepEqual([ c.client(A).ifname, c.self.ratesLive() ], [ 'wl0', true ]);
	assert.equal(c.self.st.staRates[A], undefined, 'not wl1\'s rate for a station now on wl0');
}));

/* The same for the poll alone, without the 2 s lane: its rate of a
   station is of one interface too. The first poll that lists it on
   another one starts it over, the next gives a rate */
test('client rates, the poll alone: a station that roams between wl0 and wl1 between two polls gets no rate from two associations', () => router(async c => {
	c.pick = '5';
	const on = { [A]: 'wl0', [B]: 'wl1' };
	const sta = mac => ({ mac: mac.toUpperCase(), signal: -50, rx: { bytes: c.bytes[mac] }, tx: { bytes: 2 * c.bytes[mac] } });
	REPLIES['iwinfo assoclist'] = device => Promise.resolve([ A, B ].filter(mac => on[mac] === device).map(sta));
	const step = async bytes => { c.t += 5000; Object.assign(c.bytes, bytes); await c.poll(); };
	await c.poll();
	await step({ [A]: 5000, [B]: 5000 });
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'on wl0');
	/* to wl1, where this association's counters happen to be larger than the old one's */
	on[A] = 'wl1';
	await step({ [A]: 50000, [B]: 10000 });
	assert.equal(c.client(A).ifname, 'wl1');
	assert.equal(c.self.st.staRates[A], undefined, 'no rate of wl1\'s counters against wl0\'s (72 kbit/s)');
	assert.deepEqual(c.self.st.staRates[B], { rx: 8000, tx: 16000 }, 'the station that stayed keeps its rate');
	await step({ [A]: 55000, [B]: 15000 });
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'then one of two readings on wl1');
}));

/* A poll that rates no station keeps the rates it had. Alone on the
   router, a station that moved is such a poll: its rate on the old
   interface is not shown for the new one, nor drawn */
test('client rates, the poll alone: the only station roams from wl0 to wl1: its rate on wl0 is not kept for wl1', () => router(async c => {
	c.pick = '5';
	let on = 'wl0';
	REPLIES['iwinfo assoclist'] = device => Promise.resolve(device === on ? [ { mac: A.toUpperCase(), signal: -50, rx: { bytes: c.bytes[A] }, tx: { bytes: 2 * c.bytes[A] } } ] : []);
	const step = async bytes => { c.t += 5000; c.bytes[A] = bytes; await c.poll(); };
	await c.poll();
	await step(5000);
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'on wl0');
	on = 'wl1';
	await step(50000);
	assert.equal(c.client(A).ifname, 'wl1');
	assert.equal(c.self.st.staRates[A], undefined, 'no rate from wl0 shown on wl1');
	const last = c.self.st.clientHist[A].slice(-1)[0];
	assert.ok(Number.isNaN(last[2]) && Number.isNaN(last[3]), 'and none drawn');
	await step(55000);
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'then one of two readings on wl1');
}));

test('client rates, the poll alone: the only station comes from a paired access point: the rate that one counted is not kept for its first reading here', () => router(async c => {
	c.pick = '5';
	let here = false;
	REPLIES['iwinfo assoclist'] = device => Promise.resolve(here && device === 'wl0' ? [ { mac: A.toUpperCase(), signal: -50, rx: { bytes: c.bytes[A] }, tx: { bytes: 2 * c.bytes[A] } } ] : []);
	const step = async bytes => { c.t += 5000; c.bytes[A] = bytes; await c.poll(); };
	await c.poll();
	await step(0);
	/* as the access point's report left it (noteRates: theirs), the station not yet heard here */
	c.self.st.staRates[A] = { rx: 9000, tx: 72000 };
	here = true;
	await step(5000);
	assert.equal(c.client(A).ifname, 'wl0');
	assert.equal(c.self.st.staRates[A], undefined, 'no reading here before this one: no rate');
	await step(10000);
	assert.deepEqual(c.self.st.staRates[A], { rx: 8000, tx: 16000 }, 'then one of two readings here');
}));

/* Per-device traffic (luci-app-vantage-traffic) follows the pick saved for
   every browser: its plugin reads every 2 s where a read is quick enough.
   The lane asks it then, never waiting for it, and its answer is taken in
   and shown when it comes; a host sharing a port is rated by the plugin's
   own reads (their at), so a slower plugin shows its pace, and never a
   rate made up over 2 s */
test('client rates every 2 s, per-device traffic: asked at the lane\'s pace where the plugin reads every 2 s; a host sharing a port rated by its reads, shown when they come', () => router(async c => {
	await c.poll();
	assert.deepEqual([ c.calls, c.self.m.uplinks.map(x => x.iface) ], [ 1, [ 'wan' ] ], 'the poll asked, with its slow part');
	const s1 = () => c.self.trafficRate(c.host(S1));
	assert.ok(c.host(S1).shared && s1() === null, 'one read: no rate');
	/* 2 s on: the lane takes in the poll's answer, the first read, then asks at its own pace */
	c.t += 2000;
	c.bytes[S1] = 2000;
	await c.lane();
	assert.deepEqual([ c.calls, c.self.st.traffic.every, c.self.st.trafficAt ], [ 2, 2000, 1.8e12 + 2000 ], 'the poll\'s answer taken in first; it reads every 2 s, under the poll\'s 5 s: asked, a new read');
	assert.deepEqual(s1(), { rx: 8000, tx: 24000 }, 'the lane\'s answer shown when it came: 2000 bytes over 2 s');
	assert.ok(c.painted.includes('paintClients'), 'the list painted');
	c.t += 2000;
	c.bytes[S1] = 6000;
	await c.lane();
	assert.deepEqual([ c.calls, c.reads, s1() ], [ 3, 3, { rx: 16000, tx: 48000 } ]);
	assert.deepEqual(c.self.listRate(c.host(S1)), s1(), 'the Clients list\'s rate');
	assert.equal(c.self.trafficEvery(), 'Through this router, from its connection tracking (read every 2 s)');
	/* the full poll in between: the plugin answers its last read; nothing for the poll to take, nothing lost */
	c.t += 1000;
	await c.poll();
	assert.deepEqual([ c.calls, c.reads, c.self.trafficGot, s1() ], [ 4, 3, undefined, { rx: 16000, tx: 48000 } ]);
	c.t += 1000;
	c.bytes[S1] = 10000;
	await c.lane();
	assert.deepEqual([ c.reads, s1() ], [ 4, { rx: 16000, tx: 48000 } ], 'the next read, 2 s after the last');
}, { wan: true, traffic: true }));

test('client rates every 2 s, per-device traffic: a slower plugin shows its own pace; at 5 s the lane leaves it to the poll; Low-power router and every 5 s take answers at the poll, as before', async () => {
	/* a read of 330 ms: the plugin reads every 3.3 s, the lane asks each tick, the rate is over the reads' own span */
	await router(async c => {
		c.plugin.every = 3300;
		await c.poll();
		const steps = [];
		for (let i = 1; i <= 4; i++) {
			c.t += 2000;
			c.bytes[S1] = 1000 * 2 * i;
			await c.lane();
			steps.push([ c.calls, c.reads, c.self.st.trafficAt - 1.8e12, c.self.trafficRate(c.host(S1)) ]);
		}
		assert.deepEqual(steps, [ [ 2, 1, 0, null ], [ 3, 2, 4000, { rx: 8000, tx: 24000 } ], [ 4, 2, 4000, { rx: 8000, tx: 24000 } ], [ 5, 3, 8000, { rx: 8000, tx: 24000 } ] ],
			'asked every 2 s, a new read every 4 s: rated over 4 s, never over 2');
		assert.equal(c.self.trafficEvery(), 'Through this router, from its connection tracking (read every 3 s)');
	}, { wan: true, traffic: true });
	/* the plugin at 5 s (the pick not saved for every browser, or a read too slow for 2 s): only the poll asks */
	await router(async c => {
		c.plugin.every = 5000;
		await c.poll();
		for (let i = 0; i < 4; i++) { c.t += 2000; await c.lane(); }
		assert.equal(c.calls, 1, 'the lane asks nothing of it');
		assert.equal(c.self.st.traffic.every, 5000);
	}, { wan: true, traffic: true });
	/* Low-power router, and every 5 s: no call from the lane, and an answer waits for the next poll */
	for (const [ what, set ] of [ [ 'Low-power router', c => { c.low = true; } ], [ 'every 5 s', c => { c.pick = '5'; } ] ]) await router(async c => {
		set(c);
		await c.poll();
		c.t += 2000; c.bytes[S1] = 2000;
		await c.lane();
		assert.deepEqual([ c.calls, c.self.st.traffic ], [ 1, null ], what + ': the poll\'s answer not taken in yet');
		/* the next slow poll: every 30 s with Low-power router */
		const next = c.low ? 30000 : 3000;
		c.t += next;
		await c.poll();
		assert.equal(c.self.st.trafficAt, 1.8e12, what + ': taken in by that poll, as before');
		assert.deepEqual([ c.calls, c.self.trafficGot && c.self.trafficGot.at ], [ 2, 1.8e12 + 2000 + next ], what + ': and its own answer, come since, waits for the next poll');
	}, { wan: true, traffic: true });
	/* without the add-on's group: never asked */
	await router(async c => {
		await c.poll();
		for (let i = 0; i < 3; i++) { c.t += 2000; await c.lane(); }
		assert.equal(c.calls, 0);
	}, { wan: true });
});

test('client rates and a walk test both every 2 s: each station list read once, the walk takes its reading from the lane (#306)', () => router(async c => {
	await c.poll();
	const walk = load('vantage.walk');
	global.L.require = async name => { assert.equal(name, 'vantage.walk'); return walk; };
	assert.equal(await c.self.loadWalk(), true);
	const w = c.self.walk = walk.create(A, 'abcd1234', c.t);
	walk.take(w, { at: c.t, began: c.t - 60000, signal: -55, src: { ap: '', name: '', band: '5g', channel: null, ssid: 'S-wl0' } }, 15000);
	w.fast = true;
	/* a full poll began with this one (walkFullDue: the lane leaves its ticks alone) */
	c.self.fullAt = c.t;
	c.t += 2000;
	c.asked = [];
	await c.self.refreshWalk();
	await flush();
	assert.deepEqual(c.asked, [], 'no read of its own');
	assert.deepEqual(await c.lane(), [ 'assoc wl0', 'assoc wl1', 'dev lan1' ], 'the lane\'s own calls, none twice');
	assert.equal(w.samples.length, 2, 'a reading from the lane\'s answer');
	/* Client rates every 5 s: the walk reads on its own */
	c.pick = '5';
	c.t += 2000;
	c.asked = [];
	await c.self.refreshWalk();
	await flush();
	assert.deepEqual(c.asked, [ 'assoc wl0', 'assoc wl1' ]);
	assert.equal(w.samples.length, 3);
}));

test('client rates: the lane is registered with the fast lane, before the full poll, and its rules are where the spec says', () => {
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const fast = src.indexOf('poll.add(L.bind(this.refreshFast, this), FAST_S);');
	const lane = src.indexOf('poll.add(L.bind(this.refreshRates, this), FAST_S);');
	const full = src.indexOf('poll.add(L.bind(this.refresh, this), POLL_S);');
	assert.ok(fast > 0 && lane > fast && full > lane);
	assert.match(src, /var RATES_MAX = 16;\nvar RATES_SLOW_MS = 500;/);
	/* asks no plugin that starts a program, nor the traffic add-on, nor the collector */
	const body = src.slice(src.indexOf('\trefreshRates: function()'), src.indexOf('\tpaintRates: function()'));
	assert.deepEqual([ ...body.matchAll(/\b(call[A-Z]\w*)\(/g) ].map(m => m[1]).filter((k, i, a) => a.indexOf(k) === i), [ 'callAssoc', 'callDev' ]);
	const spec = fs.readFileSync(path.join(__dirname, '..', 'docs', 'SPEC.md'), 'utf8');
	assert.match(spec, /\*\*Client rates\*\* \(#178\)/);
});

test('shared WAN and LAN port (#166): restricted login, missing status, fast/slow/Low-power polling, source-change chart gaps and failover', async () => {
	const series = load('vantage.series');
	for (const mode of [ 'fast', 'poll', 'low' ]) await router(async c => {
		const v = c.self, st = v.st;
		c.low = mode === 'low';
		c.pick = mode === 'fast' ? '2' : '5';
		let offload = 'none', wanUp = true, uciConfigs = [], holdFast = null;
		let eth0Rx = 0, eth0Tx = 0, vlanRx = 0, vlanTx = 0, wanbRx = 0, wanbTx = 0;

		REPLIES['uci get'] = conf => { uciConfigs.push(conf); return Promise.resolve({}); };
		REPLIES['file read'] = async () => 'cpu  ' + Math.floor(c.t / 100) + ' 0 0 ' + Math.floor(c.t / 10) + ' 0 0 0 0\n';
		REPLIES['luci.vantage routes'] = () => offload === 'fail'
			? Promise.reject(new Error('routes unavailable'))
			: Promise.resolve(offload === 'legacy' ? { routes: [ { family: 4, dev: wanUp ? 'eth0' : 'eth2', metric: 0 } ] }
				: { routes: [ { family: 4, dev: wanUp ? 'eth0' : 'eth2', metric: 0 } ], offload });
		REPLIES['network.interface dump'] = () => Promise.resolve([
			{ interface: 'lan', up: true, proto: 'static', device: 'br-lan', l3_device: 'br-lan', 'ipv4-address': [ { address: '192.0.2.1', mask: 24 } ], route: [] },
			{ interface: 'wan', up: wanUp, proto: 'dhcp', device: 'eth0', l3_device: 'eth0', metric: 10,
				'ipv4-address': wanUp ? [ { address: '203.0.113.10', mask: 24 } ] : [],
				route: wanUp ? [ { target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1', metric: 10 } ] : [] },
			{ interface: 'wanb', up: true, proto: 'dhcp', device: 'eth2', l3_device: 'eth2', metric: 20,
				'ipv4-address': [ { address: '198.51.100.10', mask: 24 } ],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '198.51.100.1', metric: 20 } ] }
		]);
		const snap = () => ({
			eth0: { devtype: 'ethernet', up: true, carrier: wanUp, statistics: { rx_bytes: eth0Rx, tx_bytes: eth0Tx } },
			'eth0.1': { devtype: 'vlan', type: '8021q', parent: 'eth0', up: true, statistics: { rx_bytes: vlanRx, tx_bytes: vlanTx } },
			eth2: { devtype: 'ethernet', up: true, carrier: true, statistics: { rx_bytes: wanbRx, tx_bytes: wanbTx } },
			lan1: { statistics: { rx_bytes: 0, tx_bytes: 0 } }, lan2: { statistics: { rx_bytes: 0, tx_bytes: 0 } },
			wl0: { statistics: { rx_bytes: 0, tx_bytes: 0 } }, wl1: { statistics: { rx_bytes: 0, tx_bytes: 0 } },
			'br-lan': { type: 'bridge', 'bridge-members': [ 'eth0.1', 'lan1', 'lan2' ] }
		});
		REPLIES['network.device status'] = name => {
			const all = snap();
			if (!name) return Promise.resolve(all);
			if (holdFast) return new Promise(res => holdFast.push(() => res(all[name])));
			return Promise.resolve(all[name]);
		};
		global.window.setTimeout = () => 1;
		v.paintFast = () => {};
		v.paint = () => {};
		v.paintLive = () => {};

		const step = async (dt, dEthRx, dEthTx, dVlRx, dVlTx, dB = 0) => {
			c.t += dt;
			eth0Rx += dEthRx; eth0Tx += dEthTx; vlanRx += dVlRx; vlanTx += dVlTx;
			wanbRx += dB * 2; wanbTx += dB;
		};

		/* 1. Offload off: both download and upload reliable */
		await c.poll();
		if (mode === 'fast') {
			await step(2000, 3000, 3000, 1000, 2000);
			await v.refreshFast();
			await step(2000, 3000, 3000, 1000, 2000);
			await v.refreshFast();
			assert.deepEqual(st.uplinkRate, { rx: 8000, tx: 4000 }, mode + ': both directions measured on fast lane');
		} else {
			await step(mode === 'low' ? 10000 : 5000, 6000, 6000, 2000, 4000);
			await c.poll();
			assert.deepEqual(st.uplinkRate, mode === 'low' ? { rx: 3200, tx: 1600 } : { rx: 6400, tx: 3200 }, mode + ': both directions measured on full poll');
		}
		assert.ok(!uciConfigs.includes('firewall'), 'restricted login never reads uci firewall');

		/* 2. Switch to software flow offloading: late fast-lane reply ignored, fresh baseline, chart gap, download null, upload reliable (including 0) */
		let pending = null;
		if (mode === 'fast') {
			await step(2000, 3000, 3000, 1000, 2000);
			holdFast = [];
			pending = v.refreshFast();
		}
		offload = 'sw';
		if (mode === 'low') {
			/* Low-power 5s midpoint checkNetwork detects offload change immediately */
			v.inputAt = c.t;
			v.fullAt = c.t;
			await step(5000, 5000, 5000, 0, 4000);
			await v.refresh();
		} else {
			await step(5000, 5000, 5000, 0, 4000);
			await c.poll();
		}
		assert.equal(st.uplinkRate, null, mode + ': source change starts a fresh measurement');
		if (pending) {
			const gates = holdFast; holdFast = null;
			gates.forEach(f => f());
			await pending;
			assert.equal(st.uplinkRate, null, 'late pre-offload fast sample ignored');
		}

		/* Measured zero upload stays visible while download is null (Unavailable) */
		if (mode === 'fast') {
			await step(2000, 2000, 2000, 0, 2000);
			await v.refreshFast();
			assert.equal(st.uplinkRate, null, 'first fast sample after source change establishes baseline');
			await step(2000, 2000, 2000, 0, 2000);
			await v.refreshFast();
			assert.deepEqual(st.uplinkRate, { rx: null, tx: 0 }, 'measured zero upload kept visible on fast lane');
			await step(2000, 2500, 2500, 0, 2000);
			await v.refreshFast();
			assert.deepEqual(st.uplinkRate, { rx: null, tx: 2000 }, 'active upload measured while download stays null');
		} else {
			await step(5000, 4000, 4000, 0, 4000);
			await c.poll();
			assert.deepEqual(st.uplinkRate, { rx: null, tx: 0 }, mode + ': measured zero upload kept visible');
			await step(5000, 5000, 5000, 0, 4000);
			await c.poll();
			assert.deepEqual(st.uplinkRate, { rx: null, tx: 1600 }, mode + ': active upload measured while download stays null');
		}

		/* Verify chart trace has a gap on download and broken upload segments across the source change */
		const hist = st.hist.net['up:wan'];
		const upSegs = series.trace(hist, 2, c.t - 300000, c.t, 600, 100, 60000, x => 1 - x / 10000);
		assert.equal(upSegs.length, 2, mode + ': upload trace breaks cleanly across source change');
		const dnSegs = series.trace(hist, 1, c.t - 300000, c.t, 600, 100, 60000, x => 1 - x / 10000);
		assert.equal(dnSegs.length, 1, mode + ': download trace stops when unreliable without bogus points');

		/* 3. Missing offload status (failed routes call or legacy plugin without offload): shared port refuses unverified subtraction */
		for (const missing of [ 'fail', 'legacy' ]) {
			offload = missing;
			await step(5000, 5000, 5000, 0, 4000);
			await c.poll();
			assert.deepEqual(v.m.uplink.unreliable, { rx: 'unknown', tx: 'unknown' }, mode + ' ' + missing);
			assert.equal(st.uplinkRate, null, mode + ' ' + missing + ': clears rate when status is missing');
		}

		/* 4. Failover to dedicated port wanb (eth2): both directions reliable even under sw/missing offload */
		offload = 'sw';
		wanUp = false;
		await step(5000, 0, 0, 0, 0, 5000);
		await c.poll();
		assert.equal(v.m.uplink.iface, 'wanb');
		assert.equal(v.m.uplink.unreliable, null, 'dedicated backup WAN port is reliable in both directions');
		await step(5000, 0, 0, 0, 0, 5000);
		await c.poll();
		assert.deepEqual(st.uplinkRate, { rx: 16000, tx: 8000 }, mode + ': failover line measures both directions cleanly');
	});
});
