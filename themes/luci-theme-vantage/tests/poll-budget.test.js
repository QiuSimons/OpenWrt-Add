'use strict';
/* Count the dashboard's steady-state calls with the E2E fixtures, one
   minute after load. The clock drives the same callbacks as LuCI. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./luci-stub');
const { FNode, withFakeDom } = require('./dom-stub');
const { handleUbus } = require('../dev/e2e/harness');

async function dashboard(scenario, low, run, setup) {
	const before = { L: global.L, document: global.document, window: global.window };
	const now = Date.now, start = 1800000000000;
	const c = { t: 0, driftMs: 0, low, calls: [], change() {} };
	if (setup) setup(c);
	Date.now = () => start + c.t * 1000 + c.driftMs;
	global.document = { hidden: false, documentElement: { getAttribute: k => k === 'data-vt-power' && c.low ? 'low' : null } };
	global.window = { setTimeout: () => 1 };
	global.L = { env: {}, resolveDefault: (p, d) => p.catch(() => d) };
	const rpc = { declare: o => async (...args) => {
		const { object, method } = o;
		const params = Object.fromEntries((o.params || []).map((k, i) => [ k, args[i] ]));
		c.calls.push({ object, method, params });
		/* No add-ons, an AP with two radios and three networks, or a
		   router with a switch and a second WAN. */
		if (object === 'session' && (params.object || scenario !== 'summary')) return params.object ? false : { ubus: {} };
		const req = { params: [ '', object, method, params ] };
		const poll = 1 + c.t / 5;
		const state = { baseS: start / 1000 - 5, tick: poll };
		const { result } = handleUbus(req, state, { scenario, poll });
		let answer = result.length === 1 ? result[0] : result[1];
		if (object === 'file' && params.path === '/proc/stat') answer = { data: 'cpu  ' + (5000 + c.t * 25) + ' 0 0 ' + (8000 + c.t * 75) + ' 0 0 0 0\n' };
		if (object.startsWith('hostapd.'))
			answer = method === 'get_clients' ? { clients: {} } : { bssid: '02:00:5e:10:00:01' };
		if (scenario === 'ap' && method === 'wireless') {
			answer.radio0.interfaces.push(answer.radio2.interfaces[0]);
			delete answer.radio2;
		}
		await c.change(object, method, answer, params);
		if (o.expect) {
			const [ key, fallback ] = Object.entries(o.expect)[0];
			if (key) answer = answer?.[key];
			if (answer == null || typeof answer !== typeof fallback) answer = fallback;
		}
		return o.filter ? o.filter(answer) : answer;
	} };
	try {
		const view = load('view.vantage.overview', { rpc, view: { extend: x => x }, ui: { menu: { load: async () => null } }, poll: { active: () => true } });
		const v = c.view = Object.assign(Object.create(view), { paint() {}, paintLive() {}, paintFast() {}, resolveMore() {} });
		const raw = await v.fetch();
		v.initState({ raw });
		v.ingest(raw);
		v.el = {};
		v.inputAt = v.fullAt = Date.now();
		c.tick = async t => {
			c.t = t;
			c.calls = [];
			const jobs = [];
			if (t % 2 === 0) jobs.push(v.refreshFast(), v.refreshRates());
			if (t % 5 === 0) jobs.push(v.refresh());
			await Promise.all(jobs);
		};
		c.step = async t => {
			await c.tick(t);
			assert.ifError(v.st.lastErr);
			return c.calls;
		};
		await run(c, v);
	} finally {
		Date.now = now;
		Object.assign(global, before);
	}
}

test('poll budget: active two-radio dashboard, measured CPU and uplink, no fast calls after warm-up in Low-power', async t => {
	for (const low of [ false, true ]) await dashboard('ap', low, async (c, v) => {
		const calls = [];
		for (let s = 0; s <= 120; s++) {
			const batch = await c.step(s);
			if (s > 60) calls.push(...batch);
		}
		t.diagnostic((low ? 'Low-power' : 'Standard') + ': ' + calls.length + ' RPCs/min');
		assert.equal(v.cpuShown().pct, 25);
		assert.deepEqual(v.st.uplinkRate, { rx: 3520000, tx: 928000 });
		assert.equal(calls.filter(r => r.params.name === 'eth1').length, low ? 0 : 30);
		/* +1/min over the pre-#7 baseline for one idle luci.vantage proxies check */
		assert.equal(calls.length, low ? 107 : 265);
	});
});

test('proxies: polls every 15s (30s in Low-power) when active, every 60s when empty, and stops when hidden or absent (#7)', async () => {
	for (const low of [ false, true ]) await dashboard('proxies', low, async (c, v) => {
		const ticks = [];
		for (let s = 1; s <= 150; s++) {
			v.hiddenHero = s > 60 && s <= 120;
			const calls = await c.step(s);
			if (calls.some(r => r.object === 'luci.vantage' && r.method === 'proxies')) ticks.push(s);
		}
		/* Low-power takes a full sample every 10s, so unhiding at s=121 wakes on s=130 */
		assert.deepEqual(ticks, low ? [ 30, 60, 130 ] : [ 15, 30, 45, 60, 125, 140 ]);
	});
	await dashboard('ap', false, async (c, v) => {
		const ticks = [];
		for (let s = 1; s <= 120; s++) {
			const calls = await c.step(s);
			if (calls.some(r => r.object === 'luci.vantage' && r.method === 'proxies')) ticks.push(s);
		}
		assert.deepEqual(ticks, [ 60, 120 ], 'no suites running: checked once a minute');
	});
	await dashboard('proxies', false, async (c, v) => {
		assert.equal(v.proxiesOff, true, 'older plugin without suites stops further polls');
		const ticks = [];
		for (let s = 1; s <= 120; s++) {
			const calls = await c.step(s);
			if (calls.some(r => r.object === 'luci.vantage' && r.method === 'proxies')) ticks.push(s);
		}
		assert.deepEqual(ticks, []);
	}, c => {
		c.change = (object, method, data) => {
			if (object === 'luci.vantage' && method === 'proxies') delete data.suites;
		};
	});
	await dashboard('proxies', false, async (c, v) => {
		assert.notEqual(v.proxiesOff, true, 'a lost initial poll does not permanently disable proxies');
		const calls = await c.step(5);
		assert.ok(calls.some(r => r.object === 'luci.vantage' && r.method === 'proxies'), 'retries once the router answers');
		assert.ok(v.m.proxies.length > 0);
	}, c => {
		c.change = (object, method) => {
			if (c.t === 0 && (object === 'system' && method === 'info' || object === 'luci.vantage' && method === 'proxies'))
				throw new Error('router unreachable');
		};
	});
});

test('network summary: connection reads follow the full scheduler and stop for hidden paths (#344)', async () => {
	for (const low of [ false, true ]) await dashboard('summary', low, async (c, v) => {
		const reads = [], counts = [ 'count', 'max' ].map(x => '/proc/sys/net/netfilter/nf_conntrack_' + x);
		assert.deepEqual(v.connections, { count: 412, max: 4096 });
		for (let s = 1; s <= 150; s++) {
			v.hiddenHero = s > 60 && s <= 120;
			const calls = await c.step(s);
			const paths = calls.filter(r => r.object === 'file' && r.params.path !== '/proc/stat').map(r => r.params.path);
			if (paths.length) {
				assert.deepEqual(paths, counts);
				reads.push(s);
			}
		}
		assert.deepEqual(reads, low ? [ 30, 60, 150 ] : [ 15, 30, 45, 60, 125, 140 ]);
	});
});

for (const failing of [ 'thermal', 'wired', 'wireless', 'truncated', 'assoclist' ])
	test('Low-power: retry ' + failing + ' independently, bound persistent faults and recover', () => dashboard('ap', true, async (c, v) => {
		const observed = [];
		c.change = (object, method, data) => {
			if (c.t < 30 || c.t >= 150) return;
			if (method === failing) throw new Error('test timeout');
			if (method === 'wired' && failing === 'truncated') data.truncated = true;
		};
		for (let s = 5; s <= 150; s += 5) {
			const calls = await c.step(s);
			observed.push(...calls.map(q => [ s, q.method ]));
			if (s >= 30 && s < 150) {
				if (failing === 'thermal') assert.deepEqual(v.lastRaw.thermal, []);
				else assert.equal(v.lastRaw.clientsPartial, true, 'absence is inconclusive while ' + failing + ' is down');
			}
		}
		const ticks = m => [ ...new Set(observed.filter(([, method ]) => m === method).map(([ at ]) => at)) ];
		const failed = failing === 'truncated' ? 'wired' : failing;
		assert.ok(ticks(failed).includes(35), 'retry on the next five-second tick');
		for (const method of [ 'thermal', 'wired', 'wireless' ]) {
			if (method !== failed) assert.deepEqual(ticks(method), [ 30, 60, 90, 120, 150 ], method);
			else assert.ok(ticks(method).length <= 7, method + ' backed off');
		}
		assert.equal(ticks('dump').length, 30, 'link checks remain every five seconds');
		assert.equal(ticks('read').filter(s => s > 60 && s <= 120).length, 6, 'regular CPU ticks');
		assert.equal(v.lastRaw.clientsPartial, false);
		assert.ok(v.lastRaw.thermal.length);
	}));

test('Low-power: a new wired host cannot keep failed hint lookups hot indefinitely', () => dashboard('ap', true, async (c, v) => {
	const mac = '02:00:5e:13:00:99', calls = [];
	c.change = (object, method, data) => {
		if (c.t < 30) return;
		if (method === 'wired') data.hosts.push({ mac, port: 'lan1', bridge: 'br-lan', seen: 1 });
		if (method === 'getHostHints') {
			if (c.t < 150) throw new Error('test timeout');
			data[mac] = { name: 'study', ipaddrs: [] };
		}
	};
	for (let s = 5; s <= 165; s += 5) calls.push(...(await c.step(s)).map(x => [ s, x.method ]));
	const ticks = m => calls.filter(([, method ]) => method === m).map(([ at ]) => at);
	assert.deepEqual(ticks('getHostHints').filter(t => t <= 120), [ 30, 35, 60, 90, 120 ]);
	assert.equal(ticks('read').filter(s => s > 60 && s <= 120).length, 6);
	assert.equal(v.lastRaw.hints[mac].name, 'study');
	assert.deepEqual(ticks('getHostHints').filter(t => t >= 150), [ 150, 155, 160 ], 'resume all three successful lookups');
}));

const vlanBudgets = [ [ 4, 150, 12 ], [ 15, 480, 12 ], [ 16, 0, 36 ], [ 32, 0, 36 ] ];
for (const [ count, named, snapshots ] of vlanBudgets) test('uplink subtracts all ' + count + ' VLANs without exceeding the fast read budget', () =>
	dashboard('router', false, async (c, v) => {
		const reads = [];
		for (let s = 1; s <= 60; s++) {
			const calls = await c.step(s);
			const devices = calls.filter(r => r.object === 'network.device');
			assert.ok(devices.filter(d => d.params.name).length <= 16, 'bounded even on a wide trunk');
			assert.ok(devices.filter(d => !d.params.name).length <= 1, 'one snapshot on a shared poll tick');
			reads.push(...devices);
		}
		assert.equal(v.m.uplink.minus.length, count);
		assert.equal(reads.filter(r => r.params.name).length, named);
		assert.equal(reads.filter(r => !r.params.name).length, snapshots);
		const expected = { rx: 3520000 - count * 8000, tx: 928000 - count * 8000 };
		assert.deepEqual(v.st.uplinkRate, expected);
		const last = () => v.st.hist.net['up:' + v.m.uplink.iface].at(-1)[0];
		const at = last();
		await c.step(62);
		assert.equal(last(), at, 'one partial pair cannot produce a rate');
		assert.equal(v.st.uplinkRate, null, 'no stale display while subtraction is incomplete');
		await c.step(64);
		assert.equal(last(), at, 'do not subtract a delta from a fabricated zero');
		assert.equal(v.st.uplinkRate, null, 'wait for a fresh interval');
		await c.step(65);
		await c.step(66);
		assert.ok(last() > at);
		assert.deepEqual(v.st.uplinkRate, expected);
	}, c => {
		c.change = (object, method, data, params) => {
			for (let i = 0; i < count; i++) {
				const name = 'eth1.' + (10 + i);
				if (object === 'network.interface') data.interface.push({ interface: 'vl' + i, up: true, device: name, l3_device: name, proto: 'static' });
				if (object !== 'network.device') continue;
				const vlan = { up: true, parent: 'eth1', type: '8021q', statistics: { rx_bytes: c.t * 1000, tx_bytes: c.t * 1000 } };
				if (i === count - 1 && c.t === 62) delete vlan.statistics.rx_bytes;
				const requested = params.name;
				if (!requested) data[name] = vlan;
				else if (requested === name) Object.assign(data, vlan);
			}
		};
	}));

test('Low-power: flapping addresses use the same three reads once and stay within the five-second budget', () => dashboard('ap', true, async (c, v) => {
	c.change = (object, method, reply) => {
		if (method === 'dump') reply.interface[0]['ipv4-address'][0].address = c.t % 10 ? '203.0.113.11' : '203.0.113.10';
	};
	let count = 0;
	for (let s = 0; s <= 120; s++) {
		const calls = await c.step(s);
		if (s <= 60) continue;
		count += calls.length;
		if (s % 5) continue;
		assert.equal(v.m.uplink.ipv4[0], s % 10 ? '203.0.113.11/24' : '203.0.113.10/24');
		for (const obj of [ 'network.interface', 'network.device', 'system' ])
			assert.equal(calls.filter(r => r.object === obj).length, 1, obj);
		assert.equal(calls.filter(r => r.method === 'routes').length, 1);
	}
	/* +1/min over the pre-#7 baseline for one idle luci.vantage proxies check */
	assert.equal(count, 155);
}));

test('Low-power: losing carrier alone on either WAN invalidates weights even with a healthy DSA conduit', () => dashboard('weighted', true, async (c, v) => {
	let fault;
	c.change = (object, method, data) => {
		if (object !== 'network.device') return;
		data.eth0 = { ...data.eth1, carrier: true };
		Object.assign(data.eth1, { devtype: 'dsa', 'hw-tc-offload': true, conduit: 'eth0' });
		if (fault === 'secondary') data['eth2.30'].carrier = false;
		if (fault === 'primary') data.eth1.carrier = false;
		if (fault === 'duplex') data.eth1.speed = '100H';
	};
	const weights = () => v.m.uplinks.map(x => x.routeWeight);
	const health = () => v.st.health.find(x => x.id === 'uplink').value;
	await c.step(10);
	assert.equal(v.m.uplink.statsDev, 'eth0');
	assert.deepEqual(weights(), [ 2, 1 ]);
	fault = 'secondary';
	await c.step(15);
	assert.deepEqual(weights(), [ undefined, undefined ]);
	fault = null;
	await c.step(20);
	assert.deepEqual(weights(), [ 2, 1 ]);
	fault = 'primary';
	await c.step(25);
	assert.equal(health(), 'No link');
	fault = null;
	await c.step(30);
	fault = 'duplex';
	await c.step(35);
	assert.equal(health(), 'Half duplex');
}));

test('Low-power: ignore lease clocks but update a route change on the intermediate tick', () => dashboard('multiwan', true, async (c, v) => {
	let backup = false;
	c.change = (object, method, data) => {
		if (method === 'dump') {
			const first = data.interface[0];
			first['ipv4-address'][0].valid = 1000 - c.t;
			first.route[0].valid = 2000 - c.t;
			if (backup) first.metric = first.route[0].metric = 30;
		}
		if (method === 'routes' && backup) data.routes = [ { family: 4, dev: 'eth2.30', metric: 20 } ];
	};
	await c.step(10);
	assert.equal((await c.step(15)).length, 3);
	await c.step(20);
	backup = true;
	await c.step(25);
	assert.equal(v.m.uplink.statsDev, 'eth2.30');
	backup = false;
	await c.step(30);
	assert.equal(v.m.uplink.statsDev, 'eth1');
}));

test('Low-power: DNS and a change of counter source reach the dashboard on the next check', () => dashboard('router', true, async (c, v) => {
	c.change = (object, method, data) => {
		if (method === 'dump') data.interface[0]['dns-server'] = [ c.t >= 15 ? '192.0.2.2' : '192.0.2.1' ];
		if (object !== 'network.device') return;
		data.eth0 = { ...data.eth1, statistics: c.t >= 25 ? { rx_bytes: 300000 * c.t, tx_bytes: 90000 * c.t } : null };
		Object.assign(data.eth1, { devtype: 'dsa', 'hw-tc-offload': c.t >= 25, conduit: 'eth0' });
	};
	await c.step(10);
	assert.deepEqual(v.m.uplink.dns, [ '192.0.2.1' ]);
	await c.step(15);
	assert.deepEqual(v.m.uplink.dns, [ '192.0.2.2' ]);
	await c.step(20);
	assert.equal(v.m.uplink.statsDev, 'eth1');
	await c.step(25);
	assert.equal(v.m.uplink.statsDev, 'eth0');
	assert.equal(v.st.uplinkRate, null, 'no rate spanning different counter sources');
	await c.step(30);
	assert.deepEqual(v.st.uplinkRate, { rx: 2400000, tx: 720000 });
}));

test('Low-power: carrier outages over every whole-second start offset, with routes unchanged', async () => {
	for (const duration of [ 2, 8 ]) {
		let detected = 0;
		for (let start = 1; start <= 10; start++) await dashboard('router', true, async (c, v) => {
			c.change = (o, m, data) => {
				if (o === 'network.device') data.eth1.carrier = !(c.t >= start && c.t < start + duration);
			};
			let seen = false;
			for (let t = 5; t <= 20; t += 5) {
				await c.step(t);
				const down = v.st.health.some(x => x.id === 'uplink' && x.value === 'No link');
				assert.equal(down, t >= start && t < start + duration, 'carrier at ' + t);
				seen = seen || down;
			}
			if (seen) detected++;
		});
		assert.equal(detected, duration === 2 ? 4 : 10);
	}
});

test('Low-power: a failed check falls back to a sample, a hidden tab makes no calls, resume refreshes', () => dashboard('ap', true, async (c, v) => {
	let calls = 0;
	c.change = (o, m) => { if (m === 'dump' && !calls++) throw new Error('test timeout'); };
	await c.step(5);
	assert.equal(calls, 2, 'retry the failed part');
	assert.equal(v.lastRaw.started, Date.now());
	global.document.hidden = true;
	assert.deepEqual(await c.step(10), []);
	global.document.hidden = false;
	assert.ok((await c.step(15)).some(r => r.method === 'assoclist'));
	c.low = false;
	assert.ok((await c.step(20)).some(r => r.params.name === 'eth1'));
}));

/* Check the chart the poll actually produces. A gap needs both a band
   and a new subpath in each direction, including on the radios. */
function checkChart(v, outage) {
	const root = global.document.documentElement;
	withFakeDom(() => {
		global.document.documentElement = root;
		v.el = { chartRows: new FNode('div'), chartX: new FNode('div'), chartSub: new FNode('span') };
		v.paintChart();
		const rows = v.el.chartRows.find('vt-mult');
		assert.equal(rows.length, 3, 'uplink and both radios');
		for (const row of rows) {
			const bands = row.find('vt-mult-gap'), lines = row.find('vt-series-line');
			assert.deepEqual(bands.map(b => b.textContent), outage ? [ 'no data' ] : []);
			assert.equal(lines.length, 2);
			for (const line of lines)
				assert.equal((line.getAttribute('d').match(/M/g) || []).length, outage ? 2 : 1);
		}
	});
}

/* A timer just early enough to miss the idle deadline costs a tick. */
for (const drift of [ -1, 0, 1 ]) test('Low-power: idle deadline ' + drift + ' ms, no false outage', () => dashboard('ap', true, async (c, v) => {
	const start = Date.now();
	const samples = [];
	for (let s = 1; s <= 335; s++) {
		c.driftMs = s === 330 ? drift : 0;
		const calls = await c.step(s);
		if (s < 290) continue;
		assert.equal(v.idle(), s > 300);
		if (calls.some(r => r.method === 'assoclist')) samples.push(Date.now() - start);
		else if (s > 300) assert.deepEqual(calls, [], 'idle tick ' + s);
	}
	assert.deepEqual(samples, [ 290000, 300000, drift < 0 ? 335000 : 330000 + drift ]);
	for (const key of [ 'up:wan', 'radio0', 'radio1' ]) {
		const history = v.st.hist.net[key];
		assert.deepEqual(history.slice(-3).map(p => p[0] - start), samples, key);
	}
	checkChart(v, false);
}));

for (const idle of [ false, true ]) test('Low-power: failed polls and recovery while ' + (idle ? 'idle' : 'active'), () => dashboard('ap', true, async (c, v) => {
	const last = idle ? 330 : 30, back = last + 60;
	for (let s = 1; s <= last; s++) await c.step(s);
	assert.equal(v.idle(), idle);
	const good = Date.now(), history = structuredClone(Object.entries(v.st.hist.net)), failed = [];
	c.change = () => { throw new Error('test timeout'); };
	for (let s = last + 1; s < back; s++) {
		await c.tick(s);
		if (c.calls.length) failed.push(s);
		if (failed.length) assert.equal(v.st.lastErr?.message, 'no answer', 'tick ' + s);
		assert.equal(v.st.lastOk, good);
	}
	assert.deepEqual(failed, idle ? [ 360 ] : [ 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 85 ]);
	assert.deepEqual(Object.entries(v.st.hist.net), history, 'failed reads must not add traffic samples');
	c.change = () => {};
	await c.step(back);
	assert.equal(v.st.lastOk, Date.now());
	for (const key of [ 'up:wan', 'radio0', 'radio1' ]) {
		const data = v.st.hist.net[key];
		assert.deepEqual(data.slice(-2).map(p => p[0]), [ good, Date.now() ], key);
	}
	checkChart(v, true);
}));

test('Low-power: one check in flight, switching to Standard during it completes the sample', () => dashboard('ap', true, async (c, v) => {
	let release;
	c.change = (o, m) => { if (m === 'dump') return new Promise(resolve => { release = resolve; }); };
	c.calls = [];
	c.t = 5;
	const busy = v.refresh();
	assert.equal(c.calls.length, 3);
	c.t = 10;
	await v.refresh();
	assert.equal(c.calls.length, 3, 'no parallel reads');
	c.low = false;
	release();
	await busy;
	assert.ifError(v.st.lastErr);
	assert.equal(c.calls.filter(r => r.method === 'dump').length, 1);
	assert.ok(c.calls.some(r => r.method === 'assoclist'));
	assert.equal(v.lastRaw.at, Date.now());
}));

test('Low-power: a missing CPU counter cannot keep the two-second lane running', () => dashboard('ap', true, async c => {
	c.change = (o, m, reply) => { if (o === 'file') reply.data = ''; };
	for (let s = 0; s <= 30; s++) {
		const calls = await c.step(s);
		if (s > 2 && s % 5) assert.equal(calls.length, 0);
	}
}));

test('switch polling: DSA and swconfig retain their own counters, and retry a missed sample after five seconds', async t => {
	for (const type of [ 'dsa', 'swconfig' ]) for (const low of [ false, true ]) {
		const sw = type === 'swconfig';
		const setup = c => {
			c.change = (object, method, data) => {
				if (method === 'wired' && sw)
					data.switches = { eth1: { name: 'switch0', vlan: 2, ports: [ { num: 1, role: 'wan', vlans: 1 } ] } };
				if (object !== 'luci.vantage.ports') return;
				data.state = 'ok';
				const port = { at: 10000 + c.t * 1000, rx_bytes: 2000000 * c.t, tx_bytes: 100000 * c.t };
				if (sw) data.switches = { switch0: { 1: port } };
				else data.ports = { lan1: port };
				if (c.t === 130) data.state = 'busy';
			};
		};
		await dashboard('router', low, async (c, v) => {
			let total = 0, counters = 0;
			for (let s = 0; s <= 120; s++) {
				const batch = await c.step(s);
				if (s <= 60) continue;
				total += batch.length;
				counters += batch.filter(r => r.method === 'counters').length;
				assert.equal((sw ? v.st.uplinkRate : v.st.devRates.lan1)?.rx, 16e6);
			}
			t.diagnostic(type + (low ? ' Low-power' : ' Standard') + ': ' + total + ' RPCs/min, ' + counters + ' switch reads');
			assert.equal(counters, low ? 6 : 12);
			await c.step(130);
			if (sw) assert.equal(v.st.uplinkRate.rx, 16e6, 'hold a missed reading');
			const retry = await c.step(135);
			assert.ok(retry.some(r => r.method === 'counters'), 'retry before the hold expires');
		}, setup);
	}
});

function dsaPorts(failure) {
	return c => {
		c.change = (object, method, data) => {
			if (object !== 'luci.vantage.ports') return;
			const at = 10000 + c.t * 1000, missing = failure(c.t);
			data.state = 'ok';
			data.ports = {
				lan1: { at, rx_bytes: 2000000 * c.t, tx_bytes: 100000 * c.t },
				lan2: { at, rx_bytes: 1000000 * c.t, tx_bytes: 50000 * c.t }
			};
			if (missing === 'omitted') delete data.ports.lan1;
			else if (missing) data.ports.lan1 = { at, error: missing };
		};
	};
}

for (const missing of [ 'failed', 'time', 'omitted' ]) test('Low-power: retry an individual DSA port after ' + missing + ' and recover the rate', () => {
	const setup = dsaPorts(t => t === 40 && missing);
	return dashboard('router', true, async (c, v) => {
		const read = async s => (await c.step(s)).some(r => r.method === 'counters');
		for (let s = 0; s <= 35; s += 5) await read(s);
		assert.equal(v.st.devRates.lan1.rx, 16e6);
		assert.equal(await read(40), true);
		assert.equal(v.st.devRates.lan1, undefined, 'never compare chip and kernel readings');
		assert.equal(v.st.devRates.lan2.rx, 8e6);
		assert.equal(await read(45), true, 'retry a single missing port on the next tick');
		assert.equal(v.st.devRates.lan1, undefined, 'first chip sample is a baseline');
		assert.equal(await read(50), true, 'complete the new interval');
		assert.equal(v.st.devRates.lan1.rx, 16e6);
		assert.equal(v.st.devRates.lan2.rx, 8e6);
		assert.equal(await read(55), false, 'return to the normal Low-power budget');
	}, setup);
});

for (const failure of [ 'rejected', 'null', 'missing', 'invalid', 'persistent' ]) test('Low-power: retry only the failed route probe (' + failure + ')', () =>
	dashboard('weighted', true, async (c, v) => {
		await c.step(10);
		const weights = () => v.m.uplinks.map(x => x.routeWeight);
		assert.deepEqual(weights(), [ 2, 1 ]);
		let tries = 0;
		c.change = (o, m, data) => {
			if (m !== 'routes' || (++tries > 1 && failure !== 'persistent')) return;
			if (failure === 'rejected') throw new Error('test timeout');
			if (failure === 'missing') delete data.routes;
			else data.routes = failure === 'invalid' ? {} : null;
		};
		const batch = await c.step(15);
		assert.equal(tries, 2, 'one retry on this tick');
		for (const object of [ 'network.interface', 'network.device', 'system' ])
			assert.equal(batch.filter(r => r.object === object).length, 1, object);
		assert.deepEqual(weights(), failure === 'persistent' ? [ undefined, undefined ] : [ 2, 1 ]);
	}));

test('a kernel-only WAN change needs a current lookup, including on the Low-power intermediate tick', async () => {
	for (const low of [ false, true ]) await dashboard('multiwan', low, async (c, v) => {
		const main = { family: 4, dev: 'eth1', metric: 10 };
		const other = { family: 4, dev: 'eth2.30', metric: 5 };
		let routes = [ main ];
		c.change = (object, method, data) => {
			if (method === 'dump') data.interface[0].route[0].metric = main.metric;
			if (method === 'routes') data.routes = routes;
		};
		const lines = () => v.m.uplinks.map(x => x.iface);
		await c.step(10);
		assert.deepEqual(lines(), [ 'wan', 'wanb' ]);
		routes = [ other ];
		const changed = await c.step(15);
		assert.equal(changed.filter(r => r.method === 'routes').length, 1);
		assert.deepEqual(lines(), [ 'wanb', 'wan' ]);
		assert.equal(v.m.uplink.metric, 5);
		routes = null;
		await c.step(20);
		assert.deepEqual(lines(), [ 'wan', 'wanb' ], 'a cached lower metric cannot promote the backup');
		routes = [ other ];
		await c.step(25);
		assert.deepEqual(lines(), [ 'wanb', 'wan' ], 'the same fresh answer can promote it again');
		routes = [];
		await c.step(30);
		assert.deepEqual(lines(), [ 'wan', 'wanb' ]);
		assert.deepEqual(v.lastRaw.routes, []);
	});
});

test('a late sample of the old primary cannot overwrite the promoted line or its chart', () => dashboard('multiwan', false, async (c, v) => {
	let resume;
	c.change = (object, method, data, params) => {
		if (method === 'dump') data.interface[0].route[0].metric = 10;
		if (method === 'routes') data.routes = [ c.t === 15 ? { family: 4, dev: 'eth2.30', metric: 3 } : { family: 4, dev: 'eth1', metric: 10 } ];
		if (object === 'network.device' && params.name === 'eth1' && c.t === 14)
			return new Promise(resolve => { resume = resolve; });
	};
	await c.step(10);
	await c.step(12);
	const late = c.step(14);
	await c.step(15);
	assert.equal(v.m.uplink.iface, 'wanb');
	const history = v.st.hist.net['up:wanb'].slice();
	const rate = v.st.uplinkRate;
	assert.ok(rate && history.length);
	assert.deepEqual(history.at(-1).slice(1), [ rate.rx, rate.tx ]);
	resume();
	await late;
	assert.deepEqual(v.st.hist.net['up:wanb'], history);
	assert.deepEqual(v.st.uplinkRate, rate);
	await c.step(20);
	assert.equal(v.m.uplink.iface, 'wan');
	assert.deepEqual(v.chartSeries().slice(0, 2).map(s => s.key), [ 'up:wan', 'up:wanb' ]);
}));

test('Low-power: an empty route list is a valid probe result', () => dashboard('weighted', true, async (c, v) => {
	await c.step(10);
	c.change = (o, m, data) => { if (m === 'routes') data.routes = []; };
	const batch = await c.step(15);
	assert.equal(batch.filter(r => r.method === 'routes').length, 1);
	assert.deepEqual(v.lastRaw.routes, []);
	assert.deepEqual(v.m.uplinks.map(x => x.routeWeight), [ undefined, undefined ]);
}));

test('Low-power: retry a busy switch once after success and return to normal cadence through a long outage', () =>
	dashboard('router', true, async (c, v) => {
		const reads = [];
		for (let s = 5; s <= 150; s += 5) {
			const batch = await c.step(s);
			if (batch.some(r => r.method === 'counters')) reads.push(s);
			if (s === 30 || s === 150) assert.equal(v.st.devRates.lan1.rx, 16e6);
		}
		assert.ok(reads.includes(45), 'retry the first missed reply');
		assert.deepEqual(reads.filter(s => s > 60 && s <= 120), [ 70, 80, 90, 100, 110, 120 ]);
	}, c => {
		dsaPorts(() => false)(c);
		const healthy = c.change;
		c.change = (object, method, data) => {
			if (method === 'counters' && c.t >= 40 && c.t <= 120) data.state = 'busy';
			else healthy(object, method, data);
		};
	}));

test('Low-power: one permanently missing port cannot force full polls every five seconds', () =>
	dashboard('router', true, async (c, v) => {
		const reads = [];
		for (let s = 5; s <= 85; s += 5) {
			const batch = await c.step(s);
			if (s >= 40 && batch.some(r => r.method === 'counters')) reads.push(s);
			if (s >= 40) assert.equal(v.st.devRates.lan2.rx, 8e6);
		}
		assert.deepEqual(reads, [ 40, 45, 55, 60, 70, 80 ], 'one retry, then regular sampling including slow polls');
	}, dsaPorts(t => t >= 40 && 'failed')));

test('Low-power: recover an incomplete initial DSA reply while establishing switch rates', () =>
	dashboard('router', true, async (c, v) => {
		const read = async s => (await c.step(s)).some(r => r.method === 'counters');
		assert.equal(await read(5), true);
		assert.equal(v.st.devRates.lan2.rx, 8e6);
		assert.equal(v.st.devRates.lan1, undefined);
		assert.equal(await read(10), true);
		assert.equal(v.st.devRates.lan1.rx, 16e6);
		assert.equal(await read(15), false);
	}, dsaPorts(t => t === 0 && 'failed')));
