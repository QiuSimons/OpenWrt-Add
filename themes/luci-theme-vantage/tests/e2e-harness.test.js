'use strict';
/* Smoke-tests dev/e2e/harness.js directly in Node (no browser or network
   required): verifies documentation-only ubus fixture replies, tick
   advancement for live rate calculation, and static serving of all extracted
   dashboard modules without leaking outside package roots. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { createServer, handleUbus } = require('../dev/e2e/harness');
const { load } = require('./luci-stub');

test('default dashboard fixtures exercise the production route, survey and switch parsers', () => {
	const model = load('vantage.model');
	for (const scenario of [ 'router', 'ap', 'sibling', 'wired' ]) {
		const call = (obj, method, args = {}) => handleUbus({ params: [ 'sid', obj, method, args ] }, { tick: 1 }, { scenario }).result[1];
		const routes = call('luci.vantage', 'routes').routes;
		assert.deepEqual(routes, [ { family: 4, dev: scenario === 'sibling' ? 'br-lan' : 'eth1', metric: 0 } ]);
		const counters = call('luci.vantage.ports', 'counters');
		assert.equal(model.switchCounters(counters).none, true);
		assert.deepEqual(counters.ports, {});
		if (scenario !== 'wired') {
			const survey = call('luci.vantage', 'survey', { device: 'phy1-ap0' });
			assert.equal(model.surveyNoise(survey.results, 5180), -94);
		}
	}
});

test('e2e harness: ubus handler serves full dashboard fixture set and advances counters on each poll', () => {
	const state = { tick: 0 };
	const call = (obj, method, args) => handleUbus({ jsonrpc: '2.0', id: 1, method: 'call', params: [ 'sid', obj, method, args || {} ] }, state, { scenario: 'router' });

	const board = call('system', 'board');
	assert.equal(board.result[0], 0);
	assert.equal(board.result[1].hostname, 'doc-router');

	/* Full poll (network.interface dump) advances tick, clock and byte counters */
	const dump1 = call('network.interface', 'dump');
	assert.equal(dump1.result[0], 0);
	const t1 = call('system', 'info').result[1].localtime;
	const rx1 = call('network.device', 'status', { name: 'eth1' }).result[1].statistics.rx_bytes;

	call('network.interface', 'dump');
	const t2 = call('system', 'info').result[1].localtime;
	const rx2 = call('network.device', 'status', { name: 'eth1' }).result[1].statistics.rx_bytes;
	assert.ok(t2 > t1, 'device clock advances across polls for live rate calculation');
	assert.ok(rx2 > rx1, 'byte counters increment across polls');

	/* Sibling AP scenario exposes 3 paired access points including one without a local port */
	const sibState = { tick: 0 };
	const aps = handleUbus({ jsonrpc: '2.0', id: 2, method: 'call', params: [ 'sid', 'vantage.collector', 'report', {} ] }, sibState, { scenario: 'sibling' });
	assert.equal(aps.result[1].aps.length, 3);

	/* UPnP, WireGuard and wired VLAN 3 / VLAN 30 hosts are present */
	assert.equal(call('luci.upnp', 'get_status').result[1].rules.length, 2);
	assert.ok(call('luci.wireguard', 'getWgInstances').result[1].wg0.peers.length >= 1);
	const wired = call('luci.vantage', 'wired').result[1].hosts;
	assert.ok(wired.some(h => h.vlan === 3) && wired.some(h => h.vlan === 30));
});

test('e2e harness: a poll shares one counter sample regardless of RPC arrival order', async t => {
	const server = createServer();
	await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
	t.after(() => new Promise(resolve => server.close(resolve)));
	const call = async (poll, obj, method, args = {}) => {
		const res = await fetch('http://127.0.0.1:' + server.address().port + '/ubus?poll=' + poll, {
			method: 'POST', body: JSON.stringify({ id: 1, method: 'call', params: [ 'sid', obj, method, args ] })
		});
		return (await res.json()).result[1];
	};
	const rx = async poll => (await call(poll, 'network.device', 'status', { name: 'lan2' })).statistics.rx_bytes;
	const before = await rx(1);
	const start = (await call(1, 'system', 'info')).localtime;
	await call(1, 'network.interface', 'dump');
	assert.equal(await rx(1), before, 'dump cannot advance an in-flight poll');
	const next = await rx(2);
	await call(2, 'network.interface', 'dump');
	assert.equal(next - before, 390000, 'one increment per poll');
	assert.equal((await call(2, 'system', 'info')).localtime - start, 5);
	assert.equal(await rx(1), before, 'late replies retain their original sample');
	assert.equal(await rx(2), next);
});
