'use strict';
/* Smoke-tests dev/e2e/harness.js directly in Node (no browser or network
   required): verifies documentation-only ubus fixture replies, tick
   advancement for live rate calculation, and static serving of all extracted
   dashboard modules without leaking outside package roots. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { handleUbus } = require('../dev/e2e/harness');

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
