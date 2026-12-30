'use strict';
/* Uplink load-balancer providers (--uplinks): two stand-in packages that
   annotate the WAN lines on the network path (#312), answered as their
   rpcd services would, without taking a provider tile slot.

     vantage.uplink.lpool status   Linkpool: primary wan (70% IPv4, 100%
                                   IPv6) and overflow wanb (30% IPv4)
     vantage.uplink.mwan status    mwan3: active/standby failover over wan
                                   and wanb */

function acl() {
	return {
		'vantage-uplink-lpool': {
			description: 'replay stand-in: Linkpool uplink provider',
			read: { ubus: { 'vantage.uplink.lpool': [ 'status' ] } }
		},
		'vantage-uplink-mwan': {
			description: 'replay stand-in: mwan3 uplink provider',
			read: { ubus: { 'vantage.uplink.mwan': [ 'status' ] } }
		}
	};
}

function lpoolStatus() {
	return {
		v: 1,
		title: 'Linkpool',
		every: 10,
		uplinks: [
			{ interface: 'wan', role: 'primary', share4: 70, share6: 100, health: 'ok', note: 'Tracking online' },
			{ interface: 'wanb', role: 'overflow', share4: 30, health: 'warn', note: 'High latency' }
		]
	};
}

function mwanStatus() {
	return {
		v: 1,
		title: 'mwan3',
		every: 15,
		uplinks: [
			{ interface: 'wan', role: 'primary', share4: 100, share6: 100, health: 'ok' },
			{ interface: 'wanb', role: 'standby', health: 'ok', note: 'Backup ready' }
		]
	};
}

function transform(object, method) {
	if (method !== 'status') return { error: { code: -32601, message: 'Method not found' } };
	if (object === 'vantage.uplink.lpool') return { result: [ 0, lpoolStatus() ] };
	if (object === 'vantage.uplink.mwan') return { result: [ 0, mwanStatus() ] };
	return { error: { code: -32000, message: 'Object not found' } };
}

module.exports = { acl, lpoolStatus, mwanStatus, transform };
