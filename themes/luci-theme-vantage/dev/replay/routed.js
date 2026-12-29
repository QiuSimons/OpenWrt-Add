'use strict';
/* A router without bridges (--routed, #178): every network on an adapter
   of its own, as on a PC with several network cards, to develop the
   dashboard's side of networks that have no forwarding database. The
   recorded access point is served as such a router without Wi-Fi.

   Replies are rewritten after the store answers:
     luci.vantage wireless, network.wireless status   no radios ({})
     network.interface dump   loopback kept; SYNTHETIC 'lan' (static) on
                              eth0, 'lan1' (static) on eth2 and 'wan'
                              (PPPoE on eth1, its session pppoe-wan) in
                              place of the recorded interfaces
     network.device status    SYNTHETIC eth0, eth1 and eth2 (ports with
                              their link modes, see wired.js) and
                              pppoe-wan, counters growing with the clock,
                              in place of the recorded devices
     luci.vantage wired       no bridge, so no hosts; SYNTHETIC
                              neighbours, as the plugin reads the
                              kernel's neighbour tables: five hosts on
                              eth0, three on eth2
     luci-rpc getHostHints    their names and addresses added
   Its firewall config is a router's (wired.js's, with lan1 in the lan
   zone). Added addresses and MACs are documentation ranges only. */

const wired = require('./wired');

const NETS = [
	{ iface: 'lan', dev: 'eth0', addr: '192.0.2.1', mask: 24 },
	{ iface: 'lan1', dev: 'eth2', addr: '198.51.100.1', mask: 24 }
];
const WAN = { iface: 'wan', dev: 'eth1', l3: 'pppoe-wan', addr: '203.0.113.2', gateway: '203.0.113.1', dns: [ '203.0.113.53' ] };

/* the adapters: rate is what goes to the devices on it (bit/s) */
const PORTS = [
	{ dev: 'eth0', speed: '1000F', rate: 36e6 },
	{ dev: 'eth1', speed: '1000F', rate: 44e6 },
	{ dev: 'eth2', speed: '2500F', rate: 7e6 }
];

/* [ mac, device, name, IPv4 ] */
const HOSTS = [
	[ '00:00:5e:00:53:c1', 'eth0', 'desktop', '192.0.2.10' ],
	[ '00:00:5e:00:53:c2', 'eth0', 'laptop', '192.0.2.11' ],
	[ '00:00:5e:00:53:c3', 'eth0', 'tv', '192.0.2.12' ],
	[ '00:00:5e:00:53:c4', 'eth0', 'printer', '192.0.2.13' ],
	[ '00:00:5e:00:53:c5', 'eth0', null, '192.0.2.14' ],
	[ '00:00:5e:00:53:d1', 'eth2', 'nas', '198.51.100.20' ],
	[ '00:00:5e:00:53:d2', 'eth2', 'camera', '198.51.100.21' ],
	[ '00:00:5e:00:53:d3', 'eth2', 'backup', '198.51.100.22' ]
];

const BASE = { up: true, pending: false, available: true, autostart: true, dynamic: false, uptime: 86400, 'ipv6-prefix': [], 'ipv6-address': [], 'dns-server': [], data: {} };

function ifaces() {
	return NETS.map(n => Object.assign({}, BASE, {
		interface: n.iface, proto: 'static', device: n.dev, l3_device: n.dev,
		'ipv4-address': [ { address: n.addr, mask: n.mask } ], route: []
	})).concat([ Object.assign({}, BASE, {
		interface: WAN.iface, proto: 'pppoe', device: WAN.dev, l3_device: WAN.l3,
		'ipv4-address': [ { address: WAN.addr, mask: 32 } ], 'dns-server': WAN.dns,
		route: [ { target: '0.0.0.0', mask: 0, nexthop: WAN.gateway, source: '0.0.0.0/0' } ]
	}) ]);
}

/* the devices at t s: each adapter a port, the session's own counters
   about the WAN port's */
function devices(t) {
	const out = {};
	PORTS.forEach((p, i) => {
		out[p.dev] = { up: true, carrier: true, devtype: 'ethernet', type: 'Network device', speed: p.speed, 'link-supported': wired.modes(p.speed),
			macaddr: '00:00:5e:00:53:f' + i, statistics: wired.counters(p.rate, 20 + i, t) };
	});
	/* on the WAN what comes from the internet is received: the port's
	   counters the other way round */
	const w = out[WAN.dev].statistics;
	[ w.rx_bytes, w.tx_bytes ] = [ w.tx_bytes, w.rx_bytes ];
	[ w.rx_packets, w.tx_packets ] = [ w.tx_packets, w.rx_packets ];
	out[WAN.l3] = { up: true, carrier: true, devtype: 'ppp', type: 'Network device', statistics: Object.assign({}, w) };
	return out;
}

/* the neighbours as luci.vantage wired returns them: confirmed a few
   seconds to a few minutes ago, always under 300 s */
function neighbours(t) {
	return HOSTS.map((h, i) => ({ mac: h[0], dev: h[1], seen: Math.floor(t * (i + 2)) % (30 + 30 * i) }));
}

/* wired.js's firewall, with lan1 in the lan zone (no WireGuard here) */
function firewall(wan) {
	const out = wired.firewall(wan);
	Object.values(out).forEach(s => { if (s['.type'] === 'zone' && s.name === 'lan') s.network = NETS.map(n => n.iface); });
	return out;
}

/* reply: { result: [ status, data ] } from the store; returns the reply to send */
function transform(object, method, args, reply) {
	const res = reply && reply.result;
	if (!Array.isArray(res) || res[0] !== 0) return reply;
	if ((object === 'luci.vantage' && method === 'wireless') || (object === 'network.wireless' && method === 'status'))
		return { result: [ 0, {} ] };
	if (object === 'luci.vantage' && method === 'wired')
		return { result: [ 0, { hosts: [], neighbours: neighbours(Date.now() / 1000) } ] };
	if (object === 'luci-rpc' && method === 'getHostHints' && res[1] && typeof res[1] === 'object') {
		const extra = {};
		HOSTS.forEach(h => { extra[h[0].toUpperCase()] = Object.assign({ ipaddrs: [ h[3] ], ip6addrs: [] }, h[2] ? { name: h[2] } : {}); });
		return { result: [ 0, Object.assign({}, res[1], extra) ] };
	}
	if (object === 'network.interface' && method === 'dump' && res[1] && Array.isArray(res[1].interface)) {
		const kept = res[1].interface.filter(i => i && i.interface === 'loopback');
		return { result: [ 0, Object.assign({}, res[1], { interface: kept.concat(ifaces()) }) ] };
	}
	if (object === 'network.device' && method === 'status' && !(args && args.name) && res[1] && typeof res[1] === 'object') {
		const kept = res[1].lo ? { lo: res[1].lo } : {};
		return { result: [ 0, Object.assign(kept, devices(Date.now() / 1000)) ] };
	}
	return reply;
}

module.exports = { transform, firewall, neighbours, NETS, WAN, PORTS, HOSTS };
