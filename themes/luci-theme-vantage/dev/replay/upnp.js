'use strict';
/* UPnP port maps (--upnp): luci.upnp get_status answered as
   luci-app-upnp's rpcd plugin does on a router where clients asked
   miniupnpd for eight port maps, to develop the dashboard's UPnP tile
   (#185), and the package's menu entry (MENU) merged into the menu, as
   installing it adds it: the dashboard asks only where that page is in
   the login's menu. Its view is not there (addons.sh has it). Without
   --upnp the replay answers that object as absent and its group as not
   held (server.js), as a device without the package does, unless the
   recording or a --fixtures plugin has the object.

     luci.upnp get_status   SYNTHETIC, in the plugin's own form ({ rules:
                            [ { num, proto, extport, intaddr, intport,
                            descr, expires, host_hint } ] }, in the order
                            the maps were made):
         a game console     UDP and TCP 3074, an hour's lease
         a NAS              TCP and UDP 51413 for its torrent client,
                            without an end; TCP 32400 for its media
                            server, two hours; UDP 9308 that no lease
                            line names: no description and no end, as
                            the plugin answers such a map
         a VPN client       UDP 41641 through NAT-PMP (miniupnpd's own
                            description), two hours
         a camera           TCP 8443 to its port 443, a day's lease, at
                            an address no host hint names

   The first three devices are the first hosts of the replay's own host
   hints with a name and an IPv4 address (by MAC), so that the dashboard
   names them as it names them elsewhere (--wired, --big); host_hint is
   that name, as the plugin takes it. Without such hosts (the recording
   in --demo) their addresses are documentation values no hint names,
   and the plugin gives no host_hint. expires is what the plugin
   computes, the lease's end less now: it runs down and the client
   renews the lease when it runs out, and a map without an end has 0
   less now. Descriptions are invented. */

const CAMERA = '192.0.2.250';

/* luci-app-upnp's menu.d entry, as LuCI 25.12 ships it */
const MENU = {
	'admin/services/upnp': {
		title: 'UPnP IGD & PCP',
		action: { type: 'view', path: 'upnp/upnp' },
		depends: { acl: [ 'luci-app-upnp' ], uci: { upnpd: true } }
	}
};

/* [ proto, external port, device (0-2, or null: the camera), its port, description ('': no lease line), lease (s, 0: no end) ] */
const MAPS = [
	[ 'UDP', 3074, 0, 3074, 'Game console (3074 UDP)', 3600 ],
	[ 'TCP', 3074, 0, 3074, 'Game console (3074 TCP)', 3600 ],
	[ 'TCP', 51413, 1, 51413, 'Transmission at 51413', 0 ],
	[ 'UDP', 51413, 1, 51413, 'Transmission at 51413', 0 ],
	[ 'TCP', 32400, 1, 32400, 'Media server', 7200 ],
	[ 'UDP', 41641, 2, 41641, 'NAT-PMP 41641 udp', 7200 ],
	[ 'UDP', 9308, 1, 9308, '', 0 ],
	[ 'TCP', 8443, null, 443, 'Camera (remote view)', 86400 ]
];

/* the maps were made a while before the replay started */
const T0 = Date.now() / 1000 - 1500;

/* the first `n` hosts of a getHostHints answer with a name and an IPv4
   address, by MAC: [ { addr, name } ] */
function hosts(hints, n) {
	const out = [];
	const h = hints && typeof hints === 'object' && !Array.isArray(hints) ? hints : {};
	for (const mac of Object.keys(h).sort()) {
		const x = h[mac], ip = x && Array.isArray(x.ipaddrs) ? x.ipaddrs.find(a => typeof a === 'string' && /^\d+\.\d+\.\d+\.\d+$/.test(a)) : null;
		if (ip && typeof x.name === 'string' && x.name && !out.some(o => o.addr === ip)) out.push({ addr: ip, name: x.name });
		if (out.length >= n) break;
	}
	return out;
}

/* the plugin's answer for these host hints at `now` (epoch seconds) */
function status(hints, now) {
	const known = hosts(hints, 3), t = now - T0;
	return {
		rules: MAPS.map((m, i) => {
			const h = m[2] == null ? { addr: CAMERA, name: null } : known[m[2]] || { addr: '192.0.2.' + (101 + m[2]), name: null };
			/* each lease started at another second */
			const r = { num: String(i + 1), proto: m[0], extport: m[1], intaddr: h.addr, intport: m[3], descr: m[4] };
			/* a map no lease line names has neither, as in the plugin */
			if (m[4]) r.expires = m[5] ? m[5] - Math.floor(t + 97 * i) % m[5] : -Math.floor(now);
			if (h.name) r.host_hint = h.name;
			return r;
		})
	};
}

/* reply: the replay's luci-rpc getHostHints ({ result: [ status, data ] }) */
function transform(object, method, args, hintsReply) {
	if (object !== 'luci.upnp') return null;
	if (method !== 'get_status') return { error: { code: -32601, message: 'Method not found' } };
	const r = hintsReply && hintsReply.result;
	return { result: [ 0, status(Array.isArray(r) && r[0] === 0 ? r[1] : null, Date.now() / 1000) ] };
}

module.exports = { transform, status, hosts, MAPS, CAMERA, MENU };
