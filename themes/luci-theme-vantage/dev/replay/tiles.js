'use strict';
/* Provider tiles (--tiles, --tiles=four): two providers of dashboard tiles another
   package would install (#129), answered as their rpcd plugins would, to
   develop the dashboard's side of the hook. Without --tiles no session
   holds a grant for them and the objects are absent, as on a router
   without such a package, so the dashboard asks for nothing.

     vantage.tile.dns status     the example provider in tiles/ (its rpcd
                                 ucode plugin and ACL group), over
                                 SYNTHETIC dnsmasq metrics: counters that
                                 grow with the clock, about 40 queries a
                                 second, most from the cache
     vantage.tile.modem status   SYNTHETIC, no plugin behind it: a mobile
                                 backup line's signal (dBm and dB with
                                 levels), its band and operator as text,
                                 the bytes it moved, and the cells it
                                 hears as a list (#188): three rows of
                                 five

   --tiles=four adds two more, for picking three of them under Customize
   (#308): vantage.tile.sqm and vantage.tile.ups, SYNTHETIC, no plugin
   behind them either.

   ACL: the groups the session holds with --tiles, as rpcd grants them to
   root: the example's own file, and one for each other in the same form.
   Numbers and names are invented. */

const fs = require('fs');
const path = require('path');

const ACL_DIR = path.join(__dirname, 'tiles/root/usr/share/rpcd/acl.d');

/* the example's ACL group from its file, and the others' */
function acl(four) {
	const out = {};
	for (const f of fs.readdirSync(ACL_DIR).filter(f => /^[a-z0-9-]+\.json$/.test(f)))
		Object.assign(out, JSON.parse(fs.readFileSync(path.join(ACL_DIR, f), 'utf8')));
	for (const id of four ? [ 'modem', 'sqm', 'ups' ] : [ 'modem' ])
		out['vantage-tile-' + id] = { description: 'replay stand-in', read: { ubus: { ['vantage.tile.' + id]: [ 'status' ] } } };
	return out;
}

/* what the example plugin answers for dnsmasq's metrics (m: its reply,
   or anything else when dnsmasq does not answer); the same rules, kept
   alike by tests/tiles.test.js */
function dnsStatus(m) {
	if (!m || typeof m !== 'object' || Array.isArray(m))
		return { v: 1, title: 'DNS', icon: 'globe', state: 'off', note: 'dnsmasq does not answer', page: 'admin/network/dhcp', items: [] };
	const n = k => Number.isInteger(m[k]) && m[k] >= 0 ? m[k] : 0;
	const cached = n('dns_local_answered'), forwarded = n('dns_queries_forwarded');
	const asked = cached + forwarded + n('dns_auth_answered') + n('dns_stale_answered');
	return {
		v: 1, title: 'DNS', icon: 'globe', state: 'ok', every: 10, page: 'admin/network/dhcp',
		note: 'dnsmasq, since it started',
		items: [
			{ label: 'Queries', value: asked, rate: true, trend: true },
			{ label: 'Forwarded', value: forwarded, rate: true },
			{ label: 'From cache', value: cached + forwarded ? Math.trunc(cached * 1000 / (cached + forwarded)) / 10 : 0, unit: '%', max: 100 },
			{ label: 'Unanswered', value: n('dns_unanswered') }
		]
	};
}

/* dnsmasq's counters, `t` seconds after it started: about 40 queries a
   second, a little more by day, 85 % of them from the cache */
const T0 = Date.now() / 1000 - 3 * 86400;
function metrics(now) {
	const t = Math.max(0, now - T0), q = Math.round(40 * t + 400 * Math.sin(t / 900)), fw = Math.round(q * 0.15);
	return { dns_cache_inserted: fw, dns_cache_live_freed: 0, dns_queries_forwarded: fw, dns_auth_answered: 0, dns_local_answered: q - fw,
		dns_stale_answered: 0, dns_unanswered: Math.round(t / 3600), dhcp_ack: Math.round(t / 600) };
}

/* the backup line: its signal moves slowly, the bytes grow */
function modemStatus(now) {
	const t = now - T0, rsrp = Math.round(-97 + 6 * Math.sin(t / 300)), sinr = Math.round(10 * (6 + 5 * Math.sin(t / 240))) / 10;
	return {
		v: 1, title: 'Mobile backup', icon: 'signal', state: rsrp < -100 ? 'warn' : 'ok', every: 15,
		note: 'Standby: the main line is up',
		items: [
			{ label: 'RSRP', value: rsrp, unit: 'dBm', level: rsrp < -100 ? 'warn' : null, trend: true },
			{ label: 'SINR', value: sinr, unit: 'dB' },
			{ label: 'Band', text: 'B3 · 1800 MHz' },
			{ label: 'Operator', text: 'Example Mobile' },
			{ label: 'Traffic', value: Math.round(2e5 * t), unit: 'B', rate: true },
			{ label: 'Neighbour cells', total: 5, rows: [
				[ 'PCI 214', 'B3 · 1800 MHz', '−' + (104 + Math.round(3 * Math.sin(t / 200))) + ' dBm' ],
				[ 'PCI 87', 'B20 · 800 MHz', '−109 dBm' ],
				[ 'PCI 301', 'B1 · 2100 MHz', '−112 dBm' ]
			] }
		]
	};
}

/* the other two of --tiles=four: a traffic shaper and a power supply */
function sqmStatus(now) {
	const t = now - T0;
	return { v: 1, title: 'Queue', icon: 'pulse', state: 'ok', every: 5, items: [
		{ label: 'Delay', value: Math.round(10 * (4 + 2 * Math.sin(t / 60))) / 10, unit: 'ms', trend: true },
		{ label: 'Dropped', value: Math.round(t / 9), rate: true }
	] };
}
function upsStatus(now) {
	return { v: 1, title: 'Power supply', icon: 'cpu', state: 'ok', every: 30, note: 'On mains power', items: [
		{ label: 'Battery', value: 100, unit: '%', max: 100 },
		{ label: 'Load', value: Math.round(18 + 3 * Math.sin((now - T0) / 500)), unit: '%', max: 100 }
	] };
}

/* reply for the replay's ubusReply: { result } or { error } */
function transform(object, method, args, four) {
	const now = Date.now() / 1000;
	if (method !== 'status') return { result: [ 3 ] };
	if (object === 'vantage.tile.dns') return { result: [ 0, dnsStatus(metrics(now)) ] };
	if (object === 'vantage.tile.modem') return { result: [ 0, modemStatus(now) ] };
	if (four && object === 'vantage.tile.sqm') return { result: [ 0, sqmStatus(now) ] };
	if (four && object === 'vantage.tile.ups') return { result: [ 0, upsStatus(now) ] };
	return { error: { code: -32000, message: 'Object not found' } };
}

module.exports = { acl, dnsStatus, metrics, modemStatus, transform, ACL_DIR };
