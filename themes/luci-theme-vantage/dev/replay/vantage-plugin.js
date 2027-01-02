'use strict';
/* Replay stand-in for luci-app-vantage's rpcd ucode plugin
   (luci-app-vantage/root/usr/share/rpcd/ucode/luci.vantage), which the
   replay cannot run: there is no rpcd here.

   Same object, methods, argument typing and replies:
     luci.vantage wireless   network.wireless status (from the recording),
                             reduced to the fields the dashboard reads;
                             without that object, the same fields from
                             uci wireless
     luci.vantage thermal    the thermal zones of the --fixtures file
                             system (root/sys/class/thermal), read as the
                             plugin reads sysfs; none without one
     luci.vantage crash      the kernel crashes kept in the --fixtures
                             file system's pstore (root/sys/fs/pstore),
                             parsed as the plugin parses them; no pstore
                             without one
     luci.vantage wired     the hosts of a bridge forwarding database
                             dump shaped as rtnl's: synthetic.js invents
                             one, wired.js replaces the reply in --wired;
                             no neighbours of a network without a bridge
                             but routed.js's in --routed (neighbours() is
                             the plugin's, for the tests)
     luci.vantage routes     the route lookups' answers, shaped as rtnl's:
                             kernelLookup() makes them from the interface
                             dump the dashboard gets (server.js passes it,
                             after --wired, --multiwan and --fullvpn
                             rewrote it)
     luci.vantage survey     { device }: no channels; the replay has no
                             nl80211 (the model falls back to iwinfo
                             info's noise). survey() is the plugin's
                             reduction of an nl80211 dump, for the tests
     luci.vantage stations   { device, macs }: no stations; the replay has
                             no nl80211 (the stations keep iwinfo's
                             counters). stations() is the plugin's
                             reduction of its GET_STATION replies, for
                             the tests
     luci.vantage set_alias  { mac, name, icon } -> uci vantage in the
                             store's overlay, committed at once
     luci.vantage set_port   { device, name, icon }, likewise (#196)
   tests/plugin.test.js checks this file, the real plugin (when a host
   ucode binary is available) and names.js against the same cases, so the
   three stay in step.

   store.js loads every dev/replay/*-plugin.js and routes calls on OBJECT
   to call(store, method, args); POLICY feeds `ubus list`.
*/

const OBJECT = 'luci.vantage';
const CONFIG = 'vantage';
const NAME_MAX = 48;
const NAME_MAX_UNITS = NAME_MAX * 8;
const MAX_ALIASES = 512;
const ICONS = [ 'phone', 'laptop', 'tablet', 'desktop', 'tv', 'speaker', 'printer', 'camera', 'console', 'watch', 'iot', 'router', 'device',
	'nas', 'vacuum', 'humidifier', 'printer3d', 'mediaserver', 'homeassistant', 'fridge', 'oven',
	'netswitch', 'server', 'sbc', 'dish', 'cctv', 'doorbell', 'plug', 'thermostat', 'aircon', 'washer', 'solar', 'car', 'headphones', 'ereader' ];
const THERMAL = '/sys/class/thermal';
const HWMON = '/sys/class/hwmon';
const MAX_ZONES = 16;
const PSTORE = '/sys/fs/pstore';
const PSTORE_MAX = 131072;
const MAX_RECORDS = 8;
const MAX_CRASHES = 4;
const MAX_HOSTS = 512;
const MAX_PER_PORT = 128;
/* the kernel's numbers, as rtnl.const */
const NUD_NOARP = 0x40, NUD_PERMANENT = 0x80, NTF_SELF = 0x02;
const NUD_HEARD = 0x02 | 0x04 | 0x08 | 0x10;   /* reachable, stale, delay, probe */
const NEIGH_FRESH_S = 300;
const AF_INET = 2, AF_INET6 = 10, RT_TABLE_MAIN = 254, RTN_UNICAST = 1;

/* rpcd ubus status codes */
const INVALID_ARGUMENT = 2;
const METHOD_NOT_FOUND = 3;

/* argument policy of each method (rpcd rejects unknown names and wrong types) */
const POLICY = {
	wireless: {},
	thermal: {},
	crash: {},
	wired: {},
	routes: {},
	proxies: {},
	survey: { device: 'string' },
	stations: { device: 'string', macs: 'array' },
	set_alias: { mac: 'string', name: 'string', icon: 'string' },
	set_port: { device: 'string', name: 'string', icon: 'string' },
	set_quiet: { mac: 'string', quiet: 'boolean' }
};

const PROXY_SERVICES = [ 'openclash', 'passwall', 'passwall2', 'mihomo', 'nikki', 'homeproxy', 'shellcrash', 'sing-box' ];
const PROXY_PROC_SERVICES = [ 'passwall', 'passwall2' ];
const PROC_SCAN_MAX = 2048;
const CMDLINE_MAX = 64;

function proxies(reply, proc) {
	const out = [], state = {}, needProc = [];
	if (!reply || typeof reply !== 'object' || Array.isArray(reply)) return out;
	const hasInit = proc && typeof proc.hasInit === 'function' ? proc.hasInit : () => false;
	const hasBin = proc && typeof proc.hasBin === 'function' ? proc.hasBin : () => false;
	const readProc = proc && typeof proc.entries === 'function' ? proc.entries : () => [];
	for (const id of PROXY_SERVICES) {
		const svc = Object.prototype.hasOwnProperty.call(reply, id) ? reply[id] : null;
		if (svc && typeof svc === 'object' && !Array.isArray(svc)) {
			const inst = svc.instances;
			let running = false;
			if (inst && typeof inst === 'object' && !Array.isArray(inst)) {
				for (const i of Object.values(inst)) {
					if (i && typeof i === 'object' && i.running === true) { running = true; break; }
				}
			}
			state[id] = running;
		} else if (PROXY_PROC_SERVICES.includes(id) && hasInit(id)) {
			state[id] = false;
			if (hasBin(id)) needProc.push(id);
		}
	}
	if (needProc.length) {
		const found = {};
		let left = needProc.length, scanned = 0;
		for (const e of readProc()) {
			if (++scanned > PROC_SCAN_MAX) break;
			if (!e || typeof e.name !== 'string' || !/^[0-9]+$/.test(e.name)) continue;
			const cmd = typeof e.cmdline === 'string' ? e.cmdline.slice(0, CMDLINE_MAX) : '';
			if (!cmd.length) continue;
			for (const id of needProc) {
				if (found[id]) continue;
				if (cmd.startsWith('/tmp/etc/' + id + '/bin/') || cmd.startsWith('/var/etc/' + id + '/bin/')) {
					found[id] = true;
					state[id] = true;
					if (--left <= 0) break;
				}
			}
			if (left <= 0) break;
		}
	}
	for (const id of PROXY_SERVICES)
		if (typeof state[id] === 'boolean') out.push({ id, running: state[id] });
	return out;
}

function normMac(v) {
	if (typeof v !== 'string') return null;
	let h = v.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '').toLowerCase();
	if (/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(h)) return h;
	if (/^[0-9a-f]{2}(-[0-9a-f]{2}){5}$/.test(h)) return h.replace(/-/g, ':');
	if (/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/.test(h) || /^[0-9a-f]{12}$/.test(h)) {
		h = h.replace(/\./g, '');
		return h.match(/../g).join(':');
	}
	return null;
}

function isMulticast(mac) { return (parseInt(mac.slice(0, 2), 16) & 1) === 1; }

function forbidden(cp) {
	return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f) ||
		cp === 0xad || cp === 0x34f || cp === 0x61c || cp === 0x115f || cp === 0x1160 ||
		cp === 0x17b4 || cp === 0x17b5 || cp === 0x180e || cp === 0x200b || cp === 0x200e || cp === 0x200f ||
		(cp >= 0x2028 && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x206f) || cp === 0x3164 ||
		(cp >= 0xfe00 && cp <= 0xfe0d) || cp === 0xfeff || cp === 0xffa0 || (cp >= 0xfff9 && cp <= 0xfffb) ||
		(cp >= 0xe0000 && cp <= 0xe007f) ||
		(cp >= 0xd800 && cp <= 0xdfff);   /* a lone surrogate (not UTF-8 encodable) */
}

function isSpace(cp) {
	return cp === 0x20 || cp === 0xa0 || cp === 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
		cp === 0x202f || cp === 0x205f || cp === 0x3000;
}

/* -> { ok: true, value } | { ok: false, error } */
function validateName(name) {
	if (name == null) name = '';
	if (typeof name !== 'string') return { ok: false, error: 'invalid-name' };
	const cps = Array.from(name);
	if (name.length > NAME_MAX_UNITS) return { ok: false, error: 'name-too-long' };
	if (cps.some(c => forbidden(c.codePointAt(0)))) return { ok: false, error: 'invalid-name' };
	let out = '', count = 0, pending = false;
	for (const c of cps) {
		if (isSpace(c.codePointAt(0))) { pending = true; continue; }
		if (pending && count) { out += ' '; count++; }
		pending = false;
		out += c;
		count++;
	}
	if (count > NAME_MAX) return { ok: false, error: 'name-too-long' };
	return { ok: true, value: out };
}

function scalar(v) { return [ 'string', 'number', 'boolean' ].includes(typeof v) ? v : null; }
function shortString(v, max) { return (typeof v === 'string' && Buffer.byteLength(v) <= max) ? v : null; }
function obj(v) { return (v && typeof v === 'object' && !Array.isArray(v)) ? v : {}; }

/* the encryption mode's leading run of mode characters, nothing after it */
function encryption(v) { const m = typeof v === 'string' ? /^[A-Za-z0-9+\/_-]{1,40}/.exec(v) : null; return m ? m[0] : null; }

function reduceIface(i) {
	const c = obj(i.config);
	const networks = (Array.isArray(c.network) ? c.network : [ c.network ]).filter(n => typeof n === 'string' && Buffer.byteLength(n) <= 64);
	return {
		ifname: shortString(i.ifname, 64),
		section: shortString(i.section, 64),
		config: {
			ssid: shortString(c.ssid, 128),
			mode: shortString(c.mode, 32),
			hidden: scalar(c.hidden),
			encryption: encryption(c.encryption),
			ieee80211w: scalar(c.ieee80211w),
			ieee80211r: scalar(c.ieee80211r),
			ieee80211k: scalar(c.ieee80211k),
			ieee80211v: scalar(c.ieee80211v),
			network: networks,
			macaddr: normMac(c.macaddr)
		}
	};
}

function reduceRadio(r) {
	const c = obj(r.config);
	return {
		up: r.up === true,
		pending: r.pending === true,
		disabled: r.disabled === true,
		config: {
			band: shortString(c.band, 16),
			channel: scalar(c.channel),
			htmode: shortString(c.htmode, 16),
			country: shortString(c.country, 8),
			txpower: scalar(c.txpower),
			disabled: scalar(c.disabled)
		},
		interfaces: (Array.isArray(r.interfaces) ? r.interfaces : []).filter(i => i && typeof i === 'object' && !Array.isArray(i)).map(reduceIface)
	};
}

/* network.wireless status -> reply of luci.vantage wireless */
function reduceWireless(status) {
	const out = {};
	for (const [ name, r ] of Object.entries(obj(status)))
		if (r && typeof r === 'object' && !Array.isArray(r) && /^[A-Za-z0-9_.-]{1,64}$/.test(name)) out[name] = reduceRadio(r);
	return out;
}

/* a boolean option that is on, read as the init scripts read it
   (config_get_bool; netifd takes '1' and 'true'), as the plugin's uci_true() */
function uciTrue(v) {
	return [ '1', 'on', 'true', 'yes', 'enabled' ].includes(v);
}

function uciBool(v) {
	if (v == null) return false;
	return uciTrue(v) ? true : [ '0', 'off', 'false', 'no', 'disabled' ].includes(v) ? false : null;
}

/* qcawificfg80211 (QSDK firmware such as QWRT), as the plugin's
   qca_ifname() and qca_htmode(): a section without ifname is named after
   its interface, taken when exists(name) says the device is there; htmode
   is HT20 to HT160 whatever the standard, which hwmode carries */
function qcaIfname(s, exists) {
	const n = s['.name'];
	return (typeof n === 'string' && /^[A-Za-z0-9_.-]{1,15}$/.test(n) && n !== '.' && n !== '..' && exists(n)) ? n : null;
}

function qcaHtmode(c) {
	const ht = typeof c.htmode === 'string' ? /^HT(20|40|80|160)$/.exec(c.htmode) : null;
	const hw = typeof c.hwmode === 'string' ? c.hwmode.toLowerCase() : '';
	if (!ht) return c.htmode;
	return hw.includes('be') ? 'EHT' + ht[1] : hw.includes('ax') ? 'HE' + ht[1] : hw.includes('ac') ? 'VHT' + ht[1] : c.htmode;
}

/* The same reply from uci wireless sections ([ { '.name', '.type', ... } ]
   in config order; null without the config), as the plugin's
   wireless_from_config(): enabled interfaces that name their ifname (or,
   on qcawificfg80211, are named after one that exists(name)), the first
   section per name, no run state, no txpower */
function wirelessFromConfig(sections, exists) {
	const out = {};
	for (const [ name, r ] of configRadios(sections, exists)) out[name] = Object.assign(reduceRadio(r), { source: 'config' });
	return out;
}

/* the radios of those sections, as the plugin's config_radios(): each
   with its whole section (config) and the interfaces wirelessFromConfig()
   takes for it, in a Map by name */
function configRadios(sections, exists) {
	const radios = new Map(), taken = new Set();
	const there = typeof exists === 'function' ? exists : () => false;
	const list = Array.isArray(sections) ? sections.filter(s => s && typeof s === 'object') : [];
	for (const s of list)
		if (s['.type'] === 'wifi-device' && /^[A-Za-z0-9_.-]{1,64}$/.test(s['.name']))
			radios.set(s['.name'], { disabled: uciTrue(s.disabled),
				config: Object.assign({}, s, { txpower: null, htmode: s.type === 'qcawificfg80211' ? qcaHtmode(s) : s.htmode }), interfaces: [] });
	for (const s of list) {
		if (s['.type'] !== 'wifi-iface') continue;
		const r = typeof s.device === 'string' ? radios.get(s.device) : null;
		const ifname = (s.ifname == null && r && r.config.type === 'qcawificfg80211') ? qcaIfname(s, there) : s.ifname;
		if (!r || uciTrue(s.disabled) || typeof ifname !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(ifname) || taken.has(ifname)) continue;
		taken.add(ifname);
		r.interfaces.push({ ifname, section: s['.name'],
			config: Object.assign({}, s, { network: typeof s.network === 'string' ? s.network.split(/\s+/).filter(n => n !== '') : s.network }) });
	}
	return radios;
}

/* the interfaces hostapd made for a network's VLANs (#164), as the
   plugin's ap_vlans() reads them from the kernel's dump of the wireless
   interfaces (`ifaces`, as ucode's nl80211 gives it): { ap interface:
   [ name ] }. AP_VLAN interfaces (iftype 4) with the address of exactly
   one access point interface (3) on their wiphy; not a WDS station's
   (<ifname>.staN); 32 in all */
function apVlans(ifaces) {
	const res = Array.isArray(ifaces) ? ifaces : (ifaces && typeof ifaces === 'object') ? [ ifaces ] : [];
	const key = i => (i && typeof i === 'object' && !Array.isArray(i) && Number.isInteger(i.wiphy) && typeof i.ifname === 'string' && /^[A-Za-z0-9_.-]{1,15}$/.test(i.ifname) && normMac(i.mac))
		? i.wiphy + ' ' + normMac(i.mac) : null;
	const aps = new Map(), out = Object.create(null);
	let n = 0;
	for (const i of res) {
		const k = key(i);
		if (k && i.iftype === 3) aps.set(k, aps.has(k) ? false : i.ifname);
	}
	for (const i of res) {
		if (n >= 32) break;
		const k = key(i), ap = (k && i.iftype === 4) ? aps.get(k) : null;
		if (!ap || i.ifname.indexOf(ap + '.sta') === 0) continue;
		(out[ap] || (out[ap] = [])).push(i.ifname);
		n++;
	}
	for (const ap of Object.keys(out)) out[ap].sort();
	return out;
}

/* reply of luci.vantage wireless: network.wireless status, or, when that
   object is missing (status null), the wireless config */
/* netifd's status, unless it is missing or skipped every radio (no
   handler for the vendor's driver type): then the config. Each access
   point interface with its VLANs' interfaces (apVlans), where it has any */
function wirelessReply(status, sections, exists, ifaces) {
	const out = (status && typeof status === 'object' && !Array.isArray(status) && Object.keys(status).length) ? reduceWireless(status) : wirelessFromConfig(sections, exists);
	const vl = apVlans(ifaces);
	for (const r of Object.values(out))
		for (const i of r.interfaces)
			if (typeof i.ifname === 'string' && Object.prototype.hasOwnProperty.call(vl, i.ifname)) i.vlans = vl[i.ifname];
	return out;
}

/* uci sections of one config from the store, in config order; null when
   the config is missing */
function storeSections(store, config) {
	const r = store.uci('get', { config });
	if (!(r && Array.isArray(r.result) && r.result[0] === 0)) return null;
	return Object.values(r.result[1].values || {}).sort((a, b) => (a['.index'] ?? 0) - (b['.index'] ?? 0));
}

/* The uci work of set_alias and set_port against a minimal cursor:
     { sections(): [ { '.name', '.type', ... } ], add(type, name) -> sid,
       set(sid, opt, value), del(sid, opt?), commit() -> bool,
       revert()? }
   A new section gets a name made of its key (the plugin's section_id):
   no other station or port gets it later, and it is none that libuci
   makes up. Where a section that is not the key's holds it, the change
   is refused.
   One named section a key (the plugin's store_name): kind and opt are
   the section type and the option that holds the key, same(s) whether a
   section is the key's */
function sectionId(kind, key) {
	return kind + '_' + key.replace(/[^A-Za-z0-9]/g, c => c === ':' ? '' : '_' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

function storeName(uci, kind, opt, key, same, name, icon, max) {
	const sections = uci.sections(), all = sections.filter(s => s['.type'] === kind);
	const mine = all.filter(same);
	let sid = mine.length ? mine[0]['.name'] : null, op;
	if (name === '') {
		if (!sid) return { ok: true, op: 'none' };
		mine.forEach(s => uci.del(s['.name']));
		op = 'delete';
	}
	else {
		if (sid) {
			/* stored as asked already: nothing is written */
			if (mine.length === 1 && mine[0][opt] === key && mine[0].name === name && (mine[0].icon ?? null) === (icon || null)) return { ok: true, op: 'set' };
			/* one section a key: update the first, drop duplicates */
			mine.slice(1).forEach(s => uci.del(s['.name']));
			if (icon === '' && mine[0].icon != null) uci.del(sid, 'icon');
			op = 'set';
		}
		else {
			if (all.length >= max) return { ok: false, error: 'too-many' };
			sid = sectionId(kind, key);
			if (sections.some(s => s['.name'] === sid) || !uci.add(kind, sid)) return { ok: false, error: 'failed' };
			op = 'add';
		}
		uci.set(sid, opt, key);
		uci.set(sid, 'name', name);
		if (icon !== '') uci.set(sid, 'icon', icon);
	}
	if (!uci.commit()) {
		/* a failed commit leaves the change pending: drop it */
		if (uci.revert) uci.revert();
		return { ok: false, error: 'failed' };
	}
	return { ok: true, op };
}

function setAlias(uci, args) {
	const mac = normMac(args.mac);
	if (!mac || isMulticast(mac)) return { ok: false, error: 'invalid-mac' };
	const v = validateName(args.name);
	if (!v.ok) return v;
	const icon = args.icon ?? '';
	if (icon !== '' && !ICONS.includes(icon)) return { ok: false, error: 'invalid-icon' };
	const r = storeName(uci, 'client', 'mac', mac, s => normMac(s.mac) === mac, v.value, icon, MAX_ALIASES);
	return r.ok ? { ...r, mac } : r;
}

/* set_port (#196): a port section a device, at most MAX_PORT_NAMES; its
   icon a station's or 'ap' */
const MAX_PORT_NAMES = 64;
const PORT_DEV = /^[A-Za-z0-9_.-]{1,15}$/;
function setPort(uci, args) {
	const device = args.device;
	if (typeof device !== 'string' || !PORT_DEV.test(device)) return { ok: false, error: 'invalid-device' };
	const v = validateName(args.name);
	if (!v.ok) return v;
	const icon = args.icon ?? '';
	if (icon !== '' && icon !== 'ap' && !ICONS.includes(icon)) return { ok: false, error: 'invalid-icon' };
	const r = storeName(uci, 'port', 'device', device, s => s.device === device, v.value, icon, MAX_PORT_NAMES);
	return r.ok ? { ...r, device } : r;
}

/* set_quiet's uci work (#110): a quiet section per muted MAC, at most
   MAX_QUIET, against the same minimal cursor as setAlias */
const MAX_QUIET = 512;
function setQuiet(uci, args) {
	const mac = normMac(args.mac);
	if (!mac || isMulticast(mac)) return { ok: false, error: 'invalid-mac' };
	if (typeof args.quiet !== 'boolean') return { ok: false, error: 'invalid-value' };
	const sections = uci.sections(), quiet = sections.filter(s => s['.type'] === 'quiet');
	const mine = quiet.filter(s => normMac(s.mac) === mac).map(s => s['.name']);
	let op;
	if (args.quiet) {
		if (mine.length) return { ok: true, op: 'none', mac };
		if (quiet.length >= MAX_QUIET) return { ok: false, error: 'too-many' };
		const sid = sectionId('quiet', mac);
		if (sections.some(s => s['.name'] === sid) || !uci.add('quiet', sid)) return { ok: false, error: 'failed' };
		uci.set(sid, 'mac', mac);
		op = 'add';
	}
	else {
		if (!mine.length) return { ok: true, op: 'none', mac };
		mine.forEach(sid => uci.del(sid));
		op = 'delete';
	}
	if (!uci.commit()) {
		if (uci.revert) uci.revert();
		return { ok: false, error: 'failed' };
	}
	return { ok: true, op, mac };
}

/* rpcd's argument check: every argument must be in the policy with the
   declared type (absent ones are fine) */
function argsOk(method, args) {
	const pol = POLICY[method];
	for (const [ k, v ] of Object.entries(args || {})) {
		if (k === 'ubus_rpc_session') continue;
		if (!Object.prototype.hasOwnProperty.call(pol, k)) return false;
		const t = Array.isArray(v) ? 'array' : v === null ? 'null' : typeof v;
		if (t !== pol[k]) return false;
	}
	return true;
}

/* survey: [ { mhz, noise } ] of an nl80211 survey dump of dev (an
   array of messages; null for none or a failure, false when cut short), as the
   plugin's survey(): each channel with a noise value, at most MAX_SURVEY.
   wireless(dev) stands for the plugin's phy80211 check: an interface
   cfg80211 does not drive is not asked (#124) */
const MAX_SURVEY = 256, MAX_MHZ = 100000;
function survey(dev, dump, wireless) {
	const out = [];
	if (typeof dev !== 'string' || !/^[A-Za-z0-9_.-]{1,15}$/.test(dev) || dev === '.' || dev === '..' || !wireless(dev)) return out;
	const res = Array.isArray(dump) ? dump : (dump && typeof dump === 'object') ? [ dump ] : [];
	for (const m of res) {
		const s = (m && typeof m === 'object' && !Array.isArray(m) && m.survey_info && typeof m.survey_info === 'object' && !Array.isArray(m.survey_info)) ? m.survey_info : null;
		const mhz = s ? s.frequency : null, noise = s ? s.noise : null;
		if (!Number.isInteger(mhz) || mhz <= 0 || mhz > MAX_MHZ || !Number.isInteger(noise) || noise === 0 || noise < -128 || noise > 127) continue;
		out.push({ mhz, noise });
		if (out.length >= MAX_SURVEY) break;
	}
	return out;
}

/* stations: { mac: { rx_bytes, tx_bytes, rx_packets, tx_packets } } for
   the MACs in macs on dev, as the plugin's stations(): only where
   wireless(dev) says cfg80211 drives dev (its phy80211 check) and the uci
   wireless sections give it a qcawificfg80211 radio (as configRadios()
   names its interfaces, exists(name): the device is there), and Wi-Fi DS
   does not carry that interface's frames (qcaDs). Each unicast
   MAC is asked for once, MAX_STATIONS at most, of station(mac), which
   stands for one NL80211_CMD_GET_STATION (its reply, as ucode's nl80211
   gives it); a station without a counter is left out */
const MAX_STATIONS = 128, MAX_COUNTER = Number.MAX_SAFE_INTEGER;
/* whether Wi-Fi DS carries the frames of an interface (its wifi-iface
   section c), as the plugin's qca_ds(): ppe_vp 3, unless a qcawifi
   section turns ppe_ds_enable off */
function qcaDs(c, sections) {
	if (String(c && c.ppe_vp) !== '3') return false;
	const list = Array.isArray(sections) ? sections.filter(s => s && typeof s === 'object') : [];
	return !list.some(s => s['.type'] === 'qcawifi' && [ '0', 'off', 'false', 'no', 'disabled' ].includes(s.ppe_ds_enable));
}
function stations(dev, macs, sections, exists, wireless, station) {
	const out = {}, asked = new Set();
	if (typeof dev !== 'string' || !/^[A-Za-z0-9_.-]{1,15}$/.test(dev) || dev === '.' || dev === '..' || !wireless(dev) || !Array.isArray(macs)) return out;
	const r = [ ...configRadios(sections, exists).values() ].find(r => r.config.type === 'qcawificfg80211' && r.interfaces.some(i => i.ifname === dev));
	const ic = r ? r.interfaces.find(i => i.ifname === dev).config : null;
	if (!ic || qcaDs(ic, sections)) return out;
	const counter = v => Number.isInteger(v) && v >= 0 && v <= MAX_COUNTER ? v : null;
	for (const m of macs.slice(0, MAX_STATIONS)) {
		const mac = normMac(m);
		if (!mac || isMulticast(mac) || asked.has(mac)) continue;
		asked.add(mac);
		const res = station(mac);
		const s = (res && typeof res === 'object' && !Array.isArray(res) && res.sta_info && typeof res.sta_info === 'object' && !Array.isArray(res.sta_info)) ? res.sta_info : {};
		const got = {
			rx_bytes: counter(s.rx_bytes64) ?? counter(s.rx_bytes),
			tx_bytes: counter(s.tx_bytes64) ?? counter(s.tx_bytes),
			rx_packets: counter(s.rx_packets),
			tx_packets: counter(s.tx_packets)
		};
		const c = {};
		for (const [ k, v ] of Object.entries(got)) if (v != null) c[k] = v;
		if (Object.keys(c).length) out[mac] = c;
	}
	return out;
}

/* thermal: [ { zone, type, temp } ] from a fixtures.js Fixtures (or
   nothing), as the plugin's thermal(): readfile with the same limits */
function thermal(fixtures) {
	const text = (p, limit) => { const b = fixtures.read(p); return b ? b.subarray(0, limit).toString('utf8') : ''; };
	const zones = ((fixtures && fixtures.list(THERMAL)) || []).map(e => e.name).filter(n => /^thermal_zone[0-9]{1,3}$/.test(n));
	const out = [], seen = Object.create(null);
	for (const n of zones.sort((a, b) => a.slice(12) - b.slice(12))) {
		if (out.length >= MAX_ZONES) break;
		const temp = text(THERMAL + '/' + n + '/temp', 16).trim();
		if (!/^-?[0-9]{1,7}$/.test(temp)) continue;
		const raw = text(THERMAL + '/' + n + '/type', 64).trim();
		const kind = /^[A-Za-z0-9_.-]{1,40}$/.test(raw) ? raw : '';
		if (kind) seen[kind.toLowerCase().replace(/-/g, '_')] = true;
		out.push({ zone: n, type: kind, temp: parseInt(temp, 10) });
	}
	if (out.length >= MAX_ZONES) return out;
	const hwmons = ((fixtures && fixtures.list(HWMON)) || []).map(e => e.name).filter(h => /^hwmon[0-9]{1,3}$/.test(h));
	for (const h of hwmons.sort((a, b) => a.slice(5) - b.slice(5))) {
		if (out.length >= MAX_ZONES) break;
		const rawChip = text(HWMON + '/' + h + '/name', 64).trim();
		const chip = /^[A-Za-z0-9_.-]{1,40}$/.test(rawChip) ? rawChip : '';
		if (chip && seen[chip.toLowerCase().replace(/-/g, '_')]) continue;
		const inputs = ((fixtures && fixtures.list(HWMON + '/' + h)) || []).map(e => e.name).filter(f => /^temp([0-9]{1,2})_input$/.test(f));
		for (const f of inputs.sort((a, b) => parseInt(a.slice(4, -6), 10) - parseInt(b.slice(4, -6), 10))) {
			if (out.length >= MAX_ZONES) break;
			const m = /^temp([0-9]{1,2})_input$/.exec(f);
			const temp = text(HWMON + '/' + h + '/' + f, 16).trim();
			if (!/^-?[0-9]{1,7}$/.test(temp)) continue;
			const rawLabel = text(HWMON + '/' + h + '/temp' + m[1] + '_label', 64).trim();
			const label = /^[A-Za-z0-9 _.:\/-]{1,40}$/.test(rawLabel) ? rawLabel : '';
			const kind = chip && label ? ((chip.length + 1 + label.length <= 40) ? chip + ' ' + label : label) : (label || chip);
			out.push({ zone: h + '/temp' + m[1], type: kind, temp: parseInt(temp, 10) });
		}
	}
	return out;
}

/* crash: { pstore, now, crashes } from a fixtures.js Fixtures (or
   nothing), as the plugin's crash(): the same names, caps, rules and
   order. A record is read as bytes (latin1), and each line only up to a
   NUL, as ucode's regexes read it */
function crashKind(line) {
	if (/soft lockup|hard LOCKUP|hung_task/.test(line)) return 'watchdog';
	if (/Unable to handle kernel|Internal error:/.test(line)) return 'oops';
	return line.includes('BUG:') ? 'bug' : null;
}
function crashRecord(rec) {
	const lines = rec.split('\n');
	let kind = null, panic = null, pc = null;
	for (let i = lines.length - 1; i >= 0 && (kind == null || panic == null || pc == null); i--) {
		const nul = lines[i].indexOf('\0'), l = nul < 0 ? lines[i] : lines[i].slice(0, nul);
		if (panic == null) {
			const m = /Kernel panic - not syncing: ([\s\S]*)$/.exec(l);   /* any byte: "." would stop at a CR */
			if (m) { panic = m[1].replace(/ \]---[ \t\r]*$/, '').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, ''); continue; }
		}
		if (pc == null) pc = /(^|[ >])(pc : |PC is at |epc *: *[0-9a-f]+ |RIP: [0-9a-f]{4}:)([A-Za-z0-9_.]+)\+0x[0-9a-f]+\/0x[0-9a-f]+( \[([A-Za-z0-9_]+)\])?/.exec(l);
		if (kind == null) kind = crashKind(l);
	}
	if (kind == null && panic == null) return null;
	const fn = pc && pc[3], mod = pc && pc[5];
	return { kind: kind || 'panic', reason: panic != null && /^[A-Za-z0-9 _.,:()/'!=-]{1,120}$/.test(panic) ? panic : '',
		fn: fn && /^[A-Za-z0-9_.]{1,64}$/.test(fn) ? fn : '', module: mod && /^[A-Za-z0-9_]{1,64}$/.test(mod) ? mod : '' };
}
function crash(fixtures) {
	const entries = fixtures ? fixtures.list(PSTORE) : null, out = [];
	const names = (entries || []).map(e => e.name).filter(n => /^dmesg-[a-z0-9]{1,16}-[0-9]{1,3}$/.test(n)).sort().slice(0, MAX_RECORDS);
	for (const n of names) {
		const b = fixtures.read(PSTORE + '/' + n);
		if (!b) continue;
		const c = crashRecord(b.subarray(0, PSTORE_MAX).toString('latin1'));
		if (!c) continue;
		const at = entries.find(e => e.name === n).mtime;
		out.push({ name: n, at: Number.isInteger(at) ? at : null, kind: c.kind, reason: c.reason, fn: c.fn, module: c.module });
	}
	out.sort((a, b) => ((b.at == null ? -1 : b.at) - (a.at == null ? -1 : a.at)) || (a.name < b.name ? -1 : 1));
	return { pstore: entries != null, now: Math.floor(Date.now() / 1000), crashes: out.slice(0, MAX_CRASHES) };
}

/* wired: [ { mac, port, bridge, vlan, seen } ] from an rtnl-shaped dump
   of the bridge forwarding database (or nothing), as the plugin's wired():
   at most MAX_PER_PORT a port. The replay has no crowded bridge. */
function wired(fdb, reply = {}) {
	const out = [], per = Object.create(null);
	const netdev = v => typeof v === 'string' && /^[A-Za-z0-9_.-]{1,15}$/.test(v);
	if (!Array.isArray(fdb)) reply.unavailable = true;
	for (const n of Array.isArray(fdb) ? fdb : []) {
		const mac = (n && typeof n === 'object' && !Array.isArray(n)) ? normMac(n.lladdr) : null;
		if (!mac || isMulticast(mac) || !Number.isInteger(n.state) || (n.state & NUD_PERMANENT) ||
		    (Number.isInteger(n.flags) && (n.flags & NTF_SELF)) || !netdev(n.master) || !netdev(n.dev)) continue;
		if (out.length >= MAX_HOSTS || (per[n.dev] || 0) >= MAX_PER_PORT) {
			reply.truncated = true;
			if (out.length >= MAX_HOSTS) break;
			continue;
		}
		per[n.dev] = (per[n.dev] || 0) + 1;
		const upd = n.cacheinfo && n.cacheinfo.updated;
		out.push({
			mac, port: n.dev, bridge: n.master,
			vlan: Number.isInteger(n.vlan) && n.vlan > 0 && n.vlan < 4095 ? n.vlan : null,
			seen: !(n.state & NUD_NOARP) && Number.isInteger(upd) && upd >= 0 ? Math.floor(upd / 100) : null
		});
	}
	return out;
}

/* neighbours: [ { mac, dev, seen } ] from the two neighbour dumps as rtnl
   gives them, { 2: IPv4's, 10: IPv6's } (or nothing), as the plugin's
   neighbours(): the hosts on a network without a bridge (#178). `plain`
   says whether a device is no bridge and no interface cfg80211 drives;
   a VLAN on one by its name (br-lan.20) is left out too. The replay's
   are routed.js's (--routed), already in this form. */
function neighbours(dumps, plain) {
	const out = [], at = Object.create(null), per = Object.create(null);
	const netdev = v => typeof v === 'string' && /^[A-Za-z0-9_.-]{1,15}$/.test(v);
	for (const fam of [ AF_INET, AF_INET6 ]) {
		const dump = dumps && typeof dumps === 'object' ? dumps[fam] : null;
		for (const n of Array.isArray(dump) ? dump : []) {
			const mac = (n && typeof n === 'object' && !Array.isArray(n)) ? normMac(n.lladdr) : null;
			const dev = mac && netdev(n.dev) ? n.dev : null;
			const age = dev && n.cacheinfo && typeof n.cacheinfo === 'object' && !Array.isArray(n.cacheinfo) ? n.cacheinfo.confirmed : null;
			if (!dev || isMulticast(mac) || !Number.isInteger(n.state) || !(n.state & NUD_HEARD) ||
			    !Number.isInteger(age) || age < 0 || age >= NEIGH_FRESH_S * 100) continue;
			const k = dev + '|' + mac, seen = Math.floor(age / 100);
			if (at[k]) at[k].seen = Math.min(at[k].seen, seen);
			else if (plain(dev) && plain(dev.split('.')[0]) && out.length < MAX_HOSTS && (per[dev] || 0) < MAX_PER_PORT) {
				per[dev] = (per[dev] || 0) + 1;
				out.push(at[k] = { mac, dev, seen });
			}
		}
	}
	return out;
}

/* routes: [ { family, dev, metric } ] from the two lookups' answers as
   rtnl gives them, { 2: IPv4's, 10: IPv6's } (a route, false for the
   kernel's error, which for a lookup is no route, null when not sent), as
   the plugin's routes(): a unicast default route in the main table (no
   dst) is kept, IPv4 then IPv6, dev null over several next hops; null
   when a lookup was not sent */
function routes(answers) {
	const out = [];
	const netdev = v => typeof v === 'string' && /^[A-Za-z0-9_.-]{1,15}$/.test(v) ? v : null;
	for (const fam of [ AF_INET, AF_INET6 ]) {
		const r = answers && typeof answers === 'object' ? answers[fam] : null;
		if (r === null || r === undefined) return null;
		if (typeof r !== 'object' || Array.isArray(r) || r.family !== fam || r.dst != null || r.table !== RT_TABLE_MAIN || r.type !== RTN_UNICAST) continue;
		const m = r.priority ?? 0;
		out.push({ family: fam === AF_INET ? 4 : 6, dev: netdev(r.oif), metric: Number.isInteger(m) && m >= 0 ? m : 0 });
		const hops = r.multipath;
		if (fam === AF_INET && r.oif == null && Array.isArray(hops) && hops.length >= 2 && hops.length <= 5 &&
		    hops.every(h => h && netdev(h.dev) && Number.isInteger(h.weight) && h.weight >= 1 && h.weight <= 256) &&
		    new Set(hops.map(h => h.dev)).size === hops.length)
			out[out.length - 1].multipath = hops.map(h => ({ dev: h.dev, weight: h.weight }));
	}
	return out;
}

/* Read-only flow offloading state ('none', 'sw', 'hw' or null), matching
   the plugin's offload() */
function offload(sections, refcnt) {
	const ref = typeof refcnt === 'string' ? refcnt.slice(0, 16).trim() : '';
	const k = /^[0-9]{1,6}$/.test(ref) ? parseInt(ref, 10) : null;
	if (k === 0) return 'none';
	let sw = null, hw = false;
	if (Array.isArray(sections)) {
		sw = false;
		for (const s of sections) {
			if (!s || typeof s !== 'object' || s['.type'] !== 'defaults' || sw == null) continue;
			const f = uciBool(s.flow_offloading), h = uciBool(s.flow_offloading_hw);
			if (f == null || (f && h == null)) { sw = null; continue; }
			if (f) {
				sw = true;
				if (h) hw = true;
			}
		}
	}
	if (sw == null) return null;
	return (k != null || sw) ? (hw ? 'hw' : 'sw') : 'none';
}

/* The replay's kernel: the lookups' answers (for routes()) from netifd's
   routes as the kernel keeps them. netifd adds a route replacing one of
   the same family and metric, so of a tunnel's and its line's the
   tunnel's is kept, added later (a tunnel waits for a route to its
   endpoint); a lookup answers with the lowest metric left, or false
   when the family has none. Invented here; the device answers from its
   own table. */
const TUNNEL_PROTO = /^(wireguard|openvpn|gre|vti|xfrm|ipip|6in4)$/;
function kernelLookup(ifaces) {
	const best = { [AF_INET]: null, [AF_INET6]: null };
	for (const i of Array.isArray(ifaces) ? ifaces : []) {
		if (!i || !i.up) continue;
		for (const r of Array.isArray(i.route) ? i.route : []) {
			if (!r || +r.mask !== 0 || (r.target !== '0.0.0.0' && r.target !== '::')) continue;
			const v6 = r.target === '::', fam = v6 ? AF_INET6 : AF_INET;
			const t = r.table != null ? r.table : i[v6 ? 'ip6table' : 'ip4table'];
			if (!(t == null || t === '' || t === 'main' || +t === 254)) continue;
			let m = r.metric != null ? +r.metric : +i.metric;
			m = isFinite(m) ? m : 0;
			if (v6 && m === 0) m = 1024;
			const tun = TUNNEL_PROTO.test(i.proto || ''), b = best[fam];
			if (!b || m < b.priority || (m === b.priority && tun && !b.tun))
				best[fam] = { tun, family: fam, table: RT_TABLE_MAIN, type: RTN_UNICAST, oif: i.l3_device || i.device, priority: m };
		}
	}
	const answer = b => b ? { family: b.family, table: b.table, type: b.type, oif: b.oif, priority: b.priority } : false;
	return { [AF_INET]: answer(best[AF_INET]), [AF_INET6]: answer(best[AF_INET6]) };
}

/* a uci cursor on the replay store's overlay for one config */
function storeCursor(store) {
	const u = (method, a) => store.uci(method, Object.assign({ config: CONFIG }, a));
	const ok = r => r && Array.isArray(r.result) && r.result[0] === 0;
	return {
		sections: () => {
			const r = u('get', {});
			return ok(r) ? Object.values(r.result[1].values || {}) : [];
		},
		add: (type, name) => { const r = u('add', { type, name }); return ok(r) ? r.result[1].section : null; },
		set: (sid, opt, value) => u('set', { section: sid, values: { [opt]: value } }),
		del: (sid, opt) => u('delete', opt == null ? { section: sid } : { section: sid, option: opt }),
		commit: () => ok(u('commit', {}))
	};
}

/* JSON-RPC reply body for one call on luci.vantage */
function call(store, method, args) {
	args = (args && typeof args === 'object') ? args : {};
	if (!Object.prototype.hasOwnProperty.call(POLICY, method)) return { result: [ METHOD_NOT_FOUND ] };
	if (!argsOk(method, args)) return { result: [ INVALID_ARGUMENT ] };
	if (method === 'wireless') {
		const status = store.data('network.wireless', 'status', {});
		const empty = status && typeof status === 'object' && !Object.keys(status).length;
		const devs = obj(store.data('network.device', 'status', {}));
		return { result: [ 0, wirelessReply(status, status == null || empty ? storeSections(store, 'wireless') : null, n => Object.prototype.hasOwnProperty.call(devs, n)) ] };
	}
	if (method === 'thermal') return { result: [ 0, { zones: thermal(store.fixtures) } ] };
	if (method === 'crash') return { result: [ 0, crash(store.fixtures) ] };
	if (method === 'survey') return { result: [ 0, { results: survey(args.device, null, () => false) } ] };
	if (method === 'stations') return { result: [ 0, { stations: stations(args.device, args.macs, null, () => false, () => false, () => null) } ] };
	if (method === 'wired') {
		const reply = {};
		reply.hosts = wired(store.synthetic && store.synthetic.fdb ? store.synthetic.fdb() : [], reply);
		return { result: [ 0, reply ] };
	}
	if (method === 'routes') {
		const dump = typeof store.ifaceDump === 'function' ? store.ifaceDump() : ((store.data('network.interface', 'dump', {}) || {}).interface || null);
		return { result: [ 0, { routes: routes(kernelLookup(dump)), offload: offload(storeSections(store, 'firewall')) } ] };
	}
	if (method === 'proxies') return { result: [ 0, { suites: proxies(store.data('service', 'list', {})) } ] };
	if (store.uciSeed) store.uciSeed(CONFIG, { main: { '.anonymous': false, '.type': 'vantage', '.name': 'main' } });
	return { result: [ 0, (method === 'set_quiet' ? setQuiet : method === 'set_port' ? setPort : setAlias)(storeCursor(store), args) ] };
}

module.exports = { OBJECT, POLICY, PROXY_SERVICES, MAX_ALIASES, MAX_QUIET, MAX_PORT_NAMES, MAX_SURVEY, MAX_STATIONS, NAME_MAX, ICONS, normMac, validateName, reduceWireless, wirelessFromConfig, configRadios, wirelessReply, apVlans, thermal, crash, wired, neighbours, routes, offload, proxies, kernelLookup, survey, stations, setAlias, setQuiet, setPort, argsOk, call };
