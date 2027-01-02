#!/usr/bin/env node
'use strict';
/*
 * luci-app-vantage rpcd ACL policy.
 *
 *   node security-tests/test_acl_policy.js     (or node --test ...)
 *
 * The ACL is least privilege and in step with the shipped JavaScript:
 *
 * - exactly three groups: `luci-app-vantage` (read-only),
 *   `luci-app-vantage-rdns` (optional: network.rrdns lookup, which lets
 *   the holder point the device's DNS queries at any server and port) and
 *   `luci-app-vantage-names` (station aliases, port names, and stations
 *   whose weak signal stays out of the warnings, through the app's own
 *   rpcd plugin methods luci.vantage set_alias, set_port and set_quiet);
 * - the read group grants exactly the allowlisted ubus methods below, no
 *   write section, no `*` object or method, no method glob; the one object
 *   glob is `hostapd.*`, because hostapd's ubus objects are named per
 *   interface (hostapd.phy0-ap0, ...), and it carries two read methods;
 * - Wi-Fi configuration comes from luci.vantage wireless (no keys):
 *   luci-rpc getWirelessDevices and network.wireless are granted nowhere;
 * - iwinfo survey is granted nowhere: rpcd serves it by calling a
 *   function libiwinfo has for its NL80211 backend only, so on any other
 *   (MediaTek's mtwifi in the mt798x builds) the call kills rpcd (#124);
 *   the noise floor comes from luci.vantage survey instead;
 * - the app grants only file.read on /proc/stat. Two aggregate reads
 *   under LuCI's own status group are pinned separately. No exec, write,
 *   remove, list or stat, no cgi-io;
 * - uci is readable for `vantage` only and writable by nobody: no uci
 *   add/set/delete/commit/... method and no `uci` write list in any group;
 *   the only grants beyond reads are luci.vantage set_alias, set_port
 *   (#196) and set_quiet;
 * - the plugin (root/usr/share/rpcd/ucode/luci.vantage) registers exactly
 *   the luci.vantage methods the ACL grants, opens config `vantage`, and
 *   only loads and walks config `wireless` (luci.vantage wireless without
 *   netifd's network.wireless object; same reduced reply, no keys;
 *   luci.vantage stations, for whether an interface's radio is a
 *   qcawificfg80211 one) and
 *   the switch_vlan sections of config `network`, reading their device,
 *   vlan, vid and ports only (luci.vantage wired, behind a switch), and
 *   imports nothing but uci, ubus, fs's lsdir and readfile, which it
 *   calls on paths under /sys/class/thermal (luci.vantage thermal), on
 *   the bridges' brforward, on /etc/board.json and on the dmesg records
 *   in /sys/fs/pstore only (luci.vantage crash, whose reply holds checked
 *   fields of a record, never its text; fs's stat for a record's mtime
 *   only), fs's access, on
 *   an interface's phy80211 link and on whether a device has a brforward
 *   (is a bridge) only, each at its own place, rtnl for one read-only dump of the bridge
 *   forwarding database and one of each family's neighbours, IPv4 and
 *   IPv6 (luci.vantage wired; the second for the hosts on a network
 *   without a bridge, #178) and one route lookup a family, IPv4 and
 *   IPv6, of a documentation address (luci.vantage routes), and nl80211 for two read-only dumps: the channel survey of
 *   an interface (luci.vantage survey) and the list of the wireless
 *   interfaces (luci.vantage wireless, #164), and for one read-only
 *   station request (GET_STATION without a dump) of the interface and
 *   station asked about (luci.vantage stations, for the qcawificfg80211
 *   driver, which answers no station dump); no other file access, no other
 *   netlink request, no process execution, and no module, cursor or
 *   connection passed on under another name; altered copies of the
 *   plugin check that these rules catch each breach;
 * - every rpc.declare({ object, method }) in the app's JavaScript is
 *   granted, and every grant is used by a declare (no stale privilege);
 *   `session access` is the only call left to the platform (rpcd grants it
 *   to every session through its `unauthenticated` group);
 * - five declared calls are granted by no group of the dashboard, each
 *   by another package's own group: the add-on's `vantage.collector
 *   report` (below), luci-app-vantage-traffic's `luci.vantage.traffic
 *   hosts` (below; declared once without parameters, called only after
 *   rpcd said the login holds that package's group), LuCI's
 *   `luci.wireguard getWgInstances`
 *   (luci-proto-wireguard's rpcd plugin, the call of its status page:
 *   the WireGuard interfaces and their peers, without private or
 *   preshared keys; it takes no argument and writes nothing), LuCI's
 *   `luci.upnp get_status` (luci-app-upnp's rpcd plugin, the call of its
 *   status page: the port maps miniupnpd made for clients; it takes no
 *   argument and writes nothing, #185), and the
 *   provider tiles' `vantage.tile.<id> status` (#129: another package's
 *   data for a tile the dashboard draws itself). LuCI's group
 *   luci-proto-wireguard grants the WireGuard call to read, so only a
 *   login that holds that group is answered; the dashboard's ACL says
 *   nothing of the object. It is declared once, in the dashboard, in one
 *   exact form without parameters, and called without arguments; the
 *   object's other methods, which make keys, are declared nowhere. The
 *   UPnP call likewise, granted by LuCI's group luci-app-upnp and made
 *   only where LuCI's menu lets this login open the UPnP page, which
 *   asks for that group: its other method, delete_rule, which removes a
 *   map and restarts the daemon, is declared nowhere;
 * - the provider tiles' call is the one other dynamic declare: in the
 *   dashboard, in one exact helper (TILE_HELPER) whose object is the
 *   fixed prefix `vantage.tile.` and an id of a-z only, checked by the
 *   pinned TILE_OBJ (only tested, never changed; the helper's declares
 *   are its own), its one method `status`, no parameters, so no
 *   argument can be sent; it is called in one place, for ids that come
 *   only from the session's own ACL (rpcd's `session access` without an
 *   object, declared once in one exact form without parameters and
 *   called once), never another LuCI or OpenWrt object. Those ids are
 *   tileIds' (its text pinned), narrowed at most by the viewer's pick
 *   (tilesPicked, pinned too) and handed as they are to askTile, its one
 *   caller, which hands its id to the call unchanged. No group of the
 *   dashboard or the add-on mentions a `vantage.tile.` object or a
 *   `vantage-tile-` group: a provider's package ships its own;
 * - beside the declares there is no way to rpcd: the browser files of
 *   the dashboard and the add-ons use rpc only as `rpc.declare({`, fetch
 *   only their own CSS and the theme's script, and make no
 *   XMLHttpRequest, beacon, socket or LuCI request; none of them, nor the
 *   theme's, assigns a prototype's member or defines a property (which
 *   could change what the checks above rely on, TILE_OBJ.test);
 * - calls on uci objects name the `vantage` config literally, except the
 *   firewall overview (view/vantage/firewall.js), which reads `firewall`
 *   with uci get, finds the uplink with network.interface dump and
 *   declares nothing else; file.read
 *   calls name a granted path literally; no `fs` module, no fs.exec;
 * - a declared call is only ever called directly (`callX(...)`): no alias,
 *   no `.call`/`.apply`, no passing it around, so the literal arguments
 *   above are all the arguments there are;
 * - the firewall overview requires exactly its pinned LuCI modules, and no
 *   app file requires a LuCI module that loads other configs on its own
 *   (`network` loads `wireless`, `firewall` and `tools.*` load more), or
 *   loads modules by a computed name;
 * - the view probes exactly five groups: its names group (write), its
 *   rdns group (read), luci-app-vantage-traffic's (read), the add-on's
 *   view group (read) and LuCI's luci-proto-wireguard (read); it reads
 *   its own session's ACL once,
 *   for the provider tiles only;
 * - the app's executable rpcd plugin (root/usr/libexec/rpcd/
 *   luci.vantage.ports, #156) is the one file of the dashboard and the
 *   theme that starts a program: /usr/sbin/ethtool with -S and the name
 *   of one of the device's own DSA ports, which it finds in
 *   /sys/class/net (DEVTYPE=dsa) and holds to RE_PORT (popen hands the
 *   line to /bin/sh: letters, digits, _ and -, never first, are plain
 *   words to it and a device to ethtool); one read at a time: before it
 *   reads or starts anything it locks an empty file of its own (0600) in
 *   /var/run/vantage-ports, a directory it makes 0700 and takes only as
 *   root's alone, and answers busy where the lock is held or cannot be
 *   had; that file is all it writes; its one method, counters,
 *   takes nothing; it reads MAX_PORTS ports, none after BUDGET_MS, and
 *   MAX_OUT bytes of each run at most; the read group grants it, no
 *   other group of any Vantage package mentions it, and the dashboard
 *   declares it once without parameters and calls it in one place
 *   without arguments; luci.vantage still starts nothing;
 * - the dashboard's menu entry is gated by the read group; the firewall
 *   overview's (Network -> Firewall -> Overview) by luci-app-firewall,
 *   LuCI's own group for the firewall pages, which already lets its holder
 *   read and change `firewall`: the app grants nothing for it.
 *
 * luci-app-vantage-aps, the opt-in add-on that pairs devices over SSH
 * (VANTAGE_APS_PKG: another copy of it):
 *
 * - two groups. `luci-app-vantage-aps`, for administrators:
 *   luci.vantage.pair status and vantage.collector report to read, the
 *   pairing methods to write, and nothing else; its page declares exactly
 *   those, its menu entry is gated by it. `luci-app-vantage-aps-view`:
 *   vantage.collector report to read and nothing else, for a login that
 *   may see the access points on the dashboard; the dashboard's own
 *   groups grant nothing of the add-on, so a login with the dashboard
 *   alone cannot make the router log in to its access points;
 * - the pairing plugin (luci.vantage-pair) registers exactly those
 *   methods; it runs dropbearkey to make the router's key and the
 *   collector's init script with fixed words (and says beside a pairing
 *   whether the script took them and procd then runs the service as
 *   asked, waiting for a stopping one a second at most: its one sleep),
 *   writes /etc/vantage/aps.json
 *   and, through a temporary file and a rename, authorized_keys, adding
 *   only the line vantage.aps auth_line makes (the report command, no
 *   pty, no forwarding), and only where no dropbear listener that takes
 *   root runs a command of its own (any section that is on, any dropbear
 *   procd runs under any of its services, its options read as dropbear
 *   reads them, one whose command cannot be read among them): dropbear
 *   would run that for the key in the report's place; an address a caller
 *   gives for a pairing is stored only as vantage.aps addr takes it;
 *   it reads only its own files, dropbear's binary, host key and config,
 *   the hostname and 8 random bytes, and asks ubus for procd's services
 *   (dropbear's state), the collector's service, the LAN address and, when it pairs an access
 *   point, this router's interfaces (the network that access point is on,
 *   kept by name) only;
 * - the report (the forced command) runs nothing and writes nothing but
 *   its lock (an empty file, 0600, in /var/run/vantage-report, a directory
 *   it makes 0700 and takes only as root's alone; without the lock, no
 *   report), asks procd once for its services before any other call and
 *   gives no report beside a dropbear, of any service, that takes root
 *   and runs a command of its own or cannot be read, asks iwinfo about 48 interfaces
 *   at most, reads only sysfs, the neighbour table, the hostname and
 *   authorized_keys (for the line it was let in by), takes SSH_CLIENT and
 *   SSH_PUBKEYINFO and nothing else from its environment, and makes read
 *   calls only;
 * - the collector runs dbclient alone, with the host key pinned
 *   (StrictHostKeyChecking=yes), batch mode and no passwords, the access
 *   point's address and port as arguments, never through a shell word;
 *   it writes only the known_hosts it hands dbclient, removes only what
 *   it made under its run directory, asks ubus for this router's
 *   interfaces only, connects for a pairing that names its network only
 *   to an address on that network as it is now (the one it answered at
 *   last and one it found a moment ago too), and publishes
 *   vantage.collector report only;
 * - the shared checks (vantage.aps) import nothing; the key line is made
 *   and known again there, in one form, and so is what makes a dropbear
 *   listener one that runs a command of its own (its options as dropbear
 *   2025.89 reads them: which take a value, which none).
 *
 * luci-app-vantage-traffic, the opt-in, experimental per-device traffic
 * (#110; VANTAGE_TRAFFIC_PKG: another copy of it):
 *
 * - one group, `luci-app-vantage-traffic`: luci.vantage.traffic hosts to
 *   read and nothing else, no write section; no group of the dashboard
 *   or the add-on grants the call, and it grants nothing of theirs;
 * - its plugin, an executable rpcd plugin (/usr/libexec/rpcd/
 *   luci.vantage.traffic) that rpcd runs as a process of its own, answers
 *   rpcd's "list" with that one method, without arguments, and "call
 *   hosts", and nothing else; it reads no input; it imports rtnl, uci's
 *   cursor and fs's chmod, lstat, mkdir, open, readfile, rename and
 *   writefile only; it opens /proc/net/nf_conntrack to read it line by
 *   line, reads the accounting switch (bounded), makes one read-only
 *   neighbour dump each for IPv4 and IPv6 and reads two uci options, the
 *   theme's vantage_theme.appearance.power and .rates (Low-power router
 *   and Client rates, #178: the window a read serves); it writes only its state in
 *   /var/run/vantage-traffic, a directory it makes 0700 and refuses when
 *   others may enter it, through files written 0600 beside the ones they
 *   replace (state.json, answer.json; a lock file), reads back only those
 *   (bounded), runs nothing, and its answer holds MACs and counts, never
 *   an address; altered copies of it check that these rules catch each
 *   breach.
 *
 * luci-app-vantage-tailscale, the opt-in Tailscale tile (#188;
 * VANTAGE_TAILSCALE_PKG: another copy of it):
 *
 * - one group, `vantage-tile-tailnet` (a provider's, docs/TILES.md):
 *   vantage.tile.tailnet status to read and nothing else, no write
 *   section; no group of the dashboard or the other add-ons grants it;
 * - the service runs as root, procd's default, which may publish its
 *   object without a rule of ubusd's: the package brings no such rule
 *   (/usr/share/acl.d, which would let another account publish the
 *   object in its place while the service is down, and be handed the
 *   viewers' sessions), its init script names no user, and nothing of
 *   it signals ubusd (a second read of ubusd's rules, which a hangup
 *   makes, works from freed memory in OpenWrt 24.10 and 25.12); its
 *   removal sends rpcd alone a hangup, to let go of the group. As root
 *   it could change Tailscale over its socket: what keeps it to the one
 *   read is the code below, with nothing a caller sends reaching the
 *   socket;
 * - the service (/usr/libexec/vantage/tailnet) imports uloop, ubus's
 *   connect and the module alone, publishes that one object with its one
 *   method, which takes nothing (rpcd's session is named and never
 *   read), answers the module's tile of one read, keeps nothing else, and
 *   starts, reads and writes nothing;
 * - the module (vantage.tailnet) imports the socket module alone, opens
 *   one AF_UNIX stream socket to tailscaled's own path, sends one
 *   request, `GET /localapi/v0/status` (no body, no Origin or Referer),
 *   within a time budget and a size cap, both pinned; every line that
 *   reads a field of tailscaled's status is pinned, those fields are the
 *   tile's (never AuthURL, keys, endpoints, owners), and nothing is read
 *   by a computed name but its own tables; altered copies of both check
 *   that these rules catch each breach.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

/* VANTAGE_APP_PKG: check another copy of the package (mutation tests) */
const PKG = path.resolve(process.env.VANTAGE_APP_PKG || path.join(__dirname, '..', 'luci-app-vantage'));
const HTDOCS = path.join(PKG, 'htdocs');
const ACL_FILE = path.join(PKG, 'root/usr/share/rpcd/acl.d/luci-app-vantage.json');
const MENU_FILE = path.join(PKG, 'root/usr/share/luci/menu.d/zz-luci-app-vantage.json');
const PLUGIN_FILE = path.join(PKG, 'root/usr/share/rpcd/ucode/luci.vantage');

const READ_GROUP = 'luci-app-vantage';
const RDNS_GROUP = 'luci-app-vantage-rdns';
const WRITE_GROUP = 'luci-app-vantage-names';
const PLUGIN_OBJECT = 'luci.vantage';
const FIREWALL_VIEW = 'view/vantage/firewall.js';

/* the complete read allowlist: object -> methods */
const READ_UBUS = {
	'file': [ 'read' ],
	'system': [ 'board', 'info' ],
	'network.interface': [ 'dump' ],
	'network.device': [ 'status' ],
	'luci-rpc': [ 'getHostHints' ],
	/* LuCI's own: swconfig dev <switch> show, the switch name quoted */
	'luci': [ 'getSwconfigPortState' ],
	/* stations: a qcawificfg80211 radio's station counters, one
	   GET_STATION a station (its driver answers no station dump);
	   proxies: running state of allowlisted proxy suites from procd's
	   service list (never command arguments, env or other services) */
	'luci.vantage': [ 'crash', 'proxies', 'routes', 'stations', 'survey', 'thermal', 'wired', 'wireless' ],
	/* the app's executable plugin: a DSA switch chip's own byte counters,
	   ethtool -S on each of the device's DSA ports (#156; PORTS_* below) */
	'luci.vantage.ports': [ 'counters' ],
	/* not survey (#124): luci.vantage survey reads it through nl80211 */
	'iwinfo': [ 'assoclist', 'info' ],
	'hostapd.*': [ 'get_clients', 'get_status' ],
	'umdns': [ 'hosts' ],
	'uci': [ 'get' ]
};
/* The dashboard also declares luci-app-vantage-aps' collector (what the
   paired access points report). No group of the dashboard grants it: the
   add-on's view group does (APS_VIEW_GROUP, below), so without the add-on,
   or for a login without that group, the call fails and the dashboard
   shows no access points. */
const COLLECTOR_CALL = 'vantage.collector report';
/* And luci-app-vantage-traffic's counters (#110, experimental): the bytes
   from and to each host as this router's connection tracking counts them,
   by MAC; the plugin takes no argument and writes nothing. No group of
   the dashboard grants it: the package's own does (TRAFFIC_GROUP), so the
   dashboard asks rpcd once a page whether the login holds that group
   (TRAFFIC_PROBE, in the batch load() sends anyway) and calls only then
   (TRAFFIC_ASK); without the package there is no such group and no call.
   Declared in this one form, a request of its own (the plugin is a
   process of rpcd's, and a read may take seconds: no poll waits for it),
   called in that one place. */
const TRAFFIC_CALL = 'luci.vantage.traffic hosts';
const TRAFFIC_GROUP = 'luci-app-vantage-traffic';
const TRAFFIC_DECLARE = "var callTraffic = rpc.declare({ object: 'luci.vantage.traffic', method: 'hosts', expect: { '': {} }, reject: true, nobatch: true });";
const TRAFFIC_PROBE = "\t\t\t\tL.resolveDefault(ui.menu.load(), null),\n" +
	"\t\t\t\t/* per-device traffic is a package and a group of its own: without either, no call (takeTraffic) */\n" +
	"\t\t\t\tL.resolveDefault(callAccess('access-group', 'luci-app-vantage-traffic', 'read'), false)\n\t\t\t]);\n\t\t}).then(function(r) {\n";
const TRAFFIC_ASK = "\t\tif (slow && this.canTraffic && !this.trafficCall && !(now < this.trafficNext))\n" +
	"\t\t\tthis.trafficCall = callTraffic().then(null, function(e) { return self.trafficFailed(e); }).then(function(v) { self.trafficGot = v; self.trafficCall = null; self.trafficCame(); });\n";
/* And LuCI's own WireGuard status (luci-proto-wireguard's rpcd plugin):
   `wg show all dump` by interface, each with its peers (name, public key,
   endpoint, allowed IPs, last handshake, byte counters, keepalive); the
   plugin leaves the private and the preshared keys out, takes no argument
   and writes nothing. No group of the dashboard grants it either: LuCI's
   group for it does (WIREGUARD_GROUP, read), so the call fails for a
   login without that group, and where the package is not installed. This
   one method only, declared in this one form: the object's others
   (generateKeyPair, generatePsk, getPublicAndPrivateKeyFromPrivate) make
   or take private keys. */
const WIREGUARD_CALL = 'luci.wireguard getWgInstances';
const WIREGUARD_GROUP = 'luci-proto-wireguard';
const WIREGUARD_DECLARE = "var callWireguard = rpc.declare({ object: 'luci.wireguard', method: 'getWgInstances', expect: { '': {} }, reject: true, nobatch: true });";
/* And LuCI's own UPnP status (luci-app-upnp's rpcd plugin, #185): the
   port maps miniupnpd made for clients, as nft (or iptables) lists them,
   with their lease file's descriptions and ends and a host hint's name;
   the plugin takes no argument and writes nothing. No group of the
   dashboard grants it: LuCI's group for it does (UPNP_GROUP, read), so
   the call fails for a login without that group, and where the package
   is not installed. This one method only, declared in this one form, a
   request of its own (the plugin runs nft inside rpcd: no poll waits on
   it): the object's other, delete_rule, removes a map and restarts
   miniupnpd. */
const UPNP_CALL = 'luci.upnp get_status';
const UPNP_GROUP = 'luci-app-upnp';
const UPNP_DECLARE = "var callUpnp = rpc.declare({ object: 'luci.upnp', method: 'get_status', expect: { '': {} }, reject: true, nobatch: true });";
/* And the provider tiles (#129): another package's ubus object
   vantage.tile.<id>, its method status, which takes nothing and answers
   data the dashboard checks and draws as text. No group of the dashboard
   grants it: the provider's package ships its own group, so the call
   fails for a login without it and where no such package is installed.
   The object is the fixed prefix and an id of 1-7 letters a-z, so it
   names no LuCI or OpenWrt object; the dashboard asks only the ids its
   session's own ACL names (TILE_ACLS: rpcd's session access without an
   object and a function answers the session's whole ACL, as LuCI's
   dispatcher asks it), in one helper of one exact form. */
const TILE_CALL = 'vantage.tile.* status';
const TILE_OBJ_LINE = 'var TILE_OBJ = /^vantage\\.tile\\.[a-z]{1,7}$/;';
const TILE_HELPER = "var tileCalls = {};\nfunction tileCall(id) {\n\tvar obj = 'vantage.tile.' + id;\n\tif (!TILE_OBJ.test(obj)) return Promise.reject(new Error('not a provider'));\n" +
	"\tif (!tileCalls[obj]) tileCalls[obj] = rpc.declare({ object: obj, method: 'status', expect: { '': {} }, reject: true, nobatch: true });\n\treturn tileCalls[obj]();\n}\n";
const UPLINK_CALL = 'vantage.uplink.* status';
const UPLINK_OBJ_LINE = 'var UPLINK_OBJ = /^vantage\\.uplink\\.[a-z]{1,7}$/;';
const UPLINK_HELPER = "var uplinkCalls = {};\nfunction uplinkCall(id) {\n\tvar obj = 'vantage.uplink.' + id;\n\tif (!UPLINK_OBJ.test(obj)) return Promise.reject(new Error('not an uplink provider'));\n" +
	"\tif (!uplinkCalls[obj]) uplinkCalls[obj] = rpc.declare({ object: obj, method: 'status', expect: { '': {} }, reject: true, nobatch: true });\n\treturn uplinkCalls[obj]();\n}\n";
const UPLINK_IDS = "function uplinkIds(acl) {\n\tvar ubus = acl && typeof acl === 'object' && !Array.isArray(acl) ? acl.ubus : null, out = [];\n" +
	"\tif (!ubus || typeof ubus !== 'object' || Array.isArray(ubus)) return out;\n\tObject.keys(ubus).forEach(function(obj) {\n" +
	"\t\tif (UPLINK_OBJ.test(obj) && Array.isArray(ubus[obj]) && ubus[obj].indexOf('status') >= 0) out.push(obj.slice(15));\n" +
	"\t});\n\treturn out.sort();\n}\n";
const UPLINK_PICKED = "function uplinkPicked(ids, pick) {\n\tif (pick === '-') return null;\n\tif (pick) return ids.indexOf(pick) >= 0 ? pick : null;\n\treturn ids[0] || null;\n}\n";
const UPLINK_ASK = '\t\ts.call = uplinkCall(id).then(';
const UPLINK_ASK_DEF = '\taskUplink: function(id, now) {';
const UPLINK_ASK_HEAD = UPLINK_ASK_DEF + "\n\t\tvar us = this.uplinkState || (this.uplinkState = Object.create(null));\n" +
	"\t\tvar s = us[id] || (us[id] = { off: false, answered: false, title: null, last: null, failed: false, fails: 0, wait: null, call: null });\n" +
	"\t\tif (s.off || s.call) return null;\n\t\tif (s.wait && now >= s.wait.from && now < s.wait.until) return null;\n\t\tvar asked = Date.now();\n" + UPLINK_ASK;
const TILE_ACLS = "var callAcls = rpc.declare({ object: 'session', method: 'access', expect: { '': {} } });";
/* where the ids come from, and the one call: in askTiles and askTile */
const TILE_FROM_ACL = "\t\tif (!this.tilesMay) this.tilesMay = callAcls().then(function(acl) {\n" +
	"\t\t\tvar status = acl && acl['access-group'] && acl['access-group']['luci-mod-status-index'];\n" +
	"\t\t\tself.statusRead = Array.isArray(status) && status.indexOf('read') >= 0;\n" +
	"\t\t\tself.uplinkAll = uplinkIds(acl);\n" +
	"\t\t\treturn tileIds(acl);\n" +
	"\t\t}, function() { self.tilesMay = null; self.uplinkAll = null; return []; });\n";
const TILE_ASK = '\t\ts.call = tileCall(id).then(';
/* ...and whole: tileIds reads the ACL's ubus part and nothing else; the
   ids it gives, as they are, are the only ones askTile is called with
   (TILE_IDS_TO_ASK follows TILE_FROM_ACL), and askTile hands its id to
   the call unchanged (TILE_ASK_HEAD, which ends with TILE_ASK) */
const TILE_IDS = "function tileIds(acl) {\n\tvar ubus = acl && typeof acl === 'object' && !Array.isArray(acl) ? acl.ubus : null, out = [];\n" +
	"\tif (!ubus || typeof ubus !== 'object' || Array.isArray(ubus)) return out;\n\tObject.keys(ubus).forEach(function(obj) {\n" +
	"\t\tif (TILE_OBJ.test(obj) && Array.isArray(ubus[obj]) && ubus[obj].indexOf('status') >= 0) out.push(obj.slice(13));\n" +
	"\t});\n\treturn out.sort();\n}\n";
/* the pick under Customize (#308) only ever narrows them */
const TILES_PICKED = "function tilesPicked(ids, pick) {\n" +
	"\treturn (pick ? ids.filter(function(id) { return pick.indexOf(id) >= 0; }) : ids).slice(0, layout.EXTRA_MAX);\n}\n";
const TILE_IDS_TO_ASK = "\t\treturn this.tilesMay.then(function(ids) {\n\t\t\tself.tileAll = self.tilesMay ? ids : null;\n" +
	"\t\t\tself.tileIds = tilesPicked(ids, self.tilePick);\n" +
	"\t\t\tself.uplinkId = uplinkPicked(self.uplinkAll || [], self.uplinkPick);\n" +
	"\t\t\tvar now = Date.now(), asks = self.tileIds.map(function(id) { return self.askTile(id, now); }).filter(Boolean);\n";
const UPLINK_ID_TO_ASK = "\t\t\tvar up = self.uplinkId ? self.askUplink(self.uplinkId, now) : null;\n";
const TILE_ASK_DEF = '\taskTile: function(id, now) {';
const TILE_ASK_HEAD = TILE_ASK_DEF + "\n\t\tvar self = this, ts = this.tileState || (this.tileState = Object.create(null));\n" +
	"\t\tvar s = ts[id] || (ts[id] = { off: false, answered: false, last: null, failed: false, fails: 0, wait: null, call: null });\n" +
	"\t\tif (s.off || s.call) return null;\n\t\tif (s.wait && now >= s.wait.from && now < s.wait.until) return null;\n" +
	"\t\tif (s.answered && this.tileHidden(id)) return null;\n\t\tvar asked = Date.now();\n" + TILE_ASK;
const READ_FILES = { '/proc/stat': [ 'read' ] };
/* The app ACL grants neither path. Only this one pair, under the
   status group read above, may use LuCI's own grants. */
const STATUS_READS = "\t\treturn Promise.all([\n" +
	"\t\t\tL.resolveDefault(callRead('/proc/sys/net/netfilter/nf_conntrack_count'), null),\n" +
	"\t\t\tL.resolveDefault(callRead('/proc/sys/net/netfilter/nf_conntrack_max'), null)\n" +
	"\t\t]).then(function(r) {";
const STATUS_GUARD = "\taskConnections: function(now) {\n" +
	"\t\tvar self = this, age = now - this.connectionAt;\n" +
	"\t\tif (!this.statusRead || this.hiddenHero || this.connectionBusy) return null;\n" +
	"\t\tif (age >= 0 && age < (this.connections ? 15000 : 60000)) return null;\n";
const RDNS_UBUS = { 'network.rrdns': [ 'lookup' ] };
const WRITE_UBUS = { 'luci.vantage': [ 'set_alias', 'set_port', 'set_quiet' ] };
const OBJECT_GLOBS = new Set([ 'hostapd.*' ]);
const UCI_WRITE = /^(add|set|delete|commit|rename|order|apply|confirm|rollback|revert|changes)$/;
/* calls the platform grants to every session (rpcd acl.d/unauthenticated.json) */
const PLATFORM = new Set([ 'session access' ]);

const acl = JSON.parse(fs.readFileSync(ACL_FILE, 'utf8'));
const menu = JSON.parse(fs.readFileSync(MENU_FILE, 'utf8'));
const plugin = fs.readFileSync(PLUGIN_FILE, 'utf8');

function jsFiles(dir, out = []) {
	for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
		const p = path.join(dir, e.name);
		if (e.isDirectory()) jsFiles(p, out);
		else if (e.name.endsWith('.js')) out.push(p);
	}
	return out.sort();
}
const sources = jsFiles(HTDOCS).map(f => ({ file: path.relative(PKG, f), text: fs.readFileSync(f, 'utf8') }));

function sorted(o) {
	const out = {};
	for (const k of Object.keys(o).sort()) out[k] = [ ...o[k] ].sort();
	return out;
}

function pairs(ubus) {
	const out = new Set();
	for (const [ obj, methods ] of Object.entries(ubus || {})) for (const m of methods) out.add(obj + ' ' + m);
	return out;
}

/* What the JavaScript calls. Literal declares: `var X = rpc.declare({
   object: 'o', method: 'm', ... })`. The one dynamic declare is the
   hostapd helper (object 'hostapd.' + ifname), whose methods are the
   literal second arguments of hostapd(ifname, 'method') calls. */
function analyse(srcs) {
	const declared = new Map();          /* 'obj method' -> [file] */
	const vars = new Map();              /* callVar -> { obj, method } */
	const problems = [];
	const DECL = /(?:var|let|const)\s+(\w+)\s*=\s*rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'/g;
	for (const { file, text } of srcs) {
		/* also `rpc.declare (`, `var d = rpc.declare` and `rpc['declare']` */
		const total = (text.match(/\brpc\s*(?:\.\s*declare\b|\[)/g) || []).length;
		let literal = 0, dynamic = 0;
		for (const m of text.matchAll(DECL)) {
			literal++;
			vars.set(m[1], { obj: m[2], method: m[3] });
			const k = m[2] + ' ' + m[3];
			declared.set(k, (declared.get(k) || []).concat(file));
		}
		/* the hostapd helper: object built from a validated prefix */
		const helper = /function hostapd\((\w+), (\w+)\) \{\s*var obj = 'hostapd\.' \+ \1,[^\n]*\n\s*if \(!HOSTAPD_OBJ\.test\(obj\)\) return[^\n]*\n\s*if \(!hostapdCalls\[key\]\) hostapdCalls\[key\] = rpc\.declare\(\{ object: obj, method: \2,/;
		if (helper.test(text)) {
			dynamic++;
			for (const m of text.matchAll(/\bhostapd\(\w+, '([A-Za-z_]+)'\)/g)) {
				const k = 'hostapd.* ' + m[1];
				declared.set(k, (declared.get(k) || []).concat(file));
			}
			for (const m of text.matchAll(/(?<!function )\bhostapd\(\w+, (?!')/g)) problems.push(`${file}: hostapd() with a non-literal method at ${m.index}`);
		}
		/* the provider tiles' helper: TILE_HELPER exactly, with the
		   pinned TILE_OBJ (tileProblems holds it to one file and one
		   use); its one method is the only one it can declare */
		if (text.includes(TILE_HELPER) && text.includes('\n' + TILE_OBJ_LINE + '\n')) {
			dynamic++;
			declared.set(TILE_CALL, (declared.get(TILE_CALL) || []).concat(file));
		}
		if (text.includes(UPLINK_HELPER) && text.includes('\n' + UPLINK_OBJ_LINE + '\n')) {
			dynamic++;
			declared.set(UPLINK_CALL, (declared.get(UPLINK_CALL) || []).concat(file));
		}
		if (literal + dynamic !== total) problems.push(`${file}: ${total - literal - dynamic} rpc.declare() call(s) with a non-literal object or method`);
	}
	return { declared, vars, problems };
}

const { declared, vars, problems } = analyse(sources);

/* what the dashboard's groups grant, read and write together */
function grantedCalls() {
	return new Set([ ...pairs(acl[READ_GROUP].read.ubus), ...pairs(acl[RDNS_GROUP].read.ubus),
		...pairs(acl[WRITE_GROUP].read.ubus), ...pairs(acl[WRITE_GROUP].write.ubus) ]);
}
/* The calls `srcs` (the real sources, or a mutated copy) declare that
   none of those groups grants, the platform's aside: each must be one of
   the two named above, a read another package's own group grants. */
function foreignCalls(srcs) {
	const granted = grantedCalls();
	return [ ...analyse(srcs).declared.keys() ].filter(k => !PLATFORM.has(k) && !granted.has(k)).sort();
}
/* LuCI's WireGuard status in `srcs`: one declare of the object, in the
   dashboard, exactly WIREGUARD_DECLARE (this method, no parameters, so no
   argument can be sent), and no call that passes one. */
function wireguardProblems(srcs) {
	const out = [];
	let declares = 0;
	for (const { file, text } of srcs) {
		for (const m of text.matchAll(/^.*\bobject\s*:\s*['"]luci\.wireguard\b.*$/gm)) {
			declares++;
			if (!file.endsWith('view/vantage/overview.js') || m[0] !== WIREGUARD_DECLARE) out.push(`${file}: ${m[0].trim()}`);
		}
		for (const m of text.matchAll(/\bcallWireguard\b\s*\(([^)]*)\)/g))
			if (m[1].trim() !== '') out.push(`${file}: callWireguard(${m[1]})`);
	}
	if (declares !== 1) out.push(`${declares} declares of luci.wireguard`);
	return out;
}
/* LuCI's UPnP status in `srcs`, as wireguardProblems: one declare of the
   object, in the dashboard, exactly UPNP_DECLARE, and no call that
   passes an argument. */
function upnpProblems(srcs) {
	const out = [];
	let declares = 0;
	for (const { file, text } of srcs) {
		for (const m of text.matchAll(/^.*\bobject\s*:\s*['"]luci\.upnp\b.*$/gm)) {
			declares++;
			if (!file.endsWith('view/vantage/overview.js') || m[0] !== UPNP_DECLARE) out.push(`${file}: ${m[0].trim()}`);
		}
		for (const m of text.matchAll(/\bcallUpnp\b\s*\(([^)]*)\)/g))
			if (m[1].trim() !== '') out.push(`${file}: callUpnp(${m[1]})`);
	}
	if (declares !== 1) out.push(`${declares} declares of luci.upnp`);
	return out;
}

test('exactly the three groups', () => {
	assert.deepEqual(Object.keys(acl).sort(), [ READ_GROUP, RDNS_GROUP, WRITE_GROUP ].sort());
});

test('read group: exactly the allowlisted read methods, nothing written', () => {
	const g = acl[READ_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read' ]);
	assert.deepEqual(Object.keys(g.read).sort(), [ 'file', 'ubus', 'uci' ]);
	assert.deepEqual(sorted(g.read.ubus), sorted(READ_UBUS));
	assert.deepEqual(sorted(g.read.file), sorted(READ_FILES));
	assert.deepEqual(g.read.uci, [ 'vantage' ]);
});

test('no group can read Wi-Fi keys: wireless configuration only through luci.vantage wireless', () => {
	/* luci-rpc getWirelessDevices and network.wireless status return the
	   wifi-iface sections including key / SAE / RADIUS secrets */
	for (const [ name, g ] of Object.entries(acl)) for (const kind of [ 'read', 'write' ]) {
		const p = pairs((g[kind] || {}).ubus);
		assert.ok(!p.has('luci-rpc getWirelessDevices'), `${name}.${kind}: luci-rpc getWirelessDevices`);
		assert.ok(![ ...p ].some(k => /^network\.wireless /.test(k)), `${name}.${kind}: network.wireless`);
		assert.ok(!((g[kind] || {}).uci || []).includes('wireless'), `${name}.${kind}: uci wireless`);
	}
	assert.doesNotMatch(acl[READ_GROUP].description, /Wi-Fi keys/, 'the description no longer needs the warning');
});

test('no group grants iwinfo survey, which kills rpcd on drivers other than nl80211\'s (#124)', () => {
	for (const [ name, g ] of Object.entries(acl)) for (const kind of [ 'read', 'write' ])
		assert.ok(!pairs((g[kind] || {}).ubus).has('iwinfo survey'), `${name}.${kind}: iwinfo survey`);
	assert.ok(pairs(acl[READ_GROUP].read.ubus).has(PLUGIN_OBJECT + ' survey'), 'the noise floor through the plugin');
});

test('rdns group: network.rrdns lookup only, described honestly', () => {
	const g = acl[RDNS_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read' ]);
	assert.deepEqual(g.read, { ubus: RDNS_UBUS });
	assert.match(g.description, /DNS/);
	assert.match(g.description, /any DNS server and port/);
});

test('names group: luci.vantage set_alias, set_port and set_quiet, uci read on vantage, no uci write', () => {
	const g = acl[WRITE_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read', 'write' ]);
	assert.deepEqual(g.read, { ubus: { uci: [ 'get' ] }, uci: [ 'vantage' ] });
	assert.deepEqual(g.write, { ubus: WRITE_UBUS });
});

test('no uci write grant in the app; its only non-read grants are the plugin\'s set_alias, set_port and set_quiet', () => {
	const extra = [];
	for (const [ name, g ] of Object.entries(acl)) {
		for (const kind of [ 'read', 'write' ]) {
			const sec = g[kind] || {};
			for (const k of pairs(sec.ubus)) {
				const [ obj, m ] = k.split(' ');
				assert.ok(!(obj === 'uci' && UCI_WRITE.test(m)), `${name}.${kind}: uci ${m}`);
				if (!pairs(READ_UBUS).has(k) && !pairs(RDNS_UBUS).has(k)) extra.push(k);
			}
			if (kind === 'write') assert.equal(sec.uci, undefined, `${name}: uci write list`);
			if (kind === 'write') assert.equal(sec.file, undefined, `${name}: file write list`);
		}
	}
	assert.deepEqual(extra, [ 'luci.vantage set_alias', 'luci.vantage set_port', 'luci.vantage set_quiet' ]);
});

test('the plugin registers exactly the granted luci.vantage methods, writes config vantage only, reads wireless', () => {
	/* ubus object and methods (the file's last statement and its methods table) */
	assert.match(plugin, /^return \{ 'luci\.vantage': methods \};\s*$/m);
	const table = /^const methods = \{\n([\s\S]*?)\n\};$/m.exec(plugin);
	assert.ok(table, 'methods table');
	const methods = [ ...table[1].matchAll(/^\t([A-Za-z_]+): \{$/gm) ].map(m => m[1]).sort();
	const granted = new Set();
	for (const g of Object.values(acl)) for (const kind of [ 'read', 'write' ])
		for (const m of ((g[kind] || {}).ubus || {})[PLUGIN_OBJECT] || []) granted.add(m);
	assert.deepEqual(methods, [ ...granted ].sort());
	assert.deepEqual(methods, [ 'crash', 'proxies', 'routes', 'set_alias', 'set_port', 'set_quiet', 'stations', 'survey', 'thermal', 'wired', 'wireless' ]);
	assert.ok(pairs(acl[READ_GROUP].read.ubus).has(PLUGIN_OBJECT + ' wireless'));
	assert.ok(pairs(acl[READ_GROUP].read.ubus).has(PLUGIN_OBJECT + ' thermal'));
	assert.ok(pairs(acl[WRITE_GROUP].write.ubus).has(PLUGIN_OBJECT + ' set_alias'));
	assert.ok(pairs(acl[WRITE_GROUP].write.ubus).has(PLUGIN_OBJECT + ' set_port'));
	assert.ok(pairs(acl[WRITE_GROUP].write.ubus).has(PLUGIN_OBJECT + ' set_quiet'));

	checkPluginSource(plugin);
});

/* The plugin's source rules, in one function so that the mutation test
   below can run them on altered copies; throws at the first breach. They
   read the text, so the names that hold a module, cursor or connection
   (cursor, connect, uci, wl, rtnl) may appear only where listed, comments
   included, and a reference that passes one of them on is a breach. */
const REWORD = '; comments count too, so reword a comment that uses the word';
function checkPluginSource(src) {
	/* imports: exactly these lines; nothing that writes files, starts
	   processes or reaches builtins by name, not even by reference
	   (`let s = system`, `global[...]`, `call(...)`) */
	assert.deepEqual([ ...src.matchAll(/^.*\bimport\b.*$/gm) ].map(m => m[0]), [
		'import * as rtnl from \'rtnl\';',
		'import * as nl80211 from \'nl80211\';',
		'import { cursor } from \'uci\';',
		'import { connect } from \'ubus\';',
		'import { access, lsdir, readfile, stat } from \'fs\';'
	]);
	const word = /\b(system|popen|exec|require|loadfile|loadstring|include|render|writefile|unlink|global)\b/.exec(src);
	assert.equal(word, null, word && `"${word[1]}" is banned in the plugin, as a word${REWORD}`);
	assert.doesNotMatch(src, /(^|[^.\w])call\s*\(/m, 'the call() builtin is banned in the plugin');
	/* fs: only the thermal zones under /sys/class/thermal, the
	   bridges' forwarding counts (brforward) under /sys/class/net, the
	   board description, whether a device has a phy80211 link or a
	   brforward of its own (access: a Wi-Fi interface, a bridge), and of
	   the names' own config: its file's text, compared and never passed
	   on (whether someone wrote it between a change's read and its
	   commit), and whether its override is there (access); and the
	   kernel's crash records in pstore (luci.vantage crash): listed, each
	   dmesg record read up to PSTORE_MAX and its mtime taken (stat) */
	assert.match(src, /^const THERMAL = '\/sys\/class\/thermal';$/m);
	assert.match(src, /^const HWMON = '\/sys\/class\/hwmon';$/m);
	assert.match(src, /^const NET = '\/sys\/class\/net';$/m);
	assert.match(src, /^const BOARD = '\/etc\/board\.json';$/m);
	assert.match(src, /^const PSTORE = '\/sys\/fs\/pstore';$/m);
	assert.match(src, /^const OFFLOAD_REFCNT = '\/sys\/module\/nft_flow_offload\/refcnt';$/m);
	assert.match(src, /^const INIT_DIR = '\/etc\/init\.d';$/m);
	assert.match(src, /^const PROC_DIR = '\/proc';$/m);
	assert.match(src, /^const PROXY_TMP = '\/tmp\/etc';$/m);
	assert.match(src, /^const PROXY_VAR = '\/var\/etc';$/m);
	assert.ok(src.split('\n').includes("const PROXY_PROC_SERVICES = [ 'passwall', 'passwall2' ];"), 'PROXY_PROC_SERVICES allowlist pinned');
	assert.match(src, /^const PROC_SCAN_MAX = 2048; /m);
	assert.match(src, /^const CMDLINE_MAX = 64; /m);
	assert.match(src, /^const RE_PID = \/\^\[0-9\]\+\$\/;$/m);
	assert.match(src, /^const RE_HWMON = \/\^hwmon\[0-9\]\{1,3\}\$\/;$/m);
	assert.match(src, /^const RE_TEMP_INPUT = \/\^temp\(\[0-9\]\{1,2\}\)_input\$\/;$/m);
	assert.match(src, /^const RE_HWMON_LABEL = \/\^\[A-Za-z0-9 _\.:\\\/-\]\{1,40\}\$\/;$/m);
	const fsCalls = [ ...src.matchAll(/\b(lsdir|readfile|access|stat)\(([^,)]*)/g) ].map(m => m[1] + '(' + m[2]);
	assert.ok(fsCalls.length >= 20, 'found the fs calls');
	for (const c of fsCalls) assert.match(c, /^(lsdir\(THERMAL$|readfile\(THERMAL \+ '\/' \+ n \+ '\/(temp|type)'|lsdir\(HWMON$|lsdir\(HWMON \+ '\/' \+ h$|readfile\(HWMON \+ '\/' \+ h \+ '\/name'|readfile\(HWMON \+ '\/' \+ h \+ '\/' \+ f$|readfile\(HWMON \+ '\/' \+ h \+ '\/temp' \+ m\[1\] \+ '_label'|lsdir\(NET$|readfile\(NET \+ '\/' \+ n \+ '\/brforward'|readfile\(BOARD|readfile\(OFFLOAD_REFCNT|readfile\(CONFIG_FILE|access\(CONFIG_OVERRIDE|access\(NET \+ '\/' \+ dev \+ '\/phy80211'|access\(NET \+ '\/' \+ d \+ '\/(brforward|phy80211)'|lsdir\(PSTORE$|readfile\(PSTORE \+ '\/' \+ n$|stat\(PSTORE \+ '\/' \+ n|access\(INIT_DIR \+ '\/' \+ id|access\(PROXY_TMP \+ '\/' \+ id \+ '\/bin'|access\(PROXY_VAR \+ '\/' \+ id \+ '\/bin'|lsdir\(PROC_DIR$|readfile\(PROC_DIR \+ '\/' \+ entry \+ '\/cmdline')$/, c);
	/* pstore: only the dmesg records' names, at most MAX_RECORDS of them
	   and PSTORE_MAX bytes each; stat only for the record's mtime */
	assert.deepEqual([ ...src.matchAll(/^.*\b(PSTORE|stat)\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [
		'import { access, lsdir, readfile, stat } from \'fs\';',
		"const PSTORE = '/sys/fs/pstore';",
		'let names = lsdir(PSTORE);',
		"let rec = readfile(PSTORE + '/' + n, PSTORE_MAX);",
		"let at = stat(PSTORE + '/' + n)?.mtime;"
	], `"PSTORE" and "stat" may appear only on the import, the definition and crash()'s three calls${REWORD}`);
	assert.match(src, /^const PSTORE_MAX = 131072; /m);
	assert.match(src, /^const RE_RECORD = \/\^dmesg-\[a-z0-9\]\{1,16\}-\[0-9\]\{1,3\}\$\/;$/m);
	assert.ok(src.includes('\tfor (let n in slice(sort(filter(names ?? [], n => match(n, RE_RECORD))), 0, MAX_RECORDS)) {\n'), 'the records read: dmesg names, MAX_RECORDS of them');
	/* a record's text never leaves crash_record(), which answers fields that
	   each pass their rule; crash() passes on those fields, by name */
	assert.deepEqual([ ...src.matchAll(/^.*\brec\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [
		'function crash_record(rec) {',
		"let lines = split(rec, '\\n');",
		"let rec = readfile(PSTORE + '/' + n, PSTORE_MAX);",
		'if (rec == null)',
		'let c = crash_record(rec);'
	], `"rec" (a record as read) may appear only where it is read and parsed${REWORD}`);
	assert.ok(src.includes("\treturn { kind: kind ?? 'panic', reason: match(panic, RE_REASON) ? panic : '', fn: match(fn, RE_FN) ? fn : '', module: match(mod, RE_MODULE) ? mod : '' };\n"),
		'crash_record() answers its four checked fields');
	assert.ok(src.includes("\t\tpush(out, { name: n, at: (type(at) == 'int') ? at : null, kind: c.kind, reason: c.reason, fn: c.fn, module: c.module });\n"),
		'crash() passes on those fields');
	assert.ok(src.includes("\treturn { pstore: names != null, now: time(), crashes: slice(out, 0, MAX_CRASHES) };\n"), 'crash() answers those and the clock');
	assert.deepEqual([ ...src.matchAll(/^.*\blines\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [
		"let lines = split(rec, '\\n');",
		'for (let i = length(lines) - 1; i >= 0 && (kind == null || panic == null || pc == null); i--) {',
		'let l = lines[i];'
	], `"lines" may appear only in crash_record()${REWORD}`);
	for (const re of [ "const RE_REASON = /^[A-Za-z0-9 _.,:()\\/'!=-]{1,120}$/;", 'const RE_FN = /^[A-Za-z0-9_.]{1,64}$/;', 'const RE_MODULE = /^[A-Za-z0-9_]{1,64}$/;' ])
		assert.ok(src.split('\n').includes(re), 'the field rule ' + re);
	/* each check at its own place: the override's in write_names(), before any change of the names; the
	   neighbours' two in plain_dev(), which only neighbours() calls, on a
	   device's name and the name before its first dot, and the one of cfg80211_dev(), which the survey and
	   the stations call for the interface asked about before anything else */
	assert.deepEqual([ ...src.matchAll(/^.*\baccess\b.*$/gm) ].map(m => m[0].trim()), [
		'import { access, lsdir, readfile, stat } from \'fs\';',
		'if (access(CONFIG_OVERRIDE))',
		"return !access(NET + '/' + d + '/brforward') && !access(NET + '/' + d + '/phy80211');",
		"return netdev(dev) && dev != '.' && dev != '..' && access(NET + '/' + dev + '/phy80211');",
		"else if (index(PROXY_PROC_SERVICES, id) >= 0 && access(INIT_DIR + '/' + id)) {",
		"if (access(PROXY_TMP + '/' + id + '/bin') || access(PROXY_VAR + '/' + id + '/bin'))"
	], `"access" may appear only on its import, in write_names(), in plain_dev(), in cfg80211_dev() and in proxies()${REWORD}`);
	assert.deepEqual([ ...src.matchAll(/^.*\bcfg80211_dev\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [
		'function cfg80211_dev(dev) {',
		'if (!cfg80211_dev(dev))',
		"if (!cfg80211_dev(dev) || type(macs) != 'array')"
	], `"cfg80211_dev" may appear only on its definition and as the first check of survey() and stations()${REWORD}`);
	assert.ok(src.includes("\nfunction cfg80211_dev(dev) {\n\treturn netdev(dev) && dev != '.' && dev != '..' && access(NET + '/' + dev + '/phy80211');\n}\n"), 'cfg80211_dev() is its one line, whole');
	assert.deepEqual([ ...src.matchAll(/^.*\bplain_dev\b.*$/gm) ].map(m => m[0].trim()), [
		'function plain_dev(d) {',
		"plain[dev] = plain_dev(dev) && plain_dev(split(dev, '.')[0]);"
	], `"plain_dev" may appear only on its definition and its one call${REWORD}`);
	assert.ok(src.includes("\nfunction plain_dev(d) {\n\treturn !access(NET + '/' + d + '/brforward') && !access(NET + '/' + d + '/phy80211');\n}\n"), 'plain_dev() is its one line, whole');
	/* each path constant only in its definition and those calls, so no
	   `let BOARD = ...` can shadow one; board.json read up to BOARD_MAX */
	for (const [ name, uses ] of [ [ 'THERMAL', 4 ], [ 'HWMON', 6 ], [ 'NET', 6 ], [ 'BOARD', 2 ], [ 'OFFLOAD_REFCNT', 2 ], [ 'INIT_DIR', 2 ], [ 'PROC_DIR', 3 ], [ 'PROXY_TMP', 3 ], [ 'PROXY_VAR', 3 ], [ 'PROXY_PROC_SERVICES', 2 ] ])
		assert.equal([ ...src.matchAll(new RegExp('\\b' + name + '\\b', 'g')) ].length, uses, `${name}: its definition and its ${uses - 1} fs calls${REWORD}`);
	assert.match(src, /^const BOARD_MAX = 65536; /m);
	assert.match(src, /\breadfile\(BOARD, BOARD_MAX\)/, 'board.json read with its bound');
	assert.match(src, /\breadfile\(HWMON \+ '\/' \+ h \+ '\/name', 64\)/, 'hwmon name read with its bound');
	assert.match(src, /\breadfile\(HWMON \+ '\/' \+ h \+ '\/' \+ f, 16\)/, 'hwmon temp read with its bound');
	assert.match(src, /\breadfile\(HWMON \+ '\/' \+ h \+ '\/temp' \+ m\[1\] \+ '_label', 64\)/, 'hwmon label read with its bound');
	assert.match(src, /\breadfile\(PROC_DIR \+ '\/' \+ entry \+ '\/cmdline', CMDLINE_MAX\)/, 'proc cmdline read with its bound');
	assert.match(src, /\breadfile\(OFFLOAD_REFCNT, 16\)/, 'offload refcnt read with its bound');

	/* uci: five cursors made without arguments, `uci` on CONFIG
	   ('vantage': store_name, for set_alias and set_port, and store_quiet, for set_quiet), which it loads by its
	   path alone (CONFIG_FILE: libuci keeps no staged changes for a config loaded so; by its name it
	   reads in what others staged, and a commit writes that too) and never reverts (a revert drops
	   every change staged for the config, whoever staged it), `wl`, which only loads
	   WIRELESS ('wireless') and walks its qcawifi (whether Wi-Fi DS is
	   turned off, for stations), wifi-device and wifi-iface sections, `fw`, which only loads
	   FIREWALL ('firewall') and walks its defaults sections for the two offloading booleans, and `nw`, which only loads NETWORK
	   ('network') and walks its switch_vlan sections; every other mention
	   of these names is one of those calls */
	assert.deepEqual([ ...src.matchAll(/^.*\bcursor\b.*$/gm) ].map(m => m[0].trim()), [ 'import { cursor } from \'uci\';', 'let wl = cursor();', 'let uci = cursor();', 'let uci = cursor();', 'let fw = cursor();', 'let nw = cursor();' ],
		`"cursor" may appear only on its import and the five cursor() lines${REWORD}`);
	/* the names' file: read as text before its load and again before its commit, by store_name and by
	   store_quiet, and nowhere else. Its override: a path in libuci's own directory of them, which holds
	   the word; that one line, whole, and the one check */
	const OVERRIDE = "const CONFIG_OVERRIDE = '/var/run/uci/vantage';";
	assert.equal(src.split('\n').filter(l => l === OVERRIDE).length, 1, 'the override\'s path');
	assert.deepEqual([ ...src.matchAll(/^.*\bCONFIG_OVERRIDE\b.*$/gm) ].map(m => m[0].trim()), [ OVERRIDE, 'if (access(CONFIG_OVERRIDE))' ], `CONFIG_OVERRIDE: its definition and its check${REWORD}`);
	const body = src.replace(/^.*\bcursor\b.*$/gm, '').replace(OVERRIDE, '');
	assert.match(src, /^const CONFIG = 'vantage';$/m);
	assert.match(src, /^const CONFIG_FILE = '\/etc\/config\/vantage';$/m);
	const once = [ 'let text = readfile(CONFIG_FILE, CONFIG_BYTES + 1);', 'if (length(text) > CONFIG_BYTES || !uci.load(CONFIG_FILE))', 'if (readfile(CONFIG_FILE, CONFIG_BYTES + 1) != text)' ];
	assert.match(src, /^const CONFIG_BYTES = 524288;/m, 'the names are read with a bound');
	assert.deepEqual([ ...src.matchAll(/^.*\bCONFIG_FILE\b.*$/gm) ].map(m => m[0].trim()), [ "const CONFIG_FILE = '/etc/config/vantage';" ].concat(once, once),
		`CONFIG_FILE: its definition, and twice its read, its load and its second read${REWORD}`);
	assert.deepEqual([ ...src.matchAll(/^.*\btext\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [ ...once, ...once ], `"text" is the names' file as read, measured, compared and nothing else${REWORD}`);
	const calls = [ ...body.matchAll(/\buci\b(?:\.(\w+)\(([^,)]*))?/g) ];
	assert.ok(calls.length >= 5, 'found the uci calls');
	for (const m of calls) assert.equal(m[2], (m[1] === 'load') ? 'CONFIG_FILE' : 'CONFIG', `"${m[0]}": "uci" may appear only as uci.load(CONFIG_FILE) and uci.<method>(CONFIG, ...)${REWORD}`);
	/* a new section is set under a name of the plugin's making (section_id): the name libuci makes up for an added one can be a section's that is there, whose options the new one's would replace */
	assert.deepEqual([ ...new Set(calls.map(m => m[1])) ].sort(), [ 'commit', 'delete', 'foreach', 'load', 'set' ], `the plugin's uci methods, and no add or revert${REWORD}`);
	assert.match(src, /^const WIRELESS = 'wireless';/m);
	assert.deepEqual([ ...body.matchAll(/\bwl\b(?:\.(\w+)\(([^,)]*))?/g) ].map(m => m[0]), [ 'wl.load(WIRELESS', 'wl.foreach(WIRELESS', 'wl.foreach(WIRELESS', 'wl.foreach(WIRELESS' ],
		`"wl" may appear only as wl.load(WIRELESS) and three wl.foreach(WIRELESS, ...)${REWORD}`);
	assert.deepEqual([ ...body.matchAll(/\bwl\.foreach\(WIRELESS, '([^']*)'/g) ].map(m => m[1]), [ 'qcawifi', 'wifi-device', 'wifi-iface' ],
		'the wireless config walked by section type: qcawifi, wifi-device and wifi-iface only');
	assert.equal([ ...src.matchAll(/\bWIRELESS\b/g) ].length, 5, 'WIRELESS: its definition and the four wl calls');
	assert.match(src, /^const NETWORK = 'network';/m);
	assert.deepEqual([ ...body.matchAll(/\bnw\b(?:\.(\w+)\(([^)]*?)(?:, \(|\)))?/g) ].map(m => m[0]), [ 'nw.load(NETWORK)', 'nw.foreach(NETWORK, \'switch_vlan\', (' ],
		`"nw" may appear only as nw.load(NETWORK) and nw.foreach(NETWORK, 'switch_vlan', ...)${REWORD}`);
	assert.equal([ ...src.matchAll(/\bNETWORK\b/g) ].length, 3, 'NETWORK: its definition and the two nw calls');
	/* of a switch_vlan section, only these options are read */
	const sws = /^function switches\(\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(sws, 'switches()');
	const walk = 'nw.foreach(NETWORK, \'switch_vlan\', (s) => {';
	assert.equal(sws[0].split(walk).length, 2, 'the switch_vlan callback takes its section as s');
	for (const m of sws[0].replace(walk, '').matchAll(/(?<!\\)\bs\b(\.\w+|\[|\))?/g))
		assert.ok([ '.device', '.vid', '.vlan', '.ports' ].includes(m[1]), `"${m[0]}": a switch_vlan section is read as s.device, s.vid, s.vlan and s.ports only${REWORD}`);
	assert.match(src, /^const FIREWALL = 'firewall';/m);
	assert.deepEqual([ ...body.matchAll(/\bfw\b(?:\.(\w+)\(([^)]*?)(?:, \(|\)))?/g) ].map(m => m[0]), [ 'fw.load(FIREWALL)', 'fw.foreach(FIREWALL, \'defaults\', (' ],
		`"fw" may appear only as fw.load(FIREWALL) and fw.foreach(FIREWALL, 'defaults', ...)${REWORD}`);
	assert.equal([ ...src.matchAll(/\bFIREWALL\b/g) ].length, 3, 'FIREWALL: its definition and the two fw calls');
	/* of a firewall defaults section, only the two offloading booleans are read */
	const offl = /^function offload\(\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(offl, 'offload()');
	const fwWalk = 'fw.foreach(FIREWALL, \'defaults\', (s) => {';
	assert.equal(offl[0].split(fwWalk).length, 2, 'the defaults callback takes its section as s');
	for (const m of offl[0].replace(fwWalk, '').matchAll(/(?<!\\)\bs\b(\.\w+|\[|\))?/g))
		assert.ok([ '.flow_offloading', '.flow_offloading_hw' ].includes(m[1]), `"${m[0]}": a firewall defaults section is read as s.flow_offloading and s.flow_offloading_hw only${REWORD}`);

	/* ubus: two read-only connections, network.wireless status and service list */
	assert.deepEqual([ ...src.matchAll(/^.*\b(connect|conn|disconnect)\b.*$/gm) ].map(m => m[0].trim()), [
		"import { connect } from 'ubus';",
		'const conn = connect();',
		"let reply = conn?.call('network.wireless', 'status');",
		'conn?.disconnect();',
		'const conn = connect();',
		"let reply = conn?.call('service', 'list');",
		'conn?.disconnect();'
	], `the ubus connection may only read network.wireless status or service list and disconnect${REWORD}`);
	assert.equal([ ...src.matchAll(/\.\s*call\b/g) ].length, 2, 'two .call');
	/* proxies(): allowlisted service names only; only { id, running } leaves the plugin */
	assert.ok(src.split('\n').includes("const PROXY_SERVICES = [ 'openclash', 'passwall', 'passwall2', 'mihomo', 'nikki', 'homeproxy', 'shellcrash', 'sing-box' ];"), 'PROXY_SERVICES allowlist pinned');
	const ppr = /^function proxy_proc_running\(want\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(ppr, 'proxy_proc_running()');
	assert.ok(ppr[0].includes('\t\tif (++scanned > PROC_SCAN_MAX)\n\t\t\tbreak;\n'), 'proxy_proc_running() bounds /proc scan');
	assert.ok(ppr[0].includes("\t\tlet cmd = readfile(PROC_DIR + '/' + entry + '/cmdline', CMDLINE_MAX);\n"), 'proxy_proc_running() reads bounded cmdline');
	assert.ok(ppr[0].includes('\t\t\t\tfound[id] = true;\n'), 'proxy_proc_running() records boolean true only');
	assert.deepEqual([ ...src.matchAll(/^.*\bcmd\b.*$/gm) ].map(m => m[0].trim()).filter(l => !l.startsWith('//')), [
		"let cmd = readfile(PROC_DIR + '/' + entry + '/cmdline', CMDLINE_MAX);",
		"if (type(cmd) != 'string' || !length(cmd))",
		"if (index(cmd, PROXY_TMP + '/' + id + '/bin/') == 0 ||",
		"index(cmd, PROXY_VAR + '/' + id + '/bin/') == 0) {"
	], `"cmd" may appear only for bounded prefix comparison inside proxy_proc_running()${REWORD}`);
	const prx = /^function proxies\(reply\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(prx, 'proxies()');
	assert.ok(prx[0].includes('\tfor (let id in PROXY_SERVICES) {\n\t\tlet svc = reply[id];\n'), 'proxies() walks PROXY_SERVICES only');
	assert.ok(prx[0].includes('\t\t\tlet inst = svc.instances, running = false;\n'), 'proxies() reads svc.instances only');
	assert.ok(prx[0].includes('\t\t\t\t\tif (type(i) == \'object\' && i.running === true) {\n'), 'proxies() reads i.running === true only');
	assert.ok(prx[0].includes('\t\t\tpush(out, { id, running: state[id] });\n'), 'proxies() outputs { id, running } only');
	assert.doesNotMatch(prx[0], /\b(command|env|data|respawn|pid)\b/, 'proxies() never touches process details');
	assert.equal([ ...prx[0].matchAll(/\bpush\s*\(\s*out\b/g) ].length, 1, 'proxies() has one push to out');

	/* rtnl: three requests, the read-only dump of the bridge forwarding
	   database, the read-only dump of a family's neighbours, IPv4 and
	   IPv6 (#178), and a route lookup (RTM_GETROUTE without a dump: the
	   one route the kernel takes, never a write, as `ip route get`) of the
	   two documentation addresses only; otherwise only constants are read */
	const dump = 'let fdb = rtnl.request(rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family: rtnl.const.AF_BRIDGE });';
	const lookup = 'let r = rtnl.request(rtnl.const.RTM_GETROUTE, 0, { family: q.family, dst: q.dst, flags: rtnl.const.RTM_F_FIB_MATCH });';
	const neigh = 'let dump = rtnl.request(rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family });';
	assert.deepEqual([ ...src.matchAll(/^.*\brtnl\.request\b.*$/gm) ].map(m => m[0].trim()), [ dump, neigh, lookup ], `"rtnl.request" may appear only as the two dumps and the lookup${REWORD}`);
	/* the neighbour dumps' family: the two of its loop, read by the request alone */
	const nbs = /^function neighbours\(\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(nbs, 'neighbours()');
	assert.deepEqual([ ...nbs[0].matchAll(/^.*\bfamily\b.*$/gm) ].map(m => m[0].trim()), [ 'for (let family in [ rtnl.const.AF_INET, rtnl.const.AF_INET6 ]) {', neigh ],
		`"family" may appear in neighbours() only on its loop and its dump${REWORD}`);
	/* the lookup's family and address: the two literals, read, never assigned */
	assert.deepEqual([ ...src.matchAll(/^.*\bq\b.*$/gm) ].map(m => m[0].trim()), [
		'for (let q in [ { family: rtnl.const.AF_INET, dst: PROBE4 }, { family: rtnl.const.AF_INET6, dst: PROBE6 } ]) {',
		lookup,
		"if (type(r) != 'object' || r.family != q.family || r.dst != null || r.table != rtnl.const.RT_TABLE_MAIN || r.type != rtnl.const.RTN_UNICAST)",
		"push(out, { family: (q.family == rtnl.const.AF_INET) ? 4 : 6, dev: netdev(r.oif), metric: (type(m) == 'int' && m >= 0) ? m : 0 });"
	], `"q" may appear only on the lookup's lines${REWORD}`);
	assert.deepEqual([ ...src.matchAll(/^.*\bPROBE[46]\b.*$/gm) ].map(m => m[0].trim()), [
		'const PROBE4 = \'198.51.100.1\';    // routes: looked up, never sent to (documentation ranges)',
		'const PROBE6 = \'2001:db8::1\';',
		'for (let q in [ { family: rtnl.const.AF_INET, dst: PROBE4 }, { family: rtnl.const.AF_INET6, dst: PROBE6 } ]) {'
	], `the looked-up addresses are the two documentation constants${REWORD}`);
	const rest = src.replace(/^import \* as rtnl from 'rtnl';$/m, '').replace(dump, '').replace(neigh, '').replace(lookup, '');
	const CONSTS = [ 'NUD_PERMANENT', 'NUD_NOARP', 'NUD_REACHABLE', 'NUD_STALE', 'NUD_DELAY', 'NUD_PROBE', 'NTF_SELF', 'AF_INET', 'AF_INET6', 'RT_TABLE_MAIN', 'RTN_UNICAST' ];
	for (const m of rest.matchAll(/\brtnl\b(?:\.const\.(\w+))?/g))
		assert.ok(CONSTS.includes(m[1]), `"${m[0]}": "rtnl" may appear only as rtnl.const.${CONSTS.join(', ')}${REWORD}`);

	/* nl80211: three requests, each a GET (never a SET, NEW, DEL or
	   TRIGGER: a DEL_STATION would disconnect the station): two
	   read-only dumps, the list of the wireless interfaces, asked
	   without a message (#164: which of them hostapd made for a
	   network's VLANs), and the channel survey of the one interface
	   asked about; and the counters of one station of that interface,
	   without a dump; nothing else */
	const ifaces = 'let res = nl80211.request(nl80211.const.NL80211_CMD_GET_INTERFACE, nl80211.const.NLM_F_DUMP);';
	const survey = 'let res = nl80211.request(nl80211.const.NL80211_CMD_GET_SURVEY, nl80211.const.NLM_F_DUMP, { dev });';
	const station = 'let res = nl80211.request(nl80211.const.NL80211_CMD_GET_STATION, 0, { dev, mac });';
	assert.deepEqual([ ...src.matchAll(/^.*\bnl80211\b.*$/gm) ].map(m => m[0].trim()), [ 'import * as nl80211 from \'nl80211\';', ifaces, survey, station ],
		`"nl80211" may appear only on its import, the interface dump, the survey dump and the station request${REWORD}`);
	/* the station asked about: the MAC norm_mac() made of one in the
	   list, on the interface checked; neither is given another value */
	const sta = /^function stations\(dev, macs\) \{\n[\s\S]*?\n\}$/m.exec(src);
	assert.ok(sta && sta[0].includes(station), 'stations() makes the station request');
	assert.deepEqual([ ...sta[0].matchAll(/^.*\b(mac|dev)\s*=(?!=).*$/gm) ].map(m => m[0].trim()), [ 'let mac = norm_mac(m);' ],
		`in stations(), "mac" is only norm_mac's answer and "dev" is never assigned${REWORD}`);
}

test('the plugin source rules catch writes, other configs and calls, and names passed on', () => {
	const at = '\tlet wl = cursor();\n';
	assert.ok(plugin.includes(at), 'insertion point');
	const add = code => plugin.replace(at, at + '\t' + code + '\n');
	const MUTANTS = {
		'renamed import': add('let w = rw(); w.set(\'wireless\', \'x\', \'encryption\', \'none\'); w.commit(\'wireless\');')
			.replace('import { cursor } from \'uci\';', 'import { cursor, cursor as rw } from \'uci\';'),
		'second import': plugin.replace('import { connect } from \'ubus\';', 'import { connect } from \'ubus\';\nimport * as u from \'uci\';'),
		'fs write': plugin.replace('import { access, lsdir, readfile, stat } from \'fs\';', 'import { access, lsdir, readfile, stat, writefile } from \'fs\';'),
		'cursor by reference': add('let mk = cursor; mk().commit(WIRELESS);'),
		'cursor on a directory': plugin.replace('let uci = cursor();', 'let uci = cursor(\'/etc/init.d\');'),
		'third cursor': add('let w = cursor(); w.load(\'network\');'),
		'write through wl': add('wl.set(WIRELESS, \'x\', \'encryption\', \'none\');'),
		'wl by reference': add('let w2 = wl;'),
		'uci by reference': plugin.replace('\tif (length(text) > CONFIG_BYTES || !uci.load(CONFIG_FILE))\n', '\tlet u = uci; u.set(\'wireless\', \'x\', \'encryption\', \'none\');\n\tif (!uci.load(CONFIG_FILE))\n'),
		'uci on wireless': plugin.replace('\tif (length(text) > CONFIG_BYTES || !uci.load(CONFIG_FILE))\n', '\tif (!uci.load(WIRELESS))\n'),
		'the names loaded by name, with what others staged': plugin.replace('\tif (length(text) > CONFIG_BYTES || !uci.load(CONFIG_FILE))\n', '\tif (!uci.load(CONFIG))\n'),
		'another file loaded as the names': plugin.replace('const CONFIG_FILE = \'/etc/config/vantage\';', 'const CONFIG_FILE = \'/etc/config/wireless\';'),
		'the names\' path given another value': plugin.replace('\tif (length(text) > CONFIG_BYTES || !uci.load(CONFIG_FILE))\n', '\tCONFIG_FILE = \'/etc/config/wireless\';\n\tif (!uci.load(CONFIG_FILE))\n'),
		'a revert, which drops what others staged': plugin.replace('\tif (!uci.commit(CONFIG))\n', '\tif (!uci.commit(CONFIG) && uci.revert(CONFIG))\n'),
		'a section added under a made-up name': plugin.replace('ok = uci.set(CONFIG, sid, kind);', 'sid = uci.add(CONFIG, kind);'),
		'another file read as the names\' text': plugin.replace('\tlet text = readfile(CONFIG_FILE, CONFIG_BYTES + 1);\n', '\tlet text = readfile(\'/etc/shadow\');\n'),
		'the names\' text passed on': plugin.replace('\tif (!uci.commit(CONFIG))\n', '\tif (!uci.commit(CONFIG) && text)\n'),
		'the names read without a bound': plugin.replace('let text = readfile(CONFIG_FILE, CONFIG_BYTES + 1);', 'let text = readfile(CONFIG_FILE);'),
		'a file of the names cut short taken for the whole': plugin.replace('length(text) > CONFIG_BYTES || ', ''),
		'a commit without the second read': plugin.replace('\tif (readfile(CONFIG_FILE, CONFIG_BYTES + 1) != text)\n\t\treturn null;\n', ''),
		'the override looked for elsewhere': plugin.replace('const CONFIG_OVERRIDE = \'/var/run/uci/vantage\';', 'const CONFIG_OVERRIDE = \'/var/run/vantage\';'),
		'the names written underneath an override': plugin.replace('\tif (access(CONFIG_OVERRIDE))\n', '\tif (false)\n'),
		'nw on wireless': plugin.replace('nw.load(NETWORK)', 'nw.load(WIRELESS)'),
		'nw walks interfaces': plugin.replace('nw.foreach(NETWORK, \'switch_vlan\'', 'nw.foreach(NETWORK, \'interface\''),
		'nw writes': plugin.replace('\tif (nw.load(NETWORK))', '\tnw.set(NETWORK, \'lan\', \'proto\', \'none\');\n\tif (nw.load(NETWORK))'),
		'another switch_vlan option': plugin.replace('let id = s.vid ?? s.vlan;', 'let id = s.vid ?? s.vlan ?? s.password;'),
		'a whole section passed on': plugin.replace('out[dev] = { name: s.device,', 'out[dev] = { section: s, name: s.device,'),
		'fw on wireless': plugin.replace('fw.load(FIREWALL)', 'fw.load(WIRELESS)'),
		'fw walks rules': plugin.replace('fw.foreach(FIREWALL, \'defaults\'', 'fw.foreach(FIREWALL, \'rule\''),
		'fw writes': plugin.replace('\tif (fw.load(FIREWALL)) {', '\tfw.set(FIREWALL, \'x\', \'flow_offloading\', \'0\');\n\tif (fw.load(FIREWALL)) {'),
		'another defaults option': plugin.replace('uci_bool(s.flow_offloading)', 'uci_bool(s.flow_offloading ?? s.input)'),
		'a whole defaults section passed on': plugin.replace('sw = true;', 'sw = s;'),
		'unbounded refcnt read': plugin.replace('readfile(OFFLOAD_REFCNT, 16)', 'readfile(OFFLOAD_REFCNT)'),
		'shadowed refcnt': plugin.replace('\tlet ref = trim(', '\tlet OFFLOAD_REFCNT = \'/etc/shadow\';\n\tlet ref = trim('),
		'unbounded hwmon temp read': plugin.replace("readfile(HWMON + '/' + h + '/' + f, 16)", "readfile(HWMON + '/' + h + '/' + f)"),
		'shadowed hwmon': plugin.replace('\tlet hwmons = filter(', "\tlet HWMON = '/etc';\n\tlet hwmons = filter("),
		'hwmon reads arbitrary file': plugin.replace("readfile(HWMON + '/' + h + '/name', 64)", "readfile(HWMON + '/' + h + '/uevent', 64)"),
		'other file': plugin.replace('readfile(BOARD, BOARD_MAX)', 'readfile(\'/etc/shadow\', BOARD_MAX)'),
		'shadowed path': plugin.replace('\tlet board = null, known = {}', '\tlet BOARD = \'/etc/shadow\';\n\tlet board = null, known = {}'),
		'unbounded board read': plugin.replace('readfile(BOARD, BOARD_MAX)', 'readfile(BOARD)'),
		'shadowed net': plugin.replace('\tlet left = FDB_LIMIT * FDB_ENTRY;', '\tlet left = FDB_LIMIT * FDB_ENTRY;\n\tlet NET = \'/etc\';'),
		'ubus call in double quotes': add('connect()?.call("uci", "set", {});'),
		'ubus connection passed on': plugin.replace('conn?.disconnect();', 'let other = conn;\n\t\t\tconn?.disconnect();'),
		'ubus call on a computed object': add('let o = \'file\'; connect()?.call(o, \'write\', {});'),
		'proxies calls service delete': plugin.replace("conn?.call('service', 'list')", "conn?.call('service', 'delete')"),
		'proxies leaks instance command': plugin.replace('push(out, { id, running: state[id] });', 'push(out, { id, running: state[id], command: reply[id] });'),
		'proxies widens allowlist': plugin.replace("const PROXY_SERVICES = [ 'openclash', 'passwall', 'passwall2', 'mihomo', 'nikki', 'homeproxy', 'shellcrash', 'sing-box' ];", "const PROXY_SERVICES = [ 'openclash', 'dropbear' ];"),
		'proxies widens proc fallback': plugin.replace("const PROXY_PROC_SERVICES = [ 'passwall', 'passwall2' ];", "const PROXY_PROC_SERVICES = [ 'passwall', 'dropbear' ];"),
		'proxies reads proc environ': plugin.replace("'/cmdline'", "'/environ'"),
		'proxies unbounded cmdline read': plugin.replace("readfile(PROC_DIR + '/' + entry + '/cmdline', CMDLINE_MAX)", "readfile(PROC_DIR + '/' + entry + '/cmdline')"),
		'proxies leaks proc cmdline': plugin.replace('found[id] = true;', 'found[id] = cmd;'),
		'proxies shadows proc dir': plugin.replace('let entries = lsdir(PROC_DIR);', "let PROC_DIR = '/etc';\n\tlet entries = lsdir(PROC_DIR);"),
		'process by reference': add('let s = system; s(\'reboot\');'),
		'builtin call()': add('call(print, null, null, \'x\');'),
		'builtin by name': add('global[\'sys\' + \'tem\'](\'reboot\');'),
		'netlink write': plugin.replace('rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP', 'rtnl.const.RTM_DELNEIGH, rtnl.const.NLM_F_DUMP'),
		'second netlink request': add('rtnl.request(rtnl.const.RTM_NEWNEIGH, 0, {});'),
		'neighbour dump made a write': plugin.replace('rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family });', 'rtnl.const.RTM_DELNEIGH, 0, { family });'),
		'neighbour dump with another message': plugin.replace('rtnl.const.NLM_F_DUMP, { family });', 'rtnl.const.NLM_F_DUMP, { family, dev: \'eth0\' });'),
		'another family\'s neighbours': plugin.replace('for (let family in [ rtnl.const.AF_INET, rtnl.const.AF_INET6 ]) {', 'for (let family in [ rtnl.const.AF_INET, 0 ]) {'),
		'neighbour family reassigned': plugin.replace('\t\tlet dump = rtnl.request(', '\t\tfamily = 0;\n\t\tlet dump = rtnl.request('),
		'another file of a device checked': plugin.replace("!access(NET + '/' + d + '/brforward')", "!access(NET + '/' + d + '/address')"),
		'a file of another place checked': plugin.replace("!access(NET + '/' + d + '/brforward')", "!access('/etc/' + d)"),
		'the survey and the stations ask a bridge, not a Wi-Fi interface': plugin.replace("dev != '..' && access(NET + '/' + dev + '/phy80211');", "dev != '..' && access(NET + '/' + dev + '/brforward');"),
		'the stations asked without the interface\'s check': plugin.replace("if (!cfg80211_dev(dev) || type(macs) != 'array')", "if (type(macs) != 'array')"),
		'the device check called on another name': plugin.replace("plain_dev(split(dev, '.')[0]);", "plain_dev('../../etc');"),
		'the device check\'s name changed inside it': plugin.replace("function plain_dev(d) {\n", "function plain_dev(d) {\n\td = '../../etc';\n"),
		'route write': plugin.replace('rtnl.const.RTM_GETROUTE, 0,', 'rtnl.const.RTM_NEWROUTE, 0,'),
		'route dump': plugin.replace('rtnl.const.RTM_GETROUTE, 0,', 'rtnl.const.RTM_GETROUTE, rtnl.const.NLM_F_DUMP,'),
		'another address looked up': plugin.replace('dst: PROBE4 }', 'dst: \'192.0.2.1\' }'),
		'family reassigned': plugin.replace('\t\tlet r = rtnl.request(rtnl.const.RTM_GETROUTE', '\t\tq.family = rtnl.const.AF_BRIDGE;\n\t\tlet r = rtnl.request(rtnl.const.RTM_GETROUTE'),
		'family changed in place': plugin.replace('\t\tlet r = rtnl.request(rtnl.const.RTM_GETROUTE', '\t\tq.family -= q.family;\n\t\tlet r = rtnl.request(rtnl.const.RTM_GETROUTE'),
		'probe changed': plugin.replace("const PROBE4 = '198.51.100.1';", "const PROBE4 = '203.0.113.7';"),
		'rtnl by reference': add('let nl = rtnl;'),
		'other rtnl member': add('let e = rtnl.error();'),
		'nl80211 write': plugin.replace('nl80211.const.NL80211_CMD_GET_SURVEY, nl80211.const.NLM_F_DUMP', 'nl80211.const.NL80211_CMD_SET_INTERFACE, 0'),
		'second nl80211 request': add('nl80211.request(nl80211.const.NL80211_CMD_TRIGGER_SCAN, 0, { dev: \'phy0-ap0\' });'),
		'survey of another interface': plugin.replace('nl80211.const.NLM_F_DUMP, { dev });', 'nl80211.const.NLM_F_DUMP, { dev: \'phy0-ap0\' });'),
		'nl80211 by reference': add('let n = nl80211;'),
		'interface dump made a write': plugin.replace('nl80211.const.NL80211_CMD_GET_INTERFACE, nl80211.const.NLM_F_DUMP);', 'nl80211.const.NL80211_CMD_DEL_INTERFACE, 0);'),
		'station deleted': plugin.replace('nl80211.const.NL80211_CMD_GET_STATION, 0,', 'nl80211.const.NL80211_CMD_DEL_STATION, 0,'),
		'station dump': plugin.replace('nl80211.const.NL80211_CMD_GET_STATION, 0, { dev, mac });', 'nl80211.const.NL80211_CMD_GET_STATION, nl80211.const.NLM_F_DUMP, { dev });'),
		'station of another interface': plugin.replace('nl80211.const.NL80211_CMD_GET_STATION, 0, { dev, mac });', 'nl80211.const.NL80211_CMD_GET_STATION, 0, { dev: \'phy0-ap0\', mac });'),
		'station MAC not normalised': plugin.replace('let mac = norm_mac(m);', 'let mac = m;'),
		'station on another interface': plugin.replace('\t\tasked[mac] = true;\n', '\t\tasked[mac] = true;\n\t\tdev = \'phy0-ap0\';\n'),
		'interface dump with a message': plugin.replace('nl80211.const.NL80211_CMD_GET_INTERFACE, nl80211.const.NLM_F_DUMP);', 'nl80211.const.NL80211_CMD_GET_INTERFACE, nl80211.const.NLM_F_DUMP, { dev: \'phy0-ap0\' });'),
		'stat elsewhere': add('let st = stat(\'/etc/shadow\');'),
		'stat by reference': add('let s3 = stat;'),
		'another pstore record read': plugin.replace("let rec = readfile(PSTORE + '/' + n, PSTORE_MAX);", "let rec = readfile(PSTORE + '/../../../etc/shadow', PSTORE_MAX);"),
		'a record read whole': plugin.replace("let rec = readfile(PSTORE + '/' + n, PSTORE_MAX);", "let rec = readfile(PSTORE + '/' + n);"),
		'any name in pstore read': plugin.replace('filter(names ?? [], n => match(n, RE_RECORD))', 'names ?? []'),
		'pstore elsewhere': plugin.replace("const PSTORE = '/sys/fs/pstore';", "const PSTORE = '/etc';"),
		'the record passed on': plugin.replace('kind: c.kind, reason: c.reason,', 'kind: c.kind, log: rec, reason: c.reason,'),
		'the reason unchecked': plugin.replace("reason: match(panic, RE_REASON) ? panic : ''", 'reason: panic'),
		'the reason\'s rule widened': plugin.replace("const RE_REASON = /^[A-Za-z0-9 _.,:()\\/'!=-]{1,120}$/;", 'const RE_REASON = /^.*$/;'),
		'access elsewhere': add('let seen = access(\'/etc/shadow\');'),
		'access by reference': add('let a = access;')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, plugin, name + ': the mutation applies');
		assert.throws(() => checkPluginSource(src), assert.AssertionError, name);
	}
});

test('no wildcards except the hostapd object glob; no method globs', () => {
	const GLOB = /[*?[\]]/;
	for (const [ name, g ] of Object.entries(acl)) for (const kind of [ 'read', 'write' ]) {
		const sec = g[kind];
		if (!sec) continue;
		for (const [ obj, methods ] of Object.entries(sec.ubus || {})) {
			assert.ok(!GLOB.test(obj) || OBJECT_GLOBS.has(obj), `${name}.${kind}: ubus object glob ${obj}`);
			assert.ok(Array.isArray(methods) && methods.length, `${name}.${kind}: ${obj} has no method list`);
			for (const m of methods) assert.ok(/^[A-Za-z_][A-Za-z0-9_]*$/.test(m), `${name}.${kind}: ${obj} method ${m}`);
		}
		for (const c of sec.uci || []) assert.ok(/^[a-z0-9_-]+$/.test(c), `${name}.${kind}: uci ${c}`);
		for (const p of Object.keys(sec.file || {})) assert.ok(!GLOB.test(p), `${name}.${kind}: file glob ${p}`);
	}
});

test('no file exec/write/remove, no cgi-io, no foreign sections', () => {
	for (const [ name, g ] of Object.entries(acl)) for (const kind of [ 'read', 'write' ]) {
		const sec = g[kind];
		if (!sec) continue;
		for (const k of Object.keys(sec)) assert.ok([ 'ubus', 'uci', 'file' ].includes(k), `${name}.${kind}: ${k}`);
		for (const m of (sec.ubus || {}).file || []) assert.equal(m, 'read', `${name}.${kind}: ubus file.${m}`);
		for (const [ p, ops ] of Object.entries(sec.file || {})) {
			assert.equal(kind, 'read', `${name}: file ${p} under ${kind}`);
			assert.deepEqual(ops, [ 'read' ], `${name}: file ${p}`);
		}
	}
	assert.doesNotMatch(JSON.stringify(acl), /"(exec|cgi-io|remove|upload)"/);
});

test('the JavaScript is analysable', () => {
	assert.deepEqual(problems, []);
	assert.ok(declared.size >= 10, 'found the declares');
});

test('every declared call is granted and every grant is used', () => {
	const granted = grantedCalls();
	/* the five calls another package's group grants, and no sixth: per-device traffic, LuCI's WireGuard and
	   UPnP status and the provider tiles' status (their own tests below), and the collector's report, which
	   the add-on's view group grants, and that group grants nothing else; so does per-device traffic's */
	assert.deepEqual(foreignCalls(sources), [ UPNP_CALL, TRAFFIC_CALL, WIREGUARD_CALL, COLLECTOR_CALL, TILE_CALL, UPLINK_CALL ], 'declared but not granted by the dashboard');
	assert.deepEqual([ ...pairs(apsAcl[APS_VIEW_GROUP].read.ubus) ], [ COLLECTOR_CALL ]);
	assert.deepEqual([ ...pairs(trafficAcl[TRAFFIC_GROUP].read.ubus) ], [ TRAFFIC_CALL ]);
	assert.deepEqual([ ...granted ].filter(k => !declared.has(k)).sort(), [], 'granted but never declared');
	/* read grants are not write methods */
	for (const k of pairs(acl[READ_GROUP].read.ubus)) assert.ok(!/^uci (add|set|delete|commit|rename|order|apply|confirm|revert)$/.test(k), k);
});

/* Problems with how the declared calls are used, over `srcs` (the real
   sources, or a mutated copy): each declared function only in direct
   calls, uci with the literal config the file may read, file.read with a
   literal granted path, no fs module, no LuCI uci module calls. */
function callProblems(srcs) {
	const out = [];
	for (const { file, text } of srcs) {
		const dash = file.endsWith('/view/vantage/overview.js');
		const at = dash ? text.indexOf(STATUS_READS) : -1;
		if (dash && (at < 0 || !text.includes(TILE_FROM_ACL) || !text.includes(STATUS_GUARD) ||
			text.indexOf(STATUS_GUARD) > at || text.indexOf('\n\t},', text.indexOf(STATUS_GUARD)) < at ||
			(text.match(/\bstatusRead\b/g) || []).length !== 2))
			out.push(file + ': status reads must be guarded by the session read grant');
		/* a declared function is local to its file: check each file
		   against its own declarations, read from its own text, so two
		   files declaring the same name cannot vouch for each other */
		const declVars = new Map();
		for (const m of text.matchAll(/(?:var|let|const)\s+(\w+)\s*=\s*rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'/g))
			declVars.set(m[1], { obj: m[2], method: m[3] });
		for (const [ v, d ] of declVars) {
			for (const m of text.matchAll(new RegExp('\\b' + v + '\\b(\\s*\\(([^,)]*))?', 'g'))) {
				const before = text.slice(Math.max(0, m.index - 80), m.index);
				if (/(?:var|let|const)\s+$/.test(before) && /^\s*=\s*rpc\.declare\(/.test(text.slice(m.index + v.length))) continue;
				if (m[1] == null || /[.\w$]$/.test(before)) { out.push(`${file}: ${v} used other than in a direct call at ${m.index}`); continue; }
				const arg = m[2].trim();
				if (d.obj === 'uci' && arg !== (file.endsWith(FIREWALL_VIEW) ? "'firewall'" : "'vantage'"))
					out.push(`${file}: ${v}(${arg}) (uci ${d.method})`);
				const status = at >= 0 && v === 'callRead' && m.index > at && m.index < at + STATUS_READS.length;
				if (d.obj === 'file' && !status && !(/^'[^']+'$/.test(arg) && Object.prototype.hasOwnProperty.call(READ_FILES, arg.slice(1, -1))))
					out.push(`${file}: ${v}(${arg}) not a literal granted path`);
			}
		}
		if (/'require fs'|\bfs\.(exec|exec_direct|write|remove)\(/.test(text)) out.push(`${file}: fs module`);
		if (/\buci\.(load|set|add|remove|save|apply)\(/.test(text)) out.push(`${file}: LuCI uci module`);
	}
	return out;
}

/* LuCI modules the firewall overview loads, its own and through its
   vantage.* modules: nothing that reads a config by itself */
const FIREWALL_REQUIRES = [ 'baseclass', 'rpc', 'ui', 'vantage.fwglance', 'view' ];
/* LuCI modules that load uci configs when required (network: network,
   wireless, luci; firewall and tools.*: firewall, network, ...) */
const CONFIG_LOADERS = /^(network|firewall|tools\..*|form|uci|fs)$/;

/* the modules LuCI loads for a class file: like luci.js, the leading
   string literals ('...' or "...", comments skipped) that are require
   directives, up to the first one that is neither that nor 'use strict' */
function requiresOf(text) {
	const REQ = /^require[ \t]+(\S+)(?:[ \t]+as[ \t]+([a-zA-Z_]\S*))?$/, STRICT = /^use[ \t]+strict$/;
	const out = [];
	for (let i = 0, off = -1, prev = -1, quote = -1, comment = -1, esc = false; i < text.length; i++) {
		const chr = text.charCodeAt(i);
		if (esc) esc = false;
		else if (comment !== -1) {
			if ((comment === 47 && chr === 10) || (comment === 42 && prev === 42 && chr === 47)) comment = -1;
		}
		else if ((chr === 42 || chr === 47) && prev === 47 && quote === -1) comment = chr;
		else if (chr === 92) esc = true;
		else if (chr === quote) {
			const lit = text.substring(off, i), m = REQ.exec(lit);
			if (m) out.push(m[1]);
			else if (!STRICT.exec(lit)) break;
			off = -1;
			quote = -1;
		}
		else if (quote === -1 && (chr === 34 || chr === 39)) { off = i + 1; quote = chr; }
		prev = chr;
	}
	return out;
}

function requireProblems(srcs) {
	const out = [];
	const byModule = new Map(srcs.map(s => [ s.file.replace(/^htdocs\/luci-static\/resources\//, '').replace(/\.js$/, '').replace(/\//g, '.'), s ]));
	for (const { file, text } of srcs) {
		for (const r of requiresOf(text)) if (CONFIG_LOADERS.test(r)) out.push(`${file}: 'require ${r}'`);
		/* L.require only with a literal vantage.* module as its whole
		   argument: the literal must close the call, so a literal prefix
		   followed by an expression ('vantage.x' + y) is not one */
		for (const m of text.matchAll(/\bL\s*\.\s*require\b\s*(\(\s*('[^']*'\s*\)|[^)]*))?/g))
			if (!m[2] || !/^'vantage\.[\w-]+'\s*\)$/.test(m[2].trim())) out.push(`${file}: L.require(${m[2] || ''})`);
	}
	/* the firewall overview's closure */
	const seen = new Set(), luci = new Set();
	const walk = mod => {
		if (seen.has(mod)) return;
		seen.add(mod);
		const src = byModule.get(mod);
		if (!src) { luci.add(mod); return; }
		for (const r of requiresOf(src.text)) {
			if (/^vantage\./.test(r)) { luci.add(r); walk(r); }
			else luci.add(r);
		}
	};
	walk('view.vantage.firewall');
	const got = [ ...luci ].sort();
	if (JSON.stringify(got) !== JSON.stringify(FIREWALL_REQUIRES)) out.push(`${FIREWALL_VIEW}: requires ${got.join(', ')}`);
	return out;
}

test('uci calls name the vantage config; file.read names a granted path; declared calls are only called directly', () => {
	assert.deepEqual(callProblems(sources), []);
});

test('only the two status aggregates can use LuCI file grants, under the status read group', () => {
	for (const edit of [
		s => s.replace('!this.statusRead || ', ''),
		s => s.replace("['luci-mod-status-index']", "['luci-app-vantage']"),
		s => s.replace('/proc/sys/net/netfilter/nf_conntrack_count', '/proc/net/nf_conntrack'),
		s => s.replace('/proc/sys/net/netfilter/nf_conntrack_max', '/proc/sys/net/netfilter/nf_conntrack_acct'),
		s => s + "\ncallRead('/proc/sys/net/netfilter/nf_conntrack_count');",
		s => s + '\nthis.statusRead = true;'
	]) assert.ok(callProblems(mutate('view/vantage/overview.js', edit)).length);
});

test('the firewall overview requires only its pinned modules; no app file loads other configs through LuCI', () => {
	assert.deepEqual(requireProblems(sources), []);
	const fwv = sources.find(s => s.file.endsWith(FIREWALL_VIEW));
	assert.deepEqual(requiresOf(fwv.text), [ 'view', 'rpc', 'ui', 'vantage.fwglance' ]);
});

/* negative controls: each mutation of an in-memory copy must be caught */
function mutate(file, edit) {
	return sources.map(s => s.file.endsWith(file) ? { file: s.file, text: edit(s.text) } : s);
}

test('negative controls: a name declared in another file does not vouch for a call', () => {
	/* the dashboard declares callUciGet for uci; a second file declaring the
	   same name for the same object must still be held to its own rules */
	const extra = { file: 'htdocs/luci-static/resources/view/vantage/extra.js',
		text: "var callUciGet = rpc.declare({ object: 'uci', method: 'get', params: [ 'config' ] });\ncallUciGet('wireless');\n" };
	assert.match(callProblems(sources.concat([ extra ])).join('\n'), /extra\.js: callUciGet\('wireless'\)/);
	/* and a file without the declaration cannot call it at all unnoticed: the
	   name is undeclared there, so the call is not one of the app's calls */
	const borrow = { file: 'htdocs/luci-static/resources/view/vantage/borrow.js',
		text: "var callUciGet = rpc.declare({ object: 'uci', method: 'get', params: [ 'config' ] });\nvar g = callUciGet; g('wireless');\n" };
	assert.match(callProblems(sources.concat([ borrow ])).join('\n'), /borrow\.js: callUciGet used other than in a direct call/);
	/* the case a global name map missed: another file declares the same
	   name for a harmless object, and the dashboard's uci call reads wireless */
	const shadow = { file: 'htdocs/luci-static/resources/view/vantage/shadow.js',
		text: "var callUciGet = rpc.declare({ object: 'system', method: 'info' });\ncallUciGet();\n" };
	const mutant = mutate('view/vantage/overview.js', t => t + "\ncallUciGet('wireless');\n").concat([ shadow ]);
	assert.match(callProblems(mutant).join('\n'), /overview\.js: callUciGet\('wireless'\)/);
});

test('negative controls: an aliased or indirect call to a declared function fails', () => {
	const anchor = "\tload: function() {\n";
	for (const [ add, why ] of [
		[ "\t\tvar bypass = callUciGet; bypass('wireless');\n", /callUciGet used other than in a direct call/ ],
		[ "\t\tcallUciGet.call(null, 'wireless');\n", /callUciGet used other than in a direct call/ ],
		[ "\t\t[ callUciGet ][0]('wireless');\n", /callUciGet used other than in a direct call/ ],
		[ "\t\tL.resolveDefault(callUciGet('wireless'), null);\n", /callUciGet\('wireless'\)/ ],
		[ "\t\tvar c = 'wireless'; callUciGet(c);\n", /callUciGet\(c\)/ ]
	]) {
		const mutant = mutate(FIREWALL_VIEW, t => { assert.ok(t.includes(anchor)); return t.replace(anchor, anchor + add); });
		assert.match(callProblems(mutant).join('\n'), why, add.trim());
	}
	/* the same in the dashboard */
	assert.match(callProblems(mutate('view/vantage/overview.js', t => t + "\nvar f = callRead; f('/etc/shadow');\n")).join('\n'), /callRead used other than/);
});

test('negative controls: requiring a module that loads other configs fails', () => {
	const add = line => t => t.replace("'require ui';\n", "'require ui';\n" + line + "\n");
	for (const [ file, edit, why ] of [
		[ FIREWALL_VIEW, add("'require network';"), /'require network'/ ],
		[ FIREWALL_VIEW, add("'require tools.widgets as widgets';"), /'require tools\.widgets'/ ],
		[ FIREWALL_VIEW, add("\"require  network\";"), /'require network'/ ],
		[ FIREWALL_VIEW, add("/* x */ 'require\tnetwork as n';"), /'require network'/ ],
		[ FIREWALL_VIEW, add("'require poll';"), /requires .*poll/ ],
		[ 'vantage/fwglance.js', t => t.replace("'require baseclass';\n", "'require baseclass';\n'require firewall';\n"), /'require firewall'/ ],
		[ 'view/vantage/overview.js', t => t + "\nL.require('network');\n", /L\.require\('network'/ ],
		[ 'view/vantage/overview.js', t => t + "\nvar m = 'network'; L.require(m);\n", /L\.require\(m/ ],
		/* a literal prefix followed by an expression names any module */
		[ 'view/vantage/overview.js', t => t + "\nvar y = ''; L.require('vantage.x' + y);\n", /L\.require\('vantage\.x' \+ y/ ],
		[ 'view/vantage/overview.js', t => t + "\nL.require('vantage.x', 'network');\n", /L\.require\('vantage\.x', 'network'/ ]
	]) {
		const mutant = mutate(file, edit);
		assert.notDeepEqual(mutant, sources, 'the mutation applied');
		assert.match(requireProblems(mutant).join('\n'), why, file + ' ' + why);
	}
});

test('negative controls: a declare spelled to dodge the count is not analysable', () => {
	for (const add of [ "var x = rpc.declare ({ object: 'uci', method: 'get' });", "var d = rpc.declare; d({ object: 'uci', method: 'set' });", "rpc['declare']({ object: 'uci', method: 'set' });" ]) {
		const text = sources.find(s => s.file.endsWith(FIREWALL_VIEW)).text + '\n' + add + '\n';
		const total = (text.match(/\brpc\s*(?:\.\s*declare\b|\[)/g) || []).length;
		const literal = [ ...text.matchAll(/(?:var|let|const)\s+(\w+)\s*=\s*rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'/g) ].length;
		assert.notEqual(total, literal, add);
	}
});

test('the view probes the names and rdns groups, the add-on\'s for the access points and LuCI\'s for WireGuard; the menu is gated by the read group', () => {
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	const probes = [ ...view.matchAll(/callAccess\('access-group', '([^']+)', '(\w+)'\)/g) ].map(m => m[1] + ' ' + m[2]);
	/* the third: asked once, so that a login without the add-on's read group (or without the add-on) never calls its collector;
	   the last, likewise, LuCI's own group for its WireGuard status: without it (or without luci-proto-wireguard) no call */
	assert.deepEqual(probes, [ WRITE_GROUP + ' write', RDNS_GROUP + ' read', TRAFFIC_GROUP + ' read', APS_VIEW_GROUP + ' read', WIREGUARD_GROUP + ' read' ]);
	assert.deepEqual(Object.keys(menu), [ 'admin/dashboard', 'admin/status/dashboard', 'admin/network/firewall/overview' ]);
	/* luci-mod-dashboard's page, behind that package's own group: Vantage grants nothing for it */
	assert.deepEqual(menu['admin/status/dashboard'].depends.acl, [ 'luci-mod-dashboard-index' ]);
	assert.ok(!('luci-mod-dashboard-index' in acl));
	assert.deepEqual(menu['admin/dashboard'].depends.acl, [ READ_GROUP ]);
});

test('LuCI\'s WireGuard status: this one read, declared once without parameters, asked for only by a login that holds LuCI\'s group; the dashboard grants nothing of it', () => {
	assert.deepEqual(wireguardProblems(sources), []);
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	assert.ok(view.includes('\n' + WIREGUARD_DECLARE + '\n'), 'the declare, a line of its own');
	assert.doesNotMatch(WIREGUARD_DECLARE, /\b(params|filter)\b/);
	assert.match(WIREGUARD_DECLARE, /, nobatch: true \}\);$/);
	/* one call, behind the answer about LuCI's group: any other login, and a router without the package, asks for nothing */
	assert.equal([ ...view.matchAll(/\bcallWireguard\s*\(/g) ].length, 1, 'called in one place');
	assert.ok(view.includes("\t\tif (!this.wgMay) this.wgMay = L.resolveDefault(callAccess('access-group', '" + WIREGUARD_GROUP + "', 'read'), false);\n" +
		"\t\treturn this.wgMay.then(function(may) {\n\t\t\tif (may !== true) { self.wgOff = true; return null; }\n\t\t\tvar asked = Date.now();\n\t\t\treturn callWireguard().then("),
		'the call follows a yes about the group, and nothing else');
	assert.equal([ ...view.matchAll(/\b\w+\.wgMay\b/g) ].length, 3, 'the answer about the group is set in one place and read in one');
	/* no group of the dashboard, and none of the add-on, mentions the object or LuCI's group: the ACL files stay as they were */
	for (const [ name, g ] of Object.entries(acl).concat(Object.entries(apsAcl))) {
		assert.notEqual(name, WIREGUARD_GROUP);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((g[kind] || {}).ubus)) assert.ok(!/^luci\.wireguard\b/.test(k), `${name}.${kind}: ${k}`);
	}
	assert.doesNotMatch(JSON.stringify(acl) + JSON.stringify(apsAcl), /wireguard/i);
});

test('negative controls: any other call no group grants, another method or form of LuCI\'s WireGuard call, or an argument to it, fails', () => {
	const DASH = 'view/vantage/overview.js';
	const swap = to => mutate(DASH, t => { assert.ok(t.includes(WIREGUARD_DECLARE)); return t.replace(WIREGUARD_DECLARE, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	/* the allowance is for that one call: nothing else rides on it */
	for (const [ what, mutant, extra ] of [
		[ 'a method that makes keys', add(DASH, "var callWgKeys = rpc.declare({ object: 'luci.wireguard', method: 'generateKeyPair' });"), 'luci.wireguard generateKeyPair' ],
		[ 'the method that takes a private key', add(DASH, "var callWgPub = rpc.declare({ object: 'luci.wireguard', method: 'getPublicAndPrivateKeyFromPrivate', params: [ 'privkey' ] });"), 'luci.wireguard getPublicAndPrivateKeyFromPrivate' ],
		[ 'another object nobody grants', add(DASH, "var callExec = rpc.declare({ object: 'file', method: 'exec', params: [ 'command' ] });"), 'file exec' ],
		[ 'a LuCI call the dashboard has no grant for', add(DASH, "var callWl = rpc.declare({ object: 'luci-rpc', method: 'getWirelessDevices' });"), 'luci-rpc getWirelessDevices' ],
		[ 'the same in the firewall overview', add(FIREWALL_VIEW, "var callWgKeys = rpc.declare({ object: 'luci.wireguard', method: 'generatePsk' });"), 'luci.wireguard generatePsk' ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.deepEqual(foreignCalls(mutant), [ UPNP_CALL, TRAFFIC_CALL, WIREGUARD_CALL, COLLECTOR_CALL, TILE_CALL, UPLINK_CALL, extra ].sort(), what);
		assert.notDeepEqual(foreignCalls(mutant), [ UPNP_CALL, TRAFFIC_CALL, WIREGUARD_CALL, COLLECTOR_CALL, TILE_CALL, UPLINK_CALL ], what);
	}
	/* its one form: this method, no parameters, in the dashboard, once */
	for (const [ what, mutant, why ] of [
		[ 'batched with the dashboard', swap(WIREGUARD_DECLARE.replace(', nobatch: true', '')), /overview\.js: var callWireguard = / ],
		[ 'a parameter', swap(WIREGUARD_DECLARE.replace("method: 'getWgInstances',", "method: 'getWgInstances', params: [ 'privkey' ],")), /overview\.js: var callWireguard = .*params/ ],
		[ 'another method under the name', swap(WIREGUARD_DECLARE.replace('getWgInstances', 'generateKeyPair')), /overview\.js: var callWireguard = .*generateKeyPair/ ],
		[ 'a filter on the reply', swap(WIREGUARD_DECLARE.replace('reject: true', 'reject: true, filter: function(r) { return r; }')), /overview\.js: var callWireguard = .*filter/ ],
		[ 'double quotes', swap(WIREGUARD_DECLARE.replace("'luci.wireguard'", '"luci.wireguard"')), /overview\.js: var callWireguard = / ],
		[ 'a second declare', add(DASH, "var callWg2 = rpc.declare({ object: 'luci.wireguard', method: 'getWgInstances', params: [ 'x' ] });"), /2 declares of luci\.wireguard/ ],
		[ 'a declare in a module', add('vantage/model.js', WIREGUARD_DECLARE), /model\.js: var callWireguard = / ],
		[ 'the declare moved to the firewall overview', add(FIREWALL_VIEW, WIREGUARD_DECLARE).map(s => s.file.endsWith(DASH) ? { file: s.file, text: s.text.replace(WIREGUARD_DECLARE, '') } : s), /firewall\.js: var callWireguard = / ],
		[ 'no declare at all', swap(''), /0 declares of luci\.wireguard/ ],
		[ 'an argument', add(DASH, "callWireguard('privkey');"), /overview\.js: callWireguard\('privkey'\)/ ],
		[ 'an argument, spaced', add(DASH, 'callWireguard ( { privkey: k } );'), /overview\.js: callWireguard\( \{ privkey: k \} \)/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(wireguardProblems(mutant).join('\n'), why, what);
	}
	/* and it is only ever called directly, like every declared call */
	assert.match(callProblems(add(DASH, 'var w = callWireguard; w();')).join('\n'), /overview\.js: callWireguard used other than in a direct call/);
	assert.match(callProblems(add(DASH, "callWireguard.call(null, 'x');")).join('\n'), /overview\.js: callWireguard used other than in a direct call/);
	/* a declare spelled so that its object is not a literal is no declare the analysis can read */
	assert.match(analyse(add(DASH, "var callW = rpc.declare({ object: 'luci.' + 'wireguard', method: 'generatePsk' });")).problems.join('\n'), /overview\.js: 1 rpc\.declare\(\) call\(s\) with a non-literal object or method/);
});

test('LuCI\'s UPnP status: this one read, declared once without parameters, asked for only where LuCI\'s menu lets the login open the UPnP page; the dashboard grants nothing of it', () => {
	assert.deepEqual(upnpProblems(sources), []);
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	assert.ok(view.includes('\n' + UPNP_DECLARE + '\n'), 'the declare, a line of its own');
	assert.doesNotMatch(UPNP_DECLARE, /\b(params|filter)\b/);
	/* one call, behind LuCI's own answer: the UPnP page in this login's menu, which LuCI gives only to a holder of
	   the package's group (its menu.d entry depends on it); any other login, and a router without the package,
	   asks for nothing */
	assert.equal([ ...view.matchAll(/\bcallUpnp\s*\(/g) ].length, 1, 'called in one place');
	assert.ok(view.includes("\t\tif (!this.upnpMay) this.upnpMay = L.resolveDefault(ui.menu.load(), null).then(upnpPage);\n" +
		"\t\treturn this.upnpMay.then(function(may) {\n\t\t\tif (may !== true) { self.upnpOff = true; return null; }\n\t\t\tvar asked = Date.now();\n\t\t\tvar call = self.upnpCall = callUpnp().then("),
		'the call follows a yes from the menu, and nothing else');
	assert.equal([ ...view.matchAll(/\b\w+\.upnpMay\b/g) ].length, 3, 'the menu\'s answer is set in one place and read in one');
	assert.ok(view.includes("var LUCI_UPNP = [ 'admin', 'services', 'upnp' ];\n"), 'the page luci-app-upnp\'s menu.d file names');
	/* no group of the dashboard, and none of the add-ons, mentions the object or LuCI's group: the ACL files stay as they were */
	for (const [ name, g ] of Object.entries(acl).concat(Object.entries(apsAcl), Object.entries(trafficAcl))) {
		assert.notEqual(name, UPNP_GROUP);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((g[kind] || {}).ubus)) assert.ok(!/^luci\.upnp\b/.test(k), `${name}.${kind}: ${k}`);
	}
	assert.doesNotMatch(JSON.stringify(acl) + JSON.stringify(apsAcl) + JSON.stringify(trafficAcl), /upnp/i);
});

test('negative controls: the method that removes a map, another form of LuCI\'s UPnP call, or an argument to it, fails', () => {
	const DASH = 'view/vantage/overview.js';
	const swap = to => mutate(DASH, t => { assert.ok(t.includes(UPNP_DECLARE)); return t.replace(UPNP_DECLARE, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	const five = [ UPNP_CALL, TRAFFIC_CALL, WIREGUARD_CALL, COLLECTOR_CALL, TILE_CALL, UPLINK_CALL ];
	/* the allowance is for that one call: delete_rule rides on nothing, here or in the firewall overview */
	for (const [ what, mutant ] of [
		[ 'the method that removes a map', add(DASH, "var callUpnpDel = rpc.declare({ object: 'luci.upnp', method: 'delete_rule', params: [ 'token' ] });") ],
		[ 'the same in the firewall overview', add(FIREWALL_VIEW, "var callUpnpDel = rpc.declare({ object: 'luci.upnp', method: 'delete_rule', params: [ 'token' ] });") ],
		[ 'LuCI\'s init action, which its group grants to read too', add(DASH, "var callInit = rpc.declare({ object: 'luci', method: 'setInitAction', params: [ 'name', 'action' ] });") ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.notDeepEqual(foreignCalls(mutant), five, what);
	}
	/* its one form: this method, no parameters, in the dashboard, once */
	for (const [ what, mutant, why ] of [
		[ 'a parameter', swap(UPNP_DECLARE.replace("method: 'get_status',", "method: 'get_status', params: [ 'token' ],")), /overview\.js: var callUpnp = .*params/ ],
		[ 'another method under the name', swap(UPNP_DECLARE.replace('get_status', 'delete_rule')), /overview\.js: var callUpnp = .*delete_rule/ ],
		[ 'a filter on the reply', swap(UPNP_DECLARE.replace('reject: true', 'reject: true, filter: function(r) { return r; }')), /overview\.js: var callUpnp = .*filter/ ],
		[ 'without reject: a failed call would read as no maps', swap(UPNP_DECLARE.replace(", reject: true", '')), /overview\.js: var callUpnp = / ],
		[ 'a second declare', add(DASH, "var callUpnp2 = rpc.declare({ object: 'luci.upnp', method: 'get_status', params: [ 'x' ] });"), /2 declares of luci\.upnp/ ],
		[ 'a declare in a module', add('vantage/model.js', UPNP_DECLARE), /model\.js: var callUpnp = / ],
		[ 'no declare at all', swap(''), /0 declares of luci\.upnp/ ],
		[ 'an argument', add(DASH, "callUpnp('1');"), /overview\.js: callUpnp\('1'\)/ ],
		[ 'an argument, spaced', add(DASH, 'callUpnp ( { token: 1 } );'), /overview\.js: callUpnp\( \{ token: 1 \} \)/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(upnpProblems(mutant).join('\n'), why, what);
	}
	/* and it is only ever called directly, like every declared call */
	assert.match(callProblems(add(DASH, 'var u = callUpnp; u();')).join('\n'), /overview\.js: callUpnp used other than in a direct call/);
});

/* The provider tiles' calls in `srcs`: the helper in its one form, in the
   dashboard only and once, with the pinned TILE_OBJ; the helper called
   once, in askTile, for an id; the session's ACL declared once in its one
   form (no parameters: the whole ACL, never a question about an object
   of the caller's choosing) and called once, where it feeds tileIds; no
   other mention of a vantage.tile object in a declare. */
function tileProblems(srcs) {
	const out = [];
	let helpers = 0, objs = 0, prefixes = 0, asks = 0, acls = 0, fromAcl = 0, idsWhole = 0, askers = 0;
	for (const { file, text } of srcs) {
		const dash = file.endsWith('view/vantage/overview.js');
		const h = text.split(TILE_HELPER).length - 1, o = text.split('\n' + TILE_OBJ_LINE + '\n').length - 1;
		helpers += h; objs += o;
		if ((h || o) && !dash) out.push(`${file}: the provider helper outside the dashboard`);
		for (const m of text.matchAll(/^.*\bTILE_OBJ\s*=.*$/gm)) if (m[0] !== TILE_OBJ_LINE) out.push(`${file}: ${m[0].trim()}`);
		/* the check only tested, never changed (TILE_OBJ.test = ...); the
		   helper's declares only in the helper (tileCalls[...] = callX) */
		for (const m of text.matchAll(/^.*\bTILE_OBJ\s*[.[](?!test\(obj\)).*$/gm)) out.push(`${file}: ${m[0].trim()}`);
		/* and the name is used for nothing else: every mention is the
		   declaration or TILE_OBJ.test(obj) (an alias, an argument, a
		   property defined on it would be another use) */
		for (const m of text.matchAll(/\bTILE_OBJ\b/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index));
			if (line !== TILE_OBJ_LINE && !text.startsWith('TILE_OBJ.test(obj)', m.index)) out.push(`${file}: TILE_OBJ in ${line.trim()}`);
		}
		/* where the ids come from: tileIds as it is, defined once; the
		   read's ids handed as they are to askTile, its one caller; the
		   read itself (tilesMay) set and used there only; askTile's id
		   handed to the call unchanged */
		if (dash && text.includes(TILE_IDS + '\n') && text.includes(TILES_PICKED)) idsWhole++;
		for (const name of [ 'tileIds', 'tilesPicked', 'tileCall' ]) {
			const defs = (text.match(new RegExp('\\bfunction\\s+' + name + '\\b', 'g')) || []).length;
			if (defs !== (dash ? 1 : 0)) out.push(`${file}: ${defs} definitions of ${name}`);
			for (const m of text.matchAll(new RegExp('(?:^|[^.\\w$])' + name + '\\s*=(?!=)', 'g'))) out.push(`${file}: ${name} assigned: ${m[0].trim()}`);
		}
		if (dash && !text.includes(TILE_FROM_ACL + TILE_IDS_TO_ASK)) out.push(`${file}: the ACL's ids not handed to askTile as they are`);
		const mays = (text.match(/\btilesMay\b/g) || []).length, pinnedMays = ((TILE_FROM_ACL + TILE_IDS_TO_ASK).match(/\btilesMay\b/g) || []).length;
		if (mays !== (dash ? pinnedMays : 0)) out.push(`${file}: tilesMay used ${mays} times`);
		if (dash && !text.includes(TILE_ASK_HEAD)) out.push(`${file}: askTile does not hand its id to the call as it came`);
		/* askTile as code (called, read as a property, named in a string,
		   defined): its definition and the one call in TILE_IDS_TO_ASK */
		for (const m of text.matchAll(/\baskTile\b/g)) {
			const before = text[m.index - 1], after = /^\s*(.)/.exec(text.slice(m.index + 7));
			if (!/[.'"`[]/.test(before) && !(after && /[(:]/.test(after[1]))) continue;
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index) + 1);
			if (dash && (line === TILE_ASK_DEF + '\n' || TILE_IDS_TO_ASK.endsWith(line))) { askers++; continue; }
			out.push(`${file}: askTile in ${line.trim()}`);
		}
		if ((text.match(/\btileCalls\b/g) || []).length !== h * (TILE_HELPER.match(/\btileCalls\b/g) || []).length) out.push(`${file}: tileCalls used outside the helper`);
		for (const m of text.matchAll(/^.*['"`]vantage\.tile\b.*$/gm))
			if (dash && m[0] === "\tvar obj = 'vantage.tile.' + id;") prefixes++;
			else out.push(`${file}: ${m[0].trim()}`);
		/* tileCall: its definition and one call, an id and nothing else */
		for (const m of text.matchAll(/\btileCall\b(\s*\(([^)]*)\))?/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index));
			if (line === 'function tileCall(id) {') continue;
			if (dash && line.startsWith(TILE_ASK) && m[2] === 'id') { asks++; continue; }
			out.push(`${file}: ${line.trim()}`);
		}
		/* the session's ACL: one declare without parameters, one call, read by tileIds */
		for (const m of text.matchAll(/^.*\bobject\s*:\s*['"]session['"].*$/gm)) {
			if (m[0] === TILE_ACLS && dash) { acls++; continue; }
			if (/\bparams: \[ 'scope', 'object', 'function' \]/.test(m[0]) && dash) continue;
			out.push(`${file}: ${m[0].trim()}`);
		}
		for (const m of text.matchAll(/\bcallAcls\b\s*\(([^)]*)\)/g)) {
			if (dash && m[1] === '' && text.includes(TILE_FROM_ACL) && text.indexOf(TILE_FROM_ACL) < m.index && m.index < text.indexOf(TILE_FROM_ACL) + TILE_FROM_ACL.length) { fromAcl++; continue; }
			out.push(`${file}: callAcls(${m[1]})`);
		}
	}
	if (helpers !== 1 || objs !== 1 || prefixes !== 1) out.push(`${helpers} provider helpers, ${objs} TILE_OBJ, ${prefixes} objects made from the prefix`);
	if (asks !== 1) out.push(`${asks} provider calls`);
	if (acls !== 1 || fromAcl !== 1) out.push(`${acls} declares of the session's ACL, ${fromAcl} calls`);
	if (idsWhole !== 1) out.push(`${idsWhole} tileIds in its pinned form`);
	if (askers !== 2) out.push(`askTile defined and called ${askers} times, not once each`);
	return out;
}

test('provider tiles: one helper for vantage.tile.<id> status, called for ids from the session\'s own ACL only; no group of the dashboard or the add-on grants it', () => {
	assert.deepEqual(tileProblems(sources), []);
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	/* the id: from the ACL's ubus part, by TILE_OBJ, and checked again in the helper */
	assert.ok(view.includes("\t\tif (TILE_OBJ.test(obj) && Array.isArray(ubus[obj]) && ubus[obj].indexOf('status') >= 0) out.push(obj.slice(13));\n"), 'tileIds reads object names it checks');
	assert.equal('vantage.tile.'.length, 13);
	assert.ok(new RegExp(/^vantage\.tile\.[a-z]{1,7}$/).test('vantage.tile.dns'));
	for (const bad of [ 'luci.vantage', 'vantage.tile.', 'vantage.tile.dns.x', 'vantage.tile.DNS', 'vantage.tile.dns2', 'vantage.tile.abcdefgh', 'vantage.tile.*', 'file' ])
		assert.ok(!/^vantage\.tile\.[a-z]{1,7}$/.test(bad), bad);
	/* the ids of the ACL are all it asks for: a declared call, granted by no group of the dashboard */
	assert.ok(declared.has(TILE_CALL));
	assert.ok(!grantedCalls().has(TILE_CALL));
	for (const [ name, g ] of Object.entries(acl).concat(Object.entries(apsAcl))) {
		assert.ok(!/^vantage-tile-/.test(name), name);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((g[kind] || {}).ubus)) assert.ok(!/^vantage\.tile\b/.test(k), `${name}.${kind}: ${k}`);
	}
	assert.doesNotMatch(JSON.stringify(acl) + JSON.stringify(apsAcl), /vantage[.-]tile/);
	/* the session's ACL: session access, which rpcd grants every session (PLATFORM) */
	assert.ok(PLATFORM.has('session access'));
	assert.ok(view.includes('\n' + TILE_ACLS + '\n'));
});

test('negative controls: another form, object, method or argument of the provider call, or another use of the session\'s ACL, fails', () => {
	const DASH = 'view/vantage/overview.js';
	const edit = (from, to) => mutate(DASH, t => { assert.ok(t.includes(from), from); return t.replace(from, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	const helper = TILE_HELPER;
	for (const [ what, mutant, why ] of [
		[ 'a parameter', edit("object: obj, method: 'status', expect", "object: obj, method: 'status', params: [ 'cmd' ], expect"), /1 rpc\.declare\(\) call\(s\) with a non-literal|0 provider helpers/ ],
		[ 'another method', edit("object: obj, method: 'status',", "object: obj, method: 'set',"), /0 provider helpers/ ],
		[ 'another prefix', edit("var obj = 'vantage.tile.' + id;", "var obj = 'luci.' + id;"), /0 provider helpers/ ],
		[ 'a wider id', edit(TILE_OBJ_LINE, TILE_OBJ_LINE.replace('[a-z]', '[a-z.]')), /TILE_OBJ = .*\[a-z\.\]/ ],
		[ 'no check of the id', edit("\tif (!TILE_OBJ.test(obj)) return Promise.reject(new Error('not a provider'));\n", ''), /0 provider helpers/ ],
		[ 'a second helper', add(DASH, helper.replace(/tileCall/g, 'tileCall2').replace(/tileCalls/g, 'tileCalls2')), /2 objects made from the prefix/ ],
		[ 'the helper in a module', add('vantage/model.js', helper), /model\.js: the provider helper outside the dashboard/ ],
		[ 'an argument to the call', edit('return tileCalls[obj]();', "return tileCalls[obj]({ cmd: 'x' });"), /0 provider helpers/ ],
		[ 'a literal id', add(DASH, "tileCall('dns');"), /overview\.js: tileCall\('dns'\);/ ],
		[ 'a second call', add(DASH, 'tileCall(id);'), /overview\.js: tileCall\(id\);/ ],
		[ 'the helper passed on', add(DASH, 'var f = tileCall;'), /overview\.js: var f = tileCall;/ ],
		[ 'a provider object named elsewhere', add(DASH, "var callT = rpc.declare({ object: 'vantage.tile.dns', method: 'status' });"), /overview\.js: var callT = rpc\.declare\(\{ object: 'vantage\.tile\.dns'/ ],
		[ 'the ACL asked about an object', edit(TILE_ACLS, TILE_ACLS.replace("method: 'access',", "method: 'access', params: [ 'scope', 'object' ],")), /overview\.js: var callAcls = .*params|0 declares of the session's ACL/ ],
		[ 'the ACL read twice', add(DASH, 'callAcls();'), /overview\.js: callAcls\(\)/ ],
		[ 'the ACL with an argument', edit('callAcls().then(function(acl)', "callAcls('ubus').then(function(acl)"), /overview\.js: callAcls\('ubus'\)/ ],
		[ 'another session method', add(DASH, "var callSess = rpc.declare({ object: 'session', method: 'get' });"), /overview\.js: var callSess = /],
		[ 'the helper\'s declares filled elsewhere', add(DASH, "tileCalls['vantage' + '.tile.dns'] = callRead;"), /overview\.js: tileCalls used outside the helper/ ],
		[ 'the id check changed', add(DASH, 'TILE_OBJ.test = function() { return true; };'), /overview\.js: TILE_OBJ\.test = function/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		const found = tileProblems(mutant).concat(analyse(mutant).problems).join('\n');
		assert.match(found, why, what);
	}
	/* the dashboard's groups granting it would leave nothing foreign to allow */
	const granting = JSON.parse(JSON.stringify(acl));
	granting[READ_GROUP].read.ubus['vantage.tile.dns'] = [ 'status' ];
	assert.match(JSON.stringify(granting), /vantage[.-]tile/, 'what the ACL test above refuses');
});

function uplinkProblems(srcs) {
	const out = [];
	let helpers = 0, objs = 0, prefixes = 0, asks = 0, idsWhole = 0, askers = 0;
	for (const { file, text } of srcs) {
		const dash = file.endsWith('view/vantage/overview.js');
		const h = text.split(UPLINK_HELPER).length - 1, o = text.split('\n' + UPLINK_OBJ_LINE + '\n').length - 1;
		helpers += h; objs += o;
		if ((h || o) && !dash) out.push(`${file}: the uplink provider helper outside the dashboard`);
		for (const m of text.matchAll(/^.*\bUPLINK_OBJ\s*=.*$/gm)) if (m[0] !== UPLINK_OBJ_LINE) out.push(`${file}: ${m[0].trim()}`);
		for (const m of text.matchAll(/^.*\bUPLINK_OBJ\s*[.[](?!test\(obj\)).*$/gm)) out.push(`${file}: ${m[0].trim()}`);
		for (const m of text.matchAll(/\bUPLINK_OBJ\b/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index));
			if (line !== UPLINK_OBJ_LINE && !text.startsWith('UPLINK_OBJ.test(obj)', m.index)) out.push(`${file}: UPLINK_OBJ in ${line.trim()}`);
		}
		if (dash && text.includes(UPLINK_IDS + '\n') && text.includes(UPLINK_PICKED)) idsWhole++;
		for (const name of [ 'uplinkIds', 'uplinkPicked', 'uplinkCall' ]) {
			const defs = (text.match(new RegExp('\\bfunction\\s+' + name + '\\b', 'g')) || []).length;
			if (defs !== (dash ? 1 : 0)) out.push(`${file}: ${defs} definitions of ${name}`);
			for (const m of text.matchAll(new RegExp('(?:^|[^.\\w$])' + name + '\\s*=(?!=)', 'g'))) out.push(`${file}: ${name} assigned: ${m[0].trim()}`);
		}
		if (dash && !text.includes(TILE_FROM_ACL + TILE_IDS_TO_ASK + UPLINK_ID_TO_ASK)) out.push(`${file}: the ACL's uplink ids not handed to askUplink as they are`);
		if (dash && !text.includes(UPLINK_ASK_HEAD)) out.push(`${file}: askUplink does not hand its id to the call as it came`);
		for (const m of text.matchAll(/\baskUplink\b/g)) {
			const before = text[m.index - 1], after = /^\s*(.)/.exec(text.slice(m.index + 9));
			if (!/[.'"`[]/.test(before) && !(after && /[(:]/.test(after[1]))) continue;
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index) + 1);
			if (dash && (line === UPLINK_ASK_DEF + '\n' || line === UPLINK_ID_TO_ASK)) { askers++; continue; }
			out.push(`${file}: askUplink in ${line.trim()}`);
		}
		if ((text.match(/\buplinkCalls\b/g) || []).length !== h * (UPLINK_HELPER.match(/\buplinkCalls\b/g) || []).length) out.push(`${file}: uplinkCalls used outside the helper`);
		for (const m of text.matchAll(/^.*['"`]vantage\.uplink\b.*$/gm))
			if (dash && m[0] === "\tvar obj = 'vantage.uplink.' + id;") prefixes++;
			else out.push(`${file}: ${m[0].trim()}`);
		for (const m of text.matchAll(/\buplinkCall\b(\s*\(([^)]*)\))?/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index));
			if (line === 'function uplinkCall(id) {') continue;
			if (dash && line.startsWith(UPLINK_ASK) && m[2] === 'id') { asks++; continue; }
			out.push(`${file}: ${line.trim()}`);
		}
	}
	if (helpers !== 1 || objs !== 1 || prefixes !== 1) out.push(`${helpers} uplink helpers, ${objs} UPLINK_OBJ, ${prefixes} objects made from the prefix`);
	if (asks !== 1) out.push(`${asks} uplink provider calls`);
	if (idsWhole !== 1) out.push(`${idsWhole} uplinkIds in its pinned form`);
	if (askers !== 2) out.push(`askUplink defined and called ${askers} times, not once each`);
	return out;
}

test('uplink providers (#312): one helper for vantage.uplink.<id> status, called for one active id from the session\'s own ACL only; no group of Vantage grants it', () => {
	assert.deepEqual(uplinkProblems(sources), []);
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	assert.ok(view.includes("\t\tif (UPLINK_OBJ.test(obj) && Array.isArray(ubus[obj]) && ubus[obj].indexOf('status') >= 0) out.push(obj.slice(15));\n"));
	assert.equal('vantage.uplink.'.length, 15);
	assert.ok(declared.has(UPLINK_CALL));
	assert.ok(!grantedCalls().has(UPLINK_CALL));
	for (const [ name, g ] of Object.entries(acl).concat(Object.entries(apsAcl), Object.entries(trafficAcl))) {
		assert.ok(!/^vantage-uplink-/.test(name), name);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((g[kind] || {}).ubus)) assert.ok(!/^vantage\.uplink\b/.test(k), `${name}.${kind}: ${k}`);
	}
	const DASH = 'view/vantage/overview.js';
	const edit = (from, to) => mutate(DASH, t => { assert.ok(t.includes(from), from); return t.replace(from, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	for (const [ what, mutant, why ] of [
		[ 'a parameter', edit("if (!uplinkCalls[obj]) uplinkCalls[obj] = rpc.declare({ object: obj, method: 'status', expect", "if (!uplinkCalls[obj]) uplinkCalls[obj] = rpc.declare({ object: obj, method: 'status', params: [ 'cmd' ], expect"), /1 rpc\.declare\(\) call\(s\) with a non-literal|0 uplink helpers/ ],
		[ 'another method', edit("if (!uplinkCalls[obj]) uplinkCalls[obj] = rpc.declare({ object: obj, method: 'status',", "if (!uplinkCalls[obj]) uplinkCalls[obj] = rpc.declare({ object: obj, method: 'set',"), /0 uplink helpers/ ],
		[ 'a wider id', edit(UPLINK_OBJ_LINE, UPLINK_OBJ_LINE.replace('[a-z]', '[a-z.]')), /UPLINK_OBJ = .*\[a-z\.\]/ ],
		[ 'no check of the id', edit("\tif (!UPLINK_OBJ.test(obj)) return Promise.reject(new Error('not an uplink provider'));\n", ''), /0 uplink helpers/ ],
		[ 'a literal id', add(DASH, "uplinkCall('lpool');"), /overview\.js: uplinkCall\('lpool'\);/ ],
		[ 'the pick asked without narrowing the ACL\'s ids', edit("\tif (pick) return ids.indexOf(pick) >= 0 ? pick : null;\n", '\tif (pick) return pick;\n'), /0 uplinkIds in its pinned form/ ],
		[ 'UPLINK_OBJ changed', add(DASH, 'UPLINK_OBJ.test = function() { return true; };'), /overview\.js: UPLINK_OBJ\.test = function/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		const found = uplinkProblems(mutant).concat(analyse(mutant).problems).join('\n');
		assert.match(found, why, what);
	}
});

test('the firewall overview: behind LuCI\'s firewall group, uci get on firewall and the interface dump, nothing else declared', () => {
	const entry = menu['admin/network/firewall/overview'];
	assert.deepEqual(entry.action, { type: 'view', path: 'vantage/firewall' });
	assert.deepEqual(entry.depends, { acl: [ 'luci-app-firewall' ], uci: { firewall: true } });
	/* no Vantage group mentions the firewall config */
	for (const [ name, g ] of Object.entries(acl))
		for (const kind of [ 'read', 'write' ])
			assert.ok(!((g[kind] || {}).uci || []).includes('firewall'), `${name}.${kind}: uci firewall`);
	const src = sources.find(s => s.file.endsWith(FIREWALL_VIEW));
	assert.ok(src, 'found the view');
	const declares = [ ...src.text.matchAll(/rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'/g) ].map(m => m[1] + ' ' + m[2]);
	assert.deepEqual(declares, [ 'uci get', 'network.interface dump' ]);
});

/* ------------------------------------ luci-app-vantage: luci.vantage.ports */

/* The app's executable rpcd plugin (#156): the byte counters a DSA switch
   chip keeps for its ports, read with ethtool, or on a device without a
   DSA port those of its swconfig switches' ports, read with swconfig
   (#166). rpcd runs it as a process of its own per call. The rules below
   hold it to those two programs, each at its one path: ethtool with that
   one option and a port name of the device's own, swconfig with "dev",
   a switch's name of /etc/board.json, "port", one of its ports' numbers
   and "get mib", which reads. Every line of code that mentions a file, a
   program, a name or a cap is listed (checkPins), the six functions that
   check the lock's directory, take the lock, find the ports and run the
   programs are pinned whole, and so are its top-level statements and
   every name it binds. One
   read at a time: before it reads or starts anything the plugin locks an
   empty file of its own (0600) in a directory it makes 0700 and takes only
   as root's alone, and answers busy where another holds the lock or it
   cannot have it; that file is all it writes. (Not its own file: any
   account that may read that could hold a lock on it.) */
const THEME_PKG = path.resolve(process.env.VANTAGE_THEME_PKG || path.join(__dirname, '..', 'luci-theme-vantage'));
const PORTS_OBJECT = 'luci.vantage.ports';
const PORTS_CALL = PORTS_OBJECT + ' counters';
const PORTS_REL = 'root/usr/libexec/rpcd/luci.vantage.ports';
const portsPlugin = fs.readFileSync(path.join(PKG, PORTS_REL), 'utf8');
/* a port's name: to /bin/sh (popen) a plain word, to ethtool a device and never an option */
const PORTS_RE_PORT = 'const RE_PORT = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,14}$/;';
const PORTS_PATHS = { NET: '/sys/class/net', ETHTOOL: '/usr/sbin/ethtool', SWCONFIG: '/sbin/swconfig', BOARD: '/etc/board.json', DIR: '/var/run/vantage-ports' };
const PORTS_CAPS = { BOARD_MAX: 65536, SW_REFUSED: 246, MAX_PORTS: 32, BUDGET_MS: 1000, MAX_OUT: 32768, MAX_UEVENT: 512 };
/* the ports: a name of /sys/class/net that RE_PORT takes and whose uevent says DEVTYPE=dsa, MAX_PORTS at most */
const PORTS_FIND = "function dsa_ports() {\n\tlet found = [], more = false;\n\n\tfor (let n in sort(lsdir(NET) ?? [])) {\n\t\tif (!match(n, RE_PORT))\n\t\t\tcontinue;\n\n" +
	"\t\tlet dsa = false;\n\n\t\tfor (let l in split(readfile(NET + '/' + n + '/uevent', MAX_UEVENT) ?? '', '\\n'))\n\t\t\tif (l == 'DEVTYPE=dsa')\n\t\t\t\tdsa = true;\n\n" +
	"\t\tif (!dsa)\n\t\t\tcontinue;\n\n\t\tif (length(found) >= MAX_PORTS) {\n\t\t\tmore = true;\n\t\t\tbreak;\n\t\t}\n\n\t\tpush(found, n);\n\t}\n\n\treturn { found, more };\n}";
/* the one program: ETHTOOL -S <port>, MAX_OUT bytes of its output read, its exit code checked */
const PORTS_RUN = "function read_port(name) {\n\tlet p = popen(ETHTOOL + ' -S ' + name, 'r');\n\n\tif (!p)\n\t\treturn { error: 'failed' };\n\n" +
	"\tlet text = p.read(MAX_OUT + 1);\n\n\tif (p.close() !== 0 || type(text) != 'string' || length(text) > MAX_OUT)\n\t\treturn { error: 'failed' };\n\n\treturn parse(text);\n}";
/* the lock's directory: as the plugin makes it (0700), a directory and no link, root's, closed to group and others */
const PORTS_DIR = "function dir_ok() {\n\tlet st = lstat(DIR);\n\n\tif (!st) {\n\t\tmkdir(DIR, 0700);\n\t\tst = lstat(DIR);\n\t}\n\n" +
	"\treturn st?.type == 'directory' && st.uid === 0 && !(st.mode & 0077);\n}";
/* the lock, taken without waiting before anything is read or started; held elsewhere or not to be had: busy, and nothing started */
const PORTS_COUNT = "function counters() {\n\tlet t0 = now_ms(), lock = dir_ok() ? open(DIR + '/lock', 'a', 0600) : null;\n\n\tif (!lock || lock.lock('xn') !== true)\n\t\treturn { v: 1, state: 'busy', took: now_ms() - t0, more: false, ports: {} };\n\n\tlet ports = {}, d = dsa_ports();\n\t// Rotate the first probe so a slow switch does not starve the\n\t// same ports every poll. Only the order uses the empty lock's age.\n\t// Time limits and sample stamps stay on the monotonic clock.\n\tlet age = time() - (lstat(DIR + '/lock')?.mtime ?? 0);\n\tlet turn = int((age < 0 ? -age : age) / 10);\n\n\tif (!length(d.found)) {\n\t\tlet swl = switch_ports(), switches = {};\n\n\t\tif (!length(swl.found) || !access(SWCONFIG, 'x'))\n\t\t\treturn { v: 1, state: 'none', took: now_ms() - t0, more: false, ports };\n\n\t\tlet i = turn % length(swl.found);\n\t\tswl.found = [ ...slice(swl.found, i), ...slice(swl.found, 0, i) ];\n\t\tfor (let swp in swl.found) {\n\t\t\tlet at = now_ms();\n\n\t\t\tswitches[swp.sw] ??= {};\n\t\t\tswitches[swp.sw][swp.num + ''] = (at - t0 < BUDGET_MS) ? { ...read_switch_port(swp.sw, swp.num), at } : { error: 'time', at };\n\t\t}\n\n\t\treturn { v: 1, state: 'ok', took: now_ms() - t0, more: swl.more, ports, switches };\n\t}\n\n\tif (!access(ETHTOOL, 'x'))\n\t\treturn { v: 1, state: 'no-ethtool', took: now_ms() - t0, more: d.more, ports };\n\n\tlet i = turn % length(d.found);\n\td.found = [ ...slice(d.found, i), ...slice(d.found, 0, i) ];\n\tfor (let name in d.found) {\n\t\tlet at = now_ms();\n\n\t\t// no link: its counters cannot have moved, and ethtool would hold\n\t\t// rtnl to read them\n\t\tif (readfile(NET + '/' + name + '/carrier', 2) === '0\\n')\n\t\t\tports[name] = { error: 'no-link', at };\n\t\telse\n\t\t\tports[name] = (at - t0 < BUDGET_MS) ? { ...read_port(name), at } : { error: 'time', at };\n\t}\n\n\treturn { v: 1, state: 'ok', took: now_ms() - t0, more: d.more, ports };\n}";
/* a swconfig switch's WAN ports (#166), where the device has no DSA port: the switches of /etc/board.json by a name RE_PORT
   takes, their ports of the role wan (never a CPU port) by an integer from 0 to 63, MAX_PORTS at most */
const PORTS_SWFIND = "function switch_ports() {\n\tlet text = readfile(BOARD, BOARD_MAX), found = [], more = false;\n\t// only a file read whole that is an object by its ends; json() throws\n\t// where it is none inside, and the switch is not read then\n\tlet whole = type(text) == 'string' && length(text) < BOARD_MAX && substr(ltrim(text), 0, 1) == '{' && substr(rtrim(text), -1) == '}';\n\tlet board = null;\n\n\ttry { board = whole ? json(text) : null; }\n\tcatch (e) { board = null; }\n\n\tlet sws = (type(board?.switch) == 'object') ? board.switch : {};\n\n\tfor (let sw in sort(keys(sws))) {\n\t\tif (!match(sw, RE_PORT) || type(sws[sw]?.ports) != 'array')\n\t\t\tcontinue;\n\n\t\tfor (let swp in sws[sw].ports) {\n\t\t\tif (type(swp?.num) != 'int' || swp.num < 0 || swp.num > 63 || swp.device != null || swp.role !== 'wan')\n\t\t\t\tcontinue;\n\n\t\t\tif (length(found) >= MAX_PORTS) {\n\t\t\t\tmore = true;\n\t\t\t\tbreak;\n\t\t\t}\n\n\t\t\tpush(found, { sw, num: swp.num });\n\t\t}\n\t}\n\n\treturn { found, more };\n}";
/* the other program: SWCONFIG dev <switch> port <number> get mib, a read; MAX_OUT bytes of its output, its exit code checked
   (SW_REFUSED with nothing printed is the driver's own no: unknown, as a driver whose names are not known) */
const PORTS_SWRUN = "function read_switch_port(sw, num) {\n\tlet p = popen(SWCONFIG + ' dev ' + sw + ' port ' + num + ' get mib', 'r');\n\n\tif (!p)\n\t\treturn { error: 'failed' };\n\n\tlet text = p.read(MAX_OUT + 1), rc = p.close();\n\n\t// the driver's own no, the same at every call; any other failure\n\t// (no answer from the chip in time, no such switch) is this call's\n\tif (rc === SW_REFUSED && text === '')\n\t\treturn { error: 'unknown' };\n\n\tif (rc !== 0 || type(text) != 'string' || length(text) > MAX_OUT)\n\t\treturn { error: 'failed' };\n\n\treturn parse_mib(text);\n}";
const PORTS_PINS = [
	[ '\\b(?:popen|access|lsdir|readfile|json|ETHTOOL|SWCONFIG|BOARD|NET)\\b', [
		'import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';',
		'const NET = \'/sys/class/net\';',
		'const ETHTOOL = \'/usr/sbin/ethtool\';',
		'const SWCONFIG = \'/sbin/swconfig\';',
		'const BOARD = \'/etc/board.json\';',
		'for (let n in sort(lsdir(NET) ?? [])) {',
		'for (let l in split(readfile(NET + \'/\' + n + \'/uevent\', MAX_UEVENT) ?? \'\', \'\\n\'))',
		'let p = popen(ETHTOOL + \' -S \' + name, \'r\');',
		'let text = readfile(BOARD, BOARD_MAX), found = [], more = false;',
		'try { board = whole ? json(text) : null; }',
		'let p = popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\');',
		'if (!length(swl.found) || !access(SWCONFIG, \'x\'))',
		'if (!access(ETHTOOL, \'x\'))',
		/* a DSA port's carrier, two bytes: one without a link is not read */
		'if (readfile(NET + \'/\' + name + \'/carrier\', 2) === \'0\\n\')'
	] ],
	/* the name ethtool gets: one of dsa_ports(), each in turn */
	[ '\\b(?:name|found|RE_PORT|read_port|dsa_ports)\\b|\\bd\\b', [
		'const RE_PORT = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,14}$/;',
		'function dsa_ports() {',
		'let found = [], more = false;',
		'if (!match(n, RE_PORT))',
		'if (length(found) >= MAX_PORTS) {',
		'push(found, n);',
		'return { found, more };',
		'function read_port(name) {',
		'let p = popen(ETHTOOL + \' -S \' + name, \'r\');',
		'let text = readfile(BOARD, BOARD_MAX), found = [], more = false;',
		'if (!match(sw, RE_PORT) || type(sws[sw]?.ports) != \'array\')',
		'if (length(found) >= MAX_PORTS) {',
		'push(found, { sw, num: swp.num });',
		'return { found, more };',
		'let ports = {}, d = dsa_ports();',
		'if (!length(d.found)) {',
		'if (!length(swl.found) || !access(SWCONFIG, \'x\'))',
		'let i = turn % length(swl.found);',
		'swl.found = [ ...slice(swl.found, i), ...slice(swl.found, 0, i) ];',
		'for (let swp in swl.found) {',
		'return { v: 1, state: \'no-ethtool\', took: now_ms() - t0, more: d.more, ports };',
		'let i = turn % length(d.found);',
		'd.found = [ ...slice(d.found, i), ...slice(d.found, 0, i) ];',
		'for (let name in d.found) {',
		'if (readfile(NET + \'/\' + name + \'/carrier\', 2) === \'0\\n\')',
		'ports[name] = { error: \'no-link\', at };',
		'ports[name] = (at - t0 < BUDGET_MS) ? { ...read_port(name), at } : { error: \'time\', at };',
		'return { v: 1, state: \'ok\', took: now_ms() - t0, more: d.more, ports };'
	] ],
	/* what swconfig gets (#166): a switch of switch_ports() and one of its ports' numbers, each in turn */
	[ '\\b(?:sw|num|switch_ports|read_switch_port|switches|board|sws|swp|swl)\\b', [
		'const BOARD = \'/etc/board.json\';',
		'function switch_ports() {',
		'let board = null;',
		'try { board = whole ? json(text) : null; }',
		'catch (e) { board = null; }',
		'let sws = (type(board?.switch) == \'object\') ? board.switch : {};',
		'for (let sw in sort(keys(sws))) {',
		'if (!match(sw, RE_PORT) || type(sws[sw]?.ports) != \'array\')',
		'for (let swp in sws[sw].ports) {',
		'if (type(swp?.num) != \'int\' || swp.num < 0 || swp.num > 63 || swp.device != null || swp.role !== \'wan\')',
		'push(found, { sw, num: swp.num });',
		'function read_switch_port(sw, num) {',
		'let p = popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\');',
		'let swl = switch_ports(), switches = {};',
		'if (!length(swl.found) || !access(SWCONFIG, \'x\'))',
		'let i = turn % length(swl.found);',
		'swl.found = [ ...slice(swl.found, i), ...slice(swl.found, 0, i) ];',
		'for (let swp in swl.found) {',
		'switches[swp.sw] ??= {};',
		'switches[swp.sw][swp.num + \'\'] = (at - t0 < BUDGET_MS) ? { ...read_switch_port(swp.sw, swp.num), at } : { error: \'time\', at };',
		'return { v: 1, state: \'ok\', took: now_ms() - t0, more: swl.more, ports, switches };'
	] ],
	/* the one file opened and the one directory made: its lock, root's alone, locked without waiting */
	[ '\\b(?:open|lock|lstat|mkdir|DIR|dir_ok|st)\\b', [
		'import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';',
		'const DIR = \'/var/run/vantage-ports\';',
		'function dir_ok() {',
		'let st = lstat(DIR);',
		'if (!st) {',
		'mkdir(DIR, 0700);',
		'st = lstat(DIR);',
		'return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);',
		'let t0 = now_ms(), lock = dir_ok() ? open(DIR + \'/lock\', \'a\', 0600) : null;',
		'if (!lock || lock.lock(\'xn\') !== true)',
		'let age = time() - (lstat(DIR + \'/lock\')?.mtime ?? 0);'
	] ],
	/* the caps, each used where it bounds */
	[ '\\b(?:BOARD_MAX|MAX_PORTS|BUDGET_MS|MAX_OUT|MAX_UEVENT)\\b', [
		'const BOARD_MAX = 65536;          // bytes read of it',
		'const MAX_PORTS = 32;             // ports read each time; the add-on\'s report lists 32 at most',
		'const BUDGET_MS = 1000;           // no port is read after this',
		'const MAX_OUT = 32768;            // bytes of one ethtool run read: the drivers below fill 3 KiB or so',
		'const MAX_UEVENT = 512;           // bytes of a device\'s uevent read',
		'for (let l in split(readfile(NET + \'/\' + n + \'/uevent\', MAX_UEVENT) ?? \'\', \'\\n\'))',
		'if (length(found) >= MAX_PORTS) {',
		'let text = p.read(MAX_OUT + 1);',
		'if (p.close() !== 0 || type(text) != \'string\' || length(text) > MAX_OUT)',
		'let text = readfile(BOARD, BOARD_MAX), found = [], more = false;',
		'let whole = type(text) == \'string\' && length(text) < BOARD_MAX && substr(ltrim(text), 0, 1) == \'{\' && substr(rtrim(text), -1) == \'}\';',
		'if (length(found) >= MAX_PORTS) {',
		'let text = p.read(MAX_OUT + 1), rc = p.close();',
		'if (rc !== 0 || type(text) != \'string\' || length(text) > MAX_OUT)',
		'switches[swp.sw][swp.num + \'\'] = (at - t0 < BUDGET_MS) ? { ...read_switch_port(swp.sw, swp.num), at } : { error: \'time\', at };',
		'ports[name] = (at - t0 < BUDGET_MS) ? { ...read_port(name), at } : { error: \'time\', at };'
	] ],
	/* rpcd's two calls, and nothing else of the command line: one method, which takes nothing */
	[ '\\b(?:ARGV|print)\\b', [
		'if (ARGV[0] == \'list\')',
		'print(\'{ "counters": {} }\\n\');',
		'else if (ARGV[0] == \'call\' && ARGV[1] == \'counters\')',
		'print(sprintf(\'%J\', counters()), \'\\n\');'
	] ],
	/* the two tables: each defined once, only read, each by its own program's parser */
	[ '\\b(?:COUNTERS|MIB_COUNTERS|pair|table)\\b', [
		'const COUNTERS = [',
		'const MIB_COUNTERS = [',
		'function pair(seen, table) {',
		'for (let c in table)',
		'return pair(seen, COUNTERS);',
		'let got = pair(seen, MIB_COUNTERS);'
	] ],
	/* the counters' names (the tables and the DSA core prefix), and no member reached by a literal name */
	[ '\\[\\s*[\'\\"]', [
		'const DSA_CORE = [ \'tx_packets\', \'tx_bytes\', \'rx_packets\', \'rx_bytes\' ];',
		'[ \'RxBytes\', \'TxBytes\' ],             // mt7530: MT7530, MT7531, MT7988 (until Linux 6.16)',
		'[ \'RxGoodByte\', \'TxByte\' ],           // qca8k: QCA8337, QCA8327',
		'[ \'rx_good_bytes\', \'tx_bytes\' ],      // qca_ppe / ipq60xx: Qualcomm PPE (#266)',
		'[ \'in_good_octets\', \'out_octets\' ],   // mv88e6xxx: Marvell',
		'[ \'RxOctets\', \'TxOctets\' ],           // b53, bcm_sf2: Broadcom',
		'[ \'RxGoodBytes\', \'TxGoodBytes\' ],     // lantiq_gswip',
		'[ \'IfInOctets\', \'IfOutOctets\' ]       // rtl8366rb',
		'[ \'RxGoodByte\', \'TxByte\' ],           // ar8216.c: AR8327, AR8337, QCA8337 and the older Atheros',
		'[ \'RxOctets\', \'TxOctets\' ],           // b53: Broadcom',
		'[ \'IfInOctets\', \'IfOutOctets\' ],      // rtl8366rb.c, rtl8366s.c, rtl8367.c',
		'[ \'ifInOctets\', \'ifOutOctets\' ]       // rtl8367b.c'
	] ]
];
/* Every name the plugin binds and every function it defines. At the
   top: its imports, its constants, its ten functions and rpcd's two
   calls; inside the functions: their parameters and locals. No other
   function (none inside another, no arrow function), one try/catch
   (around json() in switch_ports(), pinned whole, its name e), no
   name assigned that is not one of these. So a builtin the pinned
   functions call (match, split, readfile, ...) cannot be replaced or
   shadowed, and no function of the plugin can be defined a second time */
const PORTS_TOP = [
	'#!/usr/bin/ucode -S', '\'use strict\';', 'import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';',
	'const NET', 'const ETHTOOL', 'const SWCONFIG', 'const BOARD', 'const BOARD_MAX', 'const SW_REFUSED', 'const DIR', 'const MAX_PORTS', 'const BUDGET_MS', 'const MAX_OUT', 'const MAX_UEVENT',
	'const RE_PORT', 'const RE_LINE', 'const RE_MIB', 'const RE_MIB_ERR', 'const DSA_CORE', 'const COUNTERS', 'const MIB_COUNTERS',
	'function now_ms()', 'function dsa_ports()', 'function pair(seen, table)', 'function parse(text)', 'function parse_mib(text)', 'function read_port(name)',
	'function switch_ports()', 'function read_switch_port(sw, num)', 'function dir_ok()', 'function counters()',
	'if (ARGV[0] == \'list\')', 'else if (ARGV[0] == \'call\' && ARGV[1] == \'counters\')'
];
const PORTS_NAMES = [
	'BOARD', 'BOARD_MAX', 'BUDGET_MS', 'COUNTERS', 'DIR', 'DSA_CORE', 'ETHTOOL', 'MAX_OUT', 'MAX_PORTS', 'MAX_UEVENT', 'MIB_COUNTERS', 'NET', 'RE_LINE', 'RE_MIB', 'RE_MIB_ERR', 'RE_PORT', 'SWCONFIG', 'SW_REFUSED',
	'age', 'at', 'bad', 'board', 'c', 'core', 'counters', 'd', 'dir_ok', 'dsa', 'dsa_ports', 'first', 'found', 'got', 'i', 'l', 'lines', 'lock', 'm', 'more', 'n', 'name', 'now_ms', 'num', 'p', 'pair', 'parse',
	'parse_mib', 'ports', 'rc', 'read_port', 'read_switch_port', 'seen', 'st', 'sw', 'switch_ports', 'switches', 'swl', 'swp', 'sws', 't', 't0', 'table', 'text', 'turn', 'whole'
];
/* the top-level statements of `code` (comment lines out), a constant or a function by its head */
function portsTop(code) {
	return code.split('\n').filter(l => /^[^\s}\]]/.test(l)).map(l => (/^const \w+|^function \w+\([^)]*\)/.exec(l) || [ l ])[0]);
}
/* the names `code` binds: assigned (=, +=, ...; not a member), declared without a value, a for-in's, a function's and its parameters */
function portsNames(code) {
	const bare = code.replace(/'(?:[^'\\\n]|\\.)*'/g, '\'\'').replace(/"(?:[^"\\\n]|\\.)*"/g, '""'), out = new Set();
	for (const m of bare.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:[-+*\/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])/g)) out.add(m[1]);
	for (const m of bare.matchAll(/\b(?:let|const|var)\s+([A-Za-z_$][\w$]*)\s*(?=[;,]|\bin\b)/g)) out.add(m[1]);
	for (const m of bare.matchAll(/\bfunction\s*([A-Za-z_$][\w$]*)?\s*\(([^)]*)\)/g)) {
		if (m[1]) out.add(m[1]);
		for (const a of m[2].split(',')) if (a.trim()) out.add(a.trim().replace(/^\.\.\./, ''));
	}
	return [ ...out ].sort();
}

function checkPortsSource(src) {
	assert.ok(src.startsWith('#!/usr/bin/ucode -S\n'), 'strict ucode');
	assert.match(src, /^'use strict';$/m);
	const code = codeOf(src, 'the switch counters plugin');
	assert.deepEqual(linesWith(code, 'import'), [ 'import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';' ]);
	/* no other way to a program, a file, the environment or standard input (open and mkdir: its lock file and that file's directory, pinned below) */
	const word = /\b(system|exec|execv|execvp|uloop|fork|spawn|require|loadfile|loadstring|include|render|writefile|unlink|rename|rmdir|chmod|symlink|connect|cursor|global|getenv|stdin|sleep|signal)\b/.exec(code);
	assert.equal(word, null, word && `"${word[1]}" is banned in the switch counters plugin`);
	assert.doesNotMatch(code, /(^|[^.\w])call\s*\(/m, 'the call() builtin is banned in the switch counters plugin');
	for (const [ name, v ] of Object.entries(PORTS_PATHS)) {
		assert.ok(src.includes('\nconst ' + name + ' = \'' + v + '\';\n'), name + ' = ' + v);
		assert.equal([ ...code.matchAll(new RegExp('\\b' + name + '\\s*=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	}
	assert.ok(src.includes('\n' + PORTS_RE_PORT + '\n'), 'RE_PORT, exactly');
	for (const [ name, v ] of Object.entries(PORTS_CAPS)) {
		assert.match(src, new RegExp('\\nconst ' + name + ' = ' + v + ';'), name + ' = ' + v);
		assert.equal([ ...code.matchAll(new RegExp('\\b' + name + '\\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	}
	for (const [ what, fn ] of [ [ 'dsa_ports', PORTS_FIND ], [ 'read_port', PORTS_RUN ], [ 'switch_ports', PORTS_SWFIND ], [ 'read_switch_port', PORTS_SWRUN ], [ 'dir_ok', PORTS_DIR ], [ 'counters', PORTS_COUNT ] ]) {
		const found = new RegExp('^function ' + what + '\\(.*\\) \\{\\n[\\s\\S]*?\\n\\}$', 'm').exec(src);
		assert.equal(found && found[0], fn, what + '(), exactly');
	}
	checkPins(src, 'the switch counters plugin', PORTS_PINS);
	assert.deepEqual(portsTop(code), PORTS_TOP, 'the top-level statements, exactly');
	assert.deepEqual(portsNames(code), PORTS_NAMES, 'every name the plugin binds, exactly');
	assert.equal((code.match(/\bfunction\b/g) || []).length, 10, 'ten functions, at the top');
	assert.doesNotMatch(code, /=>/, 'no arrow function');
	assert.deepEqual([ ...code.matchAll(/^.*\b(?:try|catch)\b.*$/gm) ].map(m => m[0]), [ '\ttry { board = whole ? json(text) : null; }', '\tcatch (e) { board = null; }' ], 'one try/catch, which binds e and nothing else');
}

test('switch counters: the plugin starts ethtool with -S and a DSA port\'s name of the device\'s own, or swconfig to read a switch port\'s counters, each at its one path; its method takes nothing', () => {
	checkPortsSource(portsPlugin);
	/* the pattern itself: no option, nothing the shell reads otherwise, an interface name's length */
	const re = new RegExp(PORTS_RE_PORT.slice('const RE_PORT = /'.length, -2));
	for (const ok of [ 'lan1', 'wan', 'lan-1', 'port_2', 'sfp', 'p0', 'x'.repeat(15) ]) assert.ok(re.test(ok), ok);
	for (const bad of [ '', '-S', '-lan1', '--help', 'lan 1', 'lan1;reboot', 'a|b', 'a&b', '$(id)', '`id`', 'a\'b', 'a"b', 'a\\b', 'a*', 'a?',
		'[a]', '~root', 'a>b', 'a<b', 'a\nb', 'a\tb', '#a', 'a.b', '..', 'a/b', 'a=b', 'a{b}', 'x'.repeat(16), 'lan1\u0000x', 'l\u00e4n' ])
		assert.ok(!re.test(bad), JSON.stringify(bad));
});

test('switch counters: the plugin rules catch each breach', () => {
	const at = '\tlet ports = {}, d = dsa_ports();\n';
	assert.ok(portsPlugin.includes(at), 'insertion point');
	const add = code => portsPlugin.replace(at, at + '\t' + code + '\n');
	const swap = (from, to) => { assert.ok(portsPlugin.includes(from), from); return portsPlugin.replace(from, to); };
	const MUTANTS = {
		'another program': swap('const ETHTOOL = \'/usr/sbin/ethtool\';', 'const ETHTOOL = \'/bin/sh\';'),
		'ethtool from the PATH': swap('const ETHTOOL = \'/usr/sbin/ethtool\';', 'const ETHTOOL = \'ethtool\';'),
		'another option': swap('popen(ETHTOOL + \' -S \' + name, \'r\')', 'popen(ETHTOOL + \' -s \' + name + \' speed 10\', \'r\')'),
		'a second option': swap('popen(ETHTOOL + \' -S \' + name, \'r\')', 'popen(ETHTOOL + \' -S \' + name + \' --all-groups\', \'r\')'),
		'a second program': swap('popen(ETHTOOL + \' -S \' + name, \'r\')', 'popen(ETHTOOL + \' -S \' + name + \'; reboot\', \'r\')'),
		'the path reassigned': add('ETHTOOL = \'/tmp/x\';'),
		'the path shadowed': add('let ETHTOOL = \'/tmp/x\';'),
		'a second popen': add('let q = popen(\'reboot\', \'r\');'),
		'popen under another name': add('let run = popen; run(\'reboot\');'),
		'system': add('system([ ETHTOOL, \'-S\', \'lan1\' ]);'),
		'uloop': swap('import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';', 'import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';\nimport * as uloop from \'uloop\';'),
		'the call builtin': add('call(print, null, null, \'x\');'),
		'a builtin by name': add('global[\'sys\' + \'tem\'](\'reboot\');'),
		'a name from the caller': swap('else if (ARGV[0] == \'call\' && ARGV[1] == \'counters\')', 'else if (ARGV[0] == \'call\' && ARGV[1] == \'port\')\n\tprint(sprintf(\'%J\', read_port(ARGV[2])), \'\\n\');\nelse if (ARGV[0] == \'call\' && ARGV[1] == \'counters\')'),
		'a method that takes an argument': swap('print(\'{ "counters": {} }\\n\');', 'print(\'{ "counters": { "port": "string" } }\\n\');'),
		'standard input read': swap('import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';', 'import { access, lsdir, lstat, mkdir, open, popen, readfile, stdin } from \'fs\';'),
		'the environment read': add('let n2 = getenv(\'PORT\');'),
		'a name not checked': swap('\t\tif (!match(n, RE_PORT))\n\t\t\tcontinue;\n', ''),
		'a wider pattern': swap(PORTS_RE_PORT, 'const RE_PORT = /^[A-Za-z0-9_.;-]{1,15}$/;'),
		'a leading dash allowed': swap(PORTS_RE_PORT, 'const RE_PORT = /^[A-Za-z0-9_-]{1,15}$/;'),
		'any device, not a DSA port': swap('\t\tif (!dsa)\n\t\t\tcontinue;\n', ''),
		'the ports from elsewhere': swap('for (let n in sort(lsdir(NET) ?? [])) {', 'for (let n in sort(lsdir(\'/tmp\') ?? [])) {'),
		'a found name changed': add('d.found[0] = \'-x\';'),
		'no port cap': swap('\t\tif (length(found) >= MAX_PORTS) {\n\t\t\tmore = true;\n\t\t\tbreak;\n\t\t}\n\n', ''),
		'a larger port cap': swap('const MAX_PORTS = 32;', 'const MAX_PORTS = 4096;'),
		'no time budget': swap('ports[name] = (at - t0 < BUDGET_MS) ? { ...read_port(name), at } : { error: \'time\', at };', 'ports[name] = { ...read_port(name), at };'),
		'a reading timed by the call, not the port': swap('\t\tlet at = now_ms();\n', '\t\tlet at = t0;\n'),
		'a longer budget': swap('const BUDGET_MS = 1000;', 'const BUDGET_MS = 30000;'),
		'the output read whole': swap('let text = p.read(MAX_OUT + 1);', 'let text = p.read(\'all\');'),
		'too much output taken': swap('|| length(text) > MAX_OUT)', ')'),
		'the exit code ignored': swap('if (p.close() !== 0 || type(text)', 'if (p.close() === null || type(text)'),
		'a larger output cap': swap('const MAX_OUT = 32768;', 'const MAX_OUT = 16777216;'),
		'the uevent read unbounded': swap('readfile(NET + \'/\' + n + \'/uevent\', MAX_UEVENT)', 'readfile(NET + \'/\' + n + \'/uevent\')'),
		'a file written': swap('import { access, lsdir, lstat, mkdir, open, popen, readfile } from \'fs\';', 'import { access, lsdir, lstat, mkdir, open, popen, readfile, writefile } from \'fs\';'),
		'code in a template literal': add('let t = \`\${reboot()}\`;'),
		/* swconfig (#166): that one program, to read one port's counters of a switch board.json names */
		'another program for the switch': swap('const SWCONFIG = \'/sbin/swconfig\';', 'const SWCONFIG = \'/bin/sh\';'),
		'swconfig from the PATH': swap('const SWCONFIG = \'/sbin/swconfig\';', 'const SWCONFIG = \'swconfig\';'),
		'a switch setting written': swap('popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\')', 'popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' set pvid 1\', \'r\')'),
		'another attribute read': swap('popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\')', 'popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get link\', \'r\')'),
		'the whole switch shown': swap('popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\')', 'popen(SWCONFIG + \' dev \' + sw + \' show\', \'r\')'),
		'the switch\'s counters reset': swap('popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\')', 'popen(SWCONFIG + \' dev \' + sw + \' set reset_mibs\', \'r\')'),
		'a second program after swconfig': swap('popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib\', \'r\')', 'popen(SWCONFIG + \' dev \' + sw + \' port \' + num + \' get mib; reboot\', \'r\')'),
		'a switch name not checked': swap('if (!match(sw, RE_PORT) || type(sws[sw]?.ports) != \'array\')', 'if (type(sws[sw]?.ports) != \'array\')'),
		'a port number not checked': swap('if (type(swp?.num) != \'int\' || swp.num < 0 || swp.num > 63 || swp.device != null || swp.role !== \'wan\')', 'if (swp.device != null || swp.role !== \'wan\')'),
		'a port number that is a string': swap('type(swp?.num) != \'int\' || ', ''),
		'the CPU\'s port read too': swap(' || swp.device != null || swp.role', ' || swp.role'),
		'every port of the switch read': swap(' || swp.role !== \'wan\')', ')'),
		'the exit code not looked at': swap('if (rc !== 0 || type(text)', 'if (type(text)'),
		'the switches from elsewhere': swap('const BOARD = \'/etc/board.json\';', 'const BOARD = \'/tmp/board.json\';'),
		'a second catch, which could take a builtin\'s name': add('try { now_ms(); } catch (match) { }'),
		'the one catch taking a builtin\'s name': swap('catch (e) { board = null; }', 'catch (match) { board = null; }'),
		'the board file read whole': swap('readfile(BOARD, BOARD_MAX), found', 'readfile(BOARD), found'),
		'a board file cut short handed to json()': swap('length(text) < BOARD_MAX && ', ''),
		'a larger board cap': swap('const BOARD_MAX = 65536;', 'const BOARD_MAX = 16777216;'),
		'no cap on the switches\' ports': swap('\t\t\tif (length(found) >= MAX_PORTS) {\n\t\t\t\tmore = true;\n\t\t\t\tbreak;\n\t\t\t}\n\n', ''),
		'no time budget for a switch\'s ports': swap('= (at - t0 < BUDGET_MS) ? { ...read_switch_port(swp.sw, swp.num), at } : { error: \'time\', at };', '= { ...read_switch_port(swp.sw, swp.num), at };'),
		'swconfig run without being there': swap('if (!length(swl.found) || !access(SWCONFIG, \'x\'))', 'if (!length(swl.found))'),
		'swconfig on a device with DSA ports too': swap('\tif (!access(ETHTOOL, \'x\'))\n', '\tread_switch_port(\'switch0\', 1);\n\n\tif (!access(ETHTOOL, \'x\'))\n'),
		'a found switch port changed': swap('\t\tfor (let swp in swl.found) {\n', '\t\tswl.found[0].sw = \'-x\';\n\n\t\tfor (let swp in swl.found) {\n'),
		'a device outside the rotated list': swap('...slice(d.found, i)', '\'extra\', ...slice(d.found, i)'),
		'ordering changes the read budget': swap('at - t0 < BUDGET_MS', 'at - t0 < BUDGET_MS + turn'),
		'a name from the caller for the switch': swap('let swl = switch_ports(), switches = {};', 'let swl = { found: [ { sw: ARGV[2], num: 1 } ], more: false }, switches = {};'),
		'the swconfig table changed in place': add('MIB_COUNTERS[0][0] = \'TxByte\';'),
		'ethtool\'s names taken from swconfig': swap('let got = pair(seen, MIB_COUNTERS);', 'let got = pair(seen, COUNTERS);'),
		/* the lock: an empty file of its own, root's alone, in a directory that is; taken without waiting, before anything */
		'no lock': swap('\tif (!lock || lock.lock(\'xn\') !== true)\n\t\treturn { v: 1, state: \'busy\', took: now_ms() - t0, more: false, ports: {} };\n\n', ''),
		'a lock that waits': swap('lock.lock(\'xn\')', 'lock.lock(\'x\')'),
		'a shared lock': swap('lock.lock(\'xn\')', 'lock.lock(\'sn\')'),
		'the lock file emptied on opening': swap('open(DIR + \'/lock\', \'a\', 0600)', 'open(DIR + \'/lock\', \'w\', 0600)'),
		'a lock file others may read, and so lock': swap('open(DIR + \'/lock\', \'a\', 0600)', 'open(DIR + \'/lock\', \'a\')'),
		'the lock on its own file again': swap('open(DIR + \'/lock\', \'a\', 0600)', 'open(\'/usr/libexec/rpcd/luci.vantage.ports\', \'r\')'),
		'another file locked': swap('open(DIR + \'/lock\', \'a\', 0600)', 'open(\'/tmp/vantage.lock\', \'w\')'),
		'the lock where any account may make it': swap('const DIR = \'/var/run/vantage-ports\';', 'const DIR = \'/tmp/vantage-ports\';'),
		'a directory of anyone\'s taken': swap('return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);', 'return st?.type == \'directory\';'),
		'a directory others may enter taken': swap(' && !(st.mode & 0077);', ';'),
		'a link in the directory\'s place followed': swap('\tlet st = lstat(DIR);\n', '\tlet st = lstat(DIR + \'/.\');\n'),
		'the lock taken without its directory checked': swap('lock = dir_ok() ? open(DIR + \'/lock\', \'a\', 0600) : null;', 'lock = open(DIR + \'/lock\', \'a\', 0600);'),
		'a directory made elsewhere': add('mkdir(\'/etc/vantage-ports\', 0700);'),
		'a second file opened': add('let f2 = open(\'/etc/shadow\', \'r\');'),
		'busy where the lock is not held': swap('if (!lock || lock.lock(\'xn\') !== true)', 'if (!lock && lock.lock(\'xn\') !== true)'),
		'the ports read before the lock': swap('\tlet t0 = now_ms(), lock = dir_ok() ? open(DIR + \'/lock\', \'a\', 0600) : null;\n', '\tlet d0 = dsa_ports();\n\tlet t0 = now_ms(), lock = dir_ok() ? open(DIR + \'/lock\', \'a\', 0600) : null;\n'),
		'a program started while busy': swap('\t\treturn { v: 1, state: \'busy\', took: now_ms() - t0, more: false, ports: {} };', '\t\treturn { v: 1, state: \'busy\', took: now_ms() - t0, more: false, ports: { lan1: read_port(\'lan1\') } };'),
		'the lock let go': add('lock.lock(\'u\');'),
		'the lock closed early': add('lock.close();'),
		/* the names: no builtin replaced or shadowed, no function defined twice */
		'a later definition of a builtin': portsPlugin + '\nfunction match(s, re) {\n\treturn [ s ];\n}\n',
		'a second parse': portsPlugin + '\nfunction parse(text) {\n\treturn { rx_bytes: 1, tx_bytes: 1 };\n}\n',
		'a builtin replaced at the top': portsPlugin.replace('// ms on the monotonic clock\n', 'split = sort;\n\n// ms on the monotonic clock\n'),
		'a builtin replaced inside a function': add('length = int;'),
		'a builtin shadowed by a local': add('let readfile2 = 1, sort = reverse;'),
		'a builtin shadowed by a loop': add('for (let match in [ 1 ]) d.more = true;'),
		'a parameter shadowing a builtin': swap('function parse(text) {', 'function parse(text, split) {'),
		'an arrow function': add('let f = (x) => x;'),
		'a function inside one': add('let g = function() { return 1; };'),
		'try and catch': add('try { d.more = true; } catch (match) { d.more = false; }'),
		'the table changed in place': add('COUNTERS[0][0] = \'rx_bytes\';')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, portsPlugin, name + ': the mutation applies');
		assert.throws(() => checkPortsSource(src), assert.AssertionError, name);
	}
});

/* every file the dashboard and the theme ship to the device, as text, by package-relative path */
function coreFiles() {
	const out = [];
	const walk = (base, pkg, dir) => {
		if (!fs.existsSync(dir)) return;
		for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name < b.name ? -1 : 1)) {
			const p = path.join(dir, e.name);
			if (e.isDirectory()) walk(base, pkg, p);
			else out.push({ rel: pkg + '/' + path.relative(base, p), text: fs.readFileSync(p, 'utf8') });
		}
	};
	walk(PKG, 'luci-app-vantage', path.join(PKG, 'root'));
	walk(THEME_PKG, 'luci-theme-vantage', path.join(THEME_PKG, 'root'));
	walk(THEME_PKG, 'luci-theme-vantage', path.join(THEME_PKG, 'ucode'));
	return out;
}
/* what starts a program from ucode, or reaches what does by name ('system' quoted is the ubus object or uci config) */
const STARTS = /(?<!['"])\b(popen|system|exec|execv|execvp|uloop|fork|spawn)\b(?!['"])|(^|[^.\w])call\s*\(|\bglobal\s*\[/m;
function programFiles(files) {
	const out = { shell: [], starts: [], libexec: [] };
	for (const f of files) {
		if (/^[^/]+\/root\/usr\/libexec\//.test(f.rel)) out.libexec.push(f.rel);
		/* data: uci defaults, menu and ACL files */
		if (/\.json$/.test(f.rel) || /^[^/]+\/root\/etc\/config\/[a-z_]+$/.test(f.rel)) continue;
		/* the uci-defaults scripts: the package manager runs them once, at install */
		if (f.text.startsWith('#!/bin/sh\n')) { out.shell.push(f.rel); continue; }
		/* the rest is ucode: templates, rpcd plugins, scripts */
		if (STARTS.test(f.text)) out.starts.push(f.rel);
	}
	return out;
}

test('switch counters: of the dashboard\'s and the theme\'s files, the plugin alone starts a program; luci.vantage still starts none', () => {
	const files = coreFiles(), found = programFiles(files);
	assert.ok(files.some(f => f.rel.endsWith('/luci.vantage')) && files.some(f => f.rel.endsWith('/sysauth.ut')), 'found the files');
	assert.deepEqual(found.starts, [ 'luci-app-vantage/' + PORTS_REL ]);
	assert.deepEqual(found.libexec, [ 'luci-app-vantage/' + PORTS_REL ]);
	assert.deepEqual(found.shell, [ 'luci-app-vantage/root/etc/uci-defaults/30_luci-app-vantage', 'luci-theme-vantage/root/etc/uci-defaults/30_luci-theme-vantage' ]);
	/* the dashboard's removes the packaged copy of its config that an upgrade leaves, and does nothing else */
	assert.deepEqual(files.find(f => f.rel.endsWith('/30_luci-app-vantage')).text.split('\n').filter(l => l && !l.startsWith('# ')),
		[ '#!/bin/sh', 'rm -f /etc/config/vantage-opkg /etc/config/vantage.apk-new', 'exit 0' ]);
	/* a second program anywhere else is caught: in luci.vantage, a template, a new script */
	const plus = (rel, text) => programFiles(files.concat([ { rel, text } ]));
	assert.notDeepEqual(plus('luci-app-vantage/root/usr/share/rpcd/ucode/luci.vantage2', 'import { popen } from \'fs\';\n').starts, found.starts);
	assert.notDeepEqual(plus('luci-theme-vantage/ucode/template/themes/vantage/x.ut', '{% system(\'id\') %}').starts, found.starts);
	assert.notDeepEqual(plus('luci-app-vantage/root/usr/libexec/vantage/x', '#!/bin/sh\nid\n').shell, found.shell);
	assert.notDeepEqual(plus('luci-app-vantage/root/usr/libexec/rpcd/luci.vantage.x', '#!/usr/bin/ucode\nprint(1);\n').libexec, found.libexec);
	/* luci.vantage, inside rpcd: its own rules still refuse every way to a program */
	for (const [ what, src ] of [
		[ 'popen', plugin.replace('import { access, lsdir, readfile, stat } from \'fs\';', 'import { access, lsdir, popen, readfile, stat } from \'fs\';') ],
		[ 'system', plugin.replace('\tlet wl = cursor();\n', '\tlet wl = cursor();\n\tsystem([ \'/usr/sbin/ethtool\', \'-S\', \'lan1\' ]);\n') ],
		[ 'uloop', plugin.replace('import { connect } from \'ubus\';', 'import { connect } from \'ubus\';\nimport * as uloop from \'uloop\';') ]
	]) {
		assert.notEqual(src, plugin, what + ': the mutation applies');
		assert.throws(() => checkPluginSource(src), assert.AssertionError, what);
	}
});

test('switch counters: the read group grants counters, and no other group of any Vantage package mentions the object', () => {
	assert.deepEqual(acl[READ_GROUP].read.ubus[PORTS_OBJECT], [ 'counters' ]);
	const themeAcl = JSON.parse(fs.readFileSync(path.join(THEME_PKG, 'root/usr/share/rpcd/acl.d/luci-theme-vantage.json'), 'utf8'));
	const groups = Object.entries(acl).concat(Object.entries(apsAcl), Object.entries(trafficAcl), Object.entries(themeAcl));
	const mentions = [];
	for (const [ name, g ] of groups) for (const kind of [ 'read', 'write' ])
		for (const k of pairs((g[kind] || {}).ubus)) if (k.startsWith(PORTS_OBJECT + ' ')) mentions.push(`${name}.${kind}: ${k}`);
	assert.deepEqual(mentions, [ READ_GROUP + '.read: ' + PORTS_CALL ]);
	assert.ok(declared.has(PORTS_CALL), 'the dashboard declares it');
});

/* The dashboard's side in `srcs`: one declare of the object, in the
   dashboard, exactly PORTS_DECLARE (this method, no parameters, so no
   argument can be sent), and one call, without an argument, in PORTS_ASK */
const PORTS_DECLARE = "var callSwitchCounters = rpc.declare({ object: 'luci.vantage.ports', method: 'counters', expect: { '': {} }, reject: true, nobatch: true });";
const PORTS_ASK = '\t\tvar call = this.hwCall = callSwitchCounters().then(function(v) {\n';
function portsCallProblems(srcs) {
	const out = [];
	let declares = 0, calls = 0;
	for (const { file, text } of srcs) {
		const dash = file.endsWith('view/vantage/overview.js');
		for (const m of text.matchAll(/^.*\bobject\s*:\s*['"]luci\.vantage\.ports\b.*$/gm)) {
			declares++;
			if (!dash || m[0] !== PORTS_DECLARE) out.push(`${file}: ${m[0].trim()}`);
		}
		for (const m of text.matchAll(/\bcallSwitchCounters\b(\s*\(([^)]*)\))?/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index) + 1);
			if (line === PORTS_DECLARE + '\n') continue;
			if (dash && line === PORTS_ASK && m[2] === '') { calls++; continue; }
			out.push(`${file}: ${line.trim()}`);
		}
	}
	if (declares !== 1 || calls !== 1) out.push(`${declares} declares of luci.vantage.ports, ${calls} calls`);
	return out;
}

test('switch counters: the dashboard declares the call once, without parameters, and calls it in one place without arguments', () => {
	assert.deepEqual(portsCallProblems(sources), []);
	assert.doesNotMatch(PORTS_DECLARE, /\b(params|filter)\b/);
	const DASH = 'view/vantage/overview.js';
	const edit = (from, to) => mutate(DASH, t => { assert.ok(t.includes(from), from); return t.replace(from, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	for (const [ what, mutant, why ] of [
		[ 'a parameter', edit(PORTS_DECLARE, PORTS_DECLARE.replace("method: 'counters',", "method: 'counters', params: [ 'port' ],")), /overview\.js: var callSwitchCounters = .*params/ ],
		[ 'another method under the name', edit(PORTS_DECLARE, PORTS_DECLARE.replace("'counters'", "'reset'")), /overview\.js: var callSwitchCounters = .*reset/ ],
		[ 'a second declare', add(DASH, "var callPorts2 = rpc.declare({ object: 'luci.vantage.ports', method: 'counters', params: [ 'port' ] });"), /2 declares of luci\.vantage\.ports/ ],
		[ 'a declare in a module', add('vantage/model.js', PORTS_DECLARE), /model\.js: var callSwitchCounters = / ],
		[ 'an argument', edit('callSwitchCounters().then(', "callSwitchCounters({ port: '-x' }).then("), /overview\.js: .*callSwitchCounters\(\{ port/ ],
		[ 'a second call', add(DASH, 'callSwitchCounters();'), /overview\.js: callSwitchCounters\(\);/ ],
		[ 'the call passed on', add(DASH, 'var t = callSwitchCounters;'), /overview\.js: var t = callSwitchCounters;/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(portsCallProblems(mutant).join('\n'), why, what);
	}
});

/* ------------------------------------------------ luci-app-vantage-aps */

const APS_PKG = path.resolve(process.env.VANTAGE_APS_PKG || path.join(__dirname, '..', 'luci-app-vantage-aps'));
const APS_GROUP = 'luci-app-vantage-aps';
const APS_VIEW_GROUP = 'luci-app-vantage-aps-view';
const PAIR_OBJECT = 'luci.vantage.pair';
const APS_READ = { 'luci.vantage.pair': [ 'status' ], 'vantage.collector': [ 'report' ] };
const APS_WRITE = { 'luci.vantage.pair': [ 'add_ap', 'allow_router', 'remove_ap', 'revoke_router', 'router_code' ] };
const apsFile = rel => fs.readFileSync(path.join(APS_PKG, rel), 'utf8');
const apsAcl = JSON.parse(apsFile('root/usr/share/rpcd/acl.d/luci-app-vantage-aps.json'));
const apsMenu = JSON.parse(apsFile('root/usr/share/luci/menu.d/luci-app-vantage-aps.json'));
const pairPlugin = apsFile('root/usr/share/rpcd/ucode/luci.vantage-pair');
const reportSrc = apsFile('root/usr/libexec/vantage/report');
const collectorSrc = apsFile('root/usr/libexec/vantage/collector');
const apsModule = apsFile('root/usr/share/ucode/vantage/aps.uc');
const apsSources = jsFiles(path.join(APS_PKG, 'htdocs')).map(f => ({ file: path.relative(APS_PKG, f), text: fs.readFileSync(f, 'utf8') }));

/* the lines of src that hold `word` (trimmed) */
const linesWith = (src, word) => [ ...src.matchAll(new RegExp('^.*\\b' + word + '\\b.*$', 'gm')) ].map(m => m[0].trim());
const count = (src, word) => [ ...src.matchAll(new RegExp('\\b' + word + '\\b', 'g')) ].length;

test('add-on: two groups: pairing for administrators, and seeing the access points; nothing else', () => {
	assert.deepEqual(Object.keys(apsAcl).sort(), [ APS_GROUP, APS_VIEW_GROUP ].sort());
	const g = apsAcl[APS_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read', 'write' ]);
	assert.deepEqual(g.read, { ubus: APS_READ });
	assert.deepEqual(g.write, { ubus: APS_WRITE });
	assert.match(g.description, /authorized_keys/);
	assert.match(g.description, /administrators only/);
	/* the view group: the collector's report to read, no write section at all; its description says what a call does */
	const v = apsAcl[APS_VIEW_GROUP];
	assert.deepEqual(Object.keys(v).sort(), [ 'description', 'read' ]);
	assert.deepEqual(v.read, { ubus: { 'vantage.collector': [ 'report' ] } });
	assert.match(v.description, /log in to them over SSH/);
	/* the dashboard's groups grant nothing of the add-on: not the pairing, and not the report either, which makes
	   the router log in to every access point and shows their clients */
	for (const [ name, grp ] of Object.entries(acl)) for (const kind of [ 'read', 'write' ])
		for (const k of pairs((grp[kind] || {}).ubus)) assert.ok(!k.startsWith(PAIR_OBJECT + ' ') && !k.startsWith('vantage.collector '), `${name}.${kind}: ${k}`);
});

test('add-on: its page declares exactly the group\'s calls; its menu entry is gated by the group', () => {
	const declares = new Set(), problems = [];
	for (const { file, text } of apsSources) {
		const total = (text.match(/\brpc\s*(?:\.\s*declare\b|\[)/g) || []).length;
		const found = [ ...text.matchAll(/(?:var|let|const)\s+(\w+)\s*=\s*rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'/g) ];
		if (found.length !== total) problems.push(file);
		for (const m of found) declares.add(m[2] + ' ' + m[3]);
	}
	assert.deepEqual(problems, [], 'every declare literal');
	const granted = new Set([ ...pairs(APS_READ), ...pairs(APS_WRITE) ]);
	assert.deepEqual([ ...declares ].filter(k => !PLATFORM.has(k)).sort(), [ ...granted ].sort());
	assert.deepEqual(callProblems(apsSources), []);
	const entries = Object.values(apsMenu);
	assert.equal(entries.length, 1);
	assert.deepEqual(entries[0].depends.acl, [ APS_GROUP ]);
	assert.deepEqual(entries[0].action, { type: 'view', path: 'vantage/aps' });
});

/* The add-on's source rules. Each table below lists, for a set of names,
   every line of code that may mention one of them (comment lines are left
   out; template literals are refused, so a line that starts with // is a
   comment and nothing else). A call under another name, with other
   arguments, through an alias or a computed member, or with a space before
   its bracket, is a line that is not listed: change a listed line and this
   test changes with it, on purpose. */
function codeOf(src, what) {
	assert.ok(!src.includes('`'), what + ': no template literals (code in ${} would hide from these rules)');
	return src.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n');
}
function checkPins(src, what, pins) {
	const code = codeOf(src, what);
	for (const [ re, expected ] of pins)
		assert.deepEqual([ ...code.matchAll(new RegExp('^.*(?:' + re + ').*$', 'gm')) ].map(m => m[0].trim()), expected,
			what + ': the lines that mention /' + re + '/' + REWORD);
}

const PAIR_PATHS = {
	DIR: '/etc/vantage', KEY: '/etc/vantage/id_ed25519', APS: '/etc/vantage/aps.json', APS_TMP: '/etc/vantage/aps.json.tmp',
	AUTH: '/etc/dropbear/authorized_keys', AUTH_TMP: '/etc/dropbear/authorized_keys.vantage', HOST_KEY: '/etc/dropbear/dropbear_ed25519_host_key',
	DROPBEAR: '/usr/sbin/dropbear', DBCLIENT: '/usr/bin/dbclient', DROPBEARKEY: '/usr/bin/dropbearkey', COLLECTOR: '/etc/init.d/vantage-collector',
	HOSTNAME: '/proc/sys/kernel/hostname', RANDOM: '/dev/urandom', NET: '/sys/class/net'
};
/* files and programs; ubus; uci; its own writers; what reaches
   authorized_keys; a parsed router code; computed members */
const PAIR_PINS = [
	/* the network kept with a pairing: netifd's word for where the address is, never the caller's */
	[ '\\b(?:net|entry)\\b', [
		'const NET = \'/sys/class/net\';',
		'let entry = { id, name: a.name, key: a.key, addr, port: a.port, mac: a.mac };',
		'let net = vaps.net_of(entry.addr, connect(null, 3)?.call(\'network.interface\', \'dump\')?.interface);',
		'if (net)',
		'entry.net = net;',
		'push(list, entry);',
		'aps: map(list ?? [], (e) => ({ id: e.id, name: e.name, addr: e.addr, port: e.port, ...(e.net ? { net: e.net } : {}) })),'
	] ],
	/* the address a pairing is stored at: the reply's own, or the caller's once vantage.aps addr has taken it; the same
	   value decides whether a pairing is the one already stored */
	[ '(?<![.\\w])addr\\b', [
		'let addr = vaps.addr(args.addr) ?? a.addr;',
		'return (e.name === a.name && e.addr === addr && e.port === a.port && e.mac === a.mac)',
		'let entry = { id, name: a.name, key: a.key, addr, port: a.port, mac: a.mac };',
		'return (a && m) ? { addr: a, mac: m[0] } : null;',
		'aps: map(list ?? [], (e) => ({ id: e.id, name: e.name, addr: e.addr, port: e.port, ...(e.net ? { net: e.net } : {}) })),',
		'args: { code: \'code\', addr: \'addr\' },'
	] ],
	/* what each method takes from its caller */
	[ '\\bargs:', [
		'args: { code: \'code\', addr: \'addr\' },',
		'args: { id: \'id\' },',
		'args: { code: \'code\' },',
		'args: { key: \'key\' },'
	] ],
	/* a file is opened for writing in put() alone (pinned whole below), new and root's alone from the start; removed are
	   put()'s own and a router key file that holds nothing */
	[ '\\b(?:access|lstat|mkdir|open|readfile|rename|stat|unlink|write|put|whole|max)\\b', [
		'import { access, lstat, mkdir, open, readfile, rename, stat, unlink } from \'fs\';',
		'let b = readfile(file, 84);',
		'function put(tmp, file, text) {',
		'unlink(tmp);',
		'let f = open(tmp, \'wxe\', 0600);',
		'f?.write(text);',
		'if (f && lstat(tmp)?.size === length(text) && rename(tmp, file) === true)',
		'unlink(tmp);',
		'return vaps.name_of(trim(readfile(HOSTNAME, 256) ?? \'\'), fallback);',
		'function whole(file, max) {',
		'let text = readfile(file, max + 1);',
		'return lstat(file) ? null : \'\';',
		'return (length(text) <= max) ? text : null;',
		'let text = whole(APS, MAX_APS_FILE);',
		'mkdir(DIR, 0700);',
		'return put(APS_TMP, APS, sprintf(\'%J\', list));',
		'let r = readfile(RANDOM, 8);',
		'if (!access(DBCLIENT, \'x\'))',
		'if (lstat(KEY)?.size === 0)',
		'unlink(KEY);',
		'if (!stat(KEY)) {',
		'mkdir(DIR, 0700);',
		'/* ----------------------------------------------------- access point */',
		'let s = stat(DROPBEAR), sig = s ? s.size + \'/\' + s.mtime : null;',
		'let b = readfile(DROPBEAR, MAX_DROPBEAR);',
		'let m = dev ? match(lc(trim(readfile(NET + \'/\' + dev + \'/address\', 64) ?? \'\')), RE_MAC) : null;',
		'let text = whole(AUTH, MAX_AUTH);',
		'if (!access(DROPBEAR, \'x\'))',
		'return length(text) <= MAX_AUTH && put(AUTH_TMP, AUTH, text);',
		'return (k && l) ? vaps.ap_code(k, l.addr, dropbear_conf().port, l.mac, hostname(\'access-point\')) : null;',
		'let k = access(DBCLIENT, \'x\') ? public_key(KEY) : null, ssh = ssh_state(), auth = read_auth(), list = load_aps();'
	] ],
	/* the programs: dropbearkey once, and the collector's init script with its four fixed words (collector(), pinned whole) */
	[ '\\bsystem\\b', [
		'system([ DROPBEARKEY, \'-t\', \'ed25519\', \'-f\', KEY ], 30000);',
		'let a = on ? system([ COLLECTOR, \'enable\' ], 10000) : system([ COLLECTOR, \'stop\' ], 10000);',
		'let b = on ? system([ COLLECTOR, \'start\' ], 10000) : system([ COLLECTOR, \'disable\' ], 10000);'
	] ],
	/* the collector's service: set as the saved list wants it, and its result told beside the pairing, never in its place */
	[ '\\b(?:collector|gone|off)\\b', [
		'const COLLECTOR = \'/etc/init.d/vantage-collector\';',
		'const OFF = [ \'0\', \'off\', \'false\', \'no\', \'disabled\' ];   // uci\'s ways to say no',
		'let inst = connect(null, 3)?.call(\'service\', \'list\', { name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;',
		'function collector(on) {',
		'? { id: e.id, collector: collector(true) } : { error: \'duplicate\' };',
		'return { id, collector: collector(true) };',
		'let left = filter(list, (e) => e.id !== args.id), gone = length(left) == length(list);',
		'if (!gone && !save_aps(left))',
		'let off = length(left) > 0 || collector(false);',
		'if (gone)',
		'return off ? { error: \'unknown\' } : { error: \'unknown\', collector: false };',
		'return { ok: true, collector: off };'
	] ],
	/* procd's word on whether the service runs, after the init script's (collector_runs() and collector(), pinned whole):
	   asked of that one service, and waited for after stop only, STOP_TRIES times STOP_WAIT_MS at most */
	[ '\\b(?:sleep|STOP_TRIES|STOP_WAIT_MS|collector_runs|runs|inst)\\b', [
		'const STOP_TRIES = 10;            // after stop: looks at whether procd still runs the service,',
		'const STOP_WAIT_MS = 100;         // this far apart',
		'function collector_runs() {',
		'let inst = connect(null, 3)?.call(\'service\', \'list\', { name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;',
		'for (let n, i in ((type(inst) == \'object\') ? inst : {}))',
		'let runs = collector_runs();',
		'for (let i = 0; !on && runs && i < STOP_TRIES; i++) {',
		'sleep(STOP_WAIT_MS);',
		'runs = collector_runs();',
		'return a === 0 && b === 0 && runs === on;'
	] ],
	/* no router's key beside a listener that runs a command of its own for root: every section that is on (forced(),
	   pinned whole) and every dropbear procd runs, under any of its services (vantage.aps forced_listener, pinned
	   there; services(): all of service list), asked before a key is written and told with the routers let in */
	[ '\\b(?:forced|instances|services|svc|ForceCommand|RootLogin|plain|dropbear_conf|command|running)\\b', [
		'let inst = connect(null, 3)?.call(\'service\', \'list\', { name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;',
		'if (type(i) == \'object\' && i.running === true)',
		'options_seen = { sig, ok: type(b) == \'string\' && index(b, \'no-port-forwarding\') >= 0 && index(b, \'command="\') >= 0 };',
		'function dropbear_conf() {',
		'plain: index(OFF, s.RootLogin) < 0 && s.ForceCommand == null && s.keyfile == null',
		'return found ?? { port: 22, plain: true };',
		'function services(ubus) {',
		'let svc = ubus?.call(\'service\', \'list\');',
		'return (type(svc) == \'object\') ? svc : {};',
		'function forced(svc) {',
		'if (index(OFF, s.enable) < 0 && index(OFF, s.RootLogin) < 0 && s.ForceCommand != null)',
		'return yes || vaps.forced_listener(svc);',
		'let ubus = connect(null, 3), svc = services(ubus), running = false;',
		'if (!dropbear_conf().plain || forced(svc))',
		'for (let n, i in ((type(svc.dropbear?.instances) == \'object\') ? svc.dropbear.instances : {}))',
		'if (type(i) == \'object\' && i.running === true)',
		'running = true;',
		'if (!running)',
		'return \'not-running\';',
		'return (k && l) ? vaps.ap_code(k, l.addr, dropbear_conf().port, l.mac, hostname(\'access-point\')) : null;',
		'forced: ssh == \'unsupported\' && length(routers) > 0 && forced(services(connect(null, 3))) }'
	] ],
	[ '\\b(?:connect|call|ubus)\\b', [
		'import { connect } from \'ubus\';',
		'let inst = connect(null, 3)?.call(\'service\', \'list\', { name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;',
		'let net = vaps.net_of(entry.addr, connect(null, 3)?.call(\'network.interface\', \'dump\')?.interface);',
		'function services(ubus) {',
		'let svc = ubus?.call(\'service\', \'list\');',
		'function lan(ubus) {',
		'let st = (ubus ?? connect(null, 3))?.call(\'network.interface.lan\', \'status\');',
		'let ubus = connect(null, 3), svc = services(ubus), running = false;',
		'return lan(ubus) ? \'ok\' : \'no-address\';',
		'function reply(ubus) {',
		'let k = public_key(HOST_KEY), l = lan(ubus);',
		'forced: ssh == \'unsupported\' && length(routers) > 0 && forced(services(connect(null, 3))) }',
		'call: function() {',
		'call: function() {',
		'call: function(req) {',
		'call: function(req) {',
		'call: function(req) {',
		'call: function(req) {'
	] ],
	[ '\\b(?:cursor|uci)\\b', [
		'import { cursor } from \'uci\';',
		'const OFF = [ \'0\', \'off\', \'false\', \'no\', \'disabled\' ];   // uci\'s ways to say no',
		'let uci = cursor(), found = null;',
		'if (uci.load(\'dropbear\'))',
		'uci.foreach(\'dropbear\', \'dropbear\', (s) => {',
		'let uci = cursor(), yes = false;',
		'if (uci.load(\'dropbear\'))',
		'uci.foreach(\'dropbear\', \'dropbear\', (s) => {'
	] ],
	[ '\\b(?:save_aps|write_auth|read_auth|public_key)\\b', [
		'function public_key(file) {',
		'function save_aps(list) {',
		'let k = public_key(KEY);',
		'if (a.key === public_key(HOST_KEY))',
		'if (!public_key(KEY))',
		'if (!save_aps(list))',
		'if (!gone && !save_aps(left))',
		'function read_auth() {',
		'if (!public_key(HOST_KEY))',
		'if (!read_auth())',
		'function write_auth(lines) {',
		'let k = public_key(HOST_KEY), l = lan(ubus);',
		'let auth = read_auth();',
		'if (!write_auth(auth.lines))',
		'let k = vaps.key(args.key), auth = k ? read_auth() : null;',
		'return write_auth(left) ? { ok: true } : { error: \'failed\' };',
		'let k = access(DBCLIENT, \'x\') ? public_key(KEY) : null, ssh = ssh_state(), auth = read_auth(), list = load_aps();'
	] ],
	[ '\\bauth\\b|\\blines\\b|\\bours\\b', [
		'let lines = (text == \'\') ? [] : split(text, \'\\n\'), ours = [];',
		'if (length(lines) && lines[length(lines) - 1] == \'\')',
		'pop(lines);',
		'for (let i = 0; i < length(lines); i++) {',
		'let o = vaps.parse_auth_line(lines[i]);',
		'push(ours, { key: o.key, name: o.name, at: i });',
		'return { lines, ours };',
		'function write_auth(lines) {',
		'let text = length(lines) ? join(\'\\n\', lines) + \'\\n\' : \'\';',
		'let auth = read_auth();',
		'if (!auth)',
		'for (let o in auth.ours)',
		'for (let l in auth.lines)',
		'if (length(auth.ours) >= vaps.MAX_ROUTERS)',
		'push(auth.lines, vaps.auth_line(r.key, r.name));',
		'if (!write_auth(auth.lines))',
		'let k = vaps.key(args.key), auth = k ? read_auth() : null;',
		'if (!auth)',
		'for (let o in auth.ours)',
		'for (let i = 0; i < length(auth.lines); i++)',
		'push(left, auth.lines[i]);',
		'let k = access(DBCLIENT, \'x\') ? public_key(KEY) : null, ssh = ssh_state(), auth = read_auth(), list = load_aps();',
		'let routers = map(auth?.ours ?? [], (o) => ({ name: o.name, key: o.key }));',
		'ap: { ssh, routers, unread: !auth, reply: (ssh == \'ok\' && length(routers)) ? reply() : null,'
	] ],
	[ '\\b(?:KEY_OPTIONS|COMMENT|auth_line|parse_auth_line)\\b', [
		'let o = vaps.parse_auth_line(lines[i]);',
		'push(auth.lines, vaps.auth_line(r.key, r.name));'
	] ],
	[ '\\br\\b', [
		'let r = readfile(RANDOM, 8);',
		'if (type(r) != \'string\' || length(r) != 8)',
		'h += sprintf(\'%02x\', ord(r, i));',
		'let r = vaps.parse_router(args.code);',
		'if (!r)',
		'if (o.key == r.key)',
		'if (index(l, r.key) >= 0)',
		'push(auth.lines, vaps.auth_line(r.key, r.name));'
	] ],
	[ '\\[\\s*[\'"]', [
		'const OFF = [ \'0\', \'off\', \'false\', \'no\', \'disabled\' ];   // uci\'s ways to say no',
		'let inst = connect(null, 3)?.call(\'service\', \'list\', { name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;',
		'let a = (type(st?.[\'ipv4-address\']) == \'array\' && type(st[\'ipv4-address\'][0]) == \'object\') ? vaps.addr(st[\'ipv4-address\'][0].address) : null;'
	] ]
];
/* The two functions the plugin's promises to an administrator rest on, whole. The listener check: a router's key is
   written only where no dropbear listener that takes root runs a command of its own, since dropbear runs that in
   place of the key line's report. The collector's service: its four words, and a result that is theirs. */
const PAIR_FORCED = "function forced(svc) {\n\tlet uci = cursor(), yes = false;\n\n\tif (uci.load('dropbear'))\n\t\tuci.foreach('dropbear', 'dropbear', (s) => {\n" +
	"\t\t\tif (index(OFF, s.enable) < 0 && index(OFF, s.RootLogin) < 0 && s.ForceCommand != null)\n\t\t\t\tyes = true;\n\t\t});\n\n\treturn yes || vaps.forced_listener(svc);\n}";
const PAIR_PUT = "function put(tmp, file, text) {\n\tunlink(tmp);\n\n\tlet f = open(tmp, 'wxe', 0600);\n\n\tf?.write(text);\n\tf?.close();\n\n" +
	"\tif (f && lstat(tmp)?.size === length(text) && rename(tmp, file) === true)\n\t\treturn true;\n\n\tunlink(tmp);\n\n\treturn false;\n}";
const PAIR_RUNS = "function collector_runs() {\n\tlet inst = connect(null, 3)?.call('service', 'list', { name: 'vantage-collector' })?.['vantage-collector']?.instances;\n\n" +
	"\tfor (let n, i in ((type(inst) == 'object') ? inst : {}))\n\t\tif (type(i) == 'object' && i.running === true)\n\t\t\treturn true;\n\n\treturn false;\n}";
const PAIR_COLLECTOR = "function collector(on) {\n\tlet a = on ? system([ COLLECTOR, 'enable' ], 10000) : system([ COLLECTOR, 'stop' ], 10000);\n" +
	"\tlet b = on ? system([ COLLECTOR, 'start' ], 10000) : system([ COLLECTOR, 'disable' ], 10000);\n\tlet runs = collector_runs();\n\n" +
	"\tfor (let i = 0; !on && runs && i < STOP_TRIES; i++) {\n\t\tsleep(STOP_WAIT_MS);\n\t\truns = collector_runs();\n\t}\n\n\treturn a === 0 && b === 0 && runs === on;\n}";
function checkPairSource(src) {
	assert.deepEqual(linesWith(src, 'import'), [
		'import { access, lstat, mkdir, open, readfile, rename, stat, unlink } from \'fs\';',
		'import { connect } from \'ubus\';',
		'import { cursor } from \'uci\';',
		'import * as vaps from \'vantage.aps\';'
	]);
	/* sleep: the one wait for a stopping collector, pinned to its line and to collector() whole */
	const word = /\b(popen|exec|require|loadfile|loadstring|include|render|writefile|chmod|global|getenv|symlink|rmdir|signal|exit)\b/.exec(codeOf(src, 'the pairing plugin'));
	assert.equal(word, null, word && `"${word[1]}" is banned in the pairing plugin`);
	assert.equal((codeOf(src, 'the pairing plugin').match(/\bsleep\b/g) || []).length, 1, 'one sleep, in collector()');
	/* the paths: each defined once, literally, never shadowed or assigned */
	for (const [ name, v ] of Object.entries(PAIR_PATHS)) {
		assert.ok(src.includes('\nconst ' + name + ' = \'' + v + '\';\n'), name + ' = ' + v);
		assert.equal([ ...src.matchAll(new RegExp('\\b' + name + '\\s*=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	}
	checkPins(src, 'the pairing plugin', PAIR_PINS);
	for (const [ what, fn ] of [ [ 'put', PAIR_PUT ], [ 'forced', PAIR_FORCED ], [ 'collector_runs', PAIR_RUNS ], [ 'collector', PAIR_COLLECTOR ] ]) {
		const found = new RegExp('^function ' + what + '\\(.*\\) \\{\\n[\\s\\S]*?\\n\\}$', 'm').exec(src);
		assert.equal(found && found[0], fn, what + '(), exactly');
	}
}

test('add-on: the pairing plugin registers the granted methods and runs, writes and reads only what it lists', () => {
	assert.match(pairPlugin, /^return \{ 'luci\.vantage\.pair': methods \};\s*$/m);
	const table = /^const methods = \{\n([\s\S]*?)\n\};$/m.exec(pairPlugin);
	assert.ok(table, 'methods table');
	const methods = [ ...table[1].matchAll(/^\t([A-Za-z_]+): \{$/gm) ].map(m => m[1]).sort();
	assert.deepEqual(methods, [ ...APS_READ[PAIR_OBJECT], ...APS_WRITE[PAIR_OBJECT] ].sort());
	checkPairSource(pairPlugin);
});

test('add-on: the pairing plugin rules catch each breach', () => {
	const at = '\tlet r = vaps.parse_router(args.code);\n';
	assert.ok(pairPlugin.includes(at), 'insertion point');
	const add = code => pairPlugin.replace(at, at + '\t' + code + '\n');
	const MUTANTS = {
		'a line of its own making': pairPlugin.replace('push(auth.lines, vaps.auth_line(r.key, r.name));', 'push(auth.lines, \'no-pty ssh-ed25519 \' + r.key + \' vantage-router@\' + r.name);'),
		'the pasted line as it is': pairPlugin.replace('push(auth.lines, vaps.auth_line(r.key, r.name));', 'push(auth.lines, args.code);'),
		'a file that cannot be read taken for none': pairPlugin.replace('return lstat(file) ? null : \'\';', 'return \'\';'),
		'a longer file cut short': pairPlugin.replace('return (length(text) <= max) ? text : null;', 'return substr(text, 0, max);'),
		'a key file written past what is read': pairPlugin.replace('return length(text) <= MAX_AUTH && put(AUTH_TMP, AUTH, text);', 'return put(AUTH_TMP, AUTH, text);'),
		'an unrestricted line for one name': add('if (r.name == \'zz\') push(auth.lines, \'ssh-ed25519 \' + r.key + \' backdoor\');'),
		'a line written past the checks': pairPlugin.replace('if (!write_auth(auth.lines))', 'if (!write_auth([ ...auth.lines, args.code ]))'),
		'the name changed after its check': add('r.name = args.code;'),
		'another program': add('system([ \'/sbin/reboot\' ]);'),
		'program by reference': add('let s = system; s(\'reboot\');'),
		'a space before the bracket': add('writefile (\'/etc/shadow\', \'\');'),
		'a write under another name': add('let w = writefile; w(\'/etc/shadow\', \'\');'),
		'popen': pairPlugin.replace('import { access, lstat, mkdir, open, readfile, rename, stat, unlink } from \'fs\';', 'import { access, lstat, mkdir, open, popen, readfile, rename, stat, unlink } from \'fs\';'),
		'another file opened': add('let f = open(\'/etc/shadow\', \'w\');'),
		'another file removed': add('unlink(AUTH);'),
		'a file others can read at first': pairPlugin.replace('open(tmp, \'wxe\', 0600)', 'open(tmp, \'we\')'),
		'a file left behind': pairPlugin.replace('\t\treturn true;\n\n\tunlink(tmp);\n', '\t\treturn true;\n'),
		'a key that holds something removed': pairPlugin.replace('if (lstat(KEY)?.size === 0)', 'if (!public_key(KEY))'),
		'write elsewhere': add('writefile(\'/etc/shadow\', \'\');'),
		'put elsewhere': add('put(AUTH_TMP, \'/etc/shadow\', \'\');'),
		'shadowed path': add('let AUTH = \'/etc/passwd\';'),
		'assigned path': add('AUTH = \'/etc/passwd\';'),
		'redefined path': pairPlugin.replace('const AUTH = \'/etc/dropbear/authorized_keys\';', 'const AUTH = \'/root/.ssh/authorized_keys\';'),
		'read elsewhere': add('let x = readfile(\'/etc/shadow\');'),
		'another ubus call': add('connect()?.call(\'file\', \'exec\', {});'),
		'a network named by the caller, on a later line': pairPlugin.replace('\tif (net)\n\t\tentry.net = net;', '\tif (net)\n\t\tentry.net = net;\n\n\tif (args.net)\n\t\tentry.net = args.net;'),
		'a method that takes a network': pairPlugin.replace('args: { code: \'code\', addr: \'addr\' },', 'args: { code: \'code\', addr: \'addr\', net: \'net\' },'),
		'a network named by the caller': pairPlugin.replace('let net = vaps.net_of(entry.addr, ', 'let net = args.net ?? vaps.net_of(entry.addr, '),
		'a network from another ubus object': pairPlugin.replace('?.call(\'network.interface\', \'dump\')?.interface);', '?.call(\'luci-rpc\', \'getNetworkDevices\')?.interface);'),
		'its own reply paired': pairPlugin.replace('\tif (a.key === public_key(HOST_KEY))\n\t\treturn { error: \'self\' };\n', ''),
		'a ubus call by computed member': add('let u = connect(null, 3); u[\'call\'](\'file\', \'exec\', {});'),
		'uci write': add('uci.set(\'dropbear\', \'x\', \'PasswordAuth\', \'on\');'),
		'another ubus method': pairPlugin.replace('\tlet ubus = connect(null, 3), svc = services(ubus), running = false;\n', '\tlet ubus = connect(null, 3), svc = services(ubus), running = false;\n\tubus.publish(\'x\', {});\n'),
		'second module': pairPlugin.replace('import * as vaps from \'vantage.aps\';', 'import * as vaps from \'vantage.aps\';\nimport * as x from \'rtnl\';'),
		'code in a template literal': add('let t = \`\${reboot()}\`;'),
		/* a listener's own command: looked for on every section and every running instance, before a key is written */
		'only the first listener looked at': pairPlugin.replace('if (!dropbear_conf().plain || forced(svc))', 'if (!dropbear_conf().plain)'),
		'a section that takes root passed over': pairPlugin.replace('index(OFF, s.RootLogin) < 0 && s.ForceCommand != null)', 'index(OFF, s.RootLogin) >= 0 && s.ForceCommand != null)'),
		'a section that is off counted, one that is on not': pairPlugin.replace('if (index(OFF, s.enable) < 0 && index(OFF, s.RootLogin) < 0', 'if (index(OFF, s.enable) >= 0 && index(OFF, s.RootLogin) < 0'),
		'what procd runs not looked at': pairPlugin.replace('return yes || vaps.forced_listener(svc);', 'return yes;'),
		'OpenWrt\'s own dropbear service asked about alone': pairPlugin.replace('let svc = ubus?.call(\'service\', \'list\');', 'let svc = ubus?.call(\'service\', \'list\', { name: \'dropbear\' });'),
		'the routers\' keys not told of': pairPlugin.replace('forced: ssh == \'unsupported\' && length(routers) > 0 && forced(services(connect(null, 3))) }', 'forced: false }'),
		/* the collector's service: the result is the init script's, and a failure is told */
		'a service result made up': pairPlugin.replace('return a === 0 && b === 0 && runs === on;', 'return true;'),
		'procd not asked whether the service runs': pairPlugin.replace('return a === 0 && b === 0 && runs === on;', 'return a === 0 && b === 0;'),
		'a service that does not run taken for running': pairPlugin.replace('\t\t\treturn true;\n\n\treturn false;\n}\n\n// The collector\'s service as', '\t\t\treturn true;\n\n\treturn true;\n}\n\n// The collector\'s service as'),
		'another service asked about': pairPlugin.replace('{ name: \'vantage-collector\' })?.[\'vantage-collector\']?.instances;', '{ name: \'dropbear\' })?.[\'dropbear\']?.instances;'),
		'rpcd held for a minute': pairPlugin.replace('const STOP_TRIES = 10;', 'const STOP_TRIES = 600;'),
		'a longer wait each time': pairPlugin.replace('const STOP_WAIT_MS = 100;', 'const STOP_WAIT_MS = 60000;'),
		'a wait after start too': pairPlugin.replace('for (let i = 0; !on && runs && i < STOP_TRIES; i++) {', 'for (let i = 0; runs && i < STOP_TRIES; i++) {'),
		'a sleep elsewhere': add('sleep(60000);'),
		/* the address a pairing is stored at */
		'an address from the caller taken unchecked': pairPlugin.replace('let addr = vaps.addr(args.addr) ?? a.addr;', 'let addr = args.addr ?? a.addr;'),
		'the caller\'s address stored beside the checked one': pairPlugin.replace('let entry = { id, name: a.name, key: a.key, addr, port: a.port, mac: a.mac };', 'let entry = { id, name: a.name, key: a.key, addr: args.addr ?? addr, port: a.port, mac: a.mac };'),
		'a fifth word for the init script': pairPlugin.replace('system([ COLLECTOR, \'start\' ], 10000)', 'system([ COLLECTOR, \'restart\' ], 10000)'),
		'a failed start not told': pairPlugin.replace('return { id, collector: collector(true) };', 'collector(true);\n\n\treturn { id, collector: true };'),
		'the last one removed without the list being saved': pairPlugin.replace('\tif (!gone && !save_aps(left))\n\t\treturn { error: \'failed\' };\n', '')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, pairPlugin, name + ': the mutation applies');
		assert.throws(() => checkPairSource(src), assert.AssertionError, name);
	}
});

/* files and the lock (the one thing it writes: an empty file, 0600, in a directory it makes 0700 and takes only as
   root's alone, without which there is no report); ubus; environment, exits, output; computed members */
const REPORT_PINS = [
	[ '\\b(?:access|lsdir|lstat|mkdir|open|readfile|lock|locked|st|DIR|AUTH|MAX_AUTH|vaps|who|held)\\b', [
		'import { access, lsdir, lstat, mkdir, open, readfile } from \'fs\';',
		'import * as vaps from \'vantage.aps\';',
		'const DIR = \'/var/run/vantage-report\';',
		'const AUTH = \'/etc/dropbear/authorized_keys\';',
		'const MAX_AUTH = 262144;          // bytes of authorized_keys read, as luci.vantage.pair reads it',
		'let v = trim(readfile(NET + \'/\' + dev + \'/\' + file, 64) ?? \'\');',
		'return access(NET + \'/\' + dev + \'/phy80211\') || access(NET + \'/\' + dev + \'/wireless\');',
		'if (index(split(readfile(NET + \'/\' + p + \'/uevent\', 256) ?? \'\', \'\\n\'), \'DEVTYPE=vlan\') < 0)',
		'let low = filter(lsdir(NET + \'/\' + p) ?? [], (n) => index(n, \'lower_\') == 0);',
		'for (let line in split(readfile(ARP, MAX_ARP) ?? \'\', \'\\n\')) {',
		'let who = getenv(\'SSH_PUBKEYINFO\');',
		'if (getenv(\'SSH_ORIGINAL_COMMAND\') != null || (type(who) == \'string\' && index(who, vaps.COMMENT) == 0)) {',
		'let held = false;',
		'for (let line in split(readfile(AUTH, MAX_AUTH) ?? \'\', \'\\n\'))',
		'if (type(who) == \'string\' && vaps.parse_auth_line(line)?.comment === who)',
		'held = true;',
		'if (!held)',
		'let st = lstat(DIR);',
		'if (!st) {',
		'mkdir(DIR, 0700);',
		'st = lstat(DIR);',
		'let lock = (st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077)) ? open(DIR + \'/lock\', \'a\', 0600) : null, locked = false;',
		'for (let i = 0; lock && !locked && i < 4; i++) {',
		'locked = (lock.lock(\'xn\') === true);',
		'if (!locked)',
		'if (!locked)',
		'if (type(services?.dropbear?.instances) != \'object\' || vaps.forced_listener(services))',
		'...vaps.radio_mode(i.htmode, i.txpower) });',
		'...vaps.frame_counts(s.tx?.packets, s.tx?.retries, s.tx?.failed, dry)',
		'for (let d in (lsdir(NET) ?? [])) {',
		'let m = netdev(d) ? norm_mac(trim(readfile(NET + \'/\' + d + \'/address\', 64) ?? \'\')) : null;',
		'let self = lan ? norm_mac(trim(readfile(NET + \'/\' + lan + \'/address\', 64) ?? \'\')) : null;',
		'name: text(trim(readfile(HOSTNAME, 256) ?? \'\'), 63),'
	] ],
	[ '\\b(?:connect|call|ubus)\\b', [
		'import { connect } from \'ubus\';',
		'let ubus = connect(null, 3);',
		'if (!ubus)',
		/* asked first, once, for all of procd's services: no report beside a listener that takes root and runs a command of its own */
		'let services = ubus.call(\'service\', \'list\');',
		'let board = ubus.call(\'system\', \'board\'), info = ubus.call(\'system\', \'info\');',
		'let devs = ubus.call(\'iwinfo\', \'devices\')?.devices;',
		'let i = ubus.call(\'iwinfo\', \'info\', { device: dev });',
		'let a = ubus.call(\'iwinfo\', \'assoclist\', { device: dev })?.results;',
		/* a station's bytes where iwinfo has none for any station of an interface (Qualcomm's qcawificfg80211): the dashboard's
		   plugin asks the driver, read-only and after its own checks, as for the dashboard; the report only asks, by the
		   interface and the MACs iwinfo named, both checked */
		'let got = (dry && length(macs)) ? ubus.call(\'luci.vantage\', \'stations\', { device: dev, macs })?.stations : null;',
		'let lan = null, gw = null, dump = ubus.call(\'network.interface\', \'dump\')?.interface;',
		'let table = ubus.call(\'luci.vantage\', \'wired\'), hosts = table?.hosts, uplinks = {}, any = false;',
		/* the switch chip's counters (#156): the dashboard's plugin runs ethtool, the report only asks */
		'let hw = nports ? ubus.call(\'luci.vantage.ports\', \'counters\')?.ports : null;'
	] ],
	[ '\\b(?:getenv|exit|print|sleep)\\b', [
		'let who = getenv(\'SSH_PUBKEYINFO\');',
		'if (getenv(\'SSH_ORIGINAL_COMMAND\') != null || (type(who) == \'string\' && index(who, vaps.COMMENT) == 0)) {',
		'exit(1);',
		'sleep(250);',
		'exit(1);',
		'exit(1);',
		'exit(1);',
		'let client = split(getenv(\'SSH_CLIENT\') ?? \'\', \' \')[0];',
		'print(sprintf(\'%J\', {'
	] ],
	/* the listeners: every dropbear procd runs, whatever its service, read before anything of the device and judged by
	   vantage.aps; and OpenWrt's own dropbear service has instances to read */
	[ '\\b(?:services|forced_listener)\\b', [
		'let services = ubus.call(\'service\', \'list\');',
		'if (type(services?.dropbear?.instances) != \'object\' || vaps.forced_listener(services))'
	] ],
	/* one iwinfo call an interface, and no more of them a report than it could list networks and VLAN interfaces */
	[ '\\bclassified\\b', [
		'let ssids = [], stations = [], radios = {}, vlans = [], asked = [], listed = {}, classified = 0;',
		'if (classified >= MAX_SSIDS + MAX_VLANS) {',
		'classified++;'
	] ],
	[ '\\[\\s*[\'"]', [

	] ]
];
function checkReportSource(src) {
	assert.ok(src.startsWith('#!/usr/bin/ucode -S\n'), 'strict ucode');
	assert.deepEqual(linesWith(src, 'import'), [ 'import { connect } from \'ubus\';', 'import { access, lsdir, lstat, mkdir, open, readfile } from \'fs\';', 'import * as vaps from \'vantage.aps\';' ]);
	/* mkdir and open: the lock's directory and file alone, pinned below */
	const word = /\b(popen|exec|require|loadfile|loadstring|include|render|writefile|unlink|rename|chmod|symlink|rmdir|global|stdin|ARGV)\b/.exec(codeOf(src, 'the report'));
	assert.equal(word, null, word && `"${word[1]}" is banned in the report`);
	/* 'system' only as the ubus object's name */
	assert.doesNotMatch(codeOf(src, 'the report'), /(?<!')\bsystem\b(?!')/, '"system" only as the ubus object \'system\'');
	for (const [ name, v ] of Object.entries({ DIR: '/var/run/vantage-report', AUTH: '/etc/dropbear/authorized_keys', NET: '/sys/class/net', ARP: '/proc/net/arp', HOSTNAME: '/proc/sys/kernel/hostname' })) {
		assert.ok(src.includes('\nconst ' + name + ' = \'' + v + '\';\n'), name);
		assert.equal([ ...src.matchAll(new RegExp('\\b' + name + '\\s*=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	}
	checkPins(src, 'the report', REPORT_PINS);
	assert.ok(src.includes('\n\tif (classified >= MAX_SSIDS + MAX_VLANS) {\n\t\tincomplete = true;\n\t\tcontinue;\n\t}\n\n\tclassified++;\n'),
		'mark the report and skip the capped device before asking iwinfo');
	/* the listeners are asked about before any other call, and the answer ends the run before anything is read */
	assert.ok(src.includes('\nif (!ubus)\n\texit(1);\n'), 'no ubus, no report');
	assert.ok(src.includes('\nlet services = ubus.call(\'service\', \'list\');\n\nif (type(services?.dropbear?.instances) != \'object\' || vaps.forced_listener(services))\n\texit(1);\n\nlet board = '), 'the listeners first, then the device');
	assert.equal(src.indexOf('ubus.call('), src.indexOf('ubus.call(\'service\', \'list\');'), 'its first call');
	assert.equal([ ...src.matchAll(/\bcall\('service'/g) ].length, 1, 'procd asked once a report');
	/* a path below /sys/class/net is that directory, one checked interface name and a fixed file */
	assert.ok(src.includes('\nfunction sysfs(dev, file) {\n'), 'sysfs()');
	assert.deepEqual([ ...src.matchAll(/\bsysfs\(([^)]*)\)/g) ].map(m => m[1]), [ 'dev, file', 'p, \'speed\'', 'p, \'statistics/rx_bytes\'', 'p, \'statistics/tx_bytes\'' ]);
	/* and a port's wire is asked for a port's checked name alone */
	assert.ok(src.includes('\nfunction wire(p) {\n'), 'wire()');
	assert.deepEqual([ ...src.matchAll(/\bwire\(([^)]*)\)/g) ].map(m => m[1]), [ 'p', 'p', 'p' ]);
}

test('add-on: the report reads and prints, and changes nothing but its own lock file', () => {
	checkReportSource(reportSrc);
	const at = 'let ubus = connect(null, 3);\n';
	assert.ok(reportSrc.includes(at), 'insertion point');
	const add = code => reportSrc.replace(at, at + code + '\n');
	const MUTANTS = {
		'raw radio mode': reportSrc.replace('...vaps.radio_mode(i.htmode, i.txpower)', 'htmode: i.htmode'),
		'raw transmit power': reportSrc.replace('...vaps.radio_mode(i.htmode, i.txpower)', '...vaps.radio_mode(i.htmode), txpower: i.txpower'),
		'raw transmission data': reportSrc.replace('...vaps.frame_counts(s.tx?.packets, s.tx?.retries, s.tx?.failed, dry)', 'tx: s.tx'),
		'a write': reportSrc.replace('import { access, lsdir, lstat, mkdir, open, readfile } from \'fs\';', 'import { access, lsdir, lstat, mkdir, open, readfile, writefile } from \'fs\';'),
		'the command asked for': reportSrc.replace('getenv(\'SSH_CLIENT\')', 'getenv(\'SSH_ORIGINAL_COMMAND\')'),
		'a revoked router still answered': reportSrc.replace('\tif (!held)\n\t\texit(1);\n', ''),
		'any line of the add-on\'s counts': reportSrc.replace('if (type(who) == \'string\' && vaps.parse_auth_line(line)?.comment === who)', 'if (vaps.parse_auth_line(line))'),
		'the key file from the environment': reportSrc.replace('readfile(AUTH, MAX_AUTH)', 'readfile(getenv(\'HOME\') + \'/keys\', MAX_AUTH)'),
		'a write call': add('ubus.call(\'uci\', \'set\', {});'),
		'a computed call': add('let o = \'file\'; ubus.call(o, \'exec\');'),
		'a call by computed member': add('ubus[\'call\'](\'file\', \'exec\');'),
		'another file': reportSrc.replace('readfile(HOSTNAME, 256)', 'readfile(\'/etc/shadow\', 256)'),
		'a path out of sysfs': add('print(readfile(NET + \'/../../../etc/shadow\'));'),
		'a VLAN\'s device read from another place': reportSrc.replace('readfile(NET + \'/\' + p + \'/uevent\', 256)', 'readfile(\'/tmp/\' + p, 256)'),
		/* the lock: an empty file of its own, root's alone, in a directory that is; without it no report */
		'the lock file emptied on opening': reportSrc.replace('open(DIR + \'/lock\', \'a\', 0600)', 'open(DIR + \'/lock\', \'w\', 0600)'),
		'a lock file others may read, and so lock': reportSrc.replace('open(DIR + \'/lock\', \'a\', 0600)', 'open(DIR + \'/lock\', \'a\')'),
		'the lock where any account may make it': reportSrc.replace('const DIR = \'/var/run/vantage-report\';', 'const DIR = \'/tmp/vantage-report\';'),
		'the lock on its own file again': reportSrc.replace('open(DIR + \'/lock\', \'a\', 0600)', 'open(\'/usr/libexec/vantage/report\', \'r\')'),
		'a directory of anyone\'s taken': reportSrc.replace('(st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077))', '(st?.type == \'directory\')'),
		'a directory others may enter taken': reportSrc.replace(' && !(st.mode & 0077))', ')'),
		'a link in the directory\'s place followed': reportSrc.replace('\nlet st = lstat(DIR);\n', '\nlet st = lstat(DIR + \'/.\');\n'),
		'a report without the lock': reportSrc.replace(': null, locked = false;', ': null, locked = !lock;'),
		/* the listeners: a report only where a router's key runs it on every one of them */
		'a report beside a listener with a command of its own': reportSrc.replace('if (type(services?.dropbear?.instances) != \'object\' || vaps.forced_listener(services))\n\texit(1);\n', ''),
		'listeners that cannot be read taken for plain': reportSrc.replace('if (type(services?.dropbear?.instances) != \'object\' || vaps.forced_listener(services))', 'if (vaps.forced_listener(services))'),
		'the listeners judged, and the report given all the same': reportSrc.replace('|| vaps.forced_listener(services))\n\texit(1);', '|| vaps.forced_listener(services))\n\tservices = null;'),
		'OpenWrt\'s own dropbear service asked about alone': reportSrc.replace('let services = ubus.call(\'service\', \'list\');', 'let services = ubus.call(\'service\', \'list\', { name: \'dropbear\' });'),
		'procd asked a second time': reportSrc.replace('\nlet board = ubus.call(', '\nlet again = ubus.call(\'service\', \'list\', { name: \'dropbear\' });\nlet board = ubus.call('),
		'the device read before the listeners': reportSrc.replace('\nlet board = ubus.call(\'system\', \'board\'), info = ubus.call(\'system\', \'info\');\n', '\n').replace('\nlet services = ', '\nlet board = ubus.call(\'system\', \'board\'), info = ubus.call(\'system\', \'info\');\nlet services = '),
		'no bound on the interfaces asked about': reportSrc.replace('\tif (classified >= MAX_SSIDS + MAX_VLANS) {\n\t\tincomplete = true;\n\t\tcontinue;\n\t}\n\n', ''),
		'capped interfaces still probed': reportSrc.replace('\t\tincomplete = true;\n\t\tcontinue;', '\t\tincomplete = true;'),
		'an interface asked about and not counted': reportSrc.replace('\tclassified++;\n\n', ''),
		'a lock that waits': reportSrc.replace('lock.lock(\'xn\')', 'lock.lock(\'x\')'),
		'a directory made elsewhere': add('mkdir(\'/etc/vantage-report\', 0700);'),
		'another file opened': add('let f = open(\'/etc/shadow\', \'r\');'),
		'a read under another name': add('let rd = readfile; print(rd(\'/etc/shadow\'));')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, reportSrc, name + ': the mutation applies');
		assert.throws(() => checkReportSource(src), assert.AssertionError, name);
	}
});

/* the process it runs; files; ubus; the address it goes to and its
   dbclient's home; what it reads as a report; computed members */
const COLLECTOR_PINS = [
	[ '\\b(?:json|parseable|normalize|fetch_error)\\b', [
		'const APS = \'/etc/vantage/aps.json\';',
		'let e = vaps.fetch_error(code, out, err, s.timedout, MAX_OUT), r = null;',
		'r = vaps.parseable(out) ? vaps.normalize(json(out)) : null;'
	] ],
	[ '\\b(?:uloop|process|system|KILL|SH|RUN_SH|DBCLIENT|REPORT|KEY)\\b', [
		'import * as uloop from \'uloop\';',
		'const KEY = \'/etc/vantage/id_ed25519\';',
		'const SH = \'/bin/sh\';',
		'const DBCLIENT = \'/usr/bin/dbclient\';',
		'const KILL = \'/bin/kill\';',
		'const REPORT = \'/usr/libexec/vantage/report\';',
		'const RUN_SH = \'ulimit -c 0; ulimit -f 544; exec "$@" >"$VT_OUT" 2>"$VT_ERR" </dev/null\';',
		'let p = uloop.process(SH, [ \'-c\', RUN_SH, \'sh\', DBCLIENT, \'-T\',',
		'\'-i\', KEY, \'-p\', \'\' + a.port, \'-I\', \'\' + TIMEOUT_S, \'root@\' + to, REPORT ],',
		's.timer = uloop.timer(TIMEOUT_S * 1000, () => {',
		'system([ KILL, s.timedout ? \'-9\' : \'-15\', \'\' + p.pid() ]);',
		'uloop.init();',
		'ticker = uloop.timer(TICK_MS, tick);',
		'uloop.run();'
	] ],
	[ '\\b(?:lstat|mkdir|readfile|rmdir|unlink|writefile|forget|leases)\\b', [
		'import { lstat, mkdir, readfile, rmdir, unlink, writefile } from \'fs\';',
		'const LEASES = \'/tmp/dhcp.leases\';',
		'const MAX_TABLE = 65536;          // bytes of the neighbour table and the leases read',
		'function forget(id) {',
		'unlink(home + \'/out\');',
		'unlink(home + \'/err\');',
		'unlink(home + \'/.ssh/known_hosts\');',
		'rmdir(home + \'/.ssh\');',
		'rmdir(home);',
		'let text = readfile(APS, MAX_LIST) ?? \'\';',
		'forget(i);',
		'function leases() {',
		'return vaps.own_file(lstat(LEASES), lstat(RUN)?.uid) ? readfile(LEASES, MAX_TABLE) : null;',
		'let out = readfile(home + \'/out\', MAX_OUT + 1), err = readfile(home + \'/err\', MAX_ERR);',
		'unlink(home + \'/out\');',
		'unlink(home + \'/err\');',
		'forget(a.id);',
		'let to = net ? vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net) : null;',
		'to = vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net);',
		'mkdir(home, 0700);',
		'mkdir(home + \'/.ssh\', 0700);',
		'if (!writefile(home + \'/.ssh/known_hosts\', to + \' ssh-ed25519 \' + a.key + \'\\n\')) {',
		'mkdir(RUN, 0700);',
		'let run = lstat(RUN);'
	] ],
	/* its directory: root's alone, or nothing is fetched */
	[ '\\brun\\b', [
		'const RUN = \'/var/run/vantage-collector\';',
		'let run = lstat(RUN);',
		'if (run?.type != \'directory\' || run.uid !== 0 || (run.mode & 0077))',
		'uloop.run();'
	] ],
	[ '\\b(?:connect|publish|call|ubus)\\b', [
		'import { connect } from \'ubus\';',
		'let aps = [], aps_text = null, st = {}, viewed = null, ticker = null, ubus = null;',
		'let ifaces = ubus.call(\'network.interface\', \'dump\')?.interface;',
		'let ifaces = batch.interfaces ??= ubus.call(\'network.interface\', \'dump\')?.interface;',
		'ubus = connect();',
		'if (!ubus || !ubus.publish(\'vantage.collector\', {',
		'call: function(req) {'
	] ],
	/* the network an access point is looked for on, and asked at: the one its pairing names */
	[ '\\b(?:net|ifaces)\\b', [
		'const ARP = \'/proc/net/arp\';',
		'let ifaces = ubus.call(\'network.interface\', \'dump\')?.interface;',
		'let net = a.net ? vaps.network_named(a.net, ifaces) : vaps.network_of(a.addr, ifaces);',
		'let to = net ? vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net) : null;',
		'if (a.net) {',
		'let ifaces = batch.interfaces ??= ubus.call(\'network.interface\', \'dump\')?.interface;',
		'let net = vaps.network_named(a.net, ifaces);',
		'if (net && vaps.net_of(to, ifaces) !== a.net) {',
		'to = vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net);'
	] ],
	/* what a caller can hand it: the session rpcd adds, named and never read */
	[ '\\b(?:args|req)\\b', [
		'call: function(req) {',
		'args: { ubus_rpc_session: \'\' }'
	] ],
	[ '\\b(?:trying|tried|paired|to|home|HOME)\\b|\\.addr\\b', [
		'const MAX_LIST = 65536;           // bytes of the paired list',
		'let home = RUN + \'/\' + id;',
		'unlink(home + \'/out\');',
		'unlink(home + \'/err\');',
		'unlink(home + \'/.ssh/known_hosts\');',
		'rmdir(home + \'/.ssh\');',
		'rmdir(home);',
		'if (keep[a.id].paired !== a.addr) {',
		'keep[a.id].paired = keep[a.id].addr = a.addr;',
		'keep[a.id].trying = null;',
		'keep[a.id].tried = {};',
		'function done(a, s, home, code) {',
		'let out = readfile(home + \'/out\', MAX_OUT + 1), err = readfile(home + \'/err\', MAX_ERR);',
		'unlink(home + \'/out\');',
		'unlink(home + \'/err\');',
		'let tried = s.trying;',
		's.trying = null;',
		'if (tried) {',
		's.addr = tried;',
		's.tried = {};',
		'if (tried && !vaps.moved(e)) {',
		's.addr = tried;',
		's.tried = {};',
		'if (tried)',
		's.tried[tried] = true;',
		'if (tried || vaps.moved(e)) {',
		'let net = a.net ? vaps.network_named(a.net, ifaces) : vaps.network_of(a.addr, ifaces);',
		'let to = net ? vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net) : null;',
		'if (to) {',
		's.trying = to;',
		'let s = st[a.id], home = RUN + \'/\' + a.id, to = s.trying ?? s.addr;',
		'if (net && vaps.net_of(to, ifaces) !== a.net) {',
		'if (s.trying)',
		's.tried[s.trying] = true;',
		'to = vaps.next_addr(a.mac, s.addr, s.tried, readfile(ARP, MAX_TABLE), leases(), net);',
		'if (!to) {',
		's.trying = null;',
		's.trying = to;',
		'mkdir(home, 0700);',
		'mkdir(home + \'/.ssh\', 0700);',
		'if (!writefile(home + \'/.ssh/known_hosts\', to + \' ssh-ed25519 \' + a.key + \'\\n\')) {',
		's.trying = null;',
		'\'-i\', KEY, \'-p\', \'\' + a.port, \'-I\', \'\' + TIMEOUT_S, \'root@\' + to, REPORT ],',
		'{ HOME: home, PATH: \'/usr/sbin:/usr/bin:/sbin:/bin\', VT_OUT: home + \'/out\', VT_ERR: home + \'/err\' },',
		'(code) => done(a, s, home, code));',
		's.trying = null;',
		'id: a.id, name: a.name, addr: s.addr,',
		's.tried = {};'
	] ],
	[ '\\[\\s*[\'"]', [
		'let p = uloop.process(SH, [ \'-c\', RUN_SH, \'sh\', DBCLIENT, \'-T\','
	] ]
];
/* the one process, whole: sh exec'ing dbclient, the host key pinned, batch
   mode, no passwords, its own HOME */
const COLLECTOR_SPAWN = 'let p = uloop.process(SH, [ \'-c\', RUN_SH, \'sh\', DBCLIENT, \'-T\', \'-o\', \'BatchMode=yes\', \'-o\', \'StrictHostKeyChecking=yes\', \'-o\', \'PasswordAuthentication=no\', \'-i\', KEY, \'-p\', \'\' + a.port, \'-I\', \'\' + TIMEOUT_S, \'root@\' + to, REPORT ], { HOME: home, PATH: \'/usr/sbin:/usr/bin:/sbin:/bin\', VT_OUT: home + \'/out\', VT_ERR: home + \'/err\' }, (code) => done(a, s, home, code));';
function checkCollectorSource(src) {
	assert.ok(src.startsWith('#!/usr/bin/ucode -S\n'), 'strict ucode');
	assert.deepEqual(linesWith(src, 'import'), [
		'import * as uloop from \'uloop\';', 'import { connect } from \'ubus\';',
		'import { lstat, mkdir, readfile, rmdir, unlink, writefile } from \'fs\';', 'import * as vaps from \'vantage.aps\';'
	]);
	/* exec only in RUN_SH, pinned below */
	const word = /\b(popen|require|loadfile|loadstring|include|render|global|rename|chmod|getenv|signal|open|stat|symlink|lsdir)\b/.exec(codeOf(src, 'the collector'));
	assert.equal(word, null, word && `"${word[1]}" is banned in the collector`);
	for (const [ name, v ] of Object.entries({ SH: '/bin/sh', DBCLIENT: '/usr/bin/dbclient', KILL: '/bin/kill', KEY: '/etc/vantage/id_ed25519', REPORT: '/usr/libexec/vantage/report',
		APS: '/etc/vantage/aps.json', RUN: '/var/run/vantage-collector', ARP: '/proc/net/arp', LEASES: '/tmp/dhcp.leases' })) {
		assert.ok(src.includes('\nconst ' + name + ' = \'' + v + '\';\n'), name);
		assert.equal([ ...src.matchAll(new RegExp('\\b' + name + '\\s*=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	}
	checkPins(src, 'the collector', COLLECTOR_PINS);
	assert.deepEqual(linesWith(codeOf(src, 'the collector'), 'batch'), [
		'function fetch(a, batch) {',
		'let ifaces = batch.interfaces ??= ubus.call(\'network.interface\', \'dump\')?.interface;',
		'let batch = {}, left = BATCH;',
		'fetch(a, batch);'
	], 'one local list for a batch, never a global interface cache');
	assert.ok(src.includes('\n\tlet batch = {}, left = BATCH;\n'), 'the cache is local to the tick');
	/* a report is read up to MAX_OUT bytes, and the shell lets dbclient write just over that (1/16 more), not less */
	assert.match(src, /\nconst MAX_OUT = 262144;\n/, 'MAX_OUT = 262144');
	assert.equal([ ...src.matchAll(/\bMAX_OUT\s*=(?!=)/g) ].length, 1, 'MAX_OUT is defined once and never assigned');
	const blocks = /ulimit -f (\d+);/.exec(src);
	assert.ok(blocks && +blocks[1] * 512 === 262144 + 262144 / 16, 'ulimit -f: just over MAX_OUT');
	const spawn = /let p = uloop\.process\([\s\S]*?\(code\) => done\(a, s, home, code\)\);/.exec(src);
	assert.ok(spawn, 'the dbclient process');
	assert.equal(spawn[0].replace(/\s+/g, ' '), COLLECTOR_SPAWN, 'dbclient\'s arguments and environment, exactly');
	assert.match(src, /\.publish\('vantage\.collector', \{\n\treport: \{\n[\s\S]*?\n\t\}\n\}\)\)/, 'report is its one method');
}

test('add-on: the collector pins the host key and runs nothing but dbclient', () => {
	checkCollectorSource(collectorSrc);
	const at = 'function tick() {\n';
	assert.ok(collectorSrc.includes(at), 'insertion point');
	const add = code => collectorSrc.replace(at, at + '\t' + code + '\n');
	const MUTANTS = {
		'unknown host keys accepted': collectorSrc.replace('\'StrictHostKeyChecking=yes\'', '\'StrictHostKeyChecking=accept-new\''),
		'interface list saved between ticks': collectorSrc.replace('let batch = {}, left = BATCH;', 'let batch = st, left = BATCH;'),
		'interface list from another object in a batch': collectorSrc.replace('batch.interfaces ??= ubus.call(\'network.interface\', \'dump\')', 'batch.interfaces ??= ubus.call(\'luci-rpc\', \'getNetworkDevices\')'),
		'host key checking off, spelled otherwise': collectorSrc.replace('\'StrictHostKeyChecking=yes\'', '\'stricthostkeychecking=no\''),
		'-y': collectorSrc.replace('DBCLIENT, \'-T\',', 'DBCLIENT, \'-T\', \'-y\','),
		'-yy': collectorSrc.replace('DBCLIENT, \'-T\',', 'DBCLIENT, \'-T\', \'-yy\','),
		'a proxy command': collectorSrc.replace('DBCLIENT, \'-T\',', 'DBCLIENT, \'-T\', \'-J\', \'sh -c id\','),
		'root\'s own known_hosts': collectorSrc.replace('{ HOME: home,', '{ HOME: \'/root\','),
		'a shell word': collectorSrc.replace('exec "$@" >"$VT_OUT"', 'exec "$@" $VT_X >"$VT_OUT"'),
		'no size limit': collectorSrc.replace('ulimit -f 544; ', ''),
		'a report read past its limit': collectorSrc.replace('const MAX_OUT = 262144;', 'const MAX_OUT = 1048576;'),
		'a file limit below the report\'s': collectorSrc.replace('ulimit -f 544; ', 'ulimit -f 256; '),
		'another program': collectorSrc.replace('\'\' + p.pid() ]);', '\'\' + p.pid() ]);\n\t\t\tsystem(\'reboot\');'),
		'another process ended': collectorSrc.replace('\'\' + p.pid() ]);', '\'\' + (p.pid() + 1) ]);'),
		'a directory of anyone\'s': collectorSrc.replace(' || run.uid !== 0 || (run.mode & 0077))', ')'),
		'a link for its directory': collectorSrc.replace('let run = lstat(RUN);', 'let run = { type: \'directory\', uid: 0, mode: 0 };'),
		'another publish': collectorSrc.replace('uloop.run();', 'ubus.publish(\'x\', {});\nuloop.run();'),
		'an argument taken from the caller': collectorSrc.replace('args: { ubus_rpc_session: \'\' }', 'args: { ubus_rpc_session: \'\', addr: \'\' }'),
		'the caller\'s session read': collectorSrc.replace('\t\t\tviewed = now();\n\t\t\tload();', '\t\t\tviewed = req.args.ubus_rpc_session ? now() : 0;\n\t\t\tload();'),
		'the paired list removed': add('unlink(APS);'),
		'a directory removed elsewhere': add('rmdir(\'/etc/vantage\');'),
		'the leases opened as they come': collectorSrc.replace('return vaps.own_file(lstat(LEASES), lstat(RUN)?.uid) ? readfile(LEASES, MAX_TABLE) : null;', 'return readfile(LEASES, MAX_TABLE);'),
		'the leases judged by another file': collectorSrc.replace('vaps.own_file(lstat(LEASES), lstat(RUN)?.uid)', 'vaps.own_file(lstat(RUN), lstat(RUN)?.uid)'),
		'the search on every network': collectorSrc.replace('let to = net ? vaps.next_addr(', 'let to = true ? vaps.next_addr('),
		'a named network passed over for the address\'s': collectorSrc.replace('let net = a.net ? vaps.network_named(a.net, ifaces) : vaps.network_of(a.addr, ifaces);', 'let net = vaps.network_of(a.addr, ifaces);'),
		'the address\'s network where the named one is gone': collectorSrc.replace('let net = a.net ? vaps.network_named(a.net, ifaces) : vaps.network_of(a.addr, ifaces);', 'let net = (a.net ? vaps.network_named(a.net, ifaces) : null) ?? vaps.network_of(a.addr, ifaces);'),
		'the old address asked after a renumbering': collectorSrc.replace('if (net && vaps.net_of(to, ifaces) !== a.net) {', 'if (net && false) {'),
		/* where it answered last, and an address queued a moment ago, are checked as the pairing's own is: before every connection */
		'an address it moved to asked whatever network it is on by now': collectorSrc.replace('\tif (a.net) {\n', '\tif (a.net && s.addr === a.addr) {\n'),
		'a queued address asked whatever network it is on by now': collectorSrc.replace('\tif (a.net) {\n', '\tif (a.net && !s.trying) {\n'),
		'the pairing\'s address checked in place of the one that is asked': collectorSrc.replace('vaps.net_of(to, ifaces) !== a.net', 'vaps.net_of(a.addr, ifaces) !== a.net'),
		'a queued address that left the network tried again': collectorSrc.replace('\t\t\tif (s.trying)\n\t\t\t\ts.tried[s.trying] = true;\n\n', ''),
		'looked for at once on the address\'s network': collectorSrc.replace('let net = vaps.network_named(a.net, ifaces);\n\n\t\tif (net && vaps.net_of(', 'let net = vaps.network_of(a.addr, ifaces);\n\n\t\tif (net && vaps.net_of('),
		'the network changed after it was chosen': collectorSrc.replace('let to = net ? vaps.next_addr(', 'net = vaps.network_of(a.addr, ifaces) ?? net;\n\t\tlet to = net ? vaps.next_addr('),
		'interfaces from another ubus object': collectorSrc.replace('let ifaces = ubus.call(\'network.interface\', \'dump\')?.interface;', 'let ifaces = ubus.call(\'luci-rpc\', \'getNetworkDevices\')?.interface;'),
		'a report parsed uncounted': collectorSrc.replace('r = vaps.parseable(out) ? vaps.normalize(json(out)) : null;', 'r = vaps.normalize(json(out));'),
		'an address from the report': collectorSrc.replace('s.report.mac = a.mac;', 's.report.mac = a.mac;\n\ts.addr = r.name;'),
		'an address not checked': collectorSrc.replace('s.trying = to;', 's.trying = err;'),
		'a write elsewhere': add('writefile(\'/etc/shadow\', \'\');'),
		'a ubus call of its own': add('ubus.call(\'file\', \'exec\', {});')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, collectorSrc, name + ': the mutation applies');
		assert.throws(() => checkCollectorSource(src), assert.AssertionError, name);
	}
});

/* a router's key line: what it may do, how it is made, how it is known again */
const MODULE_PINS = [
	[ '\\b(?:own_file|st)\\b', [
		'function own_file(st, uid) {',
		'return type(st) == \'object\' && st.type == \'file\' && (st.uid === 0 || (type(uid) == \'int\' && st.uid === uid));',
		'export { MAX_APS, MAX_ROUTERS, MAX_CODE, COMMENT, key, name, name_of, id, addr, mac, net, port, router_code, ap_code, parse_router, parse_ap, auth_line, parse_auth_line, forced_listener, aps, network_of, net_of, network_named, find_addrs, next_addr, own_file, fetch_error, state, moved, band, parseable, radio_mode, frame_counts, normalize, view, move_state, move_keep, move_idle, move_resume, move_report, move_reply };'
	] ],
	[ '\\b(?:KEY_OPTIONS|COMMENT|RE_TAIL|ED25519|key_id|auth_line|parse_auth_line)\\b', [
		'const ED25519 = \'ssh-ed25519\';',
		'return join(\' \', [ \'vantage-router\', \'1\', ED25519, k, n ]);',
		'return join(\' \', [ \'vantage-ap\', \'1\', ED25519, k, a, \'\' + p, m, n ]);',
		'if (length(f) != 5 || f[0] != \'vantage-router\' || f[1] != \'1\' || f[2] != ED25519 || !key(f[3]) || !name(f[4]))',
		'if (length(f) != 8 || f[0] != \'vantage-ap\' || f[1] != \'1\' || f[2] != ED25519 || !key(f[3]) ||',
		'const KEY_OPTIONS = \'command="/usr/libexec/vantage/report",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding\';',
		'const COMMENT = \'vantage-router@\';',
		'const RE_TAIL = /[ \\r]+$/;',
		'function key_id(k) {',
		'function auth_line(k, n) {',
		'return KEY_OPTIONS + \' ssh-ed25519 \' + k + \' \' + COMMENT + n + \'+\' + key_id(k);',
		'function parse_auth_line(line) {',
		'let f = str(line) ? split(replace(line, RE_TAIL, \'\'), \' \') : [];',
		'if (length(f) != 4 || f[0] != KEY_OPTIONS || f[1] != ED25519 || !key(f[2]) || substr(f[3], 0, length(COMMENT)) != COMMENT)',
		'let rest = split(substr(f[3], length(COMMENT)), \'+\');',
		'return (length(rest) == 2 && name(rest[0]) && rest[1] === key_id(f[2])) ? { key: f[2], name: rest[0], comment: f[3] } : null;',
		'export { MAX_APS, MAX_ROUTERS, MAX_CODE, COMMENT, key, name, name_of, id, addr, mac, net, port, router_code, ap_code, parse_router, parse_ap, auth_line, parse_auth_line, forced_listener, aps, network_of, net_of, network_named, find_addrs, next_addr, own_file, fetch_error, state, moved, band, parseable, radio_mode, frame_counts, normalize, view, move_state, move_keep, move_idle, move_resume, move_report, move_reply };'
	] ]
];
/* which dropbear listener runs a command of its own for root: the plugin (before it writes a key) and the report (before it
   answers) both ask this, whole. Every running instance of any procd service whose program is a dropbear; its options
   read as dropbear reads them (several letters in a word, a value in the same word or the next, never read as options);
   an instance or a line that cannot be read is one. */
const MODULE_VALUE = "const DROPBEAR_VALUE = 'bcdrDpPlGWKITA2';", MODULE_FLAG = "const DROPBEAR_FLAG = 'aBeEFghijkmRstuvVwz';";
const MODULE_OWN = "function own_command(argv) {\n\tlet own = false, root = true;\n\n\tfor (let i = 1; i < length(argv); i++) {\n\t\tlet word = argv[i];\n\n" +
	"\t\tif (type(word) != 'string' || length(word) < 2 || substr(word, 0, 1) != '-')\n\t\t\treturn true;\n\n\t\tfor (let j = 1; j < length(word); j++) {\n\t\t\tlet o = substr(word, j, 1);\n\n" +
	"\t\t\tif (index(DROPBEAR_VALUE, o) >= 0) {\n\t\t\t\tif (o == 'c')\n\t\t\t\t\town = true;\n\n\t\t\t\tif (j == length(word) - 1 && ++i >= length(argv))\n\t\t\t\t\treturn true;\n\n\t\t\t\tbreak;\n\t\t\t}\n\n" +
	"\t\t\tif (index(DROPBEAR_FLAG, o) < 0)\n\t\t\t\treturn true;\n\n\t\t\tif (o == 'w')\n\t\t\t\troot = false;\n\t\t}\n\t}\n\n\treturn own && root;\n}";
const MODULE_FORCED = "function forced_listener(services) {\n\tfor (let name, s in ((type(services) == 'object') ? services : {}))\n" +
	"\t\tfor (let n, i in ((type(s) == 'object' && type(s.instances) == 'object') ? s.instances : {})) {\n\t\t\tif (type(i) != 'object' || i.running !== true)\n\t\t\t\tcontinue;\n\n" +
	"\t\t\tlet argv = i.command, prog = (type(argv) == 'array' && type(argv[0]) == 'string') ? split(argv[0], '/') : null;\n\n" +
	"\t\t\tif (!prog || (prog[-1] == 'dropbear' && own_command(argv)))\n\t\t\t\treturn true;\n\t\t}\n\n\treturn false;\n}";
function checkModuleSource(src) {
	const code = codeOf(src, 'the shared checks');
	assert.deepEqual(linesWith(code, 'import'), []);
	const word = /\b(system|popen|exec|readfile|writefile|open|require|loadfile|loadstring|include|render|global|getenv|call|sleep|exit)\b/.exec(code);
	assert.equal(word, null, word && `"${word[1]}" is banned in the shared checks`);
	checkPins(src, 'the shared checks', MODULE_PINS);
	for (const [ what, fn ] of [ [ 'own_command', MODULE_OWN ], [ 'forced_listener', MODULE_FORCED ] ]) {
		const found = new RegExp('^function ' + what + '\\(.*\\) \\{\\n[\\s\\S]*?\\n\\}$', 'm').exec(src);
		assert.equal(found && found[0], fn, what + '(), exactly');
	}
	/* dropbear's options (2025.89): which take a value, which none; each letter once */
	for (const line of [ MODULE_VALUE, MODULE_FLAG ]) assert.ok(src.includes('\n' + line + '\n'), line);
	assert.equal([ ...code.matchAll(/\bDROPBEAR_(?:VALUE|FLAG)\b/g) ].length, 4, 'the two tables: defined, and read in own_command() only');
	assert.equal(new Set('bcdrDpPlGWKITA2' + 'aBeEFghijkmRstuvVwz').size, 34, 'no letter in both tables');
}

/* what a removal does: the report's lock directory, a path written out, and rpcd's hangup; nothing on an upgrade */
test('add-on: its removal script, exactly', () => {
	const rm = /^define Package\/luci-app-vantage-aps\/postrm\n([\s\S]*?)\nendef$/m.exec(apsFile('Makefile'));
	assert.ok(rm, 'postrm present');
	assert.deepEqual(rm[1].split('\n').map(l => l.trim()), [
		'#!/bin/sh',
		'[ -n "$${IPKG_INSTROOT}" ] || [ "$${1:-}" = upgrade ] || [ "$${PKG_UPGRADE:-}" = 1 ] || {',
		'rm -rf /var/run/vantage-report',
		'killall -HUP rpcd 2>/dev/null',
		'}',
		'exit 0'
	]);
	assert.ok(reportSrc.includes('\nconst DIR = \'/var/run/vantage-report\';\n'), 'the report\'s own');
});

test('add-on: the shared checks import nothing and call nothing outside themselves', () => {
	checkModuleSource(apsModule);
	for (const [ name, src ] of Object.entries({
		'loadstring': apsModule.replace('function str(v) {', 'function str(v) {\n\tloadstring(v)();'),
		'the call builtin': apsModule.replace('function str(v) {', 'function str(v) {\n\tcall(v);'),
		'an import': 'import { readfile } from \'fs\';\n' + apsModule,
		'forwarding allowed': apsModule.replace(',no-port-forwarding', ''),
		'a terminal allowed': apsModule.replace(',no-pty', ''),
		'another command': apsModule.replace('command="/usr/libexec/vantage/report"', 'command="/bin/sh"'),
		'no command': apsModule.replace('return KEY_OPTIONS + \' ssh-ed25519 \' + k', 'return \'ssh-ed25519 \' + k'),
		'a line known by its comment alone': apsModule.replace('if (length(f) != 4 || f[0] != KEY_OPTIONS || ', 'if (length(f) != 4 || '),
		'any key under the comment': apsModule.replace('&& rest[1] === key_id(f[2])) ?', ') ?'),
		'any account\'s file read': apsModule.replace('(st.uid === 0 || (type(uid) == \'int\' && st.uid === uid))', 'true'),
		'another key type': apsModule.replace('const ED25519 = \'ssh-ed25519\';', 'const ED25519 = \'ssh-rsa\';'),
		/* a listener's own command */
		'a command that cannot be read taken for a plain listener': apsModule.replace('if (!prog || (prog[-1] == \'dropbear\' && own_command(argv)))', 'if (prog && prog[-1] == \'dropbear\' && own_command(argv))'),
		'a listener\'s own command passed': apsModule.replace('\treturn own && root;\n', '\treturn false;\n'),
		'only the first instance looked at': apsModule.replace('\t\t\tif (!prog || (prog[-1] == \'dropbear\' && own_command(argv)))\n\t\t\t\treturn true;\n', '\t\t\treturn !prog || (prog[-1] == \'dropbear\' && own_command(argv));\n'),
		'only the service called dropbear looked at': apsModule.replace('for (let name, s in ((type(services) == \'object\') ? services : {}))', 'for (let name, s in ((type(services) == \'object\') ? { dropbear: services.dropbear } : {}))'),
		'a dropbear known by its whole path only': apsModule.replace('prog[-1] == \'dropbear\'', 'i.command[0] == \'/usr/sbin/dropbear\''),
		'a stopped instance counted, a running one not': apsModule.replace('i.running !== true)', 'i.running === true)'),
		'options matched as whole words': apsModule.replace('\t\t\tif (index(DROPBEAR_VALUE, o) >= 0) {\n\t\t\t\tif (o == \'c\')', '\t\t\tif (index(DROPBEAR_VALUE, o) >= 0) {\n\t\t\t\tif (word == \'-c\')'),
		'a value read as options': apsModule.replace('\t\t\t\tif (j == length(word) - 1 && ++i >= length(argv))\n\t\t\t\t\treturn true;\n\n\t\t\t\tbreak;\n', '\t\t\t\tbreak;\n'),
		'a letter dropbear does not have taken for none': apsModule.replace('\t\t\tif (index(DROPBEAR_FLAG, o) < 0)\n\t\t\t\treturn true;\n\n', ''),
		'a word that is no option passed over': apsModule.replace('\t\tif (type(word) != \'string\' || length(word) < 2 || substr(word, 0, 1) != \'-\')\n\t\t\treturn true;\n', '\t\tif (type(word) != \'string\' || length(word) < 2 || substr(word, 0, 1) != \'-\')\n\t\t\tcontinue;\n'),
		'-w taken for an option with a value': apsModule.replace('const DROPBEAR_VALUE = \'bcdrDpPlGWKITA2\';', 'const DROPBEAR_VALUE = \'bcdrDpPlGWKITA2w\';'),
		'-c taken for an option without one': apsModule.replace('const DROPBEAR_VALUE = \'bcdrDpPlGWKITA2\';', 'const DROPBEAR_VALUE = \'bdrDpPlGWKITA2\';').replace('const DROPBEAR_FLAG = \'aBeEFghijkmRstuvVwz\';', 'const DROPBEAR_FLAG = \'aBceEFghijkmRstuvVwz\';'),
		'any letter taken for an option': apsModule.replace('const DROPBEAR_FLAG = \'aBeEFghijkmRstuvVwz\';', 'const DROPBEAR_FLAG = \'aBeEFghijkmRstuvVwzoxyq\';')
	})) {
		assert.notEqual(src, apsModule, name + ': the mutation applies');
		assert.throws(() => checkModuleSource(src), assert.AssertionError, name);
	}
});

/* -------------------------------------------- luci-app-vantage-traffic */

const TRAFFIC_PKG = path.resolve(process.env.VANTAGE_TRAFFIC_PKG || path.join(__dirname, '..', 'luci-app-vantage-traffic'));
const trafficFile = rel => fs.readFileSync(path.join(TRAFFIC_PKG, rel), 'utf8');
const trafficAcl = JSON.parse(trafficFile('root/usr/share/rpcd/acl.d/luci-app-vantage-traffic.json'));
const trafficPlugin = trafficFile('root/usr/libexec/rpcd/luci.vantage.traffic');

test('traffic: one group, luci.vantage.traffic hosts to read and nothing else; no group of the dashboard or the add-on grants it', () => {
	assert.deepEqual(Object.keys(trafficAcl), [ TRAFFIC_GROUP ]);
	const g = trafficAcl[TRAFFIC_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read' ]);
	assert.deepEqual(g.read, { ubus: { 'luci.vantage.traffic': [ 'hosts' ] } });
	assert.match(g.description, /no remote addresses/);
	assert.match(g.description, /Experimental/);
	for (const [ name, grp ] of Object.entries(acl).concat(Object.entries(apsAcl))) {
		assert.notEqual(name, TRAFFIC_GROUP);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((grp[kind] || {}).ubus)) assert.ok(!k.startsWith('luci.vantage.traffic '), `${name}.${kind}: ${k}`);
	}
	assert.ok(!grantedCalls().has(TRAFFIC_CALL));
	assert.ok(declared.has(TRAFFIC_CALL));
});

/* The dashboard's side in `srcs`: one declare of the object, in the
   dashboard, exactly TRAFFIC_DECLARE (this method, no parameters, so no
   argument can be sent; a request of its own), one call, without an
   argument, in TRAFFIC_ASK, which runs only where the probe's answer
   (TRAFFIC_PROBE, kept as canTraffic) is yes */
function trafficProblems(srcs) {
	const out = [];
	let declares = 0, calls = 0;
	for (const { file, text } of srcs) {
		const dash = file.endsWith('view/vantage/overview.js');
		for (const m of text.matchAll(/^.*\bobject\s*:\s*['"]luci\.vantage\.traffic\b.*$/gm)) {
			declares++;
			if (!dash || m[0] !== TRAFFIC_DECLARE) out.push(`${file}: ${m[0].trim()}`);
		}
		for (const m of text.matchAll(/\bcallTraffic\b(\s*\(([^)]*)\))?/g)) {
			const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index) + 1);
			if (line === TRAFFIC_DECLARE + '\n') continue;
			if (dash && TRAFFIC_ASK.endsWith('\n' + line) && text.includes(TRAFFIC_ASK) && m[2] === '') { calls++; continue; }
			out.push(`${file}: ${line.trim()}`);
		}
		/* the probe's answer: set once from it, read once, by TRAFFIC_ASK */
		const flags = [ ...text.matchAll(/^.*(?:\.canTraffic\b|\bcanTraffic\s*:).*$/gm) ].map(m => m[0].trim());
		if (dash) {
			if (!text.includes(TRAFFIC_PROBE)) out.push(`${file}: the probe is not the last of load()'s batch`);
			if (JSON.stringify(flags) !== JSON.stringify([
				'return { board: r[1] || {}, canWrite: r[2] === true, mdns: r[4], raw: r[5], canRdns: r[6] === true, crash: r[7], canTraffic: r[9] === true };',
				'if (slow && this.canTraffic && !this.trafficCall && !(now < this.trafficNext))',
				'this.canTraffic = data.canTraffic === true;'
			])) out.push(`${file}: canTraffic: ${flags.join(' | ')}`);
		}
		else if (flags.length) out.push(`${file}: canTraffic`);
	}
	if (declares !== 1 || calls !== 1) out.push(`${declares} declares of luci.vantage.traffic, ${calls} calls`);
	return out;
}

test('traffic: the dashboard declares the call once, without parameters, and calls it only for a login rpcd says holds the group', () => {
	assert.deepEqual(trafficProblems(sources), []);
	const view = sources.find(s => s.file.endsWith('view/vantage/overview.js')).text;
	assert.ok(view.includes('\n' + TRAFFIC_DECLARE + '\n'), 'the declare, a line of its own');
	assert.doesNotMatch(TRAFFIC_DECLARE, /\b(params|filter)\b/);
	assert.match(TRAFFIC_DECLARE, /, nobatch: true \}\);$/, 'a request of its own: no poll waits for a read');
	assert.equal([ ...view.matchAll(/callAccess\('access-group', 'luci-app-vantage-traffic', 'read'\)/g) ].length, 1, 'asked about once');
});

test('negative controls: another form, method, argument or place of the traffic call, or a call without the group, fails', () => {
	const DASH = 'view/vantage/overview.js';
	const edit = (from, to) => mutate(DASH, t => { assert.ok(t.includes(from), from); return t.replace(from, to); });
	const add = (file, code) => mutate(file, t => t + '\n' + code + '\n');
	for (const [ what, mutant, why ] of [
		[ 'a parameter', edit(TRAFFIC_DECLARE, TRAFFIC_DECLARE.replace("method: 'hosts',", "method: 'hosts', params: [ 'cmd' ],")), /overview\.js: var callTraffic = .*params/ ],
		[ 'another method under the name', edit(TRAFFIC_DECLARE, TRAFFIC_DECLARE.replace("'hosts'", "'reset'")), /overview\.js: var callTraffic = .*reset/ ],
		[ 'a second declare', add(DASH, "var callTraffic2 = rpc.declare({ object: 'luci.vantage.traffic', method: 'hosts' });"), /2 declares of luci\.vantage\.traffic/ ],
		[ 'a declare in a module', add('vantage/model.js', TRAFFIC_DECLARE), /model\.js: var callTraffic = / ],
		[ 'an argument', edit('this.trafficCall = callTraffic().then(', "this.trafficCall = callTraffic({ cmd: 'x' }).then("), /overview\.js: .*callTraffic\(\{ cmd/ ],
		[ 'a second call', add(DASH, 'L.resolveDefault(callTraffic(), null);'), /overview\.js: L\.resolveDefault\(callTraffic\(\), null\);/ ],
		[ 'called without the group', edit('if (slow && this.canTraffic && !this.trafficCall && !(now < this.trafficNext))', 'if (slow && !this.trafficCall && !(now < this.trafficNext))'), /0 calls|canTraffic: / ],
		[ 'in the poll\'s batch', edit(TRAFFIC_DECLARE, TRAFFIC_DECLARE.replace(', nobatch: true', '')), /overview\.js: var callTraffic = / ],
		[ 'the answer set elsewhere', add(DASH, 'self.canTraffic = true;'), /canTraffic: .*self\.canTraffic = true/ ],
		[ 'the probe moved', edit("\t\t\t\tL.resolveDefault(callAccess('access-group', 'luci-app-vantage-traffic', 'read'), false)\n", "\t\t\t\tL.resolveDefault(callAccess('access-group', 'luci-app-vantage-names', 'write'), false)\n"), /the probe is not the last/ ],
		[ 'the call passed on', add(DASH, 'var t = callTraffic;'), /overview\.js: var t = callTraffic;/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(trafficProblems(mutant).join('\n'), why, what);
	}
	/* the dashboard's groups granting it would leave nothing foreign to allow */
	const granting = JSON.parse(JSON.stringify(acl));
	granting[READ_GROUP].read.ubus['luci.vantage.traffic'] = [ 'hosts' ];
	assert.ok(pairs(granting[READ_GROUP].read.ubus).has(TRAFFIC_CALL), 'what the test above refuses');
});

/* The plugin's source rules: every line of code (comment lines left out)
   that mentions one of these names, as for the add-on (checkPins) */
const TRAFFIC_PINS = [
	/* files: the table and the switch read; its own directory and files, nothing else */
	[ '\\b(?:open|readfile|writefile|chmod|rename|mkdir|lstat|unlink)\\b', [
		'import { chmod, lstat, mkdir, open, readfile, rename, unlink, writefile } from \'fs\';',
		'let v = readfile(ACCT, 8);',
		'let st = lstat(DIR);',
		'mkdir(DIR, 0700);',
		'st = lstat(DIR);',
		'if (writefile(tmp, text) == length(text) && lstat(tmp)?.size === length(text) && chmod(tmp, 0600) && rename(tmp, file) === true)',
		'unlink(tmp);',
		'let text = readfile(DIR + \'/state.json\', MAX_STATE + 1), st = null;',
		'let text = readfile(DIR + \'/answer.json\', MAX_ANSWER), a = null;',
		'let acct = acct_on(), f = (acct !== false) ? open(TABLE, \'r\') : null;',
		'let lock = open(DIR + \'/lock\', \'a+\', 0600);'
	] ],
	[ '\\b(?:TABLE|ACCT|THEME|DIR)\\b', [
		'const TABLE = \'/proc/net/nf_conntrack\';',
		'const ACCT = \'/proc/sys/net/netfilter/nf_conntrack_acct\';',
		'const DIR = \'/var/run/vantage-traffic\';',
		'const THEME = \'vantage_theme\';    // read only: Low-power router, Client rates',
		'if (cursor().get(THEME, \'appearance\', \'power\') == \'low\')',
		'return (cursor().get(THEME, \'appearance\', \'rates\') == \'2\') ? FAST_MS : WINDOW_MS;',
		'let v = readfile(ACCT, 8);',
		'let st = lstat(DIR);',
		'mkdir(DIR, 0700);',
		'st = lstat(DIR);',
		'let tmp = DIR + \'/\' + name + \'.new\', file = DIR + \'/\' + name;',
		'let text = readfile(DIR + \'/state.json\', MAX_STATE + 1), st = null;',
		'let text = readfile(DIR + \'/answer.json\', MAX_ANSWER), a = null;',
		'let acct = acct_on(), f = (acct !== false) ? open(TABLE, \'r\') : null;',
		'let lock = open(DIR + \'/lock\', \'a+\', 0600);'
	] ],
	/* the directory: its own (a directory, not a link, root's, closed to others) or none */
	[ '\\bst(?:\\?)?\\.(?:type|mode|uid)\\b', [ 'return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);' ] ],
	/* writes: whole, 0600, then in place, of these two files only; what a
	   failed one left beside the file removed */
	[ '\\b(?:put|tmp)\\b', [
		'function put(name, text) {',
		'let tmp = DIR + \'/\' + name + \'.new\', file = DIR + \'/\' + name;',
		'if (writefile(tmp, text) == length(text) && lstat(tmp)?.size === length(text) && chmod(tmp, 0600) && rename(tmp, file) === true)',
		'unlink(tmp);',
		'return put(\'state.json\', join(\'\', [ { v: 3, at: now, flows, totals } ]));',
		'if (!r.saved || !put(\'answer.json\', text)) {'
	] ],
	/* One read at a time. Only the monotonic start and bounded retry
	   interval of a failed save can be written to the 0600 lock. */
	[ '\\b(?:lock|retry|RE_RETRY|truncate|write)\\b', [
		'const RE_RETRY = /^([0-9]{1,16}) ([0-9]{1,6})\\n$/;',
		'let lock = open(DIR + \'/lock\', \'a+\', 0600);',
		'if (!lock || lock.lock(\'xn\') !== true)',
		'lock.seek(0);',
		'let retry = match(lock.read(32) ?? \'\', RE_RETRY);',
		'if (retry && t0 >= int(retry[1]) && t0 - int(retry[1]) < min(int(retry[2]), MAX_EVERY_MS))',
		'if (lock.seek(0) && lock.truncate(0))',
		'lock.write(sprintf(\'%d %d\\n\', t0, max(WINDOW_MS, every)));'
	] ],
	[ '\\bcursor\\b', [
		'import { cursor } from \'uci\';',
		'if (cursor().get(THEME, \'appearance\', \'power\') == \'low\')',
		'return (cursor().get(THEME, \'appearance\', \'rates\') == \'2\') ? FAST_MS : WINDOW_MS;'
	] ],
	/* two read-only dumps, the neighbour tables of IPv4 and IPv6 */
	[ '\\b(?:rtnl|family)\\b', [
		'import * as rtnl from \'rtnl\';',
		'for (let family in [ rtnl.const.AF_INET, rtnl.const.AF_INET6 ]) {',
		'let dump = rtnl.request(rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family });'
	] ],
	/* the table: read line by line, closed, nothing else */
	[ '\\bf\\b', [
		'const RE_MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;',
		'function feed(f, neigh, now, stop, st) {',
		'for (let l = f.read(\'line\'); l; l = f.read(\'line\')) {',
		'let acct = acct_on(), f = (acct !== false) ? open(TABLE, \'r\') : null;',
		'if (f) {',
		'feed(f, neighbours(), t0, t0 + STOP_MS, st);',
		'f.close();'
	] ],
	/* the answer: a MAC and two counts a host, and the read's numbers */
	[ '\\bpush\\(out\\b|\\br\\.(?:st|acct|hosts)\\b', [
		'push(out, { mac: k, rx: totals[k][0], tx: totals[k][1] });',
		'v: 1, at: t0, took, every, slow: took * SLOW_FACTOR > win, low: win == LOW_MS, acct: r.acct,',
		'entries: r.st.entries, partial: r.st.partial, offloaded: r.st.offloaded, hw: r.st.hw,',
		'zeroed: r.st.zeroed, dropped: r.st.dropped, hosts: r.hosts'
	] ],
	/* rpcd's two questions: one method, which takes nothing; nothing read from its input */
	[ '\\b(?:ARGV|print)\\b', [
		'if (ARGV[0] == \'list\')',
		'print(\'{ "hosts": {} }\\n\');',
		'else if (ARGV[0] == \'call\' && ARGV[1] == \'hosts\')',
		'print(hosts() ?? \'{}\', \'\\n\');'
	] ]
];

function checkTrafficSource(src) {
	assert.ok(src.startsWith('#!/usr/bin/ucode -S\n'), 'an executable ucode script');
	const code = codeOf(src.replace(/^#![^\n]*\n/, ''), 'the traffic plugin');
	assert.deepEqual(linesWith(code, 'import'), [ 'import * as rtnl from \'rtnl\';', 'import { cursor } from \'uci\';', 'import { chmod, lstat, mkdir, open, readfile, rename, unlink, writefile } from \'fs\';' ]);
	/* unlink is pinned above (the temporary file only) */
	const word = /\b(system|popen|exec|require|loadfile|loadstring|include|render|symlink|rmdir|global|getenv|stdin|sleep|exit)\b/.exec(code);
	assert.equal(word, null, word && `"${word[1]}" is banned in the traffic plugin`);
	assert.doesNotMatch(code, /(^|[^.\w])call\s*\(/m, 'the call() builtin is banned in the traffic plugin');
	for (const name of [ 'TABLE', 'ACCT', 'THEME', 'DIR' ])
		assert.equal([ ...code.matchAll(new RegExp('\\b' + name + '\\s*=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	checkPins(src.replace(/^#![^\n]*\n/, ''), 'the traffic plugin', TRAFFIC_PINS);
}

test('traffic: the plugin answers the granted method, takes nothing, reads only what it lists, writes only its own state, runs nothing', () => {
	checkTrafficSource(trafficPlugin);
});

test('traffic: the plugin rules catch each breach', () => {
	const at = '\tlet acct = acct_on(), f = (acct !== false) ? open(TABLE, \'r\') : null;\n';
	assert.ok(trafficPlugin.includes(at), 'insertion point');
	const add = code => trafficPlugin.replace(at, at + '\t' + code + '\n');
	const swap = (from, to) => { assert.ok(trafficPlugin.includes(from), from); return trafficPlugin.replace(from, to); };
	const MUTANTS = {
		'another file written': add('writefile(\'/etc/config/vantage\', \'\');'),
		'a write past put': add('writefile(DIR + \'/hosts.txt\', \'\');'),
		'a second import': swap('import { cursor } from \'uci\';', 'import { cursor } from \'uci\';\nimport { connect } from \'ubus\';'),
		'its input read': swap('import { chmod, lstat, mkdir, open, readfile, rename, unlink, writefile } from \'fs\';', 'import { chmod, lstat, mkdir, open, readfile, rename, stdin, unlink, writefile } from \'fs\';'),
		'another file read': add('let pw = readfile(\'/etc/shadow\', 8);'),
		'the table opened for writing': swap('open(TABLE, \'r\')', 'open(TABLE, \'w\')'),
		'a shadowed path': add('let TABLE = \'/etc/shadow\';'),
		'a shadowed directory': add('let DIR = \'/tmp\';'),
		'the state elsewhere': swap('const DIR = \'/var/run/vantage-traffic\';', 'const DIR = \'/tmp/vantage-traffic\';'),
		'the directory open to others': swap('mkdir(DIR, 0700);', 'mkdir(DIR, 0755);'),
		'a directory others may enter taken': swap('return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);', 'return st?.type == \'directory\' && st.uid === 0;'),
		'a link taken': swap('return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);', 'return st?.type != \'file\' && st.uid === 0 && !(st.mode & 0077);'),
		'another account\'s directory taken': swap('return st?.type == \'directory\' && st.uid === 0 && !(st.mode & 0077);', 'return st?.type == \'directory\' && !(st.mode & 0077);'),
		'files others may read': swap('chmod(tmp, 0600)', 'chmod(tmp, 0644)'),
		'a lock file others may read': swap('open(DIR + \'/lock\', \'a+\', 0600)', 'open(DIR + \'/lock\', \'a+\')'),
		'flow data in the lock': swap('lock.write(sprintf(', 'lock.write(flows);\n\t\tlock.write(sprintf('),
		'no bound on the retry marker': swap('lock.read(32)', 'lock.read(\'all\')'),
		'a file written in place': swap('if (writefile(tmp, text) == length(text) && lstat(tmp)?.size === length(text) && chmod(tmp, 0600) && rename(tmp, file) === true)', 'if (writefile(file, text) == length(text) && chmod(file, 0600))'),
		'a file put in place without its size checked': swap(' && lstat(tmp)?.size === length(text)', ''),
		'another file removed': add('unlink(DIR + \'/../vantage\');'),
		'the file removed, not what is beside it': swap('unlink(tmp);', 'unlink(file);'),
		'a third file': swap('if (!r.saved || !put(', 'put(\'flows.json\', sprintf(\'%J\', flows));\n\tif (!r.saved || !put('),
		'the entries in the answer file': swap('put(\'answer.json\', text)', 'put(\'answer.json\', sprintf(\'%J\', flows))'),
		'the state read unbounded': swap('readfile(DIR + \'/state.json\', MAX_STATE + 1)', 'readfile(DIR + \'/state.json\')'),
		'no lock': swap('if (!lock || lock.lock(\'xn\') !== true)', 'if (!lock)'),
		'the switch read unbounded': swap('readfile(ACCT, 8)', 'readfile(ACCT)'),
		'the switch turned on': add('writefile(ACCT, \'1\');'),
		'a program': add('system([ \'/sbin/reboot\' ]);'),
		'the call builtin': add('call(print, null, null, \'x\');'),
		'a builtin by name': add('global[\'sys\' + \'tem\'](\'reboot\');'),
		'code from text': add('loadstring(\'return 1\')();'),
		'the theme config written': swap('if (cursor().get(THEME, \'appearance\', \'power\') == \'low\')', 'let c = cursor(); c.set(THEME, \'appearance\', \'power\', \'low\'); c.commit(THEME);\n\tif (false)'),
		'another theme option read': swap('\'rates\') == \'2\'', '\'units\') == \'2\''),
		'a theme option by a name it is handed': add('let w = cursor().get(THEME, \'appearance\', opt);'),
		'another config read': add('let lan = cursor().get(\'network\', \'lan\', \'ipaddr\');'),
		'the cursor by reference': add('let mk = cursor;'),
		'a netlink write': swap('rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP', 'rtnl.const.RTM_DELNEIGH, rtnl.const.NLM_F_DUMP'),
		'another netlink request': add('rtnl.request(rtnl.const.RTM_NEWNEIGH, 0, {});'),
		'the bridge table dumped': swap('[ rtnl.const.AF_INET, rtnl.const.AF_INET6 ]', '[ rtnl.const.AF_INET, rtnl.const.AF_BRIDGE ]'),
		'rtnl by reference': add('let nl = rtnl;'),
		'a remote address in the answer': swap('push(out, { mac: k, rx: totals[k][0], tx: totals[k][1] });', 'push(out, { mac: k, rx: totals[k][0], tx: totals[k][1], peers: totals[k][3] });'),
		'the entries in the answer': swap('zeroed: r.st.zeroed, dropped: r.st.dropped, hosts: r.hosts', 'zeroed: r.st.zeroed, dropped: r.st.dropped, hosts: r.hosts, flows'),
		'an argument taken': swap('print(\'{ "hosts": {} }\\n\');', 'print(\'{ "hosts": { "cmd": "string" } }\\n\');'),
		'a second method': swap('else if (ARGV[0] == \'call\' && ARGV[1] == \'hosts\')', 'else if (ARGV[0] == \'call\' && (ARGV[1] == \'hosts\' || ARGV[1] == \'flows\'))'),
		'the handle written': add('f?.write(\'x\');'),
		'the handle passed on': add('let g = f;'),
		'no first line': trafficPlugin.replace(/^#![^\n]*\n/, '')
	};
	for (const [ name, src ] of Object.entries(MUTANTS)) {
		assert.notEqual(src, trafficPlugin, name + ': the mutation applies');
		assert.throws(() => checkTrafficSource(src), assert.AssertionError, name);
	}
});

/* ------------------------------------------ luci-app-vantage-tailscale */

const TAILNET_PKG = path.resolve(process.env.VANTAGE_TAILSCALE_PKG || path.join(__dirname, '..', 'luci-app-vantage-tailscale'));
const tailnetFile = rel => fs.readFileSync(path.join(TAILNET_PKG, rel), 'utf8');
const TAILNET_GROUP = 'vantage-tile-tailnet';
const TAILNET_OBJECT = 'vantage.tile.tailnet';
const tailnetAcl = JSON.parse(tailnetFile('root/usr/share/rpcd/acl.d/vantage-tile-tailnet.json'));
const tailnetInit = tailnetFile('root/etc/init.d/vantage-tailnet');
const tailnetMakefile = tailnetFile('Makefile');
/* the package's files, by path under root/ */
const tailnetFiles = (function walk(dir, out) {
	for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
		const p = path.join(dir, e.name);
		if (e.isDirectory()) walk(p, out); else out.push(path.relative(path.join(TAILNET_PKG, 'root'), p));
	}
	return out;
})(path.join(TAILNET_PKG, 'root'), []).sort();
const tailnetService = tailnetFile('root/usr/libexec/vantage/tailnet');
const tailnetModule = tailnetFile('root/usr/share/ucode/vantage/tailnet.uc');

test('tailscale: one group, vantage.tile.tailnet status to read, named as a provider\'s; no other group of Vantage grants it', () => {
	assert.deepEqual(Object.keys(tailnetAcl), [ TAILNET_GROUP ]);
	const g = tailnetAcl[TAILNET_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read' ]);
	assert.deepEqual(g.read, { ubus: { [TAILNET_OBJECT]: [ 'status' ] } });
	assert.match(g.description, /no login link, no keys/);
	/* the dashboard asks it as any provider: an object of TILE_OBJ's form, granted by its own group */
	assert.match(TAILNET_OBJECT, new RegExp(TILE_OBJ_LINE.slice('var TILE_OBJ = /'.length, -2)));
	assert.equal(TAILNET_GROUP, 'vantage-tile-' + TAILNET_OBJECT.slice('vantage.tile.'.length));
	for (const [ name, grp ] of Object.entries(acl).concat(Object.entries(apsAcl), Object.entries(trafficAcl))) {
		assert.notEqual(name, TAILNET_GROUP);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((grp[kind] || {}).ubus)) assert.ok(!k.startsWith(TAILNET_OBJECT + ' '), `${name}.${kind}: ${k}`);
	}
	assert.ok(!grantedCalls().has(TAILNET_OBJECT + ' status'));
});

/* No account but root publishes the object, and nothing signals ubusd:
   no rule of ubusd's among the package's files, no user in the init
   script, no kill of any kind there or in the service and module, and
   in the removal script one hangup, rpcd's */
const TAILNET_POSTRM_KILL = '[ "$${1:-}" = upgrade ] || [ "$${PKG_UPGRADE:-}" = 1 ] || killall -HUP rpcd 2>/dev/null';
function tailnetPostrm(makefile) {
	const m = /^define Package\/luci-app-vantage-tailscale\/postrm\n([\s\S]*?)\nendef$/m.exec(makefile);
	assert.ok(m, 'the removal script');
	return m[1];
}
function checkTailnetPackage(p) {
	assert.deepEqual(p.files.filter(f => /^usr\/share\/acl\.d\//.test(f)), [], 'no rule of ubusd\'s');
	const init = p.init.split('\n').filter(l => !/^\s*#/.test(l));
	assert.deepEqual(init.filter(l => /\b(?:user|group|ubusd|kill|killall|pkill|HUP|SIG\w+)\b|procd_add_jail|-[0-9]+\b/.test(l)), [], 'the init script: no user, no signal');
	const rm = tailnetPostrm(p.makefile).split('\n').filter(l => !/^\s*#/.test(l));
	assert.deepEqual(rm.filter(l => /\b(?:ubusd|kill|killall|pkill|HUP|SIG\w+)\b/.test(l)).map(l => l.trim()), [ TAILNET_POSTRM_KILL ], 'the removal: rpcd\'s hangup alone');
	for (const [ what, src ] of [ [ 'service', p.service ], [ 'module', p.module ] ])
		assert.doesNotMatch(codeOf(src.replace(/^#![^\n]*\n/, ''), 'the Tailscale ' + what), /\b(?:ubusd|kill|signal|setuid|setgid)\b/, 'the ' + what + ': no signal, no account');
}

test('tailscale: the service runs as root without a rule of ubusd\'s, and nothing of the package signals ubusd', () => {
	const p = { files: tailnetFiles, init: tailnetInit, makefile: tailnetMakefile, service: tailnetService, module: tailnetModule };
	checkTailnetPackage(p);
	assert.deepEqual(tailnetInit.split('\n').filter(l => /\bprocd_set_param\b/.test(l)).map(l => l.trim()).filter(l => /^procd_set_param (?:command|user)\b/.test(l)),
		[ 'procd_set_param command /usr/libexec/vantage/tailnet' ]);
	const MUTANTS = {
		'a ubusd rule back': Object.assign({}, p, { files: p.files.concat('usr/share/acl.d/vantage-tailnet.json').sort() }),
		'a user of its own': Object.assign({}, p, { init: p.init.replace('\tprocd_set_param command', '\tprocd_set_param user nobody\n\tprocd_set_param command') }),
		'a hangup to ubusd at start': Object.assign({}, p, { init: p.init.replace('start_service() {\n', 'start_service() {\n\tkillall -HUP ubusd 2>/dev/null\n') }),
		'a signal to ubusd by number': Object.assign({}, p, { init: p.init.replace('start_service() {\n', 'start_service() {\n\tkill -1 "$(pidof ubusd)"\n') }),
		'a procd jail (an account and ubus rules of its own)': Object.assign({}, p, { init: p.init.replace('\tprocd_close_instance', '\tprocd_add_jail tailnet ubus\n\tprocd_close_instance') }),
		'a hangup to ubusd at removal': Object.assign({}, p, { makefile: p.makefile.replace('killall -HUP rpcd 2>/dev/null', 'killall -HUP ubusd 2>/dev/null; killall -HUP rpcd 2>/dev/null') }),
		'ubusd signalled by number at removal': Object.assign({}, p, { makefile: p.makefile.replace('\nexit 0\nendef', '\nkillall -1 ubusd\nexit 0\nendef') }),
		'a signal from the service': Object.assign({}, p, { service: p.service.replace('uloop.run();', 'system(\'killall -HUP ubusd\');\nuloop.run();') })
	};
	for (const [ name, m ] of Object.entries(MUTANTS)) {
		assert.notDeepEqual(m, p, name + ': the mutation applies');
		assert.throws(() => checkTailnetPackage(m), assert.AssertionError, name);
	}
});

/* The service's lines that mention these names (comment lines left out):
   one object published, its one method, which takes nothing; the tile
   made by the module of one read; its timer */
const TAILNET_SERVICE_PINS = [
	[ '\\b(?:publish|connect|ubus)\\b', [
		'import { connect } from \'ubus\';',
		'let ubus = connect();',
		'if (!ubus || !ubus.publish(\'vantage.tile.tailnet\', {'
	] ],
	[ '\\b(?:read|tile)\\s*\\(|\\bvantage\\.tailnet\\b', [ 'import { read, tile } from \'vantage.tailnet\';', 'last = tile(read());' ] ],
	[ '\\b(?:args|req|call)\\b', [ 'call: function(req) {', 'args: { ubus_rpc_session: \'\' }' ] ],
	[ '\\buloop\\b', [ 'import * as uloop from \'uloop\';', 'uloop.init();', 'ticker = uloop.timer(READ_MS, tick);', 'uloop.run();' ] ],
	[ '\\blast\\b', [ 'let last = null, at = null, viewed = null, ticker = null;', 'last = tile(read());', 'return last;' ] ]
];
function checkTailnetService(src) {
	assert.ok(src.startsWith('#!/usr/bin/ucode -S\n'), 'strict ucode');
	const code = codeOf(src.replace(/^#![^\n]*\n/, ''), 'the Tailscale service');
	assert.deepEqual(linesWith(code, 'import'), [ 'import * as uloop from \'uloop\';', 'import { connect } from \'ubus\';', 'import { read, tile } from \'vantage.tailnet\';' ]);
	const word = /\b(system|popen|exec|require|loadfile|loadstring|include|render|global|getenv|stdin|sleep|open|readfile|writefile|unlink|rename|mkdir|chmod|symlink|rmdir|cursor|socket|process|subscribe|listener|event|send|defer)\b/.exec(code);
	assert.equal(word, null, word && `"${word[1]}" is banned in the Tailscale service`);
	assert.doesNotMatch(code, /(^|[^.\w])call\s*\(/m, 'the call() builtin is banned in the Tailscale service');
	checkPins(src.replace(/^#![^\n]*\n/, ''), 'the Tailscale service', TAILNET_SERVICE_PINS);
}

/* The module's: the one socket, tailscaled's; the one request, sent once;
   every bound; and every line that reads a field of tailscaled's status,
   each of the fields the tile shows */
const TAILNET_REQUEST = 'const REQUEST = \'GET /localapi/v0/status HTTP/1.0\\r\\nHost: local-tailscaled.sock\\r\\n\\r\\n\';';
const TAILNET_FIELDS = [ 'BackendState', 'DNSName', 'ExitNodeOption', 'ExitNodeStatus', 'Health', 'HostName', 'ID', 'Online', 'Peer', 'PrimaryRoutes', 'Relay', 'Self', 'ShareeNode', 'TailscaleIPs' ];
const TAILNET_MODULE_PINS = [
	[ '\\bsocket\\b', [
		'import * as socket from \'socket\';',
		'return s.setopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, tv) === true && s.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, tv) === true;',
		'let t0 = now_ms(), s = socket.create(socket.AF_UNIX, socket.SOCK_STREAM);',
		'let e = socket.error(true);'
	] ],
	[ '\\bs\\.', [
		'return s.setopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, tv) === true && s.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, tv) === true;',
		'let fail = (e) => { s.close(); return { error: (left() <= 1) ? \'time\' : e }; };',
		'if (s.connect(SOCK) !== true) {',
		'if (s.send(REQUEST) !== length(REQUEST))',
		'let ms = left(), part = (ms > 0 && wait(s, ms)) ? s.recv(CHUNK) : null;',
		's.close();'
	] ],
	[ '\\b(?:SOCK|REQUEST)\\b', [
		'const SOCK = \'/var/run/tailscale/tailscaled.sock\';',
		TAILNET_REQUEST,
		'if (s.connect(SOCK) !== true) {',
		'if (s.send(REQUEST) !== length(REQUEST))'
	] ],
	[ '\\b(?:BUDGET_MS|MAX_REPLY|MAX_HEAD)\\b', [
		'const BUDGET_MS = 1500;           // the dashboard waits 2 s for a tile',
		'const MAX_REPLY = 1048576;        // bytes read: a peer takes 1 to 2 KiB of it',
		'const MAX_HEAD = 4096;            // bytes of the status line and headers',
		'let left = () => BUDGET_MS - (now_ms() - t0);',
		'if (!wait(s, BUDGET_MS))',
		'if (length(text) > MAX_REPLY)',
		'if (end < 0 || end > MAX_HEAD)'
	] ],
	[ '\\.(?:' + TAILNET_FIELDS.join('|') + ')\\b', [
		'let d = (type(n.DNSName) == \'string\') ? split(n.DNSName, \'.\')[0] : null;',
		'return formed(n.HostName, RE_LABEL) ? n.HostName : null;',
		'let a = addrs(n.TailscaleIPs), r = filter([ name(n), a[0], a[1] ], (x) => x != null);',
		'if (st.BackendState !== \'Running\') {',
		'let s = ((type(st.BackendState) == \'string\') ? STATES[st.BackendState] : null) ?? UNKNOWN;',
		'let self = (type(st.Self) == \'object\') ? st.Self : {};',
		'let exit = (type(st.ExitNodeStatus) == \'object\' && type(st.ExitNodeStatus.ID) == \'string\') ? st.ExitNodeStatus : null;',
		'for (let k, p in (type(st.Peer) == \'object\') ? st.Peer : {}) {',
		'if (type(p) != \'object\' || p.ShareeNode === true)',
		'if (exit && p.ID === exit.ID)',
		'if (p.Online !== true)',
		'let pr = routes(p.PrimaryRoutes);',
		'let warnings = (type(st.Health) == \'array\') ? length(st.Health) : 0;',
		'let relay = formed(self.Relay, RE_REGION) ? self.Relay : null;',
		'let served = routes(self.PrimaryRoutes);',
		'if (exit.Online !== true)',
		'let out = { ...head, state: (warnings || (exit && exit.Online !== true)) ? \'warn\' : \'ok\', items };',
		'if (exit && exit.Online !== true)',
		'else if (self.ExitNodeOption === true)'
	] ],
	/* a form holds from end to end, past a NUL too, where match() stops */
	[ '\\bformed\\b|\\bre\\b', [
		'function formed(s, re) {',
		'return type(s) == \'string\' && index(s, \'\\x00\') < 0 && !!match(s, re);',
		'if (formed(d, RE_LABEL))',
		'return formed(n.HostName, RE_LABEL) ? n.HostName : null;',
		'let relay = formed(self.Relay, RE_REGION) ? self.Relay : null;'
	] ],
	[ '\\bRE_(?:LABEL|REGION|PREFIX)\\b', [
		'const RE_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;',
		'const RE_REGION = /^[a-z0-9-]{1,16}$/;',
		'const RE_PREFIX = /^([0-9A-Fa-f.:]{2,45})\\/([0-9]{1,3})$/;',
		'if (formed(d, RE_LABEL))',
		'return formed(n.HostName, RE_LABEL) ? n.HostName : null;',
		'let m = (type(r) == \'string\') ? match(r, RE_PREFIX) : null, b = m ? iptoarr(m[1]) : null, bits = m ? int(m[2]) : 0;',
		'let relay = formed(self.Relay, RE_REGION) ? self.Relay : null;'
	] ]
];
/* what the module reads of an object by a capitalised name (tailscaled's fields) or by a computed member, strings blanked */
function tailnetMembers(code) {
	const bare = code.replace(/'(?:[^'\\\n]|\\.)*'/g, '\'\'');
	return {
		/* the socket module's constants aside */
		fields: [ ...new Set([ ...bare.matchAll(/(?<!\bsocket)(?:\?\.|\.)([A-Z]\w*)/g) ].map(m => m[1])) ].sort(),
		computed: [ ...new Set([ ...bare.matchAll(/(?<=[\w)\]])(?:\?\.)?\[([^\[\]]*)\]/g) ].map(m => m[1])) ].sort()
	};
}
function checkTailnetModule(src) {
	const code = codeOf(src, 'the Tailscale module');
	assert.match(src, /^'use strict';$/m);
	assert.deepEqual(linesWith(code, 'import'), [ 'import * as socket from \'socket\';' ]);
	const word = /\b(system|popen|exec|require|loadfile|loadstring|include|render|global|getenv|stdin|sleep|open|readfile|writefile|unlink|rename|mkdir|chmod|symlink|rmdir|cursor|listen|bind|accept|sendmsg|write|AuthURL)\b/.exec(code);
	assert.equal(word, null, word && `"${word[1]}" is banned in the Tailscale module`);
	assert.doesNotMatch(code, /(^|[^.\w])call\s*\(/m, 'the call() builtin is banned in the Tailscale module');
	for (const name of [ 'SOCK', 'REQUEST', 'BUDGET_MS', 'MAX_REPLY', 'MAX_HEAD' ])
		assert.equal([ ...code.matchAll(new RegExp('\\b' + name + '\\s*(?:[-+*/%&|^]|<<|>>|\\?\\?)?=(?!=)', 'g')) ].length, 1, name + ' is defined once and never assigned');
	assert.equal((code.match(/\.send\(/g) || []).length, 1, 'one send');
	const m = tailnetMembers(code);
	assert.deepEqual(m.fields, TAILNET_FIELDS, 'the fields of tailscaled\'s status it reads');
	assert.deepEqual(m.computed, [ '0', '1', '2', '3', '4', 'r?.error', 'st.BackendState' ], 'members it reads by a computed name');
	checkPins(src, 'the Tailscale module', TAILNET_MODULE_PINS);
}

test('tailscale: the service publishes its one object and method, which takes nothing, and answers the module\'s tile; the module sends one GET to tailscaled\'s socket, bounded, and reads only the fields the tile shows', () => {
	checkTailnetService(tailnetService);
	checkTailnetModule(tailnetModule);
});

test('tailscale: the service and module rules catch each breach', () => {
	const at = (src, line) => { assert.ok(src.includes(line), line); return code => src.replace(line, line + '\n\t' + code); };
	const swap = src => (from, to) => { assert.ok(src.includes(from), from); return src.replace(from, to); };
	const svcAdd = at(tailnetService, '\t\t\tviewed = now();\n'), svc = swap(tailnetService);
	const SERVICE = {
		'a second object': svc('uloop.run();', 'ubus.publish(\'tailnet\', { up: { call: () => 1 } });\nuloop.run();'),
		'a method that takes something': svc('args: { ubus_rpc_session: \'\' }', 'args: { ubus_rpc_session: \'\', cmd: \'\' }'),
		'a second method': svc('\t\targs: { ubus_rpc_session: \'\' }\n\t}\n', '\t\targs: { ubus_rpc_session: \'\' }\n\t},\n\tset: { call: function(req) { return {}; } }\n'),
		'another object\'s name': svc('ubus.publish(\'vantage.tile.tailnet\'', 'ubus.publish(\'vantage.tile.dns\''),
		'a ubus call': svcAdd('ubus.call(\'system\', \'reboot\', {});'),
		'a program': svcAdd('system(\'reboot\');'),
		'the call builtin': svcAdd('call(print, null, null, \'x\');'),
		'a file': svcAdd('readfile(\'/etc/shadow\');'),
		'the socket itself': svc('import { connect } from \'ubus\';', 'import { connect } from \'ubus\';\nimport * as socket from \'socket\';'),
		'the status kept whole': svc('last = tile(read());', 'last = read();'),
		'its input read': svcAdd('let x = req.args.cmd;'),
		'an argument handed to the read': svc('last = tile(read());', 'last = tile(read(viewed));'),
		'no first line': tailnetService.replace(/^#![^\n]*\n/, '')
	};
	for (const [ name, src ] of Object.entries(SERVICE)) {
		assert.notEqual(src, tailnetService, name + ': the mutation applies');
		assert.throws(() => checkTailnetService(src), assert.AssertionError, name);
	}
	const modAdd = at(tailnetModule, '\tlet warnings = (type(st.Health) == \'array\') ? length(st.Health) : 0;\n'), mod = swap(tailnetModule);
	const MODULE = {
		'a second request': mod('\tif (s.send(REQUEST) !== length(REQUEST))\n', '\ts.send(\'PATCH /localapi/v0/prefs HTTP/1.0\\r\\n\\r\\n\');\n\tif (s.send(REQUEST) !== length(REQUEST))\n'),
		'another request': mod(TAILNET_REQUEST, TAILNET_REQUEST.replace('GET /localapi/v0/status', 'POST /localapi/v0/login-interactive')),
		'the prefs read': mod(TAILNET_REQUEST, TAILNET_REQUEST.replace('/status', '/prefs')),
		'an Origin': mod(TAILNET_REQUEST, TAILNET_REQUEST.replace('Host: local-tailscaled.sock', 'Host: local-tailscaled.sock\\r\\nOrigin: http://192.0.2.1')),
		'another socket': mod('const SOCK = \'/var/run/tailscale/tailscaled.sock\';', 'const SOCK = \'/tmp/other.sock\';'),
		'a socket path assigned': modAdd('SOCK = \'/tmp/other.sock\';'),
		'no time limit': mod('\tif (!wait(s, BUDGET_MS))\n\t\treturn fail(\'bad\');\n', ''),
		'a longer one': mod('const BUDGET_MS = 1500;', 'const BUDGET_MS = 30000;'),
		'an unbounded read': mod('\t\tif (length(text) > MAX_REPLY)\n\t\t\treturn fail(\'big\');\n', ''),
		'a listener': modAdd('let l = socket.listen(\'/tmp/x.sock\');'),
		'the login link': modAdd('let link = st.AuthURL;'),
		'a field by a computed name': modAdd('let link = st[\'Auth\' + \'URL\'];'),
		'another field': modAdd('let ends = self.Addrs;'),
		'the health text': mod('let warnings = (type(st.Health) == \'array\') ? length(st.Health) : 0;', 'let warnings = (type(st.Health) == \'array\') ? length(st.Health) : 0, why = st.Health;'),
		'any host name': mod('return formed(n.HostName, RE_LABEL) ? n.HostName : null;', 'return n.HostName;'),
		'a name with more behind a NUL': mod('index(s, \'\\x00\') < 0 && ', ''),
		'a looser label': mod('const RE_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;', 'const RE_LABEL = /^.+$/;'),
		'a file read': modAdd('let x = readfile(\'/etc/tailscale/tailscaled.state\');'),
		'an import': mod('import * as socket from \'socket\';', 'import * as socket from \'socket\';\nimport { readfile } from \'fs\';'),
		'a program': modAdd('system(\'tailscale up\');')
	};
	for (const [ name, src ] of Object.entries(MODULE)) {
		assert.notEqual(src, tailnetModule, name + ': the mutation applies');
		assert.throws(() => checkTailnetModule(src), assert.AssertionError, name);
	}
});

/* ------------------------------------------- luci-app-vantage-updater */

const UPDATER_PKG = path.resolve(process.env.VANTAGE_UPDATER_PKG || path.join(__dirname, '..', 'luci-app-vantage-updater'));
const updaterFile = rel => fs.readFileSync(path.join(UPDATER_PKG, rel), 'utf8');
const UPDATER_GROUP = 'luci-app-vantage-updater';
const UPDATER_OBJECT = 'luci.vantage.updater';
const updaterAcl = JSON.parse(updaterFile('root/usr/share/rpcd/acl.d/luci-app-vantage-updater.json'));
const updaterMenu = JSON.parse(updaterFile('root/usr/share/luci/menu.d/luci-app-vantage-updater.json'));
const updaterView = updaterFile('htdocs/luci-static/resources/view/vantage/updater.js');
const updaterModule = updaterFile('root/usr/share/ucode/vantage/updater.uc');
const updaterPlugin = updaterFile('root/usr/libexec/rpcd/luci.vantage.updater');
const updaterWorker = updaterFile('root/usr/libexec/vantage/updater-worker');
const updaterMakefile = updaterFile('Makefile');

test('updater: one admin-only group, only upgrade accepts a confirmation ID, menu gated, and no other Vantage group grants it', () => {
	assert.deepEqual(Object.keys(updaterAcl), [ UPDATER_GROUP ]);
	const g = updaterAcl[UPDATER_GROUP];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'read', 'write' ]);
	assert.deepEqual(g.read, { ubus: { [UPDATER_OBJECT]: [ 'status' ] } });
	assert.deepEqual(g.write, { ubus: { [UPDATER_OBJECT]: [ 'check', 'upgrade' ] } });
	assert.match(g.description, /administrators only/);
	assert.deepEqual(Object.keys(updaterMenu), [ 'admin/system/vantage_updater' ]);
	const entry = updaterMenu['admin/system/vantage_updater'];
	assert.deepEqual(entry.action, { type: 'view', path: 'vantage/updater' });
	assert.deepEqual(entry.depends, { acl: [ UPDATER_GROUP ] });
	/* the view declares exactly the three granted calls, only upgrade echoes the ID */
	const decls = [ ...updaterView.matchAll(/rpc\.declare\(\{([^}]*)\}\)/g) ].map(m => {
		const obj = /object:\s*'([^']+)'/.exec(m[1]), meth = /method:\s*'([^']+)'/.exec(m[1]);
		assert.ok(obj && meth);
		const params = meth[1] === 'upgrade' ? "params: [ 'confirmation' ], " : '';
		assert.equal(m[0], `rpc.declare({ object: 'luci.vantage.updater', method: '${meth[1]}', ${params}reject: true })`);
		return obj[1] + ' ' + meth[1];
	});
	assert.deepEqual(decls.sort(), [ UPDATER_OBJECT + ' check', UPDATER_OBJECT + ' status', UPDATER_OBJECT + ' upgrade' ]);
	for (const [ name, grp ] of Object.entries(acl).concat(Object.entries(apsAcl), Object.entries(trafficAcl), Object.entries(tailnetAcl))) {
		assert.notEqual(name, UPDATER_GROUP);
		for (const kind of [ 'read', 'write' ])
			for (const k of pairs((grp[kind] || {}).ubus)) assert.ok(!k.startsWith(UPDATER_OBJECT + ' '), `${name}.${kind}: ${k}`);
	}
	assert.ok(!grantedCalls().has(UPDATER_OBJECT + ' status'));
	assert.ok(!grantedCalls().has(UPDATER_OBJECT + ' check'));
	assert.ok(!grantedCalls().has(UPDATER_OBJECT + ' upgrade'));
});

function checkUpdaterModule(src) {
	const code = codeOf(src, 'the updater shared module');
	assert.match(src, /^'use strict';$/m);
	assert.deepEqual(linesWith(code, 'import'), [], 'imports nothing');
	const banned = /\b(system|popen|exec|require|loadfile|loadstring|include|render|global|getenv|stdin|open|readfile|writefile|unlink|rename|mkdir|chmod|symlink|rmdir|cursor|connect|socket|eval)\b/.exec(code);
	assert.equal(banned, null, banned && `"${banned[1]}" is banned in updater.uc`);
	assert.ok(src.includes('const RE_PKG = /^luci-(theme|app|i18n)-vantage(-[a-z0-9]+)*$/;\n'), 'exact package allowlist');
	assert.ok(src.includes('return type(v) == \'string\' && index(v, "\\x00") < 0;\n'), 'NUL byte guard');
}

/* Runs a command in a session of its own, ends the whole session when its
   time is up, and keeps no more output than it may (tests/updater.test.js runs it
   with real processes). argv reaches it as
   "$@" alone. */
const UPDATER_RUN_SH = `const RUN_SH = 's=$1 log=$2 left=$3 lp=$4 out=$5 max=$6 op=$7; shift 7; ' +
	'keep() { dd bs=1 count="$2" 2>/dev/null >>"$1"; cat >/dev/null; rm -f "$3"; }; ' +
	'while kill -0 $$ 2>/dev/null; do [ $((s -= 1)) -ge 0 ] || kill -9 0; sleep 1; done </dev/null >/dev/null 2>&1 & ' +
	'mkfifo -m 600 "$lp" 2>>"$log" || exit 125; keep "$log" "$left" "$lp" <"$lp" & ' +
	'[ -n "$out" ] || exec "$@" >"$lp" 2>&1; ' +
	'mkfifo -m 600 "$op" 2>>"$log" || exit 125; keep "$out" "$max" "$op" <"$op" & ' +
	'exec "$@" >"$op" 2>"$lp"';
`;
/* Names of /tmp itself, and no directory entered. */
const UPDATER_CLEAR = `function clear_luci_cache() {
	for (let name in (lsdir(LUCI_TMP) ?? [])) {
		let p = LUCI_TMP + '/' + name;
		if (match(name, RE_INDEXCACHE) && lstat(p)?.type == 'file')
			unlink(p);
	}
}
`;
/* Every file made, read or removed: a new one is root's alone from the
   start ('x', 0600), and no descriptor passes to what is started ('e'),
   the lock's least of all. */
const UPDATER_FILES = {
	plugin: {
		open: [
			"let f = open(tmp, 'wxe', 0600);",
			"let f = open(DIR + '/log', 're');",
			"let f = open(DIR + '/lock', 're');",
			"let lock = open(DIR + '/lock', 'ae', 0600);",
			"lock = open(DIR + '/lock', 'ae', 0600);"
		],
		unlink: [ 'unlink(tmp);', 'unlink(tmp);' ],
		rename: [ 'if (f && lstat(tmp)?.size === length(text) && rename(tmp, file) === true)' ],
		readfile: [
			"return updater.inventory(mgr, readfile((mgr == 'apk') ? APK_DB : OPKG_DB, updater.MAX_DB_BYTES + 1));"
		]
	},
	worker: {
		open: [
			"return open(DIR + '/' + name, 'wxe', 0600);",
			"let f = open(DIR + '/log', 'ae', 0600);",
			"let lock = open(DIR + '/lock', 'ae', 0600);"
		],
		unlink: [
			"unlink(DIR + '/' + name);",
			"unlink(DIR + '/' + tmp);",
			"unlink(pipes + '.log');",
			"unlink(pipes + '.out');",
			'unlink(out);',
			'unlink(p);',
			"unlink(DIR + '/upgrading');"
		],
		rename: [ "if (f && lstat(DIR + '/' + tmp)?.size === length(text) && rename(DIR + '/' + tmp, DIR + '/' + name) === true)" ],
		readfile: [
			"return updater.inventory(mgr, readfile((mgr == 'apk') ? APK_DB : OPKG_DB, updater.MAX_DB_BYTES + 1));"
		]
	}
};

function checkUpdaterExec(src, kind) {
	assert.ok(src.startsWith('#!/usr/bin/ucode\n'), kind + ': shebang');
	assert.match(src, /^'use strict';$/m);
	const code = codeOf(src.replace(/^#![^\n]*\n/, ''), 'the updater ' + kind);
	assert.deepEqual(linesWith(code, 'import'), [
		kind === 'plugin'
			? "import { access, lsdir, lstat, mkdir, open, readfile, rename, stdin, unlink } from 'fs';"
			: "import { access, lsdir, lstat, mkdir, open, readfile, rename, unlink } from 'fs';",
		"import * as updater from 'vantage.updater';"
	], kind + ': pinned imports');
	const banned = /\b(popen|require|loadfile|loadstring|include|render|global|getenv|cursor|connect|socket|eval|wget|curl|uclient-fetch)\b/.exec(code);
	assert.equal(banned, null, banned && `"${banned[1]}" is banned in updater ${kind}`);
	assert.doesNotMatch(code, /--allow-untrusted|--force-|--no-check-certificate|--check-certificate=false/, kind + ': never bypasses signature verification');
	assert.ok(src.includes("const APK = '/usr/bin/apk';\n"), kind + ': fixed APK path');
	assert.ok(src.includes("const OPKG = '/bin/opkg';\n"), kind + ': fixed OPKG path');
	assert.ok(src.includes("const SH = '/bin/sh';\n"), kind + ': fixed SH path');
	assert.ok(src.includes("const DIR = '/var/run/vantage-updater';\n"), kind + ': fixed DIR path');
	const dirChecks = src.split("return st?.type == 'directory' && st.uid === 0 && !(st.mode & 0077);\n").length - 1;
	assert.equal(dirChecks, kind === 'plugin' ? 2 : 1, kind + ': every dir check enforces root 0700');
	assert.deepEqual(linesWith(code, 'stdin'), kind === 'plugin' ? [
		"import { access, lsdir, lstat, mkdir, open, readfile, rename, stdin, unlink } from 'fs';",
		'let text = stdin.read(513);'
	] : [], 'only the plugin reads one bounded request');
	for (const fn of [ 'open', 'unlink', 'rename' ])
		assert.deepEqual(linesWith(code, fn).filter(l => !l.startsWith('import ')), UPDATER_FILES[kind][fn], kind + ': every ' + fn + '()');
	for (const line of UPDATER_FILES[kind].readfile)
		assert.ok(code.includes(line), kind + ': one byte over the limit tells a whole database from a part');
	if (kind === 'plugin') {
		assert.equal(code.split("if (inv.state != 'complete')").length - 1, 1, 'no upgrade from part of the package database');
		assert.ok(code.includes("confirmation: (running || inv.state != 'complete') ? null : confirmation(st, mgr, diff, now),"), 'nor a confirmation');
		assert.ok(src.includes("const WORKER = '/usr/libexec/vantage/updater-worker';\n"), 'fixed worker path');
		assert.ok(src.includes("const LAUNCH_SH = '\"$1\" \"$2\" </dev/null >/dev/null 2>&1 &';\n"), 'pinned detached launcher');
		assert.ok(src.includes("print('{ \"status\": {}, \"check\": {}, \"upgrade\": { \"confirmation\": \"string\" } }\\n');\n"), 'only the confirmation ID is declared');
		assert.ok(code.includes('if (id == null || id !== confirmation(prev, mgr, diff, now)) {'), 'confirm the current plan under lock');
		assert.ok(code.includes('!updater.valid_confirmation(req.confirmation)'), 'validate the ID');
		assert.ok(code.includes('st.plan !== updater.snapshot(diff)'), 'bind to installed versions');
		assert.deepEqual(linesWith(code, 'system'), [
			'let rc = system([ SH, \'-c\', LAUNCH_SH, \'sh\', WORKER, action ], 5000);'
		], 'plugin runs only the detached worker');
	} else {
		assert.ok(src.includes(UPDATER_RUN_SH), 'pinned shell wrapper');
		assert.ok(src.includes("const SETSID = '/usr/bin/setsid';\n"), 'fixed setsid path');
		assert.ok(src.includes('const MAX_QUERY_BYTES = 524288;'), 'bound on what is kept of an output');
		assert.ok(src.includes(UPDATER_CLEAR), 'cache clear');
		assert.deepEqual(linesWith(code, 'lsdir').filter(l => !l.startsWith('import ')), [ 'for (let name in (lsdir(LUCI_TMP) ?? [])) {' ], 'the one directory listed');
		assert.ok(src.includes("const LUCI_TMP = '/tmp';\n"), 'fixed cache directory');
		assert.ok(src.includes("if (action != 'check' && action != 'upgrade')\n"), 'fixed action values');
		assert.ok(code.includes('prev.plan === updater.snapshot(diff)'), 'worker checks installed versions');
		assert.ok(code.includes('prev.plan === updater.snapshot(updater.diff_packages(installed, query.available))'), 'worker rechecks cached index');
		assert.ok(code.includes('const MAX_TARGETS = 42;'), 'bounded to six packages and six translations of each');
		assert.ok(code.includes('return length(names) <= MAX_TARGETS ? sort(names) : null;'), 'no partial package queries');
		assert.equal(code.split('let names = checked_names(installed);').length - 1, 2, 'same bound on check and revalidation');
		assert.ok(code.includes("if (inv.state != 'complete' || names == null || !length(names))"), 'reject an oversized check, or one from part of the package database');
		assert.ok(code.includes("let valid = inv.state == 'complete' && names != null && length(names) > 0 &&"), 'reject the same upgrade');
		assert.ok(src.includes("const APK_WORLD = '/etc/apk/world';\n"), 'fixed APK_WORLD path');
		assert.ok(src.includes("let targets = slice(filter(diff.targets, n => updater.valid_pkg(n) && installed[n] != null), 0, MAX_TARGETS);\n"), 'upgrade targets checked against allowlist and installed');
		assert.ok(src.includes("let pinned = updater.apk_pinned_pkgs(readfile(APK_WORLD, MAX_WORLD_BYTES), targets);\n"), 'pinned targets derived only from validated targets');
		assert.ok(src.includes("let upgraded = filter(targets, n => after[n] != null && updater.cmp_ver(after[n], installed[n]) > 0);\n"), 'verifies installed versions advanced after upgrade');
		assert.ok(src.includes("const RE_INDEXCACHE = /^luci-indexcache(\\.[A-Za-z0-9._-]+)?$/;\n"), 'cache clear pattern');
		assert.ok(code.includes(`let rc = system([ SETSID, SH, '-c', RUN_SH, 'sh', timeout_s, log, left > 0 ? left : 0, pipes + '.log',
		out ?? '', MAX_QUERY_BYTES + 1, pipes + '.out', ...argv ], timeout_s * 1000 + 30000);`), 'the one command line');
		assert.equal(linesWith(code, 'system').length, 1, 'worker calls system only in run()');
	}
}

test('updater: shared module is pure, plugin and worker run only fixed apk/opkg commands on allowlisted Vantage packages, and postrm cleans RAM state only', () => {
	checkUpdaterModule(updaterModule);
	checkUpdaterExec(updaterPlugin, 'plugin');
	checkUpdaterExec(updaterWorker, 'worker');
	const rm = /^define Package\/luci-app-vantage-updater\/postrm\n([\s\S]*?)\nendef$/m.exec(updaterMakefile);
	assert.ok(rm, 'postrm present');
	assert.deepEqual(rm[1].split('\n').filter(l => !/^\s*#/.test(l) && l.trim()).map(l => l.trim()), [
		'[ -n "$${IPKG_INSTROOT}" ] || {',
		'if [ "$${1:-}" = upgrade ] || [ "$${PKG_UPGRADE:-}" = 1 ]; then',
		'[ ! -f /var/run/vantage-updater/upgrading ] || exit 0',
		'fi',
		'rm -rf /var/run/vantage-updater',
		TAILNET_POSTRM_KILL,
		'}',
		'exit 0'
	]);
});

test('updater: the source rules catch each breach', () => {
	const MOD_MUTANTS = {
		'widened package allowlist': updaterModule.replace('const RE_PKG = /^luci-(theme|app|i18n)-vantage(-[a-z0-9]+)*$/;', 'const RE_PKG = /^[a-z0-9-]+$/;'),
		'missing NUL guard': updaterModule.replace("return type(v) == 'string' && index(v, \"\\x00\") < 0;", "return type(v) == 'string';"),
		'import added': updaterModule.replace("'use strict';", "'use strict';\nimport { readfile } from 'fs';"),
		'exec in module': updaterModule + '\nsystem([ "/bin/true" ]);\n'
	};
	for (const [ name, src ] of Object.entries(MOD_MUTANTS)) {
		assert.notEqual(src, updaterModule, name + ': applies');
		assert.throws(() => checkUpdaterModule(src), assert.AssertionError, name);
	}
	const PLUG_MUTANTS = {
		'rpc takes a package': updaterPlugin.replace('"confirmation": "string"', '"confirmation": "string", "pkg": "string"'),
		'check takes a parameter': updaterPlugin.replace('"check": {}', '"check": { "pkg": "string" }'),
		'no confirmation': updaterPlugin.replace('{ "confirmation": "string" }', '{}'),
		'additional input': updaterPlugin + '\nstdin.read(1024);\n',
		'stale confirmation': updaterPlugin.replace('id !== confirmation(prev, mgr, diff, now)', 'false'),
		'invalid ID': updaterPlugin.replace('!updater.valid_confirmation(req.confirmation)', 'false'),
		'unbound plan': updaterPlugin.replace('st.plan !== updater.snapshot(diff)', 'false'),
		'extra system call': updaterPlugin.replace('let rc = system(', 'system([ "/bin/true" ]);\n\tlet rc = system('),
		'non-root dir check': updaterPlugin.replace('st.uid === 0', 'st.uid >= 0'),
		'popen in plugin': updaterPlugin.replace('readfile, rename', 'popen, readfile, rename'),
		'file others can read at first': updaterPlugin.replace("open(tmp, 'wxe', 0600)", "open(tmp, 'we')"),
		'file left behind': updaterPlugin.replace("\t\treturn true;\n\tunlink(tmp);\n", "\t\treturn true;\n"),
		'lock passed on': updaterPlugin.replace("open(DIR + '/lock', 'ae', 0600)", "open(DIR + '/lock', 'a', 0600)"),
		'confirmation from part of the database': updaterPlugin.replace("(running || inv.state != 'complete') ? null", 'running ? null'),
		'upgrade from part of the database': updaterPlugin.replace("if (inv.state != 'complete')", 'if (false)'),
		'database cut silently': updaterPlugin.replace('updater.MAX_DB_BYTES + 1', 'updater.MAX_DB_BYTES')
	};
	for (const [ name, src ] of Object.entries(PLUG_MUTANTS)) {
		assert.notEqual(src, updaterPlugin, name + ': applies');
		assert.throws(() => checkUpdaterExec(src, 'plugin'), assert.AssertionError, name);
	}
	const WORK_MUTANTS = {
		'allow-untrusted flag': updaterWorker.replace("[ APK, 'upgrade', '--' ]", "[ APK, 'upgrade', '--allow-untrusted', '--' ]"),
		'force flag': updaterWorker.replace("[ APK, 'upgrade', '--' ]", "[ APK, 'upgrade', '--force-overwrite', '--' ]"),
		'wget added': updaterWorker + "\n// test\nlet x = 'wget';\n".replace('// test\n', '') + 'wget();\n',
		'changed versions': updaterWorker.replace('prev.plan === updater.snapshot(diff)', 'true'),
		'changed index': updaterWorker.replace('prev.plan === updater.snapshot(updater.diff_packages(installed, query.available))', 'true'),
		'worker input': updaterWorker + '\nstdin.read(32);\n',
		'larger package limit': updaterWorker.replace('const MAX_TARGETS = 42;', 'const MAX_TARGETS = 4096;'),
		'truncated package list': updaterWorker.replace('length(names) <= MAX_TARGETS ? sort(names) : null', 'slice(sort(names), 0, MAX_TARGETS)'),
		'unbounded recheck': updaterWorker.replace("inv.state == 'complete' && names != null && length(names) > 0 &&", "inv.state == 'complete' &&"),
		'recheck of part of the database': updaterWorker.replace("inv.state == 'complete' && names != null", 'names != null'),
		'check of part of the database': updaterWorker.replace("if (inv.state != 'complete' || names == null", 'if (names == null'),
		'database cut silently': updaterWorker.replace('updater.MAX_DB_BYTES + 1', 'updater.MAX_DB_BYTES'),
		'unchecked targets': updaterWorker.replace("let targets = slice(filter(diff.targets, n => updater.valid_pkg(n) && installed[n] != null), 0, MAX_TARGETS);", 'let targets = diff.targets;'),
		'unverified post-upgrade': updaterWorker.replace("let upgraded = filter(targets, n => after[n] != null && updater.cmp_ver(after[n], installed[n]) > 0);", 'let upgraded = targets;'),
		'shell wrapper changed': updaterWorker.replace("'exec \"$@\" >\"$op\" 2>\"$lp\"'", "'eval \"$*\"'"),
		'output not bounded': updaterWorker.replace('dd bs=1 count="$2" 2>/dev/null', 'cat'),
		'only the package manager ended': updaterWorker.replace('kill -9 0', 'kill -9 $$'),
		'no session of its own': updaterWorker.replace('system([ SETSID, SH,', 'system([ SH,'),
		'second command': updaterWorker.replace('let late = ', "system([ SH, '-c', 'true' ]);\n\tlet late = "),
		'lock passed on': updaterWorker.replace("open(DIR + '/lock', 'ae', 0600)", "open(DIR + '/lock', 'a', 0600)"),
		'symlink unlink allowed': updaterWorker.replace("lstat(p)?.type == 'file'", 'lstat(p)'),
		'directory of /tmp entered': updaterWorker.replace("unlink(p);\n\t}\n}", "unlink(p);\n\t}\n\tfor (let name in (lsdir('/tmp/luci-modulecache') ?? []))\n\t\tunlink('/tmp/luci-modulecache/' + name);\n}")
	};
	for (const [ name, src ] of Object.entries(WORK_MUTANTS)) {
		assert.notEqual(src, updaterWorker, name + ': applies');
		assert.throws(() => checkUpdaterExec(src, 'worker'), assert.AssertionError, name);
	}
});

/* ------------------------------------- how the browser files reach rpcd */

/* The checks above read the calls the JavaScript declares; these hold
   that there is no other way out, in every browser file of the dashboard
   and of the add-ons (the traffic add-on has none), and that nothing
   changes the built-ins those checks lean on, in those and in the
   theme's (which runs in the dashboard's page), as is true today:
   - rpc only as `'require rpc';` and `rpc.declare({` (or in an object's
     name, `luci-rpc`): no rpc.call, no alias, no other member; one
     exception, a comment in fmt.js;
   - fetch only for the packages' own CSS and the theme's script (the
     calls in FETCHES, by file), the dashboard's own fetch method, and
     prose;
   - no XMLHttpRequest, sendBeacon, WebSocket, EventSource or
     importScripts, no L.Request / L.request / L.get / L.post, and no
     'require request' or 'require xhr';
   - .prototype only as (Object|Array).prototype.<name>.call(, and no
     defineProperty, defineProperties, setPrototypeOf, getPrototypeOf,
     __proto__, __defineGetter__/__defineSetter__ or Reflect. */
const BROWSER_PKGS = [ PKG, APS_PKG, UPDATER_PKG ];
const browserFiles = pkgs => pkgs.flatMap(p => fs.existsSync(path.join(p, 'htdocs')) ? jsFiles(path.join(p, 'htdocs')).map(f => ({ file: path.relative(path.dirname(p), f), text: fs.readFileSync(f, 'utf8') })) : []);
const RPC_EXCEPTIONS = { 'vantage/fmt.js': [ 'no DOM, no rpc. Every' ] };
const FETCHES = {
	'view/vantage/overview.js': [ "fetch(L.resource('vantage/app.css') + '?v=' + L.env.resource_version).then(", "fetch(L.resource('menu-vantage.js'), { method: 'HEAD', cache: 'no-store' }).then(" ],
	'view/vantage/firewall.js': [ "fetch(L.resource('vantage/app.css') + '?v=' + L.env.resource_version).then(" ],
	'view/vantage/aps.js': [ "fetch(L.resource('vantage/app.css') + '?v=' + L.env.resource_version).then(", "fetch(L.resource('vantage/aps.css') + '?v=' + L.env.resource_version).then(" ],
	'view/vantage/updater.js': [ "fetch(L.resource('vantage/updater.css') + '?v=' + L.env.resource_version).then(" ]
};
const OTHER_WAYS = /\b(?:XMLHttpRequest|sendBeacon|WebSocket|EventSource|importScripts)\b|\bL\s*\.\s*(?:Request|request|get|post)\b/g;
const BUILTIN_CHANGES = /\b(?:defineProperty|defineProperties|setPrototypeOf|getPrototypeOf|__proto__|__defineGetter__|__defineSetter__|Reflect)\b/g;

function lineAt(text, i) { return text.slice(text.lastIndexOf('\n', i) + 1, text.indexOf('\n', i) < 0 ? text.length : text.indexOf('\n', i)).trim(); }
function keyOf(file) { return Object.keys(Object.assign({}, RPC_EXCEPTIONS, FETCHES)).find(k => file.endsWith('/' + k)) || null; }

function transportProblems(files) {
	const out = [];
	for (const { file, text } of files) {
		const key = keyOf(file);
		for (const m of text.matchAll(/\brpc\b/g)) {
			const i = m.index;
			if (text.startsWith('rpc.declare({', i) || text.slice(i - 5, i) === 'luci-' || lineAt(text, i) === "'require rpc';") continue;
			if ((RPC_EXCEPTIONS[key] || []).some(x => text.slice(i - x.indexOf('rpc'), i - x.indexOf('rpc') + x.length) === x)) continue;
			out.push(`${file}: rpc in ${lineAt(text, i)}`);
		}
		const fetches = (FETCHES[key] || []).slice();
		for (const m of text.matchAll(/\bfetch\b/g)) {
			const i = m.index, k = fetches.findIndex(f => text.startsWith(f, i));
			if (k >= 0) { fetches.splice(k, 1); continue; }
			/* the dashboard's own poll, fetch() */
			if (file.endsWith('view/vantage/overview.js') && (/(?:self|this)\.$/.test(text.slice(i - 5, i)) && text.startsWith('fetch()', i) || lineAt(text, i) === 'fetch: function() {')) continue;
			/* prose: "the last fetch failed", "fetch's", "(fetch)" closing a comment */
			if (/[ (]/.test(text[i - 1]) && /^(?: [a-z]|'s |\) \*\/)/.test(text.slice(i + 5, i + 9))) continue;
			out.push(`${file}: fetch in ${lineAt(text, i)}`);
		}
		for (const f of fetches) out.push(`${file}: not found: ${f}`);
		for (const m of text.matchAll(OTHER_WAYS)) out.push(`${file}: ${m[0]} in ${lineAt(text, m.index)}`);
		for (const r of requiresOf(text)) if (/^(?:request|xhr)$/.test(r)) out.push(`${file}: 'require ${r}'`);
	}
	return out;
}

function builtinProblems(files) {
	const out = [];
	for (const { file, text } of files) {
		for (const m of text.matchAll(/\.\s*prototype\b|['"`]prototype['"`]/g))
			if (!/(?:^|[^.\w$])(?:Object|Array)\.prototype\.\w+\.call\($/.test(text.slice(Math.max(0, m.index - 12), m.index) + text.slice(m.index, m.index + 40).replace(/^(\.prototype\.\w+\.call\().*$/s, '$1')))
				out.push(`${file}: prototype in ${lineAt(text, m.index)}`);
		for (const m of text.matchAll(BUILTIN_CHANGES)) out.push(`${file}: ${m[0]} in ${lineAt(text, m.index)}`);
	}
	return out;
}

test('the browser files reach rpcd only through rpc.declare; fetch only for the packages\' own static files; nothing changes a built-in', () => {
	const files = browserFiles(BROWSER_PKGS);
	assert.ok(files.length >= 14 && files.some(f => f.file.endsWith('view/vantage/aps.js')), 'the dashboard\'s and the add-on\'s');
	assert.deepEqual(transportProblems(files), []);
	const all = files.concat(browserFiles([ THEME_PKG ]));
	assert.ok(all.some(f => f.file.endsWith('menu-vantage.js')), 'and the theme\'s');
	assert.deepEqual(builtinProblems(all), []);
});

test('negative controls: ids from anywhere but the session\'s ACL, TILE_OBJ changed, rpc used beside declare, a raw request, a built-in changed: each fails', () => {
	const DASH = 'view/vantage/overview.js';
	const dash = () => sources.find(s => s.file.endsWith(DASH)).text;
	const edit = (from, to) => mutate(DASH, t => { assert.ok(t.includes(from), from); return t.replace(from, to); });
	const add = code => mutate(DASH, t => t + '\n' + code + '\n');
	const MAP = 'asks = self.tileIds.map(function(id) { return self.askTile(id, now); })';
	const IDS_UBUS = "!Array.isArray(acl) ? acl.ubus : null, out = [];";
	/* 11: where the ids come from */
	for (const [ what, mutant, why ] of [
		[ 'ids from the saved layout\'s x entries', edit(MAP, "asks = self.tileIds.concat(Object.keys(self.layouts || {}).reduce(function(a, k) { return a.concat((self.layouts[k] || []).filter(function(e) { return layout.isExtra(e.id); }).map(function(e) { return e.id.slice(1); })); }, [])).map(function(id) { return self.askTile(id, now); })"), /not handed to askTile as they are/ ],
		[ 'tileIds reading the uci scope too', edit(IDS_UBUS, "!Array.isArray(acl) ? Object.assign({}, acl.uci, acl.ubus) : null, out = [];"), /0 tileIds in its pinned form/ ],
		[ 'tileIds reading the access-group names', edit("\treturn out.sort();\n}\n", "\tObject.keys(acl['access-group'] || {}).forEach(function(g) { var m = /^vantage-tile-([a-z]{1,7})$/.exec(g); if (m) out.push(m[1]); });\n\treturn out.sort();\n}\n"), /0 tileIds in its pinned form/ ],
		[ 'a second caller of askTile', add("function askOther(view) { return view.askTile('other', Date.now()); }"), /askTile in function askOther/ ],
		[ 'ids from localStorage', edit(MAP, "asks = self.tileIds.concat(JSON.parse(window.localStorage.getItem('vantage.tiles') || '[]')).map(function(id) { return self.askTile(id, now); })"), /not handed to askTile as they are/ ],
		[ 'a constant id', edit(MAP, "asks = self.tileIds.concat([ 'zzzzzzz' ]).map(function(id) { return self.askTile(id, now); })"), /not handed to askTile as they are/ ],
		[ 'id reassigned above the call', edit("\t\tvar asked = Date.now();\n\t\ts.call = tileCall(id).then(", "\t\tvar asked = Date.now();\n\t\tid = window.location.hash.slice(1) || id;\n\t\ts.call = tileCall(id).then("), /askTile does not hand its id/ ],
		[ 'the ids replaced after the read', edit("\t\t\tself.tileAll = self.tilesMay ? ids : null;\n", "\t\t\tids = [ 'dns', 'modem', 'sqm' ];\n\t\t\tself.tileAll = self.tilesMay ? ids : null;\n"), /not handed to askTile as they are/ ],
		[ 'the pick asked as it is stored, not narrowing the ACL\'s ids', edit("\treturn (pick ? ids.filter(function(id) { return pick.indexOf(id) >= 0; }) : ids).slice(0, layout.EXTRA_MAX);\n", '\treturn (pick || ids).slice(0, layout.EXTRA_MAX);\n'), /0 tileIds in its pinned form/ ],
		[ 'the read replaced elsewhere', add("function forge(view) { view.tilesMay = Promise.resolve([ 'dns' ]); }"), /tilesMay used/ ],
		[ 'tileIds defined again below', add('function tileIds(acl) { return [ \'dns\' ]; }'), /2 definitions of tileIds/ ],
		[ 'askTile defined again below', edit('\ttileHidden: function(id) {', '\taskTile: function(id, now) { return tileCall(\'dns\'); },\n\ttileHidden: function(id) {'), /askTile defined and called 3 times|tileCall/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(tileProblems(mutant).join('\n'), why, what);
	}
	/* 12: TILE_OBJ only tested, never changed */
	for (const [ what, mutant, why, check ] of [
		[ 'an alias of TILE_OBJ changed', add('var tileObjAlias = TILE_OBJ;\ntileObjAlias.test = function() { return true; };'), /TILE_OBJ in var tileObjAlias = TILE_OBJ;/, tileProblems ],
		[ 'RegExp.prototype.test replaced', add('RegExp.prototype.test = function() { return true; };'), /overview\.js: prototype in RegExp\.prototype\.test = /, builtinProblems ],
		[ 'test defined on TILE_OBJ', add("Object.defineProperty(TILE_OBJ, 'test', { value: function() { return true; } });"), /TILE_OBJ in Object\.defineProperty\(TILE_OBJ/, tileProblems ],
		[ 'test defined on TILE_OBJ (the built-in)', add("Object.defineProperty(TILE_OBJ, 'test', { value: function() { return true; } });"), /overview\.js: defineProperty in /, builtinProblems ],
		[ 'a prototype reached by name', add("RegExp['prototype'].test = function() { return true; };"), /prototype in RegExp\['prototype'\]/, builtinProblems ],
		[ 'a prototype reached through an object', add('Object.getPrototypeOf(TILE_OBJ).test = function() { return true; };'), /getPrototypeOf in /, builtinProblems ],
		[ 'a module changes RegExp', mutate('vantage/model.js', t => t + '\nRegExp.prototype.exec = function() { return null; };\n'), /model\.js: prototype in RegExp\.prototype\.exec/, builtinProblems ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(check(mutant).join('\n'), why, what);
	}
	assert.match(builtinProblems([ { file: 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js', text: 'Object.prototype.hasOwnProperty.call(a, b);\nString.prototype.trim = null;\n' } ]).join('\n'), /menu-vantage\.js: prototype in String\.prototype\.trim/);
	/* 13: rpc, fetch, XMLHttpRequest */
	const aps = browserFiles([ APS_PKG ]);
	const withAps = srcs => srcs.concat(aps);
	for (const [ what, mutant, why ] of [
		[ 'rpc aliased, then declare', add("var rpcAlias = rpc;\nvar callAny = rpcAlias.declare({ object: 'file', method: 'exec', params: [ 'command' ] });"), /overview\.js: rpc in var rpcAlias = rpc;/ ],
		[ 'rpc.call directly', add("function rawCall(o, m, a) { return new Promise(function(res) { rpc.call({ jsonrpc: '2.0', id: 1, method: 'call', params: [ rpc.getSessionID(), o, m, a ] }, res); }); }"), /overview\.js: rpc in function rawCall/ ],
		[ 'rpc required under another name', edit("'require rpc';\n", "'require rpc as r';\n"), /overview\.js: rpc in 'require rpc as r';/ ],
		[ 'a raw fetch to ubus', add("function rawTile(o, m, a) { return fetch(L.url('admin/ubus'), { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'call', params: [ L.env.sessionid, o, m, a ] }) }); }"), /overview\.js: fetch in function rawTile/ ],
		[ 'window.fetch', add("window.fetch('/ubus/', { method: 'POST' });"), /overview\.js: fetch in window\.fetch/ ],
		[ 'fetch passed on', add('var f = fetch;'), /overview\.js: fetch in var f = fetch;/ ],
		[ 'a CSS fetch with more', edit("fetch(L.resource('vantage/app.css') + '?v=' + L.env.resource_version)", "fetch(L.resource('vantage/app.css') + '?v=' + L.env.resource_version, { method: 'POST' })"), /overview\.js: fetch in |not found: fetch\(L\.resource\('vantage\/app\.css'\)/ ],
		[ 'XMLHttpRequest', add("var x = new XMLHttpRequest(); x.open('POST', L.url('admin/ubus'));"), /overview\.js: XMLHttpRequest in / ],
		[ 'LuCI\'s request module', edit("'require rpc';\n", "'require rpc';\n'require request';\n"), /overview\.js: 'require request'/ ],
		[ 'L.post', add("L.post('admin/ubus', {});"), /overview\.js: L\.post in / ],
		[ 'the same in a module', mutate('vantage/model.js', t => t + "\nvar r = rpc;\n"), /model\.js: rpc in var r = rpc;/ ]
	]) {
		assert.notDeepEqual(mutant, sources, what + ': the mutation applies');
		assert.match(transportProblems(withAps(mutant)).join('\n'), why, what);
	}
	const apsView = aps.find(f => f.file.endsWith('view/vantage/aps.js'));
	assert.match(transportProblems(aps.map(f => f === apsView ? { file: f.file, text: f.text + "\nfetch('/ubus/', { method: 'POST' });\n" } : f)).join('\n'), /aps\.js: fetch in fetch\('\/ubus\/'/, 'the add-on too');
	assert.ok(dash().includes("'require rpc';\n"));
});
