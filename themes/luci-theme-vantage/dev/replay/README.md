# Offline replay server

Serves the LuCI 25.12 web UI on `127.0.0.1` entirely from recorded data, so a
theme can be prototyped against real device data without touching the device.
Nothing is forwarded anywhere; there is no upstream.

    node dev/replay/server.js --mirror ../vantage-mirror [--port 8025] \
        [--theme-dir <pkg>/htdocs/luci-static/<name>] [--theme <name>] \
        [--templates <pkg>/ucode/template] [--rootfs <device rootfs dump>] \
        [--app-dir <luci-app package dir>]... [--keep-uniwrt] [--no-synthetic] \
        [--demo] [--wired | --routed | --big] [--dsa] [--multiwan] [--fullvpn] [--aps] [--wg] [--upnp] [--tiles[=four]] [--traffic] [--lang <lang>] [--fixtures <dir>]...

Open <http://127.0.0.1:8025/>. Any username/password logs in; the session
lasts until the replay restarts (log in again after a restart).

## Trust model

The templates (`--templates`, `--theme-dir`, the theme and `--app-dir`
packages), the `--rootfs` dump and the `*-plugin.js` files of a
`--fixtures` directory are **code**: `ut.js` compiles every `.ut` file to a
JavaScript function and plugins are `require()`d; both run in the replay's
Node process with your privileges, and nothing stops a template from reaching the file
system or starting programs. The scope handling in `ut.js` gives ucode
semantics; it is not a sandbox (a function literal alone leads to the
`Function` constructor). Use only themes and dumps you trust, such as your
own work, LuCI's, and a dump of your own device. For a third-party theme or
a dump of a device you do not control, run the replay in a disposable
container or as a separate unprivileged user, with the inputs mounted
read-only, only the 127.0.0.1 port reachable, and no credentials in the
environment. Recorded data, the rest of a fixture directory and HTTP
requests only ever reach templates as values; in the Node process they
are never compiled. `--app-dir` packages' JavaScript runs in the browser
only; the replay reads their `menu.d` JSON and uci defaults as data.

In the browser a recording is **code** too. Its `static/` files (the
device's LuCI JavaScript) and its recorded translation catalogue are
served as script and run in the replay's origin, beside the theme's and
the packages' own. Script there holds the page's login, so it can ask the
replay for everything it answers and for every file the static server
serves; nothing of it reaches a device. Take a recording from someone
else the way you would take code from them: read its `static/`
directories and the `translations` bodies in `http.jsonl` first, or run
it in a browser profile and a container you can throw away. The replay
says so in one line at startup when the recording has either.

A static file is served only from inside the tree it was found in: its
real path, links resolved, has to lie under that tree's real path. A link
in an imported recording, theme or dump that points elsewhere on your
disk serves nothing (404); one that stays inside, like the dump's
`bootstrap-dark` -> `bootstrap`, works. A recording's `static/` tree has
to lie inside the recording itself: one that is a link to another place
is not served at all.

## Requests the replay refuses

The replay listens on 127.0.0.1 only, and on top of that:

- Requests whose `Host` is not `127.0.0.1:<port>`, `localhost:<port>` or
  `[::1]:<port>` get `421` (DNS rebinding: a web page cannot re-point its
  own name at the replay and read it).
- POSTs that a browser marks as cross-site (`Sec-Fetch-Site` other than
  `same-origin`/`none`, or a foreign `Origin`) get `403` (CSRF).
- `/ubus` takes `Content-Type: application/json` only (what LuCI's `rpc.js`
  sends), so a cross-site `text/plain` "simple" request is not answered.
- ubus calls need the session id the login created, like rpcd; without it
  only rpcd's `unauthenticated` ACL of the rootfs applies
  (`session.access/login`, `luci.getFeatures`), everything else is
  `-32002 Access denied`. `/cgi-bin/cgi-exec` and `/cgi-bin/cgi-download`
  need that session id too,
  and `/admin/uci/*` the login cookie or `?sid=`.
- uci names that libuci refuses (and `__proto__`, `constructor`,
  `prototype`) answer `[2]` (INVALID_ARGUMENT) and never touch the overlay.
- Every response has `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, a same-origin referrer policy and
  resource/opener policies; HTML pages get a CSP (`'self'`, with the inline
  and eval'd script LuCI needs, `frame-ancestors 'none'`). The 404 page
  shows the requested path entity-encoded, as upstream's dispatcher does.
- Paths with control characters get `400`, and every request-derived value
  on stderr has control characters escaped (`\x1b`), so a URL cannot drive
  your terminal (title, clipboard, fake log lines).

Inputs:

- `--mirror`: a recording directory, see [Recording format](#recording-format).
  All `browser-*` and `ssh-*` directories are merged, newer wins.
- `--rootfs` (or `$VANTAGE_ROOTFS`, default: `../vantage-rootfs` next to
  the repository; a directory or symlink holding an unpacked OpenWrt 25.12
  root filesystem with LuCI installed): core templates
  (`usr/share/ucode/luci/template`), `www/luci-static` (bootstrap, views),
  `usr/share/luci/menu.d`, `etc/os-release`.
- `--theme-dir`: a theme's `htdocs/luci-static/<name>`. Served first under
  `/luci-static/<name>/`; its package `htdocs/luci-static/resources/` (e.g.
  `menu-<name>.js`) is served before the mirror. Templates are taken from
  `<pkg>/ucode/template/themes/<name>/` (or `--templates`). Files are read on
  every request, so edits show up on reload.
- `--app-dir` (repeatable): a `luci-app-*` package in the working tree
  (e.g. `luci-app-vantage`). Its `htdocs/luci-static/` is served after the
  theme and before the mirror; `root/usr/share/luci/menu.d/*.json` is
  merged into the recorded menu the way the device's dispatcher would
  (missing parents become `firstchild` nodes, so a top-level entry with a
  low `order` becomes the landing page); `root/etc/config/*` seeds the uci
  overlay for configs the mirror has not recorded, so the app's own config
  reads and writes (add/set/delete/commit) work for the session. Files are
  read on every request.

- `--fixtures` (repeatable): hand-written device data for pages the
  recording never saw, typically add-ons (adblock, sqm, ddns, ...), used
  only where the recording has no answer (`fixtures.js`); with several
  directories the first that has a file wins:
  - `<dir>/*-plugin.js`: rpcd stand-ins with the plugin contract below
    (code). They cannot replace a built-in plugin, `uci` or `session`.
  - `<dir>/root/etc/config/*`: seeds the uci overlay before the
    `--app-dir` defaults; for a config the recording has, only the
    sections it lacks are added (never replaced).
  - `<dir>/root/...`: a small file system for `file.read/stat/list` and
    `/cgi-bin/cgi-download` (`fs.read_direct`). Paths must be absolute,
    without `..`, and resolve (symlinks included) inside `<dir>/root`;
    `file.write/remove` stay dropped. Without `--fixtures`,
    `cgi-download` is refused as before.
  - `<dir>/exec.json`: `[ { "argv": [...], "stdout": "..." } ]` (or
    `"json": <value>`) for `file.exec` and `/cgi-bin/cgi-exec`.

  Fixture data is served as it is, also with `--demo`: documentation
  values only (`check_private_addresses.js` checks the committed ones).

Default theme is `bootstrap` (from the rootfs). A theme without templates
gets a built-in minimal header/footer shell (`#topmenu`, `#tabmenu`,
`#indicators`, `#maincontent`, loads `menu-<name>.js` or falls back to
`menu-bootstrap.js`), so CSS/JS work can start before the templates exist.

## Page rendering

The replay renders templates with `ut.js`, which compiles `.ut` files to
JavaScript (a host `ucode` is not needed; `tests/plugin.test.js` can use
one through `$UCODE` to run the app's rpcd plugin for real): `{{ }}`, `{% %}`, `{# #}`, whitespace trimming, colon blocks
(`if:/elif/else/endif`, `for`, `while`, `function`), ucode `for-in`
semantics, JSON interpolation in template literals, `import {…} from`.
Unknown names read as `null`, like ucode. The real core `view.ut`,
`header.ut` (which emits `L.env`), `footer.ut`, `sysauth.ut`,
`admin_status/index.ut` and the theme's own templates are rendered this way,
so what the browser gets matches what the device would send. Verified with
bootstrap (rootfs) and material (LuCI feed). Theme templates must stay
within the JS-compatible subset of ucode (all upstream themes do).

Routing follows the device dispatcher: the recorded menu
(`/admin/menu`) resolves the path (`firstchild`, `alias`, `rewrite`,
`view`, `template`). Menu nodes blanked by the recording's secret filter
(e.g. `admin/system/admin/password`) are restored from `menu.d`.

## ubus / HTTP replay

- JSON-RPC on `/ubus/` and `/cgi-bin/luci/admin/ubus*`, batches and `list`.
- `call`: ssh time series (exact args) cycle by wall clock, one sample per
  recorded interval, so pollers see changing data (`system.info` uptime and
  local time keep counting across wrap-arounds); then browser rows (exact
  args); then the same object/method with other args (not for `file`/`uci`).
  Unknown calls answer `[4]` (UBUS_STATUS_NOT_FOUND).
- `session access` is always granted. Without an object and a function
  it answers the session's whole ACL, as rpcd does: the groups of the
  packages' ACL files (`--app-dir`, the theme, `--tiles`) and the ubus
  methods they grant, as root holds them.
- `uci`: an in-memory overlay seeded from recorded `uci get`;
  set/add/delete/rename/order stage changes, `uci changes` lists them,
  apply/commit/confirm/revert (RPC and `/admin/uci/*`) succeed. Save & Apply
  works for the session; restart to reset.
- `file.write/remove`, `rc.init`, `luci.set*`, `system.reboot`,
  `network(.interface)` actions answer success and are dropped.
- `file.exec` and `/cgi-bin/cgi-exec` answer from recorded outputs by exact
  argv, then `--fixtures` outputs; otherwise NOT_FOUND / 403.
  `/cgi-bin/cgi-download` answers fixture files only; other
  `/cgi-bin/cgi-*` are refused.
- Plugins: every `dev/replay/<name>-plugin.js` (then those of
  `--fixtures`) is loaded at start and answers the ubus object(s) it
  names, before the recording is consulted. A plugin stands in for an rpcd
  plugin the replay cannot run and exports `OBJECT` (or `OBJECTS: [...]`),
  `call(store, method, args, next)` returning
  `{ result: [ status, data? ] }` (`next()` is the reply the replay would
  give without the plugin, to extend a recorded object), and optionally
  `POLICY` (`{ method: { arg: type } }`, used for `list`). It may use the
  store's `data()`, `call()`, `uci()`, `uciGet()`, `uciSeed()` and
  `fixtures` (`read(path)`, `list(path)`). The replay
  prints the loaded plugins at start
  (`vantage-plugin.js`: `luci.vantage`, luci-app-vantage's plugin).
- Mirrored static files that are uhttpd's 404 page are served as 404, as on
  the device (recordings keep bodies, not statuses).

stderr lists coverage gaps once each: `unknown call`, `approximate (args
differ)`, `unrecorded exec`, `write dropped`, `static not found`. Record the
missing pages again to fill them.

## Synthetic data (`--synthetic`, on by default)

Some pages need data the recorded device cannot give. `synthetic.js`
generates it; every generated call is logged once on stderr as
`[replay] synthetic: ...`. `--no-synthetic` turns all of it off (the
calls then answer from the recording or NOT_FOUND as before).

- `luci getRealtimeStats` (Status -> Realtime Graphs). The firmware has no
  working `luci-bwc` for load/conntrack, and recorded interface/wireless
  rows carry old timestamps, so a replayed graph would never advance.
  Replies use luci-bwc's exact shape: one row per second for the last 180
  seconds, `[ts, ...]` with
  - `load`: `load1, load5, load15` x100, from the recorded `system info`
    load averages (interpolated between the 5-s samples, looped);
  - `interface <dev>`: `rx_bytes, rx_packets, tx_bytes, tx_packets`
    counters, following the recorded `network.device status` statistics
    of that device (so the rates are the real ones, looped); devices
    without recorded counters get a small invented trickle;
  - `wireless <ifname>`: `rate` (kbit/s), `signal+256`, `noise+256`
    (luci-bwc's uint8 encoding, 0 = none) from the recorded `iwinfo info`
    bitrate/signal/noise of that interface, with a little jitter;
  - `conntrack`: `udp, tcp, other` counts, invented (smooth noise).
- `luci getConntrackList`: ~25-30 invented flows between documentation
  addresses (192.0.2.0/24 -> 198.51.100.0/24, 203.0.113.0/24,
  2001:db8::/32), in rpcd's field layout.
- `iwinfo scan <radio>` (Status -> Channel Analysis; never recorded, a
  scan disturbs clients): the AP's own sibling BSSIDs on that radio (read from
  the recorded `network.wireless status` at run time, never written to the
  repo) plus 12 (2.4 GHz) / 7 (6 GHz, channels 1-93) invented neighbours
  with example SSIDs (`ExampleNet`, `Office-Demo`, ...) and locally
  administered `02:00:5E:xx:xx:xx` BSSIDs on realistic channels and widths
  (`ht_operation` / `he_operation` like rpcd-mod-iwinfo). Signals wobble a
  few dB between scans.
- `iwinfo info radioN` when the mirror only recorded it for the radio's
  first interface (`phy6g-ap0`): answered with that interface's recorded
  sample, as iwinfo itself resolves a radio name.

## Wired router (`--wired`)

Serves the recorded access point as a router without Wi-Fi, to work on
the dashboard's wired-only layout (`wired.js`): the wireless status lists
no radios, the recorded uplink is renamed `wan` (proto `dhcp`), and
synthetic `lan`, `vpn` (WireGuard) and `guest` (down) interfaces with
documentation addresses and growing counters are added. The switch ports
`lan1` and `lan2` list the link modes they support, as netifd does for a
port, so with the recorded `eth0` the dashboard's Ports tile has three
(the recording alone has one port, and no tile). The firewall config
is a router's too, in place of the recorded access point's: firewall4's
stock zones and rules, a guest zone, the WireGuard ports, port forwards
and SSH left open to the internet, so the firewall overview (Network →
Firewall → Overview) has every part to show. `--multiwan`'s line joins
its wan zone, and so does `vpn` with `--fullvpn`. Combine it with
`--demo` as usual.

## A router without bridges (`--routed`)

Serves the recorded access point as a router whose networks sit on
adapters of their own, without a bridge or Wi-Fi (`routed.js`, #178):
`lan` (static, `192.0.2.1/24`) on `eth0`, `lan1` (static,
`198.51.100.1/24`) on `eth2` and `wan` (PPPoE on `eth1`, its session
`pppoe-wan`) replace the recorded interfaces, and `eth0`, `eth1`, `eth2`
(ports with their link modes, like `--wired`'s) and `pppoe-wan` the
recorded devices, with counters growing with the clock. With no bridge
there is no forwarding database: `luci.vantage wired` answers no hosts
and, as `neighbours`, five hosts on `eth0` and three on `eth2`, each
confirmed under five minutes ago, as the plugin reads the kernel's
neighbour tables; the host hints give them names and addresses. The
firewall config is `--wired`'s, with `lan1` in the lan zone. It cannot be
combined with `--wired` or `--big`; `--multiwan` and `--aps` add to it.
Addresses and MACs are documentation values, names invented. Combine it
with `--demo` as usual.

## A DSA switch (`--dsa`)

With `--wired`, makes `lan1` and `lan2` the ports of a switch chip under
DSA (`dsa.js`), to see the dashboard count such ports by the chip's own
counters (#156): netifd types them `dsa`, their kernel counters see a
fiftieth of their traffic (what passes the CPU), and `luci.vantage.ports
counters` answers as the dashboard's plugin does on a router, with the
chip's counters at the ports' full rates, each with the time it was read. The Ports tile and the Wired
branch then show `lan1` at about 18 Mbit/s down, not a fiftieth of it.
Without `--dsa` that call answers as on a device without a DSA port
(`state: 'none'`), and the dashboard asks no more. Combine it with
`--demo` as usual.

## A bigger access point (`--big`)

Serves the recorded device as a quad-radio Wi-Fi 7 access point, to see
the dashboard with a deep network path and long lists (`big.js`): radios
on 2.4 GHz (Wi-Fi 6), 5 GHz low and high and 6 GHz (320 MHz), ten
networks, 74 stations with names, signals and traffic, and six wired
ports with 16 hosts (a switch behind `lan3`, a second access point
behind `lan5`, and `eth1.1`, VLAN 1 of a swconfig switch `switch0` with
three of its four ports linked, as `luci getSwconfigPortState` answers)
plus the gateway on `eth0`. Counters grow with the clock
and add up (a network's are its stations', `eth0` carries most of the
total). The ports list their link modes like `--wired`'s, and `lan4`,
at 100 Mbit/s, counts receive errors, for the Ports tile: ten cells,
`switch0`'s four among them.
Addresses take the recorded LAN's first three octets, so use it
with `--demo`; MACs are documentation values. Only the dashboard's calls
are rewritten: LuCI's own wireless pages still show the recording. It
cannot be combined with `--wired`.

## A second line to the internet (`--multiwan`)

Adds a backup WAN beside the uplink, to work on the network path's other
lines (`multiwan.js`): `wanb` (DHCP, on a synthetic `eth9` at 1 Gbit/s, a
device none of the other modes uses) with an IPv4 default route of metric
20, above the recorded uplink's, and `wanb6` (DHCPv6) on the same device,
which stays part of that line. Its counters grow with the clock, about
30 Mbit/s down and 4 Mbit/s up; `eth9` is a port like `--wired`'s, so
the recorded access point has two with it, and the Ports tile.
Combine it with `--wired` (a router
without Wi-Fi), `--routed` or `--big`; addresses are documentation values.

## A full-tunnel VPN (`--fullvpn`)

Gives the `vpn` WireGuard interface an IPv4 default route at the uplink's
metric (0), as `route_allowed_ips` with `0.0.0.0/0` leaves it, to work on
the network path's tunnel over the line (`fullvpn.js`). `--wired` has a
`vpn` on `wg0`; without it a synthetic one is added, with counters of
about 40 Mbit/s down and 3 Mbit/s up. The stand-in for `luci.vantage
routes` answers its lookups as the kernel would from netifd's routes: the
lowest metric, and of a tunnel's and its line's the tunnel's. Combine it with
`--wired`, `--big` and `--multiwan`; addresses are documentation values.

## Paired access points (`--aps`)

Answers `vantage.collector report` as the collector service does with
access points paired, to work on the dashboard's branches for them
(`aps.js`): `ap-hall` (two SSIDs, seven stations, three wired hosts) and
`ap-den` (one SSID, three stations, one wired host) reporting, and
`ap-loft` offline (not reachable for six minutes, so without a report).
Their stations' traffic moves a little on every call; most get a name and
an address in the host hints, as a router's leases would give them, and
so do the two reporting access points. `ap-hall`'s own MAC is added beside the
first two wired hosts the stand-in for `luci.vantage wired` lists, on
their port, and `ap-hall` lists both: the first as its wired host, which
gets the note "behind ap-hall", the second as its station, which moves
from the wired list to the Wi-Fi list as on a router with wired access
points. The pairing stand-in (`pair-plugin.js`) starts with the same
three paired: their names, addresses and MACs are `aps.js`'s, the first
two with the network they are on (`lan`), `ap-loft` at an address of
none of the stand-in's networks and so without one.
Without `--aps` the object is absent (uhttpd's "Object not found"), as on
a device with none paired. Addresses and MACs are documentation values,
names and SSIDs invented. Combine it with the other modes.

## WireGuard tunnels (`--wg`)

Answers `luci.wireguard getWgInstances` as luci-proto-wireguard's rpcd
plugin does on a router with two tunnels, to work on the dashboard's
WireGuard tile (`wg.js`): `wg0` with seven road-warrior peers (two with a
session and traffic, one with a session and none, two whose last
handshake is hours and days old, two that never made one, one of them
without a description) and `wg1` with one site-to-site peer. The reply
has the plugin's own form (`wg show all dump` split by tabs: numbers as
text, `(none)` and `off` for nothing). Counters grow with the clock, and
a peer with a session makes a handshake every two minutes. Without
`--wg` the object is absent (uhttpd's "Object not found") and LuCI's
group for it is not held, as on a device without luci-proto-wireguard,
so the dashboard asks for nothing; a recording or a `--fixtures` plugin
that has the object answers as before (`addons.sh`). Keys are hashes of
a label, addresses documentation values, names invented. Combine it with
the other modes.

## UPnP port maps (`--upnp`)

Answers `luci.upnp get_status` as luci-app-upnp's rpcd plugin does on a
router where clients asked miniupnpd for eight port maps, to work on the
dashboard's UPnP tile (`upnp.js`): a game console (UDP and TCP 3074, an
hour's lease), a NAS (TCP and UDP 51413 without an end, TCP 32400, and
UDP 9308 that no lease line names, so without a description or an end),
a VPN client through NAT-PMP and a camera on TCP 8443 to its port 443.
The reply has the plugin's own form (`{ rules: [ ... ] }`, `expires` the
lease's end less now, below zero for a map without one, `host_hint`
where the host hints name the address). The first three devices are
the replay's own hosts with a name and an address in the host hints, so
that the dashboard names them as elsewhere (`--wired`, `--big`); without
such hosts (the recording in `--demo`) documentation addresses no hint
names. Leases run down and are renewed. The package's menu entry
(Services → UPnP IGD & PCP) is added as installing it adds it, since the
dashboard asks only where the login's menu has that page; the page's own
view is not there (`addons.sh` has it). Without `--upnp` the object is
absent and luci-app-upnp's group is not held, as on a device without the
package, so the dashboard asks for nothing; a recording or a
`--fixtures` plugin that has the object answers as before (`addons.sh`).
Descriptions are invented. Combine it with the other modes.

## Provider tiles (`--tiles`)

Answers two providers of dashboard tiles another package would install
(#129), to work on the dashboard's side of the hook (`tiles.js`):
`vantage.tile.dns`, the example provider in `tiles/` (an rpcd ucode
plugin that reads dnsmasq's ubus metrics, and its own ACL group), over
synthetic dnsmasq counters, and `vantage.tile.modem`, a stand-in for a
mobile backup line (signal with levels, band and operator as text, its
traffic, and the cells it hears as a list, #188). The session holds a
group for each, so the dashboard finds them in its ACL. Without `--tiles` no group grants them and the objects are
absent, as on a router without a provider package; a `--fixtures` plugin
that answers a `vantage.tile.*` object answers it in either case (its
grant comes from an `--app-dir`'s ACL file). Numbers and names are
invented. `--tiles=four` adds two more stand-ins, `sqm` and `ups`: one
provider more than a page shows, to pick among them under Customize
(#308). Combine it with the other modes. The contract, and how to try
a provider of your own here: [`docs/TILES.md`](../../docs/TILES.md).

## Tailscale tile (`--fixtures dev/replay/fixtures/tailscale`)

luci-app-vantage-tailscale's tile (#188) without a tailscaled: with the
package as `--app-dir` (its ACL group) and this fixtures directory, the
session holds `vantage-tile-tailnet` and `vantage.tile.tailnet status`
answers `tile.json`: what the add-on's module makes of `status.json`, a
status in the shape tailscaled's LocalAPI answers (a router that serves
a subnet and sends its traffic through an exit node, eleven peers, eight
online, one health warning, and a device of someone the router is shared
to, which the tile leaves out as `tailscale status` does). `tests/tailscale.test.js` keeps the two
alike. Addresses are documentation values, names invented. Combine it
with `--tiles` for three providers.

```sh
node dev/replay/server.js --mirror ../vantage-mirror --port 8106 --demo \
    --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
    --app-dir luci-app-vantage --app-dir luci-app-vantage-tailscale \
    --fixtures dev/replay/fixtures/tailscale
```

## Per-device traffic (`--traffic`)

Answers `luci.vantage.traffic hosts` as luci-app-vantage-traffic's rpcd
plugin does on a router (#110, experimental), to work on the dashboard's
rate through the router for hosts that share a port (`traffic.js`): one
read every 5 s (2 s or 30 s where the theme's Client rates or Low-power
router says so for every browser, as the plugin reads them), shared by
every call in between, with byte counters that
only grow for each wired host the replay's own `luci.vantage wired` lists
(as the other modes made it), a rate per host from a hash of its MAC and
a fifth of them idle. The session holds the package's group. Without
`--traffic` the object is absent (uhttpd's "Object not found") and the
group is not held, as on a router without the package, so the dashboard
asks for nothing. Use it with `--wired` (three hosts share `lan2`) or
`--big`: on the recorded access point every host is on the line's own
network, where the dashboard shows no such rate. No address of either end
is in the answer. Combine it with the other modes.

## Translation preview (`--lang`)

`--lang <lang>` runs the UI in a language, for translators: `<lang>` is a
LuCI language code (`de`, `zh_Hans`, the name of a `po/` directory) or its
package suffix (`zh-cn`); `dev/i18n/luci-languages.mk` lists them. The
replay then does what LuCI does with installed language packages:

- `dispatcher.lang` is the suffix, so pages load
  `/cgi-bin/luci/admin/translations/<suffix>` and carry `lang="<suffix>"`;
- that URL answers `window.TR={...};` in the format of luci-base's
  `action_translations`, keyed by LuCI's `sfh` hash: the recorded catalogue
  for the language (if the recording has one), then every
  `po/<lang>/*.po` of the theme package (three levels above
  `--theme-dir`) and of each `--app-dir`, compiled the way `po2lmo` does
  (`dev/i18n/catalog.js`, checked against real `.lmo` files in
  `tests/i18n.test.js`); the packages' entries win;
- the templates' `_()` looks strings up in the same catalogue, with LuCI's
  whitespace canonicalisation, and falls back to the English text.

The `.po` files are read on every request: save, reload, see the change.
`N_()` in templates keeps English plurals. LuCI's own strings stay English
unless the recording contains that language's catalogue.

```sh
node dev/replay/server.js --mirror ../vantage-mirror --port 8106 --demo \
    --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
    --app-dir luci-app-vantage --lang de
```

## Add-on pages (`addons.sh`)

To check official LuCI add-ons under the theme:

```sh
dev/replay/addons.sh --port 8150              # Vantage, --demo
dev/replay/addons.sh --port 8151 --bootstrap  # the same under Bootstrap
```

The script fetches the add-ons from openwrt/luci and the adblock/banIP
feed lists from openwrt/packages at pinned `openwrt-25.12` commits
(`LUCI_REV`, `PACKAGES_REV`; sparse, shallow, symlinks as plain files) into
`~/.cache/vantage/addons-<luci>-<packages>` (`--cache <dir>`, never inside
the repository), copies the data files the add-ons read from the device
into `<cache>/fixtures`, and starts the replay with every add-on as
`--app-dir` and `--fixtures dev/replay/fixtures/addons --fixtures
<cache>/fixtures`. Arguments after `--` go to `server.js`;
`--fetch-only` prints the command instead. Needs the recording and rootfs
like any replay, and network access only for the first fetch.

`dev/replay/fixtures/addons/` holds the device side, documentation values
only: uci configs, runtime and report files, `exec.json` outputs and
stand-ins for the add-ons' rpcd plugins (`luci.ddns`, `luci.upnp`,
`luci.wol`, `luci.wireguard`, `luci.https-dns-proxy`, `rpc-sys`, and a
`network` wrapper that adds the `wireguard` protocol). A `wg0` interface
with two peers is added to the recorded network config. Its
`root/sys/fs/pstore/dmesg-ramoops-0` is an invented kernel log tail of an
arm64 oops that ended in a panic, with documentation addresses in its
other lines: `luci.vantage crash` (the stand-in) reads it as the plugin
reads pstore, so the System tile and the device's details show a crash
kept; its time is the file's mtime.

Covered: acme, adblock, attendedsysupgrade, banip, ddns, https-dns-proxy,
nlbwmon (with `luci-lib-chartjs`), sqm, statistics (setup pages), ttyd
(settings), upnp, watchcat, wol and `luci-proto-wireguard` (status page,
interface, peers). Not covered:

- luci-app-openvpn is still Lua (`luasrc/`, no `menu.d`); the replay
  cannot run it, so it is not fetched.
- Statistics graphs: rrdtool renders them on the device (exec), so the
  graph pages stay on "Loading data…".
- Attended Sysupgrade's search needs `sysupgrade.openwrt.org`; the
  replay's CSP blocks it (no network), so it stays on "Searching…".
- The ttyd terminal is a separate daemon on its own port; its iframe
  stays empty.

## Demo mode (`--demo`)

For screenshots, screen shares and bug reports: `--demo` pseudonymises the
recording when it is loaded (`demo.js`), before any reply, template or
synthetic generator can read it. Every JSON value, JSON key and text output
(ubus replies, `log read`, `dmesg`, `ip neigh/route`, the nft ruleset, the
process list) goes through the same mapping, which is deterministic for a
mirror and consistent within a run:

| Recorded | Served in demo mode |
|---|---|
| universal MAC / BSSID | `00:00:5E:00:53:xx` (RFC 7042 documentation range) |
| locally administered MAC | `02:00:5E:00:53:xx` (U/L bit kept: randomised clients still show as private) |
| multicast MAC | `01:00:5E:90:10:xx` |
| bare 12-digit form of a known MAC (bridge ids, DUIDs) | the same demo MAC |
| private IPv4, per /24 | first network `192.0.2.0/24`, second `198.51.100.0/24`, last octet kept (the gateway stays `.1`) |
| other IPv4 networks, public IPv4 | `203.0.113.x` |
| global IPv6 | `2001:db8:<n>::/48`, subnet id kept |
| unique-local IPv6 | `2001:db8:fd0<n>::/48` (there is no documentation ULA prefix) |
| long interface identifiers (EUI-64, random) | `::<n>`, so link-local addresses become short `fe80::<n>` |
| AP hostname | `vantage-ap` |
| SSIDs, by band in wireless config order | 2.4 GHz `Harbor`, `Harbor-IoT`, `Harbor-Guest`; 5 GHz `Harbor-5G`; 6 GHz `Harbor-6E` |
| client hostnames, WPS device names | generic names by device type (`office-printer` / `Office printer`, `phone`, `laptop`, ...), else `device-<n>` / `Wireless device <n>` |
| search domains | `home.arpa` |
| DUIDs | `0004 00005e0053xx...` |
| Wi-Fi country code | `US` (the country list marks US active); channel and power data stay as recorded |
| time zone | `UTC` / `UTC0` |
| SSH key fingerprints in logs | a fixed `SHA256:demo...` placeholder |
| `serial` / `serial_number` / `sn` fields | removed |
| client names only found in DHCP log lines (`DHCPACK`, `not giving name`) | generic names, like other clients |
| bridge ids (`8000.<mac>`), bare 12 digits after `mac`/`bssid`, a known MAC's last three bytes after `_`/`-` (`ESP_xxxxxx`), EUI-64 identifiers (`a65e60fffe112233`, colon form), solicited-node groups | the matching demo MAC / identifier |
| DUIDs in text (`DUID ...`, `duid=`, `client-id`) | `0004 00005e0053xx...` |
| a recorded RPC error (its message and data are the device's own text) | the code is kept, the message is `Recorded error`, the data is dropped |
| UPnP port maps (`luci.upnp get_status`): `host_hint`; `descr`, the text a client's software chose for its map | a client name, like other clients' (none where it is too short or a generic word to map); `Port map <n>`, one per original, in that reply only (miniupnpd's own `NAT-PMP <port> <proto>` is kept); internal addresses like all others |
| WireGuard peers' names (`luci.wireguard getWgInstances`); names of access points and routers (`vantage.collector report`, `luci.vantage.pair status`, pairing codes); devices of the Tailscale tile; the comment of an SSH public key | client names, one per original (`device` where it is too short or a generic word to map) |
| a WireGuard endpoint's host name | `host<n>.example.net` |
| base64 keys in any text: WireGuard's and SSH public keys | other bytes in the same form, one per original; a key's id in an `authorized_keys` comment goes with it |
| provider tiles (`vantage.tile.<id> status`): any other text in an item's `text` or `rows` that doesn't look technical | `text-<n>`; title, note and labels are kept (the provider's own words) |
| `Serial :` lines, `SerialNumber:`, `serial=`/`sn=` in text | zeros |
| uci free text (default-deny): any string under an option not known to be technical (`description`, `notes`, firewall rule `name`, uhttpd `commonname`/`location`/`organization`, NTP servers outside `*.pool.ntp.org`/`*.openwrt.org`, ...) unless it looks technical itself | `<option>-<n>` or `host<n>.example.net`, also where the same text appears elsewhere (nft comments, logs); fw4's default rule names and the `luci` config are kept |

Kept: the device model and board name (the product), interface names,
firmware and kernel versions, counters, rates, signal and noise values.

Names are found the way `security-tests/check_private_addresses.js` finds
mirror identifiers (its list is merged in: names with spaces and quotes,
WPS names from hostapd client signatures, names from DHCP log lines,
WireGuard peers, access points and tailnet devices).
`node --test tests/` asks every recorded call through a demo-mode store when
the mirror is present and requires zero findings from the checker's
detectors and zero recorded identifiers or replaced originals, in any
spelling, in the answers (`tests/demo.test.js`); a canary mirror in the same
test covers the shapes above without relying on the checker's list.

**Limits.** Identifiers are recognised by shape (addresses, MACs and what
is derived from them) and by where they are recorded (the keys and log
lines above); uci values are default-deny. Other free text, such as a
person's name typed into a log message, a process argument or an
interface description outside uci, is not recognised in general. Look at
a screenshot before you share it.

Files served from the mirror's `static/` directories (LuCI's own
JavaScript) are not rewritten; some stock views contain example addresses
such as placeholders in forms, which are LuCI's, not the device's.

    node dev/replay/server.js --mirror ../vantage-mirror --port 8106 --demo \
        --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
        --app-dir luci-app-vantage

The README screenshots (`docs/screenshots/`) were taken this way.

Theme package (`luci-theme-vantage/`; templates are picked up from its
`ucode/template/themes/vantage/`, `menu-vantage.js` and `vantage-theme/*.js`
from its `htdocs/luci-static/resources/`):

    node dev/replay/server.js --mirror ../vantage-mirror --port 8086 \
        --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
        --app-dir luci-app-vantage

Dashboard package (`luci-app-vantage/`) under the prototype theme and
under bootstrap (no `--theme-dir`):

    node dev/replay/server.js --mirror ../vantage-mirror --port 8096 \
        --theme-dir prototypes/graphite/htdocs/luci-static/graphite --theme graphite \
        --app-dir luci-app-vantage
    node dev/replay/server.js --mirror ../vantage-mirror --port 8097 \
        --app-dir luci-app-vantage

Dashboard prototype (`prototypes/app`, reference only) under both prototype
themes:

    node dev/replay/server.js --mirror ../vantage-mirror --port 8046 \
        --theme-dir prototypes/graphite/htdocs/luci-static/graphite --theme graphite \
        --app-dir prototypes/app
    node dev/replay/server.js --mirror ../vantage-mirror --port 8047 \
        --theme-dir prototypes/paper/htdocs/luci-static/paper --theme paper \
        --app-dir prototypes/app

The recorded device still runs the old UniWRT theme; its menu entries
(Dashboard, System → Vantage Theme) are views that only work with that
theme's CSS, so they are dropped from the menu unless `--keep-uniwrt`.

## Recording format

A mirror is a directory of recordings. The replay loads every
`browser-<timestamp>/` and `ssh-<timestamp>/` directory in it, oldest
first, so newer recordings win for identical keys. The recorder that makes
them is not part of this repository; what matters is the layout:

- `browser-*/rpc.jsonl`: one JSON object per line for each ubus call the
  LuCI session made: `at` (ms since the epoch), `object`, `method`, `args`
  and the device's `result` array (or `error`), as `/ubus` returned them.
- `browser-*/http.jsonl`: one object per line for other responses: `url`
  and `body` for a page or file, or `argv` and `body` for a `cgi-exec`
  command. Bodies are kept, statuses are not.
- `browser-*/static/`: the device's static files as served (LuCI's
  `luci-static/` tree), used where the rootfs dump has no copy.
- `ssh-*/snapshots.jsonl`: repeated ubus calls over SSH, one object per
  line with `at`, `object`, `method`, `args` and `result`; the replay turns
  rows with the same key into a time series and samples it at their median
  spacing (`Live` data).

A recording holds everything the session saw, so it never goes into a
repository. Secrets (Wi-Fi keys, password hashes, tokens, private keys)
must be removed before a recording is written; `policy.js` holds the
scrub rules and the read-only allowlist a recorder is expected to apply,
and `tests/policy.test.js` covers them. Scans (`iwinfo scan`) are never
recorded: they take radios off channel; the replay generates them.
