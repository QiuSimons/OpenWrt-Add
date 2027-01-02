# Security policy

## Supported versions

Security fixes go into the [latest release](https://github.com/anothaDev/luci-theme-vantage/releases/latest).
Only that release is supported, on the [supported OpenWrt versions](docs/INSTALL.md#openwrt).

## Reporting a vulnerability

**[Report a vulnerability privately](https://github.com/anothaDev/luci-theme-vantage/security/advisories/new)**
or choose **Report a vulnerability** in the repository's Security tab.
If you cannot open the form, ask for a private contact in
[Q&A](https://github.com/anothaDev/luci-theme-vantage/discussions/categories/q-a)
without sharing any details of the problem.

Please include:

- the affected package (`luci-theme-vantage`, `luci-app-vantage`,
  `luci-app-vantage-aps`, `luci-app-vantage-traffic`,
  `luci-app-vantage-tailscale`, `luci-app-vantage-updater` or the dev tooling)
  and version, and your
  OpenWrt version
- what an attacker can do, and what they need first (logged in or not,
  on the LAN, a Wi-Fi client, a limited LuCI user, ...)
- steps to reproduce, ideally a proof of concept
- any real addresses, MACs, SSIDs or keys removed from your report

## Scope

What each package runs, writes and may change is one table in
[docs/SPEC.md](docs/SPEC.md#what-each-package-runs-and-writes). Anything
beyond it is in scope.

In scope:

- the theme's templates (`header.ut`, `footer.ut`, `sysauth.ut`), for
  example escaping, or information shown to visitors who are not logged in
- the theme's and the dashboard's JavaScript, for example markup injection
  through host names, SSIDs or other data a client controls
- the rpcd ACLs: permissions broader than documented, or writes outside
  `/etc/config/vantage` (the dashboard) and `/etc/config/vantage_theme`
  (the theme)
- the dashboard's one plugin that starts a program, `luci.vantage.ports`:
  starting anything but `/usr/sbin/ethtool -S` with the name of one of
  the device's own DSA ports, or `/sbin/swconfig dev <switch> port
  <number> get mib` for the WAN port of a switch `/etc/board.json` names (through
  `popen`, which hands that line to `/bin/sh -c`), anything a caller
  sends reaching either command line, or its writing more than an empty
  lock in `/var/run/vantage-ports`
- the optional access point add-on (`luci-app-vantage-aps`): a router's
  key doing more on an access point than fetching its report, a router
  accepting another device's report as a paired access point's, pairing
  without the add-on's permission, or its writes going beyond
  `/etc/vantage`, its own lines of `/etc/dropbear/authorized_keys`, its
  service's boot links, `/var/run/vantage-collector` and, on an access
  point, the report's empty lock in `/var/run/vantage-report`
- the optional per-device traffic add-on (`luci-app-vantage-traffic`):
  its answer giving away more than a MAC and byte counts per device (an
  address of either end), the call answered without its permission, its
  state in `/var/run/vantage-traffic` readable by another account, or
  the add-on writing anything else on the device
- the optional Tailscale tile (`luci-app-vantage-tailscale`): its
  service (which runs as root) changing anything of Tailscale's, sending
  tailscaled anything but its one status request, a caller's input
  reaching tailscaled, passing on the login link, a key, an endpoint or
  text of another device's choosing, the tile answered without its
  permission, another account able to publish its object, or the add-on
  writing anything on the device
- the optional updater add-on (`luci-app-vantage-updater`): running
  anything other than `apk`/`opkg` on already-installed allowlisted
  Vantage packages (and the shell that limits their time and output),
  bypassing signature checks, a caller's input reaching a command line,
  offering or making an upgrade from an incomplete list of packages,
  deleting anything but LuCI's index cache files in `/tmp`, running
  without its permission, or its state in `/var/run/vantage-updater`
  readable by another account
- packaging: the install and removal scripts, file permissions
- the dev tooling that handles recorded device data (`dev/replay/`),
  for example real identifiers leaking into demo output or the
  repository

Out of scope:

- bugs in LuCI, rpcd, uhttpd, OpenWrt or other packages that Vantage only
  uses. Report those to the OpenWrt project. If you are unsure where a
  problem belongs, report it here and we will help route it.
- information that LuCI's core templates put on every page, including
  error pages for visitors who are not logged in (the `L.env` script with
  the LuCI build, and on 404 pages the menu tree); see
  `docs/luci-contract.md` section 2

## What to expect

This is a small project maintained in spare time. We will acknowledge your
report as soon as we can, keep you informed while we work on a fix, and
agree on a disclosure date with you. We will credit you in the release
notes if you want.
