# AGENTS.md

Read the [contribution guide](CONTRIBUTING.md) and the agreed scope before
working on a change. The implementation and verification rules below apply
to every package.

## Contributions

- Keep each PR to one change. Small fixes, documentation and translations
  can go straight to a PR. For features, integrations and larger changes,
  agree on scope in an issue before implementation. Check the
  [provider contract](docs/TILES.md) before proposing a new dashboard API.
- Use the [issue forms](.github/ISSUE_TEMPLATE/) and the
  [PR template](.github/pull_request_template.md). Link the issue if one
  exists, explain the observed behavior and give a reproducible check.
  Distinguish tests run from checks skipped. Keep early work in draft.
- Never weaken a test to make it pass. For fixes, reproduce the failure
  and add regression coverage where possible. Explain any change to an
  existing expectation. Flag ACL, template, installation and upgrade impact.
- Leave version bumps to releases. Change workflows, security tests,
  keys, build tooling or release manifests only when the task requires
  it and explain why. Follow the Git and device rules below.

## The project

Six LuCI packages for OpenWrt 25.12 and 24.10 (a theme, a dashboard and four optional
add-ons to it) plus offline tooling. No npm, no
`package.json`, no build step for the UI: the files under `htdocs/` and
`ucode/` ship as they are.

| Path | What |
|---|---|
| `luci-theme-vantage/` | Theme: ucode templates (`ucode/template/themes/vantage/*.ut`), CSS and icons (`htdocs/luci-static/vantage/`), shell script (`htdocs/luci-static/resources/menu-vantage.js`, `vantage-theme/host.js`), `root/etc/uci-defaults/30_luci-theme-vantage`, `postrm` in the `Makefile` |
| `luci-app-vantage/` | Dashboard at `admin/dashboard`: views (`htdocs/.../view/vantage/overview.js` coordinator/RPC/polling; `firewall.js`, the Network → Firewall → Overview tab), native LuCI `baseclass` modules (`htdocs/.../vantage/*.js`, including UI feature modules `kit.js`, `grid.js`, `hero.js`, `chart.js`, `clients.js`, `drawer.js`, `walk.js` exposing plain `.methods` maps), `app.css`, menu entry, rpcd ACL (`root/usr/share/rpcd/acl.d/`), rpcd ucode plugin `luci.vantage` (`root/usr/share/rpcd/ucode/luci.vantage`), executable rpcd plugin `luci.vantage.ports` (`root/usr/libexec/rpcd/luci.vantage.ports`: a DSA switch's own port counters, through `ethtool`), default `/etc/config/vantage`, `root/etc/uci-defaults/30_luci-app-vantage` (removes the packaged copy an upgrade leaves beside it) |
| `luci-app-vantage-aps/` | Optional add-on: the access points a router's dashboard shows, read over SSH. Pairing page (`htdocs/.../view/vantage/aps.js`, Network → Access points), rpcd ucode plugin `luci.vantage.pair` (`root/usr/share/rpcd/ucode/luci.vantage-pair`), shared checks (`root/usr/share/ucode/vantage/aps.uc`), the collector daemon and the report command (`root/usr/libexec/vantage/`), init script, its removal script (`postrm` in the `Makefile`), its own ACL groups and catalogue |
| `luci-app-vantage-traffic/` | Optional, experimental add-on: per-device traffic from the router's connection tracking. Executable rpcd plugin `luci.vantage.traffic` (`root/usr/libexec/rpcd/luci.vantage.traffic`, a ucode script rpcd runs as a process), its removal script (`postrm` in the `Makefile`), its own ACL group and catalogue; nothing in `htdocs/` (the dashboard draws it); `dev/traffic/bench.uc` measures a read on a device |
| `luci-app-vantage-tailscale/` | Optional add-on: a provider tile (`docs/TILES.md`) with the router's tailnet. Its service (`root/usr/libexec/vantage/tailnet`, ucode under procd as root, `root/etc/init.d/vantage-tailnet`) publishes `vantage.tile.tailnet`; its module (`root/usr/share/ucode/vantage/tailnet.uc`) reads tailscaled's LocalAPI and makes the tile; the tile's ACL group (`vantage-tile-tailnet`), its removal script (`postrm` in the `Makefile`) and catalogue; no rule of ubusd's; nothing in `htdocs/` |
| `luci-app-vantage-updater/` | Optional add-on: in-LuCI updater (`htdocs/.../view/vantage/updater.js`, System → Vantage Updates) for already-installed Vantage packages from the router's configured signed `apk`/`opkg` repository. Pure module (`root/usr/share/ucode/vantage/updater.uc`), executable rpcd plugin `luci.vantage.updater` (`root/usr/libexec/rpcd/luci.vantage.updater`), detached worker (`root/usr/libexec/vantage/updater-worker`), admin-only ACL group (`luci-app-vantage-updater`), `postrm` in the `Makefile` and catalogue |
| `dev/replay/` | Offline LuCI server that replays a recording; see its README |
| `dev/e2e/` | Self-contained synthetic LuCI harness (`harness.js`) and real-browser E2E/geometry runner (`run.js`: Playwright in CI, built-in Chromium CDP locally) |
| `dev/verify.sh` | Single-command runner for unit tests, `update.sh --check`, all four security checks and optional `--e2e` |
| `dev/build/` | `sdk-build.sh`: reproducible build in the OpenWrt SDK image (podman) |
| `dev/icons/build.js` | Generates the status icon set; edit the generator, not the SVGs |
| `dev/icons/app-icons.js` | Draws the home screen icons (manifest PNGs, `apple-touch-icon.png`) from `logo.svg`; regenerate, don't edit the PNGs |
| `dev/i18n/` | `update.sh`: translation templates and catalogues (`po/`, file-only `#:` locations) with LuCI's i18n tools; `catalog.js`: LuCI's catalogue format (tests, replay `--lang`) |
| `tests/`, `security-tests/` | `node:test` suite (shared DOM stub `tests/dom-stub.js`, `tests/frame-discipline.test.js`, `tests/modules.test.js`) and the four security checks |
| `prototypes/` | Design references. Do not edit or ship them |
| `docs/` | `SPEC.md` (product), `luci-contract.md` (what LuCI needs from a theme), `INSTALL.md`, `TILES.md` (provider tiles, experimental) |

## Hard rules

1. **No real devices.** Do not SSH to, copy to, browse, or run any
   recorder against a router or access point unless the human asks for
   exactly that in the current conversation. All UI work goes through the
   replay.
2. **No real network data in the tree.** Recordings live outside the
   repository (by default `../vantage-mirror`) and are never copied in. Use
   documentation values everywhere, in code, tests, fixtures and docs:
   IPv4 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; IPv6
   `2001:db8::/32`; MACs `00:00:5E:00:53:xx` (invented locally administered
   ones: `02:00:5E:xx:xx:xx`). Not even OpenWrt's default LAN address.
   `check_private_addresses.js` enforces this.
3. **Screenshots only from `--demo` mode** of the replay, which
   pseudonymises the recording.
4. **DOM from data only through `E()` / `dom.create()` with text nodes.**
   A bare string as content becomes `innerHTML`, so pass text inside an
   array: `E('span', {}, [ name ])`. No `innerHTML`, `outerHTML`,
   `insertAdjacentHTML` or `document.write`. Event handlers are functions,
   never strings; build URLs with `L.url()`. `check_dom_sinks.js` enforces
   this.
5. **Templates escape everything.** `{{ }}` does not escape: use
   `entityencode(v, true)`, and `striptags()` for titles. Never output
   `fuser`. On pages for visitors who are not logged in (login, 404,
   CSRF) the theme adds nothing about the device, only the login page's
   hostname heading (encoded), the HTTPS ports its script may move to
   (none where `luci.main.vantage_https` is `stay`), colour mode,
   colour palette and validated custom colours, background, whether
   Low-power router is on (which stills that background) and Motion when
   not in focus (which lets it move without the focus) (LuCI's core header
   still prints its `L.env` script; that is upstream, see
   `docs/luci-contract.md` section 2). Inline scripts carry no data. Stay within
   the ucode subset that `dev/replay/ut.js` compiles. `test_templates.js`
   enforces this.
6. **The ACL stays minimal and matches the code.** Every `rpc.declare` in
   the app must be granted in `luci-app-vantage.json`, and every grant must
   be used (five calls are granted elsewhere instead: `vantage.collector
   report` by the add-on, see the end of this rule; LuCI's own
   `luci.wireguard getWgInstances` by `luci-proto-wireguard`, so that
   only a login holding LuCI's group for it sees the WireGuard tile;
   LuCI's own `luci.upnp get_status` by `luci-app-upnp`, asked only
   where LuCI's menu lets the login open that package's page, so that
   only a login holding its group sees the UPnP tile;
   `luci.vantage.traffic hosts` by `luci-app-vantage-traffic`, so that
   only a login holding that add-on's group sees per-device traffic; and
   the provider tiles' `vantage.tile.<id> status` (experimental,
   `docs/TILES.md`) by the provider package's own group
   `vantage-tile-<id>`, so that only a login holding that group sees its
   tile, called without arguments for ids the view reads from the
   session's own ACL (`session access` without an object, once a page),
   and granted by no group of the app or the add-ons;
   `test_acl_policy.js` pins all five). The read group is read-only and never reads Wi-Fi keys
   (wireless data comes from the plugin's `wireless` method; LuCI's own
   groups, such as `luci-base-network-status`, can); reverse DNS
   sits in its own optional group (`luci-app-vantage-rdns`); the names
   group (`luci-app-vantage-names`) grants the plugin's `set_alias`,
   `set_port` and `set_quiet`, which validate and write `/etc/config/vantage` themselves,
   and reading that config. No group of the app grants uci writes; the theme's own group
   (`luci-theme-vantage`) writes `/etc/config/vantage_theme` and nothing
   else. No `file.exec`. The plugin's name rules must match
   `names.js` and `dev/replay/vantage-plugin.js` (`tests/plugin.test.js`).
   Adding a call means changing the view, the ACL JSON and the allowlist in
   `security-tests/test_acl_policy.js` together, and saying why in the
   commit message. Point out any ACL change to the human.
   The dashboard starts one of two programs, both to read a switch
   chip's counters: its executable rpcd plugin `luci.vantage.ports` runs
   `/usr/sbin/ethtool -S` with the name of one of the device's own DSA
   ports (#156) or, on a device without one, `/sbin/swconfig dev
   <switch> port <number> get mib` for the WAN port of a switch
   `/etc/board.json` names (#166), and nothing else, one call at a
   time, through `popen`, which hands that line to `/bin/sh -c`; the
   ports, the name rule (no character the shell reads), the caps and
   both command lines are pinned in
   `test_acl_policy.js`, and `luci.vantage` and every other file of the
   dashboard and the theme start nothing (but their two uci-defaults
   scripts, which the package manager runs at install; the dashboard's
   only removes the packaged copy of its config, pinned there too). The
   theme's scripts ask for one program, LuCI's own read of the ruleset on
   Status → Firewall (`/usr/sbin/nft --terse --json list ruleset`), by
   LuCI's grant for that page (`tests/nftflow.test.js`). What every
   package runs and writes is one table in `docs/SPEC.md` ("What each
   package runs and writes"): change it with the code. The access points
   add-on (`luci-app-vantage-aps`) runs programs and
   writes files outside uci, each listed line by line in
   `test_acl_policy.js` (the pairing plugin, the report, the collector):
   changing one of those lines means changing the test with it, and saying
   why. Its group (`luci-app-vantage-aps`) is for administrators; seeing
   the access points (`vantage.collector report`) is its second group,
   `luci-app-vantage-aps-view`. The dashboard's groups grant nothing of
   the add-on. The traffic add-on (`luci-app-vantage-traffic`) runs
   nothing and writes only its counters' state in
   `/var/run/vantage-traffic` (root's, 0700, files 0600): its plugin's
   reads and writes are listed line by line in `test_acl_policy.js`, its
   answer holds MACs and byte counts only, and its one call is its own
   group's; the dashboard's groups grant nothing of it. The Tailscale
   add-on (`luci-app-vantage-tailscale`) runs nothing and writes
   nothing: its service runs as root, procd's default, as OpenWrt's other
   services do, and publishes `vantage.tile.tailnet` without a rule of
   ubusd's (the package ships none: one would let another account
   publish the object while the service is down and be handed the
   viewers' sessions); nothing of the package signals ubusd (a hangup
   makes ubusd read its rules again, from freed memory in OpenWrt 24.10
   and 25.12). Over tailscaled's socket
   (`/var/run/tailscale/tailscaled.sock`) root could change Tailscale:
   what keeps the service to a read is its module, which sends one
   constant request, `GET /localapi/v0/status`, within a time budget and
   a size cap, with nothing a caller sends reaching the socket; the tile
   is made of the fields its module lists (never the login link, keys,
   endpoints or owners), and its call is its own provider group's
   (`vantage-tile-tailnet`). `test_acl_policy.js` pins the service, the
   request, every line that reads a field, the absence of a ubusd rule
   and of a user, and every signal the package sends (rpcd's hangup on
   removal alone). The updater add-on (`luci-app-vantage-updater`) is for
   administrators only, behind its own group (`luci-app-vantage-updater`),
   and runs only `/usr/bin/apk` or `/bin/opkg` (never `--allow-untrusted`
   or `--force-*`), through one fixed shell script that limits their time
   and output, for already-installed allowlisted `luci-(theme|app|i18n)-vantage*`
   packages. Only `upgrade` accepts a browser argument, the confirmation ID
   issued locally by the last successful check. No browser input reaches
   the command line. The updater keeps its state in
   `/var/run/vantage-updater` (root's, 0700, files 0600), and its worker
   clears only regular files named `luci-indexcache*` in `/tmp` itself;
   `test_acl_policy.js` pins its ACL, menu, view,
   module, plugin, worker and `postrm`.
7. **Theme and app stay independent.** The app is styled only through the
   theme's `--v-*` custom properties, each with a fallback, and its classes
   are `vt-*` scoped under `.vt-app`. The theme doesn't style app
   internals. The app must still work under Bootstrap (replay without
   `--theme-dir`).
8. **Git.** Do not commit or push unless asked. No AI attribution anywhere:
   no `Co-Authored-By` or "Generated with" trailers in commits or pull
   requests, and no such notes in code or docs.
9. **Files.** No `rm -rf` on variable or glob paths. Do not stop processes
   you did not start (a replay server on a port may be the human's).

## Dev loop

Needs Node.js (the maintainer uses a current release; there are no
dependencies to install).

The replay needs two local inputs that are not in the repository: a
recording (`--mirror`, in the format described in `dev/replay/README.md`
under Recording format) and a LuCI 25.12 root
filesystem for the core templates and static files (`--rootfs` or
`$VANTAGE_ROOTFS`). If either is missing, say so and stick to the tests; do
not fake them.

```sh
# theme + app, pseudonymised (use for screenshots)
node dev/replay/server.js --mirror ../vantage-mirror --port 8106 --demo \
    --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
    --app-dir luci-app-vantage

# app under Bootstrap
node dev/replay/server.js --mirror ../vantage-mirror --port 8097 --app-dir luci-app-vantage
```

Open `http://127.0.0.1:<port>/`; any username and password log in. Files
are read on every request, so reload the page after an edit. Save & Apply
only changes an in-memory overlay. Pick a free port. The replay listens on
127.0.0.1 only and never forwards anything to a device.

## Verify

Run `./dev/verify.sh` (or every check below) before you call a change done:

```sh
./dev/verify.sh               # runs unit tests, i18n check and all four security checks (--e2e adds browser checks)

node --test tests/            # UCODE=/path/to/ucode also runs the real rpcd plugin
                              # (dev/ci/build-ucode.sh builds one, with libuci)
dev/i18n/update.sh --check    # translation templates match the sources
node security-tests/check_dom_sinks.js
node security-tests/test_templates.js
node security-tests/test_acl_policy.js
node security-tests/check_private_addresses.js --require-mirror --mirror ../vantage-mirror
node dev/e2e/run.js           # real-browser geometry & interaction checks
```

Leave out `--require-mirror --mirror ...` only when there is no mirror
(it then also can't look for recorded hostnames and SSIDs). For packaging
changes (Makefiles, `root/`, uci-defaults, postrm), also build:

```sh
dev/build/sdk-build.sh 25.12.6      # builds the committed HEAD into dist/25.12.6/
```

It builds from a clean clone of a commit, so uncommitted edits are not in
the result.

## Style

- Tabs for indentation. Every JS file starts with `'use strict';` and
  LuCI `'require ...';` lines. Use LuCI idioms: `view.extend({...})`,
  `baseclass.extend({...})`, `rpc.declare()` at the top of the file,
  `poll.add()`, `L.resolveDefault()`, `_()` for user-visible strings.
- App JavaScript (`luci-app-vantage/`) is ES5 style: `var`, function
  expressions, no arrow functions. Theme JavaScript (`menu-vantage.js`,
  `vantage-theme/`) uses `const`/`let` and arrow functions. Follow the file
  you are in. No ES modules, no dependencies, no CDNs, no fonts or other
  files from another host. The one font the theme carries, its
  fixed-width one, is in the package (`fonts/`, built by
  `dev/fonts/build.sh`); text uses the system's fonts.
- CSS is shipped unminified (`LUCI_MINIFY_CSS:=0`) because it uses modern
  syntax; JS may go through LuCI's jsmin in builds.
- **Translations.** Wrap every user-visible string in `_()` (templates:
  `entityencode(_('...'), true)`), including titles, tooltips and
  `aria-label`s. Translation changes the words only, never the display
  format: keep today's output exactly (e.g. link speeds `2.5 Gbit/s`, TX
  power `0 dBm`) by putting the format into the string,
  `_('%s Gbit/s').format(v)`, `_('%d dBm').format(p)`, rather than
  switching to other `fmt` helpers. Placeholders are positional (LuCI's
  `String.format`). After adding, changing or removing strings, run
  `dev/i18n/update.sh` and commit `po/templates/*.pot` and the updated
  catalogues; CI fails on `dev/i18n/update.sh --check` otherwise.
  Catalogues are `luci-app-vantage/po/<lang>/vantage.po`,
  `luci-app-vantage-aps/po/<lang>/vantage-aps.po`,
  `luci-app-vantage-traffic/po/<lang>/vantage-traffic.po`,
  `luci-app-vantage-tailscale/po/<lang>/vantage-tailscale.po`,
  `luci-app-vantage-updater/po/<lang>/vantage-updater.po` and
  `luci-theme-vantage/po/<lang>/vantage-theme.po`; nothing else goes in
  `po/`.
- Comments are short and say why, not what.
- Status icons come from `dev/icons/build.js`; regenerate them, don't
  hand-edit the SVGs.

## Commits

Imperative subject line, blank line, then a wrapped body saying what
changed per package and why. No trailers of any kind for AI tools.

## Reference

- [`docs/SPEC.md`](docs/SPEC.md): scope and security requirements
- [`docs/luci-contract.md`](docs/luci-contract.md): what LuCI 25.12 expects
  from a theme (required hooks, CSS, template scope)
- [`dev/replay/README.md`](dev/replay/README.md): replay options, synthetic
  data, demo mode
- [`docs/INSTALL.md`](docs/INSTALL.md): installing and packaging behaviour
