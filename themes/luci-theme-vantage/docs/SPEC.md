# Vantage — v1 specification

Status: **implemented** (v1, released as 1.x). This is the contract
the packages are built and reviewed against; section 5 lists what is
not built yet.

Vantage is a LuCI theme plus a companion dashboard app for OpenWrt. It
takes its cues from the *functionality* of managed-network consoles —
seeing the whole network at a glance, drilling into any client, radio or
port in one click, finding anything by typing — not from their look.

## 1. Goals

1. Every stock LuCI page works and looks deliberate under Vantage: no
   unstyled widget, no broken dropdown, no stuck spinner (see
   `docs/luci-contract.md`).
2. Navigation is fast: any page is two clicks or one Ctrl+K away.
3. The dashboard answers "is my network OK, and if not, where?" within a
   glance, on real devices with real quirks (APs without DHCP, missing
   noise values, placeholder model strings).
4. Safe by construction: app in v1 writes only its own config, narrow ACLs, template and
   DOM security checks in CI.
5. Small and offline: no CDNs, no fonts from another host, no
   frameworks, works on a 128 MB device, first paint under 1 s on the
   device's own web server.

### Non-goals (v1)

- Replacing LuCI's forms or views; Vantage styles and wraps them.
- Device-changing actions from the dashboard (v2, behind their own ACLs).
- History/graphs (v2 plugin), topology maps (later).

## 2. Packages

| Package | Contents | Depends |
|---|---|---|
| `luci-theme-vantage` | ucode templates, CSS, icons, `menu-vantage.js` (shell: rail, top bar, palette, tabs, indicators), login page, its rpcd ACL (`/etc/config/vantage_theme` only), that config | `+luci-base` |
| `luci-app-vantage` | dashboard + inspector views under `admin/dashboard` (landing page), its rpcd ACL (reads + its own config only), its rpcd ucode plugin `luci.vantage` (key-free wireless status, temperatures, the cause of the last kernel crashes kept in pstore, the wired hosts of its bridges and of its networks without one, the radios' channel survey, validated alias writes), its executable rpcd plugin `luci.vantage.ports` (a DSA switch's own port counters, read with `ethtool -S`), `/etc/config/vantage` | `+luci-base +rpcd +rpcd-mod-iwinfo +rpcd-mod-ucode +ucode-mod-uci +ucode-mod-ubus +ucode-mod-fs +ucode-mod-rtnl +ucode-mod-nl80211` (rpcd-mod-iwinfo, ucode-mod-fs, ucode-mod-rtnl and ucode-mod-nl80211 beyond luci-base; Wi-Fi images already have rtnl and nl80211, as wifi-scripts needs them); reverse DNS (`rpcd-mod-rrdns`), mDNS (`umdns`), `ethtool` (a DSA switch's own counters) and hostapd's ubus objects are optional and degrade |
| `luci-app-vantage-aps` (optional) | the access points a router's dashboard shows, over SSH (section "Other access points"): the Network → Access points page, its rpcd ACL and ucode plugin `luci.vantage.pair` (pairing), the collector service (router) and the report command (access point) | `+luci-app-vantage +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-uci +ucode-mod-uloop`; Dropbear at run time (server on the access points, `dbclient` on the router), not as a dependency |
| `luci-app-vantage-traffic` (optional, experimental) | per-device traffic for hosts that share a port of the router, from its connection tracking (section "Per-device traffic"): its rpcd ACL and an executable rpcd plugin, `luci.vantage.traffic`, which rpcd runs as a process of its own | `+luci-app-vantage +rpcd +ucode +ucode-mod-fs +ucode-mod-rtnl +ucode-mod-uci`; `kmod-nf-conntrack` with accounting at run time (a router's default), not as a dependency |
| `luci-app-vantage-tailscale` (optional) | a read-only provider tile for the local Tailscale service | `+luci-app-vantage +ucode +ucode-mod-socket +ucode-mod-ubus +ucode-mod-uloop` |
| `luci-app-vantage-updater` (optional) | in-LuCI updater (**System → Vantage Updates**) for already-installed Vantage packages from the router's configured signed `apk`/`opkg` repository: its view, stylesheet, menu entry, admin-only ACL, pure ucode module `vantage.updater`, executable rpcd plugin `luci.vantage.updater` and detached worker `updater-worker` | `+luci-base +rpcd +ucode +ucode-mod-fs` |

The theme is useful alone; the app alone works under any theme but is
designed for Vantage. With both installed and another theme selected, the
dashboard steps aside: `admin/dashboard` opens LuCI's own landing page
instead (`luci-mod-dashboard`'s Status → Dashboard, else Status →
Overview). The view decides this in the browser, because LuCI caches the
menu tree across theme switches; a HEAD request for the theme's
`menu-vantage.js` tells whether the theme is installed. Names used
everywhere: theme dir `vantage`, media URL `/luci-static/vantage`, uci
`luci.themes.Vantage`, config `/etc/config/vantage`.

## 3. Theme v1

### Shell

- **Icon rail** (left, 56 px) with the top-level categories from
  `ui.menu`. Click a category to toggle its **flyout**, or pin the rail
  open to expand categories inline. The browser remembers that choice.
  Click a page's arrow to expand or collapse its children. The page name
  stays a link. Moving the pointer leaves menus as they are. Right and
  left arrow keys open and close a branch. Reduced motion skips the
  animation. The star pins a page to the expanded rail and the × beside
  it removes it. The × appears on hover or keyboard focus and stays
  visible on touch. While a known form loads, a spinner takes the place
  of the arrow so the star stays put. An open destination stays open
  in the pinned rail while LuCI loads its tabs. The browser tab carries
  open route keys and the scroll offset to the next page, which consumes
  them and restores only the destination. A known tab link also opens
  its ancestors when browser storage is unavailable. The rail and pinned list use
  Backup/Firmware. The palette keeps LuCI's full title.
  Only paths still present in the current login's menu
  are eligible. The browser stores route keys, never page labels.
  Shortcuts to common LuCI tabs use the combined DHCP and DNS page on
  24.10 and the separate views on 25.12. On the loaded page, the actual
  tab controls and translated headings decide which targets are available.
  Ambiguous groups have no shortcuts. Selecting a tab on the same form
  preserves changes in progress. Diagnostics shortcuts focus an input
  without submitting it.
- **Page loads.** On supporting browsers the previous rail and top bar
  cover the brief gap while LuCI rebuilds them. Both pages must have a
  signed-in shell. The browser transition excludes the page content.
  Search stays in place as the device name and refresh status arrive.
- **Top bar**: breadcrumb (Category › Page › Tab; a crumb that only
  repeats the one before it, "System › System", is shown once, with the
  deeper link), **command palette**
  (Ctrl+K or `/`): fuzzy search over every menu page, recent pages first.
  It also lists what a provider has. When it opens and each time the
  query changes it sends `vantage:palette` on `window`, detail
  `{ query, add }`, and a listener (the dashboard, while its page is
  open) hands `add()`, there and then, a list of entries
  `{ kind, title, detail, words, run }`: `kind` is `client`, `radio`,
  `ssid` or `interface` and picks the header; `title` is matched as a
  page's title is, `detail` (the row's second text) and `words` (never
  shown) as a page's path is; `run` is a function, called on Enter or a
  click. The palette looks at the first 64 entries, takes the first
  eight of a kind and drops any that is not of this form (a known kind,
  a function, strings of at most 128 characters, 512 for `words`); their
  text reaches the page as text nodes only, and nothing of them goes
  into a URL. Without a query they follow the pages and actions; with
  one, each kind is ranked on its own under its header and the part that
  holds the best match comes first (the pages on a tie, which then need
  no header). On a phone such a row has its second text under its name.
  With a listener answering, the prompt mentions devices (`Jump to a
  page, device or action…`); with no listener (any other page, the theme
  without the dashboard) it asks for a page or action and lists pages
  only.
- **Indicators** as pills; the unsaved-changes count is prominent and
  opens the changes dialog. When the bar runs short of room the host
  chip gives way first, and at 900 px and below the pills shrink (the
  auto-refresh pill to a pause or play sign, the changes pill to its
  count), so the breadcrumb is cut last. The auto-refresh dot is the only
  thing in the shell that pulses: a slow, soft ring while refreshing, still
  while paused, and fast while the dashboard reports a problem: amber while
  it reconnects or warns, red for an error.
- **Host chip**: hostname · model (board name when the model string is a
  placeholder), from `system board` via rpc in the menu script; a name
  the other contains (compared without case and punctuation) is left
  out. The chip links to Status → Overview, which has the rest of the
  system details.
- **Page title**: "Page · hostname". While the dashboard reports that
  something needs attention it starts with how many checks do, "(2)
  Dashboard · hostname", so a tab left in the background shows it; the
  mark is in front because a narrow tab cuts the title's end. The
  dashboard sets `data-vt-alert` (`warn` or `err`, as for the refresh
  dot) and `data-vt-alert-count` on `<html>` at every paint; the theme
  watches those two attributes, takes the count only as a number from 1
  to 999 ("(!)" for a level without one, as an older dashboard sets it)
  and writes the title as text, in the one place that sets it
  (`updateTitle`), only when it changes. The mark goes when the
  dashboard reports no problem or another page loads; without the
  dashboard nothing sets it. The dashboard does not poll in a hidden
  tab (section 4), so such a tab keeps the title it was left with until
  it is shown again.
- **Theme toggle**: auto / light / dark, applied in `<head>` before CSS
  (no flash), exposed as `html[data-darkmode]`. The top bar's switch
  shows the pick (auto, sun, moon) and cycles auto → the look the system
  doesn't have → the one it has → auto, so the first click always
  changes the page. It saves as Appearance does.
- **Appearance** opens under the gear on the Display tab, with Theme,
  Text size, Logo label, Login background, Motion when unfocused and
  Hover to open sidebar (#345, off by default; when enabled for this
  browser in `localStorage` as `vantage.rail.hover`, hovering a category
  icon on the collapsed desktop sidebar opens its floating flyout with
  its pages, form shortcuts and nested tabs expanded. When LuCI supplies
  the actual tabs, the flyout keeps branches the user closed folded.
  The pinned sidebar, touch controls and open crumb switcher stay as they are).
  The Colors tab offers eight paired light/dark predefined palettes
  (Vantage, OLED, Nord, Catppuccin, Tokyo Night, Gruvbox, Rosé Pine and
  Solarized), quick accent presets, and custom colour overrides for
  Accent, Active, Warning, Error, Info and Surface in either Auto
  (auto-adapted across dark and light modes for >= 4.5:1 contrast) or
  separate Dark and Light scopes, with live preview and Reset.
  Predefined palettes and custom colour overrides (`option palette` and
  `option colors` in `/etc/config/vantage_theme`, passed as
  `data-vt-look-palette` and `data-vt-look-colors` and applied before
  first paint by `palette.js`) also apply to the login page and the
  dashboard through the `--v-*` tokens.
  When LuCI's menu includes the dashboard, the Dashboard tab offers
  Network path background, Speed units, Client rates (with a button for
  help) and Low-power router. With focus on a tab, Left and Right move
  between tabs and Home and End go to the first and last. Escape closes
  the menu and returns focus to the gear.
  Display, Colors and Dashboard settings are saved on the router for every
  browser in `/etc/config/vantage_theme` (section `appearance`), by
  sessions holding the theme's rpcd group `luci-theme-vantage` (uci `set`,
  `commit` and `revert` on that config only; rpcd refuses commit and
  revert alike while a rollback is pending, so a save starts with a
  revert and stops there, leaving nothing in the session); the
  templates pass only known values on, as `data-vt-look-*`, and
  `data-vt-look-save` says whether this login may save: `yes`, `relogin`
  (rpcd would grant the group at a new login, and no reload of rpcd has
  given it to this one yet; the install's reload reaches open logins) or
  `no` (a login's `write` list read as rpcd reads it: a list only, and
  an entry starting with `!` that matches the group refuses it; with
  several login sections for one username, `relogin` only when each of
  them would grant). Saves
  queue and only the latest pick is written. A save (revert, set,
  commit, on staging the login's tabs share) is one tab's at a time:
  under the Web Lock `vantage.look.save` where the browser has one (a
  page served over HTTPS), else under a lock of that name kept in
  `localStorage` (a tab writes its token, reads it back after 50 ms and
  saves only if the key is still its own; a lock 5 s old is taken, a
  save waits at most 5 s, and storage that keeps nothing is done
  without, so the lock never stops a save; it is not strict). A
  pick made without the group stays in that browser (`localStorage`,
  `vantage.<name>.own`) and wins there, but not for a login that may save
  (those keys are dropped); Appearance says when picks stay in the
  browser. This browser's last pick (`vantage.theme`, `vantage.login`,
  `vantage.backdrop.v1`, what the dashboard reads under another theme)
  counts until the router has one. The dashboard's chart style, network
  path form, provider tiles and layouts go the same way, in options
  `chart`, `path`, `providers` and `layout_<class>[_wired]`: Done
  under Customize saves what it changed and the router doesn't have yet
  (`vantage.view.unsaved`, kept across a failed save or a reload; until
  then this browser's copy stands), by handing it to the theme
  (`vantage:view-save`), which writes it once. Tabs share that pending
  list. Done checks each value against the browser's copy before sending
  it and again before clearing it, so an older tab leaves a newer edit
  pending. If a save fails, Customize stays open with a note. Done
  tries again, and Esc or the Customize button leaves without saving.
  The template passes them on as `data-vt-look-chart`,
  `data-vt-look-path`, `data-vt-look-providers` and
  `data-vt-look-layout`, logged in only and in their form only (`path`:
  `full` or `compact`; `providers`: one to three ids of 1-7 letters
  with a space between, or `-` for none), and
  `vantage.layout` validates them again. The router's come first for a
  login that may save; any other keeps this browser's, and sees the
  router's where it has none. Without the theme they stay in the browser.
- **Updates** shows the installed version and **Check
  for updates** (#102). On that click the browser reads the project's
  24.10 package list on GitHub Pages (the same release as 25.12's),
  without cookies or a referrer. `menu-vantage.js` has one request and
  one place that knows the URL (`askLatest`, `UPDATE_INDEX`). Only a
  version number passes: two to four dotted numbers, compared part by
  part as numbers (1.0.9 < 1.0.10 < 1.1), the package release (`-r1`)
  left out; anything else is no answer. The link shown is a constant, to
  the latest release. The theme never calls out on its own unless
  **Daily update check** (#133) is on. That is an Appearance option, off
  by default and this browser's alone: kept in `localStorage`
  (`vantage.update.auto`), never saved in `/etc/config/vantage_theme`,
  not handed over by the templates, and the login page neither reads it
  nor acts on it. Where it is picked it says what it costs: once a day
  the browser asks the list, which shows the list's host (GitHub Pages)
  the computer's IP address and the address the page was opened at (a
  browser sends it as the request's Origin, referrer or not). With it on, a page of the theme makes that
  same check once the page is idle, when the last try is 24 hours old or
  older, and only from a logged-in page in a tab that is in view; a page
  left open, or loaded out of view, makes it when its tab comes into
  view. The
  time of the try and the version the list had are kept in that browser
  (`vantage.update.last`); the try is written before the answer comes,
  so the pages and tabs of one browser ask once a day, and a check that
  fails counts as that day's, says nothing and leaves what was known. A
  list its host says is larger than 256 KiB is not read, and no more
  than that of one is read: the body is taken as a stream and called
  off there (without a stream, as text, cut there); where the browser's storage cannot keep
  the try, the daily check asks nothing (every page would ask again). A
  manual check made with the option on counts and is kept the same way.
  While the list's version is newer than the running one, the gear and
  the Updates tab carry a small dot and announce the version in their
  labels. The tab shows the
  manual check's line ("Version 1.1.0 is available." with the constant
  link). Both go once the running version is that one or a later one,
  or the option is switched off, which also forgets the last try. Beside
  the notice, Appearance shows a **Copy upgrade command** button (using
  `apk` on 25.12 or `opkg` on 24.10, inferred from LuCI's menu and
  `system board`, listing the installed Vantage packages visible in the
  menu). For apk it checks each package is installed and replaces only
  file-install hash pins. Where LuCI's menu grants it, the notice also
  shows an **Open updater** link (when
  `luci-app-vantage-updater` is installed) or a **Software** link to
  LuCI's own package manager page (`admin/system/package-manager` or
  `admin/system/opkg`). The theme itself still installs nothing and adds
  no permission: updating stays with the package manager (or the optional
  `luci-app-vantage-updater` add-on).
- **Tabs**: one segmented control for every level: the menu's page tabs
  (depth ≥ 3, at the top of the content column), tabs at page level, in a
  form or modal, and tabs inside a tab. Nesting shows by where a control
  sits, not by a different look. A control wraps its segments instead of
  hiding them; on phones the segments share each row's width. Each
  segment is a whole control high to click or tap (the gap between the
  track's edge and the drawn segment is part of the segment), so a
  one-row track is one control high too. The page tabs carry their own
  class (`vt-pagetabs`). The selection moves and resizes behind the labels,
  including across rows. Page links still navigate normally. The new
  page moves the selection from the previous page when the browser
  identifies it as a sibling in the same menu. Panels fade in without
  delaying LuCI. The selected pane starts at 65% opacity and reaches
  full contrast in 140 ms. Short loads finish before the spinner appears.
  A single translated Loading status spans both stages of a view load.
  The 32 px ring with a 4 px stroke at the default text size sits in the
  centre of the available content area. Dashboard and Status Overview
  show neutral placeholders shaped like the default cards and rows.
  These make no requests, carry no data and have no focus targets.
  Screen readers get the same status. Forced colours keep the ring.
  Other progress indicators retain their own sizes and messages.
  Appearance and the dashboard's client filter use the same motion.
  Reduced motion and forced colours keep the instant switch. Browsers
  without pseudo-element animation keep the static selection.
- **Page switcher**: page tabs scroll with the page; on such a page the
  current crumb in the top bar is a switcher that lists them (a dropdown
  under the crumb, a bottom sheet on phones). It is a disclosure
  (`aria-expanded` + `aria-controls`, a region of links, no
  `aria-haspopup`). ArrowDown or ArrowUp on the crumb opens it at the
  current page; Tab from the open crumb enters the list, Tab from its
  last link closes it and goes on to the next top-bar control, Shift+Tab
  from its first link returns to the crumb, Escape closes it, and focus
  moving anywhere else closes it. It shares the panel with the rail's
  flyouts. Clicking a category replaces the switcher with its flyout.
- **Hit targets**: everything clickable in the shell is at least the
  control height (36 px with a mouse, 44 px on touch): tab segments, the
  crumb switch and its links, crumb links, and on touch the top bar's
  search, theme and log-out buttons.
- **Mobile** (≤ 720 px; the desktop side is written `width > 720px` so
  fractional widths fall on one side): the rail becomes a bottom bar
  (centred, scrolling from its first item when the categories do not
  fit) with a bottom sheet for flyouts; the top bar and this bottom bar
  are frosted (translucent over a blur), and solid on iPhones and iPads
  (`@supports (-webkit-touch-callout: none)`, which only WebKit on
  Apple's touch systems knows, visionOS among them), because Safari 26 colours its own bars from the fixed
  elements at the page's edges and a translucent one left them in the
  other theme's colour after a switch; forms stack; the page's action
  bar keeps one row (labels wrap inside their buttons) and its Save &
  Apply menu opens upwards. Tables become cards using `td[data-title]`,
  in pages and in modals alike: header rows are hidden (not a named grid
  section's per-row name cell, which heads its card) and cells lose the
  fixed row height. Between 721 and 1180 px wide tables scroll inside
  their card, never the page. A table's header row sticks under the top
  bar while the page scrolls; in a box that scrolls on its own (an app's
  list with a height, #206) it sticks at that box's top, which the
  theme's script tells from the box's overflow when the table comes,
  when it is moved, when a box around it changes its class or style, and
  when the window is resized (a change of class or style alone asks only
  the tables under it and reads no cell). In a dialog it sticks at the top of the
  overlay, which is what scrolls there (the offset takes the overlay's
  top padding off: a browser counts it from inside the padding; seen in
  Chromium).
- **Wide screens**: the content column is 1320 px wide, centred; on
  windows past about 1920 px it grows with them, keeping about 200 px
  clear on each side, up to 2400 px, so a 2K or 4K screen at 100 %
  scaling is not mostly margin.
- **Home screen**: the router opens from a phone's home screen, or as a
  desktop browser's installed app, in a window of its own. Every page,
  logged in or not, links one static manifest,
  `luci-static/vantage/manifest.json`, the same on every router: name
  and short name "OpenWrt", `start_url` LuCI's root (`/cgi-bin/luci/`),
  scope the whole origin, `display: standalone`, theme and background
  colour the dark `--bg` (Graphite is dark first); its URLs are relative,
  so they stay on the router that served it, and carry no query. Icons:
  the logo as it is (192 and 512 px, the sizes Chrome asks for), a
  maskable 512 px one (the tile's colour to the edges, the mark inside
  the 40 % safe zone) and a 180 px `apple-touch-icon` (iOS takes a PNG
  there), all drawn from `logo.svg` by `dev/icons/app-icons.js`. The
  templates add constant meta only: `theme-color`, set by the head
  script to the mode's `--bg` and by the theme switch after it (a
  browser's own bars then follow the pick, not only the system's),
  `mobile-web-app-capable` and `apple-mobile-web-app-capable`,
  `apple-mobile-web-app-status-bar-style: default` (iOS puts the page
  below its status bar, so the status bar's text never sits on the
  wrong mode's bar) and `apple-mobile-web-app-title` "OpenWrt"; on a
  logged-in page the menu script puts the hostname there, as it does in
  the title, so the icon iOS offers to add is named after the router. The
  login page keeps the generic name: its heading is the one place it names
  the device. In an app window (`display-mode` standalone or fullscreen,
  or iOS's `navigator.standalone`) there is no back button of the
  browser's: the top bar gets one, first, while there is a page to go
  back to; the crumbs and the rail go up and across as in a tab, and
  links that open a new window (the release link) open the browser.
  Safe areas: the page asks for `viewport-fit=cover`; the rail and the
  top bar count `env(safe-area-inset-*)` in their sizes (`--rail-w`,
  `--top-h`), so a notch on a phone's side or a status bar over the page
  leaves them clear and what sticks under the bar moves with it; the
  page keeps clear of a notch on the right, the phone bar of the bottom
  inset. A browser offers to install only on a secure origin (HTTPS, or
  the machine's own address); over plain HTTP Chrome at most adds a
  shortcut that opens a browser tab, while Safari on iOS 26 opens any
  page added to the home screen as a web app (`docs/INSTALL.md`). There
  is no service worker: a router's pages are its live state, and a copy
  kept offline would show a network that is not there; nothing else
  changes how the pages load.

### Pages

- Own **login** (`sysauth.ut`): the mark and the router's hostname as the
  heading ("Authorization Required" without one), as LuCI's Bootstrap
  shows it too; generic error, contract-correct form. No other system
  information (no model or version) for unauthenticated visitors. With
  LuCI's authentication plugins (luci-plugin-2fa, after 25.12) it shows
  their fields and guidance (an error once a wrong code was sent), their
  own HTML as Bootstrap prints it, and their scripts as plain script tags
  (the login page has no LuCI runtime; luci-plugin-2fa needs none).
  Opened over HTTP it moves to HTTPS where the browser already accepts
  the router's certificate (a probe image on each `listen_https` port,
  as LuCI's base login page has it; Bootstrap's has none), unless an
  administrator set `luci.main.vantage_https` to `stay` (#137). That
  option is not in the theme's config, which a login holding only the
  theme's group can write: turning the move off is not an Appearance
  pick. The theme's removal deletes it.
- All core widgets per contract §5 (dropdown state machine, tabs, modals
  incl. apply countdown, tooltips, dynlist, progress bars, file browser,
  notifications with real fade-out transition, changes dialog).
- **Forms**: one control height for inputs, selects, dropdowns, buttons
  and tabs, chosen by pointer type, not screen width (36 px with a mouse,
  44 px on touch, 16 px text in touch fields); a 180 px label column and
  fields up to 360 px (a select grows to fit a long choice). A select's
  list is drawn by the page where the browser can (Chromium 135 and
  later), with the dropdown's look; that includes the selects LuCI sizes
  itself (Wireless "Operating frequency"), which keep a minimum width,
  since such a field takes the width of its chosen label. Field help,
  and page and section intros, show their first line and an (i) button
  unfolds the rest, so the start of a warning is always visible; text
  that fits one line gets no button. A page or card heading that only
  repeats the breadcrumb, the map title or its tab is hidden visually and
  kept for screen readers. LuCI's text and the order of LuCI's nodes are
  never changed: the menu script adds the (i) buttons (after a field
  row's field, or first inside an intro) and sets classes, `data-v-help`
  and (where missing) a description `id` for `aria-controls`.
- **Stock pages** without form chrome get the same cards: Status →
  Firewall (nftables) shows each chain as a card with its rules edge to
  edge and matches as wrapping text (its Flow reads the ruleset once and
  has LuCI's own view draw each rule from that read, `renderRule` of
  `view.status.nftables`, so a step's conditions and what it does come
  from one snapshot; LuCI's table on the page is from LuCI's own read
  and is not used, and where LuCI's view cannot draw a rule the step
  shows no conditions); the System and Kernel Log filters
  are wrapping rows, and the log (a read-only viewer) keeps its own text
  size on touch and wraps on phones, where it grows to its text so that
  LuCI's Scroll to tail and Scroll to head reach its ends (in a browser
  without CSS `field-sizing` it cannot grow, and keeps LuCI's unwrapped
  lines there instead). The log is the text box after LuCI's Scroll
  button row, on LuCI's two pages and on an app's log page alike; a text
  box alone in `#content_syslog` (AntiBlock's Statistics) has no such
  buttons and is a read-only viewer like any other: it wraps on phones
  in every browser. Phone cards
  use one inset for every cell, hide empty cells, and give LuCI's wide
  columns (descriptions, addresses) the card's width. A tooltip is never
  clipped by the box that holds it and is sized to its text.
- **LuCI 24.10** markup is supported where it differs, detected by
  markup, never by version: Status → Overview's bare section headings
  (header row, memory and storage meters) and named table sections whose
  name is only the row's `data-title` (drawn as the name cell, the card
  title on phones). These rules match nothing on 25.12.
- 404 / CSRF pages render in the theme without leaking anything. A
  logged-in 404 is titled "Not found", in the crumbs and the page title.
- Focused fields show a 2 px `--focus` outline (border plus ring, at
  least 3:1 against field and card in both modes); text on coloured
  fills (danger buttons, error and info tooltips) uses an ink colour that
  keeps 4.5:1 in both modes.
- Add-ons: adblock and banIP pick their status palettes from the OS
  colour scheme; the theme sets their own light or dark palette from
  `html[data-darkmode]` instead, so they follow the theme toggle.
  iStoreOS's QuickStart and Network Guide (#203) do the same with a
  palette of their own: the theme sets the 20 variables in which its
  light and dark form differ by the toggle, on their pages only
  (`body[data-page]` starting `admin-quickstart` or
  `admin-network_guide`), and under a dark theme
  repaints what they colour outside that palette (device management's
  inline colours, its active tab and row links, the pager, dialogs, the
  home tiles, the quick action cards' titles, the Remote Domain card's
  link, Network Guide's headings and `<code>`) in the theme's tokens.
  From 0.18 the app names
  the scheme it shows on `body[data-quickstart-theme]` (the OS's, unless
  its own switch is set) and has rebuilt views with further palettes: on
  a page that shows one of those, or where the app shows the opposite
  scheme, the palette rules stand back, so two palettes are never mixed;
  there the app decides. Network Guide lies on the theme's page, not on
  a card, and follows the toggle in every state: 0.18's dark scheme
  darkens `body` and has no dark colours for the guide, so under a light
  theme its page keeps the theme's background and ink. One rule reaches
  into a rebuilt view: 0.18's device management sets no background, so
  under a dark theme while the app shows light its dark ink lay on the
  theme's page; it gets the app's own soft surface (`--device-soft`)
  there. Not
  reached: charts the app paints on a canvas, and its action dialogs.
  Written from the app's stylesheets (0.12.10 and 0.18.0) on
  reconstructed markup, with the selectors of the reporter's own patch
  (PR #226, tested on iStoreOS 24.10.8); iStoreOS cannot be run here.
- **Row actions**: a table row with a main action (Edit, else LuCI's
  "important" button) and at least two others shows the main one and a ⋯
  menu with those, at one width so rows line up. Add, "important" and
  plain action buttons (an app's own, such as Wake on LAN's Wake) stay
  visible; rows of peer actions with no main one (Startup, Processes)
  stay as LuCI drew them; no menu holds a single item. LuCI's buttons
  stay in place, hidden, and a menu item clicks the original (its
  handler, confirmation, label, tooltip and disabled state are LuCI's,
  and an open menu follows them); while an original is busy, ⋯ shows
  the spinner. A menu: arrows, Home/End, Escape back to ⋯ (after a
  mouse or tap open too), Tab goes on from ⋯; it opens above the button
  when the screen or the phone bar leaves no room below, and on the
  roomier side, scrolling, when neither side fits.
- **Firewall**: a rule's or forward's verdict is a coloured badge (accept
  green, reject and drop red, forward and NAT blue), keyed on LuCI's raw
  target values, never on the translated labels; badge and warning text
  keeps 4.5:1 on a hovered row too. Zone and default policies stay plain
  (reject and drop are the safe values, accept between your own zones is
  normal), except the one that is a risk: the masquerading
  (internet-facing) zone accepting input, in the error colours, as on
  the Overview tab; a forwarding from it into another zone is outlined
  in the warning colour. A
  rule that is switched off is greyed (not faded, so its name and match
  keep 4.5:1) from the moment it is unticked. The match reads From/To
  first, the family/protocol line quieter. The zones table's long
  headers wrap, and a table wider than its card shows a shade on the
  side that scrolls. On phones a rule card carries its on/off switch in
  the corner, with a 44 px tap target, and no column labels.

### Visual identity

**Chosen: Graphite** (2026-09-26). Paper stays in `prototypes/paper` as a
reference only.

- **Graphite** — dark-first technical console, graphite neutrals,
  signal-lime accent, monospace tabular values, compact.
- **Paper** — light-first editorial, warm paper neutrals, vermilion
  accent, typography-led, softer.

Either way: one accent colour only, status colours distinct from it,
the system's fonts for text, self-drawn SVG icons, WCAG AA contrast in
both modes, visible focus, reduced-motion respected.

Fixed-width text (logs, addresses, counters, code) is set in a font the
theme carries, because a system's own "monospace" is not always
fixed-width (#186): JetBrains Mono, SIL Open Font License 1.1, as two
WOFF2 files the router serves from `luci-static/vantage/fonts/`, 25 kB
together. `dev/fonts/build.sh` cuts them from the font's release: weights
400 to 700, a selection of its Latin and Cyrillic (the second file is
fetched only by a page that shows a character of its range), no layout
features: no code ligatures, so `->` and `!=` in a log stay two
characters, and one shape of zero. A character
the files lack, and every other script, comes from the system's fonts.
An inline `font-family: monospace` of a view (Diagnostics' output box,
many an app's log) is set to the same font.
The dashboard under another theme keeps the system's fixed-width font.

One type scale for the theme and the dashboard: 10.5 / 12 / 13 / 14 /
16 / 20 / 24 px at the browser's default text size of 16 px (`--fs-*`,
shared as `--v-fs-*`), in rem, as every length of the theme's and the
dashboard's stylesheets is (since 1.3.3, #208; in px before, when the
browser's font size setting changed nothing). Never in em: text under a
parent of font size 0 would be zero with it (the Wireless overview hides
its separators so). One number, the root's font size, therefore scales
the whole page, text, boxes, gaps, controls and icons alike: the
browser's own text size times the **Text size** under Appearance (1×,
1.25×, 1.5×, 2×; `html[data-vt-text]`, saved like the other picks, and
read by the login page). A page at a larger size is the page of a
narrower window, enlarged: 2× in a 1440 px window is the 720 px
layout, twice as large.
- What CSS cannot scale is a window's width in a media condition.
  `text.js` (in the head, after the stylesheet) multiplies the px of
  the theme's own `@media` conditions by root size / 16, and those of
  the constructed sheets handed to it (the dashboard's); never another
  app's. It does so again when the window is resized and when the
  root's size changes without one (the browser's own text size, changed
  under an open page): it watches a box one rem wide, `.vt-rem`, that it
  puts in the body. `window.vantageText`: `apply()` after the size changed,
  `adopt(sheet)`, `media(query)` (as `matchMedia`, whose listeners also
  hear a change of the size). Container conditions are in rem or em and
  need none of it. A pick dispatches `resize`, for whatever lays itself
  out by the window; Appearance, which that closes, opens again under
  its button with the focus where it was (the picked size, or another
  group's control); scripts that measure work in units (px / root
  size × 16: `layout.unit()`). The login page's grid and its packets
  are 2rem apart.
- A narrow window holds the size down: the root's size is at most the
  window's width / 16.25, which leaves every page 260 units, where the
  phone layout still holds (a 390 px phone comes to 1.5×), and never
  under the browser's own size. Appearance then says what the pick
  comes to ("This window is too narrow for more than 1.5×."). The rule
  is `!important`: an app's stylesheet with a root size of its own
  would otherwise resize every page of the theme.
- Kept in px, and listed by `tests/tokens.test.js`, which fails on any
  other: hairlines (0 and 1 px), `@media` conditions, icon strokes, the
  16 px floor of a field, a touch control's 44 px (a finger does not
  grow with the text: on a touch screen a control is 44 px or 2.25rem,
  whichever is more; the phone bar's and the phone menu's links, a rule
  card's switch and the row that opens an nftables table are 44 px or
  their rem height, whichever is more; on the dashboard a radio's
  summary row, and on touch its stat tiles, top talker rows, Wi-Fi
  network rows, client cards, the path's cards and a kind chip's width,
  not the compact path's lines), pill radii and what is parked
  off-screen.
- Not scaled, because LuCI draws them in pixels of its own: the plot of
  the Realtime graphs (300 px high) and of Channel Analysis (400 px),
  and inline margins of a few views. Their text and frames scale.
- The dashboard under another theme has the same stylesheets, so it
  follows that theme's root size: the browser's where the theme sets
  none (Bootstrap, Material and most others), and no Text size.
What holds text gives way to it: a text box's line height is 1.25rem or
1.25 em, whichever is more; two container rules are in em and move with
the text of their own box (a path leaf drops its address column below
32em, a chart band its "no data" label below 5.72em of its own text,
60 px at the default); the Throughput chart's minute labels are
measured once laid out, and one that runs into an end label or into
the minute before it is hidden; a Channel Analysis label wider than the
plot keeps its beginning. On a phone the top bar's title gives way
before a button leaves the screen, a client table narrower than one
card gets one as wide as it is, and joined buttons wider than the page
share its width. In the stacked network path no node is wider than its
box; a paired access point's client rows in a node under 16em put the
name on a line of its own, and so does every line of the compact path
under 16.5rem (the name, then its count and its rate), where a
network's band was cut before; a stat tile's part wider than its card
breaks inside. Every font size comes from
the scale; a field on a touch screen or a phone is 16 px at least (iOS
zooms into anything smaller) and `--fs-lg` above that: the fields of
pages and dialogs, the login's, the dashboard's, and the search
palette's at every width; monospace text is set a few
percent smaller than the text around it so it looks the same size.

## 4. App v1 (`luci-app-vantage`)

- **Overview**: device card (model, firmware, uptime, CPU, memory, temp
  if available), uplink card (the main line's interface, address, rate),
  radios card (band, channel, width, tx power, utilisation, client count),
  clients card (count by band, weakest signals), health score. A poll
  counts as answered only when `system info` answered with an object
  that has a numeric `uptime`; otherwise nothing is taken in, the last readings stay, and the pill
  reads "Reconnecting…" with their age (the other calls keep their
  defaults). A first poll the device did not answer shows an empty page
  and keeps nothing: the saved history is neither pruned nor rewritten,
  and the first answered poll sets who counts as new. A Wi-Fi network's rating reads the ciphers off the end of
  its `encryption`, after `+` or `/`, as netifd does (`luci.vantage
  wireless` passes its leading run of letters, digits and `+ / _ -`, 40
  characters at most): `tkip`, `tkip+aes` or `tkip+ccmp` makes an
  otherwise normal protocol weak, and networks are grouped by name,
  protocol label and rating. The
  Clients tile opens on Wi-Fi when available. Where the device has both
  kinds, All lists stations and wired hosts together (#287). Link sorts
  the displayed downlink rates and port speeds in the same units. Seen
  sorts the time connected for stations and the time since a wired
  host was last heard. In All, the whole words `wifi`, `wi-fi` and
  `wired` filter by connection type, even in a search with other words.
  A name such as `wifi-bridge` stays searchable as a name.
  The Wi-Fi and Wired tabs keep their own quick
  filters (bands, active, weak signal, new or per port) in a menu at
  the end of the search box. The active filter appears as a tag.
  Each list starts in name order until a column header is clicked.
  The browser keeps that choice for each list in `localStorage` (#132: in order
  of live traffic the rows changed places at every poll). When cards
  replace table headings on narrow tiles, a sort bar offers the same
  order, direction and "By network" grouping toggle (when the list spans
  two networks or more), reusing each list's saved sort order. Sorted by its
  Network column, a list that holds clients of two networks or more is
  grouped (#178): a heading a network (its name, the VLAN its rows show,
  the address this device has on it, how many of the rows shown are
  there), the networks in the order picked, the clients of each by name
  and those that left after them; one network shows no heading, and the
  filter box and the quick filters leave the headings of the networks
  that still have a row. A wired host's network is the one its bridge
  (or bridge VLAN) or its adapter carries, else the bridge's name with
  the VLAN; on a bridge that does not filter by VLAN (its VLANs are
  802.1q devices on it, `br-lan.10`) the bridge's table gives no host a
  VLAN, so it is the network of the bridge or of one of those devices
  that holds the host's address (host hints), where exactly one does
  (#283), and its addresses are then those of that network; a station's
  is its SSID's. A paired access point's clients
  and a station on a VLAN's interface (#164), whose network neither the
  report nor `luci.vantage wireless` names, go under a network by the
  first of their IPv4 addresses (host hints) that a network that is up
  holds: the one with the longest prefix that holds it, whatever the
  order of the interface dump; where two hold it as closely, not known
  (an access point's station this device hears on its own bridge goes
  under that bridge's network). That guess places the row under a
  heading and does nothing else: the row, its details, the path and
  every count outside the grouped list show no network for it, as
  before. Without one, under "Network not known". Nothing is asked of
  the device for it. "vlan 3" in the filter box finds the wired hosts
  of that VLAN (#232): the one the bridge's table gives a host, which
  its row shows as a tag; a bridge without VLAN filtering keeps none.
  Beside those it finds what has "vlan 3" in its name or its network's,
  not every row with a "vlan" and a 3 in it.
  One more quick
  filter, Offline, lists the devices the administrator has named (the
  aliases) that are in neither list now, and shows only while there is
  one: by name, at most as many as there may be names (512), each with
  the name, icon and MAC of its alias, the address the host hints still
  give it (a lease that has not run out; else the one it had when this
  page last listed it) and when this page last listed it (a wired host:
  when its bridge last heard it), both only where known. What the page
  saw is kept while it is open and stored nowhere. They count nowhere
  else: not as Wi-Fi or wired clients, not in the header, the health
  checks or Top talkers. A row opens details with what is known (the
  vendor of the MAC where the built-in table has it) and the rename
  control of a connected client, which also removes the name. "In
  neither list" is all this device can tell: a wired device drops out
  of its list once the bridge forgets it (about five minutes without
  traffic; on a network without a bridge, five minutes after this device
  last had it confirmed), which the details say; and while a bridge holds too many
  entries to list, nobody is said to be offline. The same applies to a
  truncated bridge list, full neighbour lists and failed reads needed
  to locate clients. The headline identifies incomplete client data.
  Selecting a network branch matches its exact interface and AP.
  Selecting an aggregate SSID matches its whole name. A hidden Clients
  tile can open for this visit without changing the saved layout.
  Without signal, link rates or delivery measurements a client has no
  experience score. A wired
  host alone on its port gets the port's link speed and traffic as its
  own; hosts sharing a port (a switch or another access point behind it)
  show the port as shared, with no speed or traffic of their own (but for
  one a paired access point has alone on a port of its own: see Other
  access points); their
  details give the port's total, labelled as the port's. A port that is
  a VLAN on a swconfig switch (`eth1.1`; the plugin maps it from
  `/etc/board.json` and the `switch_vlan` sections, or board.json's roles
  for a switch those give no VLAN) lists the VLAN's switch ports with
  their links ("LAN 2" where board.json numbers them, else swconfig's
  "Port 1"); with one of them linked, its hosts get
  that port's speed instead of the CPU port's. The network
  path adds a Wired branch, a node per port with the port's traffic, for
  hosts downstream of the device (not those on the uplink's port), with
  or without Wi-Fi. On a device without Wi-Fi, whose path shows its
  networks, a network on an adapter of its own (`lan` on `eth0`, or on a
  VLAN of one, `eth0.10`: no bridge, #178) leads to that port instead,
  its node and the port's in one branch: the port with its hosts (one
  alone: its name and link speed), its traffic on the network's node,
  being that device's counters (in the port's tooltip as its total). A
  network with no host yet has no port node; its first host builds the
  path again with it. A bridge's ports stay under Wired, also beside
  such a network: with VLANs one port can carry several networks, and
  its traffic is theirs together.
- **Inspectors** (drawers, deep-linkable; modal: while one is open,
  Tab and Shift+Tab wrap between its first and last control and come
  back to it from the page behind, another dialog on top keeps its own
  keys, and closing returns focus to the opener, or, when a poll has
  replaced it, to the control for the same client in the same tile if
  there is one; each rename editor has
  its own identity, so a save that finishes late closes only its own):
  client (MAC, host hint, IP, radio/SSID, signal history for the session,
  rates, inactive time), radio (channel, width, noise when real, clients),
  a line to the internet (link, proto, addresses, counters, rates),
  the device (model, firmware, uptime, load) and the local **Support
  summary** (`#support`, opened from the System tile footer or Device
  details): previews and copies selected software versions (Vantage,
  firmware, kernel, target, theme), sampling mode, observed capabilities
  and aggregate counts, built purely from what the page already holds in
  memory. Addresses, SSIDs, names, error details and provider text are
  never included, and data hidden by permissions is marked
  `unavailable`. The device's other
  interfaces (its own networks, a VPN) have no inspector.
- **Wi-Fi walk test** (#306, `walk.js`). LuCI loads the module on first
  use, including a direct link or a client drawer with a saved walk in
  this tab. Loading the module starts no measurement. The test is a view
  of the details drawer,
  opened from a Wi-Fi client's details (`#walk=<mac>`), for carrying that
  client from room to room. It makes no call of its own kind and changes
  no ACL.
  - **Readings** come from the full poll's samples, every 5 s, every
    10 s on a stable Low-power dashboard (#331), every 30 s on one left
    idle: iwinfo's station lists
    for this router, the collector's reports for paired access points
    (asked every 30 s on a Low-power router). A report counts once, by its
    own time (the answer's less its `age`). Every 2 s is a choice for a
    client on this router's own radios: `iwinfo assoclist` of its
    interfaces, 16 at most, one call at a time, ten times as long a wait
    after a slow answer. Never on a Low-power router. Where Client rates
    is every 2 s too, its lane reads these lists in the same call. The
    2 s lane leaves a tick to a full poll that is out or due then, so the
    walk reads no list twice in a tick, and two readings of this router
    are 2 s apart at least (less a quarter second of timer drift).
    Nothing is taken while the tab is hidden, also a reply to a call made
    before; shown again, a reading asked since ends the gap.
  - **Which list has the client.** An access point can list a station for
    minutes after it left. Where several lists hold it, the association
    that began last counts, by `connected`. Two that began within 3 s, or
    one that does not say, give no reading. Once the list the client was
    on is missing or has dropped it, an older association on another list
    is one left from before: a gap, not a move. This router's own lists are
    read together, so there the stronger link counts (Wi-Fi 7). Where the
    client is is the full poll's to decide, from the lists alone, not from
    the time of the last reading: once it found the client on an access
    point, the 2 s lane takes nothing from this router's lists, which may
    still hold it. A report of the move made before the last reading
    here opens a gap until the next report, since when it moved is not
    known.
  - **Gaps.** None of the lists has the client, a list could not be read,
    no fresh reading for 15 s (on a Low-power router 30 s, or 40 s where
    the page was idle since the last one: an idle poll and two ticks, so a
    poll a tick late is no gap; an access point: 35 s, on a Low-power
    router 95 s), lists that cannot be told apart, a
    hidden tab, or an interrupted walk. A gap ends with the first reading made after it and
    is drawn as a field without a line.
  - **Rooms** are marked with buttons of at least 44 px. A reading belongs
    to the room marked before the reading was made. A room shows the
    median and the weakest signal for each band, the access points seen
    and their changes. With 2.4 GHz alone it says "5 GHz not observed
    here", which is not that there is none. A change across a gap is
    counted, but in no room.
  - **Kept** in the tab's `sessionStorage` (`vantage.walk.v1`) while it is
    unfinished: 2,000 readings, 300 gaps, 200 marks and 24 rooms at most;
    a full walk stops, whichever limit it reached. The six usual rooms
    keep their places, the ones added follow them. It comes back paused and offers to resume. Another
    LuCI session discards it, as does the Vantage login page. Finishing or
    discarding clears it. Without storage it works in memory. Closing the
    view pauses it.
  - **Export** is a JSON file made in the browser. It names rooms and
    access points. The client's MAC and name and the SSIDs are left out
    unless the box for them is ticked, which a new or discarded walk
    clears. Hide details for screenshots covers the client's name and
    address and the access points' names in the view.
- **Client names**: every client gets a human label, resolved in order:
  user alias (rename in the inspector, stored in `/etc/config/vantage`),
  reverse DNS (`network.rrdns`, optional grant; an answer is kept with
  the MAC that held the address when it was asked and names only that
  client, is asked again after 10 minutes and at once for a new holder,
  and one that arrives after the address changed hands is dropped; the
  last name shows only while that call is out, and a failed call, like
  an answer without a name, clears it; when the lookup reports no object
  or no grant, reverse DNS goes off for the page and every kept answer
  is dropped), DHCP host name from host
  hints, mDNS (`umdns`, when running; unauthenticated, so only below DNS
  and DHCP and only when uncontested: an address claimed by two names, or
  a name that would land on two stations, is not used), WPS device name,
  vendor from a small built-in OUI table, or "Private Wi-Fi address" for
  randomised MACs. Never "?". The source is shown. DHCP, mDNS and WPS
  names are what devices say about themselves: a device on the network can
  give another a misleading name when that one has no better name, and the
  source tag is the only hint. An alias always wins. A named device
  that is not connected is not lost from view: the Clients tile lists it
  under Offline, where its name can be changed or removed too.
- **Port names**: a `port` section of `/etc/config/vantage` (device,
  name, icon; at most 64, checked as an alias is) names what a port leads
  to, such as an access point that can't be paired. It is set in the
  port's details, which its cell of the Ports tile opens, and which a
  wired host's details lead to by their Port line: the form a device's
  name has, for a login that may name things, stored by the plugin
  (`luci.vantage set_port`). The name
  replaces the device's in the network path, the Ports tile (not a swconfig
  chip's ports) and the wired filter, and finds its hosts in the search;
  the device stays in the tooltip. The icon `ap` gives the port's box a
  paired access point's look. A name whose device the poll does not
  report at all (an adapter that was unplugged) is listed
  on the tile's last line for a login that may name things; its details
  say that the port is not reported right now and remove the name
  (`set_port` with an empty name). Reported is a port of the tile or a
  device behind it, a VLAN device of the switch map, a line's device, a
  wired host's port and any device netifd lists as present; nothing is
  listed while the poll names no ports, and the removal checks again at
  the click. A device with one port has no tile, so no such line.
- **Insight over decoration**: per-client experience score with a reason,
  Wi-Fi generation badges and legacy-client flags, top talkers by live
  throughput, new/recently-gone clients, busiest radio; each insight links
  to the LuCI page that fixes it. Top talkers ranks this device's Wi-Fi
  stations and, by the same measure, the wired hosts with traffic of
  their own (#129): one alone on its port, with the rate the Clients list
  shows for it. A host on a shared port has none and stays out (the row
  would name a port, not a device), and so do the gateway and whoever
  else is on a line's port, whose traffic is the line's. A paired access
  point's clients rank with this device's own (since 1.3.2, #204; before,
  they were left out so that they pushed none of this device's out, and
  a satellite's busiest client was in the Clients list beside the tile
  but not in it): its stations and its wired hosts alone on a port
  there, by the rate it reports for them, each row saying "via" and its
  name. Not the access point itself, as a wired host or as a station
  here (by the MAC it was paired with or another address it calls its
  own, such as the radio of a wireless link): with its clients ranked
  as their own, what it moves is theirs. A device is one row, whichever
  list has it twice.
  The tile is three rows tall, however many devices there are to rank;
  where the layout stretched it, it lists further ones, ten in all at
  most, as far as whole rows fit (#230). They add nothing to its height,
  so they move no tile and it can shrink again. A poll's rebuild gives
  the focus back to the row of the device that had it, wherever it
  ranks now.
  Every row reads the same way round: a port counts like a radio, so
  what this device sent is the device's download. A wired host's row
  opens its details. The tile exists without Wi-Fi too, which gives a
  wired-only device five tiles (network path, throughput, system,
  clients, top talkers); where every host there shares its port on this
  device, the tile says that none can be measured; where a paired access
  point's report gives a wired host no rate (it shares its port there,
  or has no second counter sample yet: the report does not say which),
  it says that no rates are available right now. "Nobody is moving data
  right now." is said of measured rates only: a client without a rate
  (a driver without byte counters, a first sample) is not idle. A paired
  access point itself is no station for this text. The shares are shown
  in whole percentage points handed out by largest remainder, a tie
  going to the higher row, so the rows never total more than 100.
- **Entity search**: under the Vantage theme the command palette (Ctrl+K
  or `/`) also finds, while the dashboard is open: the clients (Wi-Fi
  stations and wired hosts, a paired access point's with its name, and
  the named devices that are offline) by name, MAC or address; the radios by band, channel or name; the Wi-Fi
  networks by name (this device's and the paired access points', one
  entry a name; not while the layout hides the Clients tile); the
  interfaces (the lines to the internet and the other networks). Enter
  does what a click on the dashboard does: the client's or the radio's
  details, the Clients list filtered to the network (open details
  close), LuCI's Interfaces page (where this login has it). The
  dashboard answers the palette's `vantage:palette` event (see the
  theme's Shell) with at most eight entries a kind, those whose name
  holds the query first, then in name order, so a network of hundreds of
  clients costs the palette no more than a small one. Nothing is asked
  of the device for it. Under another theme no one asks, and the
  dashboard is as before.
- **Health**: simple, explainable scores (e.g. signal < −75 dBm, uplink
  down, memory > 90 %, a radio enabled but not up) each with a one-line
  reason and a link to the page that fixes it. A radio switched off in
  the configuration is a choice: the Wi-Fi card says so, plain, and it
  never counts as needing attention. Each card carries its own icon (port,
  CPU, memory, Wi-Fi, signal, storage, a warning sign for Restart), plain while all is well and in
  the level's colour when it needs attention, and a small picture on its
  bottom edge: the last five minutes of uplink traffic and CPU, how full
  memory (in use, then cache) and storage are, each radio's airtime where
  the driver reports it, and the clients by signal class. A client far
  away on purpose can be set not to warn about its signal (#110), from
  its details, by a login that may name stations: it stays in the
  lists, and the Signal card leaves it out, of the warning and of the
  weakest. Kept on the router, beside the names.
- **Why did it restart?** The tail of the kernel log that a panic or an
  oops leaves in pstore (`/sys/fs/pstore/dmesg-*`, ramoops on most
  routers) survives the restart. The plugin's `luci.vantage crash` reads
  at most 8 records, 128 KiB each, and answers for each only its kind
  (panic, oops, bug, watchdog), the panic's reason, the function the
  program counter was in and its module, each only where it passes a
  strict character rule, and the record's time; never the log, which
  holds addresses, MACs and SSIDs. The page asks once, at load: the
  records cannot change during one uptime. The System tile has a line
  with the last crash kept ("Last crash: <date> · Kernel oops in
  <function> [<module>]"), the device's details its time, cause and
  function, or "Not kept on this device" without pstore. A Restart
  health card (a warning) shows for the first day up when the newest
  record came in the hour before this boot. A router without a
  real-time clock stamps 1970 or its build date: such a time (before
  2021) makes no card; the record's time is the device's UTC clock, and
  the reply carries that clock (`now`) so that the time zone follows
  from `system info`'s local time.
- **Layout**: tiles are packed into columns (four, two or one by width);
  each tile has a column, a width and a place in the order, and stacks
  under the earlier tiles in its columns. A tile that ends above the
  next tile grows down to meet it when that tile spans all of its
  columns, so a short column leaves no hole above a wide tile (#173);
  its content stays at its top (Top talkers lists more devices there),
  and a tile with another already under part of it does not grow. Growing there moves no other tile and
  leaves the page as long as it was. A tile only partly under the next
  one, and a column's last tile at the page's end, grow only to close a
  gap of up to 48 px (the chart and the radio cards, any gap): a short
  column at the end just ends. "Customize" lets the viewer drag
  tiles, move them with buttons or arrow keys, change their width within
  a per-tile minimum and hide them. Saved per screen class (and
  separately for wired devices) and validated on read: under the Vantage
  theme with the chart style on the router (see the theme toggle), else
  in `localStorage`, which also keeps this browser's copy. A layout on
  the router names at most thirteen tiles (ten exist: seven, and the
  WireGuard, Ports and UPnP tiles where the device has a tunnel, ports
  or LuCI's UPnP app); the theme and its template refuse a longer one.
  An older theme keeps twelve: a layout of thirteen entries (every tile
  of the dashboard's own and three provider tiles) is then kept in this
  browser only, and the router keeps the one it had. A stored
  layout that leaves a tile out (a wired device's saved before it had
  Top talkers) gets it after the tile it follows by default, shown. A
  tile whose content shrinks keeps its height for 30 s,
  then the layout settles on its own; while arranging, each tile's
  content starts below its handle bar.
- **What's new**: once after an upgrade, one line above the dashboard's
  head, "Vantage 1.1.0: what's new", in the look of the details' notes,
  with a close button. The browser keeps the dashboard's version as it
  last saw it (`localStorage`, `vantage.seen.v1`; a version number is
  nothing private). A first visit keeps it and shows nothing; a later
  one that finds another version kept shows the line at every load until
  it is closed or its link is followed (a click or a middle click),
  either of which keeps this version. A version is two to four dotted
  numbers, the running one and the kept one alike: anything else kept
  counts as nothing kept, and a browser without storage never shows the
  line. Nothing is requested for it. The link is a constant and opens in
  a new tab without a referrer: the changelog as tagged for this version
  (`blob/v<version>/CHANGELOG.md`, where its section is the first; the
  heading's own anchor has the release date in it). It is written out
  in `overview.js` (`NEWS_URL`), since no URL is put together from parts
  (`check_dom_sinks.js`), and bumped with `VERSION` at a release;
  `tests/view.test.js` holds the two together. The line is outside the
  grid, which is all the layout measures, so showing or closing it moves
  the page as a whole and no tile.
- **Hide details for screenshots**: a button in the dashboard's head,
  beside Customize (an eye crossed out, `aria-pressed`), covers what
  names the network or the people on it, so a screenshot can be shared:
  client names and aliases, the device's hostname, MAC and IP addresses,
  SSIDs and BSSIDs, paired access points' names and addresses, WireGuard
  peers and their endpoints, UPnP hosts and descriptions, the Clients
  search text and a provider tile's list rows.
  Each such text is in an element of its own with the class `vt-sens`;
  with the setting on, the app's root has `vt-private` and `app.css`
  draws a solid block where the text was, as wide as the text, so the
  layout does not move (not a blur: a short name can be read back from
  one). Its text cannot be selected, and a name field being typed in
  shows its caret alone. Tooltips that name something (on a `vt-sens`
  element, or one marked `data-vt-tip="sens"`) are held in
  `data-vt-title` while it is on and come back when it goes off; a poll
  that writes one again is caught by a `MutationObserver` before the
  browser can show it. The setting is kept per browser
  (`localStorage`, `vantage.private.v1`, off unless turned on) and the
  firewall overview honours it too (a port forward's target, a rule's
  source addresses, the host an admin warning names). It reads nothing
  new and needs no permission. It covers the dashboard only: the
  theme's header (its hostname) and the command palette's results are
  not covered, and the button's tooltip says so. Under another theme it
  works the same. `tests/view.test.js` builds the whole dashboard from
  the e2e harness's synthetic router, in each of its scenarios and with
  the compact path, opens every drawer, list and quick filter, and fails
  where a name, address, MAC or SSID of the fixture is outside a
  `vt-sens` element or in a tooltip while the setting is on.
- **Lines to the internet**: every up interface with a default route in
  the main table is a line, the main one first and at most four beside it.
  Within an address family, lines rank by their lowest configured metric.
  The kernel's answer (`luci.vantage routes`) breaks ties before the name.
  A new main-table default outside netifd can also move another line to
  the front when its metric beats every configured default in that family
  and its L3 device identifies one live line. A cached answer cannot do
  this. The drawer shows the effective metric and labels the configured
  metric and gateway separately. The lookup does not report a next hop.
  Tunnels, softwires and multipath keep their own selection rules.
  When the main IPv4 default has multiple next hops, each line shows
  its **IPv4 weight** (#270). The main line must be one of them and
  each next hop must match a different up line by its L3 device. A
  missing match, lost carrier or failed lookup hides all the weights.
  These are the kernel's relative route weights. They say nothing about
  traffic shares, vendor settings or rules that select another table.
  wan6 on wan's device and
  IPv6 on the port under PPPoE are part of their line, and so is 6rd, 6in4
  or 6to4 IPv6 when there's only one line. A softwire (DS-Lite, MAP-E, 464XLAT) carries the line's IPv4. A VPN
  that holds the route ordinary traffic takes is a full tunnel, drawn as a
  pipe on the line it leaves by, and is not a line of its own. PPPoE counts
  on the port under the session, since flow offloading takes downloads past
  the session's own counters. A VLAN on a dedicated offloaded port can
  use the parent when it supplies both counters. On a shared trunk, use
  each line's VLAN first. Only sessions sharing that VLAN fall back to
  their own counters. Changing line, counter device or set of VLANs to
  subtract starts a fresh measurement, including for a late reply. A
  line counted on a device that also carries VLANs of this device's own
  networks (an untagged WAN on `eth0` beside `eth0.3`: a switch's CPU
  port, or one port for everything) has those VLANs' rates taken off its
  own (#166): the kernel counts their traffic on the device too, so each
  direction read download plus upload. Only a VLAN with an interface up
  on it that has a protocol, itself or through its bridge, and never
  for a line on a bridge (an access point's uplink, counted on the
  bridge's port): what that port carries for the access point's other
  networks is bridged on and counted once. The result reads a little high (the kernel counts a few bytes
  less a packet on the VLAN's device), and the counters since boot in
  the line's details stay the device's. Any line that maps to one
  dedicated port of a swconfig switch (its VLAN reaches this device as the line's
  device, tagged or untagged, and has that one port, which is in no
  other VLAN of the switch: `model.lineChip`), or a DSA WAN port whose
  conduit shares a LAN VLAN where `luci.vantage.ports` reports the port's
  own MIB counters, is counted by that
  port's own counters where the device gives them
  (`luci.vantage.ports`, below): the chip counts the line and nothing else, with or
  without flow offloading. Where flow offloading is known to be off, a
  PPPoE session or a DSA port over a shared device uses its own counters
  instead of subtracting the VLANs. A port another VLAN uses too (IPTV beside
  the internet) is not taken: the chip would count both. The line is
  the chip's from the port's first reading, which gives no rate yet,
  and never shows another line's or the kernel's meanwhile. A poll that
  brings no rate of the chip's (no reading, a counter that went back)
  shows the last one measured there, for 20 s at most (by the browser's
  clock) and as no new point of the history, then the kernel's again; a
  poll without the switch map keeps the port, for 20 s since the map
  last named it. The fast lane leaves such a line to the poll, and an
  answer of its own that comes in late, or for a device that is no
  longer the line's, changes nothing.
  Where no dedicated WAN counter is available on a port shared with a
  LAN VLAN, `luci.vantage routes` reports read-only flow offloading
  state (`none`, `sw`, `hw`, or `null` when unknown, from the kernel
  module's live reference count and the firewall defaults' two offloading
  booleans, without granting the login access to `/etc/config/firewall`)
  and each direction is checked separately: with software flow offloading
  (`sw`) the kernel skips the VLAN's receive counter on offloaded uploads,
  so download shows **Unavailable** with a short explanation while upload
  (measured zeroes included) stays visible; with hardware flow offloading
  (`hw`) or missing offload status (`null`) both directions show
  **Unavailable**; the throughput chart leaves a gap, clears stale live
  markers and starts a fresh measurement whenever the counter source or
  reliability changes. Offloading settings are never modified.
- **This device's addresses** (#213): the device's node in the network
  path shows the one address that reaches it (the LAN's on a router, its
  line's on an access point). A device with more networks has an IPv4
  address on each: the node counts every other IPv4 address of a network
  that is up, an access point's own LAN addresses among them, beside
  that address ("+3 more"), except those the path shows already (its own
  and each line's first); a click on the label lists them in the node,
  each with its network's name, and closes the list again ("Show
  fewer"); the list stays as it is over the polls. It lists sixteen,
  then "+N more". The label's click is its own and does not open the device's
  details; it is no control of its own for the keyboard, since the
  details hold the same: a "Networks" section with every network that is
  up or has an address, the lines to the internet among them, its device
  where that has another name, and
  each of its IPv4 addresses with its prefix and a Copy. Networks sharing
  one device (an alias) are one entry with the addresses of both; a
  network holds eight addresses at most here.
- **WireGuard tile** (#129): where the device has a WireGuard tunnel, a
  tile lists each tunnel (interface, UDP listen port, number of peers)
  with its peers: the peer's description from the configuration, else
  its public key shortened as LuCI shortens it (a key is never on the
  page whole), its endpoint, the time since its last handshake, and its
  traffic between two answers, ↓ what this device received from the peer
  and ↑ what it sent to it, as the tunnel's own counters run and the
  network path shows a tunnel. A handshake at most 180 s old is a
  session now, marked with a dot: WireGuard makes a new one two minutes
  after the last while traffic flows (Rekey-After-Time, 120 s) and uses
  no session key older than three (Reject-After-Time, 180 s). A peer
  past that, or without a handshake, is shown quieter and never as a
  warning: a peer that is away is no fault. Peers with a session come
  first, in name order (not by the second of their handshake: each
  makes a new one every two minutes, and the rows would change places
  as they do, see #132), then the others, the latest handshake first,
  then those without one; a tunnel lists five and folds the rest behind
  "+n more". The age is counted by the browser's clock, as LuCI's own
  page counts it. The data is LuCI's own `luci.wireguard getWgInstances`
  (`luci-proto-wireguard`: `wg show all dump` by interface, without
  private or preshared keys), checked again by the view: types and
  ranges, at most 8 tunnels with 128 peers and 8 allowed IPs each, text
  made safe. The dashboard's ACL grants nothing for it. The view asks
  rpcd once a page whether the login holds LuCI's group
  `luci-proto-wireguard`, and only then calls, with the slow part of the
  poll (every poll or every 30 s on a Low-power router). The request runs
  separately and the dashboard waits at most two seconds. WireGuard and
  UPnP skip subsequent reads while their tiles are hidden. Any other login
  (one limited to the dashboard's read group), and a device without the
  package, makes no call and has no tile. Where the first answer says
  the call is not there (no such object, access denied) it is not asked
  again on that page; an object that goes away later is asked for once
  a minute. LuCI's plugin runs `wg`, and looks up the host name of each
  peer configured by name, on every call and inside rpcd: after an
  answer that took over a second the next call waits ten times as long,
  four minutes at most (none after a call that was out over 30 s: the
  computer slept), with the last answer shown until then. A call that fails otherwise
  (a timeout, rpcd busy) is not "no tunnel": the last answer stands
  while it is under a minute old. The tile
  exists once a tunnel was seen and then stays for the session (an
  interface restarted is gone for a poll), saying so when none is
  reported. Its layout is the others': the same stored layouts as
  before, and one that does not mention the tile gets it where the
  default has it (three columns wide under Clients on a wide screen); a
  layout arranged while no tunnel is reported keeps the tile's stored
  entry, hidden or not, where it was. A handshake dated ahead of the
  browser's clock counts as now.
- **UPnP tile** (#185): where LuCI's UPnP app (`luci-app-upnp`) is
  installed and the login may open its page, a tile lists the IPv4 port
  maps clients on the network made through UPnP IGD, PCP or NAT-PMP, as
  LuCI's own Status → Overview section and Services → UPnP IGD & PCP
  page list them: the number of maps in its head ("8 IPv4 port maps";
  "256 or more IPv4 port maps" where the reply had more than the view
  looked at), then a row a map by external port (then protocol): the device it leads to, the client's
  description of it (or, without one, its address and port), the
  protocol and external port (with the device's port where that is
  another, "TCP 8443 → 443") and the time left on its lease, counted by
  the browser's clock from the answer, where the lease has an end. The
  device goes by the dashboard's own name for its address (a station,
  a wired host or a named device not connected now, with its avatar),
  else by the name LuCI's plugin took from the host hints, else by its
  address. Six rows, the rest behind "+n more". It only reads (no
  delete button; LuCI's page has them) and stays neutral: every map
  passed the router's own UPnP rules (by default high ports only, and
  a client only for itself), and a port number says nothing certain of
  what listens behind it, so no map is a warning or a health check.
  With the service on and no map, or off (the answer cannot tell the
  two apart: both list none), it says "No IPv4 port maps right now.";
  when the maps cannot be read (no answer, none of its rules can be
  read, or no rules and an error text in their place, as one build of
  the plugin answers, #205) it says it cannot tell, never that there
  are none. LuCI's
  plugin reads the IPv4 maps only (fw4's `upnp_prerouting` chain, or
  iptables' `MINIUPNPD`); what miniupnpd opens for a device's IPv6
  address (a pinhole, unless `ipv6_disable` is set) is in no reply the
  tile gets, and in none of LuCI's pages: a quiet last line says that
  ports opened for IPv6 addresses are not listed here, under the maps
  and under "No IPv4 port maps right now.", not with "can't tell". The data is LuCI's own `luci.upnp get_status` (luci-app-upnp's
  rpcd plugin: `{ rules: [ { proto, extport, intaddr, intport, descr,
  expires, host_hint } ] }`, read from LuCI 25.12's), checked again by
  the view: protocol, ports, IPv4 address, text made safe and cut, the
  first 256 rules looked at, one external port and protocol once; `expires` (the
  lease's end less now, below zero for a map without an end) and the
  description only where the lease file names the map, as the plugin
  gives them. The dashboard's ACL grants nothing for it: the view asks
  only where LuCI's menu, as loaded for the page, has
  `admin/services/upnp` satisfied for this login, the entry the
  firewall overview looks for to say UPnP is installed, which LuCI's
  menu.d file gives only to a holder of the package's group
  `luci-app-upnp`, whose read grants the call. Root holds every group;
  a login limited to the dashboard's groups has no such page, makes no
  call and has no tile. LuCI's plugin reads the lease file, runs `nft`
  (and, through a shell, `iptables`) and then reads the host hints, on
  every call and inside rpcd: the view asks with the slow part of the
  poll, normally every 30 s (maps change when a client asks, and the
  time left runs on in the browser). After a reply that took over a
  second it waits at least 30 s and ten times the call time, up to
  four minutes. A quick reply with an error in place of the maps or
  unreadable rules gets one retry at the next slow poll (#205).
  Further unreadable replies keep the normal interval until a good
  read, as does every reply on a low-power router. The call is a
  request of its own, and a poll waits for it 2 s at most, with the
  last answer meanwhile: a slow answer holds up neither the page's
  first paint nor a poll, no second call is made beside one that is
  out, and a late answer is shown as it comes in (#205). Where the
  first answer says the call is not there it is not asked again on
  that page; an object that goes away later is asked for once a minute.
  A call that fails otherwise is asked again with the next slow poll;
  the last answer stands while it is under a minute old. The tile
  exists from the page's first question, so from its first paint: until
  an answer is in it says "Reading the port maps…" (#205: it used to
  come with the first answer, and a plugin that answered after the 2 s
  left the page without it for seconds to minutes, again on every
  reload). A first answer that cannot be read, a failed call, or the
  plugin's own error in place of the maps says "Can't tell right now",
  never "no maps". The tile then stays for the session, and goes again
  only where the first answer says the call is not there. Its layout
  is the WireGuard tile's: the same stored layouts,
  one that does not mention it gets it where the default has it (after
  the WireGuard tile, two columns wide on a wide screen), and one
  arranged without it keeps its stored entry.
- **Ports tile**: on a device with two Ethernet ports or more, a tile
  with a cell for each: its name, its link (a dot in the status colours,
  grey without a link and never a warning, and the negotiated speed,
  with "half duplex" where it is), its traffic, the number of wired
  hosts learned on it, and a mark on the port a line to the internet
  leaves through ("Uplink", or the line's name where there are several).
  ↓ is what goes to the devices on the port and ↑ what comes from them,
  as the path's port nodes and the wired list count; on a line's port ↓
  is what comes from the internet, as the line shows it. Error, drop and
  collision counters since boot show only where they are not zero, a
  line each in the cell and the same words in its tooltip, which also
  gives the duplex and what the port itself received and sent. A port's
  cell opens its details: the same in full, the wired hosts learned on
  it (each opens its own details; one control shows them in the Clients
  tile's wired list, as the port's node on the path does) and its name.
  A swconfig chip's port lists the hosts of the device of every VLAN it
  is the one port of (a control for each device with hosts) and has no
  name; that device has, in the details a host on it leads to. Where
  `luci.vantage wired` reports a crowded forwarding table, a bridge
  port's details say so instead of that no device was heard. Where the
  layout hides the Clients tile, the rest of a port's hosts open in the
  details. A poll's rebuild keeps the keyboard on the same host's row
  (by its MAC), and Escape ends a name form from any of its controls.
  An access
  point with one port has no tile: that port
  is on the path already, as the uplink's.
  The ports are read from `network.device status`, which the poll has
  anyway; the one call added is for a DSA switch's own counters (below).
  A port is a device netifd reports with `devtype` `dsa` (a
  switch's port under DSA), or with `devtype` `ethernet` (netifd's word
  for an Ethernet device the kernel gives no other type, so never a
  bridge, a VLAN, a bond, a tunnel or a WireGuard device) whose driver
  names at least one link mode in `link-supported`: a veth pair, a tap
  and a virtual machine's paravirtual adapter name none, and nothing
  else in that reply tells them from a port, so they are left out. Not
  a wireless device, not a conduit (the CPU's side of a DSA switch,
  which its ports name in `conduit`), not the CPU's side of a swconfig
  switch, and not a device netifd reports a `parent` for: a macvlan has
  no type of its own in the kernel and answers with its parent's link
  modes, and a line on one is marked on the port it is on. The mark is
  for a line with a default route: the network the uplink falls back to
  while every line is down marks no port. A swconfig switch's ports come from the map `luci.vantage
  wired` already returns for the wired hosts (`switches`), each once
  whatever VLANs it is in, with the link LuCI's `getSwconfigPortState`
  reports. The view asks for a switch used by an uplink or with hosts
  behind it. The initial poll can queue the uplink's read so the next
  poll can show its reply. Until the switch answers, its port's link
  is shown as unknown ("—"). A switch port has no counters here, so no
  traffic or errors. The hosts and line of a switch VLAN are one
  port's only where the VLAN has one port, or one with a link (a port tagged in
  several such VLANs is each one's: a line on any is marked on it, and
  its hosts are those of each one's device). Limits of what the
  dashboard can read: netifd lists the devices the configuration uses,
  so a port no interface or bridge names is missing; the roles
  `/etc/board.json` gives a device's own ports ("lan", "wan") are not
  read, which would take a grant, so such a port goes by its device's
  name (a swconfig port keeps the label the wired hosts show, "LAN 2");
  hosts on a VLAN device over a port (`eth1.10`) are listed under that
  device, not counted on the port; and a port's
  counters are the kernel's, so what a switch chip forwards on its own
  (between two of its ports, or with hardware flow offloading) is not in
  them, but where the chip's own counters are read (below). Two ports seen once keep the tile for the session, saying so
  when a poll lists none. Its layout is the others': the same stored
  layouts, and one that does not mention the tile gets it where the
  default has it, after every other tile: as wide as Clients on a wide
  screen with Wi-Fi, the full width otherwise.
- **A DSA switch's own counters** (#156): the kernel counts on a DSA
  port only what passes the CPU. Every poll the dashboard asks
  `luci.vantage.ports counters` (below) in a request of its own, waits
  2 s for it at most and makes no second call while one is out, and
  takes a port's traffic from its chip's counters where that poll has
  them: the Ports tile, the Wired branch and the wired hosts that have
  the port to themselves. Not for a line's own device, whose rate the
  line, the throughput chart and the fast lane take from the kernel's.
  A chip's counters are rated by when the device read them (each port's
  time on its monotonic clock), never by when the answer came in: it
  comes in a request of its own, up to 2 s after the poll's; a clock
  that went back (the device started again) starts the port over, and a
  reading without its time is none.
  A rate is only ever of two readings of one source: a port whose
  chip's counters stayed out of a poll has no rate for that step, nor
  for the step back. An answer that another call was reading (`busy`)
  is none for that poll, and the page asks again. The first answer
  that says there is nothing to
  get (no DSA port, no `ethtool`, or every port read with names the
  plugin does not know) or that there is no such object ends the asking
  for the page, so a device without such a switch starts no process for
  it every poll. Only the first: once it has answered, a later answer of
  any kind (rpcd's objects are gone for a moment while it reloads, at
  every package install) is that poll's alone. For a swconfig switch
  (#166), six answers running that bring no counter of any port, on a
  page that has had none, end the asking too: a switch whose reads fail
  every time, whatever the plugin makes of the reason, starts a program
  for half a minute and no longer. A page that has had a counter once
  asks for good, and a DSA switch's answers are not counted. Nothing is shown about traffic the counters miss.
- **Throughput chart**: one row per line, then each radio, each
  with its own scale. Under "Customize", the viewer picks how download and
  upload share a row: overlaid on one scale (the default), overlaid on a
  log scale (a grid line per ×10 from 1 kbit/s to at least 1 Mbit/s),
  mirrored on one scale, mirrored with a scale per direction, or in
  separate lanes. Linear scales never go below 10 kbit/s, so an idle link
  stays flat. Lines are smoothed without overshooting a sample; a stretch
  without samples (page hidden, failed polls) is hatched as "no data".
  The pick is saved with the layout and validated on read; the tile's
  size and place don't change with it.
- **Path cards say what they are**: a Wi-Fi network's card (this
  device's or a paired access point's) carries a muted Wi-Fi icon in its
  top right corner, and the Wired node and an access point's wired hosts'
  node a muted port icon, never in the accent colour, so what a card is
  can be told without a label; the title stops short of it. The Wired
  node is titled "Wired", its count and rate under it, as the compact
  line names it too; the compact lines carry no corner icon. A radio, a
  port, an access point's own card, this device and the Internet keep
  what names them (their icon, title or label). A port the user named
  goes by that name, and where its hosts share it the port itself leads
  its data line (`lan1 · 2 devices`), so the device is not only in its
  tooltip (the compact line keeps its count alone); with one host there
  it keeps that host's link speed.
  With access points paired, the gateway's state where it is its title
  ("No default route") wraps on a narrow card, never cut.
- **Path rates, both ways**: every card of the full path that has a
  rate shows it ↓ and ↑ (a radio and the Wired node too, as a port and
  an access point do), "idle" when nothing moves and a dash before the
  first counters.
- **Network path, upstream summary** (#344). Below the diagram, list
  the address, delegated IPv6 prefix, protocol, uptime, gateway and
  DNS servers available for each routed address family on each line.
  Keep the IPv6 companion's own settings. The gateway node opens
  details. The Uplink health card goes to Network → Interfaces.
  The heading shows the device's active connections and limit once,
  even on multi-WAN. The slow poll reads both at most every 15 seconds
  (30 seconds in Low-power mode), skips hidden paths after layout and
  backs off a minute when either counter is unavailable. Omit the
  count without the grant or a valid pair. Hide details covers the
  interface names, addresses, prefixes, gateways and DNS servers.
- **Network path, compact** (#157): under "Customize", beside the chart
  style, "Network path" picks Full (the default: the path's cards as
  they are) or "Compact, one line each", saved as the chart style
  is. Compact makes every node of the branches one line, in the same
  places on the same wires: a radio (its band and channel), the Wired
  node, a network of a device without Wi-Fi (its address), a paired
  access point (its pairing name, and why while it is not reporting),
  and under them each Wi-Fi network (its lock where the security is
  open or weak), each port (also a network's own, with its rate as its
  own line has it) and each access point's networks and Wired
  node. A line shows its name, how many it has (a port with one host:
  that host's link speed; an access point: its stations and wired hosts
  in one count) and its rate, ↓ what went towards its devices and ↑
  what came back, as the cards count them (an access point's network or
  Wired node: what its rows would have added up to, idle with none
  there). A red dot before the count marks a client of that network
  whose signal is weak, as the Signal check counts it (below −75 dBm,
  not one set quiet), its name and signal in the dot's tooltip (the
  full path says it in words instead, "1 weak" beside a network's
  count, this device's networks and an access point's alike, so colour
  is not all there is); an off
  radio or an access point not reporting is dimmed and dashed, an idle
  network flat, as their cards are; the wires carry traffic as before. A
  line is the card's control, with its click and tooltip, named for a
  screen reader with all it shows and both rates; its tooltip starts
  with its full name, which the line may cut, unless what the card's
  tooltip says names it already (an access point that is not reporting:
  its name, then why). Left out: the client rows and "+n more", a dot
  per client, a radio's generation, a network's protocol, an access
  point's address, port and uptime (in its tooltip, with its stations
  and wired hosts counted apart). The lines are stacked at every width, a
  radio, the Wired node or an access point above what it leads to, and
  share their columns (subgrid), each as wide as its widest text; a line
  without a count (a radio, a network, an access point not reporting)
  gives its name the count's cell too. The tree is as wide as its
  longest name needs, a name 36em at most (about 60 characters), so the
  rates stay readable across from the names; on the wide layout the
  path gives it the room it gives access points' branches, and below
  it takes the phone's single column. With less than 500 px for the
  tree it shows ↓ only; with less than 400 px, in the client rows'
  short form (62.2k), set in 26 px instead of 34 and with less padding.
  Switching builds the path again, and its tile takes its new height at
  once, not after the 30 s a shrinking tile is held.
- **Network path background**: behind the path, on its dot grid, one
  canvas in the style picked under the theme's Appearance (or under
  "Customize" when the dashboard runs without the Vantage theme), the
  login page's two:
  grid packets (the default; downloads run from the gateway's side,
  uploads back, more and faster with the uplink's live rate, from a
  couple at idle to 36 at 1 Gbit/s) or a starfield streaming out of this
  device's node (faster with the rate), or none (the dot grid alone). It
  draws over the path's height only, 20 frames a second up to
  100 kbit/s and up to 30 from 10 Mbit/s (each frame is asked for when
  it is drawn, not on every display refresh), and stops while another
  window has the focus (unless Motion when unfocused is on), the tab
  is hidden, the tile is out of view or folded; with
  reduced motion it is one still frame. Under the Vantage theme it is
  saved with the theme's Appearance (on the router for every browser);
  otherwise in `localStorage` like the chart style.
- **Firewall overview** (Network → Firewall → Overview, first tab):
  read-only, from uci `firewall`, read the way firewall4 (fw4, as 25.12
  ships it) reads it: its boolean spellings (1/on/true/yes, 0/off/false/
  no), policies and targets by prefix, sections it skips (a value it
  refuses, a switched-off zone and the rules naming it, a port forward
  from `*`) listed as not in effect, zone policies falling back to the
  `defaults` section and then to DROP. A zone faces the internet when it
  masquerades (`masq` or `masq6`), holds an uplink (from
  `network.interface dump`, by network, device or the interface's own
  zone: an interface that is up with the IPv4 default route and a public
  address, or with the IPv6 default route and a global address or a
  delegated prefix; public means outside the IANA special-purpose blocks
  that are not globally reachable, global means global unicast space:
  routers with public addresses run without NAT; an access point's
  default route runs over a private address and does not count, and
  IPv6 makes no uplink on a device whose IPv4 default route runs over a
  private or link-local address: the router before it is the one that
  faces the internet), or, by
  OpenWrt's naming, is called wan/wan6 or holds the wan/wan6 network. An
  internet-facing zone counts as one for both address families,
  whichever family its uplink has: a rule, port forward or forwarding of
  the other family from it (an IPv4-only rule on a zone that holds only
  an IPv6 tunnel) is listed and warned about although nothing comes in
  that way (a known limit: the cautious side). A forwarding or an
  accepting rule from the internet into a zone that faces the internet
  only through an IPv6 uplink still warns, since such a zone may hold
  the lan as well. An
  uplink in no zone, the networks of a switched-off internet zone and the
  family an internet zone leaves out meet the `defaults` policies, and
  are shown as such. It lists what is open on the router (accepting
  rules, and port forwards without a target address or to the router's
  own) and what reaches the network (accepting rules into a zone, port
  forwards with their target and port); protocols, ports and sources as
  fw4 matches them ('all' ignores ports, numeric and `tcpudp` spellings,
  `0.0.0.0/0` and negated sources are no restriction), with the address
  family when the item has only one. Ping, multicast, DHCP renewals and
  IPsec passed on to the network are kept apart as standard housekeeping;
  IKE or ESP to the router itself is an opening. It maps each zone's
  input policy and forwardings (with a forwarding from `*` in every zone,
  and an accepting default forward policy as "any zone"), and warns when
  an internet-facing zone or uplink accepts input, the internet is
  forwarded into another zone (by a forwarding, also from `*`, by an
  accepting rule for every port and address, or by the default forward
  policy), or a rule or port forward opens the router's SSH, telnet or
  web ports to any address. Every item links to the LuCI tab that changes
  it. When no zone or uplink qualifies it says it found none (expected on
  an access point), with a neutral marker, and shows the zones only; a
  config it cannot read is an error, not that. It covers only what the
  config says, and says so: with nothing open the headline is "Nothing is
  open in your firewall rules"; ports UPnP opens at run time get a note
  when luci-app-upnp is installed (its menu entry exists), custom rule
  files when the config names any (said to be configured: fw4 ignores a
  script include without `fw4_compatible`, shown as not in effect), and
  otherwise a footnote names both. Some setups depend on how fw4
  dispatches traffic in ways the overview does not follow: covered
  subnets on an internet zone (or on a zone that names no device, which
  takes them on every one), another zone that does or, without the
  interface dump, may take traffic on an internet zone's device (the
  first in config order wins; device names compare as patterns, a zone
  that names no device takes every one it does not exclude, and a named
  device counts even when the dump does not list it), an IPv6 default
  route that is no uplink (no global address or prefix on its interface,
  or a device behind another router) whose IPv6 no internet-facing zone
  takes or leaves to the default policies (where IPv6 comes in is then
  not known; an access point that still has a wan zone in its config and
  IPv6 on its bridge is one), and rules or port forwards from the
  internet that use a set the config does not define
  and enable (its definition may come from a service the overview cannot
  see; a service that defines a set under the same name as the config
  goes unnoticed, since fw4 uses the first definition). For those
  it gives no verdict: a neutral "This setup is beyond what this
  overview checks", naming what it does not follow, with the zones, and
  the warnings it would give shown in amber as settings to check (they
  apply if traffic reaches them as configured), except for a rule whose
  set it cannot find.
  A side router (#321) can also masquerade on its management LAN. If
  all active interfaces except loopback share one device and the IPv4
  default route goes through a private gateway on the local subnet,
  masquerading on a LAN zone alone leaves internet exposure uncertain.
  This applies to a zone or network named `lan`, with no independently
  identified uplink, active WAN interface or uncovered uplink. IPv6
  aliases on the same bridge count as the same device. Keep checking
  the rules, show potential risks as settings to check, omit the
  internet badge on that LAN, and point to the upstream firewall for
  both address families. Changing Input can cut off LuCI and SSH, so
  the overview warns about that risk before any policy change.
- **Controls** (buttons, filter, chips, sort headers, icon buttons) take
  the theme's control height through `--v-ctl-h` (2.25rem, 36 px at
  the default; 44 px at least on touch) and the theme's control radius
  (`--v-r`); under another theme
  the app falls back to the same by pointer type. Text sizes come
  from the theme's type scale (`--v-fs-*`). The layout itself stays the
  app's own: container queries on its own width, one column below
  700 px. On a 721–803 px screen the dashboard is therefore still one
  column while theme forms already sit beside their labels; that is
  intended, since the dashboard only gets about 600–700 px there and its
  two-column tiles clip below that (measured).
- Polling via `poll.add` with sane intervals; pauses when the tab is hidden.
  By default the full poll runs every 5 s. Uplink traffic and CPU have a lane of
  their own every 2 s (`/proc/stat` and the uplink device's counters,
  about 3 KB a reply), with their own previous samples. If the line
  and its routed VLANs need more than 16 counters, a single netifd
  snapshot supplies the whole set. The full poll shares that read
  when it starts on the same tick. While that lane
  answers, the full poll leaves both to it; if it stops, the full poll
  samples them again. The page's own load is not a reading (#101): the
  2 s lane is registered first, so the poll loop does not run the full
  poll again right after the page fetched it, and two CPU samples under
  a second apart give none. The first reading's second sample is asked
  1.1 s after the first, not at the lane's next tick; until then the
  CPU tile shows this browser's last reading of the router (local
  storage, every tab, saved at most every 10 s) when under ten minutes
  old, else 0 %, once the first sample is in; a dash only while the
  router has given none. `iwinfo info` is asked once a radio (its
  first interface: channel, power, noise); another network's BSSID and
  SSID come from hostapd's `get_status`, which the poll asks anyway.
  `iwinfo info` (15-22 ms an interface on the NWA50BE) is asked again
  after 30 s, or at the next poll when the interface's state moves (its
  radio up, down, pending or reconfigured; its channel, frequency, BSSID
  or SSID in hostapd's status). hostapd's `get_clients`, which gives
  what each station said when it joined (capabilities, WPS name, MFP,
  WMM), is asked again when the last poll's station lists show an
  interface's stations, or its VLANs', changed, or after 30 s, so a new
  station's capabilities show one poll after the station. A transient
  failure is retried at the next slow poll. The noise floor comes every poll from
  `luci.vantage survey` (1.5-2.5 ms a radio), its entry for the radio's
  channel (0 for none), falling back to `iwinfo info`'s (both model
  builds, the poll's and a rebuild's, take their input from one
  function, which includes the survey: until 1.2.2 neither passed it
  on). Not from
  `iwinfo survey`, which 1.0.19 used: rpcd calls a function libiwinfo
  has only for its nl80211 backend, so on any other (MediaTek's mtwifi
  in the mt798x builds) it kills rpcd (#124), and no group grants it. The
  host hints (DHCP leases, ARP) every 30 s, and on each of the three
  polls after a station or wired host first appears.
- **Counter resets.** Device, local station and WireGuard peer rates
  start over when a counter drops, its source changes or a delta
  exceeds the rate limit. A repeated sample keeps the previous rate.
  Resetting one counter leaves the others alone. The 20 s hold for
  swconfig WAN measurements still applies.
- **Speed units**, under the theme's Appearance with the dashboard, bits
  by default: the dashboard reads its traffic (the live rates, the charts'
  axes, the client rows and the cards) in bytes instead — the same numbers
  ÷8, in decimal B/s steps. Link and PHY rates stay bitrates: they are
  negotiated speeds, not traffic. Saved like the other picks. A pick
  paints the page again at once (details held still by selected text or
  an open rename follow when that ends, as after a poll), and a rate
  axis is round in the unit
  its labels show (`series.chartGeom`'s unit, 8 for bytes: 200 kB/s
  where 1.5 Mbit/s would read 188).
- **Client rates** (#178), under the theme's Appearance with the
  dashboard, every 5 s by default: the full poll rates every client, as
  above. Picked "Every 2 s", a lane of its own, registered beside the
  2 s lane, rates every 2 s the clients whose counters are cheap to read
  and count what passes as it passes: this router's Wi-Fi stations, by
  `iwinfo assoclist` of the interface the poll lists each on (inside
  rpcd, about 1.2 ms an interface on a four-core access point; only
  interfaces with such a station), and the wired hosts alone on a port
  the kernel counts, by that port's `network.device status` (netifd); 16
  calls a time at most, interfaces first. Each rate is of two of the
  lane's own readings by the browser's clock, as the 2 s lane's, never
  one of the poll's and one of the lane's, and of one interface and one
  source of counters (iwinfo's): a station that went to another
  interface of this router (a new association) starts over there, and a
  lane back after a pause or a wait starts over. A station whose bytes
  the driver gives the poll (Qualcomm's qcawificfg80211, whose stations
  iwinfo gives 0 bytes: `luci.vantage stations`) is the poll's alone,
  and so is every station of its interface for the rest of the page, so
  that a poll whose call for them failed (iwinfo's 0 then) does not hand
  them to the lane; the lane does not call that method. While it answers
  (within three of its periods) the Clients list, Top talkers and a
  client's details show its rates, each where the poll lists the
  station as the lane read it (that interface, iwinfo's counters),
  painted at each of its answers; what the poll keeps takes the poll's
  own: each station's history, and a network's and a radio's traffic
  (their VLAN stations'). A host sharing a port, rated by the traffic
  add-on (section "Per-device traffic"): its plugin follows the pick
  saved for every browser and reads every 2 s, or ten times as long as a
  read takes where that is longer; where its last answer says it reads
  faster than the 5 s poll asks (its `every`), the lane asks it too, at
  each step, and its answer, never waited for, is taken in and painted
  when it comes. Its rates are of its own reads, by their times: a
  plugin slower than 2 s shows its pace, and its details say how often
  it reads. Not faster, and shown as before: a port a switch chip counts
  (none at all on a page that has had a chip's counters:
  `luci.vantage.ports` starts `ethtool` or `swconfig` at every call,
  under the kernel's rtnl lock), a line's port, and a paired access
  point's clients (the collector reads each one every 10 s at most).
  Nothing is asked in a hidden tab, under Low-power router
  (which wins over the pick), nor, after an answer that took over
  500 ms, until ten times as long has passed (4 minutes at most);
  meanwhile the full poll's rates are shown. Not 1 s: a rate takes two
  readings at least a second apart (`model.counterRate`), a reply's
  arrival moves its reading by tens of milliseconds, a tenth of a 1 s
  step, and the station reads would be six times today's, with a
  request every second. Under another theme nothing picks it: 5 s. Saved
  like the other picks; the login page has no use for it.
- **Low-power router** (#101), under the theme's Appearance with the
  dashboard, off by default. After the first pair of CPU samples, the
  full poll takes over CPU and uplink traffic. It runs every 10 s on a
  stable network, including switch counters. Chart freshness and hover
  follow that interval. Halfway between polls the dashboard checks the
  interfaces, device links (including carrier on every WAN) and kernel
  routes. A change or a failed check completes a full poll on that tick,
  reusing the successful reads. Counters, uptime and lease countdowns
  do not trigger it. The dashboard samples again after 5 s to establish
  a DSA port's first rate or recover from a missed switch reading.
  A port or switch that stays unavailable does not keep the faster polling active.
  A missing sensor, wireless configuration or wired list gets an independent
  retry on the next tick and the next sample. Persistent failures wait for
  the 30 s poll. Failed host hints also back off after one retry and retain
  their remaining attempts for the next successful answer.
  Wi-Fi state, the radios' `iwinfo`, client capabilities, temperatures and
  wired hosts keep their 30 s interval. There is no backdrop
  (the dot grid stays; the pick is kept for when it is off), no flow dots
  (busy wires as the still dotted line of reduced motion), no particles on
  the login page, no pulse on the theme's refresh dot. Navigation branches,
  tab selections and panels switch immediately. After 5 minutes
  without input (a page left open on a screen nobody touches) only the
  30 s poll runs. The next input (pointer, key, wheel, touch, the window's
  focus) resumes active polling. Saved like the
  other picks; the login page reads it as it reads its background.
- Motion stops while another window has the focus (the status circle's
  ring, the Live beat, the flow dots, the backdrop and the theme's refresh
  dot): a moving part keeps the browser drawing every frame. The numbers
  still update. **Motion when unfocused** (#131), under the theme's
  Appearance and off by default, lets it all go on, for a dashboard kept
  in view beside other work; the login page's particles follow it too. A
  hidden tab, reduced motion and Low-power router stop motion as before.
  The flow dots also stand still while the network path is scrolled out
  of view, and go on from where they stood when it is seen again: the
  browser stops drawing a dot out of sight, but keeps ticking it on the
  page's thread. Saved like the other picks.
  A poll updates only what changed and lays nothing out unless a tile
  changes size. Idle animations (the status circle's ring, the Live beat,
  the flow on busy wires)
  use transform and opacity only, so the compositor runs them; with
  reduced motion they stop and busy wires show a static dotted line. The
  ring, the Live beat and the flow dots are native animations with
  stepped timing (CSS `steps()`, one step about every 50 ms, 20 a second):
  left smooth, a five-second pulse would have the browser draw sixty
  frames a second, and moved from a script, each step would cost the
  page's thread a style recalculation. The ring and the beat fade in
  those steps instead of easing out. Every flow dot, on every wire,
  steps on the same instants (multiples of 50 ms on the page's clock):
  each at its own phase, a hundred dots would still have the browser
  draw a frame at nearly every refresh. The backdrop moves on the
  dashboard's clock (its own rate, up to 30 a second, while it draws),
  and the theme's refresh dot on its own 15 a second (the dashboard's
  frames while it runs).
- ACL: three groups for the app, and the theme's own, below. `luci-app-vantage` (read): `system info/board`,
  `network.interface dump`, `network.device status`, `iwinfo
  info/assoclist`, `hostapd.* get_status/get_clients`, `luci-rpc
  getHostHints`, `luci.vantage wireless/thermal/crash/wired/routes/survey/stations`,
  `luci.vantage.ports counters` (it starts `ethtool`, below), `umdns hosts`, `file read` of
  `/proc/stat`, `uci get` for `vantage`, and LuCI's own `luci
  getSwconfigPortState` (the link state of a swconfig switch's ports: LuCI
  runs `swconfig dev <switch> show`, the switch name quoted; the view asks
  at most every 30 s for a switch used by an uplink or with hosts behind
  it); no
  `file.exec`. For active connections the dashboard checks the
  session's `luci-mod-status-index` read group before using LuCI's
  grants for `/proc/sys/net/netfilter/nf_conntrack_count` and
  `/proc/sys/net/netfilter/nf_conntrack_max`. The app grants neither
  file. The browser does not request the connection table.
  `luci-app-vantage-rdns` (read, optional): `network.rrdns lookup`, kept
  apart because its caller chooses the DNS server and port; the view
  checks the grant and skips reverse DNS without it.
  `luci-app-vantage-names` (write): `luci.vantage set_alias`, `set_port`
  and `set_quiet` only; no group of the app grants uci writes. `luci-theme-vantage` (write): uci
  `set`, `commit` and `revert` on `/etc/config/vantage_theme`. The firewall overview's menu entry depends on
  LuCI's `luci-app-firewall` group, whose holder already reads and
  changes `firewall`; it reads that config with `uci get` (and the
  interfaces with `network.interface dump`, which LuCI's
  luci-base-network-status group grants) and the app's groups grant
  nothing for it. Likewise the WireGuard tile's `luci.wireguard
  getWgInstances`: LuCI's `luci-proto-wireguard` group grants it, the
  app's groups do not, and the view declares that one method of the
  object, without parameters; and the UPnP tile's `luci.upnp
  get_status`, which LuCI's `luci-app-upnp` group grants, made only
  where LuCI's menu lets the login open that package's page (its
  `delete_rule` is declared nowhere).
- rpcd ucode plugin `luci.vantage` (`/usr/share/rpcd/ucode/luci.vantage`):
  `wireless` returns `network.wireless status` reduced to the fields the
  view reads (no `key`, `sae_password`, RADIUS or 802.11r secrets, no EAP
  credentials; `encryption` only as the mode string); per-interface BSSID
  and SSID come from `iwinfo info`. Where there is no `network.wireless`
  object (vendor drivers that bypass netifd, such as MediaTek's mtkwifi),
  it reads the same fields from config `wireless` instead: enabled
  interfaces that name their `ifname`, no run state and no `txpower`;
  the view then takes the radio as up when iwinfo answers for one of its
  interfaces, and trusts a configured EHT mode over iwinfo's. Where
  `iwinfo info` reports `NOHT` (or no standard, as on 802.11be MLO links
  where iwinfo lacks `NL80211_ATTR_MLO_LINKS`), a configured
  HT/VHT/HE/EHT mode wins over it, and an out-of-band `iwinfo` frequency
  falls back to hostapd's in-band frequency or the channel's frequency;
  a radio whose width is still unknown shows its channel alone (`Ch 60`)
  instead of a made-up `20 MHz` (#250). The spectrum display uses the
  driver's `center_chan1` when valid and otherwise resolves the standard
  IEEE 802.11 bonded block from the band, primary channel and width
  (omitting the spectrum bar altogether when the channel or width cannot
  be placed).
  Paired reports omit an inconsistent 6 GHz frequency.
  `wired` returns the hosts the Linux bridges have learned on their ports
  (MAC, port, bridge, VLAN, seconds since last heard), from one
  read-only netlink dump of the forwarding database (`ucode-mod-rtnl`,
  RTM_GETNEIGH for AF_BRIDGE): not the bridges' own addresses, the switch
  drivers' copies or group addresses, at most 128 per port and 512 in
  all, so the uplink's port cannot take every slot. It first counts the
  bridges' entries through `/sys/class/net/<bridge>/brforward`, reading
  no more than 4,096 records in all, and dumps nothing (`crowded: true`)
  when they hold that many between them: a flood of made-up addresses
  must not make rpcd build the whole table. The dump also has a switch
  driver read its chip's own table, which the plugin leaves out (29 ms a
  dump on a MediaTek MT7981 router, #101), so it is taken again only
  when brforward, read every call (MAC, port, time since heard), shows
  a host arrive, leave or change port, or after 30 s; in between the
  last dump's hosts with brforward's times. When the bridges hold more
  than 512 entries between them they are only counted, so a host making
  up addresses cannot make every call parse thousands; nothing then tells
  whether the hosts moved, and the last dump's hosts, with its times,
  stand for 30 s as well, so that addresses made up past 512 cannot make
  every call of every open dashboard dump the table in rpcd either (below
  512, a new address is a moved host and dumps, as any arrival does).
  At up to 512 entries a MAC on two ports or VLANs of a bridge needs
  the dump's own ages. Once two consecutive dumps agree on the mapping,
  viewers with identical brforward records in the same monotonic second
  can share that dump. A tagged row heard again on a bridge with a
  numbered VLAN device also prompts a recheck after at least 5 s, since
  brforward cannot show a move between VLANs on one port. Other moves
  invisible to brforward remain subject to the 30 s limit. Its byte order is
  the host's, learned from the first dump. The bridge forgets a host
  after about five minutes without traffic. A network without a bridge
  (`lan` set on `eth0` itself, #178) has no forwarding database: for
  those `wired` also returns `neighbours`, the hosts in the kernel's
  neighbour tables (ARP and IPv6 neighbour discovery; one more read-only
  dump a family, RTM_GETNEIGH for AF_INET and AF_INET6) on a device that
  is no bridge, no interface cfg80211 drives and no VLAN on either by
  its name (`br-lan.20`): MAC, device and seconds since the kernel last
  had the host confirmed, each MAC once a device, and only while that is
  under 300 s (a bridge forgets a host after as long; the kernel keeps a
  silent neighbour for hours). Confirmed is the kernel's own word: a
  reply to its lookup, which it sends about once a minute to a neighbour
  it is sending to, or progress on a connection of this device's own
  with the host; an entry that a host's own lookup made starts out twice
  the base reachable time old (a minute, by default) without any reply.
  It is not the host's last frame, as a bridge's time is: a host
  that only sends through this device and gets nothing back leaves the
  list while it sends, as does one whose traffic all bypasses the kernel
  (hardware flow offloading) unless it also talks to this device itself
  (DNS, DHCP); one that only talks to others on its network is never
  listed; one that left stays for up to five minutes. No addresses (the
  host hints have them), no entry that was not learned (failed,
  incomplete, a device without ARP, and permanent: a host with a static
  ARP binding is never listed, the kernel does not check those), no
  group address; at
  most 128 a device and 512 in all, in the dump's order (IPv4 first),
  and no member at all where there are none. A WAN on an adapter of its
  own is such a device too, so its gateway is among them: which of them
  are this device's hosts is the dashboard's to tell. Both dumps are
  read whole: what the hosts of a network can make the kernel hold is
  capped (`gc_thresh3`, 1,024 a family unless raised), the permanent
  and externally learned entries an administrator or a daemon adds are
  not. The dashboard lists one
  as a wired host on its device, with the network on that device (the
  first that qualifies, where it carries two), only where the device
  carries a network of this device's own: one that is up with a fixed
  address (`static`), on a device that no line to the internet leaves by
  (nor a default route of the kernel's main table), that carries no
  interface, up or down, of another protocol than `static` or `none` (a
  DHCPv6 client beside the static network counts) nor one with a default
  route in any table that netifd names, set or switched off, and that is
  no bridge, no Wi-Fi interface and no VLAN on one, however many devices
  lie between. What answers anywhere else is upstream or not this
  device's to list: a WAN (also one that is down, or routed by policy),
  a modem's own network on the WAN's port, the LAN a device has its
  address from. Two cases it cannot tell and lists: the port of a static
  WAN taken down by hand (netifd names no route of an interface that is
  down), and one beside a default route that a daemon put in a table of
  its own.
  A host that any bridge has heard stays that bridge's, a station a
  station, and a paired access point takes one by the rule for any wired
  host. One alone among them on its device has the device's link and
  traffic as its own, as one alone on a bridge's port, though the
  neighbour table does not say who else is on the wire; but no traffic
  of its own, and no place among Top talkers, where the adapter carries
  other devices (the WAN's VLAN on `eth0`): the kernel counts theirs on
  it too. While the neighbours of one of these devices are at a cap (or
  512 in all, where there is such a device), nobody is said to be
  offline; and only hosts on the devices the poll before took for its
  own, not what answers upstream, have the dashboard ask for a switch's
  link state or a fresh name. Its switch map says of each
  port how many of the switch's VLANs the port is in (`vlans`; the VLANs
  that reach no CPU port counted too, and left out unless every
  `switch_vlan` section and role was read and counted: one of a switch
  named another way, without a VLAN or ports, or past a cap is not, and
  swconfig may still apply it): a port in one VLAN carries that VLAN
  alone, which the uplink's rate by its switch port needs (#166).
  `routes` returns the default route the kernel takes to the internet,
  for IPv4 and IPv6. Each answer has a family, device and metric.
  For an IPv4 multipath default with two to five distinct devices, the
  optional `multipath` list names only each device and its weight (1 to
  256). Gateways and other next-hop attributes stay on the router. One
  read-only lookup a family (RTM_GETROUTE with RTM_F_FIB_MATCH, as `ip
  route get fibmatch`) of a documentation address no network uses, kept
  when the answer is a unicast default route in the main table; the work
  does not grow with the routing table. `routes` is null when a lookup
  could not be sent. netifd's interface dump lists the routes it asked
  for; of two with the same metric the kernel keeps the one added last,
  and a VPN daemon may add its own: the network path needs the kernel's
  answer to tell whether a full-tunnel VPN or its line carries ordinary
  traffic. `proxies` reads procd's `service list` over ubus inside rpcd,
  filters strictly to an allowlist of known proxy suites (`openclash`,
  `passwall`, `passwall2`, `mihomo`, `nikki`, `homeproxy`, `shellcrash`,
  `sing-box`)
  and returns only `{ id, running }` booleans (never command arguments,
  environment variables or other services). For `passwall` and
  `passwall2` only, whose OpenWrt init scripts do not use procd
  (`USE_PROCD=1`) and are therefore omitted from `service list`, the
  plugin falls back when absent from `service list` to checking
  `/etc/init.d/<id>` for installation and, when `/tmp/etc/<id>/bin` or
  `/var/etc/<id>/bin` exists, scanning at most 2048 numeric `/proc`
  entries with a 64-byte read of `/proc/<pid>/cmdline` for a matching
  `/tmp/etc/<id>/bin/` or `/var/etc/<id>/bin/` prefix (#402); the
  network path shows each
  present suite and its running state on the main uplink (linking to its
  LuCI page only when the login's menu grants it) and lists them in the
  uplink drawer (#7). Where `network.wireless status` answers with
  no radios at all, `wireless` reads the configuration too. Either way
  an interface in AP mode also names the interfaces hostapd made for its
  VLANs, where a password or RADIUS gives a station its VLAN (`vlans`,
  #164): the AP_VLAN interfaces with its address on its wiphy, 32 in
  all, from one read-only NL80211 dump of the wireless interfaces
  (NL80211_CMD_GET_INTERFACE, no message); not a WDS station's
  interface, and none where two networks of a wiphy share an address.
  netifd lists only the ones it made itself, and iwinfo lists the
  stations on one under it alone: the view asks each for its station
  list every poll (1.2 ms each on a four-core access point, nothing
  else of it) and counts those stations as the network's clients, with
  the interface in their details. Their traffic is added to the
  network's and the radio's from the stations' own counters, since
  such an interface's counters are netifd's to give only where it made
  the interface. The stations of a mesh interface are the mesh's other
  nodes (#167): listed with the Wi-Fi clients under a "Mesh peer" tag,
  and counted as peers on the mesh's own node in the network path and
  in search. They are no clients: not in the device's or the radio's
  client count, not among the radio's clients on its card and in its
  details, not ranked in Top talkers (a peer's traffic is its node's),
  and not in the client counts of the Signal check, where a weak one
  still warns as any weak link does. An older one still counts among
  the radio's older devices: it slows the radio as a client would.
  An MLO network is one interface that netifd lists under each of its
  radios (#425). Its stations and its traffic count once, for the
  network; nothing read here says which of the radios a station uses, so
  its clients show no band, name all of the network's radios in their
  details, and are in no radio's client count or rate.
  `survey({device})` returns the channel survey of one Wi-Fi interface,
  for the noise floor: `{ mhz, noise }` for each channel the driver gives
  a noise value (dBm, a signed byte), at most 256, from one read-only
  NL80211 survey dump (`ucode-mod-nl80211`, NL80211_CMD_GET_SURVEY), and
  only for an interface that cfg80211 drives (`/sys/class/net/<if>/phy80211`);
  any other device gets no channels without the kernel being asked.
  `thermal` reads `/sys/class/thermal/thermal_zone*/{temp,type}` and,
  for chips not already covered by a thermal zone (such as `ath10k` /
  `mt76` Wi-Fi radios and x86/I2C sensors, #409), `/sys/class/hwmon/hwmon*/{name,temp*_input,temp*_label}`
  up to 16 sensors in all, with bounded reads and strict name/value
  rules; nothing else under sysfs is read. Beside the CPU load the
  dashboard shows the hottest thermal zone or CPU chip (`coretemp`,
  `k10temp`, …), and another sensor only where there is neither.
  `stations({device, macs})` returns the byte and packet counters of
  the stations `macs` names on one interface of a Qualcomm
  `qcawificfg80211` radio (QSDK firmware such as QWRT): `{ mac: {
  rx_bytes, tx_bytes, rx_packets, tx_packets } }`, integers only, rx
  what the interface received from the station. That driver answers no
  NL80211 station dump, which iwinfo's `assoclist` reads, so there every
  station has 0 bytes; it answers NL80211_CMD_GET_STATION for one
  station, which the plugin sends once for each unicast MAC, at most
  128, never as a dump. Only for an interface that cfg80211 drives and
  that the wireless config gives a `qcawificfg80211` radio (as the
  config fallback names its interfaces), and not where Qualcomm's Wi-Fi
  DS carries its frames past the host (`ppe_vp` 3 on the interface,
  unless the `qcawifi` section turns `ppe_ds_enable` off): the driver
  then counts a station's bytes only for the few frames that reach the
  host, a number that would read as real; any other device, and such an
  interface, gets no stations without the kernel being asked. The MACs come from the view's
  own `assoclist`: iwinfo is served by rpcd itself, which the plugin
  cannot wait on. The view asks only for an interface of a radio read
  from the config whose stations all read 0 bytes, and uses the counters
  in iwinfo's place (the access points add-on's report asks the same on
  an access point, as root on the local ubus socket). A station the driver answers for without both
  byte counters has no byte sample that poll: no rate, no byte totals,
  never iwinfo's 0; its interface stays the poll's. That driver's byte
  counters are 32 bits wide: one
  that goes back (a wrap at 4 GiB, a station that joined again) gives
  that station no rate for that poll, never a negative one.
  `set_alias({mac, name, icon})`
  re-applies the view's rules on the device (unicast MAC, name of at most
  48 code points without control, bidi or invisible characters, refused
  over 1152 bytes before it is decoded, icon from
  the fixed list), keeps one section per MAC, refuses a new name past 512,
  and writes and commits config `vantage` only. `set_port({device, name,
  icon})` (#196) does the same for a port by its device's name (a name
  of the kernel's form, 1 to 15 characters, never looked up), its icon
  one of that list or `ap`: one `port` section a device, a new one
  refused past 64, through the same code. `set_quiet({mac, quiet})`
  (#110) keeps one `quiet` section per unicast MAC while `quiet` is true
  and none when false, refuses a new one past 512, and likewise writes
  and commits config `vantage` only. The three load that config by its
  path (`/etc/config/vantage`), for which libuci keeps no staged
  changes: a call reads what is committed and neither commits nor drops
  what someone staged with `uci set` (before 1.3.3 a name committed it,
  and a name that could not be written dropped it); a call that fails
  leaves nothing staged, so none reverts. A change is written by
  libuci's commit, a new file renamed over the old one: a reader has the
  old names or the new, and libuci does not check that the new file was
  written in full, as for any `uci commit`. A name saved as it is stored
  writes nothing. libuci does not read a config loaded by path again
  under its lock, so the plugin reads the file's text before the names
  and again right before the commit and starts over from a fresh read
  where the two differ, three times, then `failed`; a commit that lands
  between that second read and the write is still written over. A new
  section is named after its key (`client_<MAC without colons>`,
  `quiet_…`, `port_<device>` with `_` and two hex digits for each of
  `.`, `-` and `_`), a name no other station or port gets, so what
  someone staged for a removed section never lands on another device's;
  sections of before keep their names, and where a section that is not
  the key's holds that name the call is refused (`failed`). While a
  runtime override `/var/run/uci/vantage` exists, which a read by name
  returns in the file's place, the three refuse (`failed`). Seen on
  24.10 under rpcd and with libuci 2025.12 in the tests. The plugin's
  regular expressions
  are module constants: ucode compiles a literal each time it is
  reached, and a counted repeat costs milliseconds on a router.
  It imports rtnl and nl80211 before uci, ubus and fs, the modules
  LuCI's own rpcd script loads too (#134): rpcd frees a script that
  fails to load, and ucode before late 2024 (OpenWrt 23.05 and vendor
  firmware built on it) keeps those modules' types in variables the last
  script to load them sets, so a plugin that loaded them and then failed
  on a module that cannot load (from another distribution's feed) would
  leave LuCI's script on freed memory, which can crash rpcd and with it
  every login (the likely cause of #134). Failing first leaves them
  untouched; `tests/plugin.test.js` keeps the order.
- Executable rpcd plugin `luci.vantage.ports`
  (`/usr/libexec/rpcd/luci.vantage.ports`, #156), the one file of the
  dashboard and the theme that starts a program. rpcd runs it as a
  process of its own for each call (and once with `list` when rpcd
  starts), kills it after its own timeout (30 s as OpenWrt sets it) and
  answers others meanwhile. Its one method, `counters`, takes nothing:
  the call's arguments are not read. One call reads at a time: it first
  locks an empty file of its own (0600) in `/var/run/vantage-ports`, a
  directory it makes 0700 and takes only as root's alone, without
  waiting, and where another holds the lock, or it cannot have the lock
  at all, it answers `busy` at once and starts nothing
  (rpcd and uhttpd start as many calls as come, and each `ethtool -S`
  holds the kernel's rtnl lock while it reads the chip). The shell and
  `ethtool` it starts hold the lock too, so after rpcd kills a call
  whose `ethtool` hangs, no other starts until that one has ended. It
  lists the device's DSA ports,
  the entries of `/sys/class/net` whose `uevent` says `DEVTYPE=dsa`, by
  a name of letters, digits, `_` and `-` (not first, 15 at most), 32 at
  most in name order. Within that set (also for swconfig), the first
  probe advances every ten seconds so a slow switch gives later ports
  a turn. Only the order depends on the empty lock's age. The read
  budget and sample timestamps use the monotonic clock.
  Where there is none it looks for a swconfig
  switch (next), and without one of those either, or with DSA ports and
  no `/usr/sbin/ethtool` (not a dependency), it starts nothing and says
  so (`state` `none`, `no-ethtool`). On a device without a DSA port
  (#166) it reads the WAN ports of the switches `/etc/board.json` names
  (a name by the same rule; the ports of the role `wan`, never a CPU
  port, by a number from 0 to 63; 32 in all, and one on nearly every
  router: one program a call, since the dashboard rates nothing by a
  LAN port there), each with `/sbin/swconfig dev <switch> port <number>
  get mib` where that program is there, under the same lock, budget and
  output cap, and answers them under `switches` by the switch's name
  and the port's number. The kernel hands these counters out over its
  "switch" netlink family, which ucode has no module for and swconfig
  speaks (the Realtek drivers' debugfs file is not built into OpenWrt's
  kernels): hence a program, as for LuCI's own switch page. The board
  file reaches `json()` only read whole and an object by its ends: the
  plugin catches nothing, and one that is corrupt within fails the call
  (the page keeps the kernel's counters). A read swconfig ends with
  status 246 and without output is `unknown`: the driver's own "not
  supported" (256 less libnl's code for it), at every call (ar8216.c
  reads its counters only with a poll interval set, by the board's
  device tree or `ar8xxx_mib_poll_interval` in the switch's uci
  section), so the page asks no more and starts nothing further. Any
  other failure (no answer from the chip in time, no such switch, a
  driver without a `mib` attribute), and a byte counter the Realtek
  drivers print `error` for, is `failed`: that call's, and asked again
  (six such answers running end the asking, above). A port's counters are the pair of
  names its driver prints (`RxGoodByte`/`TxByte` ar8xxx,
  `RxOctets`/`TxOctets` b53, `IfInOctets`/`IfOutOctets` and
  `ifInOctets`/`ifOutOctets` the Realtek drivers), and ar8xxx's "No MIB
  data" is 0. Otherwise it runs `ethtool -S <port>` for each, none
  after its first second (`time`), and none for a port whose `carrier`
  reads 0 (`no-link`: no cable or no link, so the chip's counters for it
  have not moved; one whose carrier cannot be read, a port set down, is
  read as before), reads 32 KiB of each run at most,
  gives each port the time its `ethtool` started (`at`, ms on the
  device's monotonic clock), and keeps a run only when it exits 0 and starts with `NIC
  statistics:`; ucode reads a program's output only through `popen`,
  which hands the line to `/bin/sh`, so the name rule keeps the line to
  three plain words. A port's counters are the first pair of a fixed
  table of switch drivers' names found once each (`RxBytes`/`TxBytes`
  of mt7530, `RxGoodByte`/`TxByte` of qca8k, `rx_good_bytes`/`tx_bytes`
  of Qualcomm PPE / IPQ60xx, `in_good_octets`/
  `out_octets` of mv88e6xxx, `RxOctets`/`TxOctets` of b53 and bcm_sf2,
  `RxGoodBytes`/`TxGoodBytes` of lantiq_gswip, `IfInOctets`/`IfOutOctets`
  of rtl8366rb), after skipping the four software lines Linux's DSA core
  puts first (`tx_packets`, `tx_bytes`, `rx_packets`, `rx_bytes`); none
  of them is `unknown`, a run that failed
  `failed`. `test_acl_policy.js` pins the program, its path, its option,
  the name rule and the caps.

### Provider tiles (experimental)

Since 1.2.0 (#129) another package (a provider) can put a read-only
tile on the dashboard: it answers one ubus call with data, and the
dashboard checks the answer and draws it as text in its own look.
**Experimental**: the object and group names, the method, the fields
and their limits, the `x` layout ids and the cap may change in any
release until the project says otherwise here and in the changelog.
The dashboard's own tiles (ids, sizes, order, defaults) are no part of
the contract. For provider authors: [`docs/TILES.md`](TILES.md).

- **Contract.** A provider is a ubus object `vantage.tile.<id>` (`<id>`
  1 to 7 letters a-z) with one method, `status`, which takes no
  arguments, changes nothing and answers `{ v: 1, title, icon?, state?,
  note?, every?, page?, items: [ { label, value | text | rows, unit?,
  rate?, max?, level?, trend?, total? } ] }`; its package ships an rpcd
  ACL group,
  `vantage-tile-<id>`, granting that call to read and nothing else. The
  view's `model.tile` reads an answer field by field and keeps nothing
  else: `v` must be 1 and `title` 1-32 characters, else the answer is
  unreadable ("Sent a report that could not be read"); `icon` one of
  eleven of the dashboard's own icon names (else the first); `state`
  and `level` `ok`/`warn`/`err`/`off`; `note` up to 64 characters,
  `text` up to 48, `label` 1-32 (one item a label, compared without
  case); `every` a whole 5-300 s; `page` `admin` and 1-4 steps of
  `[A-Za-z0-9_-]{1,32}`; `value` a finite number under 10^15 either way,
  written out by `unit` (`''`, `%`, `ms`, `s`, `dBm`, `dB`, `MHz`, `B`,
  `bit/s`, else the item is left out) in the dashboard's own formats;
  `rate` only on a counter of `''` or `B` that is not negative; `max`
  above 0 and not with `rate`; `trend` values only. `rows` (#188),
  instead of a value or a text: a list, two a tile (a third is left
  out; one before 1.3.1, #194), of rows of 1-3 texts of up to 48 characters, the first 8 rows
  whose first text shows of the first 32 looked at (texts with nothing
  to see dropped; a list without a row left out, as is one with `rate`
  or rows that are not a list); `total`, a whole number from the rows
  sent up to 10^6, how many there are where it sends fewer, else the
  rows of the form and every entry past the 32nd: "+n more" is that
  less the rows shown. At most 8 items of the first 32, a list among
  them; unknown keys are ignored, an item not of the form is left out
  alone. Text goes through `fmt.safeText` (control and
  bidirectional characters and a list of zero-width ones replaced, not
  every character that shows nothing: U+200C, U+200D, U+FE0E, U+FE0F and
  U+E0100-E01EF stay; cut with an ellipsis), and a text with nothing to
  see is none: `TILE_VISIBLE`, one character outside `\p{Z}`, `\p{C}`,
  `\p{M}` and U+2800.
- **Discovery.** Once a page the view calls `session access` without an
  object and a function: rpcd then answers the session's own ACL,
  `{ scope: { object: [ method ] } }` (`session.c`,
  `rpc_session_dump_acls`), and grants the call to every session
  (`unauthenticated` group), as for the group probes. The view takes the
  `ubus` entries named exactly `vantage.tile.<id>` with `status` granted
  by name, in id order, and reads nothing else of the answer;
  a grant by pattern names no provider. Without a provider package, or
  for a login without its group, that is the only call: no provider is
  asked and the page is as before (the dump rides the first poll's
  batch: one call more, no request more). A read that fails is made
  again at the next slow poll, and a provider found then gets its tile;
  an answer, with providers or without, is not read again on that page.
- **The pick** (#308). At most three of them are asked and shown: those
  picked under Customize, or before a pick the first three by id.
  Customize lists every provider of the discovery by a checkbox, with
  the title of one that has answered, and disables the rest at three. The
  pick (`providers`, beside `chart` and `path`; `vantage.providers.v1`
  in the browser) is one for every screen class and leaves the layouts'
  form alone. It only narrows the ids of the session's ACL
  (`tilesPicked`). An id picked that this login cannot ask (its package
  removed, or its group not granted) is neither asked nor replaced by
  another: Customize lists it as not available, it keeps its place among
  the three, and only clearing its box takes it out, so another change
  by such a login cannot drop it. A read of the ACL that failed shows no
  list. A provider cleared is no longer asked; one picked is asked at
  once, and its tile comes with its answer. If the first call reports
  a missing object or denies access, Customize marks the provider
  unavailable for this page and keeps its checkbox selected.
- **The call.** One helper, `tileCall(id)`, makes the object from the
  fixed prefix and the id, checks it again against
  `^vantage\.tile\.[a-z]{1,7}$`, and declares only `status`, without
  parameters, so no argument can be sent; `nobatch` (a request of its
  own: a slow provider holds back no other reply) and `reject`. It is
  called in one place, for ids from the session's ACL. No group of the
  dashboard or the add-on grants a `vantage.tile.` object.
- **Cost.** A provider is asked with the slow part of the poll (every
  poll; every 30 s on a Low-power router), never sooner than its
  `every` after the last question (at the first slow poll after that),
  and not while its call is out; the poll waits for it 2 s at
  most (also at page load, so a slow provider delays the first paint by
  up to 2 s), and a late answer is the next poll's. After an answer
  that took over 500 ms the next call waits ten times as long, four
  minutes at most (none after a call that was out over 30 s: the
  computer slept). A first
  answer that says the call is not there (no object or method, access
  denied) means no tile and no further call on that page; an object
  that goes away later is asked once a minute, its last answer shown
  for that minute, then "Did not answer in time" (also after any other
  failure, which makes the next call wait 10 s, twice as long after each
  further one, four minutes at most). A tile hidden under Customize is
  not asked after its first answer.
- **Drawing.** The view draws the tile from its own parts: the icon
  and title, then the provider's id in a source tag (`vt-src`, the
  look of a client's name source), so that no provider passes for a
  tile of the dashboard's own: none of those has one, and the id comes
  from the object's name, never from the answer. Customize, its hidden
  tiles' list, its announcements and the tile's `aria-label` say
  "title (id)"; the controls are not rebuilt for a new title while
  Customize is open. Then the state's dot (never a health check, never
  the page title's mark), a link to `page` where this login's menu has
  that node satisfied, named with LuCI's own title of it (`L.url` from
  the checked steps), the note, and the items in a grid: a label over
  its value, a counter as its rate between two answers, a meter for
  `max`, the page's own five minutes of a `trend` value as a bare line
  from its lowest to its highest value (90 points at most an item); a
  list across the grid's width, as a `ul` of rows, each row's first
  text over the others, side by side where the tile is wide, its texts
  wrapping anywhere rather than cut, and "+n more". Title, note and labels are looked up in
  LuCI's catalogues (`_()`), so a provider's own catalogue translates
  them (fixed words: LuCI matches a text by a 32-bit hash of it, and a
  label keys its item's rate and line); a `text` value is shown as it
  came, as are a list's rows. An answer that cannot be
  read keeps the tile's last title, icon and link. The page keeps
  `model.tile`'s reading of the last answer, never the answer itself.
- **Layouts.** A provider tile is `x<id>` in a layout (`xdns`), which
  fits the theme's stored form (`[a-z]{1,8}`); no tile of the
  dashboard's own starts with `x`. At most three, so that ten of the
  dashboard's own and three stay within the thirteen entries the theme
  keeps. Like the WireGuard tile they make no layouts of their own: a
  stored layout that does not mention one gets it where the default has
  it (one column wide at the end of the right-hand column), and a
  layout arranged while a provider is not answering keeps its stored
  entry, hidden or not, while there is room among the three. A page
  without providers lays out exactly as before (`tests/tiles.test.js`
  over every screen class, wired or not, with and without a tunnel and
  ports).
- **What the tests pin.** `security-tests/test_acl_policy.js`: the
  helper's exact text and its `TILE_OBJ` line, in the dashboard only and
  once; `TILE_OBJ` only tested, never changed (named only in its line
  and in `TILE_OBJ.test(obj)`); the helper's declares its own; `tileCall`
  called once, in `askTile`, with an id; the ACL dump declared once
  without parameters and called once, where it feeds `tileIds`;
  `tileIds`' exact text, defined once, its ids narrowed at most by the
  pick (`tilesPicked`, its exact text too) and handed as they are to
  `askTile`, its one caller, whose head hands its id to the call
  unchanged; no other declare naming `vantage.tile`, no other `session`
  method; the call granted by no group of the dashboard or the add-on,
  and no `vantage-tile-` group there. Beside the declares, the browser
  files of the dashboard and the add-ons use `rpc` only as
  `rpc.declare({`, fetch only their own CSS and the theme's script, and
  make no XMLHttpRequest, beacon, socket or LuCI request; none of them,
  nor the theme's, assigns a prototype's member or defines a property;
  49 mutations, each caught.
  `tests/tiles.test.js`: the contract's bounds, the polling rules, the
  drawing as text against hostile answers, provenance, the layouts, and
  the example provider (`dev/replay/tiles/`) run under ucode.
  `check_dom_sinks.js` passes the view as it is, with no suppression.
- **Known limits.** A slow `status` blocks rpcd for every caller while
  it runs (rpcd runs a ucode method in its own process): the dashboard
  backs off, but cannot stop other callers. The dashboard cannot verify
  that `status` has no side effects; it is called with the session of
  whoever has the dashboard open, so installing a provider is trusting
  it, like any LuCI package (which could also replace the dashboard, or
  retranslate its strings through its catalogue). The browser parses a
  whole answer before the view sees it (up to ubus' message size). A
  fourth provider has no tile, without a word. A provider installed or
  granted while the dashboard is open shows after a reload.

### Other access points (`luci-app-vantage-aps`)

An optional package shows the network's other OpenWrt access points on a
router's dashboard: in the network path a card each with a node per
SSID and band and one for its wired hosts stacked under it, the hosts at
each node, and their clients in the Clients list with a filter per
access point. The full path puts the cards side by side in a row of
their own under this device's own branches (as many as fit at 22rem
or more each, where there are fewer up to 42rem; more go on to a next
row), so that the few access points take the width and their many
clients the height; the cards hang from a line from this device (on an
access point, from the gateway, but for one heard on a port of this
device's own, below), and a later row's wires come down the row's
left edge. On a phone they are stacked under this device and set in,
and the compact path keeps them as lines among the branches. An access
point's card has its pairing name, then its address and counts (or why
it is not reporting) in one line, wrapped on a narrow card, never cut,
then the port it is reached through, where that is known (below), and
its rate; no label above the name (its icon says what it is), its
uptime in its tooltip. Its networks have their signal dots, a dot a
station up to eight, as this device's own have. One
device has one accent: a port the user named as an access point's keeps
its icon but not the access point's colours where a paired access point
is heard on it. Both
the router and each access point run Vantage with the add-on; the
dashboard package itself stays read-only.

- **Pairing, two pastes, no trust on first use.** On the router, Network
  → Access points shows its code, `vantage-router 1 ssh-ed25519 <key>
  <name>` (an Ed25519 key made on first use with `dropbearkey`, kept in
  `/etc/vantage/id_ed25519`). Pasted on the access point, the add-on adds
  that key to `/etc/dropbear/authorized_keys` as
  `command="/usr/libexec/vantage/report",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding
  ssh-ed25519 <key> vantage-router@<name>+<key id>` (the id: the first 8
  of the key's 32 bytes in hex; the line is made and known again in one
  place, `aps.uc`, and a blank or carriage return an editor left after
  it does not hide it; a tab does, since Dropbear then names no comment
  to the report) and answers with
  `vantage-ap 1 ssh-ed25519 <host key> <address> <port> <mac> <name>`:
  its Ed25519 host key, LAN address, SSH port and LAN MAC. Pasted back on the router,
  that answer is the access point's record in `/etc/vantage/aps.json`
  (address editable), and with it the name of the router's network that
  address is on (`net`: the netifd interface, `lan`), when it is on one;
  the page shows the name beside the address, as text. A reply with the
  device's own host key is refused (`self`): a device does not read
  itself. At most 16 access points per router and 8 routers
  per access point; codes, keys, names and addresses are checked by
  `/usr/share/ucode/vantage/aps.uc`, the same code on both ends (no
  string with a NUL byte passes: ucode matches a pattern only up to
  one). `authorized_keys` and the list are replaced whole, through a
  file written beside them and checked to be complete first, so a full
  flash cannot leave the administrator's own keys cut short. Neither is
  written when it is there and cannot be read whole (256 KiB of keys,
  64 KiB of list), nor grown past that: what it holds would be lost, or
  could no longer be listed and revoked. The list is not written either
  when it holds anything that is no entry of the add-on's (a hand edit
  gone wrong would lose the rest). An access point whose key file
  cannot be read says so (`keys-unreadable`) and pairs with no one; the
  status also marks either list as unread, whatever else is wrong, so
  the page never shows "none" for a list it could not read. The
  answer to a router is made before its line is written.
- **Transport.** The collector (`/usr/libexec/vantage/collector`, procd
  service `vantage-collector`, started only while an access point is
  paired) logs in to each one with `dbclient` as root with the router's
  key, in batch mode, without passwords and with
  `StrictHostKeyChecking=yes` against a `known_hosts` holding only the host
  key from pairing, so another device at that address is refused. It
  fetches only while someone looks: each `vantage.collector report` call
  (the dashboard's slow poll, the pairing page) keeps it fetching for
  60 s, at most every 10 s per access point. The collector starts up to
  five fetches per two-second tick and shares the live interface list
  only among checks in that tick. Each fetch is killed after 15 s
  (asked to end, and made to 2 s later if it has not) and its output
  capped by the shell (`ulimit -f`, just above the 256 KiB
  a report may have: the files are in RAM). A router running 1.1.0 or
  1.1.1 requires both a report within 131,072 bytes and the smaller
  structural limits below. The wire test uses the report command's
  own JSON, including spaces, with 256 stations and 128 wired hosts.
  An optional
  `wired_incomplete: true` marks a missing uplink or an incomplete
  forwarding table, so one reported host cannot claim a port's traffic.
  Separately, the optional
  `incomplete: true` marks a failed radio or station read or a capped
  station list. The collector also marks full legacy lists and any list
  it clips to the 1,024-station response limit. A missing or incomplete
  report cannot mark a named client last seen there offline. An open
  client drawer remembers its own source even for an unnamed device
  until the drawer closes, without adding it to name history. Repeating
  a cached AP report adds no history point and keeps its observation
  time for Last seen. Rates use consecutive readings on the same station
  interface or the same exclusively owned wired port, with no known
  reboot or association reset between them.
  The call takes nothing from
  its caller: the method names one field, the session rpcd adds to a
  request that comes from a browser (ucode's ubus turns away a call that
  carries a field its method does not name), and never reads it.
  When an access point is not found at its address (or another device
  answers there), the collector looks its MAC up in the router's DHCP
  leases and neighbour table and tries the address it has now; the
  pinned host key decides, so a DHCP address change does not unpair it.
  It looks on the network the access point was paired on only (one
  interface, its device and IPv4 subnets): any device gets a row under any
  MAC and address into the neighbour table of a network it is on, and
  the router would open a connection to wherever such a row says. The
  lease comes first, then the neighbour table, four addresses at most,
  counted after those already tried are left out, so made-up leases
  and rows can delay the search and not end it; the leases are read
  only as a plain file of root's (a FIFO under that name would hold the
  daemon). Which network that is, the record says by name: at pairing
  the plugin asks netifd (`network.interface dump`) for the interface
  whose subnet holds the pairing address most narrowly, among those
  that are up, and keeps its name when it is one a uci section can have
  (letters, digits and `_`, 64 at most; a record whose `net` is
  anything else is no record, like one with a bad address). The
  collector looks on the interface of that name as it is by then, with
  the subnets it has by then. So after the router's own subnet was
  changed (`192.0.2.0/24` to `198.51.100.0/24`) the access point is
  found again, at its new lease on the same network. Its pairing
  address is then not asked at all: while the named network exists and
  that address is on none of its subnets, whoever holds the address
  today (another network's device, a host beyond the WAN) gets no
  connection, and the search starts at once. The same holds for the
  address it answered at after a move and for one found a moment ago:
  every address is checked against the named network, as it is now,
  before each connection, and a found address that has left the network
  is not tried again in that search. When no interface
  has that name any more (the network was renamed or removed), or it
  is down, nothing is searched, and never the network the pairing
  address would be on in its place: the access point is read where it
  answered last or shows as offline, and has to be paired again. A
  record without a name (the pairing address was on none of the
  router's networks, netifd did not answer, or an earlier version made
  it) is looked for as before there were names, on the interface whose
  subnet holds its pairing address now: after that subnet was changed,
  nowhere, until it is paired again. The address it answers at
  is kept in memory, `/etc/vantage` stays as paired; an answer of its
  own from a new address that is no report (`denied`, `missing`,
  `invalid`) moves it there too, with that error. States: `ok` (a report to
  show), `offline` (`unreachable`, `timeout`), `error` (`hostkey`,
  `denied`, `invalid`, or `missing`: no report command there, the add-on
  is not installed) and `waiting` (nothing fetched yet, or nothing since
  a pause in looking that began with a failure). `denied`,
  `missing` and `invalid` end the search, so only an access point that
  showed its pinned key can cause them: `denied` is `dbclient`'s one
  reason that comes after the key check, word for word, `missing` a line
  of the access point's own shell, `invalid` bytes on its standard
  output. `hostkey` is `dbclient`'s own reason or its own line about a
  mismatch, from the line's start. What a device says before any key is
  checked (its version line is quoted in `dbclient`'s error text; a
  disconnect ends `dbclient` with 0) reads as `unreachable`. A report's
  text is counted before it is
  parsed (at most 2048 objects and arrays and 8192 commas): `json()`
  builds every value before a check can drop one, and 128 KiB of empty
  objects took 66 MB. The dense form has at most 950 objects and arrays
  and 7542 commas including 64 addresses, radio modes, power, delivery
  counts and both coverage flags. Free text can add 639 to either.
  Routers running 1.1.0 or 1.1.1 refuse more than 1280 and 4096.
  At 105 stations even the comma limit can be reached (1269 fixed
  and up to 27 per station). From there the AP omits false PHY flags.
  Collectors since 1.2 restore those flags as false and earlier ones
  ignore PHY fields. Large reports can still exceed the 1.1 limits.
  Update the collector first on those networks.
  After a pause in looking, the last report stands
  until the next fetch has ended or could not be started; an access
  point whose fetch before the pause had failed waits for that fetch.
  An upgrade restarts the collector: the init script
  names its program files (`file`), procd compares their checksums each
  time `start` runs, and `start` is all an apk upgrade runs (opkg stops
  the service first).
- **What an access point tells.** Dropbear runs the report command
  whatever the router asks for (the key's forced command): the
  hostname, model, uptime and LAN MAC, with every other address of its
  own (#167, at most 64); its access-point interfaces
  (SSID, BSSID, frequency, channel and optional iwinfo mode and transmit
  power). The dashboard derives width from a valid mode for the band.
  A split channel remains 80+80 MHz. Missing values stay absent.
  The station report includes MAC, signal, link rates, byte counts,
  time connected and optional sent, retry and failure counters. It uses
  iwinfo, as the dashboard does for local stations. Every listed station
  counts, even with `authorized: false`, since some MediaTek and Qualcomm
  drivers report that for every station (#214). If two interfaces list
  the same MAC, the report prefers the only authorized entry, then the
  more recent association if both give a duration, then the first entry.
  When iwinfo reports no positive byte counts for any station on an
  interface (Qualcomm's `qcawificfg80211`), the report asks the AP's own
  `luci.vantage stations` for up to 128 stations. Both byte counters
  stay `null` if either is unavailable. The report groups VLAN stations
  under the network with the matching BSSID (#164).
  It also lists wired hosts behind the AP's ports, excluding the ports
  towards its gateway or the router (none when those are not found) and the
  rest of such a port's wire, the device a VLAN is on and its other
  VLANs (#167: where each VLAN is a device of its own, `eth0.3` beside
  `eth0.1`; it knows the gateway in its own network only, and the
  kernel says which device a VLAN is on, whatever the names; not in a
  bridge that hears the gateway or the router itself, where two VLANs of
  one device are two wires, as a switch's WAN port joined to its LAN.
  Known limit: a swconfig switch's ports all
  arrive through one device, so a host plugged into such an access point
  is heard on the uplink's port or wire like the rest of its VLAN, and is
  not listed as its wired host), with the
  ports' speed and byte counts: the kernel's, and on a DSA switch its
  chip's own beside them (#156), as the access point's own
  `luci.vantage.ports` reads them; the report asks it, as it asks
  `luci.vantage wired` and `luci.vantage stations`, and runs nothing
  itself. Nothing from configuration, no keys; it
  takes no input and changes nothing but its lock, and runs one at a
  time (an empty file, 0600, in `/var/run/vantage-report`, which it
  makes 0700 and takes only as root's alone, so many sessions of one key
  cannot pile up; without the lock there is no report). Before it reads
  anything it asks procd for Dropbear's running instances and prints
  nothing while one of them takes root and runs a command of its own, or
  while they cannot be read: the router then shows that access point as
  not reporting, and the access point's own pairing page says why. The
  16-SSID cap applies after an interface is classified, so the VLAN
  interfaces of the networks listed keep their own budget of 32, and it
  asks iwinfo about at most 48 interfaces a report. The router checks every field
  again (types, ranges, MAC form, UTF-8 without control characters; at
  most 16 SSIDs, 256 stations, 128 wired hosts and 32 ports an access
  point, 1024 stations in a reply) and turns byte counts into rates: a
  station's only between two reports that both carry its counts (`null`
  in either: no rate, never 0 bit/s); a
  port's from its chip's counters where both reports carry them, from
  the kernel's where neither does, and none across the two (an access
  point of an earlier version sends the kernel's only, and a router of
  an earlier version reads only those). The
  MAC it places the access point by is the one from pairing, never the
  one in the report.
- **Paired AP link and delivery measurements** (#307, #309). Both ends
  check the mode and each unsigned 32-bit counter. Missing counters
  stay unknown. On an interface where iwinfo has no byte samples, an
  all-zero set of packet counters is treated as missing. Only a complete
  sent and failed pair contributes to the existing experience score.
  The list and drawer mark an observed Wi-Fi 4 link when both directions
  report HT rates on a 2.4 or 5 GHz HE or EHT radio. Last frames alone
  cannot establish the device's maximum generation, so this observation
  costs no experience points. Older reports still work.
- **Its place on the dashboard.** What an access point reports adds
  entries, marked as its; it never renames or re-addresses one (except
  that the entries it adds count when deciding whether an mDNS name is
  uncontested: an address the host hints give to one of them and to an
  entry of this device names neither), and a
  station on this device's own Wi-Fi, the gateway and this device's own
  addresses stay as they are. One case moves an entry: a host this
  device hears on the wire it hears the access point's own MAC on
  (a MAC no other paired access point claims, neither the gateway's nor
  one of this device's) and that the access point lists as its station
  is shown as that access point's Wi-Fi client, not as a wired host of
  this device. The wire is that port, or another VLAN of the port's
  device (`eth0.3` beside `eth0.1`): where each VLAN is a device of its
  own here, an access point's networks arrive on several (since 1.2.1;
  before, the very port only). Not across to a port a line to the
  internet leaves by, or from one: a bridged WAN on `eth0.2` is
  upstream, and no access point on the LAN's VLAN has its hosts. A host the access point lists as wired behind it gets a
  note saying so, and one it lists as an address of its own (the bridge
  of another of its networks, #167) is that access point once more:
  left out of the wired hosts and named on the access point's own entry
  there (a tag with their number in its row, the addresses in its
  details), so that none is taken unseen. Not the MAC of a paired access
  point, and not an address another of them reports too, as its own or
  its station: a contested claim takes nothing. Another's wired host it
  may be (since 1.2.2): an access point hears the others' addresses on
  its ports as it hears any host's, so the bridges of an access point
  plugged into another paired one are that access point's too. Where the access point has it alone on that port (its
  report counts one wired host there), the port's traffic the access
  point reports is the host's in the Clients list (Live, its sort) and
  in its details, said to be counted by the access point on its port;
  one that shares that port there stays without traffic of its own, as
  on a shared port of this device. Top talkers ranks it by that rate
  (since 1.3.2), on a line's port too. A host that an access point's
  stations and addresses leave alone on its port here (their access
  point's own address on another VLAN of the wire) still has their
  traffic in that port's counters: it is `mixed`, gets no rate from the
  port, and says so as a shared port does; the rate its access point
  counts for it stands. An
  access point that is not under another says in its card which port of
  this device it is heard on, by the user's name for that port where
  there is one ("via Office switch · lan1"; on the compact path in its
  tooltip). It says the wire, not what the access point is plugged into:
  a switch or another device may be between. None for one not
  reporting, one heard on no wired port (linked over Wi-Fi), one heard
  through a port a line to the internet leaves by, or, while the
  gateway's MAC is unknown, one on the uplink's bridge. An
  access point plugged into another paired one comes right after it,
  its wire from that one, the port in its tooltip: in the row beside it
  (between their facing edges), or first in the next row (down that
  one's left side and along above the row, a second such wire into one
  row on a line of its own); stacked (a phone, the compact path) under
  it and further in, three steps at most. For that this device must
  hear both MACs on one port of its own, and the other must list this
  one's among its wired hosts: a claim alone moves no access point of
  another port. Of several that list it (a chain), the nearest has it,
  the one all the others list too; two that list each other, several
  with no nearest one and a ring of claims stay branches of this
  device, as do all while one of the two is not reporting. Between two
  access points on one port of this device the claim is all there is:
  one of them can place itself above the other. Where this device hears
  the access point's MAC is decided against its own host hints,
  addresses compared by value (an
  IPv6 address has many spellings). The gateway is a host the hints
  give the next hop's address. Any device gets its MAC listed under any
  address with one ARP request, so among several such hosts this
  device's bridge entries decide: one heard on the line's own bridge
  (in the line's VLAN, where the entries name one) before one heard on
  no bridge, and that one before one heard only elsewhere; two of one
  kind are none, unknown rather than the one listed last. Never a
  station of one of this device's access point interfaces (the far end
  of its own client, mesh or WDS link may be), a host heard only in
  other VLANs of the line's bridge, or a host heard only elsewhere when
  the line's far end has no MAC (PPP, a modem, a tunnel). A lone holder
  heard elsewhere is believed otherwise, since the bridges of a wire's
  other VLANs hear a real gateway in just that way. This tells apart a
  claim made from another of this device's networks. It does not tell
  apart one made on the uplink's own network: a host there that
  replaces the gateway's entry in this device's neighbour table (ARP
  spoofing) is the one holder and is taken for the gateway, as it is
  when the gateway is in no hint at all. The uplink's port is that of
  the gateway's entry on the line.
  While it is unknown and the uplink has a next hop, no
  host the uplink's bridge has learned is moved or noted, since any of
  them may be the gateway; and no host that holds the gateway's address
  is ever an access point's to add. A client two access points report stays where
  it was placed (the stronger signal; a station before a wired host);
  the others are named in its details ("Also reported by"), so no report
  is dropped unseen, and nothing changes in the list or the path. An
  access point is named as at pairing; its address is text, never a link
  to its LuCI. Its stations stay out of this device's health checks and
  weak-signal warnings. The report is asked for in a request of its own
  and waited for at most 4 s a poll, so a collector that does not answer
  holds up nothing else. Only a login with `luci-app-vantage-aps-view`
  asks at all (the dashboard looks that up once a page; without the
  add-on there is no such group, and no request is made); where no
  collector answers because nothing is paired, it asks once a minute.
  An answer older than two slow polls is not shown: no access points
  rather than old ones as if current. Without the add-on, or with
  nothing paired, the dashboard is as before.
- **Unpairing.** Removing an access point on the router deletes its
  record and what the collector kept for it (and stops the collector
  with the last one); revoking a router on the access point deletes its
  key line, which takes effect at the next fetch. A router that keeps a
  connection open from before gets nothing either: Dropbear checks a key
  when a connection logs in, not for each session on it, but it names
  the line that let the caller in to the command it runs
  (`SSH_PUBKEYINFO`, the line's comment), and says when a key line's
  command replaced the caller's (`SSH_ORIGINAL_COMMAND`). A caller let
  in that way gets a report only while `authorized_keys` holds a line
  of the add-on's with that comment: not once the line is gone, and not
  when Dropbear names no comment (a line of the administrator's own
  with this command, a Dropbear older than 2022.82). A login without a
  key line's command (the administrator's shell) is not judged.
  Removing the add-on leaves the key lines, which can then only run a
  command that is gone (on a listener with a command of its own they
  still run that one): revoke routers first.
- **Requirements and limits.** Dropbear on the access point, running and
  reachable from the router, built with key options (OpenWrt's default;
  the add-on looks for Dropbear's option parser and refuses to pair
  without it, since such a build would give the key a root shell), with
  an Ed25519 host key of its own and settings that let root in by key
  with the key's own command (no `RootLogin` off, `ForceCommand` or
  `keyfile` list in the first section that is on, whose first port the
  reply names; and no `ForceCommand` on any section that is on and takes
  root, nor a running listener with a command of its own: every running
  instance of any procd service whose program is a dropbear (the last
  part of its path), with its options read as Dropbear 2025.89 reads
  them (several letters in one word, a value in the same word or the
  next, never read as options): a `c` without a `w` is one, and so is an
  instance or a command line that cannot be read (an option OpenWrt's
  start script begins to pass must be added to the two tables: a test
  holds them to that script). Every listener reads the same
  `authorized_keys`, and Dropbear runs a listener's command in place of
  a key line's. `status` says `forced` when routers are let in beside
  such a listener, and the page then tells the administrator to remove
  the command or revoke the routers, without its sentence that a router
  fetches the report and nothing else); `dbclient` on the router.
  `add_ap` answers `{ id, collector }` and `remove_ap`
  `{ ok, collector }`, `collector` false when the service did not take
  its two commands or procd does not run it as asked (without `dbclient`
  the init script starts nothing; after `stop`, procd is asked again up
  to ten times, 100 ms apart); the same pairing again stores nothing and
  runs them again. The report needs a Dropbear
  that sets `SSH_PUBKEYINFO` (2022.82 and later; OpenWrt 24.10 and
  25.12 have it): an older one gets no report at all. On OpenWrt 24.10's Dropbear the
  key's `no-port-forwarding` is also what keeps it from forwarding to a
  local socket such as ubus's: it must stay. The collector runs as root
  for now (a user of its own is on the roadmap); what it reads from the
  network before the host key is checked is Dropbear's client's to
  parse. On an access point
  still without a root password Dropbear lets root in without the key,
  so the report runs then too, asked for by name; the host key is pinned
  either way.

### Tailscale tile (`luci-app-vantage-tailscale`)

An optional package puts the router's Tailscale state on the dashboard
as a provider tile (above), `vantage.tile.tailnet` (#188; #174 had a
community package do the same). Read-only: no button, no setting, no
page; the dashboard learns of it from the login's ACL and draws it as
any provider's.

- **Where the read runs.** A small service of its own
  (`/usr/libexec/vantage/tailnet`, ucode under procd,
  `/etc/init.d/vantage-tailnet`) publishes the object on ubus and
  answers `status` from memory; rpcd only checks the caller's ACL. It
  runs as root, procd's default, as OpenWrt's other services do: root
  may publish the object without a rule of ubusd's, so the package
  ships none (a rule for another account would let any process of that
  account publish the object while the service is down, and LuCI hands
  the object the viewer's session), and nothing of it signals ubusd (a
  hangup makes ubusd read its rules again, from freed memory in OpenWrt
  24.10 and 25.12). Over tailscaled's socket root could change
  Tailscale: what keeps the service to a read is that its request is one
  constant and nothing a caller sends reaches the socket (rpcd's session
  is named in the method and never read). Each call is a viewer: for
  60 s after the last one the service reads every 10 s (the tile's
  `every`), on one timer armed again after each read and cancelled when
  no one looks; a call that finds no reading younger than 15 s reads
  first; with no viewer it reads nothing. It keeps the last tile, never
  the status.
- **The read.** One request on tailscaled's socket,
  `/var/run/tailscale/tailscaled.sock`:
  `GET /localapi/v0/status HTTP/1.0` with the Host tailscale's client
  sends and no Origin or Referer (tailscaled refuses either), no body,
  1.5 s at most for the connect, the send and the answer, 1 MiB at most.
  Anything but a 200 with a JSON object is no reading: the tile says
  which (not running, not allowed to read, no answer in time, too large,
  not readable), never a number.
- **What is passed on.** Of the status: `BackendState` (a state other
  than Running is a note: logged out, waiting for approval, stopped,
  starting, unknown), the count of `Health` (never its text), Self's
  name, addresses, `PrimaryRoutes` (the subnet routes it serves; not the
  advertised ones awaiting approval, which only the prefs hold),
  `ExitNodeOption` (offered and approved) and `Relay` (its home DERP
  region), `ExitNodeStatus` (the exit node in use, by its name, and
  whether it is online), and each peer's name, addresses, `Online` and
  `PrimaryRoutes` (#194: the subnets an online peer routes, each over
  the peer's name, in a second list after the devices, eight sent and
  every one counted in `total`, a peer's seventeenth and later too; what
  the peer serves, whatever this router's accept-routes setting).
  A peer with `ShareeNode` (a device of someone outside the tailnet this
  router is shared to, which `tailscale status` hides) is left out
  before anything is counted, named or listed.
  A name is one DNS label (the first of the MagicDNS name, else a host
  name that is one, else the device goes by its address), an address
  and a prefix as ucode writes them, a region a short code: no text of
  another device's choosing. Never `AuthURL`, a key, an endpoint
  (`Addrs`, `CurAddr`), an owner or the tailnet's name. The list
  (`rows`) is this router, then the peers online by name; `total` counts
  all of them, so "+n more" is true past the eighth.
- **Pinned** in `security-tests/test_acl_policy.js`: the group, no
  ubusd rule, no user of its own, no signal to ubusd (rpcd's hangup on
  removal alone), the service's one object and method, the one request,
  the bounds, and every line that reads a field of the status.
  `tests/tailscale.test.js` runs the module against a fake LocalAPI on a
  unix socket (running with peers, logged out with a login link, stopped,
  a reply of more than 1 MiB, one that never comes or drips, garbage, a
  403, a socket it may not open) and the service under doubles of ubus
  and uloop.
- **Not verified here**, only on a device: the object there right
  after an install without a reboot, and `ucode-mod-socket` on OpenWrt
  24.10.

### Per-device traffic (`luci-app-vantage-traffic`, experimental)

An optional package gives the dashboard a rate for wired hosts that
share one of the router's ports (a switch, or an access point that is
not paired or not OpenWrt, behind it), which the port's counters cannot
split per device (#110). It counts from the kernel's connection
tracking, which a router accounts already (`kmod-nf-conntrack` installs
`/etc/sysctl.d/11-nf-conntrack.conf` with
`net.netfilter.nf_conntrack_acct=1`): no firewall rule, no sysctl
change, no daemon, init script, cron job or config file. Its counters'
state is in `/var/run/vantage-traffic` (RAM). Installing it is its files
and an rpcd reload; removing it is the same, and its removal script
deletes that directory. Experimental: what it costs a router is
measured on few devices so far.

- **What is counted.** The plugin reads `/proc/net/nf_conntrack` line by
  line, with both directions' bytes of each entry: split once at its
  spaces and taken apart by a table of where each protocol's fields are
  (five builtin calls a line for an entry in no conntrack zone, against
  about thirty before 1.2.0), a line
  that does not fit the table searched as before. A host is the MAC the
  router's IPv4 or IPv6 neighbour table gives an address: the one that
  opened the connection, and the one it was opened to (a port forward,
  a host of another of the router's networks; a connection between two
  of them counts for both). Routed traffic and traffic to the router
  itself count; the router's own connections to the internet do not
  (its address is in no neighbour table). The counters, by MAC, only
  grow: each read adds what each entry carried since the read before.
  An entry is known again by its protocol, original addresses and
  ports and its conntrack zone (the same ones may be tracked once in
  each zone), by one key whichever way the line is read, whatever its
  timeout and state; a new one counts whole; one
  whose counters went down (another reader reset them) counts from 0.
  An address the neighbour table does not give a host yet is followed
  all the same, so it does not count whole once it does. A host nothing
  was counted for in 10 minutes is dropped, and counts from 0 when it
  comes back. As for ports and stations, rx is from the host and tx to
  it, and the browser takes the rate from two answers.
- **What is not counted.** Traffic a bridge or a switch passes between
  hosts of one network: it never reaches connection tracking, so this
  is traffic through the router, never all of a host's. Hosts behind
  another router (their addresses are in no neighbour table here). An
  address the neighbour tables give two MACs on different interfaces
  (two networks with one subnet): a connection's entry does not say
  which interface it came by. An
  IPv6 address the neighbour table does not hold when a read runs (an
  expired privacy address). What a connection carried after the last
  read before it ended, and one that began and ended between two reads.
  Flows offloaded to hardware, whose counters move only where the
  driver reports flow statistics (the answer counts such entries, `hw`;
  fw4's software offload keeps counting, its flowtable has a `counter`).
  Where nlbwmon runs, what passed between a read and nlbwmon's reset: it
  zeroes the counters at every refresh, 30 s by default (the answer
  counts the resets it saw, `zeroed`). A paired access point's clients
  behind it: their rate is the one the access point reports, where it
  reports one.
- **The answer.** `luci.vantage.traffic hosts`, no argument:
  `{ v, at, took, every, slow, low, acct, entries, partial, offloaded,
  hw, zeroed, dropped, hosts: [ { mac, rx, tx } ] }`. `at`: when the read
  began, ms on the router's monotonic clock, the same in every answer
  until the next read; `took`: how long it took; `every`: when the next
  one is due, by the window it read by (below); `low`: that window was
  Low-power router's. `acct` false: accounting is switched off (the sysctl, or
  no entry carries byte counts), nothing is counted and `hosts` is
  empty; the plugin never switches it on. null: there is no connection
  table. `partial`: false, or why the read stopped early (`time`,
  `entries`). `{}` when there is no answer to give: no read has finished
  yet and one is running, the state directory is not the plugin's, or
  the read's state could not be written (a full `/tmp`).
  No remote address, port or destination ever leaves the router: a MAC
  and two numbers a host.
- **Out of rpcd.** The plugin is an executable rpcd plugin
  (`/usr/libexec/rpcd/luci.vantage.traffic`, a ucode script): rpcd runs
  it as a process of its own for each call and goes on answering
  everyone else meanwhile, so no read, whatever the table's size, holds
  LuCI up; it kills a call after its own timeout (30 s as OpenWrt sets
  it). Nothing runs while nobody asks. Between calls the plugin keeps its
  state in `/var/run/vantage-traffic`, which it makes 0700 and refuses
  when it is anything else (a link, a file, another account's, open to
  others): `state.json` (`{ v, at, flows: { key: [ orig bytes, reply
  bytes, read at ] }, totals: { mac: [ rx, tx, counted at ] } }`, `at`
  when the read that wrote it began; about 100 bytes an entry, 1.5 MiB
  at 16,384 entries), `answer.json` (the last answer) and a lock file,
  0600 too. If a save fails, the held lock can record the scan's
  monotonic start and retry interval. All viewers then wait one window
  (at least five seconds, at most two minutes) for another scan. No
  flow or host data goes into this marker. When accounting is off or
  the table is unreadable, clearing state skips the old flow map.
  `v` is 3 since 1.2.2 (the keys hold the zone); a state of
  another version is not used and the counting starts over. Both files
  are written 0600 beside the one they replace, checked to be all there,
  then put in its place, so a call rpcd kills leaves the last whole one;
  a write that fails leaves nothing beside it, and the answer is written
  only after the state it comes from (without it the call gets `{}`, and
  the next read counts from the state the last answer came from). The
  reader decodes large flow maps from the v3 writer in blocks at
  entry boundaries. A malformed block invalidates the whole snapshot.
  At cleanup it reserves space for the previous read's entries before
  pruning older ones in place. The v3 file format stays the same. The
  largest state the plugin can write is its bound for reading one back,
  `MAX_STATE`, about 7.4 MiB: 2 × 16,384 entries with keys of 160
  characters (the table's are 115 at most; a longer one is not counted)
  and every number 20 characters, 512 hosts. A state larger than that,
  or with anything the plugin does not write (an entry that is not three
  numbers of at least 0, a key longer than 160 characters, a host that
  is not a MAC, more than 512 hosts), is not used: the counting starts
  over. Nothing in them is readable by any account but root's. A reboot
  clears them; the package's removal script deletes the directory and
  has rpcd let go of the plugin. A call already running then can make
  the directory again after the script deleted it: RAM, until the next
  reboot.
- **Costs and bounds.** One read serves every caller: for 5 s, 2 s
  where the theme's Client rates is every 2 s for every browser (#178),
  or 30 s where its Low-power router is on for every browser, whatever
  Client rates says (a browser that picked one for itself asks at its
  own pace and gets the router's reads), less 500 ms, or a tenth of a
  shorter window (200 ms at 2 s), so that a dashboard asking at the
  window's pace gets a new read each time despite its jitter while
  reads stay nine tenths of the window apart; a call in between gets the
  last answer from `answer.json`. The plugin reads both options at each
  read, through uci, and nothing else of the theme's. One
  read runs at a time (the lock): a call while one runs gets the last
  answer, never waits. Each read is timed, the state's load and save
  included: the next waits ten times as long as it took when that is
  longer (2 minutes at most), so reading takes about a tenth of one core at
  most, and the answer says so (`took`, `every`, `slow`): at 2 s that is
  any read over 200 ms (383 ms at 2,000 entries on the ARM access point
  below: every 3.8 s), and the dashboard rates by the reads' own times,
  so it shows that pace, never a rate over 2 s. The table is
  read for 2 s and 16,384 entries at most. At most 512 hosts
  (`dropped`: the rest) and 4,096 neighbour entries.
- **Entries a read does not see.** A read may not see an entry that is
  still there: it stops short (`partial`), and even a whole read misses
  some, since the kernel lists the table by position, from the start
  again at each read() of about a page, so that an entry removed behind
  that place hides the next one. Forgotten, such an entry would count
  whole again when a read sees it. So an entry a read did not see is
  kept: every one the read before saw, whatever its size and however
  long ago that was (no read runs while nobody looks), which covers a
  single miss; then any a read saw less than 9 s ago, by time, not by
  how many reads missed it: two reads 5 s apart less their 500 ms, so
  reads 5 s or 30 s apart never reach past the read before, and reads
  2 s apart forget an entry no sooner than they do; past that, one that
  carried 64 KiB or more, both ways together, or any after a partial
  read (what it did not reach is many entries, mostly still there),
  while it was seen less than 150 s ago (longer than the 2-minute wait
  after a slow read); 16,384 at most, those the read before saw first,
  so all of them. What remains: a smaller entry that neither the read
  before nor any read of the last 9 s saw (two whole reads missing it
  running at 5 s and 30 s, five at 2 s) counts twice when a read sees it
  again, by what it had carried: less than 64 KiB, so a host's rate is
  too high for one step by about 100 kbit/s at most (17 kbit/s at 30 s;
  at 2 s, 262 kbit/s, but only after five misses running, where two make
  it at 5 s). Forgotten after two reads at 2 s as at 5 s, it would have
  weighed two and a half times as much in a step that much shorter, two
  and a half times as often. A whole read misses about one entry for every
  two that end while it runs: with 80 connections ending a second,
  about one a read where a read takes 25 ms (a desktop, 2,000 entries),
  a dozen where it takes 0.3 s (an ARM access point); the same entry
  twice running, about once a minute there and once in hours on the
  desktop, most of them lookups of a few hundred bytes. An entry
  missed by two reads more than 150 s apart, or pushed out by
  16,384 others, counts whole when it is seen again. A new connection
  with the protocol, addresses and ports of a kept one that ended less
  than 150 s before is taken for the old one: with smaller counters it
  counts from 0, as it should (`zeroed`, the resets the dashboard
  points out, counts only entries the read before saw), with larger
  ones the old one's last counts are left out of it; that takes a
  client reusing its source port to the same server and port after a
  connection of 64 KiB or more, seldom (clients pick ports at random).
  The price is a larger state where connections come and go: it holds
  those that ended since the read before (at 2 s, in the last 9 s: about
  what 5 s reads hold), and the large ones that ended in the last 150 s,
  16,384 at most.
- **Measured** with `dev/traffic/bench.uc`, a read that finds every
  entry again (state loaded and checked, table counted, state saved): on
  a desktop's ucode 7 ms at 500 entries, 25 ms at 2,000, 94 ms at 8,000,
  190 ms at 16,384, about 11 µs an entry, the state's load and save 45
  ms of it at 16,384 (checking the state, about 1.7 µs an entry); the
  process's memory about 19 MiB at 16,384 entries, 5 MiB at 2,000 (a
  router's table is sized by its RAM: 2,048 to 4,096 entries at
  128 MiB). With churn (`bench.uc <dir> churn <entries> <percent>
  [reads] [large]`: that share of the table ends and as many new
  entries begin between reads 5 s apart, a tenth of them of 64 KiB or
  more), 2,000 entries: 5 % (20 a second) keeps 2,380 entries in the
  state, 217 KiB, a read 26 ms; 20 % (80 a second) 3,520 entries,
  322 KiB, 30 ms, the process's memory 9 MiB; 50 % 5,800 entries,
  533 KiB, 41 ms, 13 MiB. 8,000 entries at 20 %: 14,080 entries,
  1.3 MiB, 121 ms, 24 MiB; 16,384 at 20 %: 24,094 entries, 2.1 MiB,
  234 ms, 41 MiB. Kept whatever their size, the same tables held
  4,900, 13,600 and 18,384 entries at 2,000 (20 %: 1.2 MiB, 70 ms,
  24 MiB) and 32,768 at 16,384 (2.9 MiB, 279 ms, 53 MiB); kept only
  after a partial read, 2,000 entries at 20 % took 22 ms and 6 MiB. On
  a quad-core ARM access point (25.12), before the state was checked
  and entries kept after a whole read: 106 ms at 500 entries, 383 ms at
  2,000, 1,511 ms at 8,000, about 190 µs an entry, and the 2 s limit
  ends a read near 12,500 entries.
  On an x86 VM (24.10): 6 ms, 22 ms, 90 ms and 179 ms at 16,384, about
  11 µs an entry. Before the read left rpcd's process, the same ARM
  device took 139 ms at 500 entries and 515 ms at 2,000, during which
  rpcd answered no one.
- **On the dashboard.** In the Clients list (Live, its sort and bars)
  and in the host's details, for a wired host on a shared port of this
  device whose traffic this device routes: not the gateway, not a host
  on a line's port or on a line's own network (a dumb access point's
  hosts reach the gateway past it, bridged: it shows no such rate). It
  says where the number comes from: "Through this router, from its
  connection tracking (read every 5 s)", and in the details that
  traffic with devices on the same network is not counted, and what may
  make it low (a partial read, connections offloaded to hardware,
  counters another program resets) or why there is none (accounting
  off). A port of the host's own comes first (its counters count all of
  its traffic), then the rate a paired access point reports where it
  has the host alone on a port (it counts traffic within the network
  too), then this. Top talkers does not rank these hosts; whether it
  should is open. The dashboard asks rpcd once a page, in the batch it
  sends when it loads, whether the login holds the package's group, and
  calls only then, with the slow part of each poll, in a request of its
  own that no poll waits for: its answer is the next poll's (one call at
  a time). Once the dashboard has a model, both polling paths skip traffic
  reads while no shared host can use them. A returning host needs two
  fresh samples. With Client rates every 2 s (section 4, Client rates) the
  client lane asks too, at each of its steps, where the plugin's last
  answer says it reads faster than the poll asks, and an answer is
  taken in and painted when it comes (one left from before, by the lane
  first, so they are taken in the order they came); the next poll then
  has none to take. The details say how often the plugin reads ("read
  every 2 s", or its slower pace). The last rates stand two slow polls without an answer (a
  failed call, or none made), then go, and so do they for a read given
  again for longer than twice its `every` (or twice the page's slow
  poll, where that is longer): the plugin reads no more; two new reads
  give a rate again, not one over the gap. Both are judged by the times
  before an answer is taken in, so that the first answer after a gap
  (a hidden tab, where no poll runs) is a base, not a rate over the
  gap. A call that says the plugin
  is not there (the package removed under the page, or rpcd reloading
  at a package install) is made again a minute later, whether the
  plugin had answered before or not; its empty answer (`{}`, no read
  yet) and other failures at the next slow poll. The rates are taken on
  the router's monotonic clock, and start over where it went back (the
  router started again under the page): the second read after it gives
  a rate. Without the package, or for a login without its group, the
  dashboard makes that one check and nothing else, and looks as before.
- **Permission.** Its own group, `luci-app-vantage-traffic` (read
  `luci.vantage.traffic hosts`). It shows how much each device sends and
  receives, so no group of the dashboard grants it. `test_acl_policy.js`
  pins the group and its one read, that no group of the dashboard or the
  access points add-on grants it, the dashboard's one declare (no
  parameters, a request of its own) and its one call behind the check,
  and the plugin's reads and writes: rtnl, uci's cursor and fs's chmod,
  lstat, mkdir, open, readfile, rename, unlink (of its own file beside,
  only) and writefile only, its two answers to rpcd ("list": the one
  method, no arguments; "call hosts") and no input read, the table
  opened for reading, the accounting switch and its own files read
  bounded, the two neighbour dumps, the two theme options (Low-power
  router, Client rates), writes to its
  own directory only, root's, 0700 and 0600, through a file beside, the
  lock, 0600, and an answer of MACs and counts; altered copies of the
  plugin are refused. `tests/traffic.test.js` runs the plugin as rpcd
  does, a process a call, under a host ucode (both parses on every kind
  of line, counting from call to call, caps, the shared read and the
  lock, the time budget, entries a read did not see, the largest state,
  states it did not write, a write that fails, the state directory, its
  owner and its modes), `tests/package.test.js` its removal script and
  `tests/traffic-view.test.js` the dashboard's side.

## 5. Later

- **v2**: one-click actions (restart radio, kick/ban client, toggle SSID)
  each behind a separate narrow write ACL and a confirmation;
  optional rpcd plugin keeping a small ring buffer for history, alerts.
- **v3**: topology view, luci-app-statistics integration.
- **Wired hosts on DSA switches** (#101): the bridge's forwarding dump
  may make a switch such as the MT7531 walk its hardware table on every
  poll; measure on such a router before changing `wired`.
- **Live per-device traffic for wired and mesh clients** (#110): since
  1.2.0 the experimental `luci-app-vantage-traffic` (section 4,
  "Per-device traffic"), from connection tracking, without firewall
  rules. Open: what a read costs small routers, whether Top talkers
  ranks these hosts, and the names of a router's clients on an access
  point's own dashboard.

## 6. Security requirements

- Templates escape everything request-derived; never echo `fuser`; the
  theme's own markup for unauthenticated renders (login, 404, CSRF) adds
  nothing about the device but the login page's hostname and the HTTPS
  ports its script may move to (none with `luci.main.vantage_https`
  `stay`), and of the
  Appearance only the colour mode, colour palette and validated custom
  colour overrides, the Text size, the login background,
  whether Low-power router is on and Motion when unfocused. Not in the theme's control: LuCI's core
  `header.ut` prints `L = new LuCI({...})` after the theme header on every
  page, with the LuCI build and package-database time in the `luci.js`
  URL and `nodespec: dispatched`, which on an anonymous 404 is the whole
  menu tree (modules, view paths, ACL group names, `depends`). Only a
  luci-base change can fix that (see `docs/luci-contract.md` section 2);
  `test_templates.js` renders the core 404 around the theme and tracks it
  as a known upstream failure.
- No `innerHTML`/`insertAdjacentHTML`/string-built DOM with data; `E()`
  and text nodes only; style, selectors, dynamic regular expressions and
  history URLs from data are rejected too (checked by
  `security-tests/check_dom_sinks.js`, on the theme and the app, with no
  `dom-safe` suppressions). Web Animations keyframes count as CSS from
  data.
- One request leaves for the internet, from the theme: the update check
  (section 3, Updates), to a constant URL, without cookies or a
  referrer, on a click, or once a day in a browser whose user switched
  Daily update check on. Nothing from the answer but a version number
  reaches the page, as text. `tests/theme.test.js` holds the script to
  that one `fetch`, the option to the browser and off by default, and
  the login page to reading none of it.
- ACL test: the app's ACL grants only the listed read methods and every
  `rpc.declare` in the app is covered, nothing unused is granted
  (`security-tests/test_acl_policy.js`, also run by `node --test tests/`).
  The one object glob is `hostapd.*` (hostapd's ubus objects are named per
  interface), limited to `get_clients`/`get_status`. No group of the app
  grants a uci write or reads Wi-Fi keys (LuCI's own groups can, such as
  `luci-base-network-status`); the only writes are the plugin's
  `set_alias`, `set_port` and `set_quiet`, whose validation `tests/plugin.test.js`
  checks against the view's and the replay's.
- Provider tiles (experimental, above): the dashboard calls only
  `vantage.tile.<id> status`, without arguments, for ids its session's
  own ACL grants by name, and draws the answer as text after checking
  it; no group of the dashboard or the add-on grants such a call
  (`test_acl_policy.js`). A provider tile always shows its provider's
  id.
- No private addresses or MACs in committed files
  (`security-tests/check_private_addresses.js`, which also looks for the
  hostnames/SSIDs recorded in the mirror when it is present); fixtures are
  pseudonymised from the mirror (MAC → 00:00:5E:00:53:xx, IPv4 →
  192.0.2.x/198.51.100.x, IPv6 → 2001:db8::/32, hostnames → client-NN).
  Invented locally administered MACs use the 02:00:5E:xx:xx:xx prefix
  (IANA OUI with the U/L bit set; e.g. the replay's synthetic BSSIDs);
  no other MACs pass.
- The dashboard starts one of two programs, from its executable rpcd
  plugin `luci.vantage.ports` (#156, #166), in a process of rpcd's:
  `/usr/sbin/ethtool -S` and the name of one of the device's own DSA
  ports, which the plugin finds in `/sys/class/net` and holds to
  letters, digits, `_` and `-` (never first); or, on a device without a
  DSA port, `/sbin/swconfig dev <switch> port <number> get mib`, a read
  of the WAN port's counters, with a switch's name from `/etc/board.json`
  held to the same rule and a port's number the plugin prints itself.
  At most 32 ports, none after its first second and 32 KiB of each run
  read, one call at a time (a lock on an empty file of its own in
  `/var/run/vantage-ports`, the one thing it writes); nothing the caller
  sends reaches a command, and without a DSA port or `ethtool`, and
  without a swconfig switch or `swconfig`, nothing is started. Its read group
  grants the call and no other group of a Vantage package names it;
  `luci.vantage` starts nothing. `test_acl_policy.js` pins all of it.
- `luci-app-vantage-aps` (optional) runs programs and writes outside its
  own config: its pairing plugin runs
  `dropbearkey` once and the collector's init script with fixed words,
  writes the key and `aps.json` in `/etc/vantage` and its own lines of
  `/etc/dropbear/authorized_keys`, each limited to the report command;
  its collector runs `dbclient` with the pinned host key, through a shell
  that caps the output, and `kill` on a fetch that takes too long; its
  report runs nothing. Its ACL group for pairing (`luci-app-vantage-aps`) is for
  administrators only. Seeing the access points is a group of its own,
  `luci-app-vantage-aps-view` (read `vantage.collector report`): a call
  makes the router log in to every paired access point and shows their
  clients, so the dashboard's groups do not grant it, and a login with
  the dashboard alone sees the dashboard without the access points.
  `test_acl_policy.js` holds each of these to that list, and
  `tests/aps.test.js` runs them against hostile codes and reports.
- `luci-app-vantage-traffic` (optional, experimental) changes nothing on
  the device: its plugin, a process rpcd runs, reads the connection
  table, the accounting switch, the neighbour tables and the theme's
  Low-power option, keeps its counters in `/var/run/vantage-traffic`
  (0700, files 0600: root's alone), and answers MACs and byte counts,
  never an address. Its group (`luci-app-vantage-traffic`) is the only one
  that grants the call; `test_acl_policy.js` holds the plugin to those
  reads and writes and the dashboard to one call behind the check.
- `luci-app-vantage-updater` (optional) sits in its own package and
  admin-only permission group (`luci-app-vantage-updater`). Its three
  methods (`status`, `check`, `upgrade`) are served by an
  executable rpcd plugin (`luci.vantage.updater`): `status` is strictly
  read-only (reading `/lib/apk/db/installed` or `/usr/lib/opkg/status`
  directly and probing the job lock without waiting). `check` and `upgrade` start a
  detached worker (`/usr/libexec/vantage/updater-worker`) under an
  exclusive lock in `/var/run/vantage-updater` (`0700`, files `0600`,
  root-only). The worker only invokes `/usr/bin/apk` or `/bin/opkg`
  (never `--allow-untrusted` or `--force-*`) for already-installed
  packages matching `^luci-(theme|app|i18n)-vantage(-[a-z0-9]+)*$`, with
  zero caller input reaching any command line. Check and revalidation
  both cover at most 42 installed Vantage packages (six packages and
  six translations each). Above the limit the worker refuses the set
  before running a package manager. It never checks a truncated list.
  An upgrade requires a
  successful check within the last 30 minutes. Only `upgrade` takes an
  argument, a confirmation ID generated on the device for that check.
  Under the job lock the plugin matches the ID and the installed versions,
  then consumes the ID. The worker rechecks the installed versions and
  the cached package list before upgrading. It succeeds only if the
  package manager exits successfully and every target reaches at least
  its checked version. If any target advances, even on a partial failure,
  the worker unlinks regular files named `luci-indexcache*` in `/tmp`
  itself, and enters no directory there. `test_acl_policy.js`
  pins its ACL, menu, view, module, plugin, worker and `postrm`.
  - **Time and output.** Each command runs in a session of its own
    (`setsid`) with a limit, for one that hangs: 5 minutes for a
    check's, 15 for an upgrade's, since one stopped halfway does harm.
    Past it the whole session is ended, downloads and
    scripts included. On a normal exit nothing is ended, so a service a
    package script started lives on. Of its output the log keeps the
    first 512 KiB, and the rest is read and dropped, so that it neither
    fills the RAM nor stops the package manager. A query whose answer
    is longer counts as failed, never as a shorter list. The page shows
    the log's last 64 KiB. The job lock is not passed on to what the
    worker starts.
  - **Complete or nothing.** The package database is read up to 4 MiB.
    One that is longer or cannot be read gives no confirmation and no
    upgrade (`inventory`), in `status` and
    the worker alike. An upgrade does not start when its state cannot be
    saved. One that ended without a saved result, or whose result cannot
    be read back, is `unconfirmed`: the page asks to look at the
    installed versions and check again, and never offers it once more.
- Built-package verification (`security-tests/verify_built_apk.js`, run by
  `dev/build/sdk-build.sh` before anything reaches `dist/`) and a
  reproducible release manifest (`dist/<release>/BUILDINFO`: commit, SDK
  image digest, SDK tarball hash, entrypoint hash, feed commits). The
  packages are built and verified without a signing key. The key reaches
  one place: an SDK container without network (`sdk-build.sh --sign`),
  in a CI job on a machine of its own, on its standard input. It indexes
  exactly the verified files and checks the signed index against the
  committed public key before handing it out.

### What each package runs and writes

One list for all of them. `test_acl_policy.js` pins each entry, and a
change to one changes this table with it. "Runs" is programs a package
starts on the router; the package manager also runs the install and
removal scripts (`uci-defaults`, `postinst`, `postrm`). Files in
`/var/run` are in RAM, root's alone (`0700`, files `0600`).

| Package | Groups, and what they may change | Runs | Writes | Removal |
|---|---|---|---|---|
| `luci-theme-vantage` | `luci-theme-vantage`: `uci` `set`, `commit` and `revert` on `vantage_theme` | nothing. On Status → Firewall its script asks LuCI for `/usr/sbin/nft --terse --json list ruleset`, the read LuCI's own page makes, by LuCI's grant for that page (`luci-mod-status`); refused or empty, the page stays LuCI's | `/etc/config/vantage_theme`; at install its entry in LuCI's theme list, and the choice of theme on a fresh install | takes its entries in `/etc/config/luci` back; a changed `/etc/config/vantage_theme` stays |
| `luci-app-vantage` | `luci-app-vantage` and `luci-app-vantage-rdns`: nothing; `luci-app-vantage-names`: the plugin's `set_alias`, `set_port` and `set_quiet` | `/usr/sbin/ethtool -S <DSA port>` or `/sbin/swconfig dev <switch> port <number> get mib`, through `/bin/sh` | `/etc/config/vantage` (names of stations and ports, stations not warned about); an empty lock in `/var/run/vantage-ports` | a changed `/etc/config/vantage` stays, the lock until a reboot |
| `luci-app-vantage-aps` | `luci-app-vantage-aps`: the pairing plugin's calls; `luci-app-vantage-aps-view`: nothing | `/usr/bin/dropbearkey` (the router's key), `/etc/init.d/vantage-collector` with `enable`, `start`, `stop` or `disable`, `/usr/bin/dbclient` through `/bin/sh`, `/bin/kill` on its own fetches | `/etc/vantage` (`id_ed25519`, `aps.json`); its own lines of `/etc/dropbear/authorized_keys`; the service's boot links; `/var/run/vantage-collector` (a fetch's output, `known_hosts`); on an access point an empty lock in `/var/run/vantage-report` | stops the service and deletes both directories in `/var/run`; `/etc/vantage` and the lines in `authorized_keys` stay until they are revoked |
| `luci-app-vantage-traffic` | `luci-app-vantage-traffic`: nothing | nothing | its counters in `/var/run/vantage-traffic` | deletes them |
| `luci-app-vantage-tailscale` | `vantage-tile-tailnet`: nothing | nothing (a service, which sends tailscaled one read request) | nothing | stops the service |
| `luci-app-vantage-updater` | `luci-app-vantage-updater`: `check` and `upgrade` | its worker, which runs `/usr/bin/apk` or `/bin/opkg` through `/usr/bin/setsid` and `/bin/sh` (with BusyBox's `mkfifo`, `dd`, `cat`, `rm`, `kill` and `sleep`, for the limits above) | its state, log and lock in `/var/run/vantage-updater`; deletes `luci-indexcache*` files in `/tmp`; what the package manager installs | deletes its state |

## 7. Development workflow

- Recordings of the device (browser session + SSH snapshots) are made
  with a private read-only tool that is not part of the repository.
  Private data stays in `~/Work/vantage-mirror` (mode 0700), never in the
  repo.
- `dev/replay/`: offline LuCI served from the mirror (format in its
  README); `--theme-dir` loads the theme from the working tree, reload to
  see edits.
- Tests: node unit tests for data logic, headless screenshot suite over a
  fixed page list (light/dark/mobile) for visual review.
- Build: OpenWrt SDK 25.12 in podman, same reproducible pipeline as before.
- Deploy to the AP only when explicitly asked; the AP stays on its current
  theme until Vantage is approved.

## 8. Decisions needed

1. ~~Visual direction~~ — decided: Graphite.
2. ~~Mobile nav: bottom bar vs drawer~~ — decided: bottom bar (section 3,
   Mobile).
3. Anything to add or cut from theme v1 / app v1 above.
