# Provider tiles (experimental)

Another package can put a read-only tile of its own on the Vantage
dashboard. It answers one ubus call with data; the dashboard checks the
answer and draws it, as text, in its own look. Nothing of the package
runs in the browser. Since 1.2.0
([#129](https://github.com/anothaDev/luci-theme-vantage/issues/129)).

This page is for people who write such a package (a provider). The
dashboard's side is in the spec, [Provider tiles](SPEC.md#provider-tiles-experimental).

## Experimental

Everything on this page may change in any release, without notice
beyond the changelog, until the project says otherwise here and in
[`CHANGELOG.md`](../CHANGELOG.md): the object and group names, the
method, the fields and their limits, the layout ids and the number of
tiles. A dashboard of another version may draw your answer differently
or not at all. Read the changelog before you upgrade, and keep your
provider small so that it is easy to follow.

The dashboard's own tiles (their ids, sizes, order and defaults) are
not part of the contract at all.

## What a provider ships

Two files, usually in a LuCI-style package of its own:

- **A ubus object `vantage.tile.<id>`** with one method, **`status`**,
  which takes no arguments, changes nothing and answers the data below.
  `<id>` is 1 to 7 letters `a` to `z` (`dns`, `sqm`, `modem`); it is
  what the tile is known by, and it is shown on the tile. The natural
  form is an rpcd ucode plugin, `/usr/share/rpcd/ucode/vantage.tile.<id>`
  (needs `rpcd-mod-ucode`), but any ubus object of that name works.
- **An rpcd ACL group `vantage-tile-<id>`**, in
  `/usr/share/rpcd/acl.d/vantage-tile-<id>.json`, that grants
  `vantage.tile.<id>` `status` to read, by name, and nothing else.

The dashboard's own permissions never grant a provider's call. It
learns which providers a login may ask from that login's own ACL (rpcd's
`session access` without an object, once a page) and asks only an
object named exactly `vantage.tile.<id>` with `status` granted by name.
A grant by pattern (`vantage.tile.*`, or `*` as the method) shows no
tile. root holds every group. Another login holds yours only where its
entry in `/etc/config/rpcd` lists it (`list read 'vantage-tile-dns'`),
and needs the dashboard's own `luci-app-vantage` group to see the
dashboard at all.

After installing, rpcd has to load the plugin and the group
(`service rpcd reload`; LuCI packages do this when they are installed),
and the dashboard reads them when it is next opened or reloaded.

## The answer

`status` returns one object. Unknown keys are left out, so do not count
on them; an item that is not of the form below is left out alone. An
answer without `v: 1` or without a title is no answer: the tile says
"Sent a report that could not be read".

```
{ v: 1, title, icon?, state?, note?, every?, page?, items: [ item ] }
item: { label, value | text | rows, unit?, rate?, max?, level?, trend?, total? }
```

| Field | What it may be | What the dashboard does with it |
|---|---|---|
| `v` | `1` | Required. |
| `title` | text, 1 to 32 characters | Required. The tile's name, looked up in LuCI's catalogues. |
| `icon` | `pulse`, `globe`, `signal`, `port`, `lock`, `cpu`, `memory`, `disk`, `router`, `wifi` or `users` | The dashboard's own drawing of that name in the head; anything else is `pulse`. |
| `state` | `ok`, `warn`, `err` or `off` | A dot in the head: green, amber, red or grey, with "Warning" or "Error" for screen readers. Never one of the dashboard's health checks, and never the mark in the page title. |
| `note` | text, up to 64 characters | One line under the head, looked up in LuCI's catalogues. |
| `every` | a whole number of seconds, 5 to 300 | How often your data changes: the dashboard asks again no sooner than that after it last asked, at the first slow poll after that. Without it, with every slow poll. |
| `page` | a LuCI page by its menu path: `admin` and 1 to 4 more steps of `A-Z a-z 0-9 _ -`, up to 32 characters each (`admin/network/dhcp`) | A link in the head, named with LuCI's own title for that page, only where this login's menu has the page. |
| `items` | a list | At most 8 are shown, of the first 32 looked at. |

| Item field | What it may be | What the dashboard does with it |
|---|---|---|
| `label` | text, 1 to 32 characters | Required; one item a label (the first, compared without case). Looked up in LuCI's catalogues. |
| `value` | a number between −10¹⁵ and 10¹⁵ | Written out by its unit, in the dashboard's own formats. |
| `text` | text, up to 48 characters | Instead of a value: shown as it came, not translated (it is a value, such as an operator's name). |
| `rows` | a list of rows, each a list of 1 to 3 texts of up to 48 characters | Instead of a value or a text, since 1.3.0 ([#188](https://github.com/anothaDev/luci-theme-vantage/issues/188)): a list across the tile, each row's first text over its others (an address, a state), shown as they came, not translated. Two lists a tile at most (one before 1.3.1, [#194](https://github.com/anothaDev/luci-theme-vantage/issues/194)): another is left out, so send the one that matters first. The first 8 rows are shown, of the first 32 looked at, and "+n more" for the rest. A row whose first text has nothing to see is left out, a second or third text with nothing to see is dropped, and a list without a row to show is left out. No `rate`; `max`, `level` and `trend` do nothing to it. |
| `total` | a whole number, from the rows sent up to 10⁶ | With `rows`: how many there are in all, where you send fewer (the first ones). "+n more" is that less the rows shown; without it (or with another number), the rows you sent of the form, and every entry past the 32nd, which is not looked at. |
| `unit` | `''` (a count), `%`, `ms`, `s` (a duration), `dBm`, `dB`, `MHz`, `B` (bytes) or `bit/s` | `''` if left out; any other unit drops the item. `bit/s` follows the speed unit picked under Appearance. |
| `rate` | `true` | The value is a counter (0 or more, unit `''` or `B`): the tile shows its rate between two answers, `/s` for a count and traffic for bytes. |
| `max` | a number above 0 | A thin meter, value of max. Not with `rate`. |
| `level` | `ok`, `warn`, `err` or `off` | The value's colour: amber for `warn`, red for `err`, grey for `off`; `warn` and `err` also as a word for screen readers. |
| `trend` | `true` | The page keeps this value (5 minutes) and draws a small line of it, from its lowest to its highest value in that time. Values only. |

Text is cut to its length with an ellipsis. Control characters, the
bidirectional controls and a list of characters that show nothing (the
zero-width space, the word joiner, the soft hyphen, the Hangul fillers,
tag characters and others) are replaced with `�`. Not every such
character is: the joiners and variation selectors that scripts and
emoji need (U+200C, U+200D, U+FE0E, U+FE0F, U+E0100 to U+E01EF) stay,
so two labels can still look alike. A title, note, label or text with
nothing to see counts as none: it needs a letter, a digit, punctuation
or a symbol other than U+2800. Numbers come out as
the dashboard writes its own: `12 345`, `85%`, `23.5 ms`, `1d 1h`,
`−97 dBm`, `4.5 dB`, `1800 MHz`, `1.50 KiB`, `2.5 Mbit/s`, a fraction
with three digits. There is no way to send markup, a style, a colour,
a script or a link of your own: whatever you put in a text is shown as
those characters.

## How the dashboard asks

- Once a page it reads the login's ACL (again at the next slow poll
  only where the read failed). With no provider granted, it makes no
  provider calls. The Network path uses the same lookup to check
  LuCI's own status group for the active connection counters.
- At most three providers a page: the ones picked under Customize
  ([#308](https://github.com/anothaDev/luci-theme-vantage/issues/308)),
  or the first three by id until someone picks. Customize lists every
  provider the login may ask, by id until it has answered. Another is
  not asked and has no tile, without a word.
- It asks with the slow part of its poll (every 5 s; every 30 s on a
  Low-power router), never sooner than `every` after it last asked, in
  a request of its own, and waits for the answer 2 s at most. An answer
  still out is not asked again beside itself; it shows when it comes.
- An answer that took over half a second makes it wait ten times as
  long before it asks again, four minutes at most: rpcd runs a ucode
  method inside its own process and answers nobody else meanwhile. A
  call that was out over 30 s (the computer slept) makes no wait.
- A first answer that says the object is not there (not found, access
  denied) means no tile on that page. An object that goes away later is
  asked once a minute; its last answer stays for that minute, then the
  tile says "Did not answer in time". Any other failure says the same,
  and makes it wait: 10 s, then twice as long after each further
  failure, four minutes at most, until an answer comes.
- A tile hidden under Customize is not asked after its first answer
  (before it, as above).

## How the tile looks

The dashboard draws the tile with its own parts: the icon and name,
then **your id in a small tag** (the look of a client's name source in
the Clients list), so that no provider passes for one of the
dashboard's tiles. Under Customize, and for screen readers, the tile is
"title (id)". The tag comes from the object's name, never from your
answer. Then the dot and the link, the note, and the items in a grid,
each a label over its value with its meter or its line; a list takes
the grid's whole width, its label over its rows, side by side where the
tile is wide and one under another where it is not.

The tile is laid out like the others, as `x<id>` (`xdns`): one column
wide at the end of the right-hand column by default, moved, resized or
hidden under Customize, and saved with the layout. A provider that is
not answering keeps its place in a saved layout. Before the first
answer the tile says "Waiting for its first report".

**Translations.** Write the title, the note and the labels in English
and ship a LuCI catalogue for them (`luci-i18n-<your package>-<lang>`,
built from a `po/` directory as LuCI apps have, its `msgid`s your
English texts); the dashboard looks them up in every catalogue LuCI
loads for the language. Where none has a string, it shows in English.
Numbers and units are the dashboard's own and need nothing.

So the title, the note and the labels are for fixed words. LuCI finds
a translation by a 32-bit hash of the text alone, without comparing the
text, so a text that changes with your data (a count, a name, an
address) is looked up anew with every answer and may, rarely, come out
as the translation of some other string. A label is also how the tile
knows an item from one answer to the next (its rate and its line): a
label that changes starts the item over. Data goes in a value, or in
`text` or `rows`, which are shown as they came. The dashboard's Hide
details for screenshots covers every text of `rows` (they name devices
and addresses) and no `text`. For example, use a fixed label such as
`Peers` and put interface and peer names in `rows`. Check the title,
labels and note with Hide details on. All three are still visible.

**Slow data sources.** Bound the time and amount of output you read,
including on failure. Check the final exit status before publishing a
command's output. Never call another rpcd-served ubus object from an
in-process `/usr/share/rpcd/ucode/` handler: rpcd runs all in-process
handlers on one event loop, so the nested ubus call deadlocks waiting on
itself until it times out. Read the underlying data directly, use an
executable `/usr/libexec/rpcd/` plugin, or for a slow source follow the
Tailscale example below and return a cached, filtered result from a
small service while a viewer is present. Count all peers for the total,
while keeping only the rows that fit the two lists of eight. A failed
read is different from zero peers.

## A complete example

`luci-app-vantage-tailscale` in this repository is a provider of the
other form, for data that a daemon has to be asked for: a small service
of its own (ucode under procd) asks tailscaled for one thing, its
status, while someone looks at the tile, publishes
`vantage.tile.tailnet` on ubus and answers from memory, with a list of
the devices online (`rows`).

`dev/replay/tiles/` holds an example provider: the DNS numbers dnsmasq
keeps, from its ubus `metrics`. `tests/tiles.test.js` runs it with ucode
(where `$UCODE` points at a host ucode binary) against made-up metrics,
holds its answers to the replay's stand-in and to the contract, and
checks that this page shows both files as they are.

`/usr/share/rpcd/acl.d/vantage-tile-dns.json`:

```json
{
	"vantage-tile-dns": {
		"description": "Vantage dashboard: the DNS tile (vantage.tile.dns status: dnsmasq's query counters, read-only)",
		"read": {
			"ubus": {
				"vantage.tile.dns": [ "status" ]
			}
		}
	}
}
```

`/usr/share/rpcd/ucode/vantage.tile.dns`:

```js
// An example provider tile for the Vantage dashboard (#129): the DNS
// numbers dnsmasq keeps, from its ubus metrics. Not shipped: it shows what
// a provider package holds, this rpcd ucode plugin and its ACL group
// (acl.d/vantage-tile-dns.json); docs/TILES.md has the contract. The
// replay answers the same object with its stand-in (dev/replay/tiles.js,
// --tiles); tests/tiles.test.js runs this file and holds the two to the
// same answers.
//
// The dashboard asks `vantage.tile.dns status` with the slow part of its
// poll, only for a login whose ACL grants that call by name, and draws the
// answer itself, as text (model.js, tile). So the answer is data: a
// title, labelled numbers with a unit, no markup and no script. It is made
// from dnsmasq's counters alone, with nothing asked of the network or the
// disk: a plugin answers inside rpcd, which answers nothing else
// meanwhile.
'use strict';

import { connect } from 'ubus';

// the dashboard asks again after this many seconds, not at every poll
const EVERY = 10;

function status() {
	let bus = connect();
	let m = bus ? bus.call('dnsmasq', 'metrics') : null;

	if (type(m) != 'object')
		return { v: 1, title: 'DNS', icon: 'globe', state: 'off', note: 'dnsmasq does not answer', page: 'admin/network/dhcp', items: [] };

	let n = (k) => (type(m[k]) == 'int' && m[k] >= 0) ? m[k] : 0;
	let cached = n('dns_local_answered'), forwarded = n('dns_queries_forwarded');
	let asked = cached + forwarded + n('dns_auth_answered') + n('dns_stale_answered');

	return {
		v: 1, title: 'DNS', icon: 'globe', state: 'ok', every: EVERY, page: 'admin/network/dhcp',
		note: 'dnsmasq, since it started',
		items: [
			// counters: the dashboard shows each as a rate between two answers
			{ label: 'Queries', value: asked, rate: true, trend: true },
			{ label: 'Forwarded', value: forwarded, rate: true },
			// a share with a meter, in tenths of a percent
			{ label: 'From cache', value: (cached + forwarded) ? int(cached * 1000 / (cached + forwarded)) / 10.0 : 0, unit: '%', max: 100 },
			{ label: 'Unanswered', value: n('dns_unanswered') }
		]
	};
}

return {
	'vantage.tile.dns': {
		status: { call: status }
	}
};
```

As a package, with LuCI's build rules, the two files go under `root/`
of a directory like this `Makefile`'s; LuCI's rules install `root/` as
it is and reload rpcd after installing:

```make
include $(TOPDIR)/rules.mk

LUCI_TITLE:=DNS tile for the Vantage dashboard
LUCI_DEPENDS:=+rpcd-mod-ucode +ucode-mod-ubus
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
```

## Trying it

**In the replay**, without a router (see
[`dev/replay/README.md`](../dev/replay/README.md)): `--tiles` answers
the example above, over invented dnsmasq numbers, and a stand-in for a
mobile backup line.

```sh
node dev/replay/server.js --mirror ../vantage-mirror --port 8106 --demo --tiles \
    --theme-dir luci-theme-vantage/htdocs/luci-static/vantage --theme vantage \
    --app-dir luci-app-vantage
```

For your own provider, give the replay its ACL file with `--app-dir
<dir>` (the file in `<dir>/root/usr/share/rpcd/acl.d/`) and a JavaScript
stand-in for the plugin with `--fixtures <dir>`: a file
`vantage.tile.<id>-plugin.js` that exports `OBJECT` and
`call(store, method, args)`, returning `{ result: [ 0, answer ] }` (the
replay cannot run ucode; the dnsmasq example's stand-in is `dnsStatus()`
in `dev/replay/tiles.js`).

**On a router**, call it as the dashboard does and see what the
dashboard reads of the answer, with a checkout of this repository:

```sh
ubus call vantage.tile.dns status > answer.json       # on the router
node -e "const m = require('./tests/luci-stub').load('vantage.model'); console.log(JSON.stringify(m.tile(JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8'))), null, 1))" answer.json
```

`null` is no answer; an item missing from `items` was left out.

Two traps on the way there (from a provider's field report, #129):

- A plugin rpcd cannot load leaves no log line: rpcd says so on its
  standard error, which nothing keeps. The object is just missing from
  `ubus list`. Run the file through ucode on the router to see a syntax
  error: `ucode /usr/share/rpcd/ucode/vantage.tile.<id>`.
- ucode's loops take `let`: `for (const k in …)` is a syntax error.

## What a provider must not do

- **Change anything in `status`.** It is called every few seconds, with
  the session of whoever has the dashboard open. The dashboard cannot
  check that it only reads; installing your package is trusting it.
- **Take time.** Answer from what is already in memory, in a few
  milliseconds: no network, no waiting on a daemon that may hang, no
  large files, no programs started. While your method runs, rpcd answers
  no other request, of LuCI or anyone; the dashboard backs off from a
  slow answer, but cannot stop other callers.
- **Answer with secrets.** Anyone your group is granted to sees the
  answer, and it travels to their browser.
- **Grant more.** The group grants your object's `status`, to read, and
  nothing else: no other method, no pattern, no write.
- **Call itself something else.** The tag shows your object's id, not
  what you write in the title; a title that imitates one of the
  dashboard's tiles only makes the tag the more visible.
- **Count on the dashboard's own tiles**, their ids or their places.

## Known limits

- Three provider tiles a page.
- A slow provider holds up rpcd for everyone while it runs, and the
  dashboard's first paint for up to 2 s.
- The dashboard cannot verify that `status` has no side effects.
- The ACL is read once a page: a provider installed or granted while
  the dashboard is open shows after a reload.
- No actions, tables, free-form charts, colours or markup: numbers,
  short texts and two lists of 8 rows, drawn by the dashboard.

## Uplink providers (experimental)

A package can also annotate the WAN lines the dashboard already shows on
the network path with its load balancer's state, without using one of the
three provider tile slots.

### What an uplink provider ships

- **A ubus object `vantage.uplink.<id>`** with one method, `status`. It
  takes no arguments and changes nothing. `<id>` is 1 to 7 lowercase
  letters `a` to `z`.
- **An rpcd ACL group `vantage-uplink-<id>`** that grants
  `vantage.uplink.<id>` `status` to read, by exact name, and nothing
  else. A grant by pattern counts for nothing.

`vantage.uplink.<id>` is separate from `vantage.tile.<id>`; a package may
ship both.

### The answer

```
{ v: 1, title, every?, uplinks: [ uplink ] }
uplink: { interface, role?, share4?, share6?, health?, note? }
```

| Field | What it may be | What the dashboard does with it |
|---|---|---|
| `v` | `1` | Required. |
| `title` | text, 1 to 32 characters | Required. Shown with the id in the drawer, tooltips and Customize: `"Linkpool (lpool)"`. |
| `every` | whole seconds, 5 to 60 | Minimum interval between reads on the slow poll. Missing or out of bounds defaults to `10`. |
| `uplinks` | list, at most 16 | Required. May be empty. |
| `interface` | netifd interface name, 1 to 15 characters (`A-Z a-z 0-9 _ . -`) | Required in every entry. Entries that do not match an uplink the dashboard currently shows are ignored. |
| `role` | `'primary'`, `'overflow'` or `'standby'` | Shown on the WAN card's extra line and in the uplink drawer. |
| `share4`, `share6` | number, `0` to `100` | Share of **new connections** in %, for IPv4 and IPv6, shown as sent. |
| `health` | `'ok'`, `'warn'` or `'err'` | Status dot on the extra line and in the drawer. Never triggers a dashboard health check. |
| `note` | fixed English phrase, up to 64 characters | Looked up in loaded LuCI catalogues and shown in the drawer only (never free text, addresses or ISP names). |

`title` and `note` follow the same text sanitization rules as provider
tiles. Invalid optional fields are omitted individually. The **whole
answer is rejected** without `v: 1`, `title` or `uplinks`, with more than
16 entries, with any entry missing a valid 1–15 character `interface`, or
with duplicate `interface` entries.

### Where it shows and how it is chosen

- **WAN card:** keeps the kernel's IPv4 route weight tag where it is and
  adds one line below the address: health dot, role and share (`"70%"`
  when `share4` and `share6` are equal, `"70% IPv4"` when they differ or
  only `share4` is present, `"70% IPv6"` when only `share6` is). Hovering
  shows provenance (`"70% of new connections, reported by Linkpool
  (lpool)"`).
- **Uplink drawer:** lists role, connection share (both address families
  when they differ), catalogue-translated `note` and `"Reported by
  Linkpool (lpool)"`, visible on phones without hovering.
- **Active provider (`option uplink` in `/etc/config/vantage_theme`):**
  one provider is active and polled at a time. With nothing saved, the
  first permitted provider by ID is used; `-` selects **None**; a saved
  ID that is unavailable falls back to the dashboard's own data without
  switching to another provider or overwriting the saved choice.
- **Expiry:** an invalid answer clears the annotation immediately, as
  does changing the selection in **Customize**. When a provider stops
  answering (timeout, error, object gone), the last valid answer expires
  after three refresh intervals (using `every` or the dashboard's slow
  poll, whichever is longer) and at least 30 seconds.
