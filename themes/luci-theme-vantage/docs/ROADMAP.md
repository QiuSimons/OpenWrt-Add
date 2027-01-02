# Roadmap

Ideas and planned work, roughly in priority order. Before building a
feature, [agree on scope](../CONTRIBUTING.md#before-you-start) in an issue.
An idea here can change as we learn more about the problem.

## Next

What earlier releases shipped and left open.

### Shared WAN and LAN port rates

Since 1.5.2 the dashboard checks download and upload separately when an
untagged WAN shares a port with a LAN VLAN, and shows **Unavailable**
for a direction that flow offloading makes unreliable
([#166](https://github.com/anothaDev/luci-theme-vantage/issues/166)).
Still open: a check on a physical router with offloading on; a rate for
those directions (see "Optional WAN accounting" below).

### Other access points

Since 1.1 the optional `luci-app-vantage-aps` shows the radios, SSIDs
and clients of paired OpenWrt access points on the router's dashboard
(ideas from [#5](https://github.com/anothaDev/luci-theme-vantage/pull/5)
by @nhAsif and [#127](https://github.com/anothaDev/luci-theme-vantage/pull/127)
by @Vikk20; see the spec, "Other access points"). Still open: access
points without Dropbear; the collector under a user of its own instead
of root; finding a moved access point over IPv6.

### Per-device traffic (experimental)

Since 1.2.0 the optional `luci-app-vantage-traffic` counts the traffic
through a router of each device that shares a port, from connection
tracking, without firewall rules
([#110](https://github.com/anothaDev/luci-theme-vantage/issues/110) by
@MohdMusab; see the spec, "Per-device traffic"). It reads in a process
of its own, so rpcd and LuCI are never held up by a read. Still open:
what a read costs small routers with large connection tables (a tenth
of one core at most, by design); flows offloaded to hardware; whether
Top talkers should rank these devices; living beside nlbwmon, which
resets the same counters.

### WireGuard tile

Since 1.1, from LuCI's own `luci.wireguard getWgInstances`
([#129](https://github.com/anothaDev/luci-theme-vantage/issues/129);
see the spec, "WireGuard tile"). Still open: what the call costs a
router with many peers, or with peers configured by host name, which
LuCI's plugin looks up on every call. Since 1.5.2 the network path also
knows AmneziaWG tunnels; a tile for them belongs in a provider package of
its own until OpenWrt's feeds carry AmneziaWG
([#346](https://github.com/anothaDev/luci-theme-vantage/issues/346)).

### Search on other pages

Since 1.1 the dashboard answers the command palette (Ctrl+K) with its
clients, radios, Wi-Fi networks and interfaces (see the spec, "Entity
search"). Other pages can answer the same way; none does yet.

### Provider tiles (experimental)

Since 1.2.0 another package can put a read-only tile on the dashboard
([#129](https://github.com/anothaDev/luci-theme-vantage/issues/129);
for authors [`docs/TILES.md`](TILES.md), see also the spec, "Provider
tiles"). Tailscale is the project's first provider. The contract is
experimental and may change in any release. Measure the cost of the
session ACL read on routers with many LuCI apps and see whether it can
replace the dashboard's group probes. Customize picks which three
show ([#308](https://github.com/anothaDev/luci-theme-vantage/issues/308)).
Showing more than three
provider tiles at once or longer IDs would require widening the stored
layout format in both the theme script and template.

### Uplink providers (experimental)

Since 1.5.2 another package can add its load balancer's state to the WAN
cards and the uplink's details
([#312](https://github.com/anothaDev/luci-theme-vantage/issues/312) by
@Vikk20; for authors [`docs/TILES.md`](TILES.md#uplink-providers-experimental)).
Still open: a first provider tested on a router with more than one line.

## Possible features

These are candidates for user testing. Each can start with the current
login's data and permissions.

- **Before and after.** Hold a snapshot while the operator changes LuCI
  in another tab. Compare uplink, speed, channel, width, reporting APs
  and client moves. List missing readings separately with sample times.
- **Branch controls.** Fold individual APs and radios while keeping
  client counts, weak links and traffic visible. Let a keyboard user
  reach affected clients in two actions without changing the saved layout.
- **Reporting coverage.** Show how many paired APs reported beside local
  health. Link to each last report, age and reason for a gap. Distinguish
  local signal warnings from weak stations observed elsewhere.

## Later

- **Optional WAN accounting.** Explore `luci-app-vantage-accounting` for
  shared ports without a dedicated WAN counter. Count untagged WAN
  traffic separately from VLAN traffic and give the dashboard read-only
  access to the totals. Validate both directions on physical routers and
  measure CPU cost, throughput and latency before shipping.
- **One-click actions (v2):** restart a radio, disconnect or block a
  client, enable or disable an SSID. Each action gets its own narrow ACL
  group and a confirmation; the read-only dashboard stays the default.
- **Client names from DHCP:** a small service on the device that watches
  DHCP requests crossing the bridge and records the hostnames clients
  send. This is the only automatic name source that works on an access
  point that is not the DHCP server.
- **History and alerts:** an optional rpcd plugin that keeps a small ring
  buffer (signal, throughput, client counts) so charts also cover the time
  when no dashboard was open (today they survive a reload of the same
  tab), plus simple alerts (uplink down, client with weak signal for
  minutes).
- **Topology view:** switches and access points that are not paired, from
  LLDP and neighbour tables, beside the local path and the paired access
  points it shows today.
- **luci-app-statistics integration:** show collectd history in the
  dashboard when it is installed.
- **OpenWrt 24.10 Wi-Fi pages:** 1.0.8 ships signed 24.10 packages,
  tested on a router without Wi-Fi. Still to check: the Wi-Fi pages and the
  dashboard's radio and client tiles on a 24.10 router with a radio.
- **Firewall overview from the live ruleset:** read what fw4 actually
  loaded (`nft -j list ruleset`, through a read-only rpcd call) instead of
  predicting it from the config. It ends the "can't tell" cases and the
  1.0.7 known limit on sets that services define (`docs/SPEC.md`), and the
  page no longer has to follow fw4's matching rules. Plan: one new method on
  the `luci.vantage` rpcd plugin, read-only and without arguments, that
  returns a summary (zones, their devices, what is open), never the raw
  ruleset. First try loading fw4 in the plugin (`require("fw4")`), which
  spawns nothing; `nft -j` only if fw4's internals change too much between
  releases. The browser gets no `file exec`: the ACL adds that one method to
  the app's read section, beside the firewall config it already reads, and
  `test_acl_policy.js` checks it stays read-only and argument-free.
  Alternative since the Status → Firewall flow chart: it reads the live
  ruleset with the `nft --terse --json list ruleset` call LuCI's own page
  makes, under luci-mod-status's ACL, with no new rpcd method and no change
  to the app's ACL. The overview could do the same: an admin login has that
  grant; a user without it keeps today's config-only view. That relaxes
  `test_acl_policy.js` for this one call, and the app needs its own copy of
  the model (`vantage-theme/nftmodel.js`), since theme and app stay
  independent. Decide this before building the rpcd method.

## Upstream

- **LuCI core `L.env` on anonymous 404 pages:** LuCI's core `header.ut`
  prints the whole menu tree for visitors who are not logged in (see
  `SECURITY.md` and `docs/luci-contract.md`). A small patch to print only
  the fields `luci.js` uses would fix it for every theme.
