# Vantage 1.5 features and screenshots

[Try the live demo](https://anothadev.github.io/luci-theme-vantage/demo/) · [Watch the 27-second tour](https://anothadev.github.io/luci-theme-vantage/#video-h) · [Install](../INSTALL.md#quick-install) · [Back to Vantage](../../README.md)

These views come from the [offline replay](../../dev/replay/README.md#demo-mode---demo).
Names and addresses are replaced. The walk readings, proxy status and larger
networks are simulated. Select any image to see it at full size.

[![Dashboard in dark mode with pinned pages, six health checks, the network path and five minutes of traffic](dashboard-dark.png)](dashboard-dark.png)

## Wi-Fi walk test

Open a Wi-Fi client's details on the phone you're carrying. Choose **Walk test**,
start the walk and tap each room as you enter. Keep the screen on and stay
about half a minute in each room. Gaps mean the router had no fresh reading.

<table>
  <tr>
    <td width="50%" align="center"><a href="./walk-live.png"><img src="./walk-live.png" width="82%" alt="Kitchen marked during a walk with a live reading of −72 dBm"></a></td>
    <td width="50%" align="center"><a href="./walk-test.png"><img src="./walk-test.png" width="82%" alt="Office, kitchen and bedroom readings, a change of access point and the JSON export control"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Mark a room as you walk</sub></td>
    <td align="center"><sub>Compare the median and weakest signal in each room</sub></td>
  </tr>
</table>

In the bedroom, the signal fell to −80 dBm before the phone moved to the
hallway access point. The vertical line marks the change. Readings stay
in this tab. The JSON export leaves out the client's name, MAC address
and Wi-Fi names unless you choose to include them.

## Network path

Follow the main line through the router to its radios and ports. Check
active connections against the router's limit, compare addresses, gateways,
DNS and uptime by IP family, or open the uplink for details. The HomeProxy
badge below shows the service's running state. It doesn't establish which
connections use the proxy.

[![Two internet lines, HomeProxy running on the main line, 412 active connections and separate IPv4 and IPv6 rows](dual-wan.png)](dual-wan.png)

<table>
  <tr>
    <td width="50%"><a href="./network-path.png"><img src="./network-path.png" alt="Wi-Fi 7 access point with four radios, ten networks and six wired ports"></a></td>
    <td width="50%"><a href="./compact-path.png"><img src="./compact-path.png" alt="The same network with one line per radio, wireless network and port"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Four radios, ten networks and six wired ports</sub></td>
    <td align="center"><sub>Choose the compact path in Customize</sub></td>
  </tr>
  <tr>
    <td><a href="./router.png"><img src="./router.png" alt="Wired gateway with three paired access points, including one unreachable over SSH"></a></td>
    <td><a href="./wireguard-ports.png"><img src="./wireguard-ports.png" alt="Two WireGuard tunnels, peers and four switch and uplink ports"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>A gateway with three <a href="../INSTALL.md#other-access-points-optional">paired access points</a></sub></td>
    <td align="center"><sub>WireGuard peers and port activity</sub></td>
  </tr>
</table>

## Clients

Check a device's signal, link rates and recent traffic. Give it a name and
an icon, or filter by network, access point or VLAN. On phones you can
sort cards, reverse the order and group by network when several are present.

<table>
  <tr>
    <td width="68%"><a href="./client-drawer.png"><img src="./client-drawer.png" alt="A phone's link rates, signal history and Walk test shortcut"></a></td>
    <td width="32%"><a href="./icons.png"><img src="./icons.png" alt="Naming a computer behind a paired access point and choosing an icon"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Inspect a connection and see what affects its score</sub></td>
    <td align="center"><sub>Choose a device icon</sub></td>
  </tr>
  <tr>
    <td><a href="./clients-all.png"><img src="./clients-all.png" alt="Four Wi-Fi clients and three wired hosts in a single table"></a></td>
    <td><a href="./clients-all-phone.png"><img src="./clients-all-phone.png" alt="Client cards on a phone with By network selected and the sort direction control"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>All clients, Wi-Fi only or wired only</sub></td>
    <td align="center"><sub>Group by network on a phone</sub></td>
  </tr>
</table>

## Appearance

Open **Appearance → Colors** to choose Vantage, OLED, Nord, Catppuccin,
Tokyo Night, Gruvbox, Rosé Pine or Solarized. Adjust the accent, status
colours and surface together for both modes or separately for each.
A palette saved on the router also applies to the login page.
On [a narrow phone with Polish labels](./colors-phone.png), the eight
accent presets fit in two rows of four.

Choose **Text size** in the Display tab to enlarge the dashboard. These
[client filters](./clients-filters.png) and the [memory breakdown](./memory-phone.png)
show how the layout fits a 320 px phone at 1.25×.

[![Nord dashboard with the eight palette choices and custom colours open](colors.png)](colors.png)

<table>
  <tr>
    <td width="68%"><a href="./navigation.png"><img src="./navigation.png" alt="Port Forwards selected under Firewall and pinned at the top of the sidebar"></a></td>
    <td width="32%"><a href="./appearance.png"><img src="./appearance.png" alt="Display settings for the theme, text size, logo, login background, motion and sidebar hover"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Pin pages and jump straight to tabs</sub></td>
    <td align="center"><sub>Turn on hover for the collapsed desktop sidebar in this browser</sub></td>
  </tr>
  <tr>
    <td><a href="./dashboard-light.png"><img src="./dashboard-light.png" alt="Light dashboard with the compact icon rail, network path and throughput charts"></a></td>
    <td><a href="./mobile.png"><img src="./mobile.png" alt="Dashboard with health cards and bottom navigation on a phone"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Light mode with a compact sidebar</sub></td>
    <td align="center"><sub>Dashboard on a phone</sub></td>
  </tr>
</table>

## Firewall and LuCI

<table>
  <tr>
    <td width="50%"><a href="./firewall-overview.png"><img src="./firewall-overview.png" alt="Firewall overview with an SSH exposure warning, zones and port forwards"></a></td>
    <td width="50%"><a href="./firewall-flow.png"><img src="./firewall-flow.png" alt="Packet flow through nftables chains above the input and forward rules"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>See what the firewall allows from the internet</sub></td>
    <td align="center"><sub>Follow a packet in Status → Firewall</sub></td>
  </tr>
  <tr>
    <td><a href="./palette.png"><img src="./palette.png" alt="Search results for wireless networks, clients, pages and settings"></a></td>
    <td><a href="./status-overview.png"><img src="./status-overview.png" alt="LuCI Status Overview with combined memory and storage bars"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Press <kbd>Ctrl</kbd>+<kbd>K</kbd> on the dashboard to search pages and devices</sub></td>
    <td align="center"><sub>LuCI's Status page under the theme</sub></td>
  </tr>
  <tr>
    <td><a href="./channel-analysis.png"><img src="./channel-analysis.png" alt="Channel Analysis showing simulated neighbouring networks"></a></td>
    <td><a href="./login.png"><img src="./login.png" alt="Login page with packet traces on a dark grid"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Compare nearby Wi-Fi networks</sub></td>
    <td align="center"><sub>Choose the login grid, a starfield or a plain background</sub></td>
  </tr>
</table>

## Troubleshooting

Open **Support summary** from the System tile or Device details. Review
versions, polling settings, available capabilities and counts, then copy
what you need for a bug report. The summary leaves out addresses, device
names and Wi-Fi names. Nothing is submitted automatically.
