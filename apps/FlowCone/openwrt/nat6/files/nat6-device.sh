#!/bin/sh
# Derived from the nat6 package by sbwml.
# shellcheck disable=SC3043

# shellcheck disable=SC1091
. /lib/functions/network.sh 2>/dev/null || true

nat6_has_address() {
	[ -n "$1" ] && ip -6 addr show dev "$1" scope global 2>/dev/null | grep -q inet6
}

# Set device and interface_name together. Hotplug must only match its own event.
nat6_find_device() {
	local filter="${1:-}" wan6_iface="" alias_interface ipaddr dhcpv6_interface
	device=""
	if command -v network_find_wan6 >/dev/null 2>&1 && network_find_wan6 wan6_iface &&
	   { [ -z "$filter" ] || [ "$filter" = "$wan6_iface" ]; }; then
		if network_get_device device "$wan6_iface" 2>/dev/null && nat6_has_address "$device"; then
			interface_name="$wan6_iface"
			return 0
		fi
	fi

	local IFS='
'
	dhcpv6_interface=$(uci -q show network | grep -E "dhcpv6|ip6addr" | sed -n 's/^network\.\([^.]*\)\..*/\1/p' | sort -u)
	for interface_name in $dhcpv6_interface; do
		case "$interface_name" in lan|loopback) continue ;; esac
		[ -z "$filter" ] || [ "$interface_name" = "$filter" ] || continue
		device=""
		network_get_device device "$interface_name" 2>/dev/null || true
		[ -z "$device" ] && device=$(uci -q get "network.${interface_name}.device")
		[ -z "$device" ] && device=$(uci -q get "network.${interface_name}.ifname")
		case "$device" in
			@*)
				alias_interface="${device#@}"
				device=""
				network_get_device device "$alias_interface" 2>/dev/null || true
				[ -z "$device" ] && [ "$(uci -q get "network.${alias_interface}.proto")" = "pppoe" ] && device="pppoe-${alias_interface}"
				[ -z "$device" ] && device=$(uci -q get "network.${alias_interface}.device")
				if [ -z "$device" ]; then
					ipaddr=$(uci -q get "network.${alias_interface}.ipaddr")
					[ -n "$ipaddr" ] && device=$(ip -4 -o addr show 2>/dev/null | awk -v ip="$ipaddr" 'index($4, ip "/") == 1 { print $2; exit }')
				fi
				;;
		esac
		nat6_has_address "$device" && return 0
	done
	device=""
	return 1
}
