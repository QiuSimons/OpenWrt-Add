// SPDX-License-Identifier: GPL-3.0-only

// Package anchorcfg keeps the daemon, DNS monitor and LuCI validation in sync.
package anchorcfg

import (
	"net/netip"
	"regexp"
)

const (
	DefaultGlobal = 256
	DefaultWAN    = 128
)

type Limits struct{ Global, WAN int }

func (l Limits) InvalidField() string {
	if l.Global < 8 || l.Global > 1024 {
		return "anchor_limit"
	}
	if l.WAN < 8 || l.WAN > 512 {
		return "anchor_wan_limit"
	}
	return ""
}

var (
	fake  = netip.MustParsePrefix("198.18.0.0/15")
	keyID = regexp.MustCompile("^[a-zA-Z0-9_]{1,32}$")
)

func Endpoint(raw string) (netip.AddrPort, bool) {
	a, err := netip.ParseAddrPort(raw)
	ip := a.Addr()
	return a, err == nil && ip.Is4() && ip.IsGlobalUnicast() && !fake.Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 240 && a.Port() != 0
}

type Route struct {
	Anchor, Check netip.AddrPort
	Mode, Key     string
}

// Inactive values may be saved without creating an anchor or resolving a key.
func Parse(active bool, raw, mode, key, check string) (Route, string) {
	if mode == "" {
		mode = "idle"
	}
	r := Route{Mode: mode, Key: key}
	var ok bool
	if active || raw != "" {
		if r.Anchor, ok = Endpoint(raw); !ok {
			return Route{}, "anchor"
		}
	}
	if mode != "idle" && mode != "echo" {
		return Route{}, "anchor_mode"
	}
	if key != "" && (!keyID.MatchString(key) || active && mode != "echo") {
		return Route{}, "anchor_key"
	}
	if check != "" {
		if r.Check, ok = Endpoint(check); !ok || active && (r.Check == r.Anchor || mode != "echo") {
			return Route{}, "anchor_check"
		}
	}
	if !active {
		return Route{}, ""
	}
	return r, ""
}

// An endpoint must not be attributed to both a business flow and an anchor.
// A shared TCP socket has one protocol and credential for its entire lifetime.
type Binding struct {
	Device string
	Target netip.AddrPort
	Route
}

func Conflict(items []Binding) (int, string) {
	for i, a := range items {
		if !a.Anchor.IsValid() {
			continue
		}
		for j, b := range items {
			if a.Anchor == b.Target || a.Check.IsValid() && a.Check == b.Target {
				return j, "address"
			}
			if a.Check.IsValid() && a.Check == b.Anchor {
				return i, "anchor_check"
			}
			if a.Device == b.Device && a.Anchor == b.Anchor && (a.Mode != b.Mode || a.Key != b.Key) {
				return i, "anchor_mode"
			}
		}
	}
	return -1, ""
}

var reservedIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func PublicIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range reservedIPv4 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
