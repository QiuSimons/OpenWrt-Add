// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"context"
	"testing"
)

// An enabled anchor survives management edits. A target moved onto it
// would make the core reject the whole configuration.
func TestValidateKeepsAnchorDistinct(t *testing.T) {
	s := &snapshot{
		WANs:     []wan{{WAN: "wan", Device: "pppoe-wan"}},
		Sections: map[string]section{"a": {"anchor": "11.0.0.9:40082"}},
	}
	draft := func(port int, enabled bool) config {
		return config{Main: settings{Stock: 32, Interval: 30}, Targets: []target{
			{Name: "a", WAN: "wan", Device: "pppoe-wan", Address: "11.0.0.1", Port: 443, Enabled: true, AnchorEnabled: true, Anchor: "11.0.0.9:40082"},
			{Name: "b", WAN: "wan", Device: "pppoe-wan", Address: "11.0.0.9", Port: port, Enabled: enabled},
		}}
	}
	c := draft(40082, true)
	if p := validate(context.Background(), s, &c, false); p == nil || p.Field != "targets.1.address" {
		t.Fatal("accepted a target on an anchor endpoint", p)
	}
	for _, c := range []config{draft(40082, false), draft(443, true)} {
		if p := validate(context.Background(), s, &c, false); p != nil {
			t.Fatal(p)
		}
	}
}

// The core refuses an invalid anchor on an enabled target. Automatic DNS
// updates must not move a target onto an anchor either.
func TestAnchorRulesMatchCore(t *testing.T) {
	s := &snapshot{
		WANs:     []wan{{WAN: "wan", Device: "pppoe-wan"}},
		Sections: map[string]section{"a": {"anchor": "127.0.0.1:40082"}},
	}
	for _, enabled := range []bool{true, false} {
		c := config{Main: settings{Stock: 32, Interval: 30}, Targets: []target{
			{Name: "a", WAN: "wan", Device: "pppoe-wan", Address: "11.0.0.1", Port: 443, Enabled: enabled, AnchorEnabled: true, Anchor: "127.0.0.1:40082"},
		}}
		if p := validate(context.Background(), s, &c, false); (p != nil) != enabled || p != nil && p.Field != "targets.0.anchor" {
			t.Fatal("anchor validation differs from the core", enabled, p)
		}
	}
	s.Sections = map[string]section{"a": {"anchor": "11.0.0.9:40082"}, "b": {"dns": "auto"}, "c": {"dns": "auto"}}
	s.Config.Targets = []target{
		{Name: "a", Device: "pppoe-wan", Address: "11.0.0.1", Port: 443, Enabled: true, AnchorEnabled: true, Anchor: "11.0.0.9:40082"},
		{Name: "b", Device: "pppoe-wan", Address: "11.0.0.2", Port: 40082, Enabled: true, Domain: "b.example.com", DNS: "auto"},
		{Name: "c", Device: "pppoe-wan", Address: "11.0.0.3", Port: 40082, Enabled: true, Domain: "c.example.com", DNS: "auto"},
	}
	rows, _ := evaluateDNS(s, map[string]dnsResult{}, map[string]dnsResult{
		"b.example.com": {Addresses: []string{"11.0.0.9"}},
		"c.example.com": {Addresses: []string{"11.0.0.8"}},
	}, 1800)
	if rows["b"].Issue != "conflict" || rows["c"].Issue != "awaiting" {
		t.Fatal("DNS update onto an anchor", rows)
	}
}

func TestPerformanceSetting(t *testing.T) {
	main := section{".type": "service"}
	before, err := decodeConfig(map[string]section{"main": main}, sites{})
	if err != nil || before.Main.HighPerformance {
		t.Fatal("existing settings must default to ordinary limits", err)
	}
	main["high_performance"] = "1"
	after, err := decodeConfig(map[string]section{"main": main}, sites{})
	if err != nil || !ConfiguredHighPerformance(map[string]any{"config": after}) {
		t.Fatal("performance setting not loaded", err)
	}
	changes := diff(before, after)
	if len(changes) != 1 || changes[0] != (change{"main", "high_performance", false, true}) {
		t.Fatal(changes)
	}
}
