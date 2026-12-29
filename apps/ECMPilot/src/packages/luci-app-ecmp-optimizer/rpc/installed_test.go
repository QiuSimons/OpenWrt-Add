// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"strings"
	"testing"
)

func TestPackageVersion(t *testing.T) {
	for _, c := range []struct{ name, db, want string }{
		{"apk", "P:luci-app-ecmp-optimizer\nV:2\n\nP:ecmp-optimizer\nV:1.0.0-r1\n", "1.0.0-r1"},
		{"opkg", "Package: ecmp-optimizer\nVersion: 1.0.0-r1\nStatus: install user installed\n\nPackage: other\n", "1.0.0-r1"},
		{"removed", "Package: ecmp-optimizer\nVersion: 1.0.0-r1\nStatus: deinstall ok config-files\n", ""},
		{"panel only", "Package: luci-app-ecmp-optimizer\nVersion: 1.0.0-r1\nStatus: install ok installed\n", ""},
	} {
		if got := packageVersion(strings.NewReader(c.db)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLivePortsSlotKeys(t *testing.T) {
	for _, slots := range []string{
		"9 : 61009, 10 : 61010, 16 : 61016",
		"0x00000009 : 61009, 0x0000000a : 61010, 0x00000010 : 61016",
	} {
		table := "map ports_lab {\n  elements = { " + slots + " }\n}\ncounter packets 10 bytes 600 comment \"lab:cursor\""
		rows := livePorts("lab", []byte(table))
		if len(rows) != 2 || rows[0]["port"] != 61010 || rows[1]["port"] != 61016 {
			t.Errorf("slots %s: got %v", slots, rows)
		}
	}
}

func TestPerformancePolicy(t *testing.T) {
	s := live{Version: expectedVersion}
	for _, tc := range []struct {
		high                     bool
		rate, cpu, irq, recovery string
	}{
		{false, "4", "5% / 10%", "60% / 80%", "每级 5 分钟"},
		{true, "8", "20% / 40%", "80% / 95%", "每级 30 秒"},
	} {
		s.System.HighPerformance = tc.high
		actual := s.policy(true)
		fields := map[string]string{}
		for _, group := range []string{"probe", "limits"} {
			for _, row := range actual[group].([][2]string) {
				fields[row[0]] = row[1]
			}
		}
		if fields["预热并发"] != "8" || fields["常规并发"] != tc.rate || fields["常规每秒"] != tc.rate+" 次" ||
			fields["插件单核"] != tc.cpu || fields["单核软中断"] != tc.irq || fields["恢复等待"] != tc.recovery {
			t.Fatal("dashboard policy disagrees with scheduler", fields)
		}
	}
}
