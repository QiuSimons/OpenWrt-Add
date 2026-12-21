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
