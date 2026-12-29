// SPDX-License-Identifier: GPL-3.0-only

package anchorcfg

import (
	"net/netip"
	"testing"
)

func TestEchoRequiresRoutableObservation(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.3", "100.64.0.2", "192.0.2.8", "198.51.100.129", "198.51.100.133", "203.0.113.4", "224.0.0.1", "198.18.0.3"} {
		if PublicIPv4(netip.MustParseAddr(ip)) {
			t.Fatalf("non-public result accepted: %s", ip)
		}
	}
	if !PublicIPv4(netip.MustParseAddr("11.0.0.8")) {
		t.Fatal("rejected global unicast")
	}
}
