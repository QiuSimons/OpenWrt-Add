// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// The resolver address comes from the service configuration. A hosts
// file result is not evidence that the configured TCP resolver answered.
func lookup(ctx context.Context, resolver, domain string) ([]string, string) {
	addresses := []string{}
	endpoint, err := netip.ParseAddrPort(resolver)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() != 53 || domain == "" || domainName(domain) != domain {
		return addresses, "failed"
	}
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	var dialed atomic.Bool
	r := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", endpoint.String())
		if err == nil {
			dialed.Store(true)
		}
		return c, err
	}}
	results, err := r.LookupNetIP(ctx, "ip4", domain+".")
	if err != nil || !dialed.Load() {
		return addresses, "failed"
	}
	invalid := false
	for _, a := range results {
		a = a.Unmap()
		if !publicIPv4(a) {
			invalid = true
			continue
		}
		addresses = append(addresses, a.String())
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	switch {
	case invalid || len(addresses) == 0:
		return addresses, "invalid"
	case len(addresses) > 1:
		return addresses, "multiple"
	default:
		return addresses, ""
	}
}
