// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"time"

	"ecmp-optimizer/internal/anchorcfg"
)

// DNSMonitor runs in a separate goroutine in the core. It never performs
// work on a packet, probe, or LuCI refresh path.
func DNSMonitor(ctx context.Context) {
	wake := time.NewTimer(30 * time.Second)
	defer wake.Stop()
	var next time.Time
	var revision string
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake.C:
		}
		raw, err := os.ReadFile(configPath)
		if err == nil && (time.Now().After(next) || digest(raw) != revision) && !pending() {
			s, err := load()
			if err == nil && s.Config.Main.Enabled && !s.Pending && active(s.Revision) {
				revision = s.Revision
				interval := s.Config.Main.Interval
				if !slices.Contains([]int{15, 30, 60}, interval) {
					interval = 30
				}
				next = time.Now().Add(time.Duration(interval) * time.Minute)
				monitor(ctx, s, time.Now().Unix(), int64(interval*60))
			}
		}
		delay := time.Until(next)
		if delay <= 0 || delay > time.Minute {
			delay = time.Minute
		}
		wake.Reset(delay)
	}
}

func monitor(ctx context.Context, s *snapshot, now, interval int64) {
	old := readDNS(s)
	answers := map[string]dnsResult{}
	for _, t := range s.Config.Targets {
		if t.Enabled && t.Domain != "" && (t.DNS == "notify" || t.DNS == "auto") {
			if _, ok := answers[t.Domain]; ok {
				continue
			}
			addresses, issue := lookup(ctx, s.Sites.Resolver, domainName(t.Domain))
			if ctx.Err() != nil {
				return
			}
			answers[t.Domain] = dnsResult{At: now, Addresses: addresses, Issue: issue}
		}
	}
	if len(answers) == 0 {
		os.Remove(dnsCache)
		return
	}
	rows, updates := evaluateDNS(s, old, answers, interval)
	if len(updates) > 0 {
		next := s.Config
		next.Targets = slices.Clone(next.Targets)
		for i, address := range updates {
			next.Targets[i].Address = address
		}
		ok := ctx.Err() == nil && validate(ctx, s, &next, false) == nil && commit(s, next) == nil
		for i := range updates {
			t := next.Targets[i]
			r := rows[t.Name]
			r.Issue = "conflict"
			if ok {
				r.Matches = true
				r.Issue = "updated"
				r.Identity = dnsIdentity(t, s.Sites.Resolver)
			}
			rows[t.Name] = r
		}
	}
	if ctx.Err() != nil {
		return
	}
	if b, err := json.Marshal(rows); err == nil {
		_ = atomicWrite(dnsCache, b)
	}
}

// Compute all proposals against the same snapshot. A conflict excludes
// every competing proposal regardless of map iteration order.
func evaluateDNS(s *snapshot, old, answers map[string]dnsResult, interval int64) (map[string]dnsResult, map[int]string) {
	rows := map[string]dnsResult{}
	updates := map[int]string{}
	occupied := map[string]bool{}
	claims := map[string]int{}
	anchors := map[netip.AddrPort]bool{}
	for _, t := range s.Config.Targets {
		occupied[t.endpoint(t.Address)] = true
		if t.Enabled && t.AnchorEnabled {
			for _, raw := range []string{t.Anchor, t.AnchorCheck} {
				if a, ok := anchorcfg.Endpoint(raw); ok {
					anchors[a] = true
				}
			}
		}
	}
	for i, t := range s.Config.Targets {
		r, ok := answers[t.Domain]
		if !ok || !t.Enabled || t.DNS == "fixed" {
			continue
		}
		r.Matches = slices.Contains(r.Addresses, t.Address)
		r.Identity = dnsIdentity(t, s.Sites.Resolver)
		if r.Issue == "" && len(r.Addresses) == 1 && !r.Matches {
			address := r.Addresses[0]
			key := t.endpoint(address)
			ip, _ := netip.ParseAddr(address)
			switch {
			case occupied[key] || anchors[netip.AddrPortFrom(ip, uint16(t.Port))]:
				r.Issue = "conflict"
			case t.DNS != "auto" || s.Sections[t.Name].value("dns") != "auto":
				r.Issue = "changed"
			default:
				claims[key]++
				r.Issue = "awaiting"
				last := old[t.Name]
				if last.Issue == "awaiting" && r.At-last.At >= interval && slices.Equal(last.Addresses, r.Addresses) {
					updates[i] = address
				}
			}
		}
		rows[t.Name] = r
	}
	for i, t := range s.Config.Targets {
		r := rows[t.Name]
		if r.Issue == "awaiting" && claims[t.endpoint(r.Addresses[0])] > 1 {
			r.Issue = "conflict"
			rows[t.Name] = r
			delete(updates, i)
		}
	}
	return rows, updates
}
