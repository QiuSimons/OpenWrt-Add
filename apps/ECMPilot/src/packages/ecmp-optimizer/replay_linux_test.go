// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"testing"
	"time"
)

// A synthetic two-band discovery, burst, recovery and expiration in a single
// daemon. No network, real endpoints or inferred outcomes for unchosen ports.
func TestInventoryReplay(t *testing.T) {
	const start int64 = 1_000_000
	d := newDaemon(config{name: "fixture", floor: 32, mode: "live"}, link{}, start)
	var c counters
	update := func(at int64) {
		t.Helper()
		if _, err := d.update(at, mapping{}, c, ""); err != nil {
			t.Fatal(err)
		}
		c.Cursor = d.cursor
		seen := map[int]bool{}
		for _, port := range d.slots[d.head:] {
			if port == 0 {
				continue
			}
			q := d.ports[port-lowPort]
			if !d.reserved[port] || seen[port] || q.hold > at || !q.good(at) {
				t.Fatal("ineligible or duplicated inventory")
			}
			seen[port] = true
		}
		for _, j := range d.queue {
			if seen[j.Port] || !d.reserved[j.Port] {
				t.Fatal("probe and allocation overlap")
			}
			seen[j.Port] = true
		}
		if len(seen) != len(d.reserved) || d.conflicts != 0 {
			t.Fatal("orphan reservation or conflict")
		}
	}

	update(start)
	if len(d.queue) != 96 {
		t.Fatal("unexpected discovery budget", len(d.queue))
	}
	// Complete the batch with equal numbers of fast and slow handshakes.
	// Give all ports the same effective finish time for the cooldown boundary.
	const measured = start + 30
	for i, j := range d.queue {
		if j.Kind != explore {
			t.Fatal("unexpected initial probe kind")
		}
		d.pending[j.Port] = &attempt{job: j, syn: segment{at: time.Unix(measured, 0)},
			ms: 40 + float64(i%2)*10, done: true, success: true}
		d.mark(j.Port, measured+cooldown)
	}
	d.initial, d.inflight, d.queue = len(d.queue), len(d.queue), nil
	if err := d.finish(time.Unix(measured, 0)); err != nil {
		t.Fatal(err)
	}
	c.Inactive++
	update(measured + cooldown - 1)
	if d.active || d.available() != 0 {
		t.Fatal("issued before cooldown")
	}
	update(measured + cooldown)
	if !d.active || d.available() != 32 {
		t.Fatal("first capacity", d.available())
	}
	// A burst one larger than the map consumes its prefix and misses once.
	c.Attempt, c.Cursor, c.Empty = 33, 33, 1
	update(measured + cooldown + 4)
	if d.stock.Target != 64 || d.available() != 16 {
		t.Fatal("unexpected reserve or growth after burst", d.stock.Target, d.available())
	}
	update(measured + cooldown + 12)
	if len(d.queue) != 40 || d.available() != 16 {
		t.Fatal("replenishment wave or usable stock changed", len(d.queue), d.available())
	}
	// A queued probe is not evidence. With no further replies even spare
	// inventory must expire. Keep accounting across the map generation.
	update(measured + ttl)
	out := d.status(measured + ttl)
	if d.available() != 0 || out["issued"] != 32 || out["ordinary"] != 2 ||
		out["fallback_empty"] != 1 || out["fallback_inactive"] != 1 {
		t.Fatal("stale inventory or split accounting", d.available(), out["issued"], out["ordinary"])
	}
}
