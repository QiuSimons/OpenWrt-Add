// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"testing"
	"time"
)

func TestGapRecoveryCountsConnections(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.active, d.cold, d.earliest = true, false, now+300
	d.slots = make([]int, 32)
	for i := range d.slots {
		if i == 4 || i == 6 {
			continue
		}
		d.ports[i] = quality{at: now - 200, ms: 50}
		d.slots[i] = lowPort + i
		d.reserved[lowPort+i] = true
	}
	if s := d.status(now); s["available"] != 30 || s["contiguous"] != 4 {
		t.Fatal("the first gap must end the contiguous prefix", s)
	}
	// Six flows consume eight keys. The two retries recover both gaps.
	if _, err := d.update(now, mapping{}, counters{Attempt: 6, Retry: 2, Cursor: 8}, ""); err != nil {
		t.Fatal(err)
	}
	s := d.status(now)
	if s["issued"] != 6 || s["recovered"] != 2 || s["fallback_empty"] != 0 || s["stock"] != 32 ||
		s["contiguous"] != 24 || s["available"] != 24 || d.ready(now, lowPort+7) {
		t.Fatal("retries must advance the cursor without adding demand or freeing used ports", s)
	}
	// The next 24 flows drain the map. A final flow misses all nine lookups.
	if _, err := d.update(now+4, mapping{}, counters{Attempt: 31, Retry: 3, Empty: 1, Cursor: 41}, ""); err != nil {
		t.Fatal(err)
	}
	s = d.status(now + 4)
	if s["issued"] != 30 || s["recovered"] != 2 || s["fallback_empty"] != 1 || s["stock"] != 64 || s["contiguous"] != 0 {
		t.Fatal("a failed retry must count as one fallback across cursor reset", s)
	}
}

func TestEarlyDiscoveryWithPartialRetest(t *testing.T) {
	const now = int64(1_000_000)
	const due = now + 540
	d := newDaemon(config{name: "a", floor: 32, mode: "live", strategy: "percentile"}, link{}, now)
	d.active, d.cold, d.next = true, false, due
	for i := 0; i < 31; i++ {
		d.ports[i] = quality{at: now - 200, ms: 50}
		if i < 8 {
			d.ports[i].at = now - ttl + 500
		}
		d.slots = append(d.slots, lowPort+i)
		d.reserved[lowPort+i] = true
	}
	for i := 31; i < 33; i++ {
		d.ports[i].at = now - 200
		d.rank.waiting = append(d.rank.waiting, lowPort+i)
	}
	// Only two confirmations are ready for a cluster of eight expirations.
	run := func(at int64, wantRechecks, wantFresh int) {
		t.Helper()
		if _, err := d.update(at, mapping{}, counters{}, ""); err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		end := time.Unix(at+20, 0)
		for _, j := range d.queue {
			counts[j.Kind]++
			d.pending[j.Port] = &attempt{job: j, syn: segment{at: end}, ms: 50, done: true, success: true}
			d.mark(j.Port, end.Unix()+cooldown)
		}
		if counts[control] != 8 || counts[recheck] != wantRechecks || counts[explore] != wantFresh {
			t.Fatal("unexpected early probe budget", counts)
		}
		d.inflight, d.queue = len(d.queue), nil
		if err := d.finish(end); err != nil {
			t.Fatal(err)
		}
	}
	run(now, 2, 30)
	run(now+180, 6, 0)
	if d.kept != 8 || d.next != due+interval {
		t.Fatal("lost confirmations or shifted the scheduled round", d.kept, d.next)
	}
	if _, err := d.update(now+500, mapping{}, counters{}, ""); err != nil || d.contiguous() < 8 || len(d.queue) != 0 {
		t.Fatal("gap or repeated discovery after the front expired", err, d.slots)
	}
}

func TestReplenishFrontAfterCooldown(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.active, d.cold, d.next = true, false, now+300
	d.slots = make([]int, 24)
	for i := 1; i < 27; i++ {
		d.ports[i] = quality{at: now - 100, ms: 50}
		if i <= 3 {
			d.ports[i].at = now - ttl + 190
		}
		if i < len(d.slots) {
			d.slots[i] = lowPort + i
			d.reserved[lowPort+i] = true
		}
	}
	for i := 27; i < 35; i++ {
		d.ports[i].at = now - 180
		d.rank.waiting = append(d.rank.waiting, lowPort+i)
	}
	d.ports[34].hold = now + 4
	if _, err := d.update(now, mapping{}, counters{}, ""); err != nil || len(d.queue) != 0 || len(d.rank.waiting) != 8 || d.slots[0] == 0 || len(d.slots) != 24 {
		t.Fatal("lost a candidate, skipped the hole or advanced before cooldown", err, d.slots)
	}
	if _, err := d.update(now+4, mapping{}, counters{}, ""); err != nil || len(d.queue) != 16 || d.rank.scheduled != now+300 {
		t.Fatal("expected a single normal retest batch", err, d.queue)
	}
	counts := map[string]int{}
	for _, j := range d.queue {
		counts[j.Kind]++
	}
	spare, _ := d.candidates(now + 4)
	if counts[recheck] != 8 || counts[control] != 8 || len(spare) != 2 {
		t.Fatal("unexpected exploration or lost a replacement", counts, spare)
	}
	d.complete(now + 20)
	if d.next != now+300+interval || d.rank.scheduled != 0 {
		t.Fatal("advanced batch consumed more than one scheduled round")
	}
}

func TestRetireInCursorOrderAcrossTicks(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	// The two leading entries expire one second after four later entries.
	// Five replacements cannot fill six keys. The hole must stay at the end.
	for i := 0; i < 29; i++ {
		port := lowPort + i
		q := quality{at: now - 200, ms: 45}
		if i < 2 {
			q.at = now - ttl + 16
		} else if i < 6 {
			q.at = now - ttl + 15
		}
		d.ports[i] = q
		if i < 24 {
			d.slots = append(d.slots, port)
			d.reserved[port] = true
		}
	}
	for _, at := range []int64{now, now + 4} {
		spare, _ := d.candidates(at)
		if _, err := d.publish(at, 32, spare, true); err != nil {
			t.Fatal(err)
		}
	}
	for i, port := range d.slots[:5] {
		if port < lowPort+24 || !d.reserved[port] || d.ports[i].hold < now+cooldown {
			t.Fatalf("unprotected key %d, port %d", i, port)
		}
	}
	if d.slots[5] != 0 || d.slots[6] != lowPort+6 || d.available() != 23 {
		t.Fatal("unexpected gap or movement", d.slots)
	}
}
