// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"slices"
	"testing"
	"time"
)

func TestContinuousDistributionDoesNotGateOnGain(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{floor: 32, mode: "live"}, link{}, now)
	d.initial = 96
	d.round, d.inflight, d.batchOpen = newSamples(), 96, true
	for i := 0; i < 96; i++ {
		p := lowPort + i
		d.pending[p] = &attempt{job: job{p, explore}, syn: segment{at: time.Unix(now-1, 0)}, ms: 99.7 + float64(i)/160, done: true, success: true}
	}
	if err := d.finish(time.Unix(now, 0)); err != nil {
		t.Fatal(err)
	}
	spare, _ := d.candidates(now + 150)
	if len(spare) != 0 || d.split || len(d.rank.waiting) != 20 || d.rank.waiting[19] != lowPort+19 {
		t.Fatal("an unconfirmed discovery reached stock or ranking was incorrect")
	}
	x, _ := parsePreferred("61002-61003")
	d.restrict(x)
	if len(d.rank.waiting) != 18 || slices.ContainsFunc(d.rank.waiting, x.has) {
		t.Fatal("excluded ports remained queued for confirmation")
	}
	d.round = newSamples()
	// One individually usable port despite negative aggregate gain.
	for i := 0; i < 8; i++ {
		ms := 101.0
		if i == 0 {
			ms = 99.7
		}
		d.round[control].record(100)
		d.round[recheck].record(ms)
		p := d.rank.waiting[i]
		d.rank.retest = append(d.rank.retest, observation{p, ms})
		d.ports[p-lowPort].at = now + 150
		d.mark(p, now+150+cooldown)
	}
	d.rank.waiting = d.rank.waiting[8:]
	d.complete(now + 150)
	if d.checked != 8 || d.kept != 1 || d.previous[control].Mean >= d.previous[recheck].Mean {
		t.Fatal("bad confirmation sample")
	}
	for _, dt := range []int64{151, 276} {
		if _, err := d.update(now+dt, mapping{}, counters{}, ""); err != nil || d.active != (dt == 276) {
			t.Fatal("wrong cooldown or single-candidate eligibility", dt, err)
		}
	}
	if !slices.Equal(d.slots, []int{lowPort}) {
		t.Fatal("the 0.3 percent gain should be issued", d.slots)
	}
	d.round = newSamples()
	for i := 0; i < 8; i++ {
		d.round[control].record(120)
	}
	d.complete(now + 450)
	if d.ports[0].ms == 0 || !d.rank.review {
		t.Fatal("eight controls should trigger confirmation without withdrawing stock")
	}
	d.round = newSamples()
	for i := 0; i < 32; i++ {
		d.round[explore].record(120)
	}
	d.complete(now + 470)
	if d.ports[0].ms != 0 || len(d.rank.waiting) != 0 {
		t.Fatal("old measurements survived a confirmed shift")
	}
}

func TestEmptyInventoryContinuesDiscovery(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{floor: 32, mode: "live"}, link{}, now)
	d.initial, d.cold, d.active = 256, false, true
	d.next = now + interval
	if _, err := d.update(now, mapping{}, counters{Attempt: 1, Empty: 1, Cursor: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if !d.active || d.last.Empty != 1 || d.stock.Target != 64 || len(d.queue) == 0 {
		t.Fatal("shortage did not replenish")
	}
	for _, j := range d.queue {
		if j.Kind == explore {
			return
		}
	}
	t.Fatal("no exploration after empty fallback")
}
