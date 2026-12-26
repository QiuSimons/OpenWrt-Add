// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A batch may reserve both controls and quality retests. Its ports must not
// be published, including while the newly released mapping is cooling.
func TestProbeAndBusinessReservations(t *testing.T) {
	const now = int64(1_000_000)
	d := &daemon{stock: stock{Target: 32, Floor: 32}}
	d.initial, d.cut, d.split = 96, 134, true
	d.reserved = map[int]bool{}
	d.busy = map[int]bool{lowPort: true}
	for i := 0; i < 44; i++ {
		d.ports[i] = quality{at: now - 200, ms: 129}
	}
	if err := d.reconcile(now, map[int]bool{lowPort + 1: true}, 0); err != nil {
		t.Fatal(err)
	}
	spare, fresh := d.candidates(now)
	d.schedule(now, spare, fresh, len(spare))
	seen := map[int]bool{lowPort: true, lowPort + 1: true}
	for _, j := range d.queue {
		if !d.reserved[j.Port] || seen[j.Port] {
			t.Fatalf("probe conflict on port %d", j.Port)
		}
		seen[j.Port] = true
	}
	spare, _ = d.candidates(now)
	if _, err := d.publish(now, d.stock.Target, spare, true); err != nil {
		t.Fatal(err)
	}
	if len(d.queue) != 16 || len(d.slots) != 32 {
		t.Fatalf("unexpected jobs %d / slots %d", len(d.queue), len(d.slots))
	}
	for _, port := range d.slots {
		if !d.reserved[port] || seen[port] {
			t.Fatalf("business conflict on port %d", port)
		}
		seen[port] = true
	}
}

// One unreplaceable key must not withdraw the other 31 reservations.
func TestExpiringKeyWithoutReplacement(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.active, d.cold = true, false
	for i := 0; i < 32; i++ {
		d.ports[i] = quality{at: now - 200, ms: 120}
		d.slots = append(d.slots, lowPort+i)
		d.reserved[lowPort+i] = true
	}
	d.ports[1].at = now - ttl + 15
	d.ports[32] = quality{at: now - 100, ms: 119, hold: now + 25}
	d.earliest = now + 135
	state := mapping{busy: map[int]bool{}}
	batch, err := d.update(now, state, counters{}, "")
	if err != nil || !strings.Contains(batch, "delete element ip ecmp_optimizer ports_a { 1 }") ||
		strings.Contains(batch, "flush map") || d.available() != 31 || d.slots[1] != 0 {
		t.Fatal(err, batch, d.slots)
	}
	if d.ready(now+10, lowPort+1) || len(d.reserved) != 31 || d.status(now)["map_size"] != 31 {
		t.Fatal("wrong reservations after expiry")
	}
	batch, err = d.update(now+4, state, counters{Cursor: 1, Attempt: 1}, "")
	if err != nil || strings.Contains(batch, "ports_a") || d.available() != 30 {
		t.Fatal(err, batch, d.slots)
	}
	batch, err = d.update(now+25, state, counters{Cursor: 1, Attempt: 1}, "")
	if err != nil || !strings.Contains(batch, "add element ip ecmp_optimizer ports_a { 1 : 61032 }") ||
		d.available() != 31 || d.slots[2] != lowPort+2 {
		t.Fatal(err, batch, d.slots)
	}
	// A SYN may have reached the hole just before the refill committed.
	_, err = d.update(now+29, state, counters{Cursor: 3, Attempt: 3, Empty: 1}, "")
	v := d.status(now + 29)
	if err != nil || v["issued"] != 2 || v["fallback_empty"] != 1 || v["available"] != 29 ||
		d.ready(now+30, lowPort+32) || d.stock.Target != 64 {
		t.Fatal("lost fallback or premature reuse", err, v)
	}
}

// A retest or a discretionary early refresh must not consume the last
// replacement while another key is about to expire.
func TestRetestLeavesReplacement(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.active, d.cold = true, false
	for i := 0; i < 33; i++ {
		d.ports[i] = quality{at: now - 200, ms: 120}
		if i < 32 {
			d.slots = append(d.slots, lowPort+i)
			d.reserved[lowPort+i] = true
		}
	}
	d.ports[0].at = now - ttl + 240
	d.ports[31].at = now - ttl + 12
	batch, err := d.update(now, mapping{busy: map[int]bool{}}, counters{}, "")
	if err != nil || d.available() != 32 || d.slots[0] != lowPort || d.slots[31] != lowPort+32 ||
		!strings.Contains(batch, "31 : 61032") {
		t.Fatal(err, batch, d.slots)
	}
}

// At issue 511 a twelve-connection burst must be able to use reserves.
// An in-flight SYN may still have hit the last old key before commit.
func TestRotateBeforeBurst(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 128, mode: "live"}, link{}, now)
	d.active, d.cold = true, false
	d.earliest = now + 135
	d.slots = make([]int, maxSlots)
	for i := range d.slots {
		d.slots[i] = lowPort + i
		d.reserved[lowPort+i] = true
	}
	for i := maxSlots - 1; i < maxSlots+75; i++ {
		d.ports[i] = quality{at: now - 200, ms: 120}
	}
	batch, err := d.update(now, mapping{}, counters{Cursor: 511, Attempt: 511}, "")
	if err != nil || !strings.Contains(batch, "flush map ip ecmp_optimizer ports_a") ||
		d.available() != 75 || d.head != 0 || d.cursor != 0 || slices.Contains(d.slots, lowPort+511) {
		t.Fatal("wrong rotation", err, d.head, d.cursor, d.slots)
	}
	if d.ready(now+10, lowPort+511) || !d.ready(now+cooldown, lowPort+511) {
		t.Fatal("old tail not fenced for exactly one cooldown")
	}
	busy := map[int]bool{lowPort + 511: true}
	for _, p := range d.slots[:12] {
		if busy[p] {
			t.Fatal("duplicate allocation", p)
		}
		busy[p] = true
	}
	_, err = d.update(now+4, mapping{busy: busy}, counters{Cursor: 12, Attempt: 524}, "")
	if err != nil || d.conflicts != 0 || d.available() != 63 || d.status(now + 4)["issued"] != 524 {
		t.Fatal("lost a concurrent allocation", err, d.conflicts, d.available())
	}
}

// Revalidation can temporarily lower the ready inventory on an idle target.
// Only demand or a genuine failed kernel lookup should increase its size.
func TestFallbackAndRecovery(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.active = true
	d.split = true
	d.evidenceAt = now
	d.earliest = now + 135
	state := mapping{busy: map[int]bool{}}
	for _, t0 := range []int64{now, now + 126} {
		if _, e := d.update(t0, state, counters{Inactive: 26}, ""); e != nil {
			t.Fatal(e)
		}
	}
	if d.stock.Target != 32 {
		t.Fatalf("no business, stock %d", d.stock.Target)
	}
	kernel := counters{Attempt: 32, Empty: 17, Inactive: 26, Cursor: 32}
	if _, err := d.update(now+127, state, kernel, ""); err != nil {
		t.Fatal(err)
	}
	if d.stock.Target != 64 {
		t.Fatalf("shortage did not increase inventory: %d", d.stock.Target)
	}
	kernel.Cursor = 0
	kernel.Inactive += 4
	kernel.NonInitial++
	if _, err := d.update(now+128, state, kernel, ""); err != nil {
		t.Fatal(err)
	}
	out := d.status(now + 128)
	if out["issued"] != 15 || out["fallback_empty"] != 17 || out["fallback_inactive"] != 30 ||
		out["ordinary"] != 47 || out["non_initial"] != 1 || d.stock.Target != 64 {
		t.Fatal("fallback counters changed across cursor reset")
	}
}

func TestResourcePauseKeepsColdBatch(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{name: "a", floor: 32, mode: "live"}, link{}, now)
	d.initial = 53
	d.round = newSamples()
	d.batchOpen = true
	for p := lowPort; p < lowPort+43; p++ {
		d.queue = append(d.queue, job{p, explore})
		d.reserved[p] = true
	}
	for i, guard := range []string{"cpu", ""} {
		if _, err := d.update(now+int64(3*i), mapping{busy: map[int]bool{}}, counters{}, guard); err != nil {
			t.Fatal(err)
		}
		if len(d.queue) != 43 || !d.batchOpen || len(d.reserved) != 43 || d.active || d.pause != guard {
			t.Fatal("interrupted first batch")
		}
	}
}

func TestProbeBindFailureIsLocal(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{floor: 32}, link{}, now)
	d.round = newSamples()
	d.inflight = 1
	d.reserved[lowPort] = true
	d.pending[lowPort] = &attempt{job: job{lowPort, recheck}, start: time.Unix(now, 0), done: true, err: syscall.EADDRINUSE}
	d.ports[0] = quality{ms: 110, at: now - 150}
	if err := d.finish(time.Unix(now+1, 0)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*sample{d.totals[recheck], d.round[recheck]} {
		if s.BindError != 1 || s.Lost+s.Failed+s.Timeout != 0 || len(s.RTT) > 0 {
			t.Fatal("local error polluted link measurements")
		}
	}
	if d.ports[0].ms != 110 || d.ports[0].hold < now+cooldown || d.ready(now+10, lowPort) || d.inflight != 0 {
		t.Fatal("failed bind changed grade or skipped cooldown")
	}
}

func TestProbeDialDeadlineAndRefusal(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	d := newDaemon(config{floor: 32}, link{}, now.Unix())
	d.round = newSamples()
	for i, cause := range []error{context.DeadlineExceeded, syscall.ECONNREFUSED} {
		p := lowPort + i
		d.inflight++
		d.pending[p] = &attempt{
			job: job{p, explore}, start: now, done: true, syn: segment{at: now},
			err: &net.OpError{Op: "dial", Net: "tcp4", Err: cause},
		}
	}
	if err := d.finish(now.Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*sample{d.totals[explore], d.round[explore]} {
		if s.Timeout != 1 || s.Failed != 1 || s.Connected != 0 || len(s.RTT) != 0 {
			t.Fatalf("unexpected probe results: %+v", s)
		}
	}
}

func TestFastOpenSYNACK(t *testing.T) {
	// IPv4 and TCP options, with only the first 14 TCP bytes captured.
	var ip [24]byte
	var tcp [14]byte
	tcp[12] = 11 << 4
	binary.BigEndian.PutUint16(ip[2:], 24+44+1352)
	now := time.Unix(1_000_000, 0)
	d := newDaemon(config{floor: 32}, link{}, now.Unix())
	for i, accepted := range []uint32{1352, 0} {
		syn := segment{port: lowPort + i, seq: 0xfffffff0, data: synDataLen(ip[:], tcp[:]), at: now}
		d.packet(syn)
		// The observer stores ACK - 1. Ignore a partial ACK, even across wraparound.
		d.packet(segment{port: syn.port, seq: syn.seq + 1, ack: true, at: now.Add(time.Millisecond)})
		d.packet(segment{port: syn.port, seq: syn.seq + accepted, ack: true, at: now.Add(2 * time.Millisecond)})
	}
	if err := d.finish(now.Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if s := d.totals[business]; s.Connected != 2 || s.Timeout != 0 || !slices.Equal(s.RTT, []float64{2, 2}) {
		t.Fatalf("misclassified Fast Open responses: %+v", s)
	}
}

func TestBusinessResetNeedsMatchingPendingSYN(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	d := newDaemon(config{floor: 32}, link{}, now.Unix())
	d.packet(segment{port: 5005, seq: 55, at: now})
	d.packet(segment{port: 5005, seq: 54, ack: true, reset: true, at: now.Add(time.Millisecond)})
	d.packet(segment{port: 5005, seq: 55, ack: true, at: now.Add(2 * time.Millisecond)})
	d.packet(segment{port: 5005, seq: 55, ack: true, reset: true, at: now.Add(3 * time.Millisecond)})
	d.packet(segment{port: 5006, seq: 77, at: now})
	d.packet(segment{port: 5006, seq: 77, ack: true, reset: true, at: now.Add(time.Millisecond)})
	tfo := segment{port: 5007, seq: 0xfffffff0, data: 1352, at: now}
	d.packet(tfo)
	d.packet(segment{port: tfo.port, seq: tfo.seq + uint32(tfo.data), ack: true, reset: true, at: now.Add(time.Millisecond)})
	if err := d.finish(now.Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	s := d.totals[ordinary]
	if s.Attempted != 3 || s.Connected != 1 || s.Failed != 2 || s.Timeout != 0 || !slices.Equal(s.RTT, []float64{2}) {
		t.Fatalf("misclassified matching reset: %+v", s)
	}
}

func TestOrdinaryExclusions(t *testing.T) {
	d := newDaemon(config{exclude: "1434,6880-6999"}, link{}, 0)
	want := []portRange{{1024, 1433}, {1435, 6879}, {7000, 60999}}
	if !slices.Equal(d.ordinary, want) || d.ordinaryCount != lowPort-1024-121 {
		t.Fatal(d.ordinary, d.ordinaryCount)
	}
	for _, bad := range []string{"1024-60999", "61000", "7000-6000", "3000-4000,3999"} {
		if _, err := ordinaryRanges(bad); err == nil {
			t.Fatal("invalid exclusion accepted", bad)
		}
	}
}

func TestPreferredExclusions(t *testing.T) {
	empty, err := parsePreferred("")
	if err != nil || empty != nil || empty.has(lowPort) {
		t.Fatal("default port pool changed")
	}
	for _, bad := range []string{"60999", "65535-65536", "62001-62000", "61001,"} {
		if _, err := parsePreferred(bad); err == nil {
			t.Fatal("invalid exclusion accepted", bad)
		}
	}
	const now = int64(1_000_000)
	d := newDaemon(config{floor: 32}, link{}, now)
	d.cut = 100
	for i := 0; i < 5; i++ {
		d.ports[i] = quality{at: now - 200, ms: 90}
	}
	d.queue = []job{{lowPort + 1, recheck}, {lastPort, explore}, {9000, control}}
	d.slots = []int{lowPort, lowPort + 2}
	for _, port := range []int{lowPort, lowPort + 1, lowPort + 2, lastPort, 9000} {
		d.reserved[port] = true
	}
	x, err := parsePreferred("61000-61002,61001,65535")
	if err != nil || x.count != 4 {
		t.Fatal("invalid excluded port count", err)
	}
	d.restrict(x)
	if !slices.Equal(d.queue, []job{{9000, control}}) || d.reserved[lowPort+1] || d.reserved[lastPort] {
		t.Fatal("queued jobs not revoked", d.queue)
	}
	spare, fresh := d.candidates(now)
	if len(spare) != 2 || slices.ContainsFunc(fresh, x.has) {
		t.Fatal("excluded ports eligible for retest or discovery")
	}
	if _, err := d.publish(now, 32, spare, true); err != nil || len(d.slots) != 2 || slices.ContainsFunc(d.slots, x.has) {
		t.Fatal("unissued slots not replaced", d.slots, err)
	}
	d.restrict(nil)
	if d.ready(now, lowPort) || d.ports[0].ms != 0 {
		t.Fatal("removing exclusion bypassed cooldown or resurrected quality")
	}
	d.active, d.split = true, true
	d.evidenceAt = now
	all, _ := parsePreferred("61000-65535")
	d.restrict(all)
	if _, err := d.update(now, mapping{}, counters{}, ""); err != nil || d.active || len(d.slots) != 0 || d.pause != "insufficient_ports" {
		t.Fatal("full exclusion kept a lease or stock", err)
	}
	d.restrict(nil)
	if _, err := d.update(now+4, mapping{}, counters{}, ""); err != nil || d.active || len(d.queue) != 96 {
		t.Fatal("empty pool should be warming up after exclusions are lifted", err)
	}
}

func TestSchedulerRejectsBusyOrCoolingProbe(t *testing.T) {
	const now = int64(1_000_000)
	d := newDaemon(config{floor: 32}, link{}, now)
	d.round = newSamples()
	d.busy = map[int]bool{lowPort: true}
	d.ports[1].hold = now + 30
	d.probes[lowPort+2] = now - 3
	s := scheduler{parallel: 4}
	for i := 0; i < 3; i++ {
		p := lowPort + i
		d.reserved[p] = true
		d.queue = []job{{p, recheck}}
		s.launch([]*daemon{d}, time.Unix(now, 0))
		if s.inFlight != 0 || d.reserved[p] || d.totals[recheck].Attempted > 0 {
			t.Fatal("reused protected port", p)
		}
	}
}

func TestResourceLimits(t *testing.T) {
	for _, pair := range []struct {
		warn, stop func(*health)
	}{
		{func(h *health) { h.ServiceCPU = 5 }, func(h *health) { h.ServiceCPU = 10 }},
		{func(h *health) { h.ServiceRSSKiB = 24 * 1024 }, func(h *health) { h.ServiceRSSKiB = 32 * 1024 }},
		{func(h *health) { h.CoreCPU = []float64{70, 80} }, func(h *health) { h.CoreCPU = []float64{80, 100} }},
		{func(h *health) { h.SoftIRQ = []float64{1, 60} }, func(h *health) { h.SoftIRQ = []float64{1, 80} }},
		{func(h *health) { h.AvailableKiB = 255 * 1024 }, func(h *health) { h.AvailableKiB = 127 * 1024 }},
		{func(h *health) { h.Conntrack = 600 }, func(h *health) { h.Conntrack = 800 }},
	} {
		h := health{AvailableKiB: 512 * 1024, Limit: 1000, at: time.Unix(1000, 0)}
		pair.warn(&h)
		for i := 1; i <= 3; i++ {
			h.trackPressure()
			if h.guard() != "" || h.Reduced != (i == 3) {
				t.Fatal("wrong warning response", i, h)
			}
		}
		var gate scheduler
		gate.limit(h.rate(), h.guard())
		if gate.parallel != 2 || gate.spacing() != 505*time.Millisecond {
			t.Fatal("overload did not throttle")
		}
		pair.stop(&h)
		h.trackPressure()
		if h.guard() == "" {
			t.Fatal("hard trigger missed", h)
		}
		gate.limit(h.rate(), h.guard())
		if gate.parallel != 0 {
			t.Fatal("hard limit did not suspend")
		}
		h.AvailableKiB, h.ServiceRSSKiB, h.Conntrack, h.ServiceCPU = 512*1024, 0, 0, 0
		h.CoreCPU, h.SoftIRQ = nil, nil
		for _, dt := range []int64{0, 299, 300, 599, 600} {
			h.at = time.Unix(1020+dt, 0)
			h.trackPressure()
			if (h.guard() != "") != (dt < 300) || h.Reduced != (dt < 600) {
				t.Fatal("wrong recovery", dt, h)
			}
		}
	}
}
