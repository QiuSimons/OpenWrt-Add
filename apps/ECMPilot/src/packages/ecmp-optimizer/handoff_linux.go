// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"slices"
	"time"
)

type savedPort struct {
	Port int
	At   int64
	MS   float64
}

type savedTarget struct {
	Scope, Frozen             string
	Wire                      wireIdentity
	Stock                     stock
	Seen                      []float64
	Cut                       float64
	Split                     bool
	Published, Evidence, Next int64
	Ports                     []savedPort
	Hold                      map[int]int64
}

func (d *daemon) transferable() bool {
	// The socket keeping an upstream mapping alive belongs to the old process.
	return !d.cfg.anchor.IsValid() && d.cfg.mode == "live" && !d.cfg.validate && d.study == nil && d.pause == "" &&
		d.retryAfter == 0 && d.conflicts == 0 && d.carrier != ""
}

func (d *daemon) saveInventory(now int64, wire wireIdentity, f frozenMap, m mapping) (savedTarget, bool) {
	if !d.transferable() || m.busy == nil || !d.active || d.waitingStart || d.rank.review || d.batchOpen ||
		d.inflight != 0 || d.failures != 0 || m.probeOpen || d.cut <= 0 || len(d.seen) < 16 ||
		wire.Index != d.link.index || wire.Carrier != d.carrier || !f.matches(d) || d.reconcile(now, m.busy, f.Cursor) != nil {
		return savedTarget{}, false
	}
	kept := savedTarget{Scope: d.upgradeScope(), Frozen: f.digest(), Wire: wire, Stock: d.stock,
		Seen: slices.Clone(d.seen), Cut: d.cut, Split: d.split, Published: d.publishedAt,
		Evidence: d.evidenceAt, Next: d.next, Hold: map[int]int64{}}
	for i, q := range d.ports {
		p := i + lowPort
		if q.hold > now {
			kept.Hold[p] = q.hold
		}
		if d.busy[p] || d.pending[p] != nil || d.probes[p] != 0 {
			kept.Hold[p] = max(kept.Hold[p], now+cooldown)
		}
	}
	// Preserve queue order, then append only independently available spares.
	// New jobs, old in-flight results and unpublished discoveries never confer eligibility.
	add := func(p int, published bool) {
		if p < lowPort || p > lastPort || d.excluded.has(p) || kept.Hold[p] > now ||
			d.reserved[p] != published || slices.Contains(d.rank.waiting, p) {
			return
		}
		q := d.ports[p-lowPort]
		if q.at+cooldown <= now && q.good(now+16) && q.ms <= d.cut {
			kept.Ports = append(kept.Ports, savedPort{p, q.at, q.ms})
		}
	}
	for _, p := range d.slots[d.head:] {
		add(p, true)
	}
	spare, _ := d.candidates(now)
	for _, p := range spare {
		add(p, false)
	}
	return kept, len(kept.Ports) > 0
}

// The current UCI config, observer and conntrack dump come from the new process.
// Never restore counters, an in-flight dial, an allocation cursor or a lease.
func (d *daemon) restoreInventory(now int64, saved savedTarget, m mapping, count counters) (string, error) {
	if !d.transferable() || m.busy == nil || d.active || !d.waitingStart || count.Cursor != 0 || count.Attempt != 0 ||
		len(d.slots) != 0 || saved.Scope != d.upgradeScope() || saved.Wire.Index != d.link.index ||
		saved.Wire.Carrier != d.carrier || saved.Cut <= 0 || len(saved.Seen) < 16 || len(saved.Seen) > 96 ||
		saved.Stock.Floor != d.cfg.floor || saved.Stock.Target < d.cfg.floor ||
		!slices.Contains([]int{32, 64, 128}, saved.Stock.Target) ||
		saved.Published > now || saved.Evidence > now || saved.Evidence <= now-ttl ||
		saved.Next > now+2*interval {
		return "", nil
	}
	// Do not accept a baseline learned with different classification rules.
	check := daemon{cfg: d.cfg}
	check.learn(saved.Seen)
	if saved.Cut != check.cut || saved.Split != check.split {
		return "", nil
	}
	seen := map[int]bool{}
	valid := make([]int, 0, len(saved.Ports))
	for _, p := range saved.Ports {
		_, alreadySeen := seen[p.Port]
		if p.Port < lowPort || p.Port > lastPort || alreadySeen {
			return "", nil
		}
		seen[p.Port] = true
		q := quality{at: p.At, ms: p.MS}
		if !d.excluded.has(p.Port) && !m.busy[p.Port] && saved.Hold[p.Port] <= now &&
			q.good(now+16) && q.at+cooldown <= now && q.ms <= saved.Cut {
			valid = append(valid, p.Port)
		} else {
			seen[p.Port] = false
		}
	}
	if len(valid) == 0 {
		return "", nil
	}
	d.stock = saved.Stock
	d.stock.Surplus = 0
	d.split, d.cut, d.seen = saved.Split, saved.Cut, saved.Seen
	d.publishedAt, d.evidenceAt, d.next = saved.Published, saved.Evidence, saved.Next
	d.startup, d.earliest = now, now+cooldown
	d.cold, d.waitingStart, d.active = false, false, true
	d.busy, d.closing, d.established, d.last = m.busy, m.closing, m.active, count
	for p, until := range saved.Hold {
		d.mark(p, until)
	}
	for _, p := range saved.Ports {
		if seen[p.Port] {
			d.ports[p.Port-lowPort] = quality{at: p.At, ms: p.MS}
		}
	}
	batch, err := d.publish(now, d.stock.Target, valid, true)
	d.restored = d.available()
	return batch, err
}

func (e *engine) freeze(req upgradeRequest) *upgradeState {
	stamp := stampUpgrade()
	if !req.At.fresh(stamp, 20) || e.system.guard() != "" || e.inFlight != 0 || len(e.failed) > 0 {
		return nil
	}
	frozen, err := readFrozen()
	if err != nil {
		return nil
	}
	live, err := occupied(e.targets, stamp.Wall)
	if err != nil {
		return nil
	}
	state := upgradeState{Format: upgradeFormat, At: stamp, Binary: req.Binary,
		Throttle: e.system.throttle, Warnings: e.system.warnings, Targets: map[string]savedTarget{}}
	wires := map[[2]string]wireIdentity{}
	for _, d := range e.targets {
		pair := [2]string{d.cfg.wan, d.cfg.device}
		w, ok := wires[pair]
		if !ok {
			w = identifyWire(d)
			wires[pair] = w
		}
		item, ok := d.saveInventory(stamp.Wall, w, frozen[d.id], live[d])
		if ok {
			state.Targets[d.id] = item
		}
	}
	if len(state.Targets) == 0 {
		return nil
	}
	return &state
}

func (s *upgradeState) verifyFrozen() {
	data, err := readFrozen()
	for name, target := range s.Targets {
		f, ok := data[name]
		if err != nil || !ok || f.digest() != target.Frozen {
			delete(s.Targets, name)
		}
	}
}

func (e *engine) checkWires(s *upgradeState) {
	wires := map[[2]string]wireIdentity{}
	for _, d := range e.targets {
		saved, ok := s.Targets[d.id]
		if !ok {
			continue
		}
		pair := [2]string{d.cfg.wan, d.cfg.device}
		w, known := wires[pair]
		if !known {
			w = identifyWire(d)
			wires[pair] = w
		}
		if !saved.Wire.same(w) || d.link.index != w.Index || e.captures[d.cfg.device] == nil {
			delete(s.Targets, d.id)
		}
	}
	if len(e.failed) > 0 || !s.At.fresh(stampUpgrade(), handoffLifetime) {
		s.Targets = nil
	}
}

func (e *engine) shutdownRequest(key []byte, normal bool) *upgradeRequest {
	var req upgradeRequest
	if !normal || !consumeUpgrade(stateDir, requestName, key, &req) ||
		!req.At.fresh(stampUpgrade(), 15) || e.lastApplied.IsZero() || time.Since(e.lastApplied) > 8*time.Second {
		return nil
	}
	return &req
}
