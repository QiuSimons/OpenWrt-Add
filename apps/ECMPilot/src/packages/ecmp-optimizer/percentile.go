// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"cmp"
	"math"
	"slices"
)

type observation struct {
	port int
	ms   float64
}

const lookahead = 10 * 60

// A discovery on a continuous distribution is never itself a quality label.
// Only a second measurement on the same port can make it eligible.
type ranking struct {
	seed, retest []observation
	waiting      []int
	review       bool
	scheduled    int64
	confirm      bool
}

func (r *ranking) record(a *attempt) {
	v := observation{a.Port, a.ms}
	if a.Kind == explore {
		r.seed = append(r.seed, v)
	} else if a.Kind == recheck {
		r.retest = append(r.retest, v)
	}
}

func (r *ranking) exclude(x *excludedPorts) {
	blocked := func(v observation) bool { return x.has(v.port) }
	r.seed = slices.DeleteFunc(r.seed, blocked)
	r.retest = slices.DeleteFunc(r.retest, blocked)
	r.waiting = slices.DeleteFunc(r.waiting, x.has)
}

// Unbiased samples set the local baseline. A shift invalidates stale
// measurements, never the target. Continue discovering on the new baseline.
func (d *daemon) learn(unbiased []float64) {
	if len(unbiased) >= 8 && len(d.seen) >= 16 {
		prev := slices.Clone(d.seen)
		slices.Sort(prev)
		spread := prev[3*len(prev)/4] - prev[len(prev)/4]
		shift := sample{RTT: unbiased}.stats(0).Median - sample{RTT: prev}.stats(0).Median
		if math.Abs(shift) > math.Max(1, spread) {
			if len(unbiased) < 16 {
				// Eight random controls can cluster on a slower band by
				// chance. Confirm the shift before expiring existing stock.
				d.rank.review = true
				return
			}
			d.seen = nil
			d.rank.waiting = nil
			d.rank.retest = nil
			for i := range d.ports {
				d.ports[i].ms = 0
			}
		}
	}
	d.seen = append(d.seen, unbiased...)
	d.seen = d.seen[max(0, len(d.seen)-96):]
	d.cut = 0
	if d.cfg.strategy != "percentile" {
		d.cut = boundary(d.seen)
	}
	d.split = d.cut > 0
	if !d.split {
		d.cut = sample{RTT: d.seen}.stats(0).Median
	}
}

func (d *daemon) complete(now int64) {
	if d.studying {
		d.closeBatch(now, false)
		d.finishStudy(now)
		return
	}
	r := &d.rank
	controls := d.round[control]
	d.learn(append(slices.Clone(controls.RTT), d.round[explore].RTT...))
	limit := d.cut
	if d.split {
		for _, v := range r.seed {
			if v.ms <= d.cut {
				d.ports[v.port-lowPort].ms = v.ms
				d.evidenceAt = now
			}
		}
	} else {
		// A port must also outperform or tie its contemporary controls.
		limit = min(limit, controls.stats(0).Median)
		slices.SortFunc(r.seed, func(a, b observation) int { return cmp.Compare(a.ms, b.ms) })
		for _, v := range r.seed[:(len(r.seed)+4)/5] {
			r.waiting = append(r.waiting, v.port)
		}
	}
	for _, v := range r.retest {
		d.checked++
		if v.ms <= limit {
			d.kept++
			d.ports[v.port-lowPort].ms = v.ms
			d.evidenceAt = now
		}
	}
	d.closeBatch(now, true)
	r.seed, r.retest = nil, nil
	d.previous = map[string]report{}
	for _, k := range []string{control, recheck, explore} {
		d.previous[k] = d.round[k].stats(d.cut)
	}
	d.batchOpen = false
	d.publishedAt = now
	d.earliest = now + cooldown + 10
	// An early retest uses the upcoming round, keeping the original cadence.
	d.next = max(now, r.scheduled) + interval
	r.scheduled = 0
	if r.review {
		d.earliest = now + 4
	}
	if d.initial >= 512 {
		d.cold = false
	}
}

func (d *daemon) schedule(now int64, spare, fresh []int, free int) {
	if d.batchOpen || d.inflight > 0 {
		return
	}
	if d.study != nil && !d.study.Done && now >= d.study.start {
		d.studyBatch(now, fresh)
		if d.batchOpen {
			return
		}
	}
	if now < d.earliest {
		return
	}
	if d.rank.review {
		d.rank.review = false
		if len(fresh) >= 16 {
			d.enqueue(budget{fresh: 32}, nil, fresh)
			return
		}
	}
	if d.cold && d.initial < 96 && (!d.cfg.anchor.IsValid() || d.initial == 0 || len(d.rank.waiting) == 0 && free == 0) {
		d.enqueue(budget{fresh: 96 - d.initial}, nil, fresh)
		if len(d.queue) == 0 && d.cfg.anchor.IsValid() {
			d.limited(now)
			d.earliest = now + 15
		}
		return
	}
	goal := d.inventoryGoal()
	if free >= goal {
		d.cold = false
	}
	early := !d.cold && now < d.next && free >= max(1, goal/2)
	missing, expiring := d.front(now, lookahead)
	deficit := missing + expiring - len(spare)
	confirm := early && d.rank.confirm
	if early && !confirm && (now+lookahead < d.next || deficit <= 0 || missing == 0 && expiring < 3) {
		return
	}
	b := allowance(free, goal)
	if d.cold {
		b.fresh = min(32, 512-d.initial)
	}
	// Retest pending discoveries, then the oldest unissued reserves.
	// Leave the last eligible port available for a business connection.
	retests := make([]int, 0, b.recheck)
	waiting := d.rank.waiting[:0]
	if early {
		// Keep the list intact if a full batch is still cooling.
		waiting = make([]int, 0, len(d.rank.waiting))
	}
	for _, p := range d.rank.waiting {
		if d.excluded.has(p) || now-d.ports[p-lowPort].at >= ttl-45 {
			continue
		}
		if len(retests) < b.recheck && d.ready(now, p) && d.probes[p] == 0 && d.pending[p] == nil {
			retests = append(retests, p)
		} else {
			waiting = append(waiting, p)
		}
	}
	if early && !confirm && len(retests) < b.recheck && len(retests)+len(waiting) >= b.recheck {
		return
	}
	d.rank.waiting = waiting
	d.rank.confirm = false
	if confirm {
		// Confirm new discoveries once after cooldown, without consuming
		// another regular round or scheduling more discovery.
		if len(retests) > 0 {
			d.rank.scheduled = d.next - interval
			d.enqueue(budget{control: 8, recheck: len(retests)}, retests, nil)
		}
		return
	}
	if early {
		d.rank.scheduled = d.next
		b.fresh = 0
		// A thin candidate queue must not block the entire early round.
		// Cover up to one batch at the percentile method's 1-in-5 yield.
		need := min(b.recheck, deficit) - len(retests) - len(waiting)
		if need > 0 {
			b.fresh = min(len(fresh), max(16, need*5))
			d.rank.confirm = b.fresh > 0
		}
		d.enqueue(b, retests, fresh)
		return
	}
	reserve := max(d.due(now), missing+min(8, expiring))
	for i := len(spare) - 1; i >= reserve && len(retests) < b.recheck && free > goal/2; i-- {
		retests = append(retests, spare[i])
		free--
	}
	if !d.cold {
		// Reserve time for an independent retest before the old ports
		// reach their refresh age. Discovery never exceeds the round cap.
		future := len(waiting)
		for i, q := range d.ports {
			if q.good(now+2*interval) && (!d.busy[i+lowPort] || d.closing[i+lowPort]) {
				future++
			}
		}
		perPort := 5
		if d.split {
			perPort = 2
		}
		need := max(goal-future, b.recheck-len(waiting)-len(spare))
		if need > 0 {
			b.fresh = max(b.fresh, min(96, max(16, need*perPort)))
		}
		if len(waiting) >= 2*b.recheck {
			b.fresh = 0
		}
	}
	d.enqueue(b, retests, fresh)
}
