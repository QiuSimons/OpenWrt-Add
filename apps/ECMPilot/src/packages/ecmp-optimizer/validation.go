// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"math/rand/v2"
	"slices"
)

// Optional finite background comparison. It cannot issue a port or change a target mode.
const studyCycles = 2

type probeValue struct {
	Port   int
	At     int64
	MS     float64
	Result string
}
type candidate struct {
	Cycle, Rank, Delay int
	Initial            probeValue
	Due                int64
}
type comparison struct {
	candidate
	Control, Retest probeValue
}
type study struct {
	start                                   int64
	Done                                    bool
	Cycle, Skipped, Completed, InvalidSeeds int
	Next                                    int64
	LastSeed                                []candidate
	Recent                                  []comparison
	seeds                                   []probeValue
	waiting                                 []candidate
	assigned                                []comparison
	choosing                                bool
}

func (s *study) remove(x *excludedPorts) {
	s.seeds = slices.DeleteFunc(s.seeds, func(v probeValue) bool { return x.has(v.Port) })
	blocked := func(c candidate) bool { return x.has(c.Initial.Port) }
	s.LastSeed = slices.DeleteFunc(s.LastSeed, blocked)
	before := len(s.waiting) + len(s.assigned)
	s.waiting = slices.DeleteFunc(s.waiting, blocked)
	s.assigned = slices.DeleteFunc(s.assigned, func(z comparison) bool { return blocked(z.candidate) })
	s.Skipped += before - len(s.waiting) - len(s.assigned)
}

func (s *study) record(a *attempt) {
	when := a.syn.at
	if when.IsZero() {
		when = a.start
	}
	v := probeValue{a.Port, when.UnixMilli(), round(a.ms), "ok"}
	switch {
	case a.syn.at.IsZero():
		v.Result = "no_syn"
	case !a.success:
		v.Result = "failed"
	case a.repeated:
		v.Result = "retransmit"
	case a.ms <= 0:
		v.Result = "no_rtt"
	}
	if a.Kind == explore {
		if v.Result == "ok" {
			s.seeds = append(s.seeds, v)
		}
		return
	}
	for i := range s.assigned {
		z := &s.assigned[i]
		if a.Kind == recheck && z.Initial.Port == a.Port {
			z.Retest = v
		}
		if a.Kind == control && z.Control.Port == a.Port {
			z.Control = v
		}
	}
}

func (s *study) complete(now int64) {
	if s.choosing {
		s.choosing = false
		s.LastSeed = nil
		if len(s.seeds) < 80 {
			s.InvalidSeeds++
			return
		}
		slices.SortFunc(s.seeds, func(a, b probeValue) int {
			if a.MS < b.MS {
				return -1
			}
			if a.MS > b.MS {
				return 1
			}
			return 0
		})
		// Shuffle before assigning the age groups. No replacement by outcome.
		ranks := rand.Perm((len(s.seeds) + 4) / 5)
		for i, r := range ranks[:16] {
			delay := [4]int{150, 1040, 2840, 3210}[i/4]
			c := candidate{s.Cycle, r + 1, delay, s.seeds[r], now + int64(delay)}
			s.waiting = append(s.waiting, c)
			s.LastSeed = append(s.LastSeed, c)
		}
		s.seeds = nil
		return
	}
	s.Recent = append(s.Recent, s.assigned...)
	s.Completed += len(s.assigned)
	if len(s.Recent) > 24 {
		s.Recent = s.Recent[len(s.Recent)-24:]
	}
	s.assigned = nil
}

func (d *daemon) studyBatch(now int64, fresh []int) {
	s := d.study
	if d.batchOpen || d.inflight > 0 {
		return
	}
	add := func(k string, p int) {
		d.queue = append(d.queue, job{p, k})
		d.reserved[p] = true
	}
	remaining := s.waiting[:0]
	for _, c := range s.waiting {
		p := c.Initial.Port
		age := now - c.Initial.At/1000
		if age >= ttl-45 || d.excluded.has(p) {
			s.Skipped++
			continue
		}
		if len(s.assigned) >= 16 || now < c.Due || !d.ready(now, p) || d.probes[p] != 0 || d.pending[p] != nil {
			remaining = append(remaining, c)
			continue
		}
		ref := 0
		for tries := 0; tries < 32; tries++ {
			n := d.controlPort()
			if !d.busy[n] && !d.reserved[n] && d.pending[n] == nil && d.probes[n] == 0 {
				ref = n
				break
			}
		}
		if ref == 0 {
			remaining = append(remaining, c)
			continue
		}
		s.assigned = append(s.assigned, comparison{candidate: c, Control: probeValue{Port: ref}})
		if rand.IntN(2) == 0 {
			add(recheck, p)
			add(control, ref)
		} else {
			add(control, ref)
			add(recheck, p)
		}
	}
	s.waiting = remaining
	if len(d.queue) == 0 && now >= s.Next && s.Cycle < studyCycles && len(fresh) >= 96 {
		fresh = d.chooseFresh(fresh, 96)
		if len(fresh) < 96 {
			d.limited(now)
			s.Next = now + interval
			return
		}
		s.Cycle++
		s.Next = now + interval
		s.choosing = true
		s.seeds = nil
		for _, p := range fresh[:96] {
			add(explore, p)
		}
	}
	if len(d.queue) > 0 {
		d.round = newSamples()
		d.batchOpen = true
		d.studying = true
	}
}

func (d *daemon) finishStudy(now int64) {
	s := d.study
	s.complete(now)
	s.Done = s.Cycle >= studyCycles && len(s.waiting) == 0
	d.batchOpen = false
	d.studying = false
	if !d.cfg.validate {
		d.study = nil
	}
}

func (d *daemon) configureStudy(enabled bool, start int64) {
	if enabled {
		d.study = &study{start: start}
	} else if d.studying {
		for _, j := range d.queue {
			delete(d.reserved, j.Port)
		}
		d.queue = nil
	} else {
		d.study = nil
	}
}
