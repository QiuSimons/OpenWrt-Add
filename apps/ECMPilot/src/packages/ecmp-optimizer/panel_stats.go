// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"errors"
	"math"
	"os"
	"slices"
	"syscall"
)

// Times are in milliseconds throughout the public interface. Bins retain
// individual microseconds, so a caller can merge unlike-sized windows.
type timing struct {
	N                                                                     int
	Mean, Median, P95, Jitter                                             float64
	Attempted, Connected, Retransmit, BindError, Failed, Timeout, Dropped int
	Bins                                                                  [][2]int
}

type distribution struct {
	timing
	rtt []int
}

func (s *distribution) record(ms float64) {
	if len(s.rtt) >= 4096 {
		s.Dropped++
		return
	}
	s.rtt = append(s.rtt, max(1, int(math.Round(ms*1000))))
}

func (s *distribution) snapshot() timing {
	t := s.timing
	t.Bins = make([][2]int, 0, len(s.rtt))
	v := s.rtt
	t.N = len(v)
	if t.N == 0 {
		return t
	}
	slices.Sort(v)
	var mean, sum float64
	for i, us := range v {
		x := float64(us) / 1000
		delta := x - mean
		mean += delta / float64(i+1)
		sum += delta * (x - mean)
		if i == 0 || us != v[i-1] {
			t.Bins = append(t.Bins, [2]int{us, 1})
		} else {
			t.Bins[len(t.Bins)-1][1]++
		}
	}
	t.Mean, t.Jitter = round(mean), round(math.Sqrt(sum/float64(t.N)))
	t.Median = round(float64(v[(t.N-1)/2]+v[t.N/2]) / 2000)
	t.P95 = float64(v[(t.N*95-1)/100]) / 1000
	return t
}

type ageMean struct {
	N    int
	Mean float64
}
type decayPoint struct {
	By                    string
	Bucket, Checked, Kept int
	Drift                 float64
	DriftN                int
	Business, Probe       ageMean
}

// A business use never refreshes the independent verification clock.
type portAnchor struct {
	verified, used  int64
	probeMS, usedMS float64
	checked, kept   int
}

type historySample struct {
	at int64
	job
	ms                          float64
	ok, repeated, timeout, bind bool
}

func timedOut(err error) bool {
	return err == nil || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT)
}

func (w *window) group(kind string) *distribution {
	switch kind {
	case control:
		return &w.control
	case recheck:
		return &w.recheck
	case business:
		return &w.optimized
	case ordinary:
		return &w.ordinary
	}
	return nil
}

func (w *window) record(kind string, ms float64) {
	if g := w.group(kind); g != nil {
		g.record(ms)
	}
}

func (w *window) count(v historySample) {
	g := w.group(v.Kind)
	if g == nil {
		return
	}
	g.Attempted++
	switch {
	case v.bind:
		g.BindError++
	case v.ok:
		g.Connected++
	case v.timeout:
		g.Timeout++
	default:
		g.Failed++
	}
	if v.repeated {
		g.Retransmit++
	}
	if v.ms > 0 {
		g.record(v.ms)
	}
}

func (w *window) decayOf(by, elapsed int, v historySample, oldMS float64, checked, kept bool) {
	if elapsed < 0 || elapsed >= ttl || v.ms <= 0 {
		return
	}
	bucket := 0
	for _, end := range [...]int{300, 600, 900, 1800, 2700} {
		if elapsed < end {
			break
		}
		bucket++
	}
	a := &w.ages[by][bucket]
	a.By, a.Bucket = [2]string{"verified", "used"}[by], bucket
	mean := &a.Business
	if v.Kind == recheck {
		mean = &a.Probe
		if checked {
			a.Checked++
			if kept {
				a.Kept++
			}
		}
	}
	mean.N++
	mean.Mean += (v.ms - mean.Mean) / float64(mean.N)
	if oldMS > 0 {
		a.DriftN++
		a.Drift += (v.ms - oldMS - a.Drift) / float64(a.DriftN)
	}
}

func (w *window) decay() []decayPoint {
	out := make([]decayPoint, 0)
	for _, row := range w.ages {
		for _, a := range row {
			if a.By != "" {
				a.Drift = round(a.Drift)
				a.Business.Mean, a.Probe.Mean = round(a.Business.Mean), round(a.Probe.Mean)
				out = append(out, a)
			}
		}
	}
	return out
}

func (d *daemon) observe(a *attempt, bind bool) {
	if a.Kind == trial || d.window.clearedAt != 0 && a.start.Unix() <= d.window.clearedAt {
		return
	}
	at := a.syn.at
	if at.IsZero() {
		at = a.start
	}
	v := historySample{at: at.Unix(), job: a.job, ok: a.success, repeated: a.repeated, timeout: timedOut(a.err), bind: bind}
	if !a.repeated && a.success && !bind && a.ms > 0 {
		v.ms = round(a.ms)
	}
	switch a.Kind {
	case business:
		d.window.count(v)
		d.capturePort(v, false, false)
	case ordinary:
		d.window.count(v)
	default:
		// Qualification is known only after learn(). Keep controls and
		// retests in the same window even if the batch straddles a tick.
		d.observations = append(d.observations, v)
	}
}

func (d *daemon) capturePort(v historySample, checked, kept bool) {
	if v.Port < lowPort || v.Port > lastPort || v.bind {
		return
	}
	if d.anchors == nil {
		d.anchors = make(map[int]portAnchor)
	}
	a := d.anchors[v.Port]
	if v.Kind == recheck || v.Kind == business {
		if a.verified > 0 {
			d.window.decayOf(0, int(v.at-a.verified), v, a.probeMS, checked, kept)
		}
		if a.used > 0 {
			d.window.decayOf(1, int(v.at-a.used), v, a.usedMS, checked, kept)
		}
	}
	if checked {
		a.checked++
		if kept {
			a.kept++
		}
	}
	switch {
	case v.Kind == business:
		a.used, a.usedMS = v.at, v.ms
	case v.ms > 0 && (kept || v.Kind == recheck):
		a.verified, a.probeMS = v.at, v.ms
	}
	if a.used != 0 || a.verified != 0 {
		d.anchors[v.Port] = a
	}
	d.window.logPort(v, checked, kept)
}

func (d *daemon) closeBatch(now int64, ranked bool) {
	for _, v := range d.observations {
		if now-v.at >= interval {
			// Stale paused batches have no contemporary comparison.
			d.window.unpaired++
			continue
		}
		d.window.count(v)
		if v.Kind == control {
			continue
		}
		graded, kept := false, false
		if ranked && v.ms > 0 && !d.excluded.has(v.Port) {
			if v.Kind == recheck {
				graded = slices.ContainsFunc(d.rank.retest, func(o observation) bool { return o.port == v.Port })
			}
			kept = d.ports[v.Port-lowPort].ms > 0
			if v.Kind == explore && !d.split {
				kept = slices.Contains(d.rank.waiting, v.Port)
			}
		}
		d.capturePort(v, graded, kept)
	}
	d.observations = nil
}
