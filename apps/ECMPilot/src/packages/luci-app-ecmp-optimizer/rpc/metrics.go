// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"math"
	"sort"
	"strconv"
)

// The original core only persisted single-window quantiles. A percentile
// across windows requires counts per bucket, never an average of quantiles.
type timing struct {
	N                                                                     int
	Mean                                                                  float64
	Median, P95, Jitter                                                   *float64
	Bins                                                                  [][2]int
	Attempted, Connected, Failed, Timeout, BindError, Retransmit, Dropped int
}
type pair struct {
	N, ControlN       int
	Random, Preferred float64
}

func (p *pair) add(base, item timing) {
	if base.N <= 0 || item.N <= 0 || base.Mean <= 0 || item.Mean <= 0 {
		return
	}
	n := float64(item.N)
	p.N += item.N
	p.ControlN += base.N
	weight := n / float64(p.N)
	p.Random += (base.Mean - p.Random) * weight
	p.Preferred += (item.Mean - p.Preferred) * weight
}

type age struct {
	By                            string
	Bucket, Checked, Kept, DriftN int
	Drift                         float64
	Business, Probe               timing
}
type point struct {
	At, From                              int64
	Target, WAN, Address, Remote          string
	Counts                                map[string]int64
	Ready, Stock, Active                  int
	Spare, Cooling, Waiting               *int
	Control, Optimized, Ordinary, Recheck timing
	Decay                                 []age
}

func (p point) current(set map[string]endpoint) bool {
	t, ok := set[p.Target]
	return ok && t.WAN == p.WAN && t.Address == p.Address && p.Remote == t.Target+":"+strconv.Itoa(t.Port)
}

type histogram struct {
	n, width, slow int
	bins           map[int]int
}

func (h *histogram) merge(rows [][2]int) {
	if len(rows) == 0 {
		return
	}
	if h.width == 0 {
		h.width = 1
		h.bins = make(map[int]int)
	}
	for _, row := range rows {
		if row[0] < 0 || row[1] <= 0 {
			continue
		}
		// Count raw microseconds before any histogram compaction.
		if row[0] > 1_000_000 {
			h.slow += row[1]
		}
		h.bins[row[0]/h.width] += row[1]
		h.n += row[1]
		// Keep a month-wide view bounded on a small router.
		if len(h.bins) > 1024 {
			half := make(map[int]int, len(h.bins)/2)
			for b, n := range h.bins {
				half[b/2] += n
			}
			h.bins = half
			h.width *= 2
		}
	}
}
func (h *histogram) distribution(out object, includeBins bool) {
	keys := make([]int, 0, len(h.bins))
	for b := range h.bins {
		keys = append(keys, b)
	}
	sort.Ints(keys)
	rank := func(index int) float64 {
		for _, b := range keys {
			if index < h.bins[b] {
				return float64(b*h.width) / 1000
			}
			index -= h.bins[b]
		}
		return 0
	}
	out["Median"] = (rank((h.n-1)/2) + rank(h.n/2)) / 2
	out["P95"] = rank((h.n*95 - 1) / 100)
	if includeBins {
		out["P25"] = rank((h.n - 1) / 4)
		out["P75"] = rank((h.n*3 - 1) / 4)
		out["Min"], out["Max"] = rank(0), rank(h.n-1)
		out["BinWidth"] = float64(h.width) / 1000
		bins := make([][2]float64, 0, len(keys))
		for _, k := range keys {
			bins = append(bins, [2]float64{float64(k*h.width) / 1000, float64(h.bins[k])})
		}
		out["Bins"] = bins
	}
}

type series struct {
	n, windows, jitterN int
	sum, squares        float64
	median, p95         *float64
	counts              timing
	h                   histogram
}

func (m *series) add(t timing, withBins bool) {
	m.counts.Attempted += t.Attempted
	m.counts.Connected += t.Connected
	m.counts.Retransmit += t.Retransmit
	m.counts.Timeout += t.Timeout
	m.counts.Failed += t.Failed
	m.counts.BindError += t.BindError
	m.counts.Dropped += t.Dropped
	if t.N == 0 {
		return
	}
	m.windows++
	m.n += t.N
	m.sum += t.Mean * float64(t.N)
	m.median = t.Median
	m.p95 = t.P95
	// Re-encoded pre-API windows can contain a zero placeholder without samples of dispersion.
	if t.Jitter != nil && (t.Attempted > 0 || len(t.Bins) > 0) {
		deviation := *t.Jitter
		m.squares += (t.Mean*t.Mean + deviation*deviation) * float64(t.N)
		m.jitterN += t.N
	}
	if withBins {
		m.h.merge(t.Bins)
	}
}
func (m *series) finish(showBins bool) object {
	out := object{"N": m.n, "Mean": nil, "P95": nil, "Median": nil, "Jitter": nil}
	c := m.counts
	if c.Attempted != 0 {
		out["Attempted"] = c.Attempted
		out["Connected"] = c.Connected
		out["Dropped"] = c.Dropped
		out["Failed"] = c.Failed
		out["Retransmit"] = c.Retransmit
		out["Timeout"] = c.Timeout
		out["BindError"] = c.BindError
	}
	if m.n == 0 {
		return out
	}
	avg := m.sum / float64(m.n)
	out["Mean"] = avg
	if m.jitterN == m.n {
		out["Jitter"] = math.Sqrt(max(0, m.squares/float64(m.n)-avg*avg))
	}
	if m.h.n == m.n {
		m.h.distribution(out, showBins)
	} else if m.windows == 1 {
		out["Median"], out["P95"] = m.median, m.p95
	}
	if showBins {
		out["Covered"] = m.h.n
	}
	return out
}

type identity struct {
	Target, WAN, Address, Remote, By string
	Bucket                           int
}

func (i identity) row() object {
	return object{"Target": i.Target, "WAN": i.WAN, "Address": i.Address, "Remote": i.Remote}
}

type aggregate struct {
	last                                  point
	counts                                map[string]int64
	control, optimized, recheck, ordinary series
	business, typical, probe              pair
	checked, kept, driftN                 int
	drift                                 float64
}

func (a *aggregate) addPoint(p point, detailed bool) {
	if a.counts == nil {
		a.counts = make(map[string]int64)
	}
	for name, n := range p.Counts {
		a.counts[name] += n
	}
	if a.last.At < p.At {
		a.last = point{At: p.At, Ready: p.Ready, Stock: p.Stock, Active: p.Active,
			Spare: p.Spare, Cooling: p.Cooling, Waiting: p.Waiting}
	}
	a.business.add(p.Control, p.Optimized)
	// Use the same paired windows and weights as the original mean.
	if p.Control.Median != nil && p.Optimized.Median != nil {
		a.typical.add(timing{N: p.Control.N, Mean: *p.Control.Median},
			timing{N: p.Optimized.N, Mean: *p.Optimized.Median})
	}
	a.probe.add(p.Control, p.Recheck)
	a.control.add(p.Control, true)
	a.optimized.add(p.Optimized, true)
	a.recheck.add(p.Recheck, true)
	if !detailed {
		a.ordinary.add(p.Ordinary, true)
	}
}
func (a *aggregate) addAge(base timing, d age) {
	a.business.add(base, d.Business)
	a.probe.add(base, d.Probe)
	a.checked += d.Checked
	a.kept += d.Kept
	a.driftN += d.DriftN
	a.drift += d.Drift * float64(d.DriftN)
}
func (a *aggregate) result(i identity, kind string, bins bool) object {
	o := i.row()
	o["Business"], o["Probe"] = a.business, a.probe
	if kind == "decay" {
		o["By"], o["Bucket"] = i.By, i.Bucket
		o["Checked"], o["Kept"], o["DriftN"] = a.checked, a.kept, a.driftN
		o["Drift"] = nil
		if a.driftN > 0 {
			o["Drift"] = a.drift / float64(a.driftN)
		}
		return o
	}
	detailed := kind == "distribution"
	o["Control"] = a.control.finish(detailed || bins)
	optimized := a.optimized.finish(detailed || bins)
	if a.optimized.h.n == a.optimized.n && a.optimized.counts.Dropped == 0 {
		optimized["Slow"] = a.optimized.h.slow
	}
	o["Optimized"] = optimized
	o["Recheck"] = a.recheck.finish(detailed || bins)
	if !detailed {
		if a.typical.N > 0 {
			o["Typical"] = a.typical
		}
		o["Ordinary"] = a.ordinary.finish(false)
		o["Counts"] = a.counts
		o["Issued"] = max(0, a.counts["issued"]-a.counts["pilot"])
		o["Ready"], o["Stock"], o["Active"] = a.last.Ready, a.last.Stock, a.last.Active
		o["Spare"], o["Cooling"], o["Waiting"] = a.last.Spare, a.last.Cooling, a.last.Waiting
	}
	return o
}

type resource struct {
	At                                                 int64
	Samples                                            int
	ServiceCPU, SystemCPU, PeakServiceCPU, PeakSoftIRQ float64
	PeakRSSKiB, MinAvailableKiB, PeakConntrack, Limit  int64
	RxMbps, TxMbps                                     float64
	RxDrops, TxDrops                                   int64
	ProbeLimit                                         int
}

func (r *resource) add(p resource) {
	if r.Samples == 0 {
		*r = p
		return
	}
	if p.Samples <= 0 {
		return
	}
	r.Samples += p.Samples
	w := float64(p.Samples) / float64(r.Samples)
	r.ServiceCPU += (p.ServiceCPU - r.ServiceCPU) * w
	r.SystemCPU += (p.SystemCPU - r.SystemCPU) * w
	r.RxMbps += (p.RxMbps - r.RxMbps) * w
	r.TxMbps += (p.TxMbps - r.TxMbps) * w
	r.PeakRSSKiB = max(r.PeakRSSKiB, p.PeakRSSKiB)
	r.MinAvailableKiB = min(r.MinAvailableKiB, p.MinAvailableKiB)
	r.PeakConntrack = max(r.PeakConntrack, p.PeakConntrack)
	r.PeakServiceCPU = max(r.PeakServiceCPU, p.PeakServiceCPU)
	r.PeakSoftIRQ = max(r.PeakSoftIRQ, p.PeakSoftIRQ)
	r.ProbeLimit = min(r.ProbeLimit, p.ProbeLimit)
	if p.At > r.At {
		r.At, r.RxDrops, r.TxDrops, r.Limit = p.At, p.RxDrops, p.TxDrops, p.Limit
	}
}
