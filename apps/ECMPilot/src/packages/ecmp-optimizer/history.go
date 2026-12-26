// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

const historyDir = "/etc/ecmp-optimizer/history"
const historyCap = 64 << 20

// The current hour lives in RAM. Persist completed hours and the current
// day's totals together. History failures must not stop forwarding.
type journal struct {
	disk, cache                        string
	offset, minute, quarter, hour, day int64
	resources                          []resourcePoint
	targets                            []targetPoint
	daily                              []dailyPoint
	events                             []event
	load                               resourcePoint
	lastSample                         time.Time
	lastLimit                          int
	err                                string
	traces                             map[portScope][]byte
	traceBytes                         int
	storage                            storageStatus
	writer                             *historyWriter
	pressure                           string
}

type event struct {
	At      int64
	Target  string
	Event   string
	Detail  string
	WAN     string `json:",omitempty"`
	Address string `json:",omitempty"`
	Remote  string `json:",omitempty"`
}

type resourcePoint struct {
	At                                                 int64
	Samples                                            int
	ServiceCPU, SystemCPU, PeakServiceCPU, PeakSoftIRQ float64
	PeakRSSKiB, MinAvailableKiB, PeakConntrack, Limit  int64
	RxMbps, TxMbps                                     float64
	RxDrops, TxDrops                                   int64
	ProbeLimit                                         int
}

type counts map[string]int64

type dailyPoint struct {
	At                           int64
	Target, WAN, Address, Remote string
	Counts                       counts
}

type targetPoint struct {
	dailyPoint
	From                                  int64
	Ready, Stock, Active                  int
	Control, Recheck, Optimized, Ordinary timing
	Decay                                 []decayPoint
	Spare, Cooling, Waiting               int
	GainMS, GainPct, HitPct               *float64
}

type window struct {
	start                                 int64
	prev                                  counts
	control, recheck, optimized, ordinary distribution
	ages                                  [2][6]decayPoint
	log                                   []byte
	unpaired, discarded                   int
	clearedAt                             int64
	pause                                 string
	lastMiss, lastConflict                int
}

func (d *daemon) totalsForHistory() counts {
	c := counts{
		"issued": int64(d.last.Attempt - d.last.Empty), "empty": int64(d.last.Empty),
		"recovered": int64(d.last.recovered()),
		"inactive":  int64(d.last.Inactive), "pilot": int64(d.totals[trial].Attempted),
		"conflicts": int64(d.conflicts), "checked": int64(d.checked), "kept": int64(d.kept),
		"probe_rx_bytes": d.probeRX, "probe_tx_bytes": d.probeTX, "probes_accounted": d.accounted,
	}
	for _, k := range []string{control, explore, recheck, business, ordinary} {
		v := d.totals[k]
		prefix := "probe_"
		if k == business || k == ordinary {
			prefix = "business_"
		}
		c[prefix+"attempts"] += int64(v.Attempted)
		c[prefix+"connected"] += int64(v.Connected)
		c[prefix+"failed"] += int64(v.Failed)
		c[prefix+"timeouts"] += int64(v.Timeout)
		c[prefix+"retransmitted"] += int64(v.Retransmit)
		c[prefix+"bind_errors"] += int64(v.BindError)
	}
	return c
}

func (j *journal) closeTarget(now int64, d *daemon) {
	j.drain(d)
	w := &d.window
	if w.start == 0 || w.start > now {
		return
	}
	point := dailyPoint{At: now, Target: d.id, WAN: d.cfg.wan, Address: d.link.ip, Remote: fmt.Sprintf("%s:%d", d.addr, d.cfg.port), Counts: counts{}}
	total := d.totalsForHistory()
	for k, n := range total {
		point.Counts[k] = n - w.prev[k]
	}
	p := targetPoint{dailyPoint: point, From: w.start, Ready: d.available(), Stock: d.stock.Target, Active: d.established,
		Control: w.control.snapshot(), Recheck: w.recheck.snapshot(), Optimized: w.optimized.snapshot(), Ordinary: w.ordinary.snapshot(), Decay: w.decay(), Waiting: len(d.rank.waiting)}
	p.Spare, p.Cooling = d.inventory(now)
	point.Counts["unpaired"] = int64(w.unpaired)
	point.Counts["port_dropped"] = int64(w.discarded)
	if p.Control.N > 0 && p.Optimized.N > 0 && p.Control.Mean > 0 {
		ms := round(p.Control.Mean - p.Optimized.Mean)
		pct := round(ms * 100 / p.Control.Mean)
		p.GainMS, p.GainPct = &ms, &pct
	}
	opt := point.Counts["issued"] - point.Counts["pilot"]
	if n := opt + point.Counts["empty"] + point.Counts["inactive"]; n > 0 && opt >= 0 {
		hit := round(100 * float64(opt) / float64(n))
		p.HitPct = &hit
	}
	j.targets = append(j.targets, p)
	i := slices.IndexFunc(j.daily, func(v dailyPoint) bool {
		return v.Target == point.Target && v.WAN == point.WAN && v.Address == point.Address && v.Remote == point.Remote
	})
	if i < 0 {
		daily := point
		daily.At = j.day
		daily.Counts = counts{}
		i = len(j.daily)
		j.daily = append(j.daily, daily)
	}
	if j.daily[i].Counts == nil {
		j.daily[i].Counts = counts{}
	}
	for k, n := range point.Counts {
		j.daily[i].Counts[k] += n
	}
	w.prev, w.start = total, now
	w.control, w.recheck, w.optimized, w.ordinary = distribution{}, distribution{}, distribution{}, distribution{}
	w.ages, w.unpaired, w.discarded = [2][6]decayPoint{}, 0, 0
	for port, a := range d.anchors {
		if max(a.verified, a.used) <= now-ttl && !d.ports[port-lowPort].good(now) {
			delete(d.anchors, port)
		}
	}
}

func (j *journal) add(now int64, name, kind, detail string) {
	if len(j.events) >= 512 {
		j.events = j.events[1:]
	}
	j.events = append(j.events, event{At: now, Target: name, Event: kind, Detail: detail})
}

func (j *journal) targetEvent(now int64, d *daemon, kind, detail string) {
	j.add(now, d.id, kind, detail)
	x := &j.events[len(j.events)-1]
	scope := d.scope()
	x.WAN, x.Address, x.Remote = scope.WAN, scope.Address, scope.Remote
}

func (j *journal) sample(now int64, e *engine) {
	h := &e.system
	if h.Pressure != j.pressure {
		j.add(now, "", "pressure", h.Pressure)
		j.pressure = h.Pressure
	}
	if j.lastLimit != e.parallel {
		j.add(now, "", "probe_limit", strconv.Itoa(e.parallel))
		j.lastLimit = e.parallel
	}
	for _, d := range e.targets {
		w := &d.window
		if w.start == 0 {
			w.start = now
		}
		if w.pause != d.pause {
			if d.pause == "" {
				j.targetEvent(now, d, "resume", w.pause)
			} else {
				j.targetEvent(now, d, "pause", d.pause)
			}
			w.pause = d.pause
		}
		if d.conflicts != w.lastConflict {
			j.targetEvent(now, d, "conflict", strconv.Itoa(d.conflicts-w.lastConflict))
			w.lastConflict = d.conflicts
		}
		if d.last.Empty != w.lastMiss {
			j.targetEvent(now, d, "empty", strconv.Itoa(d.last.Empty-w.lastMiss))
			w.lastMiss = d.last.Empty
		}
	}
	if h.at.Equal(j.lastSample) {
		return
	}
	j.lastSample = h.at
	p := &j.load
	if p.Samples == 0 {
		p.At = now
		p.MinAvailableKiB = h.AvailableKiB
		p.ProbeLimit = e.parallel
	}
	p.Samples++
	p.ServiceCPU += h.ServiceCPU
	p.PeakServiceCPU = max(p.PeakServiceCPU, h.ServiceCPU)
	for _, v := range h.CoreCPU {
		p.SystemCPU += v / float64(len(h.CoreCPU))
	}
	for _, v := range h.SoftIRQ {
		p.PeakSoftIRQ = max(p.PeakSoftIRQ, v)
	}
	p.PeakRSSKiB = max(p.PeakRSSKiB, h.ServiceRSSKiB)
	p.MinAvailableKiB = min(p.MinAvailableKiB, h.AvailableKiB)
	p.PeakConntrack = max(p.PeakConntrack, h.Conntrack)
	p.Limit = h.Limit
	p.RxMbps += h.RxMbps
	p.TxMbps += h.TxMbps
	p.RxDrops, p.TxDrops = h.RxDrops, h.TxDrops
	p.ProbeLimit = min(p.ProbeLimit, e.parallel)
}

func (j *journal) advance(now int64, ds []*daemon, stop bool) {
	j.poll()
	if !stop && now/60 == j.minute {
		return
	}
	p := j.load
	if p.Samples > 0 {
		for _, v := range []*float64{&p.ServiceCPU, &p.SystemCPU, &p.RxMbps, &p.TxMbps} {
			*v = round(*v / float64(p.Samples))
		}
		j.resources = append(j.resources, p)
		j.load = resourcePoint{}
	}
	for _, d := range ds {
		if stop {
			d.closeBatch(now, false)
		}
		if stop || now/interval != j.quarter || dayStart(now, j.offset) != j.day {
			j.closeTarget(now, d)
		} else {
			j.drain(d)
		}
	}
	nextHour := now - now%3600
	nextDay := dayStart(now, j.offset)
	persist := nextHour != j.hour || stop
	j.flush(now, persist)
	if nextHour != j.hour {
		j.resources, j.targets = nil, nil
		j.traces, j.traceBytes = nil, 0
		j.hour = nextHour
	}
	if nextDay != j.day {
		j.daily, j.events = nil, nil
		j.day = nextDay
	}
	j.minute, j.quarter = now/60, now/interval
}

func (j *journal) files() map[string]any {
	return map[string]any{
		fmt.Sprintf("%d-resource.json", j.hour): &j.resources,
		fmt.Sprintf("%d-target.json", j.hour):   &j.targets,
		fmt.Sprintf("%d-daily.json", j.day):     &j.daily,
		fmt.Sprintf("%d-event.json", j.day):     &j.events,
	}
}

func (j *journal) open(now int64, disk, cache string) {
	j.disk, j.cache = disk, cache
	j.storage = archives(nil).status(now)
	j.minute, j.quarter, j.hour = now/60, now/interval, now-now%3600
	j.day = dayStart(now, j.offset)
	for name, dst := range j.files() {
		for _, path := range []string{filepath.Join(cache, name), filepath.Join(disk, name+".gz"), filepath.Join(disk, name)} {
			err := readHistory(path, dst)
			if err == nil {
				break
			}
			if !os.IsNotExist(err) {
				log.Printf("invalid history %s", name)
				j.err = "invalid history"
			}
		}
	}
	if err := j.restorePorts(); err != nil {
		j.err = err.Error()
	}
	j.add(now, "", "start", "")
	j.flush(now, false)
}
