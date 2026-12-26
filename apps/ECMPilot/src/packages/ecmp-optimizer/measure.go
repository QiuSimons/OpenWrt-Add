// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

const (
	business = "optimized"
	trial    = "pilot"
	ordinary = "ordinary"
	explore  = "explore"
	control  = "control"
	recheck  = "recheck"
)

type job struct {
	Port int
	Kind string
}
type attempt struct {
	job
	start                   time.Time
	syn                     segment
	ms                      float64
	repeated, done, success bool
	err                     error
	anchor                  *anchorConn
}
type result struct {
	owner    *daemon
	port     int
	err      error
	opened   bool
	anchor   *net.TCPConn
	public   netip.AddrPort
	expected *anchorConn
	check    *mappingCheck
}

type measurements struct {
	lastLaunch                  time.Time
	pending                     map[int]*attempt
	probes                      map[int]int64
	metered                     map[int]transferred
	probeTX, probeRX, accounted int64
	recent                      map[int]segment
	minute                      [60]minuteCount
	checked, kept               int
	evidenceAt                  int64
	totals                      map[string]*sample
	round                       map[string]*sample
	previous                    map[string]report
	seen                        []float64
	cut                         float64
	queue                       []job
	batch                       int
	initial                     int
	next, earliest              int64

	split       bool
	inflight    int
	publishedAt int64
	batchOpen   bool
	failures    int
	retryAfter  int64
}

type minuteCount struct {
	At    int64
	Count int
}

func newSamples() map[string]*sample {
	return map[string]*sample{business: {}, trial: {}, ordinary: {}, explore: {}, control: {}, recheck: {}}
}

func (d *daemon) packet(s segment) {
	a := d.pending[s.port]
	if !s.ack {
		if old, ok := d.recent[s.port]; ok && old.seq == s.seq && s.at.Sub(old.at) < 120*time.Second {
			if a != nil && !a.syn.at.IsZero() && !s.at.Equal(old.at) {
				a.repeated = true
			}
			return
		}
		if d.recent != nil {
			d.recent[s.port] = s
		}
		if a != nil && a.syn.seq == s.seq && !a.syn.at.IsZero() {
			a.repeated = true
			return
		}
		if a != nil && !a.syn.at.IsZero() {
			d.conflicts++
			return
		}
		if a == nil {
			delete(d.flowSamples, s.port)
			kind := ordinary
			if s.port >= lowPort {
				kind = business
				if d.cfg.mode == "pilot" {
					kind = trial
				}
			}
			a = &attempt{job: job{s.port, kind}, start: s.at}
			if g, ok := d.anchorScope(); ok && s.port >= lowPort {
				a.anchor = d.held[anchorKey{g, s.port}]
			}
			d.pending[s.port] = a
			d.totals[kind].Attempted++
			if kind != trial {
				t := s.at.Unix()
				m := &d.minute[t%60]
				if m.At != t {
					*m = minuteCount{At: t}
				}
				m.Count++
			}
		}
		d.mark(s.port, s.at.Unix()+cooldown)
		a.syn = s
	} else if a != nil && !a.syn.at.IsZero() {
		// ACK - 1 normally equals the SYN sequence. Both SYN-ACK and RST-ACK
		// can acknowledge all SYN data (RFC 7413 §4.2.2, RFC 9293 §3.10.7.1).
		if s.seq != a.syn.seq && s.seq != a.syn.seq+uint32(a.syn.data) {
			return
		}
		if a.ms > 0 || a.done && a.err != nil {
			return
		}
		if s.reset {
			// Dial reports probe failures. Only an outstanding business SYN
			// with a matching ACK can be refused by an incoming reset.
			if a.Kind == business || a.Kind == trial || a.Kind == ordinary {
				a.done = true
				a.err = syscall.ECONNREFUSED
			}
			return
		}
		a.ms = float64(s.at.Sub(a.syn.at)) / float64(time.Millisecond)
		if a.Kind == business || a.Kind == trial || a.Kind == ordinary {
			a.done = true
			a.success = true
		}
	}
}

func (d *daemon) finish(now time.Time) error {
	for port, a := range d.pending {
		probe := a.Kind != business && a.Kind != trial && a.Kind != ordinary
		if !a.done && now.Sub(a.start) < 5*time.Second {
			continue
		}
		bindFailure := errors.Is(a.err, syscall.EADDRINUSE) || errors.Is(a.err, syscall.EADDRNOTAVAIL)
		// The probe must run and finish on the same open anchor.
		anchorFailure := probe && anchoredKind(a.Kind) && !d.sameAnchor(port, a.anchor)
		if probe && a.done && !a.success && !bindFailure && !anchorFailure && a.syn.at.IsZero() && now.Sub(a.start) < 500*time.Millisecond {
			continue
		}
		if a.done && a.success && a.ms <= 0 && now.Sub(a.start) < 4*time.Second {
			continue
		}
		delete(d.pending, port)
		if !probe && a.success && !a.syn.at.IsZero() && a.syn.at.Unix() > d.window.clearedAt {
			if d.flowSamples == nil {
				d.flowSamples = make(map[int]liveConnection)
			}
			sample := liveConnection{At: a.syn.at.Unix(), Retransmit: a.repeated}
			if !a.repeated && a.ms > 0 {
				sample.RTT = round(a.ms)
			}
			d.flowSamples[port] = sample
		}
		samples := []*sample{d.totals[a.Kind]}
		if probe {
			if d.studying && !d.excluded.has(port) {
				if anchorFailure {
					d.forget(port)
				} else {
					d.study.record(a)
				}
			}
			delete(d.reserved, port)
			d.inflight--
			samples = append(samples, d.round[a.Kind])
			if bindFailure || anchorFailure {
				d.observe(a, true)
				// No SYN was sent or the mapping it used is gone. The path
				// was not measured.
				for _, stats := range samples {
					stats.BindError++
				}
				d.mark(port, now.Unix()+cooldown)
				continue
			}
			if a.success && (a.ms <= 0 || a.syn.at.IsZero()) {
				a.success = false
				d.conflicts++
				d.retryAfter = now.Unix() + interval
			}
			if a.success && !a.repeated {
				d.failures = 0
				if a.anchor != nil {
					d.anchorSucceeded(now.Unix())
				}
			} else {
				d.failures++
			}
			if d.failures >= 3 {
				d.retryAfter = now.Unix() + interval
				d.failures = 0
			}
		}
		d.observe(a, false)
		for _, stats := range samples {
			if a.success {
				stats.Connected++
			} else if timedOut(a.err) {
				stats.Timeout++
			} else {
				stats.Failed++
			}
			if a.repeated {
				stats.Retransmit++
			} else if a.ms > 0 && a.success {
				stats.record(a.ms)
			} else if a.syn.at.IsZero() {
				stats.Lost++
			}
		}
		if port >= lowPort {
			q := &d.ports[port-lowPort]
			validMapping := probe || d.sameAnchor(port, a.anchor)
			if !validMapping {
				// The mapping this handshake used is unknown. A voided port
				// stays a fresh candidate.
				q.ms = 0
			} else {
				q.ms, q.at = 0, now.Unix()
			}
			if !d.excluded.has(port) && a.success && !a.repeated && a.ms > 0 && !(probe && d.studying) {
				if probe {
					d.rank.record(a)
				} else if a.ms <= d.cut && validMapping {
					q.ms = a.ms
				}
			}
		}
	}
	if d.batchOpen && d.inflight == 0 && len(d.queue) == 0 {
		d.complete(now.Unix())
	}
	return nil
}

func (d *daemon) enqueue(b budget, spare, fresh []int) {
	add := func(kind string, p int) { d.queue = append(d.queue, job{p, kind}); d.reserved[p] = true }
	for i := 0; i < b.control; i++ {
		first := len(d.queue)
		for try := 0; try < 32; try++ {
			p := d.controlPort()
			if !d.reserved[p] && !d.busy[p] && d.pending[p] == nil && d.probes[p] == 0 {
				add(control, p)
				break
			}
		}
		if i < b.recheck && len(spare) > 0 {
			add(recheck, spare[len(spare)-1])
			spare = spare[:len(spare)-1]
		}
		shuffle(d.queue[first:])
	}
	ports := d.chooseFresh(fresh, b.fresh)
	for _, p := range ports {
		add(explore, p)
	}
	if d.cfg.anchor.IsValid() {
		if len(d.queue) == 0 {
			return
		}
		if len(ports) < min(b.fresh, len(fresh)) {
			// Count a partially admitted wave once, not each missing port.
			d.anchoring.limited++
		}
	}
	d.round = newSamples()
	d.batchOpen = true
	d.batch++
}

// A small margin keeps four consecutive launch intervals above one second.
const probeSpacing = 252 * time.Millisecond

func (s *scheduler) limit(rate int, guard string) {
	s.parallel = rate
	if guard != "" {
		s.parallel = 0
	}
}

func (s *scheduler) spacing() time.Duration {
	switch s.parallel {
	case 8:
		return probeSpacing / 2
	case 2:
		return 505 * time.Millisecond
	default:
		return probeSpacing
	}
}

func (d *daemon) canLaunch(now time.Time) bool {
	return (len(d.queue) > 0 || d.checkDue(now.Unix())) && d.pause == "" && now.Unix() >= d.retryAfter &&
		(!d.cfg.anchor.IsValid() || d.anchorQuota() > 0) && d.inflight+d.opening < 2
}

func (s *scheduler) nextWait(ds []*daemon, now time.Time) time.Duration {
	if s.parallel == 0 || s.inFlight >= s.parallel {
		return 100 * time.Millisecond
	}
	next := 100 * time.Millisecond
	for _, d := range ds {
		if !d.canLaunch(now) {
			continue
		}
		gap := max(s.spacing()-now.Sub(s.last), probeSpacing-now.Sub(d.lastLaunch))
		if gap > 0 {
			next = min(next, gap)
		}
	}
	return next
}

type scheduler struct {
	awaiting       *attempt
	parallel       int
	last           time.Time
	inFlight, next int
	peak           int
	starts         uint64
	launches       [60]minuteCount
	results        chan result
	held           anchorSet
}

// Round robin over the ready queues with a single global rate/concurrency
// budget. No accumulated credit after a pause.
func (s *scheduler) launch(ds []*daemon, now time.Time) {
	// The first dial can wait for neighbour resolution. Do not let its
	// initial SYN bunch up with the next probe on the wire.
	if a := s.awaiting; a != nil && !a.done && a.syn.at.IsZero() && now.Sub(a.start) < 5*time.Second {
		return
	}
	if s.inFlight >= s.parallel || now.Sub(s.last) < s.spacing() {
		return
	}
	for i := 0; i < len(ds); i++ {
		d := ds[s.next%len(ds)]
		s.next = (s.next + 1) % len(ds)
		if !d.canLaunch(now) || now.Sub(d.lastLaunch) < probeSpacing {
			continue
		}
		if d.checkDue(now.Unix()) {
			if s.launchCheck(d, now) {
				return
			}
			if len(d.queue) == 0 {
				continue
			}
		}
		j := d.queue[0]
		d.queue = d.queue[1:]
		if d.excluded.has(j.Port) {
			delete(d.reserved, j.Port)
			continue
		}
		if d.pending[j.Port] != nil || d.busy[j.Port] || d.probes[j.Port] != 0 ||
			j.Port >= lowPort && d.ports[j.Port-lowPort].hold > now.Unix() {
			delete(d.reserved, j.Port)
			d.conflicts++
			continue
		}
		held, open, wait, skip := s.admitAnchor(ds, d, j, now.Unix())
		if skip {
			delete(d.reserved, j.Port)
			continue
		}
		if wait && held == nil {
			// Capacity changed after batching. Retry this fresh discovery
			// with the next wave, without blocking the current grading.
			d.deferDiscovery(j)
			g, _ := d.anchorScope()
			d.queue = slices.DeleteFunc(d.queue, func(next job) bool {
				if next.Kind != explore || d.held[anchorKey{g, next.Port}] != nil {
					return false
				}
				d.deferDiscovery(next)
				return true
			})
			continue
		}
		if wait || open {
			// The job keeps its reservation and probes once the anchor is open.
			d.queue = slices.Insert(d.queue, 0, j)
		}
		if wait {
			continue
		}
		s.start(d, now)
		if open {
			// Opening an anchor is a start of its own within the same limits.
			d.opening++
			go func(w link, cfg config) {
				c, public, err := connectAnchor(w, cfg, cfg.anchor, j.Port)
				s.results <- result{owner: d, port: j.Port, err: err, opened: true, anchor: c, public: public, expected: held}
			}(d.link, d.cfg)
			return
		}
		if j.Kind == explore && d.cold && !d.studying {
			d.initial++
		}
		d.inflight++
		d.totals[j.Kind].Attempted++
		d.round[j.Kind].Attempted++
		d.probes[j.Port] = now.Unix()
		d.pending[j.Port] = &attempt{job: j, start: now, anchor: held}
		s.awaiting = d.pending[j.Port]
		go func(w link, c endpoint) { s.results <- result{owner: d, port: j.Port, err: dial(w, c, j.Port)} }(d.link, d.cfg.endpoint)
		return
	}
}

func (s *scheduler) start(d *daemon, now time.Time) {
	s.inFlight++
	s.peak = max(s.peak, s.inFlight)
	s.starts++
	v := &s.launches[now.Unix()%60]
	if v.At != now.Unix() {
		*v = minuteCount{At: now.Unix()}
	}
	v.Count++
	s.last = now
	d.lastLaunch = now
}
