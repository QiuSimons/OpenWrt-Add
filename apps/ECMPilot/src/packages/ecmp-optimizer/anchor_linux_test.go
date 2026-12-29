// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func uciTarget(name, address, port, anchor string) string {
	s := fmt.Sprintf("ecmp_optimizer.%[1]s=target\necmp_optimizer.%[1]s.wan='wan'\necmp_optimizer.%[1]s.device='pppoe-wan'\n"+
		"ecmp_optimizer.%[1]s.address='%[2]s'\necmp_optimizer.%[1]s.port='%[3]s'\n", name, address, port)
	if anchor != "" {
		s += fmt.Sprintf("ecmp_optimizer.%s.anchor_enabled='1'\necmp_optimizer.%s.anchor='%s'\n", name, name, anchor)
	}
	return s
}

// The anchor must be a separate IPv4 TCP endpoint. Sharing a target's server
// address and port would attribute its Conntrack entry to that target.
func TestAnchorConfig(t *testing.T) {
	const head = "ecmp_optimizer.main=service\necmp_optimizer.main.enabled='1'\necmp_optimizer.main.stock='32'\n"
	cfg, err := parseConfig(head + uciTarget("a", "203.0.113.10", "443", "198.51.100.7:40082") + uciTarget("b", "203.0.113.11", "443", ""))
	if err != nil || len(cfg.targets) != 2 || cfg.targets[0].anchor != netip.MustParseAddrPort("198.51.100.7:40082") || cfg.targets[1].anchor.IsValid() {
		t.Fatal("valid anchor rejected", err, cfg)
	}
	for _, bad := range []string{
		uciTarget("a", "203.0.113.10", "443", "203.0.113.10:443"),
		uciTarget("a", "203.0.113.10", "443", "203.0.113.11:443") + uciTarget("b", "203.0.113.11", "443", ""),
		uciTarget("a", "203.0.113.10", "443", "198.51.100.7"),
		uciTarget("a", "203.0.113.10", "443", "198.51.100.7:0"),
		uciTarget("a", "203.0.113.10", "443", "[2001:db8::1]:40082"),
		uciTarget("a", "203.0.113.10", "443", "198.18.0.1:40082"),
		uciTarget("a", "203.0.113.10", "443", "127.0.0.1:40082"),
	} {
		if _, err := parseConfig(head + bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	// A different port on the target server is a separate tuple.
	if _, err := parseConfig(head + uciTarget("a", "203.0.113.10", "443", "203.0.113.10:40082")); err != nil {
		t.Fatal(err)
	}
	g := anchorGroup{"pppoe-wan", "100.64.1.2", netip.MustParseAddrPort("198.51.100.7:40082")}
	if r := anchorRule(g); !strings.Contains(r, `isolate oifname "pppoe-wan" ip daddr 198.51.100.7 tcp dport 40082 meta iif 0 meta mark 1162038608 ip saddr 100.64.1.2 counter snat to 100.64.1.2 : tcp sport`) {
		t.Fatal(r)
	}
}

// A connected loopback pair that needs no privileges. Closing the server
// side ends the anchor as a remote close would.
func loopbackAnchor(t *testing.T) (*anchorConn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return &anchorConn{conn: c.(*net.TCPConn)}, s
}

func waitDead(t *testing.T, a *anchorConn) {
	t.Helper()
	for i := 0; a.alive(); i++ {
		if i == 200 {
			t.Fatal("closed anchor still alive")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func anchoredDaemon(name string, held anchorSet, now int64) *daemon {
	c := config{name: name, floor: 32, mode: "live", anchor: netip.MustParseAddrPort("198.51.100.7:40082")}
	c.device = "pppoe-wan"
	d := newDaemon(c, link{index: 7, ip: "100.64.1.2"}, now)
	d.held = held
	d.round = newSamples()
	return d
}

// Anchors stay while any target in the group may still use the measurement
// and close once none does. Targets share the connection of a port.
func TestAnchorRelease(t *testing.T) {
	const now = int64(1_000_000)
	e := engine{}
	e.held = anchorSet{}
	a, b := anchoredDaemon("a", e.held, now), anchoredDaemon("b", e.held, now)
	e.targets = []*daemon{a, b}
	g, _ := a.anchorScope()
	conns := map[int]*anchorConn{}
	for _, p := range []int{lowPort, lowPort + 1, lowPort + 2, lowPort + 3, lowPort + 4} {
		conns[p], _ = loopbackAnchor(t)
		e.held[anchorKey{g, p}] = conns[p]
	}
	e.held[anchorKey{g, lowPort + 5}] = &anchorConn{} // still opening
	seed, _ := loopbackAnchor(t)
	e.held[anchorKey{g, lowPort + 6}] = seed
	b.study = &study{choosing: true, seeds: []probeValue{{Port: lowPort + 6}}}
	a.ports[0] = quality{at: now - 100, ms: 90}
	b.ports[0] = quality{at: now - 100, ms: 95}
	b.ports[1].at = now - 100 // a discovery awaiting its retest
	b.rank.waiting = []int{lowPort + 1}
	a.queue = []job{{lowPort + 2, explore}, {lowPort + 3, control}}
	e.releaseAnchors(now)
	for p, open := range map[int]bool{lowPort: true, lowPort + 1: true, lowPort + 2: true, lowPort + 3: false, lowPort + 4: false} {
		if (e.held[anchorKey{g, p}] != nil) != open || conns[p].closed == open {
			t.Fatalf("port %d: want open %v", p, open)
		}
	}
	if e.held[anchorKey{g, lowPort + 5}] == nil || e.held[anchorKey{g, lowPort + 6}] == nil {
		t.Fatal("closed an anchor before its probe result or study grading")
	}
	// A graded study round without enough seeds keeps none of them.
	b.study.choosing = false
	a.ports[0].ms = 0
	e.releaseAnchors(now)
	if e.held[anchorKey{g, lowPort}] == nil {
		t.Fatal("closed an anchor that another target uses")
	}
	b.ports[0].at = now - ttl
	b.ports[1].at = now - ttl + 45 // too old to retest, kept by no pause
	e.releaseAnchors(now)
	if e.held[anchorKey{g, lowPort}] != nil || e.held[anchorKey{g, lowPort + 1}] != nil || !seed.closed || a.status(now)["anchor"].(map[string]any)["open"] != 1 {
		t.Fatal("kept an anchor after its measurements expired")
	}
	if len(b.rank.waiting) != 0 || len(b.study.seeds) != 0 {
		t.Fatal("expired discovery could be retested on a later anchor")
	}
	e.closeAnchors()
	if len(e.held) != 0 || !conns[lowPort+1].closed {
		t.Fatal("anchors left open at shutdown")
	}
}

// A lost anchor voids every measurement of the port in its group. The port
// is unpublished and returns as a fresh candidate after cooldown.
func TestAnchorLossVoidsMeasurement(t *testing.T) {
	const now = int64(1_000_000)
	e := engine{}
	e.held = anchorSet{}
	a, b := anchoredDaemon("a", e.held, now), anchoredDaemon("b", e.held, now)
	other := anchoredDaemon("c", e.held, now)
	other.cfg.anchor = netip.MustParseAddrPort("198.51.100.8:40082")
	e.targets = []*daemon{a, b, other}
	g, _ := a.anchorScope()
	lost, server := loopbackAnchor(t)
	kept, _ := loopbackAnchor(t)
	e.held[anchorKey{g, lowPort}] = lost
	e.held[anchorKey{g, lowPort + 1}] = kept
	for _, d := range e.targets {
		for i := 0; i < 2; i++ {
			d.ports[i] = quality{at: now - 200, ms: 90}
		}
	}
	a.slots, a.active, a.cold = []int{lowPort, lowPort + 1}, true, false
	a.reserved[lowPort], a.reserved[lowPort+1] = true, true
	b.rank.waiting = []int{lowPort, lowPort + 1}
	b.queue = []job{{lowPort, recheck}, {lowPort + 1, recheck}}
	b.reserved[lowPort], b.reserved[lowPort+1] = true, true
	e.checkAnchors(now)
	if len(e.held) != 2 || a.anchoring.lost != 0 {
		t.Fatal("dropped a live anchor")
	}
	server.Close()
	waitDead(t, lost)
	e.checkAnchors(now)
	if e.held[anchorKey{g, lowPort}] != nil || !lost.closed || e.held[anchorKey{g, lowPort + 1}] == nil {
		t.Fatal("wrong anchor removed")
	}
	for _, d := range []*daemon{a, b} {
		q := d.ports[0]
		if d.anchoring.lost != 1 || q.ms != 0 || q.at != 0 || q.hold < now+cooldown || d.ports[1].ms != 90 {
			t.Fatalf("%s kept a voided measurement: %+v", d.id, q)
		}
	}
	if !slices.Equal(b.rank.waiting, []int{lowPort + 1}) || len(b.queue) != 1 || b.queue[0].Port != lowPort+1 || b.reserved[lowPort] {
		t.Fatal("retest of a voided port still pending", b.rank.waiting, b.queue)
	}
	if other.ports[0].ms != 90 || other.anchoring.lost != 0 {
		t.Fatal("loss leaked into another anchor group")
	}
	batch, err := a.update(now, mapping{busy: map[int]bool{}}, counters{}, "")
	if err != nil || !strings.Contains(batch, "delete element ip ecmp_optimizer ports_a { 0 }") || a.slots[0] != 0 {
		t.Fatal("voided port stayed published", err, batch)
	}
	if _, fresh := a.candidates(now + cooldown); !slices.Contains(fresh, lowPort) {
		t.Fatal("voided port did not return as a fresh candidate")
	}
}

// The first probe opens the anchor, another target waits for it, a retest
// needs the original anchor and the group stays within its limit.
func TestAnchorAdmission(t *testing.T) {
	const now = int64(1_000_000)
	s := scheduler{parallel: 4, held: anchorSet{}}
	a, b := anchoredDaemon("a", s.held, now), anchoredDaemon("b", s.held, now)
	g, _ := a.anchorScope()
	if h, open, wait, skip := s.admitAnchor(nil, a, job{lowPort, control}, now); h != nil || open || wait || skip {
		t.Fatal("control probe needs no anchor")
	}
	h, open, wait, skip := s.admitAnchor(nil, a, job{lowPort, explore}, now)
	if h == nil || !open || wait || skip || s.held[anchorKey{g, lowPort}] != h {
		t.Fatal("first probe did not open the anchor")
	}
	b.queue = []job{{lowPort, explore}}
	b.reserved[lowPort] = true
	s.launch([]*daemon{b}, time.Unix(now, 0))
	if s.inFlight != 0 || len(b.queue) != 1 || !b.reserved[lowPort] || b.totals[explore].Attempted != 0 {
		t.Fatal("probe started before the shared anchor opened")
	}
	// Opening an anchor is a start of its own. The probe stays queued.
	s.results = make(chan result, 1)
	b.queue = []job{{lowPort + 3, explore}}
	b.reserved[lowPort+3] = true
	s.launch([]*daemon{b}, time.Unix(now, 0))
	if s.inFlight != 1 || s.starts != 1 || b.opening != 1 || len(b.queue) != 1 || !b.reserved[lowPort+3] ||
		b.inflight != 0 || b.totals[explore].Attempted != 0 || s.held[anchorKey{g, lowPort + 3}] == nil {
		t.Fatal("anchor did not open as a separate start")
	}
	s.last, b.lastLaunch = time.Time{}, time.Time{}
	s.launch([]*daemon{b}, time.Unix(now+1, 0))
	if s.inFlight != 1 || b.totals[explore].Attempted != 0 {
		t.Fatal("probe started while its anchor was connecting")
	}
	if r := <-s.results; !r.opened || r.err == nil || r.anchor != nil {
		t.Fatal("unexpected anchor result", r)
	}
	delete(s.held, anchorKey{g, lowPort + 3})
	b.ports[1] = quality{at: now - 200, ms: 90}
	b.rank.waiting = []int{lowPort + 1}
	if _, _, _, skip := s.admitAnchor(nil, b, job{lowPort + 1, recheck}, now); !skip || b.ports[1].ms != 0 || len(b.rank.waiting) != 0 {
		t.Fatal("retest without the discovery anchor")
	}
	for p := 0; len(s.held) < anchorLimit; p++ {
		s.held[anchorKey{g, 1024 + p}] = &anchorConn{}
	}
	if _, open, wait, skip := s.admitAnchor(nil, a, job{lowPort + 2, explore}, now); open || !wait || skip || a.anchoring.limited != 1 {
		t.Fatal("exceeded the anchor limit")
	}
	c := anchoredDaemon("c", s.held, now)
	c.link.ip = "100.64.1.3"
	if h, open, wait, _ := s.admitAnchor(nil, c, job{lowPort + 2, explore}, now); h != nil || open || !wait {
		t.Fatal("second group bypassed the global and WAN budgets")
	}
	// An anchor that died since the last sweep admits no probe and voids
	// the port for the whole group.
	clear(s.held)
	dead, server := loopbackAnchor(t)
	server.Close()
	waitDead(t, dead)
	s.held[anchorKey{g, lowPort + 4}] = dead
	a.ports[4], b.ports[4] = quality{at: now - 100, ms: 90}, quality{at: now - 100, ms: 90}
	if _, _, _, skip := s.admitAnchor([]*daemon{a, b}, a, job{lowPort + 4, recheck}, now); !skip || len(s.held) != 0 ||
		a.ports[4].ms != 0 || b.ports[4].ms != 0 || a.anchoring.lost != 1 || b.anchoring.lost != 1 {
		t.Fatal("probe admitted on a dead anchor")
	}
}

// Without its anchor a probe measured nothing. An unreachable anchor
// endpoint backs off like the target. A business handshake can only renew
// a port whose anchor is open.
func TestAnchorFailureIsNotMeasured(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	e := engine{}
	e.held = anchorSet{}
	d := anchoredDaemon("a", e.held, now.Unix())
	g, _ := d.anchorScope()
	causes := []error{syscall.EADDRINUSE, syscall.ECONNREFUSED, syscall.ETIMEDOUT, syscall.EHOSTUNREACH}
	for i, cause := range causes {
		p := lowPort + i
		d.queue = append(d.queue, job{p, explore})
		d.reserved[p] = true
		e.held[anchorKey{g, p}] = &anchorConn{}
		d.opening++
		e.inFlight++
		e.resolved(result{owner: d, port: p, opened: true, err: &net.OpError{Op: "dial", Net: "tcp4", Err: cause}})
		if (d.retryAfter != 0) != (i == len(causes)-1) {
			t.Fatal("wrong backoff after anchor failure", i, d.retryAfter)
		}
	}
	if len(d.queue) != 0 || len(d.reserved) != 0 || len(e.held) != 0 || d.opening != 0 || e.inFlight != 0 ||
		d.anchoring.failed != 4 || d.ready(time.Now().Unix()+10, lowPort) {
		t.Fatal("failed anchor kept its job or skipped cooldown")
	}
	if s := d.totals[explore]; s.Attempted+s.BindError+s.Lost+s.Failed+s.Timeout != 0 {
		t.Fatalf("anchor failures counted as probe results: %+v", s)
	}
	// Another target waiting on the same tuple drops its probe and cools.
	other := anchoredDaemon("b", e.held, now.Unix())
	e.targets = []*daemon{d, other}
	other.queue = []job{{lowPort + 6, explore}}
	other.reserved[lowPort+6] = true
	d.queue = []job{{lowPort + 6, explore}}
	d.reserved[lowPort+6] = true
	e.held[anchorKey{g, lowPort + 6}] = &anchorConn{}
	d.opening++
	e.inFlight++
	e.resolved(result{owner: d, port: lowPort + 6, opened: true, err: syscall.EADDRNOTAVAIL})
	if len(other.queue) != 0 || other.reserved[lowPort+6] || other.ready(time.Now().Unix()+10, lowPort+6) ||
		other.anchoring.failed != 0 || d.anchoring.failed != 5 {
		t.Fatal("failed shared opening left another target's probe queued")
	}
	// The anchor closed or died while the probe was in flight, also during
	// a study.
	dead, server := loopbackAnchor(t)
	server.Close()
	waitDead(t, dead)
	for i, a := range []*anchorConn{{conn: &net.TCPConn{}, closed: true}, dead} {
		studying := i == 1
		d.studying, d.study = studying, &study{choosing: studying}
		d.inflight++
		d.pending[lowPort+8+i] = &attempt{job: job{lowPort + 8 + i, explore}, start: now, done: true, success: true, ms: 80, syn: segment{at: now}, anchor: a}
		if err := d.finish(now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if len(d.rank.seed) != 0 || len(d.totals[explore].RTT) != 0 || len(d.study.seeds) != 0 || d.totals[explore].BindError != i+1 {
			t.Fatal("recorded a probe whose anchor was lost")
		}
	}
	// A study retest on a lost anchor leaves no comparison behind, and a
	// study whose last candidates vanished is done.
	d.studying = true
	d.study = &study{Cycle: studyCycles, assigned: []comparison{{candidate: candidate{Initial: probeValue{Port: lowPort + 10}}}}}
	d.inflight++
	d.pending[lowPort+10] = &attempt{job: job{lowPort + 10, recheck}, start: now, done: true, success: true, ms: 80, syn: segment{at: now}, anchor: dead}
	if err := d.finish(now.Add(time.Second)); err != nil || len(d.study.assigned) != 0 || d.study.Skipped != 1 {
		t.Fatal("study kept a retest on a lost anchor", err)
	}
	d.studying = false
	d.study.waiting = []candidate{{Initial: probeValue{Port: lowPort + 11}}}
	d.forget(lowPort + 11)
	if !d.study.Done {
		t.Fatal("emptied study never finished")
	}
	d.studying, d.study = false, nil
	d.cut = 100
	d.pending[lowPort+4] = &attempt{job: job{lowPort + 4, business}, start: now, done: true, success: true, ms: 70, syn: segment{at: now}}
	d.pending[lowPort+5] = &attempt{job: job{lowPort + 5, business}, start: now, done: true, success: true, ms: 70, syn: segment{at: now}}
	live, _ := loopbackAnchor(t)
	d.held[anchorKey{g, lowPort + 5}] = live
	d.pending[lowPort+5].anchor = live
	if err := d.finish(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if d.ports[4].ms != 0 || d.ports[4].at != 0 || d.ports[5].ms != 70 {
		t.Fatal("business handshake renewed a port without its anchor")
	}
}

type accepted struct {
	port int
	conn net.Conn
}

func acceptInto(l net.Listener, out chan<- accepted, hold bool) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		out <- accepted{c.RemoteAddr().(*net.TCPAddr).Port, c}
		if !hold {
			c.Close()
		}
	}
}

// End to end on loopback: no probe leaves without an anchor from the same
// source port, a second target reuses it and a remote close voids the port.
// Needs CAP_NET_ADMIN for the probe mark.
func TestAnchorOpensBeforeFirstProbe(t *testing.T) {
	listen := func(hold bool) (netip.AddrPort, chan accepted, net.Listener) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		ch := make(chan accepted, 8)
		go acceptInto(l, ch, hold)
		return netip.MustParseAddrPort(l.Addr().String()), ch, l
	}
	first, firstSeen, _ := listen(false)
	second, secondSeen, _ := listen(false)
	anchor, anchorSeen, _ := listen(true)
	refused, _, closed := listen(true)
	closed.Close()
	e := engine{}
	e.parallel, e.results, e.held = 4, make(chan result, 8), anchorSet{}
	target := func(name string, server, anchor netip.AddrPort) *daemon {
		c := config{name: name, floor: 32, mode: "observe", anchor: anchor}
		c.endpoint = endpoint{"lo", server.Addr().String(), int(server.Port())}
		d := newDaemon(c, link{index: 1, ip: "127.0.0.1"}, time.Now().Unix())
		d.held, d.round = e.held, newSamples()
		e.targets = append(e.targets, d)
		return d
	}
	down, a, b := target("down", first, refused), target("a", first, anchor), target("b", second, anchor)
	port := lowPort + rand.IntN(lastPort-lowPort)
	// Run the anchor start, if any, and then the probe.
	probe := func(d *daemon) result {
		t.Helper()
		d.queue = []job{{port, explore}}
		d.reserved[port] = true
		for {
			e.last, e.awaiting, d.lastLaunch = time.Time{}, nil, time.Time{}
			e.launch([]*daemon{d}, time.Now())
			if e.inFlight != 1 {
				t.Fatal("nothing started")
			}
			r := <-e.results
			if errors.Is(r.err, syscall.EPERM) {
				t.Skip("probe socket options need CAP_NET_ADMIN")
			}
			e.resolved(r)
			if !r.opened || r.err != nil {
				return r
			}
		}
	}
	seen := func(ch chan accepted) accepted {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(100 * time.Millisecond):
			return accepted{}
		}
	}
	if r := probe(down); !r.opened || !errors.Is(r.err, syscall.ECONNREFUSED) || len(e.held) != 0 || len(down.queue) != 0 ||
		down.anchoring.failed != 1 || seen(firstSeen).port != 0 {
		t.Fatal("probe sent without an anchor", r.err)
	}
	g, _ := a.anchorScope()
	r := probe(a)
	server := seen(anchorSeen)
	if r.err != nil || server.port != port || seen(firstSeen).port != port || a.anchoring.opened != 1 {
		t.Fatal("first probe without its anchor", r.err)
	}
	held := e.held[anchorKey{g, port}]
	if held == nil || !held.alive() || !a.anchorLive(port) {
		t.Fatal("anchor not kept after the probe")
	}
	if r := probe(b); r.err != nil || seen(secondSeen).port != port || seen(anchorSeen).port != 0 || e.held[anchorKey{g, port}] != held {
		t.Fatal("second target did not share the anchor", r.err)
	}
	if err := a.finish(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.totals[explore].BindError != 0 || a.totals[explore].Attempted != 1 {
		t.Fatalf("anchored probe counted as unmeasured: %+v", a.totals[explore])
	}
	// The anchor server goes away: both targets forget the port.
	now := time.Now().Unix()
	for _, v := range []*daemon{a, b} {
		v.ports[port-lowPort] = quality{at: now, ms: 1}
	}
	server.conn.Close()
	waitDead(t, held)
	e.checkAnchors(now)
	if len(e.held) != 0 || a.ports[port-lowPort].ms != 0 || b.ports[port-lowPort].ms != 0 || a.anchoring.lost != 1 || b.anchoring.lost != 1 {
		t.Fatal("measurement kept after anchor loss")
	}
}

// The anchor protocol carries no data. A banner must not hide a later close.
func TestAnchorDataDoesNotHideClose(t *testing.T) {
	a, server := loopbackAnchor(t)
	if _, err := server.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if !a.alive() || !a.alive() {
		t.Fatal("banner ended the anchor")
	}
	server.Write([]byte("bye"))
	server.Close()
	waitDead(t, a)
}
