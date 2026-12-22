// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// An upstream NAT with endpoint-independent mapping keeps the public port of
// an internal port only while one of its sessions lives. A closed probe loses
// it within seconds, long before the port can be retested or issued. An
// anchor is an idle connection from the same source port to a separate
// endpoint. It opens before the first probe and stays while any measurement
// of the port can still be used, so later connections keep the measured
// public port. Losing it voids the measurement.

// Bound idle connections, Conntrack entries and upstream mappings for each
// egress address and anchor endpoint.
const anchorLimit = 256

type anchorGroup struct {
	device, local string
	remote        netip.AddrPort
}

type anchorKey struct {
	anchorGroup
	port int
}

// The first probe of a port waits while its anchor connects. Until that
// result arrives conn is nil and no probe may use the key.
type anchorConn struct {
	conn             *net.TCPConn
	closed, retiring bool
	public           netip.AddrPort
	mode, key        string
}

// Targets on the same egress address and anchor endpoint share connections.
// A second connection from the same port would repeat the 5-tuple.
type anchorSet map[anchorKey]*anchorConn

type anchorStats struct {
	opened, failed, lost, limited int
	reason                        string
	next                          int64
	streak                        int
	budget                        *anchorBudget
	check                         *mappingCheck
	before                        *gainSummary
	deferred                      []int
}

func (d *daemon) anchorScope() (anchorGroup, bool) {
	return anchorGroup{d.cfg.device, d.link.ip, d.cfg.anchor}, d.cfg.anchor.IsValid()
}

func anchoredKind(kind string) bool { return kind == explore || kind == recheck }

// A measurement remains usable only while the anchor it used is open.
func (d *daemon) anchorLive(port int) bool {
	g, ok := d.anchorScope()
	if !ok {
		return true
	}
	a := d.held[anchorKey{g, port}]
	return a != nil && a.conn != nil && !a.closed && !a.retiring
}

func (s anchorSet) count(g anchorGroup) int {
	n := 0
	for k := range s {
		if k.anchorGroup == g {
			n++
		}
	}
	return n
}

func dialAnchor(w link, device string, remote netip.AddrPort, port int) (*net.TCPConn, error) {
	d := net.Dialer{
		Timeout:   2 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(w.ip), Port: port},
		// Keep the upstream session active and notice a silent loss.
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3},
		Control:         probeSocket(device),
	}
	c, err := d.Dial("tcp4", remote.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// Read without blocking and discard any data, so a banner cannot hide a
// later end of stream. A reset or keepalive timeout also ends the anchor.
func (a *anchorConn) alive() bool {
	raw, err := a.conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Read(func(fd uintptr) bool {
		var b [512]byte
		for range 16 {
			n, _, e := syscall.Recvfrom(int(fd), b[:], syscall.MSG_DONTWAIT)
			if e == nil && n > 0 {
				continue
			}
			ok = e == syscall.EAGAIN || e == syscall.EINTR
			return true
		}
		// A streaming service is not an idle anchor. Do not drain an
		// unbounded response or keep a FIN hidden behind its data.
		return true
	})
	return err == nil && ok
}

// Reset instead of FIN: no TIME_WAIT blocks the 5-tuple and both sides
// release the upstream session promptly.
func (a *anchorConn) close() {
	a.closed = true
	if a.conn != nil {
		a.conn.SetLinger(0)
		a.conn.Close()
	}
}

// Ports whose measurements may still be used: queued or pending probes,
// discoveries awaiting a retest, inventory and published keys.
func (d *daemon) anchorWanted(now int64, want map[int]bool) {
	if c := d.anchoring.check; c.running() {
		want[c.port] = true
	}
	for _, j := range d.queue {
		if anchoredKind(j.Kind) {
			want[j.Port] = true
		}
	}
	for p, a := range d.pending {
		if anchoredKind(a.Kind) {
			want[p] = true
		}
	}
	for _, v := range d.rank.seed {
		want[v.port] = true
	}
	for _, v := range d.rank.retest {
		want[v.port] = true
	}
	// Expiry is pruned while scheduling, which a resource pause suspends.
	for _, p := range d.rank.waiting {
		if now-d.ports[p-lowPort].at < ttl-45 {
			want[p] = true
		}
	}
	for i, q := range d.ports {
		if q.good(now) {
			want[lowPort+i] = true
		}
	}
	for _, p := range d.slots[d.head:] {
		if p != 0 {
			want[p] = true
		}
	}
	if s := d.study; s != nil {
		if s.choosing {
			// Seeds matter only until the discovery round is graded.
			for _, v := range s.seeds {
				want[v.Port] = true
			}
		}
		for _, c := range s.waiting {
			if now-c.Initial.At/1000 < ttl-45 {
				want[c.Initial.Port] = true
			}
		}
		for _, z := range s.assigned {
			want[z.Initial.Port] = true
		}
	}
}

// Drop discoveries and study candidates of a port without grading them.
func (d *daemon) forget(port int) {
	if port < lowPort || port > lastPort {
		return
	}
	var x excludedPorts
	x.mask[port-lowPort], x.count = true, 1
	d.rank.exclude(&x)
	if s := d.study; s != nil {
		s.remove(&x)
		// The last candidates may vanish between study batches.
		if s.Cycle >= studyCycles && !d.studying && len(s.waiting) == 0 && len(s.assigned) == 0 {
			s.Done = true
		}
	}
}

// The upstream mapping of a port without its anchor is unknown. Forget the
// measurement and let the port return as a fresh candidate after cooldown.
func (d *daemon) unanchor(port int, now int64) {
	if port < lowPort || port > lastPort {
		return
	}
	d.forget(port)
	delete(d.anchors, port)
	if c := d.anchoring.check; c.running() && c.port == port {
		c.stop(now, "lost")
	}
	for i := 0; i < len(d.queue); i++ {
		if d.queue[i].Port == port {
			d.queue = append(d.queue[:i], d.queue[i+1:]...)
			delete(d.reserved, port)
			i--
		}
	}
	q := &d.ports[port-lowPort]
	q.ms, q.at = 0, 0
	d.mark(port, now+cooldown)
}

// Decide whether a probe may start now. The first probe of a port opens its
// anchor as a separate start and stays queued. A retest is only meaningful
// on the anchor of the discovery. Wait while the anchor connects; skip drops
// the job.
func (s *scheduler) admitAnchor(ds []*daemon, d *daemon, j job, now int64) (a *anchorConn, open, wait, skip bool) {
	g, ok := d.anchorScope()
	if !ok || !anchoredKind(j.Kind) {
		return nil, false, false, false
	}
	key := anchorKey{g, j.Port}
	a = s.held[key]
	switch {
	case a != nil && a.retiring:
		d.unanchor(j.Port, now)
		return nil, false, false, true
	case a != nil && a.conn == nil:
		return a, false, true, false
	case a != nil && !a.alive():
		s.lose(ds, key, now)
		return nil, false, false, true
	case a != nil:
		return a, false, false, false
	case j.Kind == recheck:
		d.unanchor(j.Port, now)
		return nil, false, false, true
	case d.anchorRoom() == 0:
		d.limited(now)
		return nil, false, true, false
	}
	a = &anchorConn{mode: d.cfg.anchorMode, key: d.cfg.anchorKey}
	s.held[key] = a
	return a, true, false, false
}

// Every member of a group sees the same health failures. Local bind
// conflicts cool one tuple and are not evidence against the endpoint.
func (d *daemon) anchorFailed(reason string, now int64) {
	a := &d.anchoring
	a.reason = reason
	a.streak++
	if a.streak >= 3 || reason == "key" {
		d.retryAfter = max(d.retryAfter, now+interval)
		a.streak = 0
	}
}

// A completed probe on a live anchor breaks the failure streak for the
// entire group. Never lift an existing cooldown or a peer's capacity limit.
func (d *daemon) anchorSucceeded(now int64) {
	members := []*daemon{d}
	if b := d.anchoring.budget; b != nil && len(b.members) != 0 {
		members = b.members
	}
	for _, m := range members {
		a := &m.anchoring
		a.streak = 0
		if now >= m.retryAfter && (m == d || a.reason == "endpoint") {
			a.reason = ""
		}
	}
}

func (e *engine) resolveAnchor(r result) {
	d := r.owner
	d.opening--
	g, _ := d.anchorScope()
	key := anchorKey{g, r.port}
	a := e.held[key]
	if a == nil || r.expected != nil && a != r.expected || a.conn != nil || a.closed || a.retiring {
		if r.anchor != nil {
			r.anchor.Close()
		}
		if a != nil && a == r.expected && a.retiring {
			delete(e.held, key)
		}
		return
	}
	now := time.Now().Unix()
	if r.err != nil {
		delete(e.held, key)
		d.anchoring.failed++
		fail := func(other *daemon) {
			other.unanchor(r.port, now)
			if !errors.Is(r.err, syscall.EADDRINUSE) && !errors.Is(r.err, syscall.EADDRNOTAVAIL) {
				reason := "endpoint"
				if errors.Is(r.err, errAnchorKey) {
					reason = "key"
				}
				other.anchorFailed(reason, now)
			}
		}
		fail(d)
		for _, other := range e.targets {
			if h, ok := other.anchorScope(); ok && h == g && other != d {
				fail(other)
			}
		}
		return
	}
	a.conn, a.public = r.anchor, r.public
	d.anchoring.opened++
	// A successful handshake alone is insufficient. A listener that accepts
	// and immediately closes must still trip the shared circuit breaker.
}

// Close a lost anchor and void the port in every target of its group.
func (s *scheduler) lose(ds []*daemon, key anchorKey, now int64) {
	if a := s.held[key]; a != nil {
		a.close()
	}
	delete(s.held, key)
	for _, d := range ds {
		if g, ok := d.anchorScope(); ok && g == key.anchorGroup {
			d.anchoring.lost++
			d.anchorFailed("endpoint", now)
			d.unanchor(key.port, now)
		}
	}
}

// Before publishing, void every measurement that depended on a lost anchor.
func (e *engine) checkAnchors(now int64) {
	if len(e.held) == 0 {
		return
	}
	for key, a := range e.held {
		// Credential or protocol changes cannot inherit an old connection.
		if !slices.ContainsFunc(e.targets, func(d *daemon) bool {
			g, ok := d.anchorScope()
			return ok && g == key.anchorGroup && a.mode == d.cfg.anchorMode && a.key == d.cfg.anchorKey
		}) {
			a.close()
			delete(e.held, key)
			continue
		}
		if a.conn != nil && !a.alive() {
			e.lose(e.targets, key, now)
		}
	}
}

// After scheduling, close anchors that no target in the group still needs.
func (e *engine) releaseAnchors(now int64) {
	if len(e.held) == 0 {
		return
	}
	want := map[anchorGroup]map[int]bool{}
	for _, d := range e.targets {
		if g, ok := d.anchorScope(); ok {
			if want[g] == nil {
				want[g] = map[int]bool{}
			}
			d.anchorWanted(now, want[g])
		}
	}
	for key, a := range e.held {
		if a.conn != nil && (a.retiring || !want[key.anchorGroup][key.port]) {
			a.close()
			delete(e.held, key)
			// Expired entries must not be retested on a later anchor.
			for _, d := range e.targets {
				if g, ok := d.anchorScope(); ok && g == key.anchorGroup {
					d.forget(key.port)
				}
			}
		}
	}
}

func (e *engine) closeAnchors() {
	for key, a := range e.held {
		a.close()
		delete(e.held, key)
	}
}

// Pin the anchor to its local port, as the probe rule does for the target.
// Otherwise a tuple clash could move it to another public mapping.
func anchorRule(g anchorGroup) string {
	return fmt.Sprintf("add rule %s isolate oifname %q ip daddr %s tcp dport %d meta iif 0 meta mark %d ip saddr %s counter snat to %s : tcp sport\n",
		table, g.device, g.remote.Addr(), g.remote.Port(), probeMark, g.local, g.local)
}
