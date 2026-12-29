// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"cmp"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"ecmp-optimizer/internal/anchorcfg"
)

type anchorResources struct {
	fdUsed, fdLimit  int
	conntrack, ctMax int64
	socketKiB        *int64
	objectBytes      int64
}

// These slab object sizes are constant for the running kernel. Read them
// only after the first opt-in. Buffers and allocator overhead are separate.
var anchorObjectSize = sync.OnceValue(func() int64 {
	tcp := number(read("/sys/kernel/slab/TCP/object_size"))
	inode := number(read("/sys/kernel/slab/sock_inode_cache/object_size"))
	if tcp <= 0 || inode <= 0 {
		return 0
	}
	return tcp + inode
})

func anchorUsage(h *health) anchorResources {
	r := anchorResources{conntrack: h.Conntrack, ctMax: h.Limit, objectBytes: anchorObjectSize()}
	var lim syscall.Rlimit
	files, err := os.ReadDir("/proc/self/fd")
	if err == nil && syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil {
		r.fdUsed = len(files) - 1 // directory used for this count
		r.fdLimit = int(min(lim.Cur, 1<<30))
	}
	for _, line := range strings.Split(read("/proc/net/sockstat"), "\n") {
		if strings.HasPrefix(line, "TCP:") {
			if _, mem, ok := strings.Cut(line, " mem "); ok {
				if pages, err := strconv.ParseInt(strings.TrimSpace(mem), 10, 64); err == nil && pages >= 0 {
					kib := pages * int64(os.Getpagesize()/1024)
					r.socketKiB = &kib
				}
			}
		}
	}
	return r
}

// Each tick enforces a ceiling on *all* groups, including connecting sockets.
// Reserve descriptors for probes, ubus and nft helpers. The memory margin is
// conservative admission headroom, not an estimate of actual TCP memory use.
func (r anchorResources) ceiling(h *health, held, limit int) (int, string) {
	if r.fdLimit <= 0 {
		return 0, "fd"
	}
	reason := ""
	reduce := func(n int, why string) {
		if n < limit {
			limit, reason = max(0, n), why
		}
	}
	reduce(held+r.fdLimit-r.fdUsed-32, "fd")
	if r.ctMax <= 0 || r.conntrack*100 >= r.ctMax*60 {
		reduce(0, "conntrack")
	} else {
		reduce(held+int(r.ctMax*60/100-r.conntrack)-32, "conntrack")
	}
	if h.AvailableKiB <= h.MemoryWarnKiB || max(h.RSSKiB, h.ServiceRSSKiB) >= 24*1024 {
		reduce(0, "memory")
	} else {
		reduce(held+int((h.AvailableKiB-h.MemoryWarnKiB)/64), "memory")
	}
	return limit, reason
}

type anchorBudget struct {
	anchorResources
	limit, total, demand int
	members              []*daemon
	reason               string
}

// Round-robin water filling across distinct sockets, not target names.
// Rotate when there are more groups than slots. A full turn spans a normal
// learning interval, long enough to retain the discovery for its retest.
func distributeAnchors(groups []anchorGroup, budgets map[anchorGroup]*anchorBudget, total, wan int, round int64) {
	if len(groups) == 0 {
		return
	}
	used := map[string]int{}
	start := int(round % int64(len(groups)))
	for total > 0 {
		before := total
		for i := 0; i < len(groups) && total > 0; i++ {
			g := groups[(start+i)%len(groups)]
			b := budgets[g]
			if b.limit >= b.demand || used[g.device] >= wan {
				continue
			}
			b.limit++
			used[g.device]++
			total--
		}
		if before == total {
			break
		}
	}
}

func (d *daemon) anchorLimits() anchorcfg.Limits {
	if d.cfg.anchorLimits.Global == 0 {
		return anchorcfg.Limits{Global: anchorcfg.DefaultGlobal, WAN: anchorcfg.DefaultWAN}
	}
	return d.cfg.anchorLimits
}

func (d *daemon) anchorQuota() int {
	if b := d.anchoring.budget; b != nil {
		return b.limit
	}
	l := d.anchorLimits()
	return min(anchorLimit, l.Global, l.WAN)
}

func (d *daemon) inventoryGoal() int {
	if !d.cfg.anchor.IsValid() {
		return d.stock.Target
	}
	return min(d.stock.Target, max(1, d.anchorQuota()*3/4))
}

func (d *daemon) anchorWarming() bool {
	return !d.cfg.anchor.IsValid() || d.anchorQuota() > 0 && d.initial < 96 && d.anchoring.reason == ""
}

func (e *engine) planAnchors(now int64, guard string) {
	var groups []anchorGroup
	var limits anchorcfg.Limits
	var budgets map[anchorGroup]*anchorBudget
	for _, d := range e.targets {
		g, ok := d.anchorScope()
		if !ok {
			continue
		}
		if budgets == nil {
			limits = d.anchorLimits()
			budgets = map[anchorGroup]*anchorBudget{}
		}
		b := budgets[g]
		if b == nil {
			b = &anchorBudget{}
			budgets[g] = b
			groups = append(groups, g)
		}
		d.anchoring.budget = b
		b.members = append(b.members, d)
		if now >= d.retryAfter || d.anchoring.reason == "" {
			want := max(96, d.stock.Target*2+32)
			if s := d.study; s != nil && !s.Done && now >= s.start {
				// A study needs 96 fresh slots in addition to normal stock.
				// The same group, WAN and device ceilings still apply.
				want = max(want, 96+d.stock.Target)
			}
			b.demand = max(b.demand, min(anchorLimit, want))
		}
		if d.anchoring.reason == "capacity" && now >= d.anchoring.next {
			d.anchoring.reason = ""
		}
	}
	if len(groups) == 0 {
		return
	}
	usage := anchorUsage(&e.system)
	connected := 0
	for _, a := range e.held {
		if a.conn != nil {
			connected++
		}
	}
	total, why := usage.ceiling(&e.system, connected, limits.Global)
	// Do not immediately refill sockets released under resource pressure.
	if guard != "" {
		total, why = 0, "paused"
		if guard == "conntrack" || guard == "memory" {
			why = guard
		}
	}
	distributeAnchors(groups, budgets, total, limits.WAN, max(int64(0), now-e.started)/interval)
	for g, b := range budgets {
		b.anchorResources, b.total, b.reason = usage, total, why
		n := e.held.count(g)
		if n > b.limit {
			e.trimGroup(g, b.limit, now)
		} else if n == b.limit && n > 1 {
			e.reserveLearning(g, b.limit, now)
		}
	}
	for _, d := range e.targets {
		if c := d.anchoring.check; c.running() {
			if guard != "" || d.anchorQuota() == 0 {
				c.stop(now, "resource")
			} else if now > c.deadline {
				c.stop(now, "timeout")
			}
		}
	}
}

// A full group can otherwise retain excess spare ports for their whole TTL.
// Retire the oldest surplus spares before the next learning wave. Never
// revoke an issued slot, study sample, pending retest or another target's work.
func (e *engine) reserveLearning(g anchorGroup, limit int, now int64) {
	protected := map[int]bool{}
	spares := map[int]int64{}
	for _, d := range e.targets {
		if other, _ := d.anchorScope(); other != g {
			continue
		}
		if d.batchOpen || d.opening > 0 || d.inflight > 0 {
			return
		}
		for _, p := range d.rank.waiting {
			protected[p] = true
		}
		if c := d.anchoring.check; c.running() {
			protected[c.port] = true
		}
		if s := d.study; s != nil {
			for _, v := range s.waiting {
				protected[v.Initial.Port] = true
			}
		}
		for k := range e.held {
			if k.anchorGroup != g {
				continue
			}
			p := k.port
			if d.reserved[p] || d.pending[p] != nil {
				protected[p] = true
			}
			if q := d.ports[p-lowPort]; q.good(now) {
				spares[p] = max(spares[p], q.at)
			}
		}
	}
	reserve := min(16, max(1, limit/8))
	if len(spares) <= limit-reserve {
		return
	}
	var available []int
	for p := range spares {
		if !protected[p] {
			available = append(available, p)
		}
	}
	slices.SortFunc(available, func(a, b int) int { return cmp.Compare(spares[a], spares[b]) })
	for _, p := range available[:min(len(available), len(spares)-(limit-reserve))] {
		for _, d := range e.targets {
			if other, _ := d.anchorScope(); other == g {
				d.unanchor(p, now)
			}
		}
	}
}

// Shrink before publishing. Invalidate first, withdraw unspent keys by nft
// transaction, then close the sockets in releaseAnchors. No business
// connection or Conntrack entry is modified.
func (e *engine) trimGroup(g anchorGroup, limit int, now int64) {
	var ports []int
	priority := map[int]int{}
	for k, a := range e.held {
		if k.anchorGroup != g || a.retiring {
			continue
		}
		ports = append(ports, k.port)
		if a.conn == nil {
			priority[k.port] = 1
		}
	}
	if len(ports) <= limit {
		return
	}
	for _, d := range e.targets {
		if other, _ := d.anchorScope(); other != g {
			continue
		}
		for _, p := range ports {
			if d.ports[p-lowPort].good(now) {
				priority[p] = max(priority[p], 3)
			}
			if d.pending[p] != nil {
				priority[p] = max(priority[p], 2)
			}
		}
		for _, p := range d.slots[d.head:] {
			priority[p] = 4
		}
		if c := d.anchoring.check; c.running() {
			priority[c.port] = 5
		}
	}
	slices.SortFunc(ports, func(a, b int) int { return cmp.Or(cmp.Compare(priority[b], priority[a]), cmp.Compare(a, b)) })
	for _, p := range ports[limit:] {
		e.held[anchorKey{g, p}].retiring = true
		for _, d := range e.targets {
			if other, _ := d.anchorScope(); other == g {
				d.unanchor(p, now)
				d.anchoring.limited++
			}
		}
	}
}

func (d *daemon) anchorRoom() int {
	g, _ := d.anchorScope()
	wan, group := 0, 0
	for k := range d.held {
		if k.device == g.device {
			wan++
		}
		if k.anchorGroup == g {
			group++
		}
	}
	l := d.anchorLimits()
	total := l.Global
	if b := d.anchoring.budget; b != nil {
		total = b.total
	}
	return max(0, min(total-len(d.held), l.WAN-wan, d.anchorQuota()-group))
}

func (d *daemon) limited(now int64) {
	a := &d.anchoring
	if a.next <= now {
		a.limited++
		a.next = now + 15
	}
	a.reason = "capacity"
}

// Start from pool.candidates, never from the socket list. This preserves the
// target's stock, exclusions, busy ports and cooldown even for a shared WAN.
func (d *daemon) chooseFresh(fresh []int, n int) []int {
	if n == 0 {
		return nil
	}
	shuffle(fresh)
	g, ok := d.anchorScope()
	if !ok {
		return fresh[:min(n, len(fresh))]
	}
	used := 0
	for i, p := range fresh {
		if d.pending[p] != nil || d.probes[p] != 0 {
			continue
		}
		if a := d.held[anchorKey{g, p}]; a != nil && !a.retiring && a.conn != nil {
			fresh[used], fresh[i] = p, fresh[used]
			used++
			if used == n {
				return fresh[:n]
			}
		}
	}
	room := d.anchorRoom()
	delayed := d.anchoring.deferred
	for len(delayed) > 0 && room > 0 && used < n {
		p := delayed[0]
		delayed = delayed[1:]
		if d.pending[p] != nil || d.probes[p] != 0 || d.held[anchorKey{g, p}] != nil {
			continue
		}
		if idx := slices.Index(fresh[used:], p); idx >= 0 {
			fresh[used], fresh[used+idx] = p, fresh[used]
			used++
			room--
		}
	}
	d.anchoring.deferred = delayed
	for _, p := range fresh[used:] {
		if used == n || room == 0 {
			break
		}
		if d.pending[p] == nil && d.probes[p] == 0 && d.held[anchorKey{g, p}] == nil {
			fresh[used] = p
			used++
			room--
		}
	}
	return fresh[:used]
}

// The scheduler may plan work for two targets before either starts. Shared
// sockets take precedence, then ports delayed by a competing reservation.
func (d *daemon) deferDiscovery(j job) {
	delete(d.reserved, j.Port)
	if !d.studying && len(d.anchoring.deferred) < 96 && !slices.Contains(d.anchoring.deferred, j.Port) {
		d.anchoring.deferred = append(d.anchoring.deferred, j.Port)
	}
}
