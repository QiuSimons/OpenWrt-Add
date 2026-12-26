// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ecmp-optimizer/internal/anchorcfg"
)

func TestAnchorExplicitOptIn(t *testing.T) {
	const head = "ecmp_optimizer.main=service\necmp_optimizer.main.enabled='1'\necmp_optimizer.main.stock='32'\n"
	raw := head + uciTarget("site", "192.0.2.1", "443", "192.0.2.2:34125")
	echo := "ecmp_optimizer.site.anchor_mode='echo'\necmp_optimizer.site.anchor_check='192.0.2.3:34126'\n"
	for _, value := range []string{"", "0", "true"} {
		legacy := strings.Replace(raw, "site.anchor_enabled='1'", "site.anchor_enabled='"+value+"'", 1)
		cfg, err := parseConfig(legacy + echo)
		if err != nil || len(cfg.targets) != 1 || cfg.targets[0].anchor.IsValid() || cfg.targets[0].anchorCheck.IsValid() {
			t.Fatal("implicit activation", err)
		}
		d := newDaemon(cfg.targets[0], link{ip: "100.64.0.1"}, 1)
		e := engine{targets: []*daemon{d}}
		e.planAnchors(10, "")
		d.schedule(10, nil, []int{lowPort}, 0)
		if d.anchoring.budget != nil || e.held != nil || d.status(10)["anchor"] != nil || len(d.queue) != 1 ||
			e.startAnchorCheck(d, 10) != "invalid_request" {
			t.Fatal("CGNAT address or old field enabled anchoring")
		}
		if a, open, wait, skip := e.admitAnchor(e.targets, d, d.queue[0], 10); a != nil || open || wait || skip {
			t.Fatal("old probe path changed")
		}
	}
	cfg, err := parseConfig(raw + echo)
	if err != nil || cfg.targets[0].anchorMode != "echo" || cfg.targets[0].anchorLimits != (anchorcfg.Limits{Global: 256, WAN: 128}) {
		t.Fatal(err, cfg)
	}
	for _, bad := range []string{
		raw + echo + "ecmp_optimizer.main.anchor_limit='7'\n",
		raw + echo + "ecmp_optimizer.main.anchor_wan_limit='513'\n",
		raw + echo + "ecmp_optimizer.site.anchor_key='../unsafe'\n",
		raw + echo + uciTarget("conflict", "192.0.2.3", "34126", ""),
		raw + echo + uciTarget("share", "192.0.2.1", "444", "192.0.2.2:34125"),
		raw + echo + uciTarget("check", "192.0.2.1", "444", "192.0.2.3:34126"),
	} {
		if _, err := parseConfig(bad); err == nil {
			t.Fatal("invalid anchor budget or tuple accepted", bad)
		}
	}
}

func TestAnchorBudgetFairness(t *testing.T) {
	var gs []anchorGroup
	bs := map[anchorGroup]*anchorBudget{}
	for i, dev := range []string{"wan0", "wan0", "wan1", "wan1", "wan1"} {
		g := anchorGroup{dev, "100.64.0.1", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 34125+uint16(i))}
		gs = append(gs, g)
		bs[g] = &anchorBudget{demand: 96}
	}
	distributeAnchors(gs, bs, 22, 12, 0)
	if bs[gs[0]].limit != 5 || bs[gs[1]].limit != 5 || bs[gs[2]].limit != 4 || bs[gs[3]].limit != 4 || bs[gs[4]].limit != 4 {
		t.Fatal("groups did not share both limits fairly")
	}
	seen := map[anchorGroup]int{}
	for i := range gs {
		for _, b := range bs {
			b.limit = 0
		}
		distributeAnchors(gs, bs, 2, 1, int64(i))
		for g, b := range bs {
			seen[g] += b.limit
		}
	}
	for _, g := range gs {
		if seen[g] == 0 {
			t.Fatal("oversubscription starved", g)
		}
	}
	h := health{MemoryWarnKiB: 65536, AvailableKiB: 130000}
	r := anchorResources{fdLimit: 64, fdUsed: 26, ctMax: 4096, conntrack: 10}
	if n, why := r.ceiling(&h, 8, 256); n != 14 || why != "fd" {
		t.Fatal(n, why)
	}
	r.conntrack = 2500
	if n, why := r.ceiling(&h, 8, 256); n != 0 || why != "conntrack" {
		t.Fatal(n, why)
	}
	r.conntrack, h.AvailableKiB = 120, 60000
	if n, why := r.ceiling(&h, 8, 256); n != 0 || why != "memory" {
		t.Fatal(n, why)
	}
}

func TestAnchorSharesOnlyEligiblePorts(t *testing.T) {
	const now = int64(1000000)
	e := engine{}
	e.held = anchorSet{}
	d := anchoredDaemon("site", e.held, now)
	d.anchoring.budget = &anchorBudget{limit: 5, total: 5}
	g, _ := d.anchorScope()
	e.targets = []*daemon{d}
	for i := range 5 {
		a, _ := loopbackAnchor(t)
		e.held[anchorKey{g, lowPort + i}] = a
	}
	d.mark(lowPort, now+1)
	d.busy = map[int]bool{lowPort + 1: true}
	d.excluded = &excludedPorts{count: 1}
	d.excluded.mask[2] = true
	d.reserved[lowPort+3] = true
	_, fresh := d.candidates(now)
	if got := d.chooseFresh(fresh, 32); !slices.Equal(got, []int{lowPort + 4}) {
		t.Fatal("shared port bypassed constraints", got)
	}
	d.queue = []job{{lowPort + 8, explore}, {lowPort + 9, explore}}
	d.reserved[lowPort+8], d.reserved[lowPort+9] = true, true
	e.parallel = 4
	e.launch(e.targets, time.Unix(now, 0))
	if e.starts != 0 || d.initial != 0 || len(d.queue) != 0 || len(d.anchoring.deferred) != 2 || d.reserved[lowPort+9] {
		t.Fatal("capacity was charged as a measurement or lost the work")
	}
	e.trimGroup(g, 3, now)
	e.releaseAnchors(now)
	_, fresh = d.candidates(now)
	got := d.chooseFresh(fresh, 2)
	if !slices.Equal(got, []int{lowPort + 8, lowPort + 9}) {
		t.Fatal("did not retry deferred ports", got)
	}
}

func TestAnchorManualMappingEvidence(t *testing.T) {
	const start = int64(1000000)
	for _, outcome := range []string{"changed", "consistent", "lost", "private"} {
		t.Run(outcome, func(t *testing.T) {
			e := engine{}
			e.held = anchorSet{}
			d := anchoredDaemon("site", e.held, start)
			e.targets = []*daemon{d}
			d.cfg.anchorMode = "echo"
			d.cfg.anchorCheck = netip.MustParseAddrPort("192.0.2.3:34126")
			g, _ := d.anchorScope()
			a, _ := loopbackAnchor(t)
			a.public = netip.MustParseAddrPort("11.0.0.8:42010")
			k := anchorKey{g, lowPort}
			e.held[k] = a
			if d.checkDue(start) || e.startAnchorCheck(d, start) != "" || e.startAnchorCheck(d, start) != "busy" {
				t.Fatal("manual check admission")
			}
			c := d.anchoring.check
			e.releaseAnchors(start)
			if e.held[k] != a {
				t.Fatal("released during verification")
			}
			for i, offset := range []int64{0, 130, 300} {
				now := start + offset
				if !d.checkDue(now) || d.checkDue(now-1) {
					t.Fatal("wrong interval", c.Next)
				}
				p := a.public
				if i == 2 {
					switch outcome {
					case "lost":
						e.held[k], _ = loopbackAnchor(t)
					case "changed":
						p = netip.MustParseAddrPort("11.0.0.8:42011")
					case "private":
						p = netip.MustParseAddrPort("100.64.1.2:42010")
					}
				}
				d.opening++
				e.resolveCheck(result{owner: d, port: k.port, check: c, public: p}, now)
			}
			if outcome == "lost" || outcome == "private" {
				if c.State != "unknown" || c.Reason == "" {
					t.Fatal(c)
				}
			} else if c.State != outcome || c.Completed != 3 || (c.Matched == 3) != (outcome == "consistent") {
				t.Fatal(c)
			}
			if e.startAnchorCheck(d, start+301) != "cooldown" || c.Next != start+300+cooldown {
				t.Fatal("check can restart before its cooldown")
			}
			if d.anchorStatus()["business_reuse"] != "unknown" || d.businessGain() != nil {
				t.Fatal("inferred business result from independent echoes")
			}
		})
	}
}

func TestAnchorBusinessCannotRenewOnReplacement(t *testing.T) {
	now := time.Unix(1000000, 0)
	d := anchoredDaemon("site", anchorSet{}, now.Unix())
	g, _ := d.anchorScope()
	k := anchorKey{g, lowPort}
	d.held[k], _ = loopbackAnchor(t)
	d.cut = 100
	d.packet(segment{port: lowPort, at: now, seq: 100})
	d.held[k], _ = loopbackAnchor(t)
	d.packet(segment{port: lowPort, at: now.Add(50 * time.Millisecond), seq: 100, ack: true})
	if err := d.finish(now.Add(time.Second)); err != nil || d.ports[0].ms != 0 || d.totals[business].Connected != 1 {
		t.Fatal("stale handshake repopulated stock", err)
	}
}

func TestAnchorSharedRecovery(t *testing.T) {
	now := time.Unix(1000000, 0)
	e := engine{}
	e.held = anchorSet{}
	a, b := anchoredDaemon("a", e.held, now.Unix()), anchoredDaemon("b", e.held, now.Unix())
	e.targets = []*daemon{a, b}
	e.system = health{Limit: 8192, AvailableKiB: 256 * 1024}
	e.planAnchors(now.Unix(), "")
	g, _ := a.anchorScope()
	conn, _ := loopbackAnchor(t)
	e.held[anchorKey{g, lowPort}] = conn
	for range 2 {
		a.anchorFailed("endpoint", now.Unix())
		b.anchorFailed("endpoint", now.Unix())
	}
	a.inflight++
	a.pending[lowPort] = &attempt{job: job{lowPort, explore}, start: now, syn: segment{at: now},
		done: true, success: true, ms: 20, anchor: conn}
	if err := a.finish(now.Add(time.Second)); err != nil || b.anchoring.streak != 0 || b.anchoring.reason != "" {
		t.Fatal("a valid probe did not clear the shared failure streak", err)
	}
	b.anchorFailed("endpoint", now.Unix()+2)
	if b.retryAfter != 0 {
		t.Fatal("separate failures tripped the circuit breaker")
	}
}

func TestAnchorStudyRoom(t *testing.T) {
	const now = int64(1000000)
	e := engine{}
	e.held = anchorSet{}
	d := anchoredDaemon("site", e.held, now)
	e.targets = []*daemon{d}
	e.system = health{Limit: 8192, AvailableKiB: 256 * 1024}
	d.configureStudy(true, now)
	e.planAnchors(now, "")
	if d.anchoring.budget.demand < 96+d.stock.Target {
		t.Fatal("study cannot fit alongside ordinary stock")
	}
	d.anchoring.budget.limit = 64
	_, fresh := d.candidates(now)
	d.studyBatch(now, fresh)
	if d.study.Cycle != 0 || len(d.queue) != 0 || d.study.Next != now+interval {
		t.Fatal("undersized study started or retried without backoff")
	}
}

func TestAnchorLearningReserve(t *testing.T) {
	const now = int64(1000000)
	e := engine{}
	e.held = anchorSet{}
	a, b := anchoredDaemon("a", e.held, now), anchoredDaemon("b", e.held, now)
	e.targets = []*daemon{a, b}
	g, _ := a.anchorScope()
	a.anchoring.budget = &anchorBudget{limit: 8, total: 8}
	_, fresh := a.candidates(now)
	a.schedule(now, nil, fresh, 0)
	if len(a.queue) != 8 || a.anchoring.limited != 1 || a.inventoryGoal() != 6 {
		t.Fatal("partial discovery not accounted for")
	}
	a.queue, a.batchOpen = nil, false
	clear(a.reserved)
	for i := range 8 {
		e.held[anchorKey{g, lowPort + i}], _ = loopbackAnchor(t)
		a.ports[i] = quality{at: now - 300 + int64(i), ms: 30}
	}
	// The oldest spare is still published for another target.
	b.slots = []int{lowPort}
	b.reserved[lowPort] = true
	e.reserveLearning(g, 8, now)
	e.releaseAnchors(now)
	if len(e.held) != 7 || !a.anchorLive(lowPort) || a.anchorLive(lowPort+1) ||
		a.ports[1].ms != 0 || a.ports[1].hold != now+cooldown || a.anchorRoom() != 1 {
		t.Fatal("reserve displaced a shared slot or left no space for learning")
	}
	if a.anchorStatus()["socket_base_bytes"] != nil {
		t.Fatal("missing slab data presented as a measurement")
	}
	a.anchoring.budget.objectBytes = 3136
	if a.anchorStatus()["socket_base_bytes"] != int64(7*3136) {
		t.Fatal("shared sockets must count once")
	}
}
