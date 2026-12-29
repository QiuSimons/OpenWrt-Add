// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

const stateDir = "/var/run/ecmp-optimizer"

// Set from the package revision at build time, independently of the package database.
var packageVersion = "dev"

type daemon struct {
	pool
	measurements
	rank                   ranking
	study                  *study
	studying               bool
	window                 window
	manualAt               int64
	anchors                map[int]portAnchor
	observations           []historySample
	ordinary               []portRange
	ordinaryCount          int
	cfg                    config
	link                   link
	stock                  stock
	cold, active           bool
	last                   counters
	conflicts, established int
	connections            []liveConnection
	flowSamples            map[int]liveConnection
	pause                  string
	startup                int64
	waitingStart           bool
	priorDemand            int64
	held                   anchorSet
	anchoring              anchorStats
	opening                int
	carrier                string
	restored               int
}

func newDaemon(c config, w link, start int64) *daemon {
	d := &daemon{cfg: c, link: w, cold: true, startup: start, stock: stock{Target: c.floor, Floor: c.floor}}
	d.ordinary, _ = ordinaryRanges(c.exclude) // validated by loadConfig
	for _, span := range d.ordinary {
		d.ordinaryCount += span.last - span.first + 1
	}
	d.id = c.name
	d.carrier = carrierID(c.device)
	if c.validate {
		d.study = &study{start: start + interval}
	}
	d.excluded = c.preferred
	d.addr = c.address
	d.pending = map[int]*attempt{}
	d.totals = newSamples()
	d.reserved = map[int]bool{}
	d.probes = map[int]int64{}
	d.metered = map[int]transferred{}
	d.recent = map[int]segment{}
	d.freshBuffer = make([]int, 0, len(d.ports))
	return d
}

func (d *daemon) restrict(x *excludedPorts) {
	d.excluded = x
	if x == nil {
		return
	}
	d.queue = slices.DeleteFunc(d.queue, func(j job) bool {
		if !x.has(j.Port) {
			return false
		}
		delete(d.reserved, j.Port)
		return true
	})
	d.rank.exclude(x)
	if d.study != nil {
		d.study.remove(x)
	}
	// Keep reservations for kernel slots until publish replaces or revokes
	// them in this tick. Existing Conntrack bindings need no changes.
	for i, blocked := range x.mask {
		if blocked {
			d.ports[i].ms = 0
		}
	}
}

func (d *daemon) inventory(now int64) (int, int) {
	spare, cooling := 0, 0
	for i, q := range d.ports {
		if !q.good(now) {
			continue
		}
		if q.hold > now && (!d.busy[i+lowPort] || d.closing[i+lowPort]) {
			cooling++
		} else if q.good(now+16) && d.ready(now, i+lowPort) {
			spare++
		}
	}
	return spare, cooling
}

func (d *daemon) status(now int64) map[string]any {
	stats := map[string]report{}
	for k, s := range d.totals {
		stats[k] = s.stats(d.cut)
	}
	spare, cooling := d.inventory(now)
	state := "warming"
	switch {
	case d.pause != "":
		state = "paused"
	case d.cfg.mode == "observe":
		state = "observe"
	case d.active:
		state = d.cfg.mode
	}
	minute := 0
	for _, m := range d.minute {
		if m.At > now-60 {
			minute += m.Count
		}
	}
	reason := ""
	available := d.available()
	if d.active && available == 0 {
		reason = "replenishing"
	}
	method := "percentile"
	if d.split {
		method = "bands"
	}
	data := map[string]any{
		"state": state, "mode": d.cfg.mode, "strategy": d.cfg.strategy, "method": method, "candidates": len(d.rank.waiting), "reason": reason, "pause": d.pause,
		"wan": d.cfg.wan, "device": d.cfg.device, "address": d.link.ip, "target": d.cfg.address, "port": d.cfg.port,
		"stock": d.stock.Target, "restored": d.restored, "available": available, "spare": spare, "cooling": cooling,
		"contiguous": d.contiguous(), "recovered": d.last.recovered(),
		"busy": len(d.busy), "established": d.established, "new_60s": minute, "conflicts": d.conflicts,
		"fallback_empty": d.last.Empty, "fallback_inactive": d.last.Inactive, "non_initial": d.last.NonInitial,
		"ordinary": d.last.Inactive + d.last.Empty, "probe_nat": d.last.Probe, "issued": d.last.Attempt - d.last.Empty,
		"cursor": d.last.Cursor, "map_size": len(d.slots) - countVacant(d.slots), "batch": d.batch, "pending": len(d.queue) + d.inflight, "last_round": d.previous,
		"probe_rx_bytes": d.probeRX, "probe_tx_bytes": d.probeTX, "probes_accounted": d.accounted,
		"initial": d.initial, "boundary_ms": round(d.cut), "measured": d.publishedAt, "verified_at": d.evidenceAt,
		"retry_after": d.retryAfter, "checked": d.checked, "kept": d.kept, "stats": stats,
	}
	if d.cfg.anchor.IsValid() {
		data["anchor"] = d.anchorStatus()
	}
	c, r := d.previous[control], d.previous[recheck]
	if c.Valid > 0 && r.Valid > 0 {
		data["gain_ms"] = round(c.Mean - r.Mean)
	}
	if d.study != nil {
		data["study"] = d.study
		if d.studying {
			data["study_pending"] = len(d.queue) + d.inflight
		}
	}
	return data
}

func (d *daemon) update(now int64, m mapping, count counters, guard string) (string, error) {
	if count.Empty < d.last.Empty || count.Inactive < d.last.Inactive || count.Attempt < d.last.Attempt ||
		count.Retry < d.last.Retry || count.Probe < d.last.Probe || count.NonInitial < d.last.NonInitial {
		return "", fmt.Errorf("counters reset")
	}
	if err := d.reconcile(now, m.busy, count.Cursor); err != nil {
		log.Printf("%s: %s, withdrawing reservations", d.id, err)
		d.conflicts++
		d.retryAfter = now + interval
		d.busy = m.busy
	}
	d.closing = m.closing
	d.established = m.active
	for p, s := range d.recent {
		if now-s.at.Unix() > 120 {
			delete(d.recent, p)
		}
	}
	for p, start := range d.probes {
		if !m.busy[p] && now-start >= cooldown {
			delete(d.probes, p)
			delete(d.metered, p)
		}
	}
	issued := count.Attempt > d.last.Attempt
	missed := count.Empty > d.last.Empty
	d.last = count
	d.pause = guard
	if d.excluded != nil && len(d.ports)-d.excluded.count < 96 {
		d.pause = "insufficient_ports"
		d.cold, d.initial = true, 0
	} else if now < d.retryAfter {
		d.pause = "probe_failures"
	}
	if d.pause == "probe_failures" || d.pause == "insufficient_ports" {
		d.split = false
		d.cut, d.seen = 0, nil
		d.rank = ranking{}
		// A resource pause freezes the queue; a failed target must relearn.
		for i := range d.ports {
			d.ports[i].ms = 0
		}
		for _, j := range d.queue {
			delete(d.reserved, j.Port)
		}
		d.queue = nil
		if d.inflight == 0 {
			d.closeBatch(now, false)
			if d.studying {
				d.finishStudy(now)
			}
			d.batchOpen = false
		}
	}
	spare, fresh := d.candidates(now)
	free := d.available() + len(spare)
	healthy := d.pause == "" && !d.waitingStart && now >= d.startup
	if d.cfg.anchor.IsValid() && d.anchorQuota() == 0 {
		healthy = false
		if d.pause == "" {
			d.limited(now)
		}
	}
	// Benefit estimates never disable an enabled target. Once the first
	// valid port is issued, later shortages are ordinary kernel misses.
	if d.cfg.mode == "live" && (missed || (healthy && d.active && !d.cold)) {
		d.stock.demand(now, free, issued, missed)
	} else {
		d.stock.Surplus = 0
	}
	if healthy {
		d.schedule(now, spare, fresh, free)
	}
	// Scheduling reserves retests. The remainder stays in freshness order.
	spare = slices.DeleteFunc(spare, func(p int) bool { return d.reserved[p] })
	eligible := healthy && d.cfg.mode != "observe" && (d.active || len(spare) > 0)
	previous := d.active
	d.active = eligible
	if !previous && !eligible && len(d.slots) == 0 && count.Cursor == 0 {
		return "", nil
	}
	return d.publish(now, d.inventoryGoal(), spare, eligible)
}

type engine struct {
	scheduler
	history              journal
	panel                chan panelCallIn
	configHash           string
	config               []config
	targets              []*daemon
	captures             map[string]*observer
	packets              chan segment
	failed               chan *observer
	system               health
	started              int64
	installed, restoring bool
	admission            time.Time
	lastApplied          time.Time
	incoming             *upgradeState
	fenced               map[endpoint]int64
}

func (e *engine) receive(pkt segment) {
	pkt.owner.packet(pkt)
	if a := e.awaiting; a != nil && !a.syn.at.IsZero() {
		e.last = time.Now()
		pkt.owner.lastLaunch = e.last
		e.awaiting = nil
	}
}

func (e *engine) resolved(r result) {
	e.inFlight--
	if r.check != nil {
		e.resolveCheck(r, time.Now().Unix())
		return
	}
	if r.opened {
		e.resolveAnchor(r)
		return
	}
	if a := r.owner.pending[r.port]; a != nil {
		a.done = true
		a.success = r.err == nil
		a.err = r.err
	}
}

// A reload can arrive between a SYN and the next accounting tick. Stop
// launching, collect outstanding replies and sample the old mappings before
// deleting their counters. Never wait for established business connections.
func (e *engine) settle(ds []*daemon) bool {
	if len(ds) == 0 {
		return true
	}
	complete := true
	deadline := time.Now().Add(3 * time.Second)
	poll := time.NewTicker(125 * time.Millisecond)
	defer poll.Stop()
	for {
		wait := false
		for _, d := range ds {
			if err := d.finish(time.Now()); err != nil {
				complete = false
				log.Print(err)
			}
			wait = wait || d.inflight+d.opening > 0
		}
		if !wait {
			break
		}
		if time.Now().After(deadline) {
			complete = false
			e.history.add(time.Now().Unix(), "", "incomplete_accounting", "inflight")
			break
		}
		select {
		case pkt := <-e.packets:
			e.receive(pkt)
		case r := <-e.results:
			e.resolved(r)
		case <-poll.C:
			// A local dial error may have no packet event.
		}
	}
	// A successful connect can precede the final FIN and ACK by one RTT.
	// Share the drain deadline, even when the peer never finishes closing.
	for {
		mappings, err := occupied(ds, time.Now().Unix())
		if err != nil {
			complete = false
			e.history.add(time.Now().Unix(), "", "incomplete_accounting", "conntrack")
			break
		}
		if !slices.ContainsFunc(ds, func(d *daemon) bool { return mappings[d].probeOpen }) {
			break
		}
		if time.Now().After(deadline) {
			complete = false
			e.history.add(time.Now().Unix(), "", "incomplete_accounting", "probe_close")
			break
		}
		<-poll.C
	}
	now := time.Now().Unix()
	final, err := readCounters()
	for _, d := range ds {
		c, ok := final[d.id]
		if err != nil || !ok || c.Attempt < d.last.Attempt || c.Retry < d.last.Retry || c.Empty < d.last.Empty || c.Inactive < d.last.Inactive {
			complete = false
			e.history.targetEvent(now, d, "incomplete_accounting", "counters")
			continue
		}
		d.last = c
	}
	return complete
}

func (e *engine) sync(now int64) error {
	links := map[string]link{}
	old := map[string]*daemon{}
	for _, d := range e.targets {
		old[d.id] = d
	}
	if e.fenced == nil {
		e.fenced = map[endpoint]int64{}
	}
	for k, v := range e.fenced {
		if v <= now {
			delete(e.fenced, k)
		}
	}
	var targets []*daemon
	var batch strings.Builder
	if !e.installed {
		batch.WriteString(resetTable)
	}
	rebuild := !e.installed
	var create, modify string
	checkDelay := int64(0)
	delay := int64(4)
	if e.restoring {
		delay += cooldown
	}
	for _, c := range e.config {
		w, ok := links[c.device]
		if !ok {
			w, _ = currentLink(c.device)
			links[c.device] = w
		}
		if w.index == 0 {
			continue
		}
		d := old[c.name]
		if d == nil || d.cfg.endpoint != c.endpoint || d.link != w || d.cfg.wan != c.wan || d.cfg.exclude != c.exclude || d.cfg.strategy != c.strategy ||
			d.cfg.anchor != c.anchor || d.cfg.anchorCheck != c.anchorCheck || d.cfg.anchorMode != c.anchorMode || d.cfg.anchorKey != c.anchorKey {
			start := max(now+delay, e.fenced[c.endpoint])
			for _, prev := range e.targets {
				if prev.cfg.endpoint == c.endpoint {
					start = max(start, now+cooldown)
				}
			}
			if d != nil {
				start = max(start, now+cooldown)
			}
			previous := d
			d = newDaemon(c, w, start)
			if c.anchor.IsValid() {
				if e.held == nil {
					e.held = anchorSet{}
				}
				d.held = e.held
				if previous != nil && !previous.cfg.anchor.IsValid() && previous.cfg.endpoint == c.endpoint &&
					previous.cfg.wan == c.wan && previous.link == w && previous.cfg.mode == c.mode && previous.cfg.strategy == c.strategy {
					d.anchoring.before = previous.businessGain()
				}
			}
			d.waitingStart = true
			scope := d.scope()
			for _, v := range e.history.daily {
				if v.Target == scope.Target && v.WAN == scope.WAN && v.Address == scope.Address && v.Remote == scope.Remote {
					d.priorDemand = v.Counts["business_attempts"]
					break
				}
			}
			create += d.install()
			rebuild = true
		} else {
			delete(old, c.name)
			if d.cfg != c {
				if d.cfg.preferred != c.preferred {
					d.restrict(c.preferred)
				}
				if c.validate != d.cfg.validate {
					d.configureStudy(c.validate, now+checkDelay)
					if c.validate {
						checkDelay += 58
					}
				}
				d.cfg = c
				d.stock.Floor = c.floor
				d.stock.Target = max(d.stock.Target, c.floor)
				modify += d.dispatch()
			}
		}
		targets = append(targets, d)
	}
	if rebuild || len(old) > 0 {
		batch.WriteString(resetDispatch)
		if len(old) > 0 {
			e.settle(slices.Collect(maps.Values(old)))
			now = time.Now().Unix()
		}
		for _, d := range old {
			d.closeBatch(now, false)
			e.history.closeTarget(now, d)
			e.history.targetEvent(now, d, "detach", d.cfg.wan)
			batch.WriteString(d.uninstall())
			e.fenced[d.cfg.endpoint] = now + cooldown
		}
		batch.WriteString(create)
		pinned := map[anchorGroup]bool{}
		for _, d := range targets {
			batch.WriteString(d.routeRule())
			if g, ok := d.anchorScope(); ok {
				for _, remote := range []netip.AddrPort{d.cfg.anchor, d.cfg.anchorCheck} {
					g.remote = remote
					if g.remote.IsValid() && !pinned[g] {
						pinned[g] = true
						batch.WriteString(anchorRule(g))
					}
				}
			}
		}
	}
	batch.WriteString(modify)
	if batch.Len() != 0 {
		if err := nft(batch.String()); err != nil {
			return err
		}
		e.targets = targets
		e.installed = true
		e.restoring = false
	}
	// Each link has one filtered observer regardless of the number of targets.
	want := map[string]map[peer]*daemon{}
	for _, d := range e.targets {
		dev := d.cfg.device
		if want[dev] == nil {
			want[dev] = map[peer]*daemon{}
		}
		want[dev][peer{ipv4(d.cfg.address), uint16(d.cfg.port)}] = d
	}
	for dev, o := range e.captures {
		if o.link == links[dev] && maps.Equal(o.peers, want[dev]) {
			continue
		}
		close(o.stop)
		delete(e.captures, dev)
	}
	for dev, peers := range want {
		if e.captures[dev] != nil {
			continue
		}
		o := &observer{link: links[dev], stop: make(chan struct{}), peers: peers}
		if err := o.start(e.packets, e.failed); err != nil {
			log.Printf("%s capture unavailable: %v", dev, err)
			for _, d := range peers {
				d.retryAfter = now + interval
			}
			continue
		}
		e.captures[dev] = o
	}
	return nil
}

// Only initial readiness needs the faster rate. A later stock shortage
// on an active target stays within the maintenance budget.
func (e *engine) warming() bool {
	for _, d := range e.targets {
		if d.pause == "" && d.cfg.mode != "observe" && d.anchorWarming() && (d.waitingStart || d.cold && !d.active) {
			return true
		}
	}
	return false
}

// Start one target at a time. Measure the gap from the last actual
// admission so a slowdown or pause never builds up launch credits.
func (e *engine) startNext(clock time.Time) *daemon {
	if e.parallel == 0 {
		return nil
	}
	gap := 30 * time.Second
	switch e.parallel {
	case 8:
		gap = 15 * time.Second
	case 2:
		gap = 58 * time.Second
	}
	if clock.Sub(e.admission) < gap {
		return nil
	}
	now := clock.Unix()
	var next *daemon
	for _, d := range e.targets {
		if !d.waitingStart || now < d.startup || now < d.retryAfter || d.pause != "" || d.cfg.anchor.IsValid() && d.anchorQuota() == 0 {
			continue
		}
		if next == nil || d.priorDemand > next.priorDemand {
			next = d
		}
	}
	if next != nil {
		next.waitingStart = false
		e.admission = clock
	}
	return next
}

// Only the first, already checked cold queue is released between 4 s ticks.
func (e *engine) releaseDue(clock time.Time) {
	if d := e.startNext(clock); d != nil && d.pause == "" && d.cold && d.initial == 0 {
		spare, fresh := d.candidates(clock.Unix())
		d.schedule(clock.Unix(), spare, fresh, len(spare)+d.available())
	}
}

func (e *engine) tick(now int64) error {
	incoming := e.incoming
	e.incoming = nil
	if incoming != nil {
		incoming.verifyFrozen()
		e.system.throttle, e.system.warnings = incoming.Throttle, incoming.Warnings
	}
	if err := e.sync(now); err != nil {
		return err
	}
	if incoming != nil {
		e.checkWires(incoming)
	}
	now = time.Now().Unix()
	e.system.warming = e.warming()
	guard := e.system.read(e.captures)
	e.limit(e.system.rate(), guard)
	e.startNext(time.Now())
	ct, err := occupied(e.targets, now)
	if err != nil {
		return err
	}
	counts, err := readCounters()
	if err != nil {
		return err
	}
	e.checkAnchors(now)
	e.planAnchors(now, guard)
	if incoming != nil {
		now = time.Now().Unix()
		if guard != "" || !incoming.At.fresh(stampUpgrade(), handoffLifetime) {
			incoming = nil
		}
	}
	data := map[string]any{}
	for _, c := range e.config {
		data[c.name] = map[string]any{"state": "wan_down", "device": c.device, "target": c.address, "port": c.port}
	}
	var batch strings.Builder
	for _, d := range e.targets {
		count, ok := counts[d.id]
		if !ok {
			return fmt.Errorf("%s: missing counters", d.id)
		}
		d.syncConnections(ct[d])
		var b string
		if incoming != nil {
			if saved, ok := incoming.Targets[d.id]; ok {
				b, err = d.restoreInventory(now, saved, ct[d], count)
			}
		}
		if err == nil && b == "" {
			b, err = d.update(now, ct[d], count, guard)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", d.id, err)
		}
		batch.WriteString(b)
	}
	if batch.Len() > 0 {
		if err := nft(batch.String()); err != nil {
			return err
		}
	}
	e.lastApplied = time.Now()
	// Close anchors only once the kernel no longer offers their ports.
	e.releaseAnchors(now)
	for _, d := range e.targets {
		data[d.id] = d.status(now)
	}
	// Report the effective rate in the same tick as the last activation.
	e.system.warming = e.warming()
	e.system.updateReduced()
	e.limit(e.system.rate(), guard)
	e.history.advance(now, e.targets, false)
	e.history.sample(now, e)
	excluded := 0
	if len(e.config) > 0 && e.config[0].preferred != nil {
		excluded = e.config[0].preferred.count
	}
	b, err := json.Marshal(map[string]any{
		"updated": now, "started": e.started, "state": "running", "rtt_window": 256,
		"history_error": e.history.err, "package_version": packageVersion,
		"panel_api": panelAPI, "config_hash": e.configHash, "probe_rate": e.probeRate(now),
		"storage": e.history.storage, "today": e.history.today(e.targets),
		"inflight": e.inFlight, "peak_inflight": e.peak, "probe_starts": e.starts,
		"excluded_preferred": excluded, "probe_warmup": e.system.warming,
		"probe_spacing_ms": e.spacing().Milliseconds(), "probe_limit": e.parallel, "guard": guard, "targets": data, "system": e.system,
	})
	if err != nil {
		return err
	}
	path := stateDir + "/status.json"
	if err = os.WriteFile(path+".new", b, 0600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func (e *engine) setConfig(cfg *serviceConfig, hash string) {
	e.config, e.configHash = cfg.targets, hash
	e.system.HighPerformance = cfg.highPerformance
}

func run(key []byte, incoming *upgradeState, hadMarker bool) (outgoing *upgradeState, resultErr error) {
	cfg, hash, err := loadedConfig()
	if err != nil {
		return nil, err
	}
	started := time.Now()
	e := engine{incoming: incoming, started: started.Unix(), captures: map[string]*observer{}, packets: make(chan segment, 512), failed: make(chan *observer, 4)}
	e.setConfig(cfg, hash)
	e.results = make(chan result, 8)
	if zone, err := command("", "date", "+%z"); err == nil {
		if local, err := time.Parse("-0700", strings.TrimSpace(zone)); err == nil {
			_, seconds := local.Zone()
			e.history.offset = int64(seconds)
		}
	}
	e.history.startWriter()
	defer e.history.stopWriter()
	e.history.open(e.started, historyDir, stateDir+"/history")
	// Older tables lack the retry counter but still require a cold-start fence.
	_, err = command("", "nft", "-nt", "list", "table", "ip", "ecmp_optimizer")
	e.restoring = err == nil || hadMarker
	normalStop := false
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	defer func() {
		elapsed := time.Since(started) / time.Second
		skew := time.Now().Unix() - e.started - int64(elapsed)
		req := e.shutdownRequest(key, normalStop && skew >= -1 && skew <= 1)
		var b strings.Builder
		for _, d := range e.targets {
			b.WriteString(d.lease(false))
		}
		if b.Len() != 0 {
			if err := nft(b.String()); err != nil {
				req = nil
				log.Print(err)
			}
		}
		os.Remove(stateDir + "/status.json")
		if resultErr == nil && e.settle(e.targets) && req != nil {
			outgoing = e.freeze(*req)
		}
		e.closeAnchors()
		now := time.Now().Unix()
		kind := "stop"
		if resultErr != nil {
			kind = "error"
		}
		e.history.add(now, "", kind, "")
		e.history.advance(now, e.targets, true)
		if e.history.err != "" {
			outgoing = nil
		}
	}()
	// Two refresh opportunities per 10 s lease, with fewer helper launches.
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	send := time.NewTimer(100 * time.Millisecond)
	defer send.Stop()
	if err = e.tick(e.started); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go dnsMonitor(ctx)
	if l, err := e.listenPanel(panelSocket); err != nil {
		log.Printf("panel unavailable: %v", err)
	} else {
		defer l.Close()
	}
	for {
		select {
		case c := <-e.panel:
			if time.Now().Before(c.until) {
				c.reply <- e.panelAction(c.q, time.Now().Unix())
			}
		case s := <-sig:
			if s != syscall.SIGHUP {
				normalStop = s == syscall.SIGTERM
				return nil, nil
			}
			cfg, hash, err := loadedConfig()
			if err != nil {
				e.history.add(time.Now().Unix(), "", "invalid_config", "")
				log.Print(err)
				continue
			}
			e.setConfig(cfg, hash)
			e.history.add(time.Now().Unix(), "", "reload", "")
			if err = e.tick(time.Now().Unix()); err != nil {
				return nil, err
			}
		case o := <-e.failed:
			for dev, other := range e.captures {
				if o == other {
					close(o.stop)
					delete(e.captures, dev)
					for _, d := range o.peers {
						d.retryAfter = time.Now().Unix() + interval
					}
				}
			}
		case pkt := <-e.packets:
			e.receive(pkt)
		case r := <-e.results:
			e.resolved(r)
		case <-send.C:
			now := time.Now()
			for _, d := range e.targets {
				if err = d.finish(now); err != nil {
					return nil, err
				}
			}
			e.releaseDue(time.Now())
			e.launch(e.targets, time.Now())
			// Start the next wait from the last actual launch. Never catch
			// up missed intervals after a reload or a resource pause.
			wait := e.nextWait(e.targets, time.Now())
			send.Reset(wait)
		case <-tick.C:
			if err = e.tick(time.Now().Unix()); err != nil {
				return nil, err
			}
		}
	}
}

// Keep the last daemon error across syslog rotation. A subsequent lock
// failure must not overwrite the error that caused the original exit.
func daemonFatal(file string, cause any) {
	if len(os.Args) == 1 && privateState(stateDir) {
		const limit = 2048
		message := time.Now().Format(time.RFC3339) + " " + fmt.Sprint(cause)
		if len(message) >= limit {
			message = message[:limit-4] + "..."
		}
		_ = writeRuntime(stateDir+"/"+file, []byte(message+"\n"))
	}
	log.Fatal(cause)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "prepare-upgrade" {
		if err := prepareUpgrade(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "panel" || os.Args[1] == "legacy-target") {
		panelCLI(os.Stdin, os.Stdout, os.Args[1] == "legacy-target")
		return
	}
	if len(os.Args) > 1 && (len(os.Args) != 2 || os.Args[1] != "withdraw") {
		log.Fatal("invalid command")
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		log.Fatal(err)
	}
	lock, err := os.OpenFile(stateDir+"/lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		daemonFatal("last_start_error", err)
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		daemonFatal("last_start_error", "stop the running optimizer first")
	}
	if len(os.Args) == 2 && os.Args[1] == "withdraw" {
		if err = nft("delete table " + table + "\n"); err != nil {
			log.Fatal(err)
		}
		return
	}
	_, fenceErr := os.Stat(stateDir + "/started")
	key, incoming, err := nextUpgrade(stateDir)
	if err != nil {
		daemonFatal("last_start_error", err)
	}
	outgoing, err := run(key, incoming, fenceErr == nil)
	if err != nil {
		daemonFatal("last_error", err)
	}
	persistUpgrade(key, outgoing)
}
