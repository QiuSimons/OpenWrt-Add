// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrafficAcrossWANReload(t *testing.T) {
	var h health
	a, b := link{index: 1}, link{index: 2}
	h.trafficDelta(map[link]transferred{a: {rx: 10, tx: 30}})
	got := h.trafficDelta(map[link]transferred{a: {rx: 17, tx: 42}, b: {rx: 1 << 40, tx: 1 << 35}})
	if got != (transferred{rx: 7, tx: 12}) {
		t.Fatalf("new WAN included old traffic: %+v", got)
	}
	got = h.trafficDelta(map[link]transferred{b: {rx: 1<<40 + 91, tx: 1<<35 + 8}})
	if got != (transferred{rx: 91, tx: 8}) {
		t.Fatalf("removed WAN changed surviving delta: %+v", got)
	}
	got = h.trafficDelta(map[link]transferred{a: {rx: 50, tx: 100}, b: {rx: 10, tx: 0}})
	if got != (transferred{}) {
		t.Fatalf("reappearing WAN or reset counters changed delta: %+v", got)
	}
}

func TestHistoryRollupAndRetention(t *testing.T) {
	const start = int64(1_800_000_000)
	root := t.TempDir()
	disk, cache := filepath.Join(root, "disk"), filepath.Join(root, "cache")
	var j journal
	j.open(start, disk, cache)
	d := newDaemon(config{name: "test", floor: 32}, link{ip: "192.0.2.1"}, start)
	e := &engine{targets: []*daemon{d}}
	e.system = health{at: time.Unix(start, 0), ServiceCPU: 1, ServiceRSSKiB: 12000}
	j.sample(start, e)
	d.window.record(control, 100)
	d.window.record(business, 99.7)
	d.last.Attempt = 3
	d.last.Empty = 1
	d.last.Inactive = 2
	d.totals[control].Attempted = 1
	d.accountProbe(lowPort, transferred{60, 60})
	d.accountProbe(lowPort, transferred{108, 100})
	j.advance(start+60, e.targets, false)
	if len(j.resources) != 1 || j.resources[0].ServiceCPU != 1 {
		t.Fatal("missing minute")
	}
	j.advance(start+900, e.targets, false)
	p := j.targets[0]
	if p.GainMS == nil || *p.GainMS != 0.3 || *p.HitPct != 40 || p.Counts["probes_accounted"] != 1 ||
		p.Counts["probe_rx_bytes"] != 100 || p.Counts["probe_tx_bytes"] != 108 {
		t.Fatal("incorrect quarter", p)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatal("early flash write")
	}
	d.last.Attempt++
	j.advance(start+3600, e.targets, false)
	var restored journal
	restored.open(start+3600, disk, cache)
	if j.err != "" || len(restored.daily) != 1 || restored.daily[0].Counts["issued"] != 3 || restored.daily[0].Counts["probe_attempts"] != 1 {
		t.Fatal("daily counters lost or double counted", j.err, restored.daily)
	}
	if err := prune(disk, start+32*86400, historyCap); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(disk)
	if len(left) != 2 {
		t.Fatalf("expected only daily and event, got %v", left)
	}
	if err := prune(disk, start+32*86400, 4096); err != nil {
		t.Fatal(err)
	}
	left, _ = os.ReadDir(disk)
	if len(left) > 1 {
		t.Fatal("unbounded disk use")
	}
	if err := prune(disk, start+91*86400, historyCap); err != nil {
		t.Fatal(err)
	}
	left, _ = os.ReadDir(disk)
	if len(left) != 0 {
		t.Fatal("expired records retained")
	}
}
