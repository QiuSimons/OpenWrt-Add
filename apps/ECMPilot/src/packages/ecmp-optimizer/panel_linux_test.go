// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func panelDaemon(start int64) *daemon {
	return newDaemon(config{name: "first", wan: "wan", floor: 32, mode: "live", endpoint: endpoint{address: "192.0.2.9", port: 443}}, link{ip: "192.0.2.1"}, start)
}

func TestPanelClocksAndDistribution(t *testing.T) {
	const now = int64(1800000000)
	d := panelDaemon(now)
	d.capturePort(historySample{at: now, job: job{lowPort, explore}, ms: 100, ok: true}, false, true)
	d.observe(&attempt{start: time.Unix(now+300, 0), job: job{lowPort, business}, success: true, ms: 96}, false)
	d.observe(&attempt{start: time.Unix(now+450, 0), job: job{lowPort + 2, trial}, success: true, ms: 26}, false)
	for i, ms := range []float64{100, 120} {
		d.observe(&attempt{start: time.Unix(now+610, 0), job: job{3000 + i, control}, success: true, ms: ms}, false)
	}
	d.observe(&attempt{start: time.Unix(now+611, 0), job: job{lowPort, recheck}, success: true, ms: 98}, false)
	d.observe(&attempt{start: time.Unix(now+612, 0), job: job{lowPort + 1, recheck}, success: true, ms: 199, repeated: true}, false)
	d.observe(&attempt{start: time.Unix(now+612, 0), job: job{lowPort + 2, recheck}}, false)
	d.rank.retest = []observation{{lowPort, 98}}
	d.ports[0].ms = 98
	d.closeBatch(now+613, true)
	w := &d.window
	g := w.control.snapshot()
	if g.Mean != 110 || g.P95 != 120 || g.Median != 110 || g.Jitter != 10 || !slices.Equal(g.Bins, [][2]int{{100000, 1}, {120000, 1}}) {
		t.Fatal("control timing", g)
	}
	r := w.recheck.snapshot()
	if r.N != 1 || r.Attempted != 3 || r.Connected != 2 || r.Retransmit != 1 || r.Timeout != 1 || r.Mean != 98 || w.optimized.snapshot().N != 1 {
		t.Fatal("misclassified completion", r, w.optimized.snapshot())
	}
	if len(w.decay()) != 3 || w.ages[0][1].Business.Mean != 96 || w.ages[0][1].Drift != -4 ||
		w.ages[0][2].Probe.Mean != 98 || w.ages[0][2].Drift != -2 || w.ages[1][1].Drift != 2 ||
		w.ages[1][1].Checked != 1 || w.ages[1][1].Kept != 1 {
		t.Fatal("age clocks", w.decay())
	}
	var bins window
	for _, v := range []int{0, 299, 300, 599, 600, 899, 900, 1799, 1800, 2699, 2700, 3599, 3600} {
		bins.decayOf(0, v, historySample{job: job{lowPort, recheck}, ms: 101}, 100, true, true)
	}
	for _, x := range bins.ages[0] {
		if x.Probe.N != 2 {
			t.Fatal("age boundary", x)
		}
	}
}

func TestPanelScopeAndStorage(t *testing.T) {
	start := dayStart(1800000000, 0) - 3600
	dir := t.TempDir()
	disk, cache := filepath.Join(dir, "disk"), filepath.Join(dir, "cache")
	var j journal
	j.open(start, disk, cache)
	d, other := panelDaemon(start), panelDaemon(start)
	other.link.ip = "192.0.2.2"
	ds := []*daemon{d, other}
	j.sample(start, &engine{targets: ds})
	for _, x := range ds {
		ms := 101.25
		if x == other {
			ms = 230
		}
		x.capturePort(historySample{at: start + 30, job: job{lowPort, explore}, ms: ms, ok: true}, false, true)
		x.capturePort(historySample{at: start + 300, job: job{lowPort, recheck}, ms: ms, ok: true}, true, true)
		x.window.record(control, 130)
	}
	d.last = counters{Attempt: 10, Empty: 2, Inactive: 4, NonInitial: 60, Probe: 5}
	d.totals[trial].Attempted = 1
	other.last.Attempt = 87
	j.advance(start+900, ds, false)
	d.last.Attempt++
	if c := j.today([]*daemon{d})[d.id]; c["issued"] != 8 || c["empty"] != 2 || c["inactive"] != 4 {
		t.Fatal("day double count", c)
	}
	j.advance(start+3600, ds, false)
	if j.err != "" || j.storage.Ports.Used == 0 || j.storage.System.Cap != 64<<20 || j.storage.Ports.Cap != 64<<20 {
		t.Fatal(j.err, j.storage)
	}
	q := panelRequest{Kind: "timeline", From: start - 86400, To: start + 3600, Port: lowPort, Target: d.id}
	var buf bytes.Buffer
	if err := q.timeline(json.NewEncoder(&buf), disk, cache, start+3600, panelReply{Scope: d.scope(), Hour: j.hour}); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&buf)
	for _, kind := range []string{recheck, explore, "summary"} {
		var row timelinePoint
		if err := dec.Decode(&row); err != nil || row.Kind != kind || row.RTT != 101.25 || kind == "summary" && (row.N != 2 || row.Checked != 1 || row.Accepted != 1) {
			t.Fatal(err, row)
		}
	}
	if dec.More() {
		t.Fatal("mixed egresses", buf.String())
	}
	q = panelRequest{Kind: "target", Target: d.id, From: start, To: start + 900}
	buf.Reset()
	if err := q.history(json.NewEncoder(&buf), disk, cache, start+3600, false); err != nil || bytes.Count(buf.Bytes(), []byte("\n")) != 2 || !strings.Contains(buf.String(), `"Bins":[[130000,1]]`) {
		t.Fatal(err, buf.String())
	}
	buf.Reset()
	if err := q.history(json.NewEncoder(&buf), disk, cache, start+3600, true); err != nil || buf.Len() != 0 {
		t.Fatal("legacy cutoff", err, buf.String())
	}
	if err := prune(disk, start+8*86400, historyCap); err != nil {
		t.Fatal(err)
	}
	files, _ := listHistory(disk)
	var keys []string
	for _, f := range files {
		keys = append(keys, f.kind)
	}
	if slices.Contains(keys, "ports") || slices.Contains(keys, "resource") || !slices.Contains(keys, "summary") || !slices.Contains(keys, "target") {
		t.Fatal("retention", keys)
	}
	if err := prune(disk, start+8*86400, 4096); err != nil {
		t.Fatal(err)
	}
	files, _ = listHistory(disk)
	if len(files) != 2 || files[0].port() == files[1].port() {
		t.Fatal("volume isolation", files)
	}
}

func TestPanelMaintenance(t *testing.T) {
	const now = int64(1800000000)
	d := panelDaemon(now - 600)
	d.busy = map[int]bool{lowPort + 1: true}
	d.slots = []int{lowPort}
	d.reserved[lowPort] = true
	d.active = true
	for i := 0; i < 4; i++ {
		d.ports[i] = quality{at: now - 200, ms: 77}
	}
	d.ports[2].hold = now + 100
	e := engine{targets: []*daemon{d}}
	q := panelRequest{Kind: "command", Target: d.id, Action: "recheck"}
	if r := e.panelAction(q, now); r.Error != "protected" {
		t.Fatal(r)
	}
	e.limit(false, "")
	for i := 0; i < 3; i++ {
		q.Port = lowPort + i
		if r := e.panelAction(q, now); r.Error == "" || len(d.queue) != 0 {
			t.Fatal("unsafe port", i, r)
		}
	}
	q.Port = lowPort + 3
	if r := e.panelAction(q, now); r.Error != "" || len(d.queue) != 9 || !d.reserved[q.Port] || e.starts != 0 {
		t.Fatal(r, d.queue)
	}
	q.Port = 0
	q.Action = "relearn"
	if r := e.panelAction(q, now); r.Error != "busy" {
		t.Fatal("overlap", r)
	}
	d.batchOpen = false
	d.queue = nil
	if r := e.panelAction(q, now+130); r.Error != "" || !d.cold || !d.busy[lowPort+1] || !d.reserved[lowPort] || d.ports[2].hold != now+100 {
		t.Fatal("fences", r)
	}
	for _, raw := range []string{`{"kind":"command","action":"clear","target":"first"}`, `{"kind":"command","action":"drop"}`, `{"kind":"ports","target":"bad;id"}`, `{"kind":"timeline","target":"first","port":123}`} {
		if _, err := decodePanel(strings.NewReader(raw)); err == nil {
			t.Fatal(raw)
		}
	}
	var out bytes.Buffer
	panelCLI(strings.NewReader(`{"kind":"version"}`), &out, false)
	if strings.TrimSpace(out.String()) != `{"panel_api":1}` {
		t.Fatal(out.String())
	}
}

func TestPanelClearOnlyArchives(t *testing.T) {
	const start = int64(1800000000)
	dir := t.TempDir()
	d := panelDaemon(start)
	d.last.Attempt = 5
	d.slots = []int{lowPort}
	d.reserved[lowPort] = true
	e := engine{targets: []*daemon{d}}
	e.history.open(start, filepath.Join(dir, "disk"), filepath.Join(dir, "cache"))
	marker := filepath.Join(dir, "cache", "unrelated")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	e.history.startWriter()
	defer e.history.stopWriter()
	r := e.panelAction(panelRequest{Kind: "command", Action: "clear"}, start+20)
	if r.Error != "" || r.done == nil {
		t.Fatal(r)
	}
	if err := <-r.done; err != nil {
		t.Fatal(err)
	}
	files, err := listHistory(e.history.disk, e.history.cache)
	if err != nil || len(files) != 0 {
		t.Fatal("remaining", files, err)
	}
	if _, err = os.Stat(marker); err != nil || !d.reserved[lowPort] || d.available() != 1 || e.history.today(e.targets)[d.id]["issued"] != 0 {
		t.Fatal("unsafe clear", err)
	}
	d.capturePort(historySample{at: start + 60, job: job{lowPort, business}, ok: true, ms: 77}, false, false)
	e.history.drain(d)
	if e.history.traceBytes != traceWidth || len(e.history.traces[d.scope()]) != traceWidth {
		t.Fatal("failed to resume history")
	}
}

func TestPanelLegacyRestart(t *testing.T) {
	const start = int64(1800000000)
	root := t.TempDir()
	disk, cache := filepath.Join(root, "disk"), filepath.Join(root, "cache")
	if err := os.Mkdir(disk, 0700); err != nil {
		t.Fatal(err)
	}
	raw := `[{"At":1800000900,"From":1800000000,"Target":"first","WAN":"wan","Address":"192.0.2.1","Remote":"192.0.2.9:443","Control":{"N":8,"Mean":123,"Median":121,"P95":130}}]`
	if err := os.WriteFile(filepath.Join(disk, "1800000000-target.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var j journal
	j.open(start+901, disk, cache)
	if j.err != "" || len(j.targets) != 1 || j.targets[0].Control.N != 8 || j.targets[0].Control.Bins != nil {
		t.Fatal("legacy restoration", j.err, j.targets)
	}
	j.advance(start+1200, nil, true)
	var restored journal
	restored.open(start+1201, disk, cache)
	if restored.err != "" || len(restored.targets) != 1 || restored.targets[0].Control.Mean != 123 || restored.targets[0].Control.Bins != nil {
		t.Fatal("compressed restoration", restored.err, restored.targets)
	}
}
