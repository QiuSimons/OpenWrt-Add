// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHandoffOneUse(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	binary, err := executableDigest()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "started")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	key, state, err := nextUpgrade(dir)
	if err != nil || len(key) != 32 || state != nil {
		t.Fatal("first upgrade must be cold", err)
	}
	saved := upgradeState{Format: upgradeFormat, At: stampUpgrade(), Binary: binary, Targets: map[string]savedTarget{"demo": {}}}
	if err = storeUpgrade(dir, snapshotName, key, saved); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, snapshotName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	next, got, err := nextUpgrade(dir)
	if err != nil || got == nil || bytes.Equal(next, key) {
		t.Fatal("valid transfer refused", err)
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("snapshot not consumed")
	}
	if err = writeUpgrade(path, raw); err != nil {
		t.Fatal(err)
	}
	next, got, err = nextUpgrade(dir)
	if err != nil || got != nil {
		t.Fatal("accepted replay")
	}
	if err = storeUpgrade(dir, snapshotName, next, saved); err != nil {
		t.Fatal(err)
	}
	if err = writeUpgrade(path, bytes.ReplaceAll(readUpgrade(path, maxUpgradeSize), []byte("demo"), []byte("edit"))); err != nil {
		t.Fatal(err)
	}
	if _, got, err = nextUpgrade(dir); err != nil || got != nil {
		t.Fatal("accepted edited snapshot")
	}
	now := saved.At
	now.Wall += handoffLifetime
	now.Uptime += handoffLifetime
	if saved.accepts(now, binary) || saved.accepts(saved.At, "other") {
		t.Fatal("stale or wrong executable")
	}
	now = saved.At
	now.Boot = "another boot"
	if saved.accepts(now, binary) {
		t.Fatal("crossed a reboot")
	}
	now = saved.At
	now.Wall -= 2
	if saved.accepts(now, binary) {
		t.Fatal("wall clock went backwards")
	}
	saved.Format++
	if saved.accepts(saved.At, binary) {
		t.Fatal("unknown layout")
	}
}

func TestHandoffFrozen(t *testing.T) {
	const input = `{"nftables":[
      {"map":{"name":"ports_demo","handle":8,"elem":[[0,61001],[2,61003]]}},
      {"set":{"name":"live_demo","handle":7}},
      {"rule":{"chain":"issue_demo","handle":9,"comment":"demo:cursor","expr":[{"counter":{"packets":2,"bytes":120}}]}}
    ]}`
	maps, err := parseFrozen([]byte(input))
	f := maps["demo"]
	if err != nil || f.Cursor != 2 || !slices.Equal(f.Slots, []int{61001, 0, 61003}) {
		t.Fatal(f, err)
	}
	raw := bytes.Replace([]byte(input), []byte(`"handle":7`), []byte(`"handle":7,"elem":["192.0.2.1"]`), 1)
	if maps, err = parseFrozen(raw); err != nil || len(maps) != 0 {
		t.Fatal("active lease treated as frozen")
	}
	f2 := f
	f2.Cursor++
	if f2.digest() == f.digest() {
		t.Fatal("missed late consumption")
	}
	w := wireIdentity{Index: 10, Lower: 4, Kind: 512, Carrier: "1", Session: 200}
	other := w
	other.Session += 80
	if w.same(other) {
		t.Fatal("same address after redial")
	}
}

func TestHandoffInventory(t *testing.T) {
	const now int64 = 64000
	cfg := config{endpoint: endpoint{"test0", "192.0.2.20", 443}, name: "demo", mode: "live", strategy: "percentile", wan: "lab", floor: 32}
	makeTarget := func() *daemon {
		d := newDaemon(cfg, link{index: 10, ip: "198.51.100.1"}, now+cooldown)
		d.carrier = "1"
		d.waitingStart = true
		return d
	}
	d := makeTarget()
	d.active, d.cold, d.waitingStart = true, false, false
	d.stock.Target = 64
	d.learn(slices.Repeat([]float64{50}, 16))
	d.evidenceAt, d.publishedAt = now-300, now-200
	d.last.Cursor = 1
	d.slots = []int{61001, 61002, 61003, 61004, 61005, 61006, 61007}
	for _, p := range d.slots {
		d.reserved[p] = true
	}
	for i := 1; i <= 11; i++ {
		d.ports[i] = quality{at: now - 400, ms: 42}
	}
	d.ports[3].at = now - ttl + 20
	d.ports[4].at = now - cooldown + 1
	d.ports[5].at = now - cooldown
	d.ports[6].hold = now + 4
	d.pending[61007] = &attempt{}
	d.rank.waiting = []int{61008}
	d.ports[9].ms = 80
	d.reserved[61010] = true
	f := frozenMap{MapID: 2, RuleID: 3, SetID: 4, Cursor: 1, Slots: slices.Clone(d.slots)}
	w := wireIdentity{Index: 10, Lower: 4, Kind: 1, Carrier: "1"}
	ct := mapping{busy: map[int]bool{}, closing: map[int]bool{}}
	moved := f
	moved.Cursor++
	if _, ok := d.saveInventory(now, w, moved, ct); ok {
		t.Fatal("cursor mismatch")
	}
	d.batchOpen = true
	if _, ok := d.saveInventory(now, w, f, ct); ok {
		t.Fatal("unfinished scoring batch")
	}
	d.batchOpen = false
	s, ok := d.saveInventory(now, w, f, ct)
	if !ok || len(s.Ports) != 4 || s.Hold[61001] != now+cooldown {
		t.Fatalf("frozen selection: %+v", s)
	}
	for _, mode := range []string{"idle", "echo"} {
		// Even when there are no open sockets, an anchored target must start cold.
		d.cfg.anchor = netip.MustParseAddrPort("192.0.2.30:443")
		d.cfg.anchorMode = mode
		if _, ok := d.saveInventory(now, w, f, ct); ok {
			t.Fatalf("%s anchor exported inventory", mode)
		}
		c := makeTarget()
		c.cfg = d.cfg
		if b, err := c.restoreInventory(now+5, s, ct, counters{}); err != nil || b != "" || c.active || !c.waitingStart || !c.cold || c.restored != 0 {
			t.Fatalf("%s anchor imported inventory", mode)
		}
		d.cfg = cfg
	}
	ct.busy[61002] = true
	for _, change := range []func(*daemon){
		func(c *daemon) { c.cfg.port++ },
		func(c *daemon) { c.cfg.preferred, _ = parsePreferred("61011") },
		func(c *daemon) { c.link.ip = "198.51.100.5" },
		func(c *daemon) { c.carrier = "3" },
		func(c *daemon) { c.cfg.strategy = "auto" },
	} {
		c := makeTarget()
		change(c)
		if b, err := c.restoreInventory(now+5, s, ct, counters{}); err != nil || b != "" || !c.waitingStart {
			t.Fatal("incompatible target restored")
		}
	}
	c := makeTarget()
	batch, err := c.restoreInventory(now+5, s, ct, counters{})
	if err != nil || batch == "" || !slices.Equal(c.slots, []int{61005, 61011}) ||
		c.restored != 2 || c.stock.Target != 64 || c.ports[5].at != now-cooldown || c.ports[1].hold != now+cooldown ||
		c.next != d.next || !c.active || c.waitingStart || c.cold || c.earliest != now+5+cooldown {
		t.Fatal("bad restore", err, c.slots, c.restored)
	}
	if c.ports[5].good(now-cooldown+ttl) || !c.ports[5].good(now-cooldown+ttl-1) {
		t.Fatal("renewed expiry")
	}
	// This port has zero rotation offset. An eligible replacement must not
	// move the boundary relative to the inherited measurement.
	c.slots = []int{61560}
	c.ports[560] = quality{at: now - refresh + 1, ms: 42}
	c.ports[561] = quality{at: now - 300, ms: 41}
	c.reserved = map[int]bool{61560: true}
	for i, want := range []int{61560, 61561} {
		if _, err := c.publish(now+int64(i), 1, []int{61561}, true); err != nil || c.slots[0] != want {
			t.Fatal("rotation", i, c.slots, err)
		}
	}
}
