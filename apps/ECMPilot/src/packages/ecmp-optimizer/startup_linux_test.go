// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"
	"testing"
	"time"
)

func TestStartNextFollowsActiveLimit(t *testing.T) {
	const base = int64(20000)
	e := engine{}
	for _, prior := range []int64{1, 20, 10, 1} {
		d := newDaemon(config{mode: "live", floor: 32}, link{}, base+cooldown+4)
		d.waitingStart = true
		d.priorDemand = prior
		e.targets = append(e.targets, d)
	}
	begin := base + cooldown + 4
	check := func(at int64, rate int, guard string, want ...int) {
		t.Helper()
		e.limit(rate, guard)
		e.startNext(time.Unix(at, 0))
		for i, d := range e.targets {
			allowed := false
			for _, k := range want {
				if i == k {
					allowed = true
				}
			}
			if allowed == d.waitingStart {
				t.Fatalf("at %d: target %d, want active %v", at, i, allowed)
			}
		}
	}
	check(begin-1, 8, "")
	check(begin, 8, "", 1)
	check(begin+14, 8, "", 1)
	if _, err := e.targets[0].update(begin, mapping{}, counters{}, ""); err != nil || e.targets[0].batchOpen || e.targets[0].maintain(panelRequest{}, begin) != "protected" {
		t.Fatal("skipped startup gate", err)
	}
	check(begin+30, 2, "", 1)
	check(begin+57, 2, "", 1)
	check(begin+58, 2, "", 1, 2)
	check(begin+72, 8, "", 1, 2)
	check(begin+73, 8, "", 1, 2, 0)
	check(begin+102, 4, "", 1, 2, 0)
	check(begin+500, 2, "resource", 1, 2, 0)
	check(begin+504, 2, "", 1, 2, 0, 3)
}

func TestWarmupReturnsToMaintenance(t *testing.T) {
	d := newDaemon(config{mode: "live", floor: 32}, link{}, 0)
	e := engine{targets: []*daemon{d}}
	h := &e.system
	h.Limit, h.AvailableKiB = 1000, 512*1024
	h.warming = e.warming()
	e.limit(h.rate(), h.guard())
	if e.parallel != 8 || e.spacing() != 126*time.Millisecond {
		t.Fatal("cold start should allow eight launches per second")
	}
	h.ServiceCPU = 5
	for _, want := range []int{8, 8, 4, 4, 4, 2} {
		h.trackPressure()
		if h.rate() != want {
			t.Fatalf("warning rate %d, want %d", h.rate(), want)
		}
	}
	d.active = true
	h.warming = e.warming()
	if h.warming || h.rate() != 2 {
		t.Fatal("activation must preserve an active throttle")
	}
	h.ServiceCPU = 0
	h.at = time.Unix(1000, 0)
	h.trackPressure()
	h.at = h.at.Add(5 * time.Minute)
	h.trackPressure()
	e.limit(h.rate(), h.guard())
	if h.Reduced || e.parallel != 4 || e.spacing() != probeSpacing {
		t.Fatal("maintenance should recover to four")
	}
}

func TestMemoryReserves(t *testing.T) {
	h := health{Limit: 1000}
	// The kernel reports less than the RAM assigned to a VM.
	for _, tc := range []struct{ visible, warn int64 }{
		{232, 64}, {256, 64}, {354, 96}, {484, 128}, {720, 192}, {972, 256}, {192, 256}, {0, 256},
	} {
		h.readMemory(fmt.Sprintf("MemTotal: %d kB\nMemAvailable: %d kB", tc.visible*1024, tc.warn*1024))
		if h.MemoryWarnKiB != tc.warn*1024 || h.MemoryStopKiB != tc.warn*512 || h.pressure(false) != "" {
			t.Fatalf("meminfo for %d MiB: %+v", tc.visible, h)
		}
		h.AvailableKiB--
		if h.pressure(false) != "memory" || h.pressure(true) != "" {
			t.Fatal("wrong warning level", tc.visible)
		}
		h.AvailableKiB = h.MemoryStopKiB - 1
		if h.pressure(true) != "memory" {
			t.Fatal("missing pause", tc.visible)
		}
	}
	h.readMemory("MemTotal: 246000 kB")
	if h.pressure(true) != "memory" {
		t.Fatal("missing available memory must stop probes")
	}
}
