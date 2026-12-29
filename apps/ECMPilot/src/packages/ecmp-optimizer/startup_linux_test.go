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

// A warning during warm-up can leave a four-probe ceiling in place after
// the last activation. Four is already the ordinary maintenance rate.
func TestWarmupCeilingAtMaintenance(t *testing.T) {
	h := health{warming: true, ServiceCPU: 6, AvailableKiB: 512 * 1024, Limit: 1000}
	for range 3 {
		h.trackPressure()
	}
	if !h.Reduced || h.rate() != 4 {
		t.Fatal("expected lower warm-up rate", h)
	}
	h.warming = false
	h.ServiceCPU = 0
	h.trackPressure()
	if h.Reduced || h.rate() != 4 {
		t.Fatal("full maintenance rate reported as throttled", h)
	}
	h.warming = true
	h.trackPressure()
	if !h.Reduced || h.rate() != 4 {
		t.Fatal("new warm-up lost the active ceiling", h)
	}
}

func TestPerformanceProfile(t *testing.T) {
	const service = "ecmp_optimizer.main=service\necmp_optimizer.main.enabled='1'\n"
	e := engine{}
	for _, mode := range []string{"", "1", "0"} {
		text := service
		if mode != "" {
			text += "ecmp_optimizer.main.high_performance='" + mode + "'\n"
		}
		cfg, err := parseConfig(text)
		if err != nil {
			t.Fatal(err)
		}
		e.setConfig(cfg, "test")
		e.limit(e.system.rate(), e.system.guard())
		if mode == "1" {
			if e.parallel != 8 || e.spacing() != 126*time.Millisecond {
				t.Fatal("high performance requires eight routine slots")
			}
		} else if e.parallel != 4 || e.spacing() != probeSpacing {
			t.Fatal("default maintenance rate changed")
		}
	}
	if _, err := parseConfig(service + "ecmp_optimizer.main.high_performance='2'"); err == nil {
		t.Fatal("invalid profile accepted")
	}
}

func TestPerformanceGuard(t *testing.T) {
	for _, load := range []string{"cpu", "softirq"} {
		h := health{HighPerformance: true, Limit: 1000, AvailableKiB: 512 * 1024, at: time.Unix(1000, 0)}
		sample := func(cpu, irq float64) {
			h.at = h.at.Add(4 * time.Second)
			h.ServiceCPU, h.SoftIRQ = cpu, []float64{1, irq}
			h.trackPressure()
		}
		sample(12, 83)
		sample(12, 98)
		sample(12, 70)
		if h.guard() != "" || h.Reduced || h.Pressure != "" {
			t.Fatal("short spike interrupted service", h)
		}
		for range 3 {
			sample(20, 80)
		}
		if h.rate() != 4 || !h.Reduced || h.guard() != "" {
			t.Fatal("sustained warnings should only reduce the rate", h)
		}
		for i := 1; i <= 3; i++ {
			if load == "cpu" {
				sample(40, 0)
			} else {
				sample(0, 95)
			}
			if i < 3 && h.guard() != "" || i == 3 && h.guard() != load {
				t.Fatal("wrong hard stop", load, i, h)
			}
		}
		sample(0, 0)
		start := h.at
		for _, step := range []struct{ seconds, rate int }{{29, 0}, {30, 2}, {60, 4}, {90, 8}} {
			h.at = start.Add(time.Duration(step.seconds) * time.Second)
			h.trackPressure()
			var s scheduler
			s.limit(h.rate(), h.guard())
			if s.parallel != step.rate || h.Reduced != (step.rate < 8) {
				t.Fatal("incorrect recovery", step, h)
			}
		}
	}
}

func TestPerformanceImmediateStops(t *testing.T) {
	for reason, change := range map[string]func(*health){
		"memory":      func(h *health) { h.AvailableKiB = 0 },
		"rss":         func(h *health) { h.ServiceRSSKiB = 32 * 1024 },
		"conntrack":   func(h *health) { h.Conntrack = 800 },
		"system_load": func(h *health) { h.CoreCPU = []float64{80, 100} },
	} {
		h := health{HighPerformance: true, Limit: 1000, AvailableKiB: 512 * 1024, ServiceCPU: 48, SoftIRQ: []float64{96}}
		change(&h)
		h.trackPressure()
		if h.guard() != reason {
			t.Fatal("load spike masked an immediate stop", reason, h)
		}
	}
}
