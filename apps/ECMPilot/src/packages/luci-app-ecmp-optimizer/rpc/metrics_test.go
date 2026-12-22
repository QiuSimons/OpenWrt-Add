// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"testing"
	"time"
)

func TestWindowMediansFollowTrafficWeights(t *testing.T) {
	var a aggregate
	add := func(control, live float64, controls, attempts int) {
		a.addPoint(point{
			Control:   timing{N: controls, Median: &control},
			Optimized: timing{N: attempts, Median: &live},
		}, false)
	}
	add(100, 60, 10, 1)
	add(200, 180, 1, 3)
	add(500, 50, 0, 10) // No control in this window.
	row := a.result(identity{}, "target", false)
	if got := row["Typical"]; got != (pair{N: 4, ControlN: 11, Random: 175, Preferred: 150}) {
		t.Fatalf("paired medians: %+v", got)
	}
	if _, ok := row["Optimized"].(object)["Slow"]; ok {
		t.Fatal("missing bins must not imply zero slow handshakes")
	}
}

func TestSlowHandshakesBeforeCompaction(t *testing.T) {
	var a aggregate
	traffic := timing{N: 1026}
	for us := 998976; us <= 1000001; us++ {
		traffic.Bins = append(traffic.Bins, [2]int{us, 1})
	}
	a.addPoint(point{Optimized: traffic}, false)
	row := a.result(identity{}, "target", false)
	if got := row["Optimized"].(object)["Slow"]; got != 1 {
		t.Fatalf("strict one-second boundary: %v", got)
	}
	a.addPoint(point{Optimized: timing{Dropped: 1}}, false)
	if _, ok := a.result(identity{}, "target", false)["Optimized"].(object)["Slow"]; ok {
		t.Fatal("dropped samples must suppress the count")
	}
}

func TestRunningCoreMustMatchInstalledPackage(t *testing.T) {
	s := live{State: "running", Updated: time.Now().Unix(), Version: expectedVersion, PanelAPI: currentAPI}
	for _, revision := range []string{"", "1.2.0-r1", expectedVersion} {
		s.PackageVersion = revision
		if s.compatible() != (revision == expectedVersion) {
			t.Fatalf("installed %q, running %q", expectedVersion, revision)
		}
	}
}
