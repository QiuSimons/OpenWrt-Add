// SPDX-License-Identifier: GPL-3.0-only

package main

import "testing"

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
	check := func(at int64, reduced bool, guard string, want ...int) {
		t.Helper()
		e.limit(reduced, guard)
		e.startNext(at)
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
	check(begin-1, false, "")
	check(begin, false, "", 1)
	if _, err := e.targets[0].update(begin, mapping{}, counters{}, ""); err != nil || e.targets[0].batchOpen || e.targets[0].maintain(panelRequest{}, begin) != "protected" {
		t.Fatal("skipped startup gate", err)
	}
	check(begin+30, true, "", 1)
	check(begin+57, true, "", 1)
	check(begin+58, true, "", 1, 2)
	check(begin+87, false, "", 1, 2)
	check(begin+88, false, "", 1, 2, 0)
	check(begin+500, true, "resource", 1, 2, 0)
	check(begin+504, true, "", 1, 2, 0, 3)
}
