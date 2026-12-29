// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
)

type portRange struct{ first, last int }

func parseRange(part string) (int, int, bool) {
	a, b, pair := strings.Cut(strings.TrimSpace(part), "-")
	if !pair {
		b = a
	}
	lo, err1 := strconv.Atoi(a)
	hi, err2 := strconv.Atoi(b)
	return lo, hi, err1 == nil && err2 == nil && lo <= hi
}

// UCI lists excluded source ports in ascending order. Keep the allowed
// intervals identical for kernel NAT and independent random controls.
func ordinaryRanges(exclude string) ([]portRange, error) {
	next := 1024
	var spans []portRange
	if exclude != "" {
		for _, part := range strings.Split(exclude, ",") {
			lo, hi, ok := parseRange(part)
			if !ok || lo < next || hi >= lowPort {
				return nil, errors.New("invalid or overlapping exclude_ports")
			}
			if next < lo {
				spans = append(spans, portRange{next, lo - 1})
			}
			next = hi + 1
		}
	}
	if next < lowPort {
		spans = append(spans, portRange{next, lowPort - 1})
	}
	if len(spans) == 0 {
		return nil, errors.New("exclude_ports leaves no ordinary ports")
	}
	return spans, nil
}

func (d *daemon) controlPort() int {
	if d.cfg.exclude == "" {
		return 1024 + rand.IntN(lowPort-1024)
	}
	i := rand.IntN(d.ordinaryCount)
	for _, span := range d.ordinary {
		size := span.last - span.first + 1
		if i < size {
			return span.first + i
		}
		i -= size
	}
	panic("invalid ordinary port count")
}

// Choose each interval according to its share of the remaining ports.
// One counter on the calling rule counts the flow regardless of interval.
func (d *daemon) ordinaryNAT() (setup, action string) {
	if d.cfg.exclude == "" {
		return "", "masquerade to :1024-60999 fully-random"
	}
	chain := "normal_" + d.id
	var rules strings.Builder
	fmt.Fprintf(&rules, "add chain %s %s\n", table, chain)
	left := d.ordinaryCount
	for _, span := range d.ordinary {
		size := span.last - span.first + 1
		fmt.Fprintf(&rules, "add rule %s %s meta l4proto tcp ", table, chain)
		if size < left {
			fmt.Fprintf(&rules, "numgen random mod %d < %d ", left, size)
		}
		fmt.Fprintf(&rules, "masquerade to :%d-%d fully-random\n", span.first, span.last)
		left -= size
	}
	return rules.String(), "goto " + chain
}
