// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

type excludedPorts struct {
	mask  [lastPort - lowPort + 1]bool
	count int
}

func parsePreferred(raw string) (*excludedPorts, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var x excludedPorts
	for _, part := range strings.Split(raw, ",") {
		lo, hi, ok := parseRange(part)
		if !ok || lo < lowPort || hi > lastPort {
			return nil, fmt.Errorf("invalid exclude_preferred_ports entry: %q", part)
		}
		for port := lo; port <= hi; port++ {
			if !x.mask[port-lowPort] {
				x.count++
				x.mask[port-lowPort] = true
			}
		}
	}
	return &x, nil
}

func (x *excludedPorts) has(port int) bool {
	return x != nil && port >= lowPort && port <= lastPort && x.mask[port-lowPort]
}

const maxSlots = 512

type pool struct {
	id, addr    string
	excluded    *excludedPorts
	cursor      int
	closing     map[int]bool
	freshBuffer []int
	ports       [lastPort - lowPort + 1]quality
	busy        map[int]bool
	slots       []int
	head        int
	// Held from scheduling through the last result, including vacant controls.
	reserved map[int]bool
}

func (p *pool) mark(port int, until int64) {
	if port < lowPort || port > lastPort {
		return
	}
	q := &p.ports[port-lowPort]
	q.hold = max(q.hold, until)
}
func (p *pool) ready(now int64, port int) bool {
	return !p.excluded.has(port) && !p.busy[port] && !p.reserved[port] && p.ports[port-lowPort].hold <= now
}

func (p *pool) reconcile(now int64, busy map[int]bool, cursor int) error {
	p.cursor = cursor
	if cursor < p.head {
		return fmt.Errorf("allocator cursor reset")
	}
	for port := range p.busy {
		if !busy[port] {
			if p.closing[port] {
				p.mark(port, now+6)
			} else {
				p.mark(port, now+cooldown)
			}
			delete(p.closing, port)
		}
	}
	p.busy = busy
	for p.head < min(cursor, len(p.slots)) {
		port := p.slots[p.head]
		p.mark(port, now+cooldown)
		delete(p.reserved, port)
		p.head++
	}
	for _, port := range p.slots[p.head:] {
		if p.busy[port] {
			return fmt.Errorf("unissued port %d already mapped", port)
		}
	}
	return nil
}

func (p *pool) candidates(now int64) (spare, fresh []int) {
	fresh = p.freshBuffer[:0]
	for i, q := range p.ports {
		port := lowPort + i
		if !p.ready(now, port) {
			continue
		}
		if q.good(now + 16) {
			spare = append(spare, port)
		} else if q.at == 0 || now-q.at >= ttl {
			fresh = append(fresh, port)
		}
	}
	// Newest measurements first. Retest the oldest spares independently.
	slices.SortFunc(spare, func(a, b int) int { return int(p.ports[b-lowPort].at - p.ports[a-lowPort].at) })
	p.freshBuffer = fresh
	return spare, fresh
}

// A zero is an absent map key. Keep the other keys at their original
// positions because the kernel can consume them while a refresh is built.
func (p *pool) available() int {
	return len(p.slots) - p.head - countVacant(p.slots[p.head:])
}

func (p *pool) contiguous() int {
	tail := p.slots[p.head:]
	if gap := slices.Index(tail, 0); gap >= 0 {
		return gap
	}
	return len(tail)
}

func countVacant(slots []int) int {
	empty := 0
	for _, port := range slots {
		if port == 0 {
			empty++
		}
	}
	return empty
}

// Keep replacements for keys that cannot safely last a full cooldown.
func (p *pool) due(now int64) int {
	n := 0
	for _, port := range p.slots[p.head:] {
		if port == 0 || p.excluded.has(port) || !p.ports[port-lowPort].good(now+cooldown+16) {
			n++
		}
	}
	return n
}

// Reserve up to one regular batch of replacements for the next burst.
func (p *pool) front(now, horizon int64) (missing, expiring int) {
	for _, port := range p.slots[p.head:min(p.head+16, len(p.slots))] {
		if port == 0 || p.excluded.has(port) || !p.ports[port-lowPort].good(now+15) {
			missing++
		} else if !p.ports[port-lowPort].good(now + 15 + horizon) {
			expiring++
		}
	}
	return missing, expiring
}

// While the cursor advances, only append new keys or atomically replace an
// unspent key by a different, reserved port. Retired values remain fenced
// even if a concurrent SYN used the previous generation just before commit.
func (p *pool) publish(now int64, target int, spare []int, active bool) (string, error) {
	var batch string
	// At the map limit, the last few keys may run out in a single burst.
	// Switch to disjoint reserves while the old tail is still fenced.
	rotate := len(p.slots) == maxSlots && p.available() < min(target/2, len(spare))
	reset := p.head == len(p.slots) && p.cursor > 0 || !active && len(p.slots) > 0
	if reset || rotate {
		for _, port := range p.slots[p.head:] {
			p.mark(port, now+cooldown)
			delete(p.reserved, port)
		}
		p.head = 0
		p.cursor = 0
		p.slots = nil
		batch = p.issueBatch(0, nil, true)
	}
	if !active {
		return batch + p.lease(false), nil
	}
	// Fill existing gaps at the front first. Only withhold spare ports
	// from the tail when enough keys remain for a burst.
	frontGap := false
	if p.available() >= 16 && len(spare) > 0 {
		// Only hold back replacements needed during the next cooldown.
		missing, expiring := p.front(now, 180)
		frontGap = missing > 0
		spare = spare[:min(len(spare), max(missing, len(spare)-min(8, expiring)))]
	}
	take := func() (int, error) {
		port := spare[0]
		spare = spare[1:]
		if !p.ready(now, port) || !p.ports[port-lowPort].good(now) {
			return 0, fmt.Errorf("invalid reservation %d", port)
		}
		p.reserved[port] = true
		return port, nil
	}
	needed := p.due(now)
	for idx := p.head; idx < len(p.slots); idx++ {
		old := p.slots[idx]
		if old != 0 {
			q := p.ports[old-lowPort]
			if !p.excluded.has(old) && q.good(now+15) {
				// A later key can expire seconds before the cursor. When
				// filling a front gap, include earlier keys due next tick in
				// the same atomic update. Never revoke a valid key unbacked.
				imminent := frontGap && idx < p.head+16 && !q.good(now+15+4)
				if len(spare) == 0 || (!imminent && len(spare) <= needed) ||
					now-q.at < refresh+int64(old%540) || p.ports[spare[0]-lowPort].at <= q.at+300 {
					continue
				}
			}
			p.mark(old, now+cooldown)
			delete(p.reserved, old)
			batch += fmt.Sprintf("delete element %s ports_%s { %d }\n", table, p.id, idx)
			p.slots[idx] = 0
		}
		// An unfilled key costs a lookup but never moves a live reservation.
		if len(spare) > 0 {
			port, err := take()
			if err != nil {
				return "", err
			}
			p.slots[idx] = port
			batch += p.issueBatch(idx, []int{port}, false)
		}
	}
	start := len(p.slots)
	// Never renumber a live slot or append past the bounded map.
	for len(spare) > 0 && len(p.slots) < maxSlots && len(p.slots)-p.head < target {
		port, err := take()
		if err != nil {
			return "", err
		}
		p.slots = append(p.slots, port)
	}
	batch += p.issueBatch(start, p.slots[start:], false)
	return batch + p.lease(true), nil
}

func shuffle[T any](a []T) { rand.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] }) }
