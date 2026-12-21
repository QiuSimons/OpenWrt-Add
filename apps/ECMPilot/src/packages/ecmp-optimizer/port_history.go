// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
)

// Never identify a port by the UCI name alone. The same number on a
// different WAN, public address or server is a different observation.
type portScope struct {
	Target, WAN, Address, Remote string
}

func (d *daemon) scope() portScope {
	return portScope{d.id, d.cfg.wan, d.link.ip, fmt.Sprintf("%s:%d", d.addr, d.cfg.port)}
}

type timelinePoint struct {
	At         int64   `json:"at"`
	Kind       string  `json:"kind"`
	RTT        float64 `json:"rtt"`
	OK         bool    `json:"ok"`
	Kept       bool    `json:"kept"`
	N          int     `json:"n"`
	Checked    int     `json:"checked,omitempty"`
	Accepted   int     `json:"accepted,omitempty"`
	Attempts   int     `json:"attempted,omitempty"`
	Connected  int     `json:"connected,omitempty"`
	Retransmit bool    `json:"retransmit,omitempty"`
}

// Per-scope detail has a fixed width: Unix seconds, source port, flags,
// RTT in microseconds. No source identity or payload is retained.
const (
	traceWidth    = 11
	maxPortHour   = 512 << 10
	maxPortFile   = 2 << 20
	connectedFlag = 4
	checkedFlag   = 8
	keptFlag      = 16
	repeatedFlag  = 32
)

var invalidArchive = errors.New("invalid port archive")
var traceKinds = [...]string{explore, recheck, business}

func (w *window) logPort(v historySample, checked, kept bool) {
	if len(w.log) >= 4096*traceWidth {
		w.discarded++
		return
	}
	flags := byte(slices.Index(traceKinds[:], v.Kind))
	if v.ok {
		flags |= connectedFlag
	}
	if checked {
		flags |= checkedFlag
	}
	if kept {
		flags |= keptFlag
	}
	if v.repeated {
		flags |= repeatedFlag
	}
	b := binary.LittleEndian.AppendUint32(w.log, uint32(v.at))
	b = binary.LittleEndian.AppendUint16(b, uint16(v.Port))
	b = append(b, flags)
	w.log = binary.LittleEndian.AppendUint32(b, uint32(math.Round(v.ms*1000)))
}

func (j *journal) drain(d *daemon) {
	w := &d.window
	if len(w.log) == 0 {
		return
	}
	if j.traces == nil {
		j.traces = map[portScope][]byte{}
	}
	scope := d.scope()
	n := min(len(w.log), max(0, maxPortHour-j.traceBytes)/traceWidth*traceWidth)
	j.traces[scope] = append(j.traces[scope], w.log[:n]...)
	j.traceBytes += n
	w.discarded += (len(w.log) - n) / traceWidth
	w.log = nil
}

func detailRows(b []byte, port int, from, to int64) []timelinePoint {
	var out []timelinePoint
	for len(b) >= traceWidth {
		record := b[:traceWidth]
		b = b[traceWidth:]
		if int(binary.LittleEndian.Uint16(record[4:])) != port {
			continue
		}
		t := int64(binary.LittleEndian.Uint32(record))
		f := record[6]
		if t < from || t >= to || f&3 >= byte(len(traceKinds)) {
			continue
		}
		rtt := float64(binary.LittleEndian.Uint32(record[7:])) / 1000
		p := timelinePoint{At: t, Kind: traceKinds[f&3], RTT: rtt, OK: f&connectedFlag != 0, Kept: f&keptFlag != 0,
			Retransmit: f&repeatedFlag != 0, Attempts: 1}
		if p.OK {
			p.Connected = 1
		}
		if p.RTT > 0 {
			p.N = 1
		}
		if f&checkedFlag != 0 {
			p.Checked = 1
			if p.Kept {
				p.Accepted = 1
			}
		}
		out = append(out, p)
	}
	return out
}

type traceBlock struct {
	portScope
	Size int
}

// A tiny table of contents lets a single-port query skip every other
// target's bytes. Files are immutable once the hour is complete.
func archive(groups map[portScope][]byte) ([]byte, error) {
	blocks := make([]traceBlock, 0, len(groups))
	for key, data := range groups {
		if len(data) > 0 {
			blocks = append(blocks, traceBlock{key, len(data)})
		}
	}
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(blocks); err != nil {
		return nil, err
	}
	if out.Len() > 64<<10 {
		return nil, invalidArchive
	}
	for _, block := range blocks {
		out.Write(groups[block.portScope])
		if out.Len() > maxPortFile {
			return nil, invalidArchive
		}
	}
	return out.Bytes(), nil
}

func readArchive(path string, key *portScope, visit func(portScope, []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	header, err := bufio.NewReaderSize(f, 64<<10).ReadSlice('\n')
	var blocks []traceBlock
	if err != nil || json.Unmarshal(header, &blocks) != nil {
		return invalidArchive
	}
	pos := len(header)
	for _, block := range blocks {
		if block.Size < 0 || block.Size > maxPortFile-pos {
			return invalidArchive
		}
		if key == nil || *key == block.portScope {
			b := make([]byte, block.Size)
			if _, err = f.ReadAt(b, int64(pos)); err != nil {
				return err
			}
			if err = visit(block.portScope, b); err != nil {
				return err
			}
		}
		pos += block.Size
	}
	return nil
}

func (j *journal) restorePorts() error {
	name := fmt.Sprintf("%d-ports.bin", j.hour)
	for _, dir := range []string{j.cache, j.disk} {
		traces := map[portScope][]byte{}
		total := 0
		err := readArchive(filepath.Join(dir, name), nil, func(k portScope, b []byte) error {
			total += len(b)
			if total > maxPortHour || len(b)%traceWidth != 0 {
				return invalidArchive
			}
			traces[k] = b
			return nil
		})
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			j.traces, j.traceBytes = traces, total
		}
		return err
	}
	return nil
}

// Delta-coded port numbers and unsigned varints bound the daily archive
// even when many discoveries occur on each endpoint.
type portSummary struct {
	sum, valid, attempts, connected, checked, accepted uint64
}

func summaries(b []byte, visit func(int, portSummary)) error {
	r := bytes.NewReader(b)
	p := lowPort - 1
	for r.Len() > 0 {
		var delta uint64
		var s portSummary
		for _, value := range []*uint64{&delta, &s.sum, &s.valid, &s.attempts, &s.connected, &s.checked, &s.accepted} {
			n, err := binary.ReadUvarint(r)
			if err != nil {
				return invalidArchive
			}
			*value = n
		}
		if delta == 0 || delta > uint64(lastPort-p) || s.valid > s.connected || s.connected > s.attempts || s.accepted > s.checked {
			return invalidArchive
		}
		p += int(delta)
		visit(p, s)
	}
	return nil
}

func summaryRow(data []byte, port int, at int64) (timelinePoint, error) {
	var row timelinePoint
	err := summaries(data, func(p int, s portSummary) {
		if p != port {
			return
		}
		row = timelinePoint{At: at, Kind: "summary", OK: s.connected > 0, Kept: s.accepted > 0, N: int(s.valid),
			Attempts: int(s.attempts), Connected: int(s.connected), Checked: int(s.checked), Accepted: int(s.accepted)}
		if s.valid > 0 {
			row.RTT = round(float64(s.sum) / float64(s.valid) / 1000)
		}
	})
	return row, err
}

func dailyArchive(paths []string) ([]byte, error) {
	// Only one dense endpoint is expanded at a time, off the scheduler.
	var table [lastPort - lowPort + 1]portSummary
	groups := map[portScope][]byte{}
	size := 0
	for _, path := range paths {
		err := readArchive(path, nil, func(k portScope, b []byte) error {
			if len(b)%traceWidth != 0 {
				return invalidArchive
			}
			clear(table[:])
			err := summaries(groups[k], func(p int, s portSummary) { table[p-lowPort] = s })
			if err != nil {
				return err
			}
			for len(b) > 0 {
				p := int(binary.LittleEndian.Uint16(b[4:]))
				if p < lowPort {
					return invalidArchive
				}
				f := b[6]
				us := binary.LittleEndian.Uint32(b[7:])
				s := &table[p-lowPort]
				s.attempts++
				if f&connectedFlag != 0 {
					s.connected++
				}
				if us > 0 {
					s.valid++
					s.sum += uint64(us)
				}
				if f&checkedFlag != 0 {
					s.checked++
					if f&keptFlag != 0 {
						s.accepted++
					}
				}
				b = b[traceWidth:]
			}
			size -= len(groups[k])
			packed := groups[k][:0]
			prev := lowPort - 1
			for i := range table {
				s := &table[i]
				if s.attempts == 0 {
					continue
				}
				p := lowPort + i
				for _, v := range [...]uint64{uint64(p - prev), s.sum, s.valid, s.attempts, s.connected, s.checked, s.accepted} {
					packed = binary.AppendUvarint(packed, v)
				}
				prev = p
			}
			groups[k] = packed
			size += len(packed)
			if size > maxPortFile {
				return invalidArchive
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return archive(groups)
}
