// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// This optional detail view reads only the selected scope of the core's
// persisted 11-byte port records. It never asks the core to collect data.
type handshake struct {
	At         int64   `json:"at"`
	Port       int     `json:"port"`
	Kind       string  `json:"kind"`
	OK         bool    `json:"ok"`
	Retransmit bool    `json:"retransmit"`
	RTT        float64 `json:"rtt"`
	Previous   float64 `json:"previous,omitempty"`
	PreviousAt int64   `json:"previousAt,omitempty"`
}

func (s live) handshakes(q request, now int64) object {
	t, ok := s.Targets[q.Target]
	if !ok || q.WAN != "" || q.Step != 0 || q.Offset != 0 || q.To-q.From > 86401 || q.To > now+2 || q.From < now-7*86400 ||
		s.State != "running" || !s.compatible() || t.WAN == "" || t.Address == "" || t.Target == "" || t.Port == 0 {
		return fail("invalid", "查询范围超出限制，请重新选择")
	}
	remote := t.Target + ":" + strconv.Itoa(t.Port)
	limit := min(q.Limit, 50)
	rows := make([]handshake, 0, limit)
	type reference struct {
		at int64
		ms float64
	}
	prior := make(map[int]reference)
	// The journal may flush the first seconds of an hour to the preceding
	// file. Scan that file as well, but keep the reference window strict.
	start := max(q.From-3600, now-7*86400)
	deadline := time.Now().Add(5 * time.Second)
	for hour := start - start%3600 - 3600; hour <= min(q.To+3600, now); hour += 3600 {
		if time.Now().After(deadline) {
			return fail("timeout", "明细读取超时，请稍后重试")
		}
		name := strconv.FormatInt(hour, 10) + "-ports.bin"
		var data []byte
		for _, dir := range []string{historyCache, historyDisk} {
			b, err := readPortBlock(filepath.Join(dir, name), q.Target, t.WAN, t.Address, remote)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return fail("history", "明细读取失败，请稍后重试")
			}
			data = b
			break
		}
		for len(data) >= 11 {
			record := data[:11]
			data = data[11:]
			at := int64(binary.LittleEndian.Uint32(record))
			port := int(binary.LittleEndian.Uint16(record[4:]))
			flags := record[6]
			if at < start || at >= q.To || port < 61000 {
				continue
			}
			ok, repeated := flags&4 != 0, flags&32 != 0
			micros := binary.LittleEndian.Uint32(record[7:])
			switch flags & 3 {
			case 0: // A new exploration starts a different measurement cycle.
				delete(prior, port)
			case 1:
				if ok && !repeated && micros > 0 {
					prior[port] = reference{at, float64(micros) / 1000}
				}
			case 2:
				if at < q.From || (ok && !repeated && micros <= 1_000_000) {
					continue
				}
				row := handshake{At: at, Port: port, Kind: "optimized", OK: ok, Retransmit: repeated, RTT: float64(micros) / 1000}
				if p, found := prior[port]; found && p.at < at && at-p.at < 3600 {
					row.Previous, row.PreviousAt = p.ms, p.at
				}
				// A timeout can be logged after a newer connection completes.
				pos, _ := slices.BinarySearchFunc(rows, at, func(r handshake, t int64) int { return cmp.Compare(t, r.At) })
				if pos >= limit {
					continue
				}
				if len(rows) < limit {
					rows = append(rows, handshake{})
				}
				copy(rows[pos+1:], rows[pos:])
				rows[pos] = row
			}
		}
	}
	return object{"rows": rows, "from": q.From, "to": q.To}
}

func readPortBlock(path, target, wan, address, remote string) ([]byte, error) {
	invalid := errors.New("invalid port archive")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The active hour is replaced atomically. Check the opened inode.
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil, invalid
	}
	header, err := bufio.NewReaderSize(f, 64<<10).ReadSlice('\n')
	var blocks []struct {
		Target, WAN, Address, Remote string
		Size                         int
	}
	if err != nil || json.Unmarshal(header, &blocks) != nil {
		return nil, invalid
	}
	offset := len(header)
	for _, b := range blocks {
		if b.Size < 0 || b.Size%11 != 0 || b.Size > 512<<10 || b.Size > int(info.Size())-offset {
			return nil, invalid
		}
		if b.Target == target && b.WAN == wan && b.Address == address && b.Remote == remote {
			data := make([]byte, b.Size)
			_, err = f.ReadAt(data, int64(offset))
			return data, err
		}
		offset += b.Size
	}
	return nil, nil
}
