// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type connectionRow struct {
	Source     string  `json:"source"`
	Port       int     `json:"port"`
	At         int64   `json:"at,omitempty"`
	RTT        float64 `json:"rtt,omitempty"`
	Retransmit bool    `json:"retransmit,omitempty"`
	Previous   float64 `json:"previous,omitempty"`
	PreviousAt int64   `json:"previousAt,omitempty"`
}

func (s live) connections(data json.RawMessage) object {
	var q struct {
		Target string
		Offset int
	}
	if decodeStrict(data, &q) != nil || !nameRE.MatchString(q.Target) || q.Offset != 0 {
		return fail("invalid", "查询条件有误")
	}
	t, ok := s.Targets[q.Target]
	if !ok || t.Address == "" || s.State != "running" || s.Version != expectedVersion || !s.compatible() {
		return fail("offline", "当前连接不可用")
	}
	var r struct {
		Error       string
		Scope       struct{ Target, WAN, Address, Remote string }
		Connections []connectionRow
		Total       int
	}
	b, err := callCore(object{"kind": "connections", "target": q.Target, "wan": t.WAN})
	remote := t.Target + ":" + strconv.Itoa(t.Port)
	if err != nil || json.Unmarshal(b, &r) != nil || r.Error != "" || r.Scope.Target != q.Target ||
		r.Scope.WAN != t.WAN || r.Scope.Address != t.Address || r.Scope.Remote != remote {
		return fail("offline", "连接数据已变化")
	}
	if r.Connections == nil {
		r.Connections = []connectionRow{}
	}
	// A connection can outlive the daemon. A prior handshake on that WAN
	// port is a reference only, never a measurement of the current flow.
	missing := map[int]*connectionRow{}
	for i := range r.Connections {
		row := &r.Connections[i]
		if row.At == 0 && row.Port >= 61000 {
			missing[row.Port] = row
		}
	}
	now := time.Now()
	start := now.Unix() - 86400
	for hour := s.Started - s.Started%3600; len(missing) > 0 && hour >= start-3600 && time.Since(now) < 250*time.Millisecond; hour -= 3600 {
		name := strconv.FormatInt(hour, 10) + "-ports.bin"
		for _, dir := range []string{historyCache, historyDisk} {
			block, err := readPortBlock(filepath.Join(dir, name), q.Target, t.WAN, t.Address, remote)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				clear(missing)
				break
			}
			previousHandshakes(block, missing, start, s.Started)
			break
		}
	}
	return object{"rows": r.Connections, "total": r.Total, "updated": s.Updated}
}

func previousHandshakes(data []byte, missing map[int]*connectionRow, start, until int64) {
	for end := len(data); end >= 11 && len(missing) > 0; end -= 11 {
		b := data[end-11 : end]
		port := int(binary.LittleEndian.Uint16(b[4:]))
		row := missing[port]
		if row == nil {
			continue
		}
		delete(missing, port)
		at := int64(binary.LittleEndian.Uint32(b))
		if b[6]&(3|4|32) == 2|4 && at >= start && at <= until {
			row.Previous = float64(binary.LittleEndian.Uint32(b[7:])) / 1000
			row.PreviousAt = at
		}
	}
}
