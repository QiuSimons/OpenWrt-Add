// SPDX-License-Identifier: GPL-3.0-only

package main

import "slices"

// Keep client endpoints in the live panel only. The journal and the global
// status file contain no client identities or Conntrack IDs.
type liveConnection struct {
	Source     string  `json:"source"`
	Port       int     `json:"port"`
	At         int64   `json:"at,omitempty"`
	RTT        float64 `json:"rtt,omitempty"`
	Retransmit bool    `json:"retransmit,omitempty"`
	id         uint32
}

// A WAN-side handshake identifies a port on this exact target and link.
// Bind it at the next dump, then retain it only for the same connection.
func (d *daemon) syncConnections(m mapping) {
	rows := m.connections
	slices.SortFunc(rows, func(a, b liveConnection) int { return a.Port - b.Port })
	keep := make(map[int]liveConnection, len(rows))
	for i, row := range rows {
		sample, ok := d.flowSamples[row.Port]
		if !ok || row.id == 0 || m.active > len(rows) ||
			i > 0 && rows[i-1].Port == row.Port || i+1 < len(rows) && rows[i+1].Port == row.Port {
			continue
		}
		if sample.id != 0 && (row.id != sample.id || row.Source != sample.Source) {
			continue
		}
		row.At, row.RTT, row.Retransmit = sample.At, sample.RTT, sample.Retransmit
		rows[i] = row
		keep[row.Port] = row
	}
	d.connections, d.flowSamples = rows, keep
}
