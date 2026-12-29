// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestLiveConnectionHandshakes(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	d := panelDaemon(now.Unix())
	rows := []liveConnection{
		{Source: "192.0.2.3:42111", Port: 61022, id: 123},
		{Source: "192.0.2.3:42112", Port: 15243, id: 124},
		{Source: "192.0.2.3:42113", Port: 61023, id: 125},
	}
	for i, row := range rows {
		syn := segment{port: row.Port, seq: uint32(i + 1), at: now}
		d.packet(syn)
		if i == 2 {
			syn.at = now.Add(time.Second)
			d.packet(syn)
		}
		d.packet(segment{port: row.Port, seq: syn.seq, ack: true, at: syn.at.Add(time.Duration(i+1) * time.Millisecond)})
	}
	if err := d.finish(now.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Another Conntrack snapshot of the same open flows must retain the handshake.
	d.syncConnections(mapping{connections: slices.Clone(rows)})
	d.syncConnections(mapping{connections: slices.Clone(rows)})
	e := engine{targets: []*daemon{d}}
	reply := e.panelAction(panelRequest{Kind: "connections", Target: d.id}, now.Unix()+8)
	if reply.Error != "" || len(reply.Connections) != len(rows) {
		t.Fatal(reply.Error, reply.Connections)
	}
	byPort := map[int]liveConnection{}
	for _, c := range reply.Connections {
		byPort[c.Port] = c
	}
	wantRTT := []float64{1, 2, 0}
	for i, want := range rows {
		c := byPort[want.Port]
		if c.Source != want.Source || c.At != now.Unix() || c.Retransmit != (i == 2) || c.RTT != wantRTT[i] {
			t.Fatalf("wrong handshake for %s: %+v", want.Source, c)
		}
	}
	if status, err := json.Marshal(d.status(now.Unix() + 8)); err != nil || bytes.Contains(status, []byte("192.0.2.3")) {
		t.Fatal("client details must stay out of the status snapshot", err)
	}
}

func TestLiveConnectionIdentity(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	original := liveConnection{Source: "192.0.2.3:42111", Port: 61022, id: 123}
	nextID, nextSource := original, original
	nextID.id++
	nextSource.Source = "192.0.2.4:42111"
	other := nextSource
	other.id++
	for _, rows := range [][]liveConnection{{nextID}, {nextSource}, {original, other}, nil} {
		d := panelDaemon(now.Unix())
		d.packet(segment{port: original.Port, seq: 1, at: now})
		d.packet(segment{port: original.Port, seq: 1, ack: true, at: now.Add(time.Millisecond)})
		if err := d.finish(now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		d.syncConnections(mapping{connections: []liveConnection{original}})
		d.syncConnections(mapping{connections: rows})
		if len(d.connections) != len(rows) {
			t.Fatal("stale or missing connection", d.connections)
		}
		if rows == nil {
			d.syncConnections(mapping{connections: []liveConnection{original}})
		}
		for _, c := range d.connections {
			if c.At != 0 || c.RTT != 0 {
				t.Fatal("handshake on an ambiguous or reused port", c)
			}
		}
	}
}
