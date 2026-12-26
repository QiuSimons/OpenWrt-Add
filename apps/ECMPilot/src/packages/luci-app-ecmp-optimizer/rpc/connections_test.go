// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/binary"
	"testing"
)

func TestPreviousHandshakes(t *testing.T) {
	const businessOK = 2 | 4
	record := func(at uint32, flags byte) []byte {
		b := binary.LittleEndian.AppendUint32(nil, at)
		b = binary.LittleEndian.AppendUint16(b, 61022)
		return binary.LittleEndian.AppendUint32(append(b, flags), 35250)
	}
	for _, tc := range []struct {
		name  string
		at    uint32
		flags byte
	}{
		{"business", 150, businessOK},
		{"probe", 150, 1 | 4},
		{"retransmit", 150, businessOK | 32},
		{"expired", 90, businessOK},
		{"after restart", 201, businessOK},
	} {
		row := connectionRow{Port: 61022}
		missing := map[int]*connectionRow{row.Port: &row}
		data := append(record(tc.at-10, businessOK), record(tc.at, tc.flags)...)
		previousHandshakes(data, missing, 100, 200)
		want := connectionRow{Port: 61022}
		if tc.name == "business" {
			want.Previous, want.PreviousAt = 35.25, 150
		}
		if row != want || len(missing) != 0 {
			t.Errorf("%s: got %+v, pending %d", tc.name, row, len(missing))
		}
	}
}
