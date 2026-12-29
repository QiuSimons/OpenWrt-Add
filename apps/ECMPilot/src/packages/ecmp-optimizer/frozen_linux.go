// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A restart can retain the same name and address after a redial. Check the
// kernel link instance and carrier generation, and netifd's PPP session age.
type wireIdentity struct {
	Index, Lower, Kind int
	Carrier            string
	Session            int64
}

func carrierID(device string) string {
	s := read("/sys/class/net/" + device + "/carrier_changes")
	if _, err := strconv.ParseUint(s, 10, 64); err != nil {
		return ""
	}
	return s
}

func identifyWire(d *daemon) wireIdentity {
	var unknown wireIdentity
	dev := d.cfg.device
	root := "/sys/class/net/" + dev + "/"
	w, err := currentLink(dev)
	if err != nil || w != d.link || w.index <= 0 || read(root+"carrier") != "1" {
		return unknown
	}
	v := wireIdentity{Index: w.index, Carrier: carrierID(dev), Lower: int(number(read(root + "iflink"))), Kind: int(number(read(root + "type")))}
	if v.Carrier == "" || v.Carrier != d.carrier || v.Lower <= 0 || v.Kind <= 0 {
		return unknown
	}
	if v.Kind == 512 { // ARPHRD_PPP
		raw, err := command("", "ubus", "-S", "call", "network.interface."+d.cfg.wan, "status")
		var status struct {
			Up, Pending bool
			L3          string `json:"l3_device"`
			Uptime      int64
		}
		if err != nil || json.Unmarshal([]byte(raw), &status) != nil || !status.Up || status.Pending || status.L3 != dev || status.Uptime <= handoffLifetime {
			return unknown
		}
		v.Session = stampUpgrade().Uptime - status.Uptime
		if v.Session < 0 {
			return unknown
		}
	}
	return v
}

func (w wireIdentity) same(v wireIdentity) bool {
	return w.Index > 0 && w.Index == v.Index && w.Carrier != "" && w.Carrier == v.Carrier &&
		w.Lower == v.Lower && w.Kind == v.Kind && w.Session-v.Session >= -1 && w.Session-v.Session <= 1
}

func (d *daemon) upgradeScope() string {
	c := d.cfg
	var excluded []bool
	if c.preferred != nil {
		excluded = c.preferred.mask[:]
	}
	b, _ := json.Marshal([]any{d.id, c.wan, c.device, d.link.ip, c.address, c.port, c.mode, c.pilotSource, c.strategy, c.floor, c.exclude, excluded, c.validate})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// A frozen generation must still contain exactly the unmodified old map
// (including spent keys), its allocator cursor and an empty lease set.
type frozenMap struct {
	MapID, SetID, RuleID, Cursor int
	Slots                        []int
}

func (f frozenMap) digest() string {
	b, _ := json.Marshal(f)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func readFrozen() (map[string]frozenMap, error) {
	text, err := command("", "nft", "-jn", "list", "table", "ip", "ecmp_optimizer")
	if err != nil {
		return nil, err
	}
	return parseFrozen([]byte(text))
}

func parseFrozen(raw []byte) (map[string]frozenMap, error) {
	type object struct {
		Name, Chain, Comment string
		Handle               int
		Elem                 [][]int
		Expr                 []struct{ Counter *struct{ Packets *int } }
	}
	var table struct {
		Nftables []struct {
			Map, Rule *object
			Set       *struct {
				Name   string
				Handle int
				Elem   []json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		return nil, err
	}
	result := map[string]frozenMap{}
	bad := map[string]bool{}
	for _, entry := range table.Nftables {
		if m := entry.Map; m != nil && strings.HasPrefix(m.Name, "ports_") {
			name := strings.TrimPrefix(m.Name, "ports_")
			v := result[name]
			if v.MapID != 0 || len(m.Elem) > maxSlots {
				bad[name] = true
				continue
			}
			v.MapID = m.Handle
			for _, pair := range m.Elem {
				if len(pair) != 2 || pair[0] < 0 || pair[0] >= maxSlots || pair[1] < lowPort || pair[1] > lastPort {
					bad[name] = true
					break
				}
				for len(v.Slots) <= pair[0] {
					v.Slots = append(v.Slots, 0)
				}
				if v.Slots[pair[0]] != 0 {
					bad[name] = true
					break
				}
				v.Slots[pair[0]] = pair[1]
			}
			result[name] = v
		}
		if s := entry.Set; s != nil && strings.HasPrefix(s.Name, "live_") {
			name := strings.TrimPrefix(s.Name, "live_")
			v := result[name]
			if v.SetID != 0 || len(s.Elem) != 0 {
				bad[name] = true
			}
			v.SetID = s.Handle
			result[name] = v
		}
		if r := entry.Rule; r != nil && strings.HasSuffix(r.Comment, ":cursor") {
			name := strings.TrimSuffix(r.Comment, ":cursor")
			v := result[name]
			if v.RuleID != 0 || r.Chain != "issue_"+name {
				bad[name] = true
			}
			for _, ex := range r.Expr {
				if ex.Counter != nil && ex.Counter.Packets != nil {
					if v.RuleID != 0 {
						bad[name] = true
					}
					v.RuleID = r.Handle
					v.Cursor = *ex.Counter.Packets
				}
			}
			result[name] = v
		}
	}
	for name, v := range result {
		if bad[name] || v.RuleID <= 0 || v.SetID <= 0 || v.MapID <= 0 || v.Cursor < 0 {
			delete(result, name)
		}
	}
	return result, nil
}

func (f frozenMap) matches(d *daemon) bool {
	// Absent keys at the end have no representation in the nft dump.
	slots := d.slots
	for len(slots) > 0 && slots[len(slots)-1] == 0 {
		slots = slots[:len(slots)-1]
	}
	return f.MapID > 0 && f.Cursor == d.last.Cursor && slices.Equal(f.Slots, slots)
}
