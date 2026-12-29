// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"time"
)

type request struct {
	Kind, Target, WAN   string
	Port, Offset, Limit int
	From, To, Step      int64
	Bins                bool
}

func (s live) query(method string, data json.RawMessage) object {
	var q request
	invalid := fail("invalid", "查询条件有误，请调整后重试")
	if decodeStrict(data, &q) != nil || q.Offset < 0 || q.Offset > 2000000 || q.Limit < 0 ||
		q.From < 0 || q.To < 0 || q.Step < 0 || q.Step > 86400 ||
		q.Target != "" && !nameRE.MatchString(q.Target) || q.WAN != "" && !nameRE.MatchString(q.WAN) {
		return invalid
	}
	if method != "history" {
		q.Kind = method
	}
	if q.Port != 0 && q.Kind != "timeline" || q.Bins && q.Kind != "target" {
		return invalid
	}
	now := time.Now().Unix()
	if q.To == 0 {
		q.To = now + 1
	}
	if q.From == 0 {
		q.From = q.To - 86400
	}
	if q.To > now+86400 || q.From >= q.To || q.To-q.From > 91*86400 {
		return invalid
	}
	if q.Limit == 0 {
		q.Limit = 128
	}
	q.Limit = min(q.Limit, 512)
	// Keep the rpcd list of permitted operations separate from core commands.
	switch q.Kind {
	case "handshakes":
		return s.handshakes(q, now)
	case "resource":
		q.Target, q.WAN = "", ""
		q.Step = max(60, q.Step)
	case "daily", "event":
		q.Step = 0
	case "target":
		q.Step = max(900, q.Step)
	case "distribution", "decay", "timeline", "ports":
		// These views group by endpoint or port over the entire requested range.
		q.Step = 0
		if method != q.Kind {
			return invalid
		}
		if q.Kind == "timeline" || q.Kind == "ports" {
			if _, ok := s.Targets[q.Target]; !ok {
				return fail("invalid_target", "未找到该目标，请刷新页面后重试")
			}
			if q.Kind == "timeline" && (q.Port < 61000 || q.Port > 65535) {
				return invalid
			}
		}
		if !s.extended() {
			if method == "ports" {
				return s.oldPorts(q)
			}
			return object{"rows": []object{}, "partial": true}
		}
	default:
		return invalid
	}
	base := q
	if method == "distribution" || method == "decay" {
		base.Kind = "target"
	}
	result := newPage(q)
	var err error
	if s.extended() {
		err = base.readArchives(result)
	} else {
		err = base.readOld(result.add)
	}
	if err != nil && !errors.Is(err, fullPage) {
		return fail("history", "历史数据读取失败，请稍后重试")
	}
	if err = result.flush(); err != nil && !errors.Is(err, fullPage) {
		return fail("history", "历史数据读取失败，请稍后重试")
	}
	return result.response()
}

var fullPage = errors.New("end of page")

// A single invocation streams newest first. Only the current time bucket
// and a bounded response must fit in memory.
func (q request) readCore(consume func(json.RawMessage) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	input, _ := json.Marshal(object{"kind": q.Kind, "target": q.Target, "from": q.From, "to": q.To, "wan": q.WAN, "port": q.Port})
	cmd := exec.CommandContext(ctx, corePath, "panel")
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 16384), 2<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		if !json.Valid(line) || bytes.Contains(line, []byte("\"error\":")) {
			err = errors.New("core query failed")
			break
		}
		if err = consume(line); err != nil {
			break
		}
	}
	if err == nil {
		err = scanner.Err()
	}
	if err != nil {
		cancel()
	}
	wait := cmd.Wait()
	if err != nil {
		return err
	}
	return wait
}

func (q request) readOld(consume func(json.RawMessage) error) error {
	retention := map[string]int64{"target": 7, "daily": 30, "resource": 1, "event": 30}
	q.From = max(q.From, time.Now().Unix()-retention[q.Kind]*86400)
	for _, file := range existing(q.Kind, q.From, q.To) {
		b, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var rows []json.RawMessage
		if err = json.Unmarshal(b, &rows); err != nil {
			return err
		}
		for i := len(rows) - 1; i >= 0; i-- {
			if err = consume(rows[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

type page struct {
	request
	bucket, day int64
	seen, bytes int
	bucketStart int
	more        bool
	entries     []json.RawMessage
	groups      map[identity]*aggregate
	resource    resource
}

func newPage(q request) *page {
	p := &page{request: q, entries: []json.RawMessage{}, bucket: -1, groups: make(map[identity]*aggregate)}
	if q.Step > 0 {
		p.day = dayStart(time.Now().Unix())
	}
	return p
}
func (p *page) emit(data any) error {
	if p.seen < p.Offset {
		p.seen++
		return nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(p.entries) >= p.Limit || len(p.entries) > 0 && p.bytes+len(raw) > 240<<10 {
		p.more = true
		return fullPage
	}
	p.entries = append(p.entries, raw)
	p.bytes += len(raw)
	p.seen++
	return nil
}
func (p *page) response() object {
	data := object{"rows": p.entries, "from": p.From, "to": p.To, "step": p.Step}
	if p.more {
		data["next"] = p.seen
		// Resume at the first unfinished bucket. Reusing an absolute offset
		// against the entire month would read all newer files on every page.
		if p.Step > 0 && p.bucket >= 0 {
			data["cursor"] = object{"to": min(p.To, p.bucket+p.Step), "offset": p.seen - p.bucketStart}
		}
	}
	return data
}
func (p *page) flush() error {
	if p.more {
		return fullPage
	}
	if p.Kind == "resource" && p.resource.Samples > 0 {
		v := p.resource
		v.At = p.bucket
		p.resource = resource{}
		return p.emit(struct {
			resource
			End int64
		}{v, min(p.To, p.bucket+p.Step)})
	}
	ids := make([]identity, 0, len(p.groups))
	for i := range p.groups {
		ids = append(ids, i)
	}
	sort.Slice(ids, func(a, b int) bool {
		i, j := ids[a], ids[b]
		if i.WAN != j.WAN {
			return i.WAN < j.WAN
		}
		if i.Target != j.Target {
			return i.Target < j.Target
		}
		if i.Address != j.Address {
			return i.Address < j.Address
		}
		if i.Remote != j.Remote {
			return i.Remote < j.Remote
		}
		if i.By != j.By {
			return i.By < j.By
		}
		return i.Bucket < j.Bucket
	})
	for _, i := range ids {
		row := p.groups[i].result(i, p.Kind, p.Bins)
		if p.Step > 0 {
			row["At"], row["End"] = p.bucket, min(p.bucket+p.Step, p.To)
		}
		if err := p.emit(row); err != nil {
			return err
		}
	}
	clear(p.groups)
	return nil
}
func (p *page) group(i identity) *aggregate {
	if p.groups[i] == nil {
		p.groups[i] = &aggregate{}
	}
	return p.groups[i]
}
func (p *page) add(raw json.RawMessage) error {
	if p.Kind == "ports" || p.Kind == "timeline" {
		return p.emit(raw)
	}
	var header struct {
		At, From    int64
		Target, WAN string
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return err
	}
	at := header.At
	if header.From > 0 {
		at = header.From
	}
	if at < p.From || at >= p.To || p.Target != "" && p.Target != header.Target || p.WAN != "" && p.WAN != header.WAN {
		return nil
	}
	if p.Kind == "event" {
		return p.emit(raw)
	}
	if p.Kind == "daily" {
		var d struct {
			At                           int64
			Target, WAN, Address, Remote string
			Counts                       map[string]int64
			Issued                       int64
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		d.Issued = max(0, d.Counts["issued"]-d.Counts["pilot"])
		return p.emit(d)
	}
	if p.Step > 0 {
		start := at - ((at-p.day)%p.Step+p.Step)%p.Step
		if p.bucket != start {
			if p.bucket > start || p.bucket < 0 {
				if err := p.flush(); err != nil {
					return err
				}
			} else {
				return fmt.Errorf("history out of order")
			}
			p.bucket, p.bucketStart = start, p.seen
		}
	}
	if p.Kind == "resource" {
		var d resource
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		p.resource.add(d)
		return nil
	}
	var row point
	if err := json.Unmarshal(raw, &row); err != nil {
		return err
	}
	id := identity{Target: row.Target, WAN: row.WAN, Address: row.Address, Remote: row.Remote}
	if p.Kind == "decay" {
		for _, a := range row.Decay {
			id.By, id.Bucket = a.By, a.Bucket
			p.group(id).addAge(row.Control, a)
		}
	} else {
		p.group(id).addPoint(row, p.Kind == "distribution")
	}
	return nil
}
