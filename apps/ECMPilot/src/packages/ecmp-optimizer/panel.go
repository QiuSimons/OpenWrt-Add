// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const panelSocket = stateDir + "/panel.sock"
const panelAPI = 1

type panelRequest struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	WAN    string `json:"wan"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
	Port   int    `json:"port"`
	Action string `json:"action"`
}
type panelError struct {
	Error string `json:"error"`
}

func (q panelRequest) valid() bool {
	if q.Target != "" && !sectionName.MatchString(q.Target) || q.WAN != "" && !sectionName.MatchString(q.WAN) ||
		q.From < 0 || q.To < 0 || q.To > 0 && q.From >= q.To || q.Port != 0 && (q.Port < lowPort || q.Port > lastPort) {
		return false
	}
	if q.Kind != "command" && q.Action != "" {
		return false
	}
	switch q.Kind {
	case "version":
		return q == (panelRequest{Kind: "version"})
	case "target", "daily", "resource", "event":
		return q.Port == 0
	case "ports", "connections":
		return q.Target != "" && q.Port == 0
	case "timeline":
		return q.Target != "" && q.Port != 0
	case "command":
		if q.From != 0 || q.To != 0 {
			return false
		}
		switch q.Action {
		case "clear":
			return q.Target == "" && q.WAN == "" && q.Port == 0
		case "relearn", "anchor_check":
			return q.Target != "" && q.Port == 0
		case "recheck":
			return q.Target != ""
		}
	}
	return false
}

func decodePanel(in io.Reader) (panelRequest, error) {
	var q panelRequest
	data, err := io.ReadAll(io.LimitReader(in, 2049))
	if err != nil || len(data) > 2048 {
		return q, errors.New("invalid_request")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.valid() {
		return q, errors.New("invalid_request")
	}
	return q, nil
}

func (q *panelRequest) bounds(now int64, kind string) {
	if q.To == 0 {
		q.To = now + 1
	}
	q.From = max(q.From, now-retention(kind))
}

func (q panelRequest) history(enc *json.Encoder, disk, cache string, now int64, legacy bool) error {
	q.bounds(now, q.Kind)
	files, err := listHistory(disk, cache)
	if err != nil {
		return err
	}
	// A cached partial hour supersedes an earlier shutdown snapshot.
	selected := map[int64]archiveFile{}
	for _, f := range files {
		if f.kind == q.Kind && f.at < q.To && f.at+f.width()+interval >= q.From {
			selected[f.at] = f
		}
	}
	files = files[:0]
	for _, f := range selected {
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b archiveFile) int { return cmp.Compare(b.at, a.at) })
	for _, f := range files {
		var rows []json.RawMessage
		if err := readHistory(f.path, &rows); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		for i := len(rows) - 1; i >= 0; i-- {
			var header struct {
				At, From    int64
				Target, WAN string
			}
			row := rows[i]
			if json.Unmarshal(row, &header) != nil {
				continue
			}
			stamp := header.At
			if !legacy && q.Kind == "target" && header.From > 0 {
				stamp = header.From
			}
			if stamp < q.From || stamp >= q.To ||
				q.Target != "" && q.Target != header.Target || q.WAN != "" && header.WAN != q.WAN {
				continue
			}
			if legacy {
				var point targetPoint
				if json.Unmarshal(row, &point) != nil {
					continue
				}
				point.Control.Bins, point.Optimized.Bins, point.Ordinary.Bins, point.Recheck.Bins, point.Decay = nil, nil, nil, nil, nil
				if err = enc.Encode(point); err != nil {
					return err
				}
			} else if err = enc.Encode(row); err != nil {
				return err
			}
		}
	}
	return nil
}

func (q panelRequest) timeline(enc *json.Encoder, disk, cache string, now int64, current panelReply) error {
	q.bounds(now, "summary")
	from := max(q.From, now-retention("ports"))
	rows := current.Timeline
	files, err := listHistory(disk, cache)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if !f.port() || f.at >= q.To || f.at+f.width() < q.From || seen[filepath.Base(f.path)] {
			continue
		}
		if f.kind == "ports" && (f.at == current.Hour || f.at+3600 < from) {
			continue
		}
		seen[filepath.Base(f.path)] = true
		err = readArchive(f.path, &current.Scope, func(_ portScope, b []byte) error {
			if f.kind == "ports" {
				rows = append(rows, detailRows(b, q.Port, from, q.To)...)
			} else if f.at >= q.From {
				p, e := summaryRow(b, q.Port, f.at)
				if e != nil {
					return e
				}
				if p.Kind != "" {
					rows = append(rows, p)
				}
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	slices.SortFunc(rows, func(a, b timelinePoint) int { return cmp.Compare(b.At, a.At) })
	for _, row := range rows {
		if err = enc.Encode(row); err != nil {
			return err
		}
	}
	return nil
}

func panelCall(q panelRequest, path string) (panelReply, error) {
	var result panelReply
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return result, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if err = json.NewEncoder(c).Encode(q); err != nil {
		return result, err
	}
	if err = c.(*net.UnixConn).CloseWrite(); err != nil {
		return result, err
	}
	err = json.NewDecoder(io.LimitReader(c, 2<<20)).Decode(&result)
	return result, err
}

func panelCLI(in io.Reader, out io.Writer, legacy bool) {
	buf := bufio.NewWriter(out)
	defer buf.Flush()
	enc := json.NewEncoder(buf)
	now := time.Now().Unix()
	if legacy {
		_ = (panelRequest{Kind: "target"}).history(enc, historyDir, stateDir+"/history", now, true)
		return
	}
	q, err := decodePanel(in)
	if err != nil {
		enc.Encode(panelError{"invalid_request"})
		return
	}
	switch q.Kind {
	case "version":
		enc.Encode(map[string]int{"panel_api": panelAPI})
	case "target", "resource", "daily", "event":
		if q.history(enc, historyDir, stateDir+"/history", now, false) != nil {
			enc.Encode(panelError{"history_unavailable"})
		}
	default:
		if q.Kind == "timeline" {
			q.bounds(now, "summary")
			if q.To <= q.From {
				return
			}
		}
		r, err := panelCall(q, panelSocket)
		if err != nil {
			enc.Encode(panelError{"offline"})
			return
		}
		if r.Error != "" {
			enc.Encode(panelError{r.Error})
			return
		}
		switch q.Kind {
		case "command":
			enc.Encode(map[string]bool{"ok": true})
		case "connections":
			enc.Encode(r)
		case "ports":
			for _, row := range r.Ports {
				if enc.Encode(row) != nil {
					return
				}
			}
		case "timeline":
			if q.timeline(enc, historyDir, stateDir+"/history", now, r) != nil {
				enc.Encode(panelError{"history_unavailable"})
			}
		}
	}
}

type portView struct {
	Port     int     `json:"port"`
	State    string  `json:"state"`
	RTT      float64 `json:"rtt"`
	Verified int64   `json:"verified"`
	Used     int64   `json:"used"`
	Until    int64   `json:"until"`
	Checked  int     `json:"checked"`
	Kept     int     `json:"kept"`
}

func (d *daemon) portViews(now int64) []portView {
	states := map[int]string{}
	for _, p := range d.slots[d.head:] {
		if p != 0 {
			states[p] = "available"
		}
	}
	for _, p := range d.rank.waiting {
		states[p] = "waiting"
	}
	for _, j := range d.queue {
		if j.Kind == recheck {
			states[j.Port] = "waiting"
		}
	}
	for p, a := range d.pending {
		if a.Kind == recheck {
			states[p] = "waiting"
		}
	}
	var rows []portView
	for i, q := range d.ports {
		p := i + lowPort
		if d.excluded.has(p) {
			continue
		}
		state := states[p]
		if state == "" {
			switch {
			case d.busy[p] && !d.closing[p] && d.probes[p] == 0:
				state = "busy"
			case q.good(now) && q.hold > now && (!d.busy[p] || d.closing[p]):
				state = "cooling"
			case q.good(now+16) && d.ready(now, p):
				state = "spare"
			default:
				continue
			}
		}
		a := d.anchors[p]
		ms := q.ms
		if ms == 0 {
			ms = a.probeMS
		}
		until := q.hold
		if until <= now {
			until = 0
		}
		rows = append(rows, portView{p, state, round(ms), a.verified, a.used, until, a.checked, a.kept})
	}
	return rows
}

type panelReply struct {
	Error       string
	Scope       portScope
	Hour        int64
	Ports       []portView
	Connections []liveConnection
	Total       int
	Timeline    []timelinePoint
	done        chan error
}
type panelCallIn struct {
	q     panelRequest
	reply chan panelReply
	until time.Time
}

func (e *engine) listenPanel(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("panel path occupied")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	e.panel = make(chan panelCallIn)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			servePanel(c, e.panel)
		}
	}()
	return l, nil
}

func servePanel(c net.Conn, calls chan<- panelCallIn) {
	defer c.Close()
	deadline := time.Now().Add(3 * time.Second)
	c.SetDeadline(deadline)
	q, err := decodePanel(c)
	enc := json.NewEncoder(c)
	if err != nil || !slices.Contains([]string{"command", "ports", "timeline", "connections"}, q.Kind) {
		enc.Encode(panelReply{Error: "invalid_request"})
		return
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	call := panelCallIn{q, make(chan panelReply, 1), deadline}
	select {
	case calls <- call:
	case <-timer.C:
		return
	}
	select {
	case r := <-call.reply:
		if r.done != nil {
			select {
			case err = <-r.done:
				if err != nil {
					r.Error = "history_unavailable"
				}
			case <-timer.C:
				return
			}
		}
		enc.Encode(r)
	case <-timer.C:
	}
}

func (e *engine) panelAction(q panelRequest, now int64) panelReply {
	if !q.valid() {
		return panelReply{Error: "invalid_request"}
	}
	if q.Kind == "command" && q.Action == "clear" {
		return e.clearHistory(now)
	}
	for _, d := range e.targets {
		if d.id != q.Target || q.WAN != "" && q.WAN != d.cfg.wan {
			continue
		}
		switch q.Kind {
		case "connections":
			return panelReply{Scope: d.scope(), Connections: d.connections, Total: d.established}
		case "ports":
			return panelReply{Ports: d.portViews(now)}
		case "timeline":
			scope := d.scope()
			rows := detailRows(e.history.traces[scope], q.Port, q.From, q.To)
			rows = append(rows, detailRows(d.window.log, q.Port, q.From, q.To)...)
			return panelReply{Scope: scope, Hour: e.history.hour, Timeline: rows}
		case "command":
			if e.parallel == 0 {
				return panelReply{Error: "protected"}
			}
			var code string
			if q.Action == "anchor_check" {
				code = e.startAnchorCheck(d, now)
			} else {
				code = d.maintain(q, now)
			}
			if code != "" {
				return panelReply{Error: code}
			}
			e.history.targetEvent(now, d, q.Action, "manual")
			return panelReply{}
		}
	}
	return panelReply{Error: "target_unavailable"}
}

func (e *engine) clearHistory(now int64) panelReply {
	j := &e.history
	if j.writer == nil {
		return panelReply{Error: "history_unavailable"}
	}
	done := make(chan error, 1)
	select {
	case j.writer.in <- historyJob{snapshot: journal{disk: j.disk, cache: j.cache}, now: now, persist: true, clear: done}:
	default:
		return panelReply{Error: "busy"}
	}
	j.resources, j.targets, j.events, j.daily = nil, nil, nil, nil
	j.traces, j.traceBytes, j.load = nil, 0, resourcePoint{}
	for _, d := range e.targets {
		d.window = window{start: now, prev: d.totalsForHistory(), pause: d.pause, lastMiss: d.last.Empty, lastConflict: d.conflicts, clearedAt: now}
		d.observations, d.anchors = nil, nil
		d.flowSamples, d.connections = nil, nil
		d.anchoring.before = nil
	}
	j.add(now, "", "clear", "manual")
	return panelReply{done: done}
}

func (d *daemon) maintain(q panelRequest, now int64) string {
	if d.pause != "" || d.waitingStart || now < d.startup || now < d.retryAfter {
		return "protected"
	}
	if d.batchOpen || d.inflight != 0 || len(d.queue) != 0 {
		return "busy"
	}
	if d.manualAt != 0 && now < d.manualAt+cooldown {
		return "cooldown"
	}
	if q.Action == "relearn" {
		// Reconcile and withdraw only unspent slots on the next normal tick.
		// Do not reset reservations, cooldown barriers or Conntrack.
		d.rank, d.seen, d.previous = ranking{}, nil, nil
		d.cut, d.initial, d.evidenceAt, d.publishedAt = 0, 0, 0, 0
		d.split, d.cold, d.active = false, true, false
		d.earliest, d.next = now, now
		for i := range d.ports {
			d.ports[i].at, d.ports[i].ms = 0, 0
		}
		d.manualAt = now
		return ""
	}
	if q.Action != "recheck" {
		return "invalid_request"
	}
	spare, _ := d.candidates(now)
	var ports []int
	add := func(p int) {
		if len(ports) >= 8 || q.Port != 0 && p != q.Port || !d.ready(now, p) || d.probes[p] != 0 || d.pending[p] != nil ||
			now-d.ports[p-lowPort].at >= ttl-45 || slices.Contains(ports, p) {
			return
		}
		ports = append(ports, p)
	}
	for _, p := range d.rank.waiting {
		add(p)
	}
	reserve := d.due(now)
	free := d.available() + len(spare)
	for i := len(spare) - 1; i >= reserve && free > 1; i-- {
		before := len(ports)
		add(spare[i])
		free -= len(ports) - before
	}
	if len(ports) == 0 {
		return "no_eligible_port"
	}
	d.rank.waiting = slices.DeleteFunc(d.rank.waiting, func(p int) bool { return slices.Contains(ports, p) })
	d.enqueue(budget{control: 8, recheck: len(ports)}, ports, nil)
	d.manualAt = now
	return ""
}
