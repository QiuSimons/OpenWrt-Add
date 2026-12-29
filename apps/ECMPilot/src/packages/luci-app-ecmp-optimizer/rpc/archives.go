// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The live core writes complete buckets by rename. Its in-memory copy of an
// unfinished hour takes precedence over the older copy on disk.
func (q request) readArchives(p *page) error {
	if q.Kind == "ports" || q.Kind == "timeline" {
		return q.readCore(p.add)
	}
	days := map[string]int64{"resource": 7, "target": 30, "daily": 90, "event": 90}
	width := int64(3600)
	if q.Kind == "daily" || q.Kind == "event" {
		width = 86400
	}
	now := time.Now()
	deadline := now.Add(20 * time.Second)
	// Keep response bounds identical while enforcing the core's per-record retention.
	p.From = max(q.From, now.Unix()-days[q.Kind]*86400)
	defer func() { p.From = q.From }()
	files := map[int64]string{}
	for _, dir := range []string{historyDisk, historyCache} {
		list, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range list {
			name := entry.Name()
			prefix, suffix, _ := strings.Cut(name, "-")
			validName := suffix == q.Kind+".json" || q.Kind == "target" && suffix == "target.json.gz"
			if !validName || !entry.Type().IsRegular() {
				continue
			}
			ts, err := strconv.ParseInt(prefix, 10, 64)
			if err == nil && ts > 0 && strconv.FormatInt(ts, 10) == prefix && ts < q.To && ts+width+900 >= p.From {
				files[ts] = dir + "/" + name
			}
		}
	}
	keys := slices.Sorted(maps.Keys(files))
	// Reuse the compressed-hour buffer rather than allocating an entire day.
	var data bytes.Buffer
	var rows []json.RawMessage
	for _, k := range slices.Backward(keys) {
		if time.Now().After(deadline) {
			return context.DeadlineExceeded
		}
		err := openSeries(files[k], &data, &rows)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, row := range slices.Backward(rows) {
			if err := p.add(row); err != nil {
				// The core skips malformed headers before streaming rows.
				// Recheck only failures so valid records are decoded once here.
				var header struct {
					At, From    int64
					Target, WAN string
				}
				if err != fullPage && json.Unmarshal(row, &header) != nil {
					continue
				}
				return err
			}
		}
	}
	return nil
}

func openSeries(path string, data *bytes.Buffer, rows *[]json.RawMessage) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	const limit = 4 << 20
	data.Reset()
	if _, err = data.ReadFrom(io.LimitReader(r, limit+1)); err != nil {
		return err
	}
	if data.Len() > limit {
		return errors.New("oversize history")
	}
	return json.Unmarshal(data.Bytes(), rows)
}
