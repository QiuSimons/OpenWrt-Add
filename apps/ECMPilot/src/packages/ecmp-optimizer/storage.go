// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxHistoryFile = 4 << 20

func dayStart(now, offset int64) int64 { return now - (now+offset)%86400 }

type volume struct {
	Used   int64                `json:"used"`
	Cap    int64                `json:"cap"`
	Since  int64                `json:"since,omitempty"`
	Until  int64                `json:"until,omitempty"`
	Series map[string]*coverage `json:"series,omitempty"`
}
type coverage struct {
	Since int64 `json:"since"`
	Until int64 `json:"until"`
}
type storageStatus struct {
	System volume `json:"system"`
	Ports  volume `json:"ports"`
}

type archiveFile struct {
	path, kind string
	at, size   int64
}

func (f archiveFile) port() bool { return f.kind == "ports" || f.kind == "summary" }
func (f archiveFile) width() int64 {
	switch f.kind {
	case "daily", "event", "summary":
		return 86400
	}
	return 3600
}
func retention(kind string) int64 {
	switch kind {
	case "resource", "ports":
		return 7 * 86400
	case "target", "summary":
		return 30 * 86400
	case "daily", "event":
		return 90 * 86400
	}
	return 0
}
func (f archiveFile) expiry() int64 {
	// Hourly files may contain points anywhere in their final hour.
	extra := int64(0)
	if f.width() == 3600 || f.kind == "event" {
		extra = f.width()
	}
	return f.at + retention(f.kind) + extra
}

func parseArchive(path string) (archiveFile, bool) {
	name := filepath.Base(path)
	prefix, suffix, ok := strings.Cut(name, "-")
	at, err := strconv.ParseInt(prefix, 10, 64)
	if !ok || err != nil || at <= 0 || strconv.FormatInt(at, 10) != prefix {
		return archiveFile{}, false
	}
	switch suffix {
	case "resource.json", "daily.json", "event.json", "target.json", "target.json.gz", "ports.bin", "summary.bin":
		kind, _, _ := strings.Cut(suffix, ".")
		return archiveFile{path: path, kind: kind, at: at}, true
	}
	return archiveFile{}, false
}
func allocated(size int64) int64 { return (size + 4095) / 4096 * 4096 }

func listHistory(dirs ...string) ([]archiveFile, error) {
	var files []archiveFile
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			f, ok := parseArchive(filepath.Join(dir, entry.Name()))
			if !ok {
				continue
			}
			info, err := entry.Info()
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			f.size = allocated(info.Size())
			files = append(files, f)
		}
	}
	return files, nil
}

func readHistory(path string, dst any) error {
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
	b, err := io.ReadAll(io.LimitReader(r, maxHistoryFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxHistoryFile {
		return errors.New("oversize history")
	}
	return json.Unmarshal(b, dst)
}

// Both staging and final files count against the allowance, including
// the current hour in tmpfs. Only recognized archives can be evicted.
type archives []archiveFile

func (files archives) status(now int64) storageStatus {
	s := storageStatus{System: volume{Cap: historyCap}, Ports: volume{Cap: historyCap}}
	for _, f := range files {
		if f.size == 0 {
			continue
		}
		v := &s.System
		if f.port() {
			v = &s.Ports
		}
		v.Used += f.size
		if v.Series == nil {
			v.Series = map[string]*coverage{}
		}
		row := v.Series[f.kind]
		if row == nil {
			row = &coverage{Since: f.at}
			v.Series[f.kind] = row
		}
		row.Since = min(row.Since, f.at)
		row.Until = max(row.Until, min(now, f.at+f.width()))
		if v.Since == 0 || v.Since > f.at {
			v.Since = f.at
		}
		v.Until = max(v.Until, row.Until)
	}
	return s
}

func removeFile(f *archiveFile) error {
	if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	f.size = 0
	return nil
}

func (files archives) trim(now, limit int64, ports bool) error {
	var total int64
	for i := range files {
		f := &files[i]
		if f.size == 0 || f.port() != ports {
			continue
		}
		if f.expiry() <= now {
			if err := removeFile(f); err != nil {
				return err
			}
		}
		total += f.size
	}
	if total <= limit {
		return nil
	}
	slices.SortFunc(files, func(a, b archiveFile) int { return cmp.Compare(a.at, b.at) })
	for i := range files {
		f := &files[i]
		if total <= limit {
			break
		}
		if f.size == 0 || f.port() != ports {
			continue
		}
		total -= f.size
		if err := removeFile(f); err != nil {
			return err
		}
	}
	return nil
}

func prune(dir string, now, limit int64) error {
	files, err := listHistory(dir)
	if err != nil {
		return err
	}
	return errors.Join(archives(files).trim(now, limit, false), archives(files).trim(now, limit, true))
}

func (files *archives) write(now int64, dir, name string, data []byte, persist bool) error {
	dst, ok := parseArchive(filepath.Join(dir, name))
	if !ok || len(data) > maxHistoryFile {
		return errors.New("invalid history size or type")
	}
	dst.size = allocated(int64(len(data)))
	if persist {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(dir, &fs); err != nil {
			return err
		}
		// Leave space for system configuration and upgrades on small overlays.
		if fs.Bavail*uint64(fs.Bsize) < uint64(dst.size)+(16<<20) {
			return errors.New("history paused: less than 16 MiB would remain")
		}
	}
	if err := files.trim(now, historyCap-dst.size, dst.port()); err != nil {
		return err
	}
	tmp := dst.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst.path); err != nil {
		os.Remove(tmp)
		return err
	}
	for i := range *files {
		old := &(*files)[i]
		if old.path == dst.path {
			old.size = 0
		} else if persist && old.at == dst.at && old.kind == dst.kind && old.size != 0 {
			if err := removeFile(old); err != nil {
				return err
			}
		}
	}
	*files = append(*files, dst)
	return nil
}

func (files *archives) rollDays(now int64, j *journal) error {
	closed := dayStart(now, j.offset)
	days := make(map[int64][]string)
	done := make(map[int64]bool)
	for _, f := range *files {
		if f.size == 0 {
			continue
		}
		day := dayStart(f.at, j.offset)
		if f.kind == "ports" && day < closed {
			days[day] = append(days[day], f.path)
		}
		if f.kind == "summary" {
			done[f.at] = true
		}
	}
	for day, paths := range days {
		if done[day] {
			continue
		}
		b, err := dailyArchive(paths)
		if err != nil {
			return err
		}
		if err = files.write(now, j.disk, fmt.Sprintf("%d-summary.bin", day), b, true); err != nil {
			return err
		}
	}
	return nil
}

func (j *journal) save(now int64, persist bool) error {
	dir := j.cache
	if persist {
		dir = j.disk
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	list, err := listHistory(j.disk, j.cache)
	if err != nil {
		return err
	}
	files := archives(list)
	defer func() { j.storage = files.status(now) }()
	if err := files.trim(now, historyCap, false); err != nil {
		return err
	}
	if err := files.trim(now, historyCap, true); err != nil {
		return err
	}
	for name, src := range j.files() {
		data, err := json.Marshal(src)
		if err != nil {
			return err
		}
		if bytes.Equal(data, []byte("null")) {
			continue
		}
		if len(data) > maxHistoryFile {
			return errors.New("oversize history")
		}
		if persist && strings.HasSuffix(name, "-target.json") {
			var compressed bytes.Buffer
			z := gzip.NewWriter(&compressed)
			if _, err = z.Write(data); err != nil {
				return err
			}
			if err = z.Close(); err != nil {
				return err
			}
			data = compressed.Bytes()
			name += ".gz"
		}
		if err = files.write(now, dir, name, data, persist); err != nil {
			return err
		}
	}
	if j.traceBytes > 0 {
		b, err := archive(j.traces)
		if err != nil {
			return err
		}
		if err = files.write(now, dir, fmt.Sprintf("%d-ports.bin", j.hour), b, persist); err != nil {
			return err
		}
	}
	if persist {
		return files.rollDays(now, j)
	}
	return nil
}

// History I/O cannot delay a lease renewal. Only immutable data or a
// small copy is handed to the single background writer.
type historyJob struct {
	snapshot journal
	now      int64
	persist  bool
	clear    chan error
}
type historyResult struct {
	status  storageStatus
	err     error
	persist bool
}
type historyWriter struct {
	in   chan historyJob
	out  chan historyResult
	done chan struct{}
}

func (j *journal) startWriter() {
	w := &historyWriter{make(chan historyJob, 2), make(chan historyResult, 4), make(chan struct{})}
	j.writer = w
	go func() {
		defer close(w.done)
		for job := range w.in {
			h := &job.snapshot
			var err error
			if job.clear != nil {
				err = h.clearFiles()
				job.clear <- err
			} else {
				err = h.save(job.now, job.persist)
			}
			select {
			case w.out <- historyResult{h.storage, err, job.persist}:
			default:
			}
		}
	}()
}

func (j *journal) report(r historyResult) {
	j.storage = r.status
	if r.err != nil {
		if j.err != r.err.Error() {
			log.Printf("history: %v", r.err)
		}
		j.err = r.err.Error()
	} else if r.persist {
		j.err = ""
	}
}

func (j *journal) poll() {
	if j.writer == nil {
		return
	}
	for {
		select {
		case result := <-j.writer.out:
			j.report(result)
		default:
			return
		}
	}
}

func (j *journal) flush(now int64, persist bool) {
	if j.writer == nil {
		err := j.save(now, persist)
		j.report(historyResult{j.storage, err, persist})
		return
	}
	s := *j
	s.daily = slices.Clone(j.daily)
	for i := range s.daily {
		s.daily[i].Counts = maps.Clone(s.daily[i].Counts)
	}
	s.traces = maps.Clone(j.traces)
	// The other slices grow by append only. Their published prefixes,
	// including trace bytes, never change.
	select {
	case j.writer.in <- historyJob{snapshot: s, now: now, persist: persist}:
	default:
		j.err = "history writer busy"
	}
}

func (j *journal) stopWriter() {
	if j.writer == nil {
		return
	}
	close(j.writer.in)
	select {
	case <-j.writer.done:
		j.poll()
	case <-time.After(3 * time.Second):
		log.Print("history writer timed out")
	}
}

func (j *journal) clearFiles() error {
	files, err := listHistory(j.disk, j.cache)
	if err != nil {
		return err
	}
	for i := range files {
		if err = removeFile(&files[i]); err != nil {
			return err
		}
	}
	j.storage = archives(nil).status(0)
	return nil
}
