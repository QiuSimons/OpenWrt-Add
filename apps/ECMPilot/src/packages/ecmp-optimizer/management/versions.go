// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type version struct {
	ID    string `json:"id"`
	At    int64  `json:"at"`
	Count int    `json:"count"`
}

type saved struct {
	version
	Config config `json:"config"`
	Raw    []byte `json:"raw"`
}

var versionID = regexp.MustCompile(`^[0-9]{19}-[0-9a-f]{12}$`)

func versionPath(id string) string { return filepath.Join(versionsDir, id+".json") }

func saveVersion(s *snapshot) (string, error) {
	if err := os.MkdirAll(versionsDir, 0700); err != nil {
		return "", err
	}
	now := time.Now()
	id := strconv.FormatInt(now.UnixNano(), 10) + "-" + s.Revision[:12]
	entry := saved{version{id, now.Unix(), len(s.Config.Targets)}, s.Config, s.Raw}
	b, err := json.Marshal(entry)
	if err != nil {
		return "", err
	}
	return id, atomicWrite(versionPath(id), b)
}

func versionIDs() ([]string, error) {
	entries, err := os.ReadDir(versionsDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var ids []string
	for _, entry := range entries {
		name := entry.Name()
		id := strings.TrimSuffix(name, ".json")
		if entry.Type().IsRegular() && id != name && versionID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	slices.Reverse(ids)
	return ids, nil
}

func pruneVersions() {
	ids, _ := versionIDs()
	for i := 10; i < len(ids); i++ {
		os.Remove(versionPath(ids[i]))
	}
}

func readVersion(id string) (saved, bool) {
	var v saved
	if !versionID.MatchString(id) {
		return v, false
	}
	b, err := os.ReadFile(versionPath(id))
	if err != nil || json.Unmarshal(b, &v) != nil || v.ID != id || !strings.HasSuffix(id, digest(v.Raw)[:12]) {
		return saved{}, false
	}
	return v, true
}

func versions() any {
	ids, err := versionIDs()
	if err != nil {
		return failure("storage", "无法读取历史配置，请稍后重试")
	}
	rows := []version{}
	for _, id := range ids {
		if v, ok := readVersion(id); ok {
			rows = append(rows, v.version)
		}
		if len(rows) == 10 {
			break
		}
	}
	return map[string]any{"rows": rows}
}
