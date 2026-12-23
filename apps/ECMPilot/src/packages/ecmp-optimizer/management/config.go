// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type change struct {
	Target string `json:"target"`
	Field  string `json:"field"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// Generate the diff from the typed public fields. Neither option names nor
// command names are accepted from the client.
func fields(v any) map[string]any {
	obj := reflect.ValueOf(v)
	m := map[string]any{}
	for i := 0; i < obj.NumField(); i++ {
		m[obj.Type().Field(i).Tag.Get("json")] = obj.Field(i).Interface()
	}
	return m
}

func diff(a, b config) []change {
	out := []change{}
	compare := func(name string, old, new any) {
		before := fields(old)
		for k, v := range fields(new) {
			if !reflect.DeepEqual(before[k], v) {
				out = append(out, change{name, k, before[k], v})
			}
		}
	}
	compare("main", a.Main, b.Main)
	old := map[string]target{}
	for _, t := range a.Targets {
		old[t.Name] = t
	}
	for _, t := range b.Targets {
		if prev, ok := old[t.Name]; ok {
			compare(t.Name, prev, t)
			delete(old, t.Name)
		} else {
			out = append(out, change{t.Name, "add", nil, t})
		}
	}
	for name, t := range old {
		out = append(out, change{name, "delete", t, nil})
	}
	slices.SortFunc(out, func(a, b change) int {
		if a.Target != b.Target {
			return strings.Compare(a.Target, b.Target)
		}
		return strings.Compare(a.Field, b.Field)
	})
	return out
}

func uciValue(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "1"
		}
		return "0"
	case int:
		if x != 0 {
			return strconv.Itoa(x)
		}
	case string:
		return x
	case []string:
		if len(x) > 0 {
			b, _ := json.Marshal(x)
			return string(b)
		}
	}
	return ""
}

// libuci sees only a private copy and a private delta path. Commit never
// runs against the real package, even if someone opens a new CLI draft.
func stage(s *snapshot, c config) ([]byte, error) {
	dir, err := os.MkdirTemp(runDir, "settings-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	pkg := "ecmp_" + strings.TrimPrefix(filepath.Base(dir), "settings-")
	file := filepath.Join(dir, pkg)
	if err = os.WriteFile(file, s.Raw, 0600); err != nil {
		return nil, err
	}
	delta := filepath.Join(dir, "delta")
	if err = os.Mkdir(delta, 0700); err != nil {
		return nil, err
	}
	override := filepath.Join(dir, "override")
	if err = os.Mkdir(override, 0700); err != nil {
		return nil, err
	}
	var script strings.Builder
	set := func(name, key string, v any) {
		if key == "name" {
			return
		}
		value := uciValue(v)
		row := s.Sections[name]
		if row.value(key) == value {
			return
		}
		if value == "" {
			fmt.Fprintf(&script, "delete %s.%s.%s\n", pkg, name, key)
		} else {
			fmt.Fprintf(&script, "set %s.%s.%s='%s'\n", pkg, name, key, strings.ReplaceAll(value, "'", "'\\''"))
		}
	}
	metadata := map[string]bool{}
	for _, d := range diff(s.Config, c) {
		switch d.Field {
		case "delete":
			fmt.Fprintf(&script, "delete %s.%s\n", pkg, d.Target)
		case "add":
			fmt.Fprintf(&script, "set %s.%s=target\n", pkg, d.Target)
			for k, v := range fields(d.After) {
				set(d.Target, k, v)
			}
		case "domain", "dns":
			metadata[d.Target] = true
		case "address", "port", "wan":
			metadata[d.Target] = true
			set(d.Target, d.Field, d.After)
		default:
			set(d.Target, d.Field, d.After)
		}
	}
	// An endpoint change detaches the manifest. Materialize its metadata
	// before that happens, including an explicit choice of fixed IPv4.
	for _, t := range c.Targets {
		if metadata[t.Name] {
			set(t.Name, "domain", t.Domain)
			set(t.Name, "dns", t.DNS)
		}
	}
	fmt.Fprintf(&script, "commit %s\n", pkg)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/uci", "-c", dir, "-C", override, "-t", delta, "batch")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil || len(bytes.TrimSpace(out)) > 0 {
		return nil, fmt.Errorf("配置保存失败，请检查填写内容后重试")
	}
	return os.ReadFile(file)
}

func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ecmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type coreStatus struct {
	API     int    `json:"panel_api"`
	Hash    string `json:"config_hash"`
	Updated int64  `json:"updated"`
	State   string `json:"state"`
}

func active(hash string) bool {
	b, err := os.ReadFile(runDir + "/status.json")
	var st coreStatus
	now := time.Now().Unix()
	return err == nil && json.Unmarshal(b, &st) == nil && st.API == 1 && st.State == "running" && st.Hash == hash && st.Updated <= now+1 && st.Updated >= now-10
}

func stopped() bool {
	if _, err := os.Stat(runDir + "/status.json"); !os.IsNotExist(err) {
		return false
	}
	names, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, name := range names {
		path, _ := os.Readlink(name)
		if strings.TrimSuffix(path, " (deleted)") == "/usr/sbin/ecmp-optimizer" {
			return false
		}
	}
	return true
}

func compatible(s *snapshot) bool {
	if s.Config.Main.Enabled {
		return active(s.Revision)
	}
	if !stopped() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ecmp-optimizer", "panel")
	cmd.Stdin = strings.NewReader(`{"kind":"version"}`)
	b, err := cmd.Output()
	var st coreStatus
	return err == nil && json.Unmarshal(b, &st) == nil && st.API == 1
}

func reload(enabled bool, hash string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, initScript, "reload").Run() != nil {
		return false
	}
	for ctx.Err() == nil {
		if enabled && active(hash) || !enabled && stopped() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func current(revision string) bool {
	b, err := os.ReadFile(configPath)
	return err == nil && digest(b) == revision
}

func check(s *snapshot, revision string) *problem {
	if s.Pending || pending() {
		return failure("pending", "存在未提交的配置，请先处理")
	}
	if revision != s.Revision || !current(revision) {
		return failure("conflict", "配置已变更，请刷新后重试")
	}
	if !compatible(s) {
		return failure("incompatible", "核心版本或运行配置不匹配，当前仅可查看")
	}
	return nil
}

// All changes, including automatic DNS updates, share the lock and the
// config-hash acknowledgement from the daemon. Never overwrite a later edit.
func commit(s *snapshot, c config) *problem {
	if err := os.MkdirAll(runDir, 0700); err != nil {
		return failure("storage", "系统状态异常，暂时无法保存配置，请稍后重试")
	}
	lock, err := os.OpenFile(runDir+"/management.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return failure("storage", "系统正忙或状态异常，暂时无法保存配置，请稍后重试")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return failure("busy", "其他配置正在应用中，请稍后再试")
	}
	if p := check(s, s.Revision); p != nil {
		return p
	}
	if len(diff(s.Config, c)) == 0 {
		return nil
	}
	b, err := stage(s, c)
	if err != nil || len(b) == 0 || bytes.Equal(b, s.Raw) {
		return failure("stage", "配置保存失败，请检查填写内容后重试")
	}
	id, err := saveVersion(s)
	if err != nil {
		return failure("storage", "无法备份当前配置，请检查设备剩余空间后重试")
	}
	if pending() || !current(s.Revision) {
		os.Remove(versionPath(id))
		return failure("conflict", "配置已变更，请刷新后重试")
	}
	if err = atomicWrite(configPath, b); err != nil {
		os.Remove(versionPath(id))
		return failure("storage", "无法保存配置，请检查设备剩余空间后重试")
	}
	hash := digest(b)
	if !pending() && reload(c.Main.Enabled, hash) && current(hash) {
		pruneVersions()
		return nil
	}
	if !current(hash) {
		return failure("conflict", "配置已被其他操作修改，本次更改未生效，请刷新后核对")
	}
	if atomicWrite(configPath, s.Raw) != nil || pending() || !reload(s.Config.Main.Enabled, s.Revision) {
		return failure("rollback_failed", "应用失败，请核查配置和运行状态")
	}
	os.Remove(versionPath(id))
	return failure("rolled_back", "应用失败，已恢复上一次配置")
}
