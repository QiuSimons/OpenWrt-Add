// SPDX-License-Identifier: GPL-3.0-only

// rpcd exec plugin. One invocation handles one request and keeps no process
// behind when the LuCI page closes.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"ecmp-optimizer/management"
)

type object = map[string]any

const (
	currentAPI = 1
	corePath   = "/usr/sbin/ecmp-optimizer"
	statusFile = "/var/run/ecmp-optimizer/status.json"
	maxInput   = 256 << 10
)

var readable = []string{"snapshot", "history", "ports", "connections", "timeline", "distribution", "decay"}
var writable = []string{"versions", "restore", "resolve", "preview", "apply", "command"}
var nameRE = regexp.MustCompile("^[a-zA-Z0-9_]{1,32}$")

func fail(code, message string) object {
	return object{"error": code, "message": message}
}

func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(5 << 20)
	_ = json.NewEncoder(os.Stdout).Encode(run(os.Args[1:], os.Stdin))
}

func run(args []string, input io.Reader) any {
	methods := make(map[string]map[string]string)
	for _, list := range [][]string{readable, writable} {
		for _, method := range list {
			methods[method] = map[string]string{"data": ""}
		}
	}
	if len(args) == 1 && args[0] == "list" {
		return methods
	}
	invalid := fail("invalid", "请求参数有误，请刷新后重试")
	if len(args) != 2 || args[0] != "call" || methods[args[1]] == nil {
		return invalid
	}
	// rpcd can keep stdin open until the reply. Read exactly one JSON object.
	var req struct {
		Data string `json:"data"`
	}
	if json.NewDecoder(io.LimitReader(input, maxInput*2)).Decode(&req) != nil || len(req.Data) > maxInput {
		return invalid
	}
	if req.Data == "" {
		req.Data = "{}"
	}
	data := json.RawMessage(req.Data)
	if !json.Valid(data) || !strings.HasPrefix(strings.TrimSpace(req.Data), "{") {
		return invalid
	}
	method := args[1]
	state := current()
	if method == "snapshot" {
		return state.snapshot()
	}
	switch method {
	case "connections":
		return state.connections(data)
	case "history", "ports", "timeline", "distribution", "decay":
		return state.query(method, data)
	}
	if !state.compatible() {
		return fail("unsupported", "核心服务与面板版本不兼容，请升级至配套版本")
	}
	if method == "command" {
		return state.command(data)
	}
	return management.Call(method, data)
}

// The package manager and the running core must agree on the protocol.
// Release builds inject the exact package revision into this binary.
var expectedVersion = "1.5.0-r1"

func installed() string {
	for _, path := range []string{"/lib/apk/db/installed", "/usr/lib/opkg/status"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		version := packageVersion(f)
		f.Close()
		if version != "" {
			return version
		}
	}
	return ""
}

func packageVersion(r io.Reader) string {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 4096), 1<<20)
	var version string
	var installed, target bool
	for scan.Scan() {
		line := scan.Text()
		switch {
		case line == "":
			if target && installed && version != "" {
				return version
			}
			version, installed, target = "", false, false
		case strings.HasPrefix(line, "P:"):
			target, installed = line == "P:ecmp-optimizer", true
		case strings.HasPrefix(line, "Package: "):
			target, installed = line == "Package: ecmp-optimizer", false
		case target && strings.HasPrefix(line, "Status: "):
			installed = strings.HasSuffix(line, " installed")
		case target && strings.HasPrefix(line, "V:"):
			version = line[2:]
		case target && strings.HasPrefix(line, "Version: "):
			version = line[9:]
		}
	}
	if target && installed && scan.Err() == nil {
		return version
	}
	return ""
}

type endpoint struct {
	Address, Device, WAN, Target, State string
	Port                                int
}
type live struct {
	Version          string
	Raw              json.RawMessage
	Updated, Started int64
	PackageVersion   string `json:"package_version"`
	PanelAPI         int    `json:"panel_api"`
	ConfigHash       string `json:"config_hash"`
	Targets          map[string]endpoint
	State            string
	Storage, Today   json.RawMessage
	System           struct {
		MemoryWarnKiB, MemoryStopKiB int64
		HighPerformance              bool
	}
}

func current() live {
	var s live
	data, err := os.ReadFile(statusFile)
	if err == nil && json.Unmarshal(data, &s) == nil {
		s.Raw = data
	} else {
		s = live{State: "offline", Raw: json.RawMessage(`{"state":"offline"}`)}
	}
	s.Version = installed()
	return s
}

// An unrecognized kernel-facing binary must never be run to discover its
// protocols. Older releases interpret unknown arguments as "start".
func (s live) extended() bool {
	return s.Version == expectedVersion || s.Version == "0.2.0-r1"
}
func (s live) compatible() bool {
	if !s.extended() {
		return false
	}
	if s.State == "running" {
		if s.Version == expectedVersion && s.PackageVersion != s.Version {
			return false
		}
		age := time.Now().Unix() - s.Updated
		return s.PanelAPI == currentAPI && age >= -2 && age <= 10
	}
	var v struct {
		API int `json:"panel_api"`
	}
	b, err := callCore(object{"kind": "version"})
	return err == nil && json.Unmarshal(b, &v) == nil && v.API == currentAPI
}

func callCore(args object) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, corePath, "panel")
	cmd.Stdin = bytes.NewReader(raw)
	return cmd.Output()
}

func (s live) command(data json.RawMessage) any {
	var q struct {
		Target, Revision, Action string
		Port                     int
		Confirm                  bool
	}
	if decodeStrict(data, &q) != nil || !q.Confirm {
		return fail("confirmation", "请先确认操作")
	}
	panel, err := management.Snapshot()
	if err != nil || q.Revision == "" || q.Revision != panel["revision"] || panel["pending"] == true {
		return fail("conflict", "配置已变更，请刷新后重试")
	}
	if s.State == "running" && s.ConfigHash != q.Revision {
		return fail("conflict", "当前运行配置已变更，请刷新后重试")
	}
	if q.Action == "updates_on" || q.Action == "updates_off" {
		if s.Version != expectedVersion || q.Target != "" || q.Port != 0 {
			return fail("invalid", "当前操作不可用")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/etc/init.d/ecmpilot-update", strings.TrimPrefix(q.Action, "updates_"))
		if cmd.Run() != nil {
			return fail("updates", "自动更新设置失败")
		}
		return object{"ok": true}
	}
	if s.State != "running" {
		return fail("offline", "核心服务未运行，请先启用服务")
	}
	switch q.Action {
	case "restart":
		if q.Target != "" || q.Port != 0 {
			return fail("invalid", "当前操作不可用，请刷新后重试")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/etc/init.d/ecmp-optimizer", "restart")
		if cmd.Run() != nil {
			return fail("restart", "服务重启失败，请检查系统状态后重试")
		}
		for ctx.Err() == nil {
			time.Sleep(250 * time.Millisecond)
			after := current()
			if after.Started != s.Started && after.State == "running" && after.compatible() {
				return object{"ok": true}
			}
		}
		return fail("timeout", "服务重启超时，请稍后刷新确认运行状态")
	case "clear":
		if q.Target != "" || q.Port != 0 {
			return fail("invalid", "当前操作不可用，请刷新后重试")
		}
	case "recheck", "relearn", "anchor_check":
		if _, ok := s.Targets[q.Target]; !ok || (q.Port != 0 && (q.Action != "recheck" || q.Port < 61000 || q.Port > 65535)) {
			return fail("invalid_target", "目标或端口不存在，请刷新后重试")
		}
	default:
		return fail("invalid", "当前操作不可用，请刷新后重试")
	}
	b, err := callCore(object{"kind": "command", "target": q.Target, "port": q.Port, "action": q.Action})
	if err != nil || !json.Valid(b) {
		return fail("command", "操作未完成，请稍后重试")
	}
	return json.RawMessage(b)
}

func decodeStrict(data []byte, dest any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("extra input")
	}
	return nil
}
