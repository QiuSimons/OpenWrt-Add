// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"ecmp-optimizer/management"
	"ecmp-optimizer/policy"
)

const (
	historyDisk  = "/etc/ecmp-optimizer/history"
	historyCache = "/var/run/ecmp-optimizer/history"
)

var historyName = regexp.MustCompile("^([0-9]+)-(resource|target|daily|event)\\.json$")

// Use the same local offset as the running optimizer, including on images
// with a POSIX /etc/TZ and no Go zoneinfo database.
func dayStart(now int64) int64 {
	b, err := exec.Command("date", "+%z").Output()
	zone := strings.TrimSpace(string(b))
	if err != nil || len(zone) != 5 {
		return 0
	}
	minutes, err := strconv.Atoi(zone)
	if err != nil {
		return 0
	}
	offset := int64(minutes/100*3600 + minutes%100*60)
	return now - (now+offset)%86400
}

func existing(kind string, from, to int64) []string {
	pages := make(map[string]string)
	for _, dir := range []string{historyDisk, historyCache} {
		list, _ := os.ReadDir(dir)
		for _, entry := range list {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			m := historyName.FindStringSubmatch(name)
			if m == nil || kind != "" && m[2] != kind {
				continue
			}
			start, _ := strconv.ParseInt(m[1], 10, 64)
			width := int64(3600)
			if m[2] == "daily" || m[2] == "event" {
				width = 86400
			}
			if start >= to || start+width+60 < from {
				continue
			}
			pages[name] = dir + "/" + name
		}
	}
	keys := make([]string, 0, len(pages))
	for name := range pages {
		keys = append(keys, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	for i, k := range keys {
		keys[i] = pages[k]
	}
	return keys
}

func oldHistoryInfo(now, day int64, current map[string]endpoint) object {
	today := map[string]map[string]int64{}
	var used, since, until int64
	for _, path := range existing("", 0, now+1) {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		used += info.Size()
		name := info.Name()
		hour, _ := strconv.ParseInt(strings.SplitN(name, "-", 2)[0], 10, 64)
		if since == 0 || hour < since {
			since = hour
		}
		until = max(until, info.ModTime().Unix())
		if !strings.HasSuffix(name, "-daily.json") || hour != day {
			continue
		}
		var data []point
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &data) != nil {
			continue
		}
		for _, row := range data {
			if !row.current(current) {
				continue
			}
			c := row.Counts
			if c == nil {
				continue
			}
			c["issued"] = max(0, c["issued"]-c["pilot"])
			today[row.Target] = c
		}
	}
	return object{"today": today, "today_partial": true, "today_through": now - now%900,
		"storage": object{"system": object{"used": used, "cap": 16 << 20, "since": since, "until": until}}}
}

func (s live) policy(extended bool) object {
	history := [][2]string{{"系统与业务", "16 MiB"}, {"分钟数据", "24 小时"}, {"分时汇总", "7 天"}, {"每日和事件", "30 天"}}
	if extended {
		history = [][2]string{{"系统与业务", "64 MiB"}, {"分钟数据", "7 天"}, {"分时汇总", "30 天"}, {"每日和事件", "90 天"}, {"端口历史", "64 MiB"}, {"端口明细", "7 天"}, {"端口汇总", "30 个自然日"}}
	}
	high := s.Version == expectedVersion && s.System.HighPerformance
	profile := policy.For(high)
	recovery := fmt.Sprintf("每级 %d 分钟", int(profile.Recovery.Minutes()))
	if high {
		recovery = fmt.Sprintf("每级 %d 秒", int(profile.Recovery.Seconds()))
	}
	memory := "256 / 128 MiB"
	rates := [][2]string{{"每秒上限", "4 次"}, {"并发上限", "4"}}
	if s.Version == expectedVersion {
		routine := strconv.Itoa(profile.Routine)
		rates = [][2]string{{"预热每秒", "8 次"}, {"预热并发", "8"}, {"常规每秒", routine + " 次"}, {"常规并发", routine}}
		memory = "—"
		if s.System.MemoryWarnKiB > 0 && s.System.MemoryStopKiB > 0 {
			memory = strconv.FormatInt(s.System.MemoryWarnKiB/1024, 10) + " / " + strconv.FormatInt(s.System.MemoryStopKiB/1024, 10) + " MiB"
		}
	}
	limits := [][2]string{
		{"插件单核", fmt.Sprintf("%d%% / %d%%", profile.CPUWarn, profile.CPUStop)},
		{"常驻内存", "24 / 32 MiB"}, {"系统负载", "75% / 90%"},
		{"单核软中断", fmt.Sprintf("%d%% / %d%%", profile.IRQWarn, profile.IRQStop)},
		{"可用内存", memory}, {"连接跟踪", "60% / 80%"}, {"降速条件", "连续 3 次预警"},
	}
	if high {
		limits = append(limits, [2]string{"服务 CPU 与软中断", "连续 3 次超限暂停"})
	}
	limits = append(limits, [2]string{"恢复等待", recovery})
	return object{
		"ports":   [][2]string{{"普通端口", "1024 至 60999"}, {"优选端口", "61000 至 65535"}, {"冷却时间", "125 秒"}, {"自动库存", "32 / 64 / 128"}},
		"probe":   append(rates, [][2]string{{"首批探索", "96 个"}, {"追加探索", "32 个"}, {"冷启动上限", "512 个"}, {"常规周期", "15 分钟"}, {"提前复测", "45 分钟"}, {"有效期", "60 分钟"}, {"单轮上限", "128 次"}}...),
		"limits":  limits,
		"storage": history,
	}
}

func (s live) snapshot() object {
	now := time.Now().Unix()
	day := dayStart(now)
	data, err := management.Snapshot()
	if data == nil {
		data = object{}
	}
	if err != nil {
		data["config_error"] = "配置读取失败，请检查配置后刷新"
	}
	compatible := err == nil && s.compatible() && (s.State != "running" || s.ConfigHash == data["revision"])
	ext := s.extended()
	if ext {
		data["storage"] = s.Storage
		data["today"] = s.Today
	} else {
		for k, v := range oldHistoryInfo(now, day, s.Targets) {
			data[k] = v
		}
	}
	data["api"] = currentAPI
	data["core"] = s.Version
	if s.State == "running" && s.Updated <= now && now-s.Updated <= 10 {
		data["running_version"] = s.PackageVersion
	}
	if s.Version == expectedVersion {
		_, start := os.Readlink("/etc/rc.d/S97ecmpilot-update")
		_, stop := os.Readlink("/etc/rc.d/K09ecmpilot-update")
		data["auto_update"] = start == nil && stop == nil
	}
	data["now"] = now
	data["day_start"] = day
	data["compatible"] = compatible
	data["status"] = s.Raw
	data["features"] = object{"manage": compatible, "dns": compatible, "ports": ext, "available": true, "distribution": ext, "decay": ext,
		"commands": compatible && s.State == "running", "connections": s.State == "running" && s.Version == expectedVersion && s.PackageVersion == s.Version}
	if ext {
		if s.State != "running" {
			s.System.HighPerformance = management.ConfiguredHighPerformance(data)
		}
		data["policy"] = s.policy(ext)
	}
	return data
}

var (
	cursorRE = regexp.MustCompile("counter packets ([0-9]+) ")
	slotRE   = regexp.MustCompile(`\b(0x[[:xdigit:]]+|[0-9]+) : ([0-9]+)`)
)

// Read the cursor and its NAT map together. Do not infer RTT or previous use
// for old versions that never recorded them.
func livePorts(target string, table []byte) []object {
	rows := []object{}
	lines := strings.Split(string(table), "\n")
	cursor := -1
	for _, line := range lines {
		if !strings.Contains(line, `comment "`+target+`:cursor"`) {
			continue
		}
		if m := cursorRE.FindStringSubmatch(line); m != nil {
			cursor, _ = strconv.Atoi(m[1])
		}
	}
	if cursor < 0 {
		return rows
	}
	inMap := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "map ports_"+target+" {" {
			inMap = true
			continue
		}
		if !inMap {
			continue
		}
		if strings.TrimSpace(line) == "}" {
			break
		}
		for _, m := range slotRE.FindAllStringSubmatch(line, -1) {
			i, err := strconv.ParseInt(m[1], 0, 64)
			port, _ := strconv.Atoi(m[2])
			if err == nil && i >= int64(cursor) && port >= 61000 && port <= 65535 {
				rows = append(rows, object{"port": port, "state": "available"})
			}
		}
	}
	return rows
}

func (s live) oldPorts(q request) object {
	t, ok := s.Targets[q.Target]
	if !ok || s.State != "running" || time.Now().Unix()-s.Updated > 10 || t.State != "live" && t.State != "pilot" {
		return object{"rows": []object{}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "nft", "-n", "list", "table", "ip", "ecmp_optimizer").Output()
	if err != nil {
		return fail("unavailable", "端口库存暂不可用，请稍后刷新重试")
	}
	rows := livePorts(q.Target, b)
	start := min(q.Offset, len(rows))
	end := min(start+q.Limit, len(rows))
	out := object{"rows": rows[start:end], "partial": true}
	if end < len(rows) {
		out["next"] = end
	}
	return out
}
