// SPDX-License-Identifier: GPL-3.0-only

// Package management is shared by the LuCI RPC backend and the core DNS monitor.
package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ecmp-optimizer/internal/anchorcfg"
)

const (
	configPath  = "/etc/config/ecmp_optimizer"
	sitePath    = "/etc/luci-ecmp-optimizer/sites.json"
	runDir      = "/var/run/ecmp-optimizer"
	dnsCache    = runDir + "/dns.json"
	versionsDir = "/etc/ecmp-optimizer/versions"
	initScript  = "/etc/init.d/ecmp-optimizer"
)

var (
	identifier = regexp.MustCompile("^[a-zA-Z0-9_]{1,32}$")
	deviceName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")
)

type settings struct {
	AnchorLimit     int    `json:"anchor_limit"`
	AnchorWANLimit  int    `json:"anchor_wan_limit"`
	HighPerformance bool   `json:"high_performance"`
	Enabled         bool   `json:"enabled"`
	Stock           int    `json:"stock"`
	Preferred       string `json:"exclude_preferred_ports"`
	Interval        int    `json:"dns_interval"`
}

type target struct {
	AnchorEnabled bool     `json:"anchor_enabled"`
	Anchor        string   `json:"anchor"`
	AnchorMode    string   `json:"anchor_mode"`
	AnchorKey     string   `json:"anchor_key"`
	AnchorCheck   string   `json:"anchor_check"`
	Name          string   `json:"name"`
	Label         string   `json:"label"`
	Domain        string   `json:"domain"`
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	WAN           string   `json:"wan"`
	Device        string   `json:"device"`
	Enabled       bool     `json:"enabled"`
	Mode          string   `json:"mode"`
	Strategy      string   `json:"strategy"`
	Stock         int      `json:"stock"`
	Excluded      string   `json:"exclude_ports"`
	DNS           string   `json:"dns"`
	Region        string   `json:"region"`
	Note          string   `json:"note"`
	Tags          []string `json:"tags"`
}

type config struct {
	Main    settings `json:"main"`
	Targets []target `json:"targets"`
}

type wan struct {
	WAN     string `json:"wan"`
	Device  string `json:"device"`
	Address string `json:"address"`
	Up      bool   `json:"up"`
	Label   string `json:"label"`
}

type sites struct {
	Resolver string            `json:"resolver"`
	Targets  map[string]target `json:"targets"`
}

type section map[string]any

func (s section) value(key string) string {
	v, _ := s[key].(string)
	return v
}

func (s section) number(key string, def int) int {
	if s.value(key) == "" {
		return def
	}
	n, err := strconv.Atoi(s.value(key))
	if err != nil {
		return -1
	}
	return n
}

type snapshot struct {
	Raw      []byte
	Revision string
	Pending  bool
	Config   config
	Sections map[string]section
	Sites    sites
	WANs     []wan
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ubus(service, method, data string, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/bin/ubus", "-S", "call", service, method, data).Output()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Check both CLI deltas and per-session rpcd drafts. Do not read, commit
// or clear another session's values.
func pending() bool {
	for _, pattern := range []string{"/tmp/.uci/ecmp_optimizer", "/var/run/rpcd/uci-*/ecmp_optimizer", "/var/run/uci/ecmp_optimizer"} {
		files, _ := filepath.Glob(pattern)
		for _, name := range files {
			if st, err := os.Stat(name); err != nil || st.Size() > 0 {
				return true
			}
		}
	}
	return false
}

func readSites() sites {
	var s sites
	b, err := os.ReadFile(sitePath)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return sites{}
	}
	return s
}

func decodeConfig(rows map[string]section, meta sites) (config, error) {
	main := rows["main"]
	if main.value(".type") != "service" {
		return config{}, errors.New("缺少主服务配置")
	}
	c := config{
		Main: settings{
			HighPerformance: main.value("high_performance") == "1",
			Enabled:         main.value("enabled") == "1",
			Stock:           main.number("stock", 32),
			Preferred:       main.value("exclude_preferred_ports"),
			Interval:        main.number("dns_interval", 30),
			AnchorLimit:     main.number("anchor_limit", anchorcfg.DefaultGlobal),
			AnchorWANLimit:  main.number("anchor_wan_limit", anchorcfg.DefaultWAN),
		},
		Targets: []target{},
	}
	for name, row := range rows {
		if name == "main" {
			continue
		}
		if row.value(".type") != "target" || !identifier.MatchString(name) || row[".anonymous"] == true {
			return config{}, errors.New("请检查目标配置名称")
		}
		t := target{
			AnchorEnabled: row.value("anchor_enabled") == "1", Anchor: row.value("anchor"), AnchorCheck: row.value("anchor_check"),
			AnchorMode: row.value("anchor_mode"), AnchorKey: row.value("anchor_key"),
			Name: name, Label: row.value("label"), Domain: row.value("domain"), Address: row.value("address"),
			Port: row.number("port", 443), WAN: row.value("wan"), Device: row.value("device"),
			Enabled: row.value("enabled") != "0", Mode: row.value("mode"), Strategy: row.value("strategy"),
			Stock: row.number("stock", 0), Excluded: row.value("exclude_ports"), DNS: row.value("dns"),
			Region: row.value("region"), Note: row.value("note"), Tags: []string{},
		}
		if t.AnchorMode == "" {
			t.AnchorMode = "idle"
		}
		if t.Mode == "" {
			t.Mode = main.value("mode")
		}
		if t.Mode == "" {
			t.Mode = "live"
		}
		if t.Strategy == "" {
			t.Strategy = "auto"
		}
		if raw := row.value("tags"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &t.Tags); err != nil {
				return config{}, errors.New("目标标签格式有误，请检查配置")
			}
		}
		// The deployment manifest only supplies missing metadata for the
		// original endpoint. It cannot enable automatic DNS updates.
		if s, ok := meta.Targets[name]; ok && t.Address == s.Address && t.Port == s.Port && t.WAN == s.WAN && t.Domain == "" && t.DNS == "" {
			t.Domain = s.Domain
			if s.DNS == "fixed" {
				t.DNS = "fixed"
			}
		}
		if t.DNS == "" {
			t.DNS = "fixed"
			if t.Domain != "" {
				t.DNS = "notify"
			}
		}
		c.Targets = append(c.Targets, t)
	}
	slices.SortFunc(c.Targets, func(a, b target) int {
		x, _ := rows[a.Name][".index"].(float64)
		y, _ := rows[b.Name][".index"].(float64)
		return int(x - y)
	})
	return c, nil
}

func readWANs(targets []target) ([]wan, error) {
	var network struct {
		Interfaces []struct {
			Name   string `json:"interface"`
			L3     string `json:"l3_device"`
			Device string `json:"device"`
			Proto  string `json:"proto"`
			Up     bool   `json:"up"`
			Routes []struct {
				Target string `json:"target"`
				Mask   int    `json:"mask"`
			} `json:"route"`
			IPv4 []struct {
				Address string `json:"address"`
			} `json:"ipv4-address"`
		} `json:"interface"`
	}
	if err := ubus("network.interface", "dump", "{}", &network); err != nil {
		return nil, err
	}
	result := []wan{}
	for _, i := range network.Interfaces {
		// Keep configured policy-routed uplinks visible without a main-table default.
		uplink := i.Proto == "pppoe" || i.Name == "wan" || strings.HasSuffix(i.Name, "_wan")
		for _, route := range i.Routes {
			uplink = uplink || (route.Target == "0.0.0.0" && route.Mask == 0)
		}
		for _, t := range targets {
			uplink = uplink || i.Name == t.WAN
		}
		if !identifier.MatchString(i.Name) || !uplink {
			continue
		}
		device := i.L3
		if device == "" {
			device = i.Device
			if i.Proto == "pppoe" {
				device = "pppoe-" + i.Name
			}
		}
		if !deviceName.MatchString(device) {
			continue
		}
		w := wan{WAN: i.Name, Device: device, Up: i.Up, Label: strings.ToUpper(strings.TrimSuffix(i.Name, "_wan"))}
		if len(i.IPv4) > 0 {
			w.Address = i.IPv4[0].Address
		}
		result = append(result, w)
	}
	slices.SortFunc(result, func(a, b wan) int { return strings.Compare(a.WAN, b.WAN) })
	return result, nil
}

func load() (*snapshot, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	var u struct {
		Values map[string]section `json:"values"`
	}
	if err = ubus("uci", "get", `{"config":"ecmp_optimizer"}`, &u); err != nil {
		return nil, err
	}
	meta := readSites()
	if resolver := u.Values["main"].value("resolver"); resolver != "" {
		meta.Resolver = resolver
	} else if meta.Resolver == "" {
		meta.Resolver = "127.0.0.1:53"
	}
	c, err := decodeConfig(u.Values, meta)
	if err != nil {
		return nil, err
	}
	devices, err := readWANs(c.Targets)
	if err != nil {
		return nil, err
	}
	again, err := os.ReadFile(configPath)
	rev := digest(raw)
	if err != nil || digest(again) != rev {
		return nil, errors.New("配置已变更，请刷新后重试")
	}
	return &snapshot{Raw: raw, Revision: rev, Pending: pending(), Config: c, Sections: u.Values, Sites: meta, WANs: devices}, nil
}

type dnsResult struct {
	At        int64    `json:"at"`
	Addresses []string `json:"addresses"`
	Matches   bool     `json:"matches"`
	Issue     string   `json:"issue"`
	Identity  string   `json:"identity,omitempty"`
}

func readDNS(s *snapshot) map[string]dnsResult {
	results := map[string]dnsResult{}
	b, err := os.ReadFile(dnsCache)
	var rows map[string]dnsResult
	if err != nil || json.Unmarshal(b, &rows) != nil {
		return results
	}
	for _, t := range s.Config.Targets {
		if row, ok := rows[t.Name]; ok && row.Identity == dnsIdentity(t, s.Sites.Resolver) {
			row.Identity = ""
			results[t.Name] = row
		}
	}
	return results
}

func dnsIdentity(t target, resolver string) string {
	return digest([]byte(strings.Join([]string{t.Name, t.Domain, t.DNS, t.Address, t.Device, strconv.Itoa(t.Port), resolver}, "\x00")))
}

func Snapshot() (map[string]any, error) {
	s, err := load()
	if err != nil {
		return nil, err
	}
	return map[string]any{"revision": s.Revision, "pending": s.Pending, "config": s.Config, "wans": s.WANs, "dns": readDNS(s)}, nil
}

// ConfiguredHighPerformance supplies the policy when the service is stopped.
func ConfiguredHighPerformance(data map[string]any) bool {
	c, _ := data["config"].(config)
	return c.Main.HighPerformance
}
