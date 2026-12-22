// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ecmp-optimizer/internal/anchorcfg"
)

type problem struct {
	Code    string `json:"error"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

func failure(code, message string) *problem { return &problem{Code: code, Message: message} }
func invalid(field, message string) *problem {
	return &problem{Code: "invalid", Field: field, Message: message}
}

var (
	domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	portPart    = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)
)

func publicIPv4(a netip.Addr) bool { return anchorcfg.PublicIPv4(a) }

func domainName(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	parts := strings.Split(name, ".")
	if len(name) > 253 || len(parts) < 2 || strings.Trim(parts[len(parts)-1], "0123456789") == "" {
		return ""
	}
	for _, part := range parts {
		if !domainLabel.MatchString(part) {
			return ""
		}
	}
	return name
}

// The core expects sorted, disjoint ordinary intervals. Preferred exclusions
// are a set: repeated ports must not reduce the remaining count twice.
func available(raw string, preferred bool) (int, bool) {
	lo, hi := 1024, 60999
	if preferred {
		lo, hi = 61000, 65535
	}
	left := hi - lo + 1
	if raw == "" {
		return left, true
	}
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return 0, false
	}
	var seen [65535 - 61000 + 1]bool
	last := lo - 1
	for _, r := range strings.Split(raw, ",") {
		r = strings.TrimSpace(r)
		if !portPart.MatchString(r) {
			return 0, false
		}
		a, b, pair := strings.Cut(r, "-")
		if !pair {
			b = a
		}
		first, _ := strconv.Atoi(a)
		end, _ := strconv.Atoi(b)
		if first < lo || end > hi || first > end || (!preferred && first <= last) {
			return 0, false
		}
		last = end
		if !preferred {
			left -= end - first + 1
			continue
		}
		for p := first; p <= end; p++ {
			if !seen[p-lo] {
				seen[p-lo] = true
				left--
			}
		}
	}
	return left, true
}

func validText(text string, limit int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= limit && strings.IndexFunc(text, unicode.IsControl) < 0
}

func (t target) endpoint(address string) string {
	return t.Device + "/" + address + ":" + strconv.Itoa(t.Port)
}

// Only preview may resolve a missing address. Apply must commit exactly
// the address the user saw, even when DNS changes between the two calls.
func validate(ctx context.Context, s *snapshot, c *config, preview bool) *problem {
	// Older saved versions have neither budget field.
	if c.Main.AnchorLimit == 0 && c.Main.AnchorWANLimit == 0 {
		c.Main.AnchorLimit = anchorcfg.DefaultGlobal
		c.Main.AnchorWANLimit = anchorcfg.DefaultWAN
	}
	limits := anchorcfg.Limits{Global: c.Main.AnchorLimit, WAN: c.Main.AnchorWANLimit}
	if bad := limits.InvalidField(); bad != "" {
		return invalid("main."+bad, "锚定连接上限无效")
	}
	stocks := []int{32, 64, 128}
	if !slices.Contains(stocks, c.Main.Stock) {
		return invalid("main.stock", "库存下限应为 32、64 或 128")
	}
	if !slices.Contains([]int{15, 30, 60}, c.Main.Interval) {
		return invalid("main.dns_interval", "检查间隔应为 15、30 或 60 分钟")
	}
	left, ok := available(c.Main.Preferred, true)
	if !ok {
		return invalid("main.exclude_preferred_ports", "优选端口需在 61000–65535 内")
	}
	if left < max(96, c.Main.Stock) {
		return invalid("main.exclude_preferred_ports", "可用优选端口不足，请减少排除范围")
	}
	if c.Targets == nil {
		return invalid("targets", "缺少目标清单")
	}
	names := map[string]bool{"main": true}
	endpoints := map[string]string{}
	resolved := map[string]string{}
	for i := range c.Targets {
		t := &c.Targets[i]
		field := fmt.Sprintf("targets.%d.", i)
		if !identifier.MatchString(t.WAN) || !deviceName.MatchString(t.Device) || !slices.ContainsFunc(s.WANs, func(w wan) bool { return w.WAN == t.WAN && w.Device == t.Device }) {
			// An absent device must not prevent disabling an old endpoint.
			original := s.Sections[t.Name]
			if t.Enabled || original.value("wan") != t.WAN || original.value("device") != t.Device || original == nil {
				return invalid(field+"device", "请选择当前出口设备")
			}
		}
		if t.Port == 0 && preview {
			t.Port = 443
		}
		if t.Port < 1 || t.Port > 65535 {
			return invalid(field+"port", "端口需在 1–65535 内")
		}
		if t.Mode == "" {
			t.Mode = "live"
		}
		if !slices.Contains([]string{"live", "observe", "pilot"}, t.Mode) {
			return invalid(field+"mode", "目标状态无效")
		}
		if t.Strategy == "" {
			t.Strategy = "auto"
		}
		if t.Strategy != "auto" && t.Strategy != "percentile" {
			return invalid(field+"strategy", "优选策略无效")
		}
		if t.Stock != 0 && (!slices.Contains(stocks, t.Stock) || t.Stock > left) {
			return invalid(field+"stock", "请检查库存下限和可用端口")
		}
		if remain, ok := available(t.Excluded, false); !ok || remain == 0 {
			return invalid(field+"exclude_ports", "普通端口需在 1024–60999 内，按升序排列且不重叠，至少保留一个端口")
		}
		if !validText(t.Label, 64) {
			return invalid(field+"label", "名称最多 64 字，不可换行")
		}
		if !validText(t.Region, 32) {
			return invalid(field+"region", "地区最多 32 字，不可换行")
		}
		if !validText(t.Note, 256) {
			return invalid(field+"note", "备注最多 256 字，不可换行")
		}
		if t.Tags == nil {
			t.Tags = []string{}
		}
		if len(t.Tags) > 16 {
			return invalid(field+"tags", "最多 16 个标签")
		}
		for _, tag := range t.Tags {
			if !validText(tag, 24) || strings.TrimSpace(tag) == "" {
				return invalid(field+"tags", "标签不可留空，每项最多 24 字")
			}
		}
		if t.Domain != "" {
			t.Domain = domainName(t.Domain)
			if t.Domain == "" {
				return invalid(field+"domain", "域名格式无效")
			}
		}
		if t.DNS == "" {
			t.DNS = "fixed"
			if t.Domain != "" {
				t.DNS = "notify"
			}
		}
		if !slices.Contains([]string{"fixed", "notify", "auto"}, t.DNS) || t.Domain == "" && t.DNS != "fixed" {
			return invalid(field+"dns", "跟踪解析变更时需填写域名")
		}
		t.Address = strings.TrimSpace(t.Address)
		if t.Address == "" && preview && t.DNS != "fixed" {
			if resolved[t.Domain] == "" {
				answers, issue := lookup(ctx, s.Sites.Resolver, t.Domain)
				if issue == "multiple" {
					return invalid(field+"address", "域名有多个地址，请手动选择")
				}
				if issue != "" || len(answers) != 1 {
					return invalid(field+"address", "未获得唯一可用的公网 IPv4")
				}
				resolved[t.Domain] = answers[0]
			}
			t.Address = resolved[t.Domain]
		}
		if a, err := netip.ParseAddr(t.Address); err != nil || !publicIPv4(a) {
			return invalid(field+"address", "请填写有效的公网 IPv4")
		}
		key := t.endpoint(t.Address)
		if t.Name == "" && preview {
			t.Name = "site_" + digest([]byte(key))[:12]
		}
		if !identifier.MatchString(t.Name) || names[t.Name] {
			return invalid(field+"name", "标识无效或重复")
		}
		if other := endpoints[key]; other != "" {
			return invalid(field+"address", "与 "+other+" 的出口和端点重复")
		}
		names[t.Name] = true
		endpoints[key] = t.Name
	}
	bindings := make([]anchorcfg.Binding, len(c.Targets))
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.AnchorMode == "" {
			t.AnchorMode = "idle"
		}
		route, bad := anchorcfg.Parse(t.Enabled && t.AnchorEnabled, t.Anchor, t.AnchorMode, t.AnchorKey, t.AnchorCheck)
		if bad != "" {
			// A stale, inactive option must never prevent switching a target off.
			if t.Enabled && t.AnchorEnabled || !validText(t.Anchor, 64) || !validText(t.AnchorCheck, 64) ||
				!validText(t.AnchorMode, 16) || !validText(t.AnchorKey, 32) {
				return invalid(fmt.Sprintf("targets.%d.%s", i, bad), "锚定配置无效")
			}
		}
		if t.Enabled {
			bindings[i] = anchorcfg.Binding{Device: t.Device, Target: netip.AddrPortFrom(netip.MustParseAddr(t.Address), uint16(t.Port)), Route: route}
		}
	}
	if i, field := anchorcfg.Conflict(bindings); i >= 0 {
		return invalid(fmt.Sprintf("targets.%d.%s", i, field), "锚定配置冲突")
	}
	return nil
}
