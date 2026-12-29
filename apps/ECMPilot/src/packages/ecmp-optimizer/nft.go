// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const table = "ip ecmp_optimizer"

func command(input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stdin = strings.NewReader(input)
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return string(data), nil
}

func nft(batch string) error {
	_, err := command(batch, "nft", "-f", "-")
	return err
}

// Only a new TCP flow whose final egress device and destination match reaches
// a target chain. No packet mark, route, filter policy or fw4 rule is changed.
const resetTable = "add table " + table + "\ndelete table " + table + "\nadd table " + table + "\nadd chain " + table + " isolate { type nat hook postrouting priority 98; policy accept; }\n"
const resetDispatch = "flush chain " + table + " isolate\nadd rule " + table + " isolate meta l4proto != tcp return\nadd rule " + table + " isolate ct status dnat return\nadd rule " + table + " isolate ct direction reply return\nadd rule " + table + " isolate ct state != new return\n"

func (d *daemon) routeRule() string {
	return fmt.Sprintf("add rule %s isolate oifname %q ip daddr %s tcp dport %d jump t_%s\n", table, d.cfg.device, d.cfg.address, d.cfg.port, d.cfg.name)
}

// All nine lookups jump to the same rule, sharing one atomic sequence.
// Count a connection once on entry, once on its first miss and once on
// final fallback. A successful masquerade terminates processing.
// Lease expiry, pilot bypass and paused targets all take the inactive path.
// Loose TCP tracking can create a NAT binding on a midstream ACK. Keep it
// in the ordinary range, outside all handshake and allocation counters.
func (d *daemon) install() string {
	c, w := d.cfg, d.link
	setup, action := d.ordinaryNAT()
	retries := strings.Repeat(fmt.Sprintf("\nadd rule %s try_%s jump issue_%s", table, c.name, c.name), 7)
	// numgen emits a host-order u32. nft 1.1.7 can byte-swap nonzero
	// keys with typeof numgen. The mark type only specifies the key format.
	return setup + fmt.Sprintf(`add set %[1]s live_%[2]s { type ipv4_addr; flags timeout; }
add map %[1]s ports_%[2]s { type mark : inet_service; }
add chain %[1]s issue_%[2]s
add chain %[1]s try_%[2]s
add chain %[1]s select_%[2]s
add chain %[1]s t_%[2]s
add rule %[1]s try_%[2]s counter jump issue_%[2]s comment "%[2]s:attempt"
add rule %[1]s try_%[2]s counter jump issue_%[2]s comment "%[2]s:retry"%[7]s
add rule %[1]s try_%[2]s meta l4proto tcp counter %[6]s comment "%[2]s:empty"
add rule %[1]s t_%[2]s tcp flags & (syn | ack | rst | fin) != syn counter %[6]s comment "%[2]s:non_initial"
add rule %[1]s t_%[2]s meta iif 0 meta mark %[3]d ip saddr %[4]s meta l4proto tcp counter snat to %[4]s : tcp sport comment "%[2]s:probe"
add rule %[1]s t_%[2]s meta oif %[5]d ip daddr @live_%[2]s jump select_%[2]s
add rule %[1]s t_%[2]s meta l4proto tcp counter %[6]s comment "%[2]s:inactive"
`, table, c.name, probeMark, w.ip, w.index, action, retries) + issueRule(c.name) + d.dispatch()
}

func (d *daemon) uninstall() string {
	var b strings.Builder
	for _, name := range []string{"t_", "select_", "try_", "issue_"} {
		fmt.Fprintf(&b, "flush chain %s %s%s\ndelete chain %s %s%s\n", table, name, d.cfg.name, table, name, d.cfg.name)
	}
	if d.cfg.exclude != "" {
		fmt.Fprintf(&b, "flush chain %s normal_%s\ndelete chain %s normal_%s\n", table, d.id, table, d.id)
	}
	fmt.Fprintf(&b, "delete set %s live_%s\ndelete map %s ports_%s\n", table, d.cfg.name, table, d.cfg.name)
	return b.String()
}

func (d *daemon) dispatch() string {
	c := d.cfg
	b := "flush chain " + table + " select_" + c.name + "\n"
	if c.mode == "observe" {
		return b
	}
	condition := ""
	if c.mode == "pilot" {
		src := d.link.ip
		if c.pilotSource != "" {
			src = "{ " + src + ", " + c.pilotSource + " }"
		}
		condition = "ip saddr " + src + " tcp sport 40171-40174 "
	}
	return b + "add rule " + table + " select_" + c.name + " " + condition + "jump try_" + c.name + "\n"
}

// A byte quota prevents a full sequence wrap even under a sustained flood.
// Replace the cursor rule and its map together on every rotation.
func issueRule(name string) string {
	return fmt.Sprintf("add rule %s issue_%s meta l4proto tcp quota until 16777216 bytes counter masquerade to :numgen inc mod 2147483647 map @ports_%s comment \"%s:cursor\"\n", table, name, name, name)
}

type counters struct {
	Cursor, Attempt, Retry, Empty, Inactive, Probe, NonInitial int
}

func (c counters) recovered() int { return max(0, c.Retry-c.Empty) }

var counterPattern = regexp.MustCompile(`counter packets ([0-9]+) bytes [0-9]+ [^\n]*comment "([a-zA-Z0-9_]+):(cursor|attempt|retry|empty|inactive|probe|non_initial)"`)

func readCounters() (map[string]counters, error) {
	text, err := command("", "nft", "-nt", "list", "table", "ip", "ecmp_optimizer")
	if err != nil {
		return nil, err
	}
	vals := map[string]map[string]int{}
	for _, m := range counterPattern.FindAllStringSubmatch(text, -1) {
		if vals[m[2]] == nil {
			vals[m[2]] = map[string]int{}
		}
		vals[m[2]][m[3]], _ = strconv.Atoi(m[1])
	}
	out := map[string]counters{}
	for name, v := range vals {
		if len(v) != 7 {
			return nil, fmt.Errorf("incomplete nft counters for %s", name)
		}
		out[name] = counters{v["cursor"], v["attempt"], v["retry"], v["empty"], v["inactive"], v["probe"], v["non_initial"]}
	}
	return out, nil
}
func (p *pool) lease(active bool) string {
	b := "flush set " + table + " live_" + p.id + "\n"
	if active {
		b += "add element " + table + " live_" + p.id + " { " + p.addr + " timeout 10s }\n"
	}
	return b
}
func (p *pool) issueBatch(start int, ports []int, reset bool) string {
	b := ""
	if reset {
		b = "flush chain " + table + " issue_" + p.id + "\nflush map " + table + " ports_" + p.id + "\n" + issueRule(p.id)
	}
	if len(ports) > 0 {
		pairs := make([]string, 0, len(ports))
		for i, port := range ports {
			pairs = append(pairs, fmt.Sprintf("%d : %d", start+i, port))
		}
		b += "add element " + table + " ports_" + p.id + " { " + strings.Join(pairs, ", ") + " }\n"
	}
	return b
}
