// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
)

func loadedConfig() (*serviceConfig, string, error) {
	const file = "/etc/config/ecmp_optimizer"
	before, err := os.ReadFile(file)
	if err != nil {
		return nil, "", err
	}
	cfg, err := loadConfig()
	if err != nil {
		return nil, "", err
	}
	after, err := os.ReadFile(file)
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(before)
	if digest != sha256.Sum256(after) {
		return nil, "", fmt.Errorf("config changed during load")
	}
	return cfg, fmt.Sprintf("%x", digest), nil
}

func (s *scheduler) probeRate(now int64) float64 {
	total := 0
	for _, v := range s.launches {
		if v.At > now-60 && v.At <= now {
			total += v.Count
		}
	}
	return round(float64(total) / 60)
}

func (j *journal) today(ds []*daemon) map[string]counts {
	out := map[string]counts{}
	add := func(name string, current, prev counts) {
		if out[name] == nil {
			out[name] = counts{}
		}
		for _, key := range []string{"issued", "empty", "inactive", "probe_rx_bytes", "probe_tx_bytes", "probes_accounted", "probe_attempts"} {
			out[name][key] += current[key] - prev[key]
		}
		out[name]["issued"] -= current["pilot"] - prev["pilot"]
	}
	for _, d := range ds {
		scope := d.scope()
		for _, p := range j.daily {
			if p.At == j.day && p.Target == scope.Target && p.WAN == scope.WAN && p.Address == scope.Address && p.Remote == scope.Remote {
				add(d.id, p.Counts, nil)
			}
		}
		add(d.id, d.totalsForHistory(), d.window.prev)
	}
	for _, c := range out {
		c["issued"] = max(0, c["issued"])
	}
	return out
}
