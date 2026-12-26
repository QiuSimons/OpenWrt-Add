// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ecmp-optimizer/policy"
)

type health struct {
	HighPerformance                                 bool
	hardSamples                                     int
	warming                                         bool
	throttle                                        int
	CPU, HelperCPU                                  float64
	RSSKiB, PeakKiB, AvailableKiB, Conntrack, Limit int64
	MemTotalKiB, MemoryWarnKiB, MemoryStopKiB       int64
	SoftIRQ, CoreCPU                                []float64
	RxMbps, TxMbps                                  float64
	RxDrops, TxDrops                                int64
	previous                                        []int64
	traffic                                         map[link]transferred
	cpu, helper                                     float64
	at                                              time.Time
	ServiceCPU                                      float64
	ServiceRSSKiB                                   int64
	Reduced                                         bool
	Pressure                                        string
	usage                                           int64
	warnings                                        int
	paused                                          string
	normalSince                                     time.Time
}

func read(path string) string { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func number(s string) int64   { n, _ := strconv.ParseInt(s, 10, 64); return n }
func metric(device, name string) int64 {
	n, err := strconv.ParseInt(read("/sys/class/net/"+device+"/statistics/"+name), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// Only compare counters from a link present in both samples. A newly
// monitored WAN may already have transferred gigabytes before the reload.
func (h *health) trafficDelta(current map[link]transferred) transferred {
	var delta transferred
	for key, counters := range current {
		if prev, ok := h.traffic[key]; ok {
			delta.rx += max(0, counters.rx-prev.rx)
			delta.tx += max(0, counters.tx-prev.tx)
		}
	}
	h.traffic = current
	return delta
}

// Round the kernel-visible total up to a device class. Keep the original
// reserves for large devices, missing data and unsupported small systems.
func (h *health) readMemory(info string) {
	h.MemTotalKiB, h.AvailableKiB = 0, 0
	for _, line := range strings.Split(info, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") && !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != "kB" {
			continue
		}
		if fields[0] == "MemTotal:" {
			h.MemTotalKiB = number(fields[1])
		} else {
			h.AvailableKiB = number(fields[1])
		}
	}
	const mib = 1024
	h.MemoryWarnKiB = 256 * mib
	switch total := h.MemTotalKiB; {
	case total <= 192*mib:
		// Keep the original reserve.
	case total <= 256*mib:
		h.MemoryWarnKiB = 64 * mib
	case total <= 384*mib:
		h.MemoryWarnKiB = 96 * mib
	case total <= 512*mib:
		h.MemoryWarnKiB = 128 * mib
	case total <= 768*mib:
		h.MemoryWarnKiB = 192 * mib
	}
	h.MemoryStopKiB = h.MemoryWarnKiB / 2
}

func (h *health) read(devices map[string]*observer) string {
	now := time.Now()
	delta := now.Sub(h.at).Seconds()
	// SIGHUP also runs a reconciliation. Do not count several near-simultaneous
	// reloads as three consecutive CPU sampling periods.
	if !h.at.IsZero() && delta < 2 {
		return h.guard()
	}
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return "getrusage"
	}
	cpu := float64(u.Utime.Nano()+u.Stime.Nano()) / 1e9
	if syscall.Getrusage(syscall.RUSAGE_CHILDREN, &u) != nil {
		return "getrusage"
	}
	child := float64(u.Utime.Nano()+u.Stime.Nano()) / 1e9
	h.readMemory(read("/proc/meminfo"))
	for _, line := range strings.Split(read("/proc/self/status"), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			h.PeakKiB = max(h.PeakKiB, number(strings.Fields(line)[1]))
		}
		if strings.HasPrefix(line, "VmRSS:") {
			h.RSSKiB = number(strings.Fields(line)[1])
		}
	}
	h.PeakKiB = max(h.PeakKiB, h.RSSKiB)
	h.ServiceRSSKiB = h.RSSKiB
	const group = "/sys/fs/cgroup/services/ecmp-optimizer/"
	for _, pid := range strings.Fields(read(group + "status/cgroup.procs")) {
		for _, line := range strings.Split(read("/proc/"+pid+"/status"), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				h.ServiceRSSKiB += number(strings.Fields(line)[1])
			}
		}
	}
	var usage int64
	for _, line := range strings.Split(read(group+"cpu.stat"), "\n") {
		if strings.HasPrefix(line, "usage_usec ") {
			usage = number(strings.Fields(line)[1])
		}
	}
	h.Conntrack = number(read("/proc/sys/net/netfilter/nf_conntrack_count"))
	h.Limit = number(read("/proc/sys/net/netfilter/nf_conntrack_max"))
	current := make(map[link]transferred, len(devices))
	h.RxDrops = 0
	h.TxDrops = 0
	for device, o := range devices {
		h.RxDrops += max(0, metric(device, "rx_dropped"))
		h.TxDrops += max(0, metric(device, "tx_dropped"))
		rx, tx := metric(device, "rx_bytes"), metric(device, "tx_bytes")
		if rx >= 0 && tx >= 0 {
			current[o.link] = transferred{rx: rx, tx: tx}
		}
	}
	traffic := h.trafficDelta(current)
	var ticks []int64
	for _, line := range strings.Split(read("/proc/stat"), "\n") {
		f := strings.Fields(line)
		if len(f) > 7 && strings.HasPrefix(f[0], "cpu") && f[0] != "cpu" {
			var total int64
			for _, v := range f[1:min(9, len(f))] {
				total += number(v)
			}
			ticks = append(ticks, total, total-number(f[4])-number(f[5]), number(f[7]))
		}
	}
	if !h.at.IsZero() && delta > 0 {
		h.CPU = round(100 * (cpu - h.cpu) / delta)
		h.HelperCPU = round(100 * (child - h.helper) / delta)
		h.ServiceCPU = h.CPU + h.HelperCPU
		if h.usage > 0 && usage >= h.usage {
			h.ServiceCPU = round(float64(usage-h.usage) / (10000 * delta))
		}
		h.RxMbps = round(float64(traffic.rx) * 8 / 1e6 / delta)
		h.TxMbps = round(float64(traffic.tx) * 8 / 1e6 / delta)
		if len(ticks) == len(h.previous) {
			h.SoftIRQ = nil
			h.CoreCPU = nil
			for i := 0; i < len(ticks); i += 3 {
				total := float64(max(int64(1), ticks[i]-h.previous[i]))
				h.CoreCPU = append(h.CoreCPU, round(100*float64(ticks[i+1]-h.previous[i+1])/total))
				h.SoftIRQ = append(h.SoftIRQ, round(100*float64(ticks[i+2]-h.previous[i+2])/total))
			}
		}
	}
	h.previous, h.at, h.cpu = ticks, now, cpu
	h.helper = child
	h.usage = usage
	h.trackPressure()
	return h.guard()
}

func (h *health) pressure(hard bool) string {
	var total, peakSoftIRQ float64
	for _, v := range h.CoreCPU {
		total += v
	}
	for _, v := range h.SoftIRQ {
		peakSoftIRQ = max(peakSoftIRQ, v)
	}
	profile := policy.For(h.HighPerformance)
	cpu, system, irq := profile.CPUWarn, 75.0, profile.IRQWarn
	rss, available, ct := int64(24), h.MemoryWarnKiB, int64(60)
	if hard {
		cpu, system, irq = profile.CPUStop, 90, profile.IRQStop
		rss, available, ct = 32, h.MemoryStopKiB, 80
	}
	if available == 0 {
		available = 256 * 1024
		if hard {
			available /= 2
		}
	}
	// Immediate stops must take precedence over debounced load spikes.
	switch {
	case len(h.CoreCPU) > 0 && total >= system*float64(len(h.CoreCPU)):
		return "system_load"
	case max(h.RSSKiB, h.ServiceRSSKiB) >= rss*1024:
		return "rss"
	case h.AvailableKiB < available:
		return "memory"
	case h.Limit == 0 || h.Conntrack*100 >= h.Limit*ct:
		return "conntrack"
	case max(h.CPU+h.HelperCPU, h.ServiceCPU) >= float64(cpu):
		return "cpu"
	case peakSoftIRQ >= float64(irq):
		return "softirq"
	}
	return ""
}

func (h *health) ceiling() int {
	if h.warming {
		return 8
	}
	return policy.For(h.HighPerformance).Routine
}

func (h *health) rate() int {
	if h.throttle > 0 {
		return min(h.ceiling(), h.throttle)
	}
	return h.ceiling()
}

// Keep the cap across a warm-up transition, but only show a slowdown if
// the cap actually reduces the current rate.
func (h *health) updateReduced() {
	h.Reduced = h.throttle > 0 && h.throttle < h.ceiling()
}

func (h *health) trackPressure() {
	defer h.updateReduced()
	h.Pressure = h.pressure(false)
	hard := h.pressure(true)
	if h.HighPerformance && (hard == "cpu" || hard == "softirq") {
		h.hardSamples++
		if h.hardSamples < 3 {
			hard = ""
		}
	} else {
		h.hardSamples = 0
	}
	if h.Pressure != "" {
		h.normalSince = time.Time{}
		h.warnings++
		if hard != "" {
			h.paused = hard
		}
		if h.paused != "" {
			h.throttle = 2
		} else if h.warnings >= 3 {
			h.throttle = max(2, h.rate()/2)
			h.warnings = 0
		}
		return
	}
	h.warnings = 0
	if h.throttle == 0 {
		return
	}
	if h.normalSince.IsZero() {
		h.normalSince = h.at
	}
	if h.at.Sub(h.normalSince) >= policy.For(h.HighPerformance).Recovery {
		if h.paused == "" {
			if h.throttle == 2 && h.ceiling() == 8 {
				h.throttle = 4
			} else {
				h.throttle = 0
			}
		}
		h.paused = ""
		h.normalSince = h.at
	}
}

func (h *health) guard() string { return h.paused }
