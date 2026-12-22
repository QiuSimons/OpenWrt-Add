// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"ecmp-optimizer/anchorproto"
	"ecmp-optimizer/internal/anchorcfg"
)

var errAnchorKey = errors.New("anchor key unavailable")

func connectAnchor(w link, cfg config, peer netip.AddrPort, port int) (*net.TCPConn, netip.AddrPort, error) {
	var public netip.AddrPort
	var key []byte
	if cfg.anchorKey != "" {
		k, err := anchorproto.ReadKey("/etc/ecmp-optimizer/anchor-keys/" + cfg.anchorKey + ".key")
		if err != nil {
			return nil, public, errAnchorKey
		}
		key = k
		defer clear(key)
	}
	conn, err := dialAnchor(w, cfg.device, peer, port)
	if err != nil || cfg.anchorMode != "echo" {
		return conn, public, err
	}
	public, err = anchorproto.Query(conn, key)
	if err != nil {
		conn.SetLinger(0)
		conn.Close()
		return nil, netip.AddrPort{}, err
	}
	return conn, public, nil
}

// Check two independent TCP endpoints. The exact socket, not just its local
// port, must outlive all observations. Never send an echo to a business peer.
type mappingCheck struct {
	State     string `json:"state"`
	Completed int    `json:"completed"`
	Matched   int    `json:"matched"`
	Total     int    `json:"total"`
	At        int64  `json:"at"`
	Next      int64  `json:"next"`
	Reason    string `json:"reason"`
	port      int
	anchor    *anchorConn
	pending   bool
	deadline  int64
}

func (c *mappingCheck) running() bool { return c != nil && c.State == "running" }

func (c *mappingCheck) stop(now int64, reason string) {
	c.Reason, c.State, c.At, c.Next = reason, "unknown", now, now+cooldown
	if reason == "" && c.Completed == c.Total {
		c.State = "changed"
		if c.Matched == c.Total {
			c.State = "consistent"
		}
	}
	c.anchor = nil
}

func (e *engine) startAnchorCheck(d *daemon, now int64) string {
	g, ok := d.anchorScope()
	if !ok || d.cfg.anchorMode != "echo" || !d.cfg.anchorCheck.IsValid() {
		return "invalid_request"
	}
	if d.pause != "" || now < d.retryAfter || d.waitingStart || now < d.startup || d.anchorQuota() == 0 {
		return "protected"
	}
	for _, other := range e.targets {
		if other.cfg.device == d.cfg.device {
			if c := other.anchoring.check; c.running() || c != nil && c.pending {
				return "busy"
			}
		}
	}
	if old := d.anchoring.check; old != nil && now < old.At+cooldown {
		return "cooldown"
	}
	c := &mappingCheck{State: "unknown", Total: 3, At: now, Next: now + cooldown, Reason: "unavailable"}
	d.anchoring.check = c
	for k, a := range d.held {
		if k.anchorGroup != g || a.retiring || a.closed || a.conn == nil || d.excluded.has(k.port) ||
			!a.public.IsValid() || !anchorcfg.PublicIPv4(a.public.Addr()) || !a.alive() {
			continue
		}
		c.State, c.Reason, c.Next, c.deadline = "running", "", now, now+420
		c.port, c.anchor = k.port, a
		return ""
	}
	return "no_eligible_port"
}

func (d *daemon) checkDue(now int64) bool {
	c := d.anchoring.check
	return c.running() && !c.pending && now >= c.Next
}

// Called exclusively from the paced launch path. Completion comes back via
// the same channel as all other attempts. No loop or separate probe budget.
func (s *scheduler) launchCheck(d *daemon, now time.Time) bool {
	c := d.anchoring.check
	if now.Unix() > c.deadline || d.excluded.has(c.port) {
		c.stop(now.Unix(), "unavailable")
		return false
	}
	if b := d.anchoring.budget; b == nil || b.fdLimit-b.fdUsed <= 32 || b.limit == 0 {
		c.stop(now.Unix(), "resource")
		return false
	}
	if !d.sameAnchor(c.port, c.anchor) {
		c.stop(now.Unix(), "lost")
		return false
	}
	c.pending = true
	d.opening++
	s.start(d, now)
	go func(w link, cfg config, port int) {
		conn, public, err := connectAnchor(w, cfg, cfg.anchorCheck, port)
		if conn != nil {
			conn.SetLinger(0)
			conn.Close()
		}
		s.results <- result{owner: d, check: c, err: err, port: port, public: public}
	}(d.link, d.cfg, c.port)
	return true
}

func (d *daemon) sameAnchor(port int, a *anchorConn) bool {
	g, ok := d.anchorScope()
	return !ok || a != nil && a == d.held[anchorKey{g, port}] && d.anchorLive(port) && a.alive()
}

func (e *engine) resolveCheck(r result, now int64) {
	d, c := r.owner, r.check
	d.opening--
	c.pending = false
	if d.anchoring.check != c || !c.running() {
		return
	}
	switch {
	case !d.sameAnchor(c.port, c.anchor):
		c.stop(now, "lost")
	case now > c.deadline || r.err != nil && timedOut(r.err):
		c.stop(now, "timeout")
	case errors.Is(r.err, errAnchorKey):
		c.stop(now, "configuration")
	case r.err != nil:
		c.stop(now, "endpoint")
	case !r.public.IsValid() || !anchorcfg.PublicIPv4(r.public.Addr()):
		c.stop(now, "unavailable")
	default:
		c.Completed++
		if r.public == c.anchor.public {
			c.Matched++
		}
		switch c.Completed {
		case 1:
			c.Next = now + 130
		case 2:
			c.Next = now + 170
		default:
			c.stop(now, "")
		}
	}
}

// Rolling windows show observed RTT only. Independent samples, not proof
// of business port reuse and not a causal estimate of the benefit.
type gainSummary struct {
	Samples  int     `json:"samples"`
	Controls int     `json:"controls"`
	Control  float64 `json:"control_ms"`
	Business float64 `json:"business_ms"`
	Gain     float64 `json:"gain_pct"`
}

func (d *daemon) businessGain() *gainSummary {
	b, r := d.totals[business].stats(0), d.totals[control].stats(0)
	if b.Valid == 0 || r.Valid == 0 || r.Mean <= 0 {
		return nil
	}
	return &gainSummary{b.Valid, r.Valid, r.Mean, b.Mean, round((r.Mean - b.Mean) * 100 / r.Mean)}
}

func (d *daemon) anchorStatus() map[string]any {
	g, _ := d.anchorScope()
	open, opening, wan, total := 0, 0, 0, 0
	for k, a := range d.held {
		if a.conn != nil {
			total++
			if k.device == g.device {
				wan++
			}
			if k.anchorGroup == g {
				open++
			}
		} else if k.anchorGroup == g {
			opening++
		}
	}
	l := d.anchorLimits()
	a := &d.anchoring
	reason := a.reason
	var r anchorResources
	if b := a.budget; b != nil {
		r = b.anchorResources
		if b.reason != "" && b.limit < b.demand {
			reason = b.reason
		} else if reason == "" && (b.limit == 0 || d.inventoryGoal() < d.stock.Target) {
			reason = "capacity"
		}
	}
	if d.pause != "" && reason == "" {
		reason = "paused"
	}
	c := a.check
	if c == nil {
		c = &mappingCheck{State: "unknown", Total: 3}
	}
	var baseBytes any
	if r.objectBytes > 0 {
		baseBytes = r.objectBytes * int64(total)
	}
	return map[string]any{
		"endpoint": g.remote.String(), "mode": d.cfg.anchorMode, "open": open, "limit": d.anchorQuota(), "opening": opening,
		"global_open": total, "global_limit": l.Global, "wan_open": wan, "wan_limit": l.WAN,
		"fd_used": r.fdUsed, "fd_limit": r.fdLimit, "socket_kib": r.socketKiB, "socket_base_bytes": baseBytes,
		"conntrack": r.conntrack, "conntrack_max": r.ctMax,
		"opened": a.opened, "failed": a.failed, "lost": a.lost, "limited": a.limited, "reason": reason,
		"retry_after": max(d.retryAfter, a.next), "check": c, "before": a.before, "after": d.businessGain(), "business_reuse": "unknown",
	}
}
