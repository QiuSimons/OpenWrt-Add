// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"ecmp-optimizer/anchorproto"
)

type counters struct {
	accepted, peak, replies                                   uint64
	denied, full, limited                                     uint64
	acceptErrors, handshakeErrors, unexpectedData, readErrors uint64
}

type server struct {
	options options
	allowed []netip.Prefix
	key     []byte

	mu    sync.Mutex
	peers map[netip.Addr]int
	conns map[*net.TCPConn]netip.Addr
	stats counters
	wg    sync.WaitGroup
}

func newServer(o options, allowed []netip.Prefix, key []byte) *server {
	return &server{options: o, allowed: allowed, key: key,
		peers: make(map[netip.Addr]int), conns: make(map[*net.TCPConn]netip.Addr)}
}

// Pending handshakes and unauthenticated idle clients count against both
// limits. No goroutine or per-IP state is allocated for a rejected socket.
func (s *server) admit(c *net.TCPConn) bool {
	ip := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	allowed := slices.ContainsFunc(s.allowed, func(p netip.Prefix) bool { return p.Contains(ip) })
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !allowed:
		s.stats.denied++
	case len(s.conns) >= s.options.total:
		s.stats.full++
	case s.peers[ip] >= s.options.perIP:
		s.stats.limited++
	default:
		s.conns[c] = ip
		s.peers[ip]++
		s.stats.accepted++
		s.stats.peak = max(s.stats.peak, uint64(len(s.conns)))
		return true
	}
	return false
}

func (s *server) release(c *net.TCPConn) {
	c.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	ip := s.conns[c]
	delete(s.conns, c)
	s.peers[ip]--
	if s.peers[ip] == 0 {
		delete(s.peers, ip)
	}
}

func disconnected(err error) bool {
	// Routers may intentionally close with RST to release their NAT mappings.
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
}

func (s *server) session(c *net.TCPConn) {
	defer s.wg.Done()
	defer s.release(c)
	err := c.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable: true, Idle: 90 * time.Second, Interval: 30 * time.Second, Count: 3,
	})
	if err == nil {
		err = anchorproto.Respond(c, s.key)
	}
	if err != nil {
		if !errors.Is(err, net.ErrClosed) && (s.key != nil || !disconnected(err)) {
			s.mu.Lock()
			s.stats.handshakeErrors++
			s.mu.Unlock()
		}
		return
	}
	s.mu.Lock()
	s.stats.replies++
	s.mu.Unlock()

	// Only the initial endpoint query is allowed. TCP keepalives do not
	// deliver application bytes. EOF, a reset or any payload ends the lease.
	var b [1]byte
	n, err := c.Read(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > 0 {
		s.stats.unexpectedData++
	} else if !disconnected(err) {
		s.stats.readErrors++
	}
}

func (s *server) serve(ctx context.Context, l *net.TCPListener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	defer func() {
		l.Close()
		s.mu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	}()
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.mu.Lock()
			s.stats.acceptErrors++
			s.mu.Unlock()
			if !errors.Is(err, syscall.EMFILE) && !errors.Is(err, syscall.ENFILE) &&
				!errors.Is(err, syscall.ENOBUFS) && !errors.Is(err, syscall.ENOMEM) &&
				!errors.Is(err, syscall.ECONNABORTED) {
				return err
			}
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if !s.admit(c) {
			c.SetLinger(0)
			c.Close()
			continue
		}
		s.wg.Add(1)
		go s.session(c)
	}
}

func (s *server) report(message string) {
	s.mu.Lock()
	counts, active, peers := s.stats, len(s.conns), len(s.peers)
	s.mu.Unlock()
	var usage syscall.Rusage
	cpu, rss := int64(-1), int64(-1)
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
		cpu = (usage.Utime.Nano() + usage.Stime.Nano()) / int64(time.Millisecond)
	}
	if f, err := os.Open("/proc/self/statm"); err == nil {
		var pages, resident int64
		if _, err := fmt.Fscan(f, &pages, &resident); err == nil {
			rss = resident * int64(os.Getpagesize()) / 1024
		}
		f.Close()
	}
	slog.Info(message, "active", active, "peers", peers, "peak", counts.peak,
		"accepted", counts.accepted, "replies", counts.replies, "denied", counts.denied,
		"global_limit", counts.full, "ip_limit", counts.limited, "accept_errors", counts.acceptErrors,
		"handshake_errors", counts.handshakeErrors, "unexpected_data", counts.unexpectedData,
		"read_errors", counts.readErrors, "goroutines", runtime.NumGoroutine(), "rss_kib", rss, "cpu_ms", cpu)
}
