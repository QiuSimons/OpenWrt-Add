// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"ecmp-optimizer/anchorproto"
)

func start(t *testing.T, allow string, total, perIP int, key []byte) (*server, string) {
	t.Helper()
	nets, err := allowlist(allow)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(options{total: total, perIP: perIP}, nets, key)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil || len(s.conns) != 0 || len(s.peers) != 0 {
				t.Error("server failed to release clients", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	})
	return s, l.Addr().String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func closed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var data [1]byte
	n, err := c.Read(data[:])
	if n != 0 || !disconnected(err) {
		t.Fatal("expected socket close without payload", n, err)
	}
}

// With SO_LINGER=0 Linux can deliver the rejection while Dial is still
// returning. A timeout, refused listener or any payload is still a failure.
func rejected(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, time.Second)
	if errors.Is(err, syscall.ECONNRESET) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	closed(t, c)
}

func TestAdmissionAndIdle(t *testing.T) {
	for _, bad := range []string{"", "::1", "10.0.0.1/8", "127.0.0.1,", "localhost"} {
		if _, err := allowlist(bad); err == nil {
			t.Error("accepted invalid allowlist", bad)
		}
	}
	deny, addr := start(t, "192.0.2.0/24", 1, 1, nil)
	rejected(t, addr)
	deny.mu.Lock()
	denied := deny.stats.denied
	deny.mu.Unlock()
	if denied != 1 {
		t.Fatal("client outside the allowlist was not denied")
	}
	for _, limits := range [][2]int{{2, 1}, {1, 2}} {
		s, addr := start(t, "192.0.2.0/24, 127.0.0.1", limits[0], limits[1], nil)
		// With authentication disabled, an idle client sees no banner.
		idle := dial(t, addr)
		rejected(t, addr)
		s.mu.Lock()
		counts := s.stats
		s.mu.Unlock()
		if counts.peak != 1 || counts.full != uint64(2-limits[0]) || counts.limited != uint64(2-limits[1]) {
			t.Fatal("connection limits not applied", counts)
		}
		peer, err := anchorproto.Query(idle, nil)
		if err != nil || peer != idle.LocalAddr().(*net.TCPAddr).AddrPort() {
			t.Fatal("idle client lost its connection", err)
		}
		if _, err := idle.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		closed(t, idle)
	}
}

func TestAuthenticatedIdleTimeout(t *testing.T) {
	key := make([]byte, 32)
	_, addr := start(t, "127.0.0.1", 3, 3, key)
	silent := dial(t, addr)
	client := dial(t, addr)
	if _, err := anchorproto.Query(client, key); err != nil {
		t.Fatal(err)
	}
	closed(t, silent)
	client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := io.ReadFull(client, make([]byte, 1))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("authenticated idle connection closed", err)
	}
}
