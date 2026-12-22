// SPDX-License-Identifier: GPL-3.0-only

// ECMPilot Anchor holds idle TCP4 sockets and reports their observed endpoints.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ecmp-optimizer/anchorproto"
)

var version = "dev"

type options struct {
	listen, allow, keyPath string
	total, perIP           int
	interval               time.Duration
	checkLocal             bool
}

func main() {
	var o options
	flag.StringVar(&o.listen, "listen", "127.0.0.1:34125", "local IPv4:port")
	flag.StringVar(&o.allow, "allow", "127.0.0.1/32", "comma-separated client IPv4 addresses or CIDRs")
	flag.StringVar(&o.keyPath, "key-file", "", "private file with a 64-digit hexadecimal key (enables mutual authentication)")
	flag.IntVar(&o.total, "max-conns", 4096, "maximum simultaneous connections")
	flag.IntVar(&o.perIP, "max-per-ip", 512, "maximum simultaneous connections per source IPv4")
	flag.DurationVar(&o.interval, "stats-interval", time.Minute, "statistics interval (0 disables periodic logging)")
	flag.BoolVar(&o.checkLocal, "check-local", false, "verify the authenticated listener on this host and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println("ECMPilot Anchor", version)
		return
	}
	if err := run(o); err != nil {
		slog.Error("anchor stopped", "error", err)
		os.Exit(1)
	}
}

func allowlist(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, field := range strings.Split(value, ",") {
		item := strings.TrimSpace(field)
		if !strings.Contains(item, "/") {
			item += "/32"
		}
		p, err := netip.ParsePrefix(item)
		if err != nil || !p.Addr().Is4() || p.Masked() != p {
			return nil, errors.New("-allow requires IPv4 addresses or canonical IPv4 networks")
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

// Check the installed listener from its own address, including the peer
// reported by the server. This does not test a firewall or upstream NAT.
func checkLocal(addr netip.AddrPort, key []byte) error {
	if key == nil {
		return errors.New("-check-local requires -key-file")
	}
	if addr.Addr().IsUnspecified() {
		addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), addr.Port())
	}
	dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: addr.Addr().AsSlice()}}
	conn, err := dialer.Dial("tcp4", addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	observed, err := anchorproto.Query(conn, key)
	if err != nil {
		return err
	}
	if observed != conn.LocalAddr().(*net.TCPAddr).AddrPort() {
		return errors.New("local endpoint mismatch")
	}
	return nil
}

func run(o options) error {
	addr, err := netip.ParseAddrPort(o.listen)
	if err != nil || !addr.Addr().Is4() || addr.Addr().IsMulticast() || addr.Port() == 0 {
		return errors.New("-listen requires a numeric IPv4 address and a nonzero port")
	}
	if o.total <= 0 || o.perIP <= 0 {
		return errors.New("connection limits must be positive")
	}
	if o.interval != 0 && o.interval < time.Second {
		return errors.New("-stats-interval must be zero or at least one second")
	}
	allowed, err := allowlist(o.allow)
	if err != nil {
		return err
	}
	key, err := anchorproto.ReadKey(o.keyPath)
	if err != nil {
		return err
	}
	defer clear(key)
	if o.checkLocal {
		return checkLocal(addr, key)
	}
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := newServer(o, allowed, key)
	slog.Info("anchor listening", "version", version, "address", addr, "networks", len(allowed),
		"authentication", key != nil, "max_conns", o.total, "max_per_ip", o.perIP)
	if o.interval > 0 {
		go func() {
			ticker := time.NewTicker(o.interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					s.report("anchor stats")
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	err = s.serve(ctx, listener)
	s.report("anchor stopped")
	return err
}
