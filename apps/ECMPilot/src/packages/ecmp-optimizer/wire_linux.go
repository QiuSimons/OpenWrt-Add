// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const probeMark = 0x45434d50

type link struct {
	index int
	ip    string
}

func currentLink(device string) (link, error) {
	nic, e := net.InterfaceByName(device)
	if e != nil {
		return link{}, e
	}
	addrs, e := nic.Addrs()
	if e != nil {
		return link{}, e
	}
	for _, a := range addrs {
		ip, _, e := net.ParseCIDR(a.String())
		if e == nil && ip.To4() != nil {
			return link{nic.Index, ip.String()}, nil
		}
	}
	return link{}, fmt.Errorf("no IPv4 on %s", device)
}

type segment struct {
	owner *daemon
	port  int
	at    time.Time
	seq   uint32
	data  uint16 // SYN payload length
	ack   bool
	reset bool
}
type peer struct {
	ip   uint32
	port uint16
}
type observer struct {
	link  link
	stop  chan struct{}
	peers map[peer]*daemon
}

func ipv4(s string) uint32 { return binary.BigEndian.Uint32(net.ParseIP(s).To4()) }

// The filter only copies the headers. A first fragment cannot tell us the
// full SYN data length, so keep the ordinary ACK check in that case.
func synDataLen(ipHeader, tcp []byte) uint16 {
	h := int(tcp[12]>>4) * 4
	if h < 20 || ipHeader[6]&0x20 != 0 {
		return 0
	}
	return uint16(max(0, int(binary.BigEndian.Uint16(ipHeader[2:]))-len(ipHeader)-h))
}

// One socket per device. The kernel matches both endpoint addresses and the
// service port. Copy only IPv4 + the first 14 TCP bytes for SYN or RST.
func headerFilter(local uint32, peers map[peer]*daemon) []syscall.SockFilter {
	var f []syscall.SockFilter
	add := func(op uint16, k uint32, yes, no uint8) {
		f = append(f, syscall.SockFilter{Code: op, K: k, Jt: yes, Jf: no})
	}
	require := func(op uint16, k uint32) { add(op, k, 1, 0); add(6, 0, 0, 0) }
	add(0x30, 0, 0, 0)
	add(0x54, 0xf0, 0, 0)
	require(0x15, 0x40)
	add(0x30, 9, 0, 0)
	require(0x15, 6)
	add(0x28, 6, 0, 0)
	add(0x45, 0x1fff, 0, 1)
	add(6, 0, 0, 0)
	add(0xb1, 0, 0, 0)
	add(0x50, 13, 0, 0)
	require(0x45, 2|4)
	add(0x20, 12, 0, 0)
	add(0x15, local, 0, 1)
	outJump := len(f)
	add(5, 0, 0, 0)
	add(0x20, 16, 0, 0)
	require(0x15, local)
	match := func(addr, port uint32) {
		for p := range peers {
			add(0x20, addr, 0, 0)
			add(0x15, p.ip, 0, 5)
			add(0x48, port, 0, 0)
			add(0x15, uint32(p.port), 0, 3)
			add(0x87, 0, 0, 0)
			add(0x04, 14, 0, 0)
			add(0x16, 0, 0, 0)
		}
		add(6, 0, 0, 0)
	}
	match(12, 0)
	f[outJump].K = uint32(len(f) - outJump - 1)
	match(16, 2)
	return f
}

func (o *observer) start(packets chan<- segment, failed chan<- *observer) error {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	fail := func(e error) error { syscall.Close(fd); return e }
	local := ipv4(o.link.ip)
	if err = syscall.AttachLsf(fd, headerFilter(local, o.peers)); err != nil {
		return fail(err)
	}
	if err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1); err != nil {
		return fail(err)
	}
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1}); err != nil {
		return fail(err)
	}
	if err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: 0x0300, Ifindex: o.link.index}); err != nil {
		return fail(err)
	}
	go func() {
		defer syscall.Close(fd)
		fail := func() {
			select {
			case failed <- o:
			case <-o.stop:
			}
		}
		var buf [80]byte
		var control [128]byte
		for {
			n, oob, _, _, e := syscall.Recvmsg(fd, buf[:], control[:], 0)
			select {
			case <-o.stop:
				return
			default:
			}
			if e == syscall.EINTR || e == syscall.EAGAIN {
				continue
			}
			if e != nil {
				fail()
				return
			}
			h := int(buf[0]&15) * 4
			if h < 20 || n < h+14 {
				continue
			}
			tcp := buf[h:n]
			msg, err := syscall.ParseSocketControlMessage(control[:oob])
			if err != nil || len(msg) == 0 || len(msg[0].Data) < 16 {
				fail()
				return
			}
			stamp := *(*syscall.Timespec)(unsafe.Pointer(&msg[0].Data[0]))
			pkt := segment{at: time.Unix(stamp.Sec, stamp.Nsec)}
			src := binary.BigEndian.Uint32(buf[12:])
			if src != local {
				flags := tcp[13] & (2 | 4 | 16)
				if flags != 2|16 && flags != 4|16 {
					continue
				}
				pkt.reset = flags == 4|16
				pkt.owner = o.peers[peer{src, binary.BigEndian.Uint16(tcp)}]
				pkt.ack = true
				pkt.port = int(binary.BigEndian.Uint16(tcp[2:]))
				pkt.seq = binary.BigEndian.Uint32(tcp[8:]) - 1
			} else {
				if tcp[13]&(2|4|16) != 2 {
					continue
				}
				pkt.owner = o.peers[peer{binary.BigEndian.Uint32(buf[16:]), binary.BigEndian.Uint16(tcp[2:])}]
				pkt.port = int(binary.BigEndian.Uint16(tcp))
				pkt.seq = binary.BigEndian.Uint32(tcp[4:])
				pkt.data = synDataLen(buf[:h], tcp)
			}
			if pkt.owner == nil {
				continue
			}
			select {
			case packets <- pkt:
			default:
				fail()
				return
			}
		}
	}()
	return nil
}

// Probe and anchor sockets leave through the device with the probe mark.
func probeSocket(device string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var opt error
		err := raw.Control(func(fd uintptr) {
			opt = syscall.BindToDevice(int(fd), device)
			// Linux requires both probe sockets to opt in for a local port to be
			// shared by different remote tuples. Same-peer exclusion is enforced
			// by reservations, Conntrack and cooldown before this function runs.
			if opt == nil {
				opt = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
			if opt == nil {
				opt = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, probeMark)
			}
		})
		if err != nil {
			return err
		}
		return opt
	}
}

func dial(w link, c endpoint, port int) error {
	d := net.Dialer{Timeout: 2500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(w.ip), Port: port}, Control: probeSocket(c.device)}
	conn, err := d.Dial("tcp4", net.JoinHostPort(c.address, strconv.Itoa(c.port)))
	if err == nil {
		conn.Close()
	}
	return err
}

type mapping struct {
	busy, closing map[int]bool
	active        int
	connections   []liveConnection
	probeOpen     bool
}
type reply struct{ server, local string }
type transferred struct{ tx, rx int64 }

// Use both directions of the probe's own Conntrack tuple, not interface
// traffic. A missing kernel counter remains explicitly unaccounted.
func (d *daemon) accountProbe(p int, b transferred) {
	old, ok := d.metered[p]
	if !ok {
		d.accounted++
	}
	d.probeTX += max(0, b.tx-old.tx)
	d.probeRX += max(0, b.rx-old.rx)
	d.metered[p] = b
}

// Read one filtered Netlink dump per destination port, including every
// ingress zone. The reply tuple identifies the public NAT address and port.
func occupied(ds []*daemon, now int64) (map[*daemon]mapping, error) {
	state := map[*daemon]mapping{}
	groups := map[int]map[reply]*daemon{}
	for _, d := range ds {
		port := d.cfg.port
		if groups[port] == nil {
			groups[port] = map[reply]*daemon{}
		}
		key := reply{d.cfg.address, d.link.ip}
		if groups[port][key] != nil {
			return nil, fmt.Errorf("ambiguous public tuple")
		}
		groups[port][key] = d
		state[d] = mapping{busy: map[int]bool{}, closing: map[int]bool{}}
	}
	for port, byReply := range groups {
		data, err := command("", "conntrack", "-L", "-f", "ipv4", "-p", "tcp", "--dport", strconv.Itoa(port), "-o", "id")
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
			if line == "" {
				continue
			}
			var server, local, external, origin, sport string
			var id uint64
			var traffic transferred
			directions := 0
			for _, field := range strings.Fields(line) {
				if v, ok := strings.CutPrefix(field, "id="); ok {
					id, _ = strconv.ParseUint(v, 10, 32)
				}
				if v, ok := strings.CutPrefix(field, "src="); ok && origin == "" {
					origin = v
				}
				if v, ok := strings.CutPrefix(field, "sport="); ok && sport == "" {
					sport = v
				}
				if v, ok := strings.CutPrefix(field, "bytes="); ok {
					if directions == 0 {
						traffic.tx = number(v)
					} else {
						traffic.rx = number(v)
					}
					directions++
				}
				if v, ok := strings.CutPrefix(field, "dst="); ok {
					if server == "" {
						server = v
					} else {
						local = v
					}
				}
				if v, ok := strings.CutPrefix(field, "dport="); ok {
					external = v
				}
			}
			if local == "" || server == "" {
				return nil, fmt.Errorf("invalid reply tuple")
			}
			d := byReply[reply{server, local}]
			if d == nil {
				continue
			}
			p, err := strconv.Atoi(external)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid conntrack port")
			}
			m := state[d]
			if d.probes[p] != 0 && directions == 2 && origin == local && sport == external {
				d.accountProbe(p, traffic)
				if !strings.Contains(line, " TIME_WAIT ") && !strings.Contains(line, " CLOSE ") {
					m.probeOpen = true
				}
			}
			m.busy[p] = true
			if strings.Contains(line, " ESTABLISHED ") {
				if d.probes[p] == 0 {
					m.active++
					if len(m.connections) < 512 {
						m.connections = append(m.connections, liveConnection{Source: origin + ":" + sport, Port: p, id: uint32(id)})
					}
				}
			} else if !strings.Contains(line, " SYN_SENT ") && !strings.Contains(line, " SYN_RECV ") {
				m.closing[p] = true
				if !d.closing[p] {
					d.mark(p, now+cooldown)
				}
			}
			state[d] = m
		}
	}
	return state, nil
}
