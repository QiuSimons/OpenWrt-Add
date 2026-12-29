// SPDX-License-Identifier: GPL-3.0-only

// Package anchorproto reports the peer's IPv4 endpoint on a TCP connection
// without closing it. It neither relays traffic nor initiates connections.
package anchorproto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	magic        = "EPA1"
	headerSize   = len(magic) + 1 // version and authentication mode
	nonceSize    = 16
	endpointSize = 6
	timeout      = 2 * time.Second
)

var errInvalid = errors.New("invalid anchor handshake")

// All fields are fixed width. Role labels separate the two proofs and the
// endpoint receipt. The request includes the mode and the client's nonce.
func mac(key []byte, role string, request, challenge, endpoint []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(role))
	h.Write(request)
	h.Write(challenge)
	h.Write(endpoint)
	return h.Sum(nil)
}

func header(key []byte) ([headerSize]byte, error) {
	var h [headerSize]byte
	copy(h[:], magic)
	if key != nil {
		if len(key) != sha256.Size {
			return h, errInvalid
		}
		h[len(magic)] = 1
	}
	return h, nil
}

func clearDeadline(c net.Conn, err *error) {
	if reset := c.SetDeadline(time.Time{}); *err == nil {
		*err = reset
	}
}

// Query must be the first application exchange on c. A nil key requests
// unauthenticated mode. The entire exchange has a two-second deadline,
// cleared before returning. The caller owns c and should close it on error.
func Query(c net.Conn, key []byte) (peer netip.AddrPort, err error) {
	h, err := header(key)
	if err != nil {
		return peer, err
	}
	if err = c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return peer, err
	}
	defer clearDeadline(c, &err)
	var req [headerSize + nonceSize]byte
	copy(req[:], h[:])
	nonce := req[headerSize:]
	if _, err = rand.Read(nonce); err != nil {
		return peer, err
	}
	if _, err = c.Write(req[:]); err != nil {
		return peer, err
	}

	var challenge [nonceSize + sha256.Size]byte
	server := challenge[:nonceSize]
	if key != nil {
		if _, err = io.ReadFull(c, challenge[:]); err != nil {
			return peer, err
		}
		if !hmac.Equal(challenge[nonceSize:], mac(key, "server", req[:], server, nil)) {
			return peer, errInvalid
		}
		if _, err = c.Write(mac(key, "client", req[:], server, nil)); err != nil {
			return peer, err
		}
	}
	var reply [endpointSize + sha256.Size]byte
	size := endpointSize + nonceSize
	if key != nil {
		size = len(reply)
	}
	if _, err = io.ReadFull(c, reply[:size]); err != nil {
		return peer, err
	}
	expected := nonce
	if key != nil {
		expected = mac(key, "result", req[:], server, reply[:endpointSize])
	}
	if !hmac.Equal(reply[endpointSize:size], expected) {
		return peer, errInvalid
	}
	ip := netip.AddrFrom4([4]byte(reply[:4]))
	port := binary.BigEndian.Uint16(reply[4:6])
	if ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || port == 0 {
		return peer, errInvalid
	}
	return netip.AddrPortFrom(ip, port), nil
}

// Respond handles one query on an accepted connection. With no key, wait
// silently for the first byte so a plain idle TCP client is also supported.
// With a key the deadline starts immediately, even for a silent client.
func Respond(c net.Conn, key []byte) (err error) {
	h, err := header(key)
	if err != nil {
		return err
	}
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil || addr.Port <= 0 || addr.Port > 65535 || addr.IP.To4() == nil {
		return errInvalid
	}
	var req [headerSize + nonceSize]byte
	remaining := req[:]
	if key == nil {
		if _, err = io.ReadFull(c, req[:1]); err != nil {
			return err
		}
		remaining = req[1:]
	}
	if err = c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer clearDeadline(c, &err)
	if _, err = io.ReadFull(c, remaining); err != nil {
		return err
	}
	if [headerSize]byte(req[:headerSize]) != h {
		return errInvalid
	}
	var challenge [nonceSize + sha256.Size]byte
	server := challenge[:nonceSize]
	if key != nil {
		if _, err = rand.Read(server); err != nil {
			return err
		}
		copy(challenge[nonceSize:], mac(key, "server", req[:], server, nil))
		if _, err = c.Write(challenge[:]); err != nil {
			return err
		}
		var proof [sha256.Size]byte
		if _, err = io.ReadFull(c, proof[:]); err != nil {
			return err
		}
		if !hmac.Equal(proof[:], mac(key, "client", req[:], server, nil)) {
			return errInvalid
		}
	}
	var reply [endpointSize + sha256.Size]byte
	copy(reply[:4], addr.IP.To4())
	binary.BigEndian.PutUint16(reply[4:6], uint16(addr.Port))
	tag := req[headerSize:]
	if key != nil {
		tag = mac(key, "result", req[:], server, reply[:endpointSize])
	}
	copy(reply[endpointSize:], tag)
	_, err = c.Write(reply[:endpointSize+len(tag)])
	return err
}
