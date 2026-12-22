// SPDX-License-Identifier: GPL-3.0-only

package anchorproto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadKey(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadKey(""); err != nil || got != nil {
		t.Fatal("authentication disabled only by empty path")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	line := hex.EncodeToString(key)
	for _, tc := range []struct {
		text  string
		mode  os.FileMode
		valid bool
	}{
		{line, 0400, true}, {line + "\n", 0600, true}, {line + "\r\n", 0600, true},
		{line, 0640, false}, {line, 0604, false}, {"", 0600, false},
		{line + "\n\n", 0600, false}, {line[:63] + "z", 0600, false},
	} {
		if err := os.WriteFile(path, []byte(tc.text), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		got, err := ReadKey(path)
		if (err == nil) != tc.valid || (tc.valid && !bytes.Equal(key, got)) {
			t.Fatalf("unexpected acceptance for mode %o, length %d", tc.mode, len(tc.text))
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path + ".link", dir, path + ".missing"} {
		if _, err := ReadKey(name); err == nil {
			t.Fatal("accepted unsafe or missing key")
		}
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return c, s
}

type capture struct {
	net.Conn
	sent        bytes.Buffer
	deadline    time.Time
	changeReply bool
}

func (c *capture) Write(p []byte) (int, error) {
	if c.changeReply && len(p) == endpointSize+32 {
		p = bytes.Clone(p)
		p[0] ^= 1
	}
	c.sent.Write(p)
	return c.Conn.Write(p)
}

func (c *capture) SetDeadline(d time.Time) error {
	c.deadline = d
	return c.Conn.SetDeadline(d)
}

func TestQueryAndIdle(t *testing.T) {
	for _, key := range [][]byte{nil, make([]byte, 32)} {
		c, s := tcpPair(t)
		client := &capture{Conn: c}
		server := &capture{Conn: s}
		done := make(chan error, 1)
		go func() { done <- Respond(server, key) }()
		peer, err := Query(client, key)
		if err != nil || peer != c.LocalAddr().(*net.TCPAddr).AddrPort() {
			t.Fatal("observed endpoint mismatch", err)
		}
		if err := <-done; err != nil || !client.deadline.IsZero() || !server.deadline.IsZero() {
			t.Fatal("idle connection retained handshake deadline", err)
		}
		if key != nil && (bytes.Contains(client.sent.Bytes(), key) || bytes.Contains(server.sent.Bytes(), key)) {
			t.Fatal("key appeared on the wire")
		}
	}
}

func TestAuthenticatedFrames(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	c, s := tcpPair(t)
	client := &capture{Conn: c}
	done := make(chan error, 1)
	go func() { done <- Respond(s, key) }()
	if _, err := Query(client, key); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// A previously valid request and proof cannot complete a new handshake.
	c, s = tcpPair(t)
	go func() { done <- Respond(s, key) }()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(client.sent.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errInvalid) {
		t.Fatal("accepted stale proof", err)
	}

	c, s = tcpPair(t)
	go func() { done <- Respond(&capture{Conn: s, changeReply: true}, key) }()
	if _, err := Query(c, key); !errors.Is(err, errInvalid) {
		t.Fatal("accepted a changed endpoint", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRejectWrongAuthentication(t *testing.T) {
	key := make([]byte, 32)
	for _, tc := range []struct{ client, server []byte }{
		{key, nil}, {nil, key}, {bytes.Repeat([]byte{1}, 32), key}, {[]byte{}, nil},
	} {
		c, s := tcpPair(t)
		done := make(chan error, 1)
		go func() {
			err := Respond(s, tc.server)
			s.Close()
			done <- err
		}()
		_, err := Query(c, tc.client)
		c.Close()
		if err == nil || <-done == nil {
			t.Fatal("accepted invalid or mismatched key")
		}
	}
}

func TestQueryTimeout(t *testing.T) {
	c, s := tcpPair(t)
	// A silent non-Anchor TCP server cannot hold a probe indefinitely.
	done := make(chan error, 1)
	go func() { _, err := Query(c, nil); done <- err }()
	if _, err := io.CopyN(io.Discard, s, int64(headerSize+nonceSize)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("expected an I/O timeout", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("query failed to time out")
	}
}
