// SPDX-License-Identifier: GPL-3.0-only

package anchorproto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"
)

// ReadKey accepts one 64-digit hexadecimal key, optionally followed by a
// newline. Only an explicitly empty path disables authentication.
func ReadKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("anchor key must be a regular file")
	}
	// Reject symlinks and never block on a FIFO substituted during a reload.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, current) || (current.Mode() != 0400 && current.Mode() != 0600) {
		return nil, errors.New("anchor key must have mode 0400 or 0600")
	}
	const n = sha256.Size * 2
	data, err := io.ReadAll(io.LimitReader(file, n+3))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if len(data) == n+1 && data[n] == '\n' || len(data) == n+2 && data[n] == '\r' && data[n+1] == '\n' {
		data = data[:n]
	}
	var key [sha256.Size]byte
	if len(data) == n {
		if _, err := hex.Decode(key[:], data); err == nil {
			return key[:], nil
		}
	}
	return nil, errors.New("anchor key must contain 64 hexadecimal digits")
}
