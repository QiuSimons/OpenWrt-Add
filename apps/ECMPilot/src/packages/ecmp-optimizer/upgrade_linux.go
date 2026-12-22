// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	requestName     = "upgrade.request"
	snapshotName    = "upgrade.json"
	upgradeFormat   = 1
	handoffLifetime = 45
	maxUpgradeSize  = 2 << 20
)

type upgradeStamp struct {
	Boot         string
	Wall, Uptime int64
}

func stampUpgrade() upgradeStamp {
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) != nil {
		return upgradeStamp{}
	}
	return upgradeStamp{read("/proc/sys/kernel/random/boot_id"), time.Now().Unix(), int64(info.Uptime)}
}

func (s upgradeStamp) fresh(now upgradeStamp, limit int64) bool {
	elapsed := now.Uptime - s.Uptime
	wall := now.Wall - s.Wall
	return s.Boot != "" && s.Boot == now.Boot && s.Uptime > 0 && s.Wall > 0 &&
		elapsed >= 0 && elapsed < limit && wall >= 0 && wall < limit && wall-elapsed >= -1 && wall-elapsed <= 1
}

type upgradeRequest struct {
	At     upgradeStamp
	Binary string
}

type upgradeState struct {
	Format             int
	Binary             string
	At                 upgradeStamp
	Throttle, Warnings int
	Targets            map[string]savedTarget
}

func executableDigest() (string, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func privateState(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && info.Mode().Perm() == 0700 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// All files live in the root-only runtime directory. A rename publishes either
// the complete file or nothing. No data from a previous boot goes to flash.
func writeUpgrade(name string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".upgrade-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

func readUpgrade(name string, limit int64) []byte {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > limit {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil
	}
	return b
}

type sealedUpgrade struct {
	Data json.RawMessage
	MAC  []byte
}

func upgradeMAC(key []byte, kind string, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind))
	mac.Write(data)
	return mac.Sum(nil)
}

func storeUpgrade(dir, kind string, key []byte, value any) error {
	if len(key) != 32 || !privateState(dir) {
		return errors.New("unsafe upgrade state")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sealedUpgrade{data, upgradeMAC(key, kind, data)})
	if err != nil {
		return err
	}
	if len(raw) > maxUpgradeSize {
		return errors.New("oversized upgrade state")
	}
	return writeUpgrade(filepath.Join(dir, kind), raw)
}

func consumeUpgrade(dir, kind string, key []byte, value any) bool {
	path := filepath.Join(dir, kind)
	raw := readUpgrade(path, maxUpgradeSize)
	if os.Remove(path) != nil || len(key) != 32 || !privateState(dir) {
		return false
	}
	var v sealedUpgrade
	return json.Unmarshal(raw, &v) == nil && hmac.Equal(v.MAC, upgradeMAC(key, kind, v.Data)) && json.Unmarshal(v.Data, value) == nil
}

// This command is local to the administrator. Neither a plain service stop
// nor a restart from procd arms a transfer. Bind to the verified new binary.
func prepareUpgrade(binary string) error {
	b, err := hex.DecodeString(binary)
	if err != nil || len(b) != sha256.Size || binary != hex.EncodeToString(b) {
		return errors.New("expected next executable SHA256")
	}
	current, err := executableDigest()
	if err != nil || binary == current {
		return errors.New("expected a different executable")
	}
	if !privateState(stateDir) {
		return errors.New("no private runtime directory")
	}
	f, err := os.Open(stateDir + "/lock")
	if err != nil {
		return err
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != syscall.EWOULDBLOCK {
		return errors.New("optimizer not running")
	}
	key := readUpgrade(stateDir+"/started", 32)
	return storeUpgrade(stateDir, requestName, key, upgradeRequest{stampUpgrade(), binary})
}

// Rotate before reading the snapshot. Even a damaged transfer or a failed
// startup consumes this generation. The previous empty marker means cold.
func nextUpgrade(dir string) ([]byte, *upgradeState, error) {
	marker := filepath.Join(dir, "started")
	old := readUpgrade(marker, 32)
	var key []byte
	if privateState(dir) {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, nil, err
		}
	}
	if err := writeUpgrade(marker, key); err != nil {
		return nil, nil, err
	}
	os.Remove(filepath.Join(dir, requestName))
	var state upgradeState
	if !consumeUpgrade(dir, snapshotName, old, &state) {
		return key, nil, nil
	}
	digest, err := executableDigest()
	if err != nil || !state.accepts(stampUpgrade(), digest) {
		return key, nil, nil
	}
	return key, &state, nil
}

func (s upgradeState) accepts(now upgradeStamp, binary string) bool {
	return s.Format == upgradeFormat && s.Binary == binary && s.At.fresh(now, handoffLifetime) &&
		(s.Throttle == 0 || s.Throttle == 2 || s.Throttle == 4) && s.Warnings >= 0 && s.Warnings < 3 && len(s.Targets) > 0
}

func persistUpgrade(key []byte, state *upgradeState) {
	if state == nil {
		return
	}
	if err := storeUpgrade(stateDir, snapshotName, key, state); err != nil {
		log.Printf("cold start: %v", err)
	}
}
