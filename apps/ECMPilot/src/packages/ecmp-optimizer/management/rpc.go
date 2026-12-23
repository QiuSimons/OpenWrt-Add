// SPDX-License-Identifier: GPL-3.0-only

package management

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Preview proofs expire and bind both the current settings and the exact
// normalized draft, including the selected IPv4 for first setup.
func proof(s *snapshot, c config, setupIP, at string) (string, error) {
	const path = runDir + "/preview.key"
	if err := os.MkdirAll(runDir, 0700); err != nil {
		return "", err
	}
	key, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return "", err
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return "", e
		}
		_, err = f.Write(key)
		if e = f.Close(); err == nil {
			err = e
		}
	}
	if err != nil {
		return "", err
	}
	if len(key) != 32 {
		return "", os.ErrInvalid
	}
	mac := hmac.New(sha256.New, key)
	if err = json.NewEncoder(mac).Encode([]any{at, s.Revision, s.Config, c, setupIP}); err != nil {
		return "", err
	}
	return at + "-" + hex.EncodeToString(mac.Sum(nil)), nil
}

func confirmed(s *snapshot, c config, setupIP, token string) bool {
	stamp, _, ok := strings.Cut(token, "-")
	at, err := strconv.ParseInt(stamp, 10, 64)
	now := time.Now().Unix()
	if !ok || err != nil || at > now || at < now-600 {
		return false
	}
	expected, err := proof(s, c, setupIP, stamp)
	return err == nil && hmac.Equal([]byte(expected), []byte(token))
}

func Call(method string, data json.RawMessage) any {
	var req struct {
		SetupIP  string  `json:"setup_ipv4"`
		Revision string  `json:"revision"`
		Config   *config `json:"config"`
		Token    string  `json:"token"`
		Confirm  bool    `json:"confirm"`
		ID       string  `json:"id"`
		Domain   string  `json:"domain"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !json.Valid(data) || decoder.Decode(&req) != nil {
		return failure("invalid", "提交的数据有误，请刷新页面后重试")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	switch method {
	case "versions":
		return versions()
	case "resolve":
		name := domainName(req.Domain)
		if name == "" {
			return invalid("domain", "域名格式不正确，请重新填写")
		}
		state, err := load()
		if err != nil {
			return failure("config", "无法读取当前配置，请刷新后重试")
		}
		addresses, issue := lookup(ctx, state.Sites.Resolver, name)
		if len(addresses) == 0 {
			return failure("dns", "未解析到可用的公网 IPv4 地址，请检查域名或稍后重试")
		}
		return map[string]any{"addresses": addresses, "issue": issue}
	case "restore", "preview", "apply":
	default:
		return failure("invalid", "当前操作不可用，请刷新后重试")
	}
	s, err := load()
	if err != nil {
		return failure("config", "无法读取当前配置，请刷新后重试")
	}
	if p := check(s, req.Revision); p != nil {
		return p
	}
	if method == "restore" {
		v, ok := readVersion(req.ID)
		if !ok {
			return failure("not_found", "未找到该历史配置，可能已被清理，请刷新列表")
		}
		return map[string]any{"config": v.Config}
	}
	if req.Config == nil {
		return invalid("config", "配置内容不完整，请刷新后重试")
	}
	c := *req.Config
	// WAN state can change between UI polls without changing the UCI revision.
	// Ordinary edits must still allow disabling a target on an offline WAN.
	if req.SetupIP != "" {
		if len(c.Targets) != 1 || !slices.ContainsFunc(s.WANs, func(w wan) bool {
			t := c.Targets[0]
			return w.Up && w.WAN == t.WAN && w.Device == t.Device && w.Address == req.SetupIP
		}) {
			return failure("wan_changed", "出口线路已变更，请重新检查")
		}
	}
	if p := validate(ctx, s, &c, method == "preview"); p != nil {
		return p
	}
	if method == "preview" {
		token, err := proof(s, c, req.SetupIP, strconv.FormatInt(time.Now().Unix(), 10))
		if err != nil {
			return failure("storage", "无法生成变更预览，请稍后重试")
		}
		return map[string]any{"config": c, "changes": diff(s.Config, c), "token": token}
	}
	if !req.Confirm || !confirmed(s, c, req.SetupIP, req.Token) {
		return failure("confirmation", "请重新预览并确认变更")
	}
	if p := commit(s, c); p != nil {
		return p
	}
	return map[string]any{"ok": true}
}
