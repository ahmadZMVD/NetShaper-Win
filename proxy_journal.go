package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errInvalidJournal = errors.New("proxy recovery record unavailable")
	errDrift          = errors.New("wininet_drift")
	errForeign        = errors.New("foreign_proxy_detected")
	errOtherOwner     = errors.New("another owner is active")
)

type proxyJournal struct {
	exclusive func() (func(), error)
	mu        sync.Mutex
	path      string
	pid       uint32
	birth     uint64
	alive     func(uint32, uint64) bool
	store     WinINetStore
}

func proxyServer(addr string) string { return "http=" + addr + ";https=" + addr }
func isLocalServer(s string) bool {
	host, port, e := net.SplitHostPort(strings.Split(strings.TrimPrefix(s, "http="), ";")[0])
	n, err := strconv.ParseUint(port, 10, 16)
	return e == nil && err == nil && n > 0 && host == "127.0.0.1" && s == proxyServer(net.JoinHostPort(host, port))
}
func foreign(v ProxyVector) bool {
	return v.WinINetFlags&6 != 0 || v.ProxyEnable.Value == "1" || v.AutoConfigURL.Value != "" || v.EffectivePAC != ""
}
func appliedVector(server, bypass string) ProxyVector {
	return ProxyVector{ProxyEnable: SettingValue{true, 4, "1"}, ProxyServer: SettingValue{true, 1, server}, ProxyOverride: SettingValue{true, 1, bypass}, WinINetFlags: 3, EffectiveServer: server, EffectiveBypass: bypass, CapturedValid: true}
}
func preparedMatches(v, w ProxyVector) bool {
	return v.CapturedValid && v.WinINetFlags == 3 && v.ProxyEnable.Value == "1" && v.ProxyServer.Value == w.ProxyServer.Value && v.ProxyOverride.Value == w.ProxyOverride.Value && v.EffectiveServer == w.EffectiveServer && v.EffectiveBypass == w.EffectiveBypass && v.EffectivePAC == "" && v.AutoConfigURL.Value == ""
}
func (j *proxyJournal) load() (*SystemProxySnapshot, error) {
	raw, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var s SystemProxySnapshot
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &s) != nil || s.SchemaVersion != 1 || s.OwnerPID == 0 || s.OwnerBirth == 0 || s.Generation == 0 {
		return nil, errInvalidJournal
	}
	if !s.OwnedByApp && s.Phase == "clean" {
		return nil, nil
	}
	if !s.OwnedByApp || s.Phase != "prepared" && s.Phase != "active" || !s.Original.CapturedValid || !isLocalServer(s.Applied.EffectiveServer) || !preparedMatches(s.Applied, s.Applied) {
		return nil, errInvalidJournal
	}
	return &s, nil
}
func (j *proxyJournal) write(s SystemProxySnapshot) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(j.path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".proxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), j.path)
}
func (j *proxyJournal) clean(s *SystemProxySnapshot) error {
	s.OwnedByApp = false
	s.Phase = "clean"
	s.Applied = ProxyVector{}
	s.Original = ProxyVector{}
	if err := j.write(*s); err != nil {
		return err
	}
	return os.Remove(j.path)
}
func (j *proxyJournal) apply(addr, bypass string, consent *ProxyVector) (ProxyVector, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.exclusive != nil {
		release, e := j.exclusive()
		if e != nil {
			return ProxyVector{}, e
		}
		defer release()
	}
	if existing, err := j.load(); err != nil || existing != nil {
		return ProxyVector{}, errInvalidJournal
	}
	v, err := j.store.ReadVector()
	if err != nil || !v.CapturedValid {
		return ProxyVector{}, errDrift
	}
	if foreign(v) && (consent == nil || v != *consent) {
		return v, errForeign
	}
	server := proxyServer(addr)
	if !isLocalServer(server) {
		return ProxyVector{}, errInvalidJournal
	}
	now := time.Now().UTC()
	s := SystemProxySnapshot{1, j.pid, j.birth, uint64(now.UnixNano()), true, "prepared", now.Format(time.RFC3339Nano), v, appliedVector(server, bypass)}
	if err = j.write(s); err != nil {
		return ProxyVector{}, err
	}
	if current, e := j.store.ReadVector(); e != nil || current != v {
		_ = j.clean(&s)
		return ProxyVector{}, errDrift
	}
	setErr := j.store.ApplyProxy(server, bypass)
	notify := j.store.NotifyChanged()
	got, readErr := j.store.ReadVector()
	if err = errors.Join(setErr, notify, readErr); err == nil && preparedMatches(got, s.Applied) {
		s.Applied = got
		s.Phase = "active"
		if err = j.write(s); err == nil {
			return got, nil
		}
	}
	// Retain the prepared record if readback is unavailable. Never undo an unrelated edit.
	if readErr == nil {
		if preparedMatches(got, s.Applied) {
			_, _ = j.replay(&s, got)
		} else if got == v {
			_ = j.clean(&s)
		}
	}
	return ProxyVector{}, errDrift
}
func (j *proxyJournal) writeBack(want ProxyVector) error {
	restore := j.store.RestoreVector(want)
	notify := j.store.NotifyChanged()
	got, err := j.store.ReadVector()
	if err = errors.Join(restore, notify, err); err != nil {
		return err
	}
	if got != want {
		return errDrift
	}
	return nil
}
func (j *proxyJournal) replay(s *SystemProxySnapshot, cur ProxyVector) (bool, error) {
	matches := cur == s.Applied || s.Phase == "prepared" && preparedMatches(cur, s.Applied)
	if matches {
		if err := j.writeBack(s.Original); err != nil {
			return false, err
		}
	}
	return matches, j.clean(s)
}

// Startup leaves live owners alone. Explicit repair may also release the current process.
func (j *proxyJournal) restore(explicit bool, orphanAddr string) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.exclusive != nil {
		if !explicit {
			if _, e := os.Stat(j.path); errors.Is(e, os.ErrNotExist) {
				return false, nil
			}
		}
		release, e := j.exclusive()
		if e != nil {
			return false, e
		}
		defer release()
	}
	s, err := j.load()
	if err != nil {
		return false, err
	}
	if s == nil && orphanAddr == "" {
		return false, nil
	}
	if s != nil && j.alive(s.OwnerPID, s.OwnerBirth) && (!explicit || s.OwnerPID != j.pid || s.OwnerBirth != j.birth) {
		if explicit {
			return false, errOtherOwner
		}
		return false, nil
	}
	v, err := j.store.ReadVector()
	if err != nil || !v.CapturedValid {
		return false, errDrift
	}
	if s != nil {
		return j.replay(s, v)
	}
	if orphanAddr != "" && v.EffectiveServer == proxyServer(orphanAddr) && v.ProxyServer.Value == v.EffectiveServer && v.WinINetFlags&2 != 0 && v.EffectivePAC == "" && v.AutoConfigURL.Value == "" {
		v.ProxyEnable = SettingValue{true, 4, "0"}
		v.WinINetFlags = (v.WinINetFlags &^ 2) | 1
		return true, j.writeBack(v)
	}
	return false, nil
}
