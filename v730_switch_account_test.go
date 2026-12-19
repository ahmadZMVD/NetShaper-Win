package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func authController730(t *testing.T, d ControllerDeps) *SessionController {
	t.Helper()
	dir := t.TempDir()
	d.UIConfigPath = filepath.Join(dir, "ui.json")
	d.CachePath = filepath.Join(dir, "cache.json")
	d.ReadLocalHostsFn = func() string { return "" }
	cfg := DefaultConfig()
	cfg.CodespaceCachePath = d.CachePath
	if e := os.WriteFile(d.CachePath, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	c := NewSessionController(cfg, d)
	t.Cleanup(func() { c.ShutdownAndWait(time.Second) })
	return c
}
func TestV730_SwitchAccount_ActiveScope(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		var calls, copies, opens int
		c := authController730(t, ControllerDeps{
			RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) {
				calls++
				if calls == 1 && strings.Join(args, " ") != "auth login --hostname github.com --git-protocol https --scopes codespace --web --skip-ssh-key" {
					t.Fatal("incorrect login flags")
				}
				if calls == 2 && strings.Join(args, " ") != "auth refresh -h github.com -s codespace" {
					t.Fatal("bad refresh")
				}
				w := authPromptWriter{show: ctx.Value(authPromptKey{}).(func(string))}
				w.Write([]byte("! First copy your one-time code: ABCD-"))
				w.Write([]byte("1234\nABCD-1234\n"))
				return 0, nil
			},
			RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
				if strings.Join(args, " ") != "auth status" {
					t.Fatal("unnecessary call")
				}
				scope := "'codespace', 'repo'"
				if refresh && calls == 1 {
					scope = "'repo', 'codespace:secrets'"
				}
				return "", "Logged in to github.com account old\n- Active account: false\n- Token scopes: 'codespace'\nLogged in to github.com account example\n- Active account: true\n- Token scopes: " + scope, 0, nil
			},
			CopyDeviceCode: func(code string) error {
				safe, _ := telemetryPrivacy.ScrubString(code)
				if code != "ABCD-1234" || strings.Contains(safe, code) {
					t.Fatal("unsafe prompt")
				}
				copies++
				return nil
			},
			OpenDevicePage: func() error { opens++; return nil },
		})
		c.executeReAuthSequence()
		c.publishSnapshotNow()
		want := 1
		if refresh {
			want++
		}
		snap := c.Snapshot()
		if calls != want || copies != want || opens != want || snap.Auth.Username != "example" || snap.ReauthPhase != "done" || c.authCode.Load() != nil {
			t.Fatalf("calls %d copies %d opens %d phase %s", calls, copies, opens, snap.ReauthPhase)
		}
		if _, e := os.Stat(c.deps.CachePath); !os.IsNotExist(e) {
			t.Fatal("stale cache")
		}
	}
}
func TestV730_SwitchAccount_Cancel(t *testing.T) {
	var launched atomic.Bool
	c := authController730(t, ControllerDeps{RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) {
		ctx.Value(authPromptKey{}).(func(string))("ABCD-1234")
		launched.Store(true)
		<-ctx.Done()
		return -1, ctx.Err()
	}})
	c.Start()
	if e := c.RequestReAuth(); e != nil {
		t.Fatal(e)
	}
	waitUntil(t, time.Second, "device prompt", launched.Load)
	start := time.Now()
	c.CancelSwitchAccount()
	waitUntil(t, 180*time.Millisecond, "cancel", func() bool { return c.Snapshot().ReauthPhase == "canceled" && c.Snapshot().State == CtrlStopped })
	if time.Since(start) >= 200*time.Millisecond || c.authCode.Load() != nil {
		t.Fatal("cancellation")
	}
	t.Logf("controller stopped in %s", time.Since(start))
}
func TestV730_SwitchAccount_AuthFailure(t *testing.T) {
	c := authController730(t, ControllerDeps{RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) { return 1, errors.New("untrusted-error") }})
	c.executeReAuthSequence()
	c.publishSnapshotNow()
	if c.Snapshot().ReauthPhase != "error" || strings.Contains(c.Snapshot().Auth.Error, "untrusted-error") {
		t.Fatal("unsafe error")
	}
}
