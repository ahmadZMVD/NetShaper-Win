package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

func (c *SessionController) authPhase(phase string, copied bool) {
	c.cfgMu.Lock()
	c.reauthPhase = phase
	c.codeCopied = copied
	c.cfgMu.Unlock()
	c.dirtyMask.Or(DirtyAuth)
	c.signalSnapshot()
}

// Cancel does not wait for the serialized lifecycle worker running gh.
func (c *SessionController) CancelSwitchAccount() {
	c.authMu.Lock()
	if c.reauthRequested.Load() {
		c.authCanceled = true
	}
	if c.authCancel != nil {
		c.authCancel()
	}
	c.authMu.Unlock()
	c.authCode.Store(nil)
}
func (c *SessionController) accountError(ctx context.Context, err error) {
	phase, msg := "error", "Sign-in failed. Check your connection and update GitHub CLI, then retry."
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		phase, msg = "canceled", "Sign-in canceled."
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		msg = "Sign-in timed out. Please retry."
	case errors.Is(err, exec.ErrNotFound):
		msg = "Install GitHub CLI and retry."
	}
	c.cfgMu.Lock()
	c.authInfo.Error = msg
	c.authInfo.StatusText = msg
	c.authInfo.CheckedAt = c.deps.NowFn()
	c.cfgMu.Unlock()
	c.authPhase(phase, false)
	c.appendTerminalLog(LogWarn, "[Auth] "+msg)
}

func (c *SessionController) runAccountLogin(ctx context.Context, cachePath string) (AuthInfo, bool) {
	run := func(args ...string) bool {
		if ctx.Err() != nil {
			c.accountError(ctx, ctx.Err())
			return false
		}
		c.authPhase("awaiting_code", false)
		shown := false
		show := func(code string) {
			if code == "" {
				c.authCode.Store(nil)
				return
			}
			if shown || ctx.Err() != nil {
				return
			}
			shown = true
			telemetryPrivacy.RegisterEphemeralSecret(code)
			c.authCode.Store(&code)
			copied := c.deps.CopyDeviceCode != nil && c.deps.CopyDeviceCode(code) == nil
			if ctx.Err() != nil {
				return
			}
			c.authPhase("awaiting_browser", copied)
			if ctx.Err() == nil && c.deps.OpenDevicePage != nil {
				_ = c.deps.OpenDevicePage()
			}
		}
		exit, err := c.deps.RunInteractiveGH(context.WithValue(ctx, authPromptKey{}, show), args...)
		c.authCode.Store(nil)
		if exit != 0 || err != nil || ctx.Err() != nil {
			c.accountError(ctx, err)
			return false
		}
		c.authPhase("verifying", false)
		return true
	}
	silent := func(args ...string) (string, string, bool) {
		check, cancel := context.WithTimeout(ctx, c.deps.QuotaTimeout)
		defer cancel()
		out, stderr, code, err := c.deps.RunSilentGH(check, args...)
		return out, stderr, err == nil && code == 0
	}
	status := func() (AuthInfo, bool) {
		out, stderr, ok := silent("auth", "status")
		return ParseGHAuthStatus(out + "\n" + stderr), ok
	}
	if !run(loginArgs...) {
		return AuthInfo{}, false
	}
	if cachePath != "" {
		_ = os.Remove(cachePath)
	}
	info, ok := status()
	if ok && info.LoggedIn && info.Scopes != "" && !hasCodespaceScope(info.Scopes) {
		if !run("auth", "refresh", "-h", "github.com", "-s", "codespace") {
			return AuthInfo{}, false
		}
		info, ok = status()
		if !ok || !hasCodespaceScope(info.Scopes) {
			c.accountError(ctx, nil)
			return AuthInfo{}, false
		}
	}
	if info.Username == "" && ctx.Err() == nil {
		out, _, ok := silent("api", "/user", "--jq", ".login")
		if ok {
			info.Username = strings.Trim(strings.TrimSpace(out), "\"'")
		}
		if info.Username == "" {
			info.Username = c.deps.ReadLocalHostsFn()
		}
	}
	if ctx.Err() != nil || !validLogin.MatchString(info.Username) {
		c.accountError(ctx, nil)
		return AuthInfo{}, false
	}
	telemetryPrivacy.RegisterSecretLiteral(info.Username)
	info.LoggedIn = true
	info.CheckedAt = c.deps.NowFn()
	info.StatusText = "Authenticated"
	return info, true
}
func hasCodespaceScope(s string) bool {
	for _, scope := range strings.Split(s, ",") {
		if strings.TrimSpace(scope) == "codespace" {
			return true
		}
	}
	return false
}

func (c *SessionController) beginSignIn() (context.Context, func()) {
	ctx, cancel := context.WithTimeout(c.controlContext(c.stopCtx), 5*time.Minute)
	c.authMu.Lock()
	c.authCancel = cancel
	if c.authCanceled {
		cancel()
	}
	c.authMu.Unlock()
	c.authPhase("starting", false)
	return ctx, func() {
		cancel()
		c.authCode.Store(nil)
		c.authMu.Lock()
		c.authCancel = nil
		c.authCanceled = false
		c.reauthRequested.Store(false)
		c.authMu.Unlock()
		c.setCtrlState(CtrlStopped)
		c.signalSnapshot()
	}
}
