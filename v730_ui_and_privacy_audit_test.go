package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV730_UI_Contract(t *testing.T) {
	read := func(name string) string {
		raw, e := uiAssetsFS.ReadFile("ui_assets/" + name)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	home := read("tabs/home.js")
	acct := read("tabs/account.js")
	help := read("tabs/help.js")
	css := read("shell.css")
	for _, test := range []struct {
		body     string
		required []string
	}{
		{read("app.js"), []string{"label: 'Settings'", "shortcut: '3'"}},
		{home, []string{"hero-floating-stack", "home-timer-btn", "home-sysproxy-btn", "home-proxy-health-pill", "repair_and_restart_proxy", "role=\"switch\""}},
		{acct, []string{"Tri-lane · Higher speed", "Single-lane · Max stability", "sw-sys-proxy", "sw-bypass-iran", "Repair Windows Proxy", "cancel_switch_account", "open_auth_browser", "copy_auth_code"}},
		{help, []string{"Open Settings Tab", "Need System-Wide TUN Mode?", "127.0.0.1:1080", "NetShaper.exe", "ssh.exe", "gh.exe"}},
		{css, []string{"prefers-reduced-motion", "hero-floating-stack", "tv-pulse-3b", "is-pending"}},
	} {
		for _, want := range test.required {
			if !strings.Contains(test.body, want) {
				t.Errorf("missing %s", want)
			}
		}
	}
	for _, s := range []string{"btn-copy-proxy", "127.0.0.1:1080", "home-proxy-addr"} {
		if strings.Contains(home, s) {
			t.Fatal("old proxy control")
		}
	}
	if strings.Index(home, "home-timer-btn") > strings.Index(home, "home-sysproxy-btn") || strings.Contains(acct, "acct-card-quota") || strings.Contains(acct, "Dual"+"-lane") {
		t.Fatal("stale layout")
	}
	_, prefs, _ := strings.Cut(acct, "acct-card-prefs")
	prefs, _, _ = strings.Cut(prefs, "</section>")
	if strings.Index(prefs, "btn-stop-server") < 0 || strings.Index(prefs, "btn-stop-server") >= strings.Index(prefs, "btn-check-quota") {
		t.Fatal("quota placement")
	}
	for i, y := range []int{7, 16, 25} {
		if !strings.Contains(acct, fmt.Sprintf(`tv-rail-%d" x1="6" y1="%d" x2="136" y2="%d"`, i+1, y, y)) {
			t.Fatal("rail geometry")
		}
	}
}
func TestV730_PrivacyCanary_Sinks(t *testing.T) {
	canaries := []string{"secret-bank-test.ir", "private-site-xyz.com", "ABCD-1234", "private-local-name"}
	check := func(label string, data []byte) {
		t.Helper()
		for _, v := range canaries {
			if bytes.Contains(data, []byte(v)) {
				t.Fatalf("leak in %s", label)
			}
		}
	}
	p := testProxy730(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New(strings.Join(canaries, " "))
	})
	for _, host := range canaries[:2] {
		raw, _ := exchange730(p, connect730(host+":443"))
		check("gateway", []byte(raw))
	}
	code := canaries[2]
	c := authController730(t, ControllerDeps{RunInteractiveGH: func(ctx context.Context, _ ...string) (int, error) {
		ctx.Value(authPromptKey{}).(func(string))(code)
		return 1, errors.New(strings.Join(canaries, " "))
	}})
	c.executeReAuthSequence()
	c.publishSnapshotNow()
	snap := c.Snapshot()
	snap.Auth.Username = canaries[3]
	snap.CustomBypass = canaries[0]
	diag, _ := MarshalSnapshotIPC(snap)
	check("diagnostics", diag)
	local, _ := MarshalTrustedSnapshot(snap, &code)
	if !bytes.Contains(local, []byte(code)) {
		t.Fatal("missing trusted field")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	metricPath := filepath.Join(dir, "metrics.ndjson")
	logger, e := NewEventLogger(path)
	if e != nil {
		t.Fatal(e)
	}
	metrics, e := NewMetricsEmitter(metricPath, "private-session")
	if e != nil {
		t.Fatal(e)
	}
	fields := map[string]any{"url": "https://" + canaries[0], "error": errors.New(canaries[1]), "device_code": code, "username": canaries[3], "reason": *p.lastFaultReason.Load()}
	logger.Log("SESSION_START", fields)
	metrics.Emit("tunnel", fields)
	if logger.Close() != nil || metrics.Close() != nil {
		t.Fatal("close")
	}
	c.appendTerminalLog(LogWarn, "https://"+canaries[1]+" "+code+" Z:\\Users\\"+canaries[3]+"\\app.exe")
	lines := c.Logs().SnapshotInto(nil)
	if len(lines) == 0 {
		t.Fatal("empty terminal")
	}
	term, _ := json.Marshal(lines)
	check("terminal", term)
	export := filepath.Join(dir, "recent.jsonl")
	if _, e = ExportRecentLogsFromDisk(path, dir, export, 100); e != nil {
		t.Fatal(e)
	}
	for _, file := range []string{path, metricPath, export} {
		raw, e := os.ReadFile(file)
		if e != nil || len(raw) == 0 {
			t.Fatal("missing diagnostic")
		}
		check("disk", raw)
	}
	if p.lastFaultReason.Load() == nil {
		t.Fatal("no fault")
	}
	t.Log("gateway, terminal, events, metrics, snapshot and recent export: 0 canary leaks")
}
