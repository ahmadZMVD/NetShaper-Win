//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV722CodespaceLocalSnapshot(t *testing.T) {
	p := m12File(t, `{"codespace_name":"private-local-canary"}`)
	s := m12Controller(t, DefaultConfig(), p).Snapshot()
	if s.CodespaceName != "private-local-canary" {
		t.Fatal("not restored")
	}
	local, e := MarshalTrustedSnapshot(s, nil)
	if e != nil || !bytes.Contains(local, []byte(s.CodespaceName)) {
		t.Fatal("missing saved name")
	}
	raw, _ := MarshalSnapshotIPC(s)
	if bytes.Contains(raw, []byte(s.CodespaceName)) {
		t.Fatal("diagnostic included name")
	}
	win, _ := os.ReadFile("ui_windows.go")
	if !bytes.Contains(win, []byte("MarshalTrustedSnapshot")) {
		t.Fatal("missing local serializer")
	}
}
func TestV722AccountDraftPreservation(t *testing.T) {
	js, _ := os.ReadFile("ui_assets/tabs/account.js")
	if strings.Contains(string(js), "!inputDirty || !canEdit") || strings.Contains(string(js), "csInput.value = ''") {
		t.Fatal("draft lost on lock or submit")
	}
}
func TestV722AllDiagnosticSinksRedacted(t *testing.T) {
	TestM2Golden(t)
	TestM2HeadlessCanary(t)
	dir := t.TempDir()
	history := filepath.Join(dir, "events.jsonl")
	secret := "private-space-722"
	telemetryPrivacy.RegisterSecretLiteral(secret)
	line := secret + " one-time code: A9BC-D2EF C:\\Users\\private-user\\app.exe\nAuthorization: Bearer secret-header"
	line += "\n" + `{"user_code":"Z9BC-D2EF","device_code":"canary-code","Cookie":"session=canary","codespace_name":"unregistered-name"}`
	var segment bytes.Buffer
	gz := gzip.NewWriter(&segment)
	gz.Write([]byte(line))
	gz.Close()
	if e := os.WriteFile(filepath.Join(dir, "netshaper_20261218_143010_1.jsonl.gz"), segment.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	check := func(s string) {
		for _, v := range []string{secret, "private-user", "A9BC-D2EF", "secret-header", "Z9BC-D2EF", "canary-code", "session=canary", "unregistered-name"} {
			if strings.Contains(s, v) {
				t.Error("sensitive value in output")
			}
		}
	}
	text, _ := telemetryPrivacy.ScrubString(line)
	check(text)
	raw, _ := MarshalLogDeltaIPC([]TerminalLine{{Text: line}}, false, 1)
	check(string(raw))
	if e := os.WriteFile(history, []byte(line), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "export.zip")
	if _, e := ExportFullArchiveBundleFromDisk(history, dir, path); e != nil {
		t.Fatal(e)
	}
	z, e := zip.OpenReader(path)
	if e != nil {
		t.Fatal(e)
	}
	defer z.Close()
	seen := false
	for _, f := range z.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasSuffix(f.Name, ".gz") {
			seen = true
			gz, e := gzip.NewReader(r)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			r = gz
		}
		data, e := io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		check(string(data))
	}
	if !seen {
		t.Fatal("gzip skipped")
	}
}
func TestV722HiddenBrowserAuthentication(t *testing.T) {
	cmd := hiddenCommand(t.Context(), "gh", "--version")
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags&CREATE_NO_WINDOW == 0 || cmd.SysProcAttr.CreationFlags&0x200 == 0 {
		t.Fatal("missing command flags")
	}
	var code string
	w := &authPromptWriter{show: func(v string) { code = v }}
	for _, part := range []string{strings.Repeat("x", 8192), "one-time code: A9", "BC-D2EF\n"} {
		w.Write([]byte(part))
	}
	if code != "A9BC-D2EF" || len(w.tail) > 128 {
		t.Fatal("bounded prompt")
	}
	b, _ := os.ReadFile("ui_bridge.go")
	if !bytes.Contains(b, []byte("--web")) || bytes.Contains(b, []byte("configureInteractiveConsoleCmd")) {
		t.Fatal("browser auth missing")
	}
}
func TestV722LoopbackOnly(t *testing.T) {
	b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unexpected connection")
		return nil, nil
	}, nil)
	addr, _, e := net.SplitHostPort(b.address)
	if e != nil || addr != "127.0.0.1" {
		t.Fatal(addr, e)
	}
}

func TestV722FreshPreferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	cfg, e := ParseConfig(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := m12Controller(t, cfg, path)
	if e := c.SetTheme("light"); e != nil {
		t.Fatal(e)
	}
	restored := m12Controller(t, cfg, path).Snapshot().TransportSettings
	if !restored.ManagedTransport || !restored.ResolverPool || !restored.CompatTLS {
		t.Error("unrelated preference disabled transport")
	}
	for _, explicit := range []bool{true, false} {
		raw := `{"doh_endpoints":"` + legacyDoH + `"`
		if explicit {
			raw += `,"managed_transport":false`
		}
		raw += "}"
		saved, _ := LoadUIConfig("", m12File(t, raw))
		if saved.ManagedTransport == explicit || !saved.ResolverPool || !saved.CompatTLS || saved.DoHEndpoints != "" {
			t.Error("legacy settings migration")
		}
	}
}
