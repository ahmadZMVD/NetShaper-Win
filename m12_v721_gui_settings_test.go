//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const m12Endpoints = "1.1.1.1=cloudflare-dns.com,9.9.9.9=dns.quad9.net"

func m12File(t *testing.T, raw string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), uiConfigFileName)
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func m12Controller(t *testing.T, cfg Config, path string) *SessionController {
	t.Helper()
	c := NewSessionController(cfg, ControllerDeps{UIConfigPath: path, ReadLocalHostsFn: func() string { return "" }})
	// No Start call is needed to exercise configuration and IPC.
	t.Cleanup(c.stopCancel)
	return c
}

func TestM12_UIConfigBackwardCompatV71JSON(t *testing.T) {
	p := m12File(t, `{"codespace_name":"legacy-example","minimize_to_tray":true,"last_account":"demo","stop_policy":"keep","routing_profile":"sticky","theme":"light","future":42}`)
	got, path := LoadUIConfig("", p)
	want := UIConfig{extensions: `{"future":42}`, CodespaceName: "legacy-example", MinimizeToTray: true, LastAccount: "demo", StopPolicy: "keep", RoutingProfile: "sticky", Theme: "light"}
	if path != p || got != want || got.TransportSettings() != (UITransportSettings{}) {
		t.Fatal("legacy config changed")
	}
}

func TestM12_UIConfigPersistenceRoundTrip(t *testing.T) {
	p := m12File(t, "{}")
	cfg := DefaultUIConfig("round-trip")
	cfg.ManagedTransport, cfg.CompatTLS, cfg.ResolverPool = true, true, true
	cfg.FlowAdapt, cfg.HealthConfirm, cfg.RegionScore, cfg.PaceUpload, cfg.DiagnosticDetail = true, true, true, true, true
	cfg.DoHEndpoints = m12Endpoints
	if path, err := SaveUIConfig(cfg, p); err != nil || path != p {
		t.Fatal("save failed")
	}
	raw, err := os.ReadFile(p)
	if err != nil || !json.Valid(raw) {
		t.Fatal("invalid JSON")
	}
	for _, key := range []string{"managed_transport", "compat_tls", "resolver_pool", "doh_endpoints", "health_confirm", "flow_adapt", "region_score", "pace_upload", "diagnostic_detail"} {
		if !strings.Contains(string(raw), `"`+key+`": `) {
			t.Fatal(key)
		}
	}
	if got, _ := LoadUIConfig("", p); got != cfg {
		t.Fatal("round trip changed settings")
	}
	if c := m12Controller(t, DefaultConfig(), p); transportSettingsFromConfig(c.baseCfg) != cfg.TransportSettings() {
		t.Fatal("startup ignored preferences")
	}
}

func TestM12_UIConfigCorruptDoHEndpointsSanitizedOnLoad(t *testing.T) {
	p := m12File(t, `{"codespace_name":"safe-example","theme":"light","flow_adapt":true,"doh_endpoints":"not-an-ip=bad host\n"}`)
	cfg, _ := LoadUIConfig("", p)
	if cfg.DoHEndpoints != "" || cfg.CodespaceName != "safe-example" || cfg.Theme != "light" || !cfg.FlowAdapt {
		t.Fatal("unsafe recovery")
	}
}

func TestM12_ValidateTransportSettingsParityWithCLI(t *testing.T) {
	for _, raw := range []string{"", "   ", "1.1.1.1", "  " + m12Endpoints + "  ", "9.9.9.9=dns.quad9.net", "1.1.1.1, 9.9.9.9"} {
		cfg := DefaultConfig()
		cfg.DoHEndpoints = raw
		got, err := NormalizeAndValidateTransportSettings(UITransportSettings{DoHEndpoints: raw})
		if err != nil || cfg.Validate() != nil || got.DoHEndpoints != strings.TrimSpace(raw) {
			t.Errorf("rejected valid input %q", raw)
		}
	}
	for _, raw := range []string{"private.example", "127.0.0.1", "10.0.0.1", "224.0.0.1", "169.254.1.2", "0.0.0.0", "1.1.1.1=a b", "1.1.1.1==a", "1.1.1.1=bad_label", "1.1.1.1\r\n", "1.1.1.1,\t9.9.9.9", "1.1.1.1\x7f", "1.1.1.1=\"a\"", strings.Repeat(" ", 1025) + "1.1.1.1"} {
		cfg := DefaultConfig()
		cfg.DoHEndpoints = raw
		_, err := NormalizeAndValidateTransportSettings(UITransportSettings{DoHEndpoints: raw})
		if err == nil || cfg.Validate() == nil || strings.Contains(err.Error(), raw) {
			t.Errorf("invalid input accepted or echoed, length %d", len(raw))
		}
	}
}

func TestM12_SessionControllerSetApplyResetAndRestartBadge(t *testing.T) {
	p := m12File(t, "{}")
	c := m12Controller(t, DefaultConfig(), p)
	check := func(want UITransportSettings, badge bool) {
		t.Helper()
		disk, _ := LoadUIConfig("", p)
		s := c.Snapshot()
		if disk != c.uiCfg || disk.TransportSettings() != want || transportSettingsFromConfig(c.baseCfg) != want || s.TransportSettings != want || s.TransportRestartRequired != badge {
			t.Fatal("disk, controller or snapshot mismatch")
		}
	}
	if err := c.SetTransportSettings(UITransportSettings{DoHEndpoints: m12Endpoints, RegionScore: true, PaceUpload: true, DiagnosticDetail: true}); err != nil {
		t.Fatal(err)
	}
	preset := UITransportSettings{ManagedTransport: true, CompatTLS: true, ResolverPool: true, FlowAdapt: true, HealthConfirm: true, DoHEndpoints: m12Endpoints}
	if err := c.ApplyCellularPreset(); err != nil {
		t.Fatal(err)
	}
	check(preset, false)
	c.cfgMu.Lock()
	c.hasActiveSession = true
	c.ctrlState = CtrlRunning
	c.bootedTransport = UITransportSettings{}
	c.cfgMu.Unlock()
	if err := c.SetTransportSettings(preset); err != nil {
		t.Fatal(err)
	}
	check(preset, true)
	if err := c.SetTransportSettings(UITransportSettings{DoHEndpoints: "bad"}); err == nil {
		t.Fatal("invalid write")
	}
	check(preset, true)
	if c.bootedTransport != (UITransportSettings{}) {
		t.Fatal("live transport mutated")
	}
	if err := c.ResetTransportSettings(); err != nil {
		t.Fatal(err)
	}
	check(UITransportSettings{}, false)
	if err := c.SetTransportSettings(preset); err != nil {
		t.Fatal(err)
	}
	check(preset, true)
	c.cfgMu.Lock()
	c.hasActiveSession = false
	c.ctrlState = CtrlStopped
	c.cfgMu.Unlock()
	c.publishSnapshotNow()
	check(preset, false)
	c.cfgMu.Lock()
	c.hasActiveSession = true
	c.bootedTransport = transportSettingsFromConfig(c.baseCfg)
	c.ctrlState = CtrlStarting
	c.cfgMu.Unlock()
	c.publishSnapshotNow()
	check(preset, false)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.SetTransportSettings(UITransportSettings{HealthConfirm: i%2 == 0, FlowAdapt: i%3 == 0}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	check(c.uiCfg.TransportSettings(), true)
}

func TestM12_CLIOverrideNotClobberedByUIConfig(t *testing.T) {
	p := m12File(t, `{"codespace_name":"saved-example","managed_transport":false,"compat_tls":false,"region_score":true,"resolver_pool":false,"pace_upload":true,"doh_endpoints":"9.9.9.9"}`)
	t.Setenv("NETSHAPER_HEALTH_CONFIRM", "1")
	t.Setenv("NETSHAPER_PACE_UPLOAD", "false")
	cfg, err := ParseConfig([]string{"--managed-transport", "--compat-tls", "--region-score=false", "--doh-endpoints="})
	if err != nil {
		t.Fatal(err)
	}
	c := m12Controller(t, cfg, p)
	s := c.Snapshot().TransportSettings
	if !s.ManagedTransport || !s.CompatTLS || !s.HealthConfirm || s.PaceUpload || s.RegionScore || s.ResolverPool || s.DoHEndpoints != "" || s != transportSettingsFromConfig(c.baseCfg) {
		t.Fatal("incorrect override")
	}
	alias, err := ParseConfig([]string{"--gh-proxy-bridge", "--compat-tls=false"})
	if err != nil {
		t.Fatal(err)
	}
	if view := m12Controller(t, alias, p).Snapshot().TransportSettings; !view.ManagedTransport || view.CompatTLS || !view.RegionScore || view.DoHEndpoints != "9.9.9.9" {
		t.Fatal("alias or saved fields lost")
	}
	if err := c.SetTheme("light"); err != nil {
		t.Fatal(err)
	}
	disk, _ := LoadUIConfig("", p)
	if disk.ManagedTransport || disk.CompatTLS || !disk.PaceUpload || !disk.RegionScore || disk.DoHEndpoints != "9.9.9.9" {
		t.Fatal("launch flags persisted")
	}
}

func TestM12_AccountJSAndCSSStaticInvariants(t *testing.T) {
	js, err := uiAssetsFS.ReadFile("ui_assets/tabs/account.js")
	if err != nil {
		t.Fatal(err)
	}
	css, err := uiAssetsFS.ReadFile("ui_assets/shell.css")
	if err != nil {
		t.Fatal(err)
	}
	win, err := os.ReadFile("ui_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"managedTransport", "compatTls", "resolverPool", "flowAdapt", "healthConfirm", "regionScore", "paceUpload", "diagnosticDetail"} {
		if strings.Count(string(js), `data-transport-key="`+key+`"`) != 1 {
			t.Error(key)
		}
	}
	for _, s := range []string{"input-doh-endpoints", "btn-save-doh", "btn-preset-cellular", "btn-reset-transport", "transport-restart-banner", "transport-error", "document.activeElement !== dohInput", `role="alert"`} {
		if !strings.Contains(string(js), s) {
			t.Error(s)
		}
	}
	for _, s := range []string{"set_transport_settings", "apply_cellular_preset", "reset_transport_settings"} {
		if !strings.Contains(string(js), s) || !strings.Contains(string(win), s) {
			t.Error(s)
		}
	}
	if strings.Count(string(js), `role="switch"`) != 10 || strings.Count(string(js), "data-transport-key=") != 8 || !strings.Contains(string(css), ".transport-switch") {
		t.Error("missing accessible switches")
	}
	for _, s := range []string{"onclick=", "onchange=", "oninput=", "eval(", "new function", "http://", "https://", "<script"} {
		if strings.Contains(strings.ToLower(string(js)), s) {
			t.Error(s)
		}
	}
}

func TestM12_TransportSnapshotChanges(t *testing.T) {
	a, b := UISnapshot{}, UISnapshot{}
	b.TransportSettings.CompatTLS = true
	if uiSnapshotsEqual(a, b) {
		t.Fatal("settings suppressed")
	}
	b.TransportSettings = a.TransportSettings
	b.TransportRestartRequired = true
	if uiSnapshotsEqual(a, b) {
		t.Fatal("restart suppressed")
	}
}

func TestM12_StrictRPC(t *testing.T) {
	c := m12Controller(t, DefaultConfig(), m12File(t, "{}"))
	u := &winUI{ctrl: c}
	raw, _ := json.Marshal(UITransportSettings{CompatTLS: true})
	send := func(action, payload string) {
		u.handleWebMessage(`{"type":"` + action + `","payload":` + payload + `}`)
	}
	send("set_transport_settings", string(raw))
	if !c.baseCfg.CompatTLS {
		t.Fatal("RPC ignored")
	}
	for _, bad := range []string{`{}`, `null`, `{"flowAdapt":true}`, strings.Replace(string(raw), "true", "null", 1), strings.Replace(string(raw), "true", "\"true\"", 1), `{"extra":false,` + string(raw[1:]), `{"compatTls":false,` + string(raw[1:])} {
		if _, err := decodeTransportSettings([]byte(bad)); err == nil {
			t.Error("invalid payload accepted")
		}
		send("set_transport_settings", bad)
	}
	send("reset_transport_settings", `{"extra":true}`)
	if !c.baseCfg.CompatTLS {
		t.Fatal("invalid request changed settings")
	}
	send("apply_cellular_preset", "{}")
	if !c.baseCfg.FlowAdapt {
		t.Fatal("preset ignored")
	}
	send("reset_transport_settings", "{}")
	if c.Snapshot().TransportSettings != (UITransportSettings{}) {
		t.Fatal("reset ignored")
	}
}

func TestM12_TelemetryRedactionWithTransportSettings(t *testing.T) {
	if BuildVersion != "v7.3.0" {
		t.Fatal("unexpected transport release version")
	}
	const secret = "m12-private-space"
	const token = "m12-bridge-private-token"
	cfg := DefaultConfig()
	cfg.CodespaceName = secret
	telemetryPrivacy.RegisterEphemeralSecret(token)
	c := m12Controller(t, cfg, m12File(t, "{}"))
	c.appendTerminalLog(LogInfo, secret+" "+token)
	if err := c.SetTransportSettings(UITransportSettings{DoHEndpoints: m12Endpoints}); err != nil {
		t.Fatal(err)
	}
	s := c.Snapshot()
	s.Quota.Error = secret
	s.LastError = token
	data, err := MarshalSnapshotIPC(s)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := MarshalLogDeltaIPC(c.logs.SnapshotInto(nil), true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), m12Endpoints) || !strings.Contains(string(data), `"transportRestartRequired":false`) || c.Snapshot().BuildVersion != BuildVersion {
		t.Fatal("snapshot missing transport metadata")
	}
	for _, s := range []string{secret, token} {
		if strings.Contains(string(data)+string(logs), s) {
			t.Fatal("secret escaped")
		}
	}
	if strings.Contains(string(logs), m12Endpoints) {
		t.Fatal("endpoint logged")
	}
}
