package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV730_Bypass_Decisions(t *testing.T) {
	s := DefaultRoutingSettings()
	s.CustomBypass = []string{" Example.ORG. ", "203.0.113.0/24", "2001:db8::/32"}
	p, e := compilePolicy(s)
	if e != nil {
		t.Fatal(e)
	}
	for action, hosts := range map[RouteAction]string{
		RouteActionDirect:   "10.1.2.3 172.16.0.1 172.31.255.255 192.168.2.4 169.254.1.1 fe80::22 fd00::2 printer lab.home.arpa home.local foo.lan bankmellat.ir IRAN.IR. shaparak.ir. app.digikala.com bale.ai blu.bank www.EXAMPLE.org 203.0.113.1 2001:db8::1",
		RouteActionTunnel:   "172.15.1.1 172.32.1.1 myir.com repair.org fakedigikala.com example.org.invalid 203.0.114.1",
		RouteActionDenyLoop: "127.0.0.2 127.0.0.1 ::1 ::ffff:127.0.0.1 localhost localhost. test.localhost 0.0.0.0",
	} {
		for _, host := range strings.Fields(hosts) {
			if got := p.Decide(host, 443, nil); got.Action != action {
				t.Fatalf("%s %v", host, got)
			}
		}
	}
	if got := p.Decide("lan.local", 4321, []uint16{4321}); got.Action != RouteActionDenyLoop {
		t.Fatal("loop guard")
	}
	s.BypassIranLAN = false
	p, _ = compilePolicy(s)
	if p.Decide("shaparak.ir", 443, nil).Action != RouteActionTunnel || p.Decide("router.lan", 443, nil).Action != RouteActionDirect || strings.Contains(proxyBypass(false), "*.ir") {
		t.Fatal("disabled Iran policy")
	}
}
func TestV730_Bypass_Validation(t *testing.T) {
	for _, bad := range []string{"", "0.0.0.0/0", "::/0", "*", "x..ir", "x\x00.ir", "-bad.ir", "name.ir:443", "bad.net/24", "x.com..", "abc.例"} {
		s := DefaultRoutingSettings()
		s.CustomBypass = []string{bad}
		if _, e := compilePolicy(s); e == nil {
			t.Error("invalid rule accepted")
		}
	}
	s := DefaultRoutingSettings()
	s.CustomBypass = make([]string, 1025)
	if _, e := compilePolicy(s); e == nil {
		t.Fatal("rule count")
	}
	for _, v := range []string{"0", "1080", "1081", "1082", "1083", "10808", "65536"} {
		if _, e := ParseConfig([]string{"--http-port", v}); e == nil {
			t.Fatalf("accepted %s", v)
		}
	}
}
func TestV730_Bypass_Settings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ui.json")
	if e := os.WriteFile(path, []byte(`{"future":7,"routing_v1":{"future_nested":42,"http_port":1095}}`), 0600); e != nil {
		t.Fatal(e)
	}
	cfg := DefaultConfig()
	ui, _ := LoadUIConfig("example", path)
	settings, e := ui.routes(cfg)
	if e != nil || !settings.BypassIranLAN || settings.HTTPPort != 1095 {
		t.Fatal("defaults")
	}
	settings.CustomBypass = []string{"example.org"}
	if ui.setRoutes(settings) != nil {
		t.Fatal("set")
	}
	if _, e = SaveUIConfig(ui, path); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(path)
	var v map[string]any
	if json.Unmarshal(data, &v) != nil || v["future"] != float64(7) || v["routing_v1"].(map[string]any)["future_nested"] != float64(42) {
		t.Fatal("lost extension")
	}
}
func BenchmarkV730Policy(b *testing.B) {
	p, _ := compilePolicy(DefaultRoutingSettings())
	b.ReportAllocs()
	for b.Loop() {
		p.Decide("payments.example.ir", 443, nil)
	}
}
