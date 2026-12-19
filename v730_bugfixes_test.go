package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type injectedHeader struct {
	net.Conn
	*strings.Reader
}

func (c injectedHeader) Read(p []byte) (int, error)  { return c.Reader.Read(p) }
func (c injectedHeader) Write(p []byte) (int, error) { return len(p), nil }
func TestV730_Bug01_FirstResponse(t *testing.T) {
	for _, tt := range []struct {
		body        string
		doh, compat bool
		want        int
	}{
		{"HTTP/", true, true, 2}, {"XXXXX", true, true, 1}, {"HTTP/", false, true, 1}, {"HTTP/", true, false, 1},
	} {
		for i := 0; i < 6; i++ {
			attempts := 0
			d := newAdaptiveTLSDialer(tt.compat, func(context.Context, string, string) (net.Conn, error) {
				attempts++
				a, b := net.Pipe()
				b.Close()
				return injectedHeader{a, strings.NewReader(tt.body)}, nil
			})
			d.doh = tt.doh
			ctx := context.WithValue(t.Context(), targetKey{}, providerID(i))
			_, e := d.dialTLS(ctx, "tcp", "1.1.1.1:443", &tls.Config{ServerName: "example.org"})
			var header tls.RecordHeaderError
			if !errors.As(e, &header) || attempts != tt.want {
				t.Fatalf("doh=%t attempts=%d error=%v", tt.doh, attempts, e)
			}
			if attempts == 2 {
				if len(d.strategies) != 1 {
					t.Fatal("missing strategy")
				}
				for key := range d.strategies {
					if d.strategy(key) != FramingS15 {
						t.Fatal("expected S15")
					}
				}
			}
		}
	}
}
func TestV730_Bug01_IdentityAndCancellation(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	calls := 0
	d := newAdaptiveTLSDialer(true, func(ctx context.Context, network, _ string) (net.Conn, error) {
		calls++
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	})
	d.doh = true
	_, e := d.dialTLS(t.Context(), "tcp", "1.1.1.1:443", &tls.Config{ServerName: "wrong.invalid"})
	var cert *tls.CertificateVerificationError
	if !errors.As(e, &cert) || calls != 1 {
		t.Fatal("identity must be terminal")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, e = d.dialTLS(ctx, "tcp", "1.1.1.1:443", &tls.Config{})
	if !errors.Is(e, context.Canceled) || calls > 2 {
		t.Fatal("canceled retry")
	}
}

// This branch runs only in the copied test executable. It contacts no remote service.
func init() {
	if os.Getenv("NS_TEST_CHILD_MODE") != "lease" {
		return
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Base(exe), "gh.exe") {
		os.Exit(6)
	}
	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxy.Hostname() != "127.0.0.1" || proxy.User == nil || os.Getenv("HTTP_PROXY") != proxy.String() || os.Getenv("ALL_PROXY") != "" || !strings.HasPrefix(os.Getenv("NO_PROXY"), "127.0.0.1,localhost") {
		os.Exit(3)
	}
	conn, e := net.DialTimeout("tcp", proxy.Host, time.Second)
	if e != nil {
		os.Exit(4)
	}
	conn.Close()
	if os.Getenv("NS_WAIT_CANCEL") == "yes" {
		os.WriteFile(os.Getenv("NS_CHILD_READY"), nil, 0600)
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}
func fakeGH730(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	in, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	f, e := os.OpenFile(filepath.Join(dir, "gh.exe"), os.O_CREATE|os.O_WRONLY, 0700)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(f, in); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir)
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("NS_TEST_CHILD_MODE", "lease")
	t.Setenv("all_Proxy", "invalid")
}
func TestV730_Gap02_ControlCommands(t *testing.T) {
	fakeGH730(t)
	cfg := DefaultConfig()
	cfg.CompatTLS = true
	cfg.ResolverPool = true
	base, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ctx := context.WithValue(base, controlConfigKey{}, cfg)
	live, e := acquireControlLease(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer live.Close()
	for _, phase := range []string{"connected", "disconnected", "shutdown"} {
		if phase != "connected" {
			if e = live.Close(); e != nil {
				t.Fatal(e)
			}
		}
		if n, e := defaultRunInteractiveGH(ctx, loginArgs...); n != 0 || e != nil {
			t.Fatalf("%s login %d %v", phase, n, e)
		}
		if _, _, n, e := defaultRunSilentGH(ctx, "api", "/user/codespaces"); n != 0 || e != nil {
			t.Fatalf("%s quota %d %v", phase, n, e)
		}
		if n, _, e := defaultStopCodespace(ctx, cfg); n != 0 || e != nil {
			t.Fatalf("%s stop %d %v", phase, n, e)
		}
	}
	if got := mergeProxyEnvironment([]string{"ALL_PROXY=a", "aLL_pRoxy=b", "Http_Proxy=c", "NO_proxy=d", "HTTPS_PROXY=e", "X=ok"}, nil); len(got) != 1 || got[0] != "X=ok" {
		t.Fatal("inherited environment")
	}
}
func TestV730_SwitchAccount_ProcessJob(t *testing.T) {
	fakeGH730(t)
	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("NS_WAIT_CANCEL", "yes")
	t.Setenv("NS_CHILD_READY", ready)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := defaultRunInteractiveGH(ctx, loginArgs...); done <- err }()
	waitUntil(t, 5*time.Second, "child ready", func() bool { _, e := os.Stat(ready); return e == nil })
	start := time.Now()
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("not canceled")
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatal("late child reap")
	}
	t.Logf("hidden process canceled and reaped in %s", time.Since(start))
}
