package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestV722PublicIPv4(t *testing.T) {
	_, e := validatePublicAddress("relay.example", netip.MustParseAddr("10.10.34.35"))
	for _, s := range []string{"127.0.0.1", "10.10.34.35", "192.168.1.2", "192.0.2.1", "::1", "0.0.0.0", "100.64.0.8", "224.0.0.1", "216.239.38.120"} {
		if IsUsablePublicIPv4(net.ParseIP(s)) {
			t.Error(s)
		}
	}
	if !IsUsablePublicIPv4(net.ParseIP("8.8.8.8")) {
		t.Fatal("public v4 rejected")
	}
	var bad *IPRejectError
	if !errors.As(e, &bad) || bad.Reason != "IRAN_SINKHOLE" {
		t.Fatal(e)
	}
}
func poison722(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
	return m5DNSReply(q, [4]byte{1, 1, 1, 1}, [4]byte{10, 10, 34, 35}), 0, nil
}
func TestV722DNSMixedPoison(t *testing.T) {
	r := newHardenedResolver([]dohProvider{{exchange: poison722}}, nil)
	defer r.Close()
	if result, err := r.Resolve(t.Context(), "relay.example"); err == nil || len(result.Addrs) > 0 {
		t.Fatal(result)
	}
}
func TestV722DNSWireBounds(t *testing.T) {
	b := make([]byte, 13)
	for i := 0; i < 17; i++ {
		b = append(b, 192, byte(max(12, len(b)-2)))
	}
	if _, _, err := dnsName(b, len(b)-2); err == nil {
		t.Fatal("17 pointers accepted")
	}
	if _, _, err := dnsName(b, len(b)-4); err != nil {
		t.Fatal(err)
	}
}
func TestV722LegacyDoHMigration(t *testing.T) {
	p, e := parseDoHEndpoints("")
	if e != nil || len(p) != 7 {
		t.Error(p, e)
	}
	cfg, e := ParseConfig(nil)
	if e != nil || !cfg.ManagedTransport || !cfg.CompatTLS || !cfg.ResolverPool {
		t.Error("fresh defaults", e)
	}
	cfg, e = ParseConfig([]string{"--managed-transport=false", "--resolver-pool=false", "--compat-tls=false"})
	if e != nil || cfg.ManagedTransport || cfg.CompatTLS || cfg.ResolverPool {
		t.Error("opt out", e)
	}
}
func TestV722CustomPoolFailover(t *testing.T) {
	r, e := newConfiguredResolver("1.1.1.1,9.9.9.9", nil, false, true)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if len(r.providers) != 2 {
		t.Fatal("lost secondary")
	}
	r.providers[0].exchange = poison722
	r.providers[1].exchange = clean722
	a, e := r.Resolve(t.Context(), "relay.example")
	if e != nil || a.Addrs[0].String() != "8.8.8.8" {
		t.Fatal(a, e)
	}
}
func clean722(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
	return m5DNSReply(q, [4]byte{8, 8, 8, 8}), 0, nil
}
func TestV722ResolverHealthByClass(t *testing.T) {
	var hits atomic.Int32
	r := newHardenedResolver([]dohProvider{{exchange: func(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
		hits.Add(1)
		h, _, _ := dnsName(q, 12)
		if h == "api.github.com" {
			return clean722(ctx, q)
		}
		return poison722(ctx, q)
	}}, {exchange: clean722}}, nil)
	defer r.Close()
	for _, h := range []string{"use.rel.tunnels.api.visualstudio.com", "euw.rel.tunnels.api.visualstudio.com", "api.github.com"} {
		a, e := r.Resolve(t.Context(), h)
		if e != nil || a.Addrs[0].String() != "8.8.8.8" {
			t.Error(a, e)
		}
	}
	if hits.Load() != 2 {
		t.Error(hits.Load())
	}
}
func TestV722ResolverSingleflight(t *testing.T) { TestM5Resolver(t) }
func TestV722DoHIdentityAndAuthority(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Error(r.Host, r.TLS.ServerName)
		}
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(m5DNSReply(q, [4]byte{1, 1, 1, 1}))
	}))
	defer server.Close()
	p, e := newDoHProvider(netip.MustParseAddr("1.1.1.1"), "example.com", func(ctx context.Context, n, a string) (net.Conn, error) {
		if a != "1.1.1.1:443" {
			t.Error(a)
		}
		return (&net.Dialer{}).DialContext(ctx, n, server.Listener.Addr().String())
	}, true)
	if e != nil {
		t.Fatal(e)
	}
	defer p.transport.CloseIdleConnections()
	p.transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if _, _, e := p.exchange(t.Context(), dnsQuery("relay.example", dnsA)); e != nil {
		t.Fatal(e)
	}
}

func TestV722SystemRejection(t *testing.T) {
	r := newHardenedResolver(nil, nil)
	defer r.Close()
	r.direct = func(context.Context, string, string) (net.Conn, error) { return nil, ErrDNSFailure }
	r.system = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.10.34.35")}, nil
	}
	if a, e := r.Resolve(t.Context(), "relay.example"); len(a.Addrs) > 0 || failureClass(e) != "IRAN_SINKHOLE" {
		t.Fatal(a, e)
	}
}

func TestV722EncryptedAAAA(t *testing.T) {
	r := newHardenedResolver([]dohProvider{{exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		a := m5DNSReply(q)
		if q[len(q)-3] == dnsAAAA {
			a[7] = 1
			a = append(a, 192, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
			a = append(a, net.ParseIP("2606:4700:4700::1111")...)
		}
		return a, 0, nil
	}}, {exchange: func(context.Context, []byte) ([]byte, time.Duration, error) { return nil, 0, errDNSServerFailure }}}, nil)
	defer r.Close()
	a, e := r.Resolve(t.Context(), "ipv6.example")
	if e != nil || len(a.Addrs) != 1 || !a.Addrs[0].Is6() {
		t.Fatal("lost encrypted AAAA", e)
	}
}

type closedUDP722 struct {
	net.Conn
	done   chan struct{}
	closed atomic.Bool
}

func (c *closedUDP722) SetDeadline(time.Time) error { return nil }
func (c *closedUDP722) Write(p []byte) (int, error) { return len(p), nil }
func (c *closedUDP722) Read([]byte) (int, error)    { <-c.done; return 0, net.ErrClosed }
func (c *closedUDP722) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.done)
	}
	return nil
}
func TestV722UDPDeadline(t *testing.T) {
	r, p := blackout722(t)
	r.direct = func(ctx context.Context, n, a string) (net.Conn, error) {
		if n == "tcp" {
			return p.dial(ctx, n, a)
		}
		return &closedUDP722{done: make(chan struct{})}, nil
	}
	if _, e := r.Resolve(t.Context(), "relay.example"); e != nil || p.tcp.Load() == 0 {
		t.Fatal("UDP timeout missed TCP", e)
	}
}
