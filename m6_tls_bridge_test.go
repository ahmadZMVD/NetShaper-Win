package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestM6Boundary(t *testing.T) {
	t.Setenv("NETSHAPER_MANAGED_TRANSPORT", "")
	t.Setenv("NETSHAPER_RESOLVER_POOL", "")
	cfg, err := ParseConfig([]string{"--managed-transport"})
	if err != nil || !cfg.ResolverPool {
		t.Fatalf("managed flag did not activate the resolver: %v", err)
	}
}

type m6WireRecorder struct {
	net.Conn
	wire  bytes.Buffer
	sizes []int
}

func (c *m6WireRecorder) Write(p []byte) (int, error) {
	c.sizes = append(c.sizes, len(p))
	return c.wire.Write(p)
}

func m6Hello(n int) []byte {
	out := make([]byte, n)
	copy(out, []byte{0x16, 0x03, 0x01})
	binary.BigEndian.PutUint16(out[3:], uint16(n-5))
	for i := 5; i < len(out); i++ {
		out[i] = byte(i)
	}
	return out
}

func TestM6TLS(t *testing.T) {
	for _, size := range []int{1501, 279} {
		for _, strategy := range append(framingLadder[:], FramingDelay2) {
			origin := &m6WireRecorder{}
			framed := newRecordFramingConn(context.Background(), origin, strategy)
			input := append(m6Hello(size), []byte("bulk payload")...)
			for _, part := range [][]byte{input[:1], input[1:4], input[4:]} {
				if n, err := framed.Write(part); err != nil || n != len(part) {
					t.Fatalf("%s accepted %d/%d: %v", strategy, n, len(part), err)
				}
			}
			if !bytes.Equal(origin.wire.Bytes(), input) || !framed.firstTLS.Load() || !framed.sent.Load() {
				t.Fatalf("%s modified a %d-byte TLS record", strategy, size)
			}
			if strategy == FramingSplit2 && origin.sizes[0] != 2 {
				t.Fatalf("split at %v", origin.sizes)
			}
		}
	}
}

func TestM6Bridge(t *testing.T) {
	provider := dohProvider{name: "offline", exchange: func(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
		return m5DNSReply(q, [4]byte{93, 184, 216, 34}), 0, nil
	}}
	resolver := newHardenedResolver([]dohProvider{provider}, time.Now)
	defer resolver.Close()
	var dialed atomic.Int32
	bridge := newLocalTransportBridge(resolver, true, func(ctx context.Context, network, addr string) (net.Conn, error) {
		count := dialed.Add(1)
		if addr != "93.184.216.34:443" {
			return nil, fmt.Errorf("unexpected public endpoint %s", addr)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 279)
			if _, err := io.ReadFull(b, buf); err == nil {
				if count == 1 {
					// The first upstream observes the ClientHello and stays silent.
					// The bridge's handshake deadline must close the tunnel.
					_, _ = b.Read(make([]byte, 1))
				} else {
					_, _ = b.Write(buf)
				}
			}
		}()
		return a, nil
	})
	if err := bridge.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := bridge.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	env := bridge.ChildProxyEnv()
	if !slices.Contains(env, "NO_PROXY=127.0.0.1,localhost,::1") {
		t.Fatal("loopback is not excluded from the child proxy")
	}
	address, err := url.Parse(strings.TrimPrefix(env[0], "HTTPS_PROXY="))
	if err != nil || address.Hostname() != "127.0.0.1" {
		t.Fatal("proxy is not loopback")
	}
	connect := func(target, auth string) (net.Conn, *bufio.Reader, int) {
		conn, err := net.DialTimeout("tcp4", address.Host, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		header := ""
		if auth != "" {
			header = "Proxy-Authorization: " + auth + "\r\n"
		}
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, header)
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return conn, reader, resp.StatusCode
	}
	if conn, _, code := connect("api.github.com:443", ""); code != 407 || dialed.Load() != 0 {
		_ = conn.Close()
		t.Fatalf("unauthenticated CONNECT gave %d with %d dials", code, dialed.Load())
	} else {
		_ = conn.Close()
	}
	if conn, _, code := connect("127.242.2.15:443", bridge.auth); code != 403 || dialed.Load() != 0 {
		_ = conn.Close()
		t.Fatalf("FakeIP CONNECT gave %d with %d dials", code, dialed.Load())
	} else {
		_ = conn.Close()
	}
	first, firstReader, status := connect("api.github.com:443", bridge.auth)
	if status != 200 {
		t.Fatalf("first CONNECT got %d", status)
	}
	_ = first.SetDeadline(time.Now().Add(9 * time.Second))
	if _, err := first.Write(m6Hello(279)); err != nil {
		t.Fatal(err)
	}
	if _, err := firstReader.ReadByte(); err == nil {
		t.Fatal("silent upstream returned a byte")
	}
	_ = first.Close()
	if got := bridge.tls.strategy(tlsStrategyKey{epoch: bridge.tls.epoch.Load(), origin: "api.github.com", port: "443", role: "bridge"}); got != FramingSplit1 {
		t.Fatalf("split_2b timeout selected %s, want split_1b", got)
	}
	conn, reader, code := connect("api.github.com:443", bridge.auth)
	if code != 200 {
		t.Fatalf("CONNECT gave %d", code)
	}
	input := m6Hello(279)
	if _, err := conn.Write(input); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(input))
	if _, err := io.ReadFull(reader, echo); err != nil || !bytes.Equal(input, echo) {
		t.Fatalf("bridge TLS stream changed: %v", err)
	}
	_ = conn.Close()
}

func TestM6Idle(t *testing.T) {
	tr := newManagedHTTPTransport((&net.Dialer{}).DialContext, nil, &tls.Config{MinVersion: tls.VersionTLS12}, true)
	if tr.IdleConnTimeout != 10*time.Second || tr.MaxConnsPerHost != 2 || tr.MaxIdleConnsPerHost != 1 || tr.Proxy != nil {
		t.Fatal("unsafe managed idle or connection limits")
	}
}

func TestM6TLSIdentity(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	var dials atomic.Int32
	dialer := newAdaptiveTLSDialer(true, func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialer.dialTLS(ctx, "tcp", "93.184.216.34:443", &tls.Config{
		RootCAs: roots, ServerName: "mismatch.invalid", MinVersion: tls.VersionTLS12,
	})
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || dials.Load() != 1 {
		t.Fatalf("identity failure got err=%v and %d attempts", err, dials.Load())
	}
}

func TestM6TLSCancel(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	framed := newRecordFramingConn(ctx, a, FramingSplit2)
	done := make(chan error, 1)
	go func() { _, err := framed.Write(m6Hello(279)); done <- err }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled write unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled framing write stayed blocked")
	}
}
