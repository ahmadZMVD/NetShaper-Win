//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestV722_SIM07_SubprocessHideWindowStaticASTAudit(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	calls := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, e := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		aliases := map[string]bool{}
		for _, imp := range src.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "os/exec" {
				alias := "exec"
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				if alias == "." {
					t.Fatal(f)
				}
				aliases[alias] = true
			}
		}
		ast.Inspect(src, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CallExpr:
				if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "hiddenCommand" {
					calls++
				}
			case *ast.SelectorExpr:
				id, ok := v.X.(*ast.Ident)
				if !ok {
					return true
				}
				if aliases[id.Name] && (v.Sel.Name == "CommandContext" || v.Sel.Name == "Command") && f != "exec_windows.go" && f != "exec_other.go" {
					t.Error(f, "raw command")
				}
				if v.Sel.Name == "StartProcess" || strings.HasPrefix(v.Sel.Name, "CreateProcess") {
					t.Error(f, "unreviewed spawn")
				}
			}
			return true
		})
	}
	if calls != 6 {
		t.Error("constructor count", calls)
	}
}

// The three test boundaries are a DNS peer, a write observer and a TLS origin.
type dnsPeer722 struct {
	t        *testing.T
	udp, tcp atomic.Int32
	wg       sync.WaitGroup
}

func (p *dnsPeer722) dial(ctx context.Context, network, address string) (net.Conn, error) {
	a, b := net.Pipe()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer b.Close()
		buf := make([]byte, 4096)
		if network == "tcp" {
			p.tcp.Add(1)
			if _, e := io.ReadFull(b, buf[:2]); e != nil {
				return
			}
			q := buf[:binary.BigEndian.Uint16(buf)]
			if _, e := io.ReadFull(b, q); e != nil {
				return
			}
			ans := m5DNSReply(q)
			ans[7] = 2
			// CNAME x.<original>, followed by its A record.
			ans = append(ans, 192, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 4, 1, 'x', 192, 12)
			ans = append(ans, 1, 'x', 192, 12, 0, 1, 0, 1, 0, 0, 0, 40, 0, 4, 8, 8, 8, 8)
			b.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(ans))), ans...))
			return
		}
		p.udp.Add(1)
		n, e := b.Read(buf)
		if e != nil {
			return
		}
		if address == directIPs[0]+":53" {
			bad, _, _ := poison722(ctx, buf[:n])
			b.Write(bad)
			return
		}
		a := m5DNSReply(buf[:n])
		a[2] |= 2
		b.Write(a)
	}()
	return a, nil
}
func blackout722(t *testing.T) (*HardenedResolver, *dnsPeer722) {
	p := &dnsPeer722{t: t}
	r := newHardenedResolver([]dohProvider{{exchange: func(context.Context, []byte) ([]byte, time.Duration, error) { return nil, 0, context.DeadlineExceeded }}}, nil)
	r.direct = p.dial
	r.system = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.10.34.35")}, nil
	}
	t.Cleanup(func() { r.Close(); p.wg.Wait() })
	return r, p
}
func TestV722CNAMEAndTCPFallback(t *testing.T) {
	r, p := blackout722(t)
	a, e := r.Resolve(t.Context(), "relay.example")
	if e != nil || a.Tier != "direct_dns" || a.Addrs[0].String() != "8.8.8.8" || p.udp.Load() < 2 || p.tcp.Load() == 0 {
		t.Fatal(a, e)
	}
	r.mu.Lock()
	until := r.udpUntil[healthKey{"other", 1}]
	r.mu.Unlock()
	if time.Until(until) < 4*time.Minute {
		t.Fatal("no UDP degradation")
	}
}

type observer722 struct {
	net.Conn
	once  sync.Once
	first chan int
}

func (o *observer722) Write(p []byte) (int, error) {
	o.once.Do(func() { o.first <- len(p) })
	return o.Conn.Write(p)
}

// Count handshake records as read by the server, independently of Write calls.
type received722 struct {
	net.Conn
	wire      []byte
	capturing bool
}

func (r *received722) Read(p []byte) (int, error) {
	n, e := r.Conn.Read(p)
	if r.capturing {
		r.wire = append(r.wire, p[:n]...)
	}
	return n, e
}
func (r *received722) helloRecords() int {
	wire := r.wire
	records := 0
	var hello []byte
	for len(wire) >= 5 && wire[0] == 22 {
		l := 5 + int(binary.BigEndian.Uint16(wire[3:]))
		if l > len(wire) {
			return -1
		}
		records++
		hello = append(hello, wire[5:l]...)
		wire = wire[l:]
	}
	if len(hello) < 4 || hello[0] != 1 || len(hello)-4 != int(binary.BigEndian.Uint32(hello)&0xffffff) {
		return -1
	}
	return records
}

type origin722 struct {
	addr   string
	roots  *x509.CertPool
	first  chan int
	result chan error
}

func certificate722(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(722), DNSNames: []string{"relay.example", "example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}
func startOrigin722(t *testing.T, delay time.Duration, records int) *origin722 {
	cert, roots := certificate722(t)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	o := &origin722{ln.Addr().String(), roots, make(chan int, 2), make(chan error, 1)}
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	go func() {
		defer wg.Done()
		c, e := ln.Accept()
		if e != nil {
			o.result <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(12 * time.Second))
		time.Sleep(delay)
		tap := &received722{Conn: c, capturing: true}
		s := tls.Server(tap, &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			if info.ServerName != "relay.example" {
				return nil, errors.New("wrong identity")
			}
			for _, g := range info.SupportedCurves {
				if g == tls.X25519MLKEM768 {
					return nil, nil
				}
			}
			return nil, errors.New("hybrid group missing")
		}})
		if e = s.Handshake(); e == nil {
			tap.capturing = false
			if tap.helloRecords() != records {
				o.result <- errors.New("unexpected received record boundaries")
				return
			}
			_, e = io.CopyN(s, s, 256<<10)
		}
		o.result <- e
	}()
	return o
}
func tunnel722(t *testing.T, r *HardenedResolver, delay time.Duration, strategy FramingStrategy) {
	records := 1
	if strategy == FramingS16 {
		records = 3
	}
	o := startOrigin722(t, delay, records)
	var attempts atomic.Int32
	sizes := make(chan int, 4)
	b := fixBridge(t, r, func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != "8.8.8.8:443" {
			return nil, errors.New("unvalidated address")
		}
		if strategy == FramingS16 && attempts.Add(1) <= 4 {
			a, p := net.Pipe()
			go func() {
				defer p.Close()
				p.SetDeadline(time.Now().Add(time.Second))
				io.ReadFull(p, make([]byte, len(hello722())))
			}()
			return &observer722{Conn: a, first: sizes}, nil
		}
		c, e := (&net.Dialer{}).DialContext(ctx, n, o.addr)
		if e != nil {
			return nil, e
		}
		return &observer722{Conn: c, first: o.first}, nil
	}, newManagedGovernor(2, true))
	if strategy == FramingS16 {
		for range 2 {
			client, reader := fixConnect(t, b, "relay.example")
			if _, e := client.Write(hello722()); e != nil {
				t.Fatal(e)
			}
			if _, e := reader.ReadByte(); e == nil || isTimeout(e) {
				t.Fatal("expected reset", e)
			}
			client.Close()
		}
		if len(sizes) != 4 {
			t.Fatal("missing attempts", len(sizes))
		}
		for _, want := range []int{2, 1, 5, 2} {
			if got := <-sizes; got != want {
				t.Fatal("unexpected first write", got, want)
			}
		}
	}
	c, _ := fixConnect(t, b, "relay.example")
	s := tls.Client(c, &tls.Config{RootCAs: o.roots, ServerName: "relay.example"})
	defer s.Close()
	if e := s.Handshake(); e != nil {
		t.Fatal(e)
	}
	n := <-o.first
	if strategy == FramingSplit2 && n != 2 || strategy == FramingS16 && n != 6 {
		t.Fatal(n)
	}
	payload := bytes.Repeat([]byte("abcdefgh"), 32768)
	sent := make(chan error, 1)
	go func() { _, e := s.Write(payload); sent <- e }()
	back := make([]byte, len(payload))
	if _, e := io.ReadFull(s, back); e != nil || !bytes.Equal(back, payload) {
		t.Fatal("duplex", e)
	}
	if e := <-sent; e != nil {
		t.Fatal(e)
	}
	if e := <-o.result; e != nil {
		t.Fatal(e)
	}
}
func TestV722_SIM01_FullMCICellularEndToEnd(t *testing.T) {
	r := newHardenedResolver([]dohProvider{{exchange: func(context.Context, []byte) ([]byte, time.Duration, error) {
		return []byte("HTTP/1.1 403 injected"), 0, nil
	}}, {exchange: clean722}}, nil)
	t.Run("poisoned system fallback", TestV722SystemRejection)
	tunnel722(t, r, 2800*time.Millisecond, FramingSplit2)
}
func TestV722_SIM02_DoHBlackoutToTier2FreeDNSFailover(t *testing.T) {
	r, p := blackout722(t)
	tunnel722(t, r, 0, FramingSplit2)
	if p.tcp.Load() == 0 || p.udp.Load() < 2 {
		t.Fatal("fallback skipped")
	}
}
func TestV722_SIM03_SelectiveDNSCensorshipPerTargetHealth(t *testing.T) {
	TestV722ResolverHealthByClass(t)
}
func TestV722_SIM04_IranWiFiRSTDPIAndFlowAdaptStability(t *testing.T) {
	cert, roots := certificate722(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(m5DNSReply(q, [4]byte{8, 8, 8, 8}))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	defer server.Close()
	reset, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer reset.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := reset.Accept()
		if e == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			io.ReadFull(c, make([]byte, 2))
			c.(*net.TCPConn).SetLinger(0)
		}
	}()
	sizes := make(chan int, 8)
	var dials atomic.Int32
	r, e := newConfiguredResolver("1.1.1.1=example.com", func(ctx context.Context, n, a string) (net.Conn, error) {
		addr := server.Listener.Addr().String()
		if dials.Add(1) == 1 {
			addr = reset.Addr().String()
		}
		c, e := (&net.Dialer{}).DialContext(ctx, n, addr)
		if e != nil {
			return nil, e
		}
		return &observer722{Conn: c, first: sizes}, nil
	}, true, true)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	r.providers[0].transport.TLSClientConfig.RootCAs = roots
	r.direct = nil
	for _, name := range []string{"relay.example", "second.example"} {
		if _, e := r.Resolve(t.Context(), name); e != nil {
			t.Fatal(e)
		}
		r.closeIdleConnections()
	}
	<-done
	if len(sizes) != 3 || <-sizes != 2 || <-sizes <= 6 || <-sizes <= 6 {
		t.Fatal("missing S15 retry or cache")
	}
	tunnel722(t, r, 0, FramingSplit2)
	TestFix06_DisabledPacingAvoidsLeaseCallback(t)
	TestM8Pacing(t)
}
func TestV722_SIM05_LadderEscalationToDelay2AndS16MultiRecord(t *testing.T) {
	TestV722ConcurrentLadder(t)
	TestV722MultiRecordTranscript(t)
	w := &m6WireRecorder{}
	c := newRecordFramingConn(t.Context(), w, FramingDelay2)
	start := time.Now()
	c.Write(hello722())
	if time.Since(start) < 24*time.Millisecond || w.sizes[0] != 2 {
		t.Fatal("delay missing")
	}
	tunnel722(t, newHardenedResolver([]dohProvider{{exchange: clean722}}, nil), 0, FramingS16)
}
func TestV722_SIM06_UICodespacePersistenceAndLogRedaction(t *testing.T) {
	TestV722CodespaceLocalSnapshot(t)
	TestV722AllDiagnosticSinksRedacted(t)
}
func TestV722_SIM08_NetworkEpochSwitchCacheInvalidation(t *testing.T) {
	TestFix10_EpochRejectsLateLookup(t)
	TestFix10_EpochRejectsLateDial(t)
	r, _ := blackout722(t)
	if _, e := r.Resolve(t.Context(), "relay.example"); e != nil {
		t.Fatal(e)
	}
	r.FlushOnNetworkChange(2)
	r.observe(healthKey{"other", 1}, 1, 0, nil)
	if len(r.cache)+len(r.udpUntil)+len(r.health)+len(r.flights) != 0 {
		t.Fatal("stale epoch")
	}
}
