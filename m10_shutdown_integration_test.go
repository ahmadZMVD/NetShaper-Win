package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestM10Shutdown(t *testing.T) {
	var invoked atomic.Bool
	cfg := DefaultConfig()
	cfg.StopOnExit = true
	cfg.StopTimeout = time.Minute
	s := NewSupervisor(cfg, nil, SupervisorDeps{StopCodespace: func(ctx context.Context, _ Config) (int, string, error) {
		invoked.Store(true)
		<-ctx.Done()
		return 1, "", ctx.Err()
	}})
	s.guard = nil
	s.vmWoken.Store(true)
	start := time.Now()
	s.executeOrderedShutdown()
	if !invoked.Load() || time.Since(start) >= 2*time.Second {
		t.Fatalf("shutdown was not bounded, invoked=%t elapsed=%s", invoked.Load(), time.Since(start))
	}
}

type m10CycleJob struct{ live *atomic.Int64 }

func (j m10CycleJob) Assign(int) error { return nil }
func (j m10CycleJob) Close() error     { j.live.Add(-1); return nil }

func TestM10IntegrationAndLeaks(t *testing.T) {
	runtime.GC()
	var initial, retained runtime.MemStats
	runtime.ReadMemStats(&initial)
	before := runtime.NumGoroutine()
	governor := newConcurrencyGovernor(4, false)
	defer governor.Close()
	var handles, sockets atomic.Int64
	w := NewTunnelInstance("cycle", 60000, DefaultConfig(), SupervisorDeps{}, nil, nil, nil)
	for i := range 10_000 {
		ctx, cancel := context.WithCancel(t.Context())
		left, right := net.Pipe()
		sockets.Add(1)
		dial := governor.dialer(flowData, func(context.Context, string, string) (net.Conn, error) {
			return &m7PhysicalConn{Conn: left, active: &sockets}, nil
		})
		conn, err := dial(ctx, "tcp", "fixture")
		if err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
		handles.Add(1)
		waitDone := make(chan struct{})
		close(waitDone)
		child, err := bindOwnedChild(m10CycleJob{&handles}, nil, uint64(i), waitDone)
		if err != nil {
			t.Fatal(err)
		}
		generation := uint64(i) + 1
		w.stateMu.Lock()
		w.generation.Store(generation)
		w.lastWANBytes.Store(0)
		w.stateMu.Unlock()
		if w.RecordWANForGen(generation-1, 12, time.Now()) || !w.RecordWANForGen(generation, 24, time.Now()) {
			t.Fatalf("cycle %d: progress accepted the wrong lease", i)
		}
		cancel()
		_ = child.CloseOwned(ctx)
		_ = child.CloseOwned(ctx)
		_ = conn.Close()
		_ = conn.Close()
		_ = right.Close()
	}
	active, _, _ := governor.stats()
	governor.mu.Lock()
	waiting := governor.queued
	governor.mu.Unlock()
	if active != 0 || waiting != 0 || handles.Load() != 0 || sockets.Load() != 0 {
		t.Fatalf("retained permits=%d waits=%d handles=%d sockets=%d", active, waiting, handles.Load(), sockets.Load())
	}
	runtime.GC()
	runtime.ReadMemStats(&retained)
	if retained.HeapAlloc > initial.HeapAlloc+1024*1024 {
		t.Fatalf("retained heap grew from %d to %d after 10000 cancel/restart cycles", initial.HeapAlloc, retained.HeapAlloc)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines before=%d after=%d", before, after)
	}
}

func BenchmarkM10Transport(b *testing.B) {
	payload := bytes.Repeat([]byte{1}, 16<<10)
	b.Run("direct", func(b *testing.B) {
		benchmarkM10Write(b, m10DiscardConn{scratch: make([]byte, len(payload))}, payload)
	})
	b.Run("framed_bulk", func(b *testing.B) {
		w := newRecordFramingConn(context.Background(), m10DiscardConn{scratch: make([]byte, len(payload))}, FramingPlain)
		if _, err := w.Write(payload); err != nil {
			b.Fatal(err)
		}
		benchmarkM10Write(b, w, payload)
	})
}

func benchmarkM10Write(b *testing.B, dst io.Writer, data []byte) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if n, err := dst.Write(data); err != nil || n != len(data) {
			b.Fatal(n, err)
		}
	}
}

type m10DiscardConn struct {
	net.Conn
	scratch []byte
}

func (c m10DiscardConn) Write(p []byte) (int, error) { return copy(c.scratch, p), nil }

func TestM10ShutdownInput(t *testing.T) {
	input, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer output.Close()
	for _, sendQuit := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		var quit atomic.Bool
		go func() {
			defer close(done)
			watchHeadlessInput(ctx, input, func() { quit.Store(true) })
		}()
		if sendQuit {
			if _, err = io.WriteString(output, "q\r\n"); err != nil {
				t.Fatal(err)
			}
		} else {
			cancel()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("headless stdin watcher did not retire")
		}
		cancel()
		if quit.Load() != sendQuit {
			t.Fatalf("quit=%t want %t", quit.Load(), sendQuit)
		}
	}
}

func TestM10IntegrationManagedSupervisor(t *testing.T) {
	provider := dohProvider{name: "offline", exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		return m5DNSReply(q, [4]byte{93, 184, 216, 34}, [4]byte{8, 8, 8, 8}), 0, nil
	}}
	resolver := newHardenedResolver([]dohProvider{provider}, time.Now)
	t.Cleanup(resolver.Close)
	socks := startMockSOCKS5Server(t, socksModeNormal)
	defer socks.Close()
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.LocalPort, cfg.GHPort = 0, socks.Port(t)
	cfg.ManagedTransport, cfg.RegionScore, cfg.CompatTLS = true, true, true
	cfg.PreflightNetHygiene, cfg.StopOnExit = false, false
	cfg.BootQualitySamples = 1
	cfg.CodespaceName = "synthetic-private-codespace"
	folder := t.TempDir()
	logPath := filepath.Join(folder, "session.jsonl")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(filepath.Join(folder, "metrics.ndjson"), logger.SessionID())
	if err != nil {
		t.Fatal(err)
	}
	defer metrics.Close()
	envs := make(chan []string, 1)
	supervisor := NewSupervisor(cfg, logger, SupervisorDeps{
		resolver: resolver, Metrics: metrics, PortInspector: &mockPortInspector{},
		BootPollDelay: 20 * time.Millisecond,
		StartChild: func(_ context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			select {
			case envs <- c.childProxyEnv:
			default:
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
	})
	bridge := supervisor.deps.backend.(*bridgeChildBackend).bridge
	bridge.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		if address != "93.184.216.34:443" && address != "8.8.8.8:443" {
			return nil, fmt.Errorf("unexpected validated address %s", address)
		}
		local, peer := net.Pipe()
		go func() {
			defer peer.Close()
			data := make([]byte, 279)
			if _, err := io.ReadFull(peer, data); err == nil {
				_, _ = peer.Write(data)
			}
		}()
		return local, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- supervisor.Run(ctx) }()
	waitUntil(t, 3*time.Second, "managed supervisor healthy", func() bool { return supervisor.State() == StateHealthy })
	var env []string
	select {
	case env = <-envs:
	case <-time.After(time.Second):
		t.Fatal("managed child did not receive proxy environment")
	}
	proxy, err := url.Parse(strings.TrimPrefix(env[0], "HTTPS_PROXY="))
	if err != nil {
		t.Fatal(err)
	}
	pass, _ := proxy.User.Password()
	auth := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + pass))
	conn, err := net.DialTimeout("tcp4", proxy.Host, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = fmt.Fprintf(conn, "CONNECT app.example:443 HTTP/1.1\r\nHost: app.example:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("managed CONNECT status=%d", resp.StatusCode)
	}
	hello := m6Hello(279)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(hello))
	if _, err := io.ReadFull(reader, received); err != nil || !bytes.Equal(received, hello) {
		t.Fatalf("managed relay changed bytes: %v", err)
	}
	started := time.Now()
	supervisor.RequestShutdown("integration")
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("managed shutdown exceeded 2s")
	}
	if active, _, _ := supervisor.deps.flowGovernor.stats(); active != 0 || time.Since(started) >= 2*time.Second {
		t.Fatalf("managed resources stayed active=%d", active)
	}
	records, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(records, []byte("bridge_managed")) || bytes.Contains(records, []byte(pass)) || bytes.Contains(records, []byte(cfg.CodespaceName)) {
		t.Fatal("managed session telemetry coverage or credential redaction")
	}
}

func TestM10ManagedDispatch(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GitHubMinCallSpacing = 0
	g := NewGitHubGuard(cfg, nil, nil)
	provider := dohProvider{name: "offline", exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		return m5DNSReply(q, [4]byte{127, 242, 2, 15}), 0, nil
	}}
	resolver := newHardenedResolver([]dohProvider{provider}, time.Now)
	defer resolver.Close()
	bridge := newLocalTransportBridge(resolver, true, func(context.Context, string, string) (net.Conn, error) {
		t.Error("managed FakeIP reached the dialer")
		return nil, context.Canceled
	})
	if err := bridge.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer bridge.Close(t.Context())
	reservation, _, why := g.Reserve("managed_dispatch", GuardClassRecovery)
	if reservation == nil {
		t.Fatal(why)
	}
	ticket := holdDispatch(reservation)
	env, retire, err := bridge.reserveDispatch(ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer retire()
	proxy, err := url.Parse(strings.TrimPrefix(env[0], "HTTPS_PROXY="))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodConnect, "app.example:443", nil)
	password, _ := proxy.User.Password()
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+password)))
	response := httptest.NewRecorder()
	bridge.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("FakeIP returned %d", response.Code)
	}
	retire()
	if snapshot := g.Snapshot(); ticket.state.Load() != dispatchAborted || snapshot.TotalAllowed != 0 || snapshot.RefundedPreNetwork != 1 {
		t.Fatalf("pre-network settlement=%d allowed=%d refunds=%d", ticket.state.Load(), snapshot.TotalAllowed, snapshot.RefundedPreNetwork)
	}
	response = httptest.NewRecorder()
	bridge.ServeHTTP(response, request)
	if response.Code != http.StatusProxyAuthRequired {
		t.Fatalf("retired launch credential returned %d", response.Code)
	}
}
