package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type faultRelayMode int32

const (
	relayModeValidTLS faultRelayMode = iota
	relayModeOneByteGarbage
	relayModeHTTPPlaintext
	relayModeTLSAlert
)

// faultRelayServer is a real loopback TCP SOCKS5 server with programmable runtime latency,
// TLS/garbage response modes, and live stream tracking for full-stack integration tests.
type faultRelayServer struct {
	ln        net.Listener
	latencyNS atomic.Int64
	mode      atomic.Int32

	totalConns       atomic.Int64
	activeConns      atomic.Int64
	abruptResets     atomic.Int64
	completedStreams atomic.Int64

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup
}

func startFaultRelayServer(t *testing.T, latency time.Duration, mode faultRelayMode) *faultRelayServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("faultRelayServer listen: %v", err)
	}
	s := &faultRelayServer{
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
	}
	s.latencyNS.Store(latency.Nanoseconds())
	s.mode.Store(int32(mode))
	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *faultRelayServer) Addr() string { return s.ln.Addr().String() }
func (s *faultRelayServer) Port() uint16 { return uint16(s.ln.Addr().(*net.TCPAddr).Port) }
func (s *faultRelayServer) SetLatency(d time.Duration) {
	s.latencyNS.Store(d.Nanoseconds())
}
func (s *faultRelayServer) SetMode(m faultRelayMode) {
	s.mode.Store(int32(m))
}

func (s *faultRelayServer) Stop() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *faultRelayServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed.Load() {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.handleConn(c)
	}
}

func (s *faultRelayServer) handleConn(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		_ = c.Close()
	}()

	s.totalConns.Add(1)
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	var greet [3]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	switch hdr[3] {
	case 0x01:
		var rest [6]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return
		}
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(c, ln[:]); err != nil {
			return
		}
		rest := make([]byte, int(ln[0])+2)
		if _, err := io.ReadFull(c, rest); err != nil {
			return
		}
	case 0x04:
		var rest [18]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return
		}
	}
	if lat := time.Duration(s.latencyNS.Load()); lat > 0 {
		time.Sleep(lat)
	}
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	// Read first application frame to distinguish TLS ClientHello probe vs echo data stream.
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.abruptResets.Add(1)
		}
		return
	}
	if n >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
		switch faultRelayMode(s.mode.Load()) {
		case relayModeOneByteGarbage:
			_, _ = c.Write([]byte("X"))
			return
		case relayModeHTTPPlaintext:
			_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			return
		case relayModeTLSAlert:
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			return
		default:
			_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
			s.completedStreams.Add(1)
			return
		}
	}

	// Echo bidirectional stream cleanly until client closes.
	if _, err := c.Write(buf[:n]); err != nil {
		s.abruptResets.Add(1)
		return
	}
	for {
		m, rerr := c.Read(buf)
		if m > 0 {
			if _, werr := c.Write(buf[:m]); werr != nil {
				s.abruptResets.Add(1)
				return
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				s.completedStreams.Add(1)
			} else if !s.closed.Load() {
				s.abruptResets.Add(1)
			}
			return
		}
	}
}

func assertStage1NoGoroutineLeak(t *testing.T, baseG int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseG+2 {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: baseline=%d final=%d (want <= %d)", baseG, runtime.NumGoroutine(), baseG+2)
}

func dialProxyEchoStream(t *testing.T, proxyAddr string, payload []byte) net.Conn {
	t.Helper()
	conn, _, err := dialSOCKS5(context.Background(), proxyAddr, "1.1.1.1:443", 3*time.Second)
	if err != nil {
		t.Fatalf("dialSOCKS5(%s): %v", proxyAddr, err)
	}
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		t.Fatalf("write payload: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(reply, payload) {
		_ = conn.Close()
		t.Fatalf("echo mismatch: got %q want %q", reply, payload)
	}
	return conn
}

// IT-01 + FI-02: Full-stack ProxyServer -> TunnelPool dual-degraded escape via Shadow Overlap.
func TestStage1_IT01_FullStackDualDegradedShadowEscape(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it01.log")
	metricsPath := filepath.Join(dir, "it01_metrics.ndjson")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT-01 logger: %v", err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(metricsPath, logger.SessionID())
	if err != nil {
		t.Fatalf("IT-01 metrics: %v", err)
	}
	defer metrics.Close()

	relay1 := startFaultRelayServer(t, 45*time.Millisecond, relayModeValidTLS)
	defer relay1.Stop()
	relay2 := startFaultRelayServer(t, 55*time.Millisecond, relayModeValidTLS)
	defer relay2.Stop()
	shadowRelay := startFaultRelayServer(t, 10*time.Millisecond, relayModeValidTLS)
	defer shadowRelay.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 30 * time.Second
	cfg.ShadowOverlapCooldown = 5 * time.Minute
	cfg.SlowLaneDrainGrace = 400 * time.Millisecond

	g := NewGitHubGuard(cfg, logger, metrics)
	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advNow := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	g.nowFn = getNow

	deps := SupervisorDeps{
		GitHubGuard:            g,
		Metrics:                metrics,
		PortInspector:          &mockPortInspector{},
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 5 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == shadowRelay.Addr() {
				if _, err := ProbeSOCKS5MicroPayload(ctx, addr, target, timeout); err != nil {
					return 0, err
				}
				return 180 * time.Millisecond, nil
			}
			return 180 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5MicroPayload(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			return 180 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, metrics, g)
	defer pool.Close()
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) { return shadowRelay.Port(), nil }
	pool.SetUnderlayBaselineMS(120.0)
	// Replace workers[1] address to point at relay2 (independent ephemeral port).
	pool.workers[1] = NewTunnelInstance("tunnel-2", relay2.Port(), cfg, deps, logger, metrics, g)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	pool.workers[1].SetEWMARTT(950 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, logger, metrics)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT-01 proxy.Start: %v", err)
	}

	// Open 3 live streams through ProxyServer; hold them open across shadow promotion!
	liveConns := make([]net.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		liveConns = append(liveConns, dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("LIVE-STREAM-%d", i))))
	}

	// Trigger dual-degraded dwell and shadow overlap replacement.
	pool.CheckSlowLaneEviction(getNow())
	advNow(31 * time.Second)
	pool.CheckSlowLaneEviction(getNow())

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if !pool.PoolSnapshot().ShadowOverlapActive && pool.PoolSnapshot().SlowLaneEvictions >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pool.PoolSnapshot().SlowLaneEvictions < 1 {
		t.Fatalf("IT-01 shadow promotion did not complete: %+v", pool.PoolSnapshot())
	}

	// Verify all 3 pre-existing live streams continue exchanging bytes with 0 forced resets!
	for i, c := range liveConns {
		msg := []byte(fmt.Sprintf("POST-PROMOTE-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("IT-01 pre-existing stream %d write failed: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("IT-01 pre-existing stream %d read failed: got=%q err=%v", i, got, err)
		}
		_ = c.Close()
	}

	// Open 10 new flows through ProxyServer -> promoted 180ms shadow must absorb them cleanly.
	preShadowTotal := shadowRelay.totalConns.Load()
	for i := 0; i < 10; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("NEW-FLOW-%d", i)))
		_ = c.Close()
	}
	if shadowRelay.totalConns.Load() <= preShadowTotal {
		t.Fatalf("IT-01 expected new flows routed to promoted shadow relay, delta=%d", shadowRelay.totalConns.Load()-preShadowTotal)
	}
	if relay1.abruptResets.Load() != 0 || relay2.abruptResets.Load() != 0 {
		t.Fatalf("IT-01 expected 0 abrupt resets on incumbents, got r1=%d r2=%d",
			relay1.abruptResets.Load(), relay2.abruptResets.Load())
	}

	// Emit POOL_SUMMARY via Supervisor helper and shut down cleanly.
	sup := NewSupervisor(cfg, logger, deps)
	sup.emitPoolSummary(proxy, pool, time.Second)

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	_ = metrics.Close()
	relay1.Stop()
	relay2.Stop()
	shadowRelay.Stop()

	// Verify correlated operation_id across api_guard and SHADOW_REPLACEMENT_PROMOTED + POOL_SUMMARY.
	logBytes, _ := os.ReadFile(logPath)
	mBytes, _ := os.ReadFile(metricsPath)
	if !containsAll(string(logBytes), "SHADOW_REPLACEMENT_PROMOTED", "POOL_SUMMARY", "shadow_overlap_active", "operation_id") {
		t.Fatalf("IT-01 missing expected log telemetry:\n%s", string(logBytes))
	}
	if !containsAll(string(mBytes), `"action":"reserved"`, `"action":"committed"`, `"event":"shadow_replacement_promoted"`) {
		t.Fatalf("IT-01 missing expected NDJSON metrics:\n%s", string(mBytes))
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT-02 + FI-01 + FI-03: Common-mode slow shadow discard + mid-boot cancel cleanup + 520ms slow-link safety.
func TestStage1_IT02_FullStackCommonModeShadowDiscardAntiStorm(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it02.log"))
	if err != nil {
		t.Fatalf("IT-02 logger: %v", err)
	}

	relaySlow := startFaultRelayServer(t, 20*time.Millisecond, relayModeValidTLS)
	defer relaySlow.Stop()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 30 * time.Second
	cfg.ShadowOverlapCooldown = 5 * time.Minute

	// FI-03: On slow Iranian ADSL/3G underlay (520ms) with 850/950ms tunnels (rho < 3.5),
	// dual-slow shadow overlap MUST stay strictly OFF (0 boots, 0 tokens).
	gSlow := NewGitHubGuard(cfg, nil, nil)
	poolSlow := NewTunnelPool(cfg, SupervisorDeps{
		GitHubGuard: gSlow,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			t.Fatal("FI-03 must NEVER spawn shadow on 520ms congested underlay")
			return nil, nil
		},
	}, nil, nil, gSlow)
	poolSlow.SetUnderlayBaselineMS(520.0)
	poolSlow.workers[0].setState(TunnelHealthy)
	poolSlow.workers[1].setState(TunnelHealthy)
	poolSlow.workers[0].SetEWMARTT(850 * time.Millisecond)
	poolSlow.workers[1].SetEWMARTT(950 * time.Millisecond)
	t0 := time.Date(2026, 12, 8, 14, 15, 0, 0, time.UTC)
	poolSlow.CheckSlowLaneEviction(t0)
	poolSlow.CheckSlowLaneEviction(t0.Add(60 * time.Second))
	if gSlow.Snapshot().TotalAllowed != 0 || poolSlow.PoolSnapshot().DualSlowDwellSec != 0 {
		t.Fatalf("FI-03 expected 0 boots and 0 dwell on 520ms underlay, got snap=%+v", poolSlow.PoolSnapshot())
	}
	poolSlow.Close()

	// FI-01: Shutdown/Cancel mid-way during SHADOW_BOOTING refunds pre-network reservation & leaks 0 goroutines.
	gCancel := NewGitHubGuard(cfg, logger, nil)
	bootStarted := make(chan struct{})
	poolCancel := NewTunnelPool(cfg, SupervisorDeps{
		GitHubGuard:   gCancel,
		PortInspector: &mockPortInspector{},
		NewJob: func() (ProcessJob, error) {
			close(bootStarted)
			<-time.After(2 * time.Second)
			return nil, errors.New("cancelled")
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			return nil, errors.New("cancelled")
		},
	}, logger, nil, gCancel)
	poolCancel.nowFn = func() time.Time { return t0 }
	poolCancel.SetUnderlayBaselineMS(120.0)
	poolCancel.workers[0].setState(TunnelHealthy)
	poolCancel.workers[1].setState(TunnelHealthy)
	poolCancel.workers[0].SetEWMARTT(850 * time.Millisecond)
	poolCancel.workers[1].SetEWMARTT(950 * time.Millisecond)
	poolCancel.CheckSlowLaneEviction(t0)
	poolCancel.nowFn = func() time.Time { return t0.Add(31 * time.Second) }
	poolCancel.CheckSlowLaneEviction(t0.Add(31 * time.Second))
	<-bootStarted
	poolCancel.Close()
	if snap := gCancel.Snapshot(); snap.CallsLast5Min != 0 || snap.RefundedPreNetwork < 1 {
		t.Fatalf("FI-01 expected pre-network reservation refunded on mid-boot cancel, got %+v", snap)
	}

	// Common-mode slow shadow (900ms) discard + 5m anti-storm proof.
	gCM := NewGitHubGuard(cfg, logger, nil)
	now := t0
	var mu sync.Mutex
	getNow := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advNow := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	gCM.nowFn = getNow

	var spawns atomic.Int32
	poolCM := NewTunnelPool(cfg, SupervisorDeps{
		GitHubGuard:            gCM,
		PortInspector:          &mockPortInspector{},
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 5 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawns.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 900 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			_, _ = ProbeSOCKS5MicroPayload(ctx, relaySlow.Addr(), target, timeout)
			return 900 * time.Millisecond, nil
		},
	}, logger, nil, gCM)
	poolCM.nowFn = getNow
	poolCM.shadowPortAllocFn = func() (uint16, error) { return relaySlow.Port(), nil }
	poolCM.SetUnderlayBaselineMS(120.0)
	poolCM.workers[0].setState(TunnelHealthy)
	poolCM.workers[1].setState(TunnelHealthy)
	poolCM.workers[0].SetEWMARTT(850 * time.Millisecond)
	poolCM.workers[1].SetEWMARTT(950 * time.Millisecond)

	poolCM.CheckSlowLaneEviction(getNow())
	advNow(31 * time.Second)
	poolCM.CheckSlowLaneEviction(getNow())
	for i := 0; i < 100 && (poolCM.PoolSnapshot().ShadowOverlapActive || gCM.Snapshot().TotalAllowed == 0); i++ {
		time.Sleep(15 * time.Millisecond)
	}
	advNow(4 * time.Minute)
	poolCM.CheckSlowLaneEviction(getNow())
	advNow(35 * time.Second)
	poolCM.CheckSlowLaneEviction(getNow())
	time.Sleep(60 * time.Millisecond)

	if spawns.Load() != 1 || poolCM.PoolSnapshot().SlowLaneEvictions != 0 {
		t.Fatalf("IT-02 common-mode shadow storm/eviction bug: spawns=%d evictions=%d",
			spawns.Load(), poolCM.PoolSnapshot().SlowLaneEvictions)
	}
	poolCM.Close()
	_ = logger.Close()
	relaySlow.Stop()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT-03 + FI-04: Fast soft-diversion (<=45s) under trickle shield + 2-fail underlay flicker immunity + Sticky mode.
func TestStage1_IT03_FullStackFastSoftDiversionTrickleShield(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it03.log"))
	if err != nil {
		t.Fatalf("IT-03 logger: %v", err)
	}
	defer logger.Close()

	relay1 := startFaultRelayServer(t, 10*time.Millisecond, relayModeValidTLS)
	defer relay1.Stop()
	relay2 := startFaultRelayServer(t, 40*time.Millisecond, relayModeValidTLS)
	defer relay2.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	defer pool.Close()
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[1] = NewTunnelInstance("tunnel-2", relay2.Port(), cfg, SupervisorDeps{}, logger, nil, nil)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	// Pin sticky anchor initially to tunnel-2, then degrade tunnel-2 to 1100ms!
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(190 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT-03 proxy.Start: %v", err)
	}

	trickleConn := dialProxyEchoStream(t, proxyAddr, []byte("TRICKLE-INIT"))
	now := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)
	pool.workers[1].SetEWMARTT(1100 * time.Millisecond)
	pool.workers[1].RecordWANBytesAt(200, now)
	pool.workers[1].RecordProbeSuccess(now)

	// t=0 -> t=21s: soft-diversion MUST trigger <= 45s while trickleConn stays alive!
	pool.CheckSlowLaneEviction(now)
	ev := pool.CheckSlowLaneEviction(now.Add(21 * time.Second))
	if ev != 0 || !pool.workers[1].IsSlowLaneDegraded() {
		t.Fatalf("IT-03 expected soft-diversion without hard eviction: ev=%d slow=%v", ev, pool.workers[1].IsSlowLaneDegraded())
	}
	// FI-04: 2 transient underlay probe errors (<3 threshold) MUST NOT clear slowLaneDegraded!
	pool.recordUnderlayFailure()
	pool.recordUnderlayFailure()
	pool.CheckSlowLaneEviction(now.Add(26 * time.Second))
	if !pool.workers[1].IsSlowLaneDegraded() {
		t.Fatal("IT-03/FI-04 2 transient underlay probe errors cleared slowLaneDegraded")
	}

	// 20/20 new Sticky connections through ProxyServer MUST route to relay1 (tunnel-1).
	beforeR2 := relay2.totalConns.Load()
	beforeR1 := relay1.totalConns.Load()
	for i := 0; i < 20; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("FAST-FLOW-%d", i)))
		_ = c.Close()
	}
	if relay1.totalConns.Load()-beforeR1 != 20 || relay2.totalConns.Load() != beforeR2 {
		t.Fatalf("IT-03 expected 20/20 new flows on relay1 and 0 on relay2: r1Delta=%d r2Delta=%d",
			relay1.totalConns.Load()-beforeR1, relay2.totalConns.Load()-beforeR2)
	}

	// Pre-existing trickle stream on tunnel-2 completes with 0 forced drops!
	if _, err := trickleConn.Write([]byte("TRICKLE-200B")); err != nil {
		t.Fatalf("IT-03 trickle write failed: %v", err)
	}
	got := make([]byte, len("TRICKLE-200B"))
	if _, err := io.ReadFull(trickleConn, got); err != nil {
		t.Fatalf("IT-03 trickle read failed: %v", err)
	}
	_ = trickleConn.Close()
	if relay2.abruptResets.Load() != 0 {
		t.Fatalf("IT-03 expected 0 abrupt resets on relay2 trickle stream, got %d", relay2.abruptResets.Load())
	}

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	relay1.Stop()
	relay2.Stop()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT-04 + FI-05 + FI-06 + FI-07 + FI-10: GitHubGuard contention, post-spawn commit, 403/429, stop defer, cache concurrency.
func TestStage1_IT04_FullStackGuardContentionPreNetRefundAndStop(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it04.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT-04 logger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = 0
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	cfg.StopOnExit = true
	cfg.PreflightNetHygiene = false
	cfg.CodespaceCachePath = filepath.Join(dir, "cache_it04.json")

	// FI-10: 20 goroutines concurrent CodespaceStateCache.Set.
	cache := NewCodespaceStateCache("it04-space", cfg.CodespaceCachePath)
	var cwg sync.WaitGroup
	var cacheErrs atomic.Int32
	for gIdx := 0; gIdx < 20; gIdx++ {
		cwg.Add(1)
		go func(id int) {
			defer cwg.Done()
			for j := 0; j < 5; j++ {
				if err := cache.Set("Available"); err != nil {
					cacheErrs.Add(1)
				}
			}
		}(gIdx)
	}
	cwg.Wait()
	if cacheErrs.Load() != 0 {
		t.Fatalf("IT-04/FI-10 concurrent cache errors=%d", cacheErrs.Load())
	}

	var stopCalls atomic.Int32
	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_it04.json"),
		CachePath:        cfg.CodespaceCachePath,
		SnapshotInterval: 40 * time.Millisecond,
		OpenLogger:       func(c Config) (*EventLogger, error) { return logger, nil },
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			return `{"codespaces":[{"name":"it04-space","state":"Available","owner":{"login":"tester"},"machine":{"name":"basic","cpus":2,"memory_in_bytes":8589934592}}]}`, "", 0, nil
		},
	})
	ctrl.Start()

	g := ctrl.Guard()
	g.SetSinks(logger, nil)
	now := time.Date(2026, 12, 8, 14, 45, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	// 1. 6 pre-network NewJob failures -> 0 tokens burned, 6 refunded.
	ti := NewTunnelInstance("tunnel-1", 1081, cfg, SupervisorDeps{
		GitHubGuard:   g,
		PortInspector: &mockPortInspector{},
		NewJob:        func() (ProcessJob, error) { return nil, errors.New("pre_net_job_err") },
	}, logger, nil, g)
	for i := 0; i < 6; i++ {
		_, _, _, _ = ti.BootAndQualify(context.Background(), nil, nil)
	}
	if snap := g.Snapshot(); snap.CallsLast5Min != 0 || snap.RefundedPreNetwork != 6 {
		t.Fatalf("IT-04 expected 0 burned and 6 pre-net refunds, got %+v", snap)
	}

	// 2. FI-06: 1 post-spawn readiness failure -> stays committed (CallsLast5Min == 1).
	tiPost := NewTunnelInstance("tunnel-1", 1081, Config{
		CodespaceName:         cfg.CodespaceName,
		BootTimeout:           50 * time.Millisecond,
		ProbeTimeout:          20 * time.Millisecond,
		BootQualityMaxRetries: 0,
	}, SupervisorDeps{
		GitHubGuard:   g,
		PortInspector: &mockPortInspector{},
		NewJob:        func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay: 10 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 0, errors.New("post_spawn_timeout")
		},
	}, logger, nil, g)
	_, _, _, _ = tiPost.BootAndQualify(context.Background(), nil, nil)
	if snap := g.Snapshot(); snap.CallsLast5Min != 1 || snap.RefundedPreNetwork != 6 {
		t.Fatalf("IT-04/FI-06 expected 1 committed post-spawn and 6 refunded, got %+v", snap)
	}

	// 3. FI-05: Flood GuardClassOptional via SessionController until denied, then run Recovery eviction -> succeeds!
	for i := 0; i < 20; i++ {
		r, _, _ := g.Reserve("ui_quota_codespaces", GuardClassOptional)
		if r == nil {
			break
		}
		r.Commit()
	}
	if rOpt, _, why := g.Reserve("ui_quota_codespaces", GuardClassOptional); rOpt != nil || why != "optional_reserve_5m" {
		t.Fatalf("IT-04/FI-05 expected optional_reserve_5m, got rOpt=%v why=%q", rOpt, why)
	}
	pool := NewTunnelPool(cfg, SupervisorDeps{GitHubGuard: g}, logger, nil, g)
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(1200 * time.Millisecond)
	pool.CheckSlowLaneEviction(now)
	if ev := pool.CheckSlowLaneEviction(now.Add(31 * time.Second)); ev != 1 {
		t.Fatalf("IT-04/FI-05 recovery eviction starved by optional quota! ev=%d", ev)
	}
	if res := pool.workers[1].TakePendingEvictReservation(); res != nil {
		res.Commit()
	}

	// 4. FI-07: 403 policy sets 0s cooldown; 429 Retry-After: 600 sets exact 600s, UI shows "cooldown", ordered stop defers!
	cls403, cd403 := g.RecordFailure("HTTP 403: access forbidden by policy")
	if cls403 != FailureAuthOrPolicy || cd403 != 0 {
		t.Fatalf("IT-04/FI-07 403 policy misclassified: cls=%s cd=%s", cls403, cd403)
	}
	cls429, cd429 := g.RecordFailure("HTTP 429 Too Many Requests\nRetry-After: 600\n")
	if cls429 != FailureAPIRateLimit || cd429 != 600*time.Second {
		t.Fatalf("IT-04/FI-07 429 Retry-After:600 got cls=%s cd=%s", cls429, cd429)
	}
	ctrl.publishSnapshotNow()
	uiSnap := ctrl.Snapshot()
	if uiSnap.GuardThrottleWindow != "cooldown" {
		t.Fatalf("IT-04 expected GuardThrottleWindow=cooldown, got %q", uiSnap.GuardThrottleWindow)
	}

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		GitHubGuard:   g,
		PortInspector: &mockPortInspector{},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCalls.Add(1)
			return 0, "", nil
		},
	})
	sup.everHealthy.Store(true)
	sup.executeOrderedShutdown()
	if stopCalls.Load() != 0 {
		t.Fatalf("IT-04 expected 0 StopCodespace calls during 600s cooldown, got %d", stopCalls.Load())
	}

	pool.Close()
	ctrl.ShutdownAndWait(3 * time.Second)

	raw, _ := os.ReadFile(logPath)
	if !containsAll(string(raw), "CODESPACE_STOP_DEFERRED_COOLDOWN", "GITHUB_API_REFUNDED_PRE_NETWORK") {
		t.Fatalf("IT-04 missing expected guard audit events in log:\n%s", string(raw))
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT-05 + FI-08 + FI-09: Middlebox garbage/HTTP/TLS-Alert/ServerHello probe validation + non-destructive log rotation.
func TestStage1_IT05_FullStackTLSProbeRejectionAndSafeLogRotation(t *testing.T) {
	baseG := runtime.NumGoroutine()

	relay := startFaultRelayServer(t, 5*time.Millisecond, relayModeOneByteGarbage)
	defer relay.Stop()

	if _, err := ProbeSOCKS5MicroPayload(context.Background(), relay.Addr(), "1.1.1.1:443", 300*time.Millisecond); err == nil {
		t.Fatal("IT-05/FI-08 expected 1-byte 'X' rejected")
	}
	relay.SetMode(relayModeHTTPPlaintext)
	if _, err := ProbeSOCKS5MicroPayload(context.Background(), relay.Addr(), "1.1.1.1:443", 300*time.Millisecond); err == nil {
		t.Fatal("IT-05/FI-08 expected HTTP plaintext rejected")
	}
	relay.SetMode(relayModeTLSAlert)
	if _, out, err := ProbeSOCKS5MicroPayloadWithOutcome(context.Background(), relay.Addr(), "1.1.1.1:443", 300*time.Millisecond); err != nil || out != TLSProbeAlert {
		t.Fatalf("IT-05/FI-08 expected TLSAlert accepted & tagged, out=%s err=%v", out, err)
	}
	relay.SetMode(relayModeValidTLS)
	if _, out, err := ProbeSOCKS5MicroPayloadWithOutcome(context.Background(), relay.Addr(), "1.1.1.1:443", 300*time.Millisecond); err != nil || out != TLSProbeServerHello {
		t.Fatalf("IT-05/FI-08 expected TLSServerHello accepted & tagged, out=%s err=%v", out, err)
	}

	// FI-09: Write 200 records, fail OpenFile, then fail gzip, then recover orphan .stage cleanly.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it05.log")
	archDir := filepath.Join(dir, "archive")
	logger, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archDir,
		RotateBytes:     1 << 20,
		MaxArchiveBytes: 32 << 20,
	})
	if err != nil {
		t.Fatalf("IT-05 logger: %v", err)
	}
	defer logger.Close()
	for i := 0; i < 200; i++ {
		logger.Log("IT05_RECORD", map[string]any{"idx": i})
	}
	_ = logger.FlushSync()
	beforeLines := countLinesInFile(t, logPath)
	if beforeLines < 200 {
		t.Fatalf("IT-05 expected >= 200 lines before rotation fault, got %d", beforeLines)
	}

	openFault := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		return nil, errors.New("injected open fault")
	}
	logger.openFileFn.Store(&openFault)
	if err := logger.RotateNow(); err == nil {
		t.Fatal("IT-05 expected RotateNow error on OpenFile fault")
	}
	logger.openFileFn.Store(nil)
	compressFault := func(stagingPath, gzTmpPath string) (int64, error) {
		return 0, errors.New("injected gzip fault")
	}
	logger.compressFn.Store(&compressFault)
	if err := logger.RotateNow(); err == nil {
		t.Fatal("IT-05 expected RotateNow error on gzip fault")
	}
	_ = logger.Close()
	relay.Stop()

	stages, _ := filepath.Glob(filepath.Join(archDir, "*.stage"))
	if len(stages) == 0 {
		t.Fatal("IT-05/FI-09 expected .stage preserved after gzip fault")
	}
	// Restart logger to trigger orphan .stage recovery and verify all 200 records survived!
	loggerRec, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archDir,
		RotateBytes:     16 * 1024,
		MaxArchiveBytes: 32 << 20,
	})
	if err != nil {
		t.Fatalf("IT-05 recovery logger: %v", err)
	}
	_ = loggerRec.FlushSync()
	_ = loggerRec.Close()

	exportPath := filepath.Join(dir, "export.jsonl")
	stats, err := ExportRecentLogsFromDisk(logPath, archDir, exportPath, 500)
	if err != nil {
		t.Fatalf("IT-05 ExportRecentLogsFromDisk: %v", err)
	}
	if stats.LinesExported < 200 {
		t.Fatalf("IT-05 expected >= 200 surviving log lines after fault recovery, got %d", stats.LinesExported)
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

func countLinesInFile(t *testing.T, p string) int {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
	}
	return n
}

// IT-06: Stage 3 WebView2 snapshot IPC contract + untouched Stage 3 WebView2 SHA-256 preservation.
func TestStage1_IT06_Stage3WebView2SnapshotAndBuildIntegrity(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GitHubMaxCallsPer5Min = 2
	cfg.GitHubMaxCallsPerHour = 2 // tight hourly cap to test 1h window surfacing
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_it06.json"),
		CachePath:        filepath.Join(dir, "cache_it06.json"),
		SnapshotInterval: 50 * time.Millisecond,
	})
	ctrl.Start()

	g := ctrl.Guard()
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }
	_, _, _ = g.TryAllow("boot_1")
	_, _, _ = g.TryAllow("boot_2")

	ctrl.publishSnapshotNow()
	snap := ctrl.Snapshot()
	ipc := BuildSnapshotIPC(snap)
	rawJSON, err := json.Marshal(ipc)
	if err != nil {
		t.Fatalf("IT-06 Marshal IPC: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		t.Fatalf("IT-06 Unmarshal IPC: %v", err)
	}
	for _, key := range []string{
		"guardThrottleWindow", "guardThrottleWaitMs", "guardThrottleReason",
		"routingProfile", "stickyAnchorId",
		"timerActive", "timerRemainingSec", "timerAction",
	} {
		if _, ok := m[key]; !ok {
			t.Fatalf("IT-06 missing expected Stage 3 / Stage 1 IPC JSON field %q in %s", key, string(rawJSON))
		}
	}
	if m["guardThrottleWindow"] != "1h" {
		t.Fatalf("IT-06 expected guardThrottleWindow=\"1h\", got %v", m["guardThrottleWindow"])
	}

	// Verify "spacing" window surfaces when min_call_spacing denies a rapid call.
	cfgSpacing := DefaultConfig()
	cfgSpacing.LocalPort = 0
	cfgSpacing.GitHubMinCallSpacing = 2 * time.Second
	ctrlSpacing := NewSessionController(cfgSpacing, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_it06_sp.json"),
		CachePath:        filepath.Join(dir, "cache_it06_sp.json"),
		SnapshotInterval: 50 * time.Millisecond,
	})
	ctrlSpacing.Start()
	gs := ctrlSpacing.Guard()
	gs.nowFn = func() time.Time { return now }
	_, _, _ = gs.TryAllow("sp_1")
	if ok, _, why := gs.TryAllow("sp_2"); ok || why != "min_call_spacing" {
		t.Fatalf("IT-06 expected min_call_spacing denial, got ok=%v why=%q", ok, why)
	}
	ctrlSpacing.publishSnapshotNow()
	ipcSpacing := BuildSnapshotIPC(ctrlSpacing.Snapshot())
	if ipcSpacing.GuardThrottleWindow != "spacing" || ipcSpacing.GuardThrottleReason != "min_call_spacing" {
		t.Fatalf("IT-06 expected GuardThrottleWindow=\"spacing\", got window=%q reason=%q",
			ipcSpacing.GuardThrottleWindow, ipcSpacing.GuardThrottleReason)
	}
	ctrlSpacing.ShutdownAndWait(3 * time.Second)

	ctrl.ShutdownAndWait(3 * time.Second)

	// Verify Stage 3 WebView2 files that MUST remain byte-for-byte untouched match baseline SHA-256 manifest.
	manifestRaw, err := os.ReadFile(filepath.Join("artifacts", "stage1_baseline_sha256.json"))
	if err != nil {
		t.Fatalf("IT-06 read baseline manifest: %v", err)
	}
	var baseline map[string]string
	if err := json.Unmarshal(manifestRaw, &baseline); err != nil {
		t.Fatalf("IT-06 parse baseline manifest: %v", err)
	}
	protectedFiles := []string{
		"webview2_windows.go",
		"ui_assets/index.html",
		"ui_assets/tokens.css",
		"ui_assets/app.js",
		"ui_assets/boot.js",
		"ui_assets/bridge.js",
		"ui_assets/components/sheet.js",
		"ui_assets/tabs/account.js",
		"ui_assets/tabs/help.js",
		"ui_assets/tabs/terminal.js",
		"assets/netshaper.ico",
		"resource_windows_amd64.syso",
	}
	for _, rel := range protectedFiles {
		wantHash, ok := baseline[rel]
		if !ok {
			wantHash, ok = baseline[strings.ReplaceAll(rel, "/", "\\")]
		}
		if !ok {
			t.Fatalf("IT-06 baseline manifest missing %s", rel)
		}
		data, err := os.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			t.Fatalf("IT-06 read protected file %s: %v", rel, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			t.Fatalf("IT-06 protected Stage 3 UI file %s was modified! want=%s got=%s", rel, wantHash, gotHash)
		}
	}
	_ = strings.TrimSpace("")
	assertStage1NoGoroutineLeak(t, baseG)
}
