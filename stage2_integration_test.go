package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// Programmable Stage 2 fault modes for real loopback TCP/SOCKS5/TLS integration tests.
type stage2FaultMode int32

const (
	ModeValidEchoAndTLS stage2FaultMode = iota
	ModeSOCKSOnlyBlackhole
	ModePostSOCKSUpstreamRST
	ModeFlakySlowBoot
	ModeDynamicPMTUTrigger
	ModeOneByteGarbageTLS
)

type stage2FaultRelay struct {
	ln        net.Listener
	mode      atomic.Int32
	latencyNS atomic.Int64

	totalConns  atomic.Int64
	probeCount  atomic.Int64
	microCount  atomic.Int64
	abruptReset atomic.Int64

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup
}

func startStage2FaultRelay(t *testing.T, latency time.Duration, mode stage2FaultMode) *stage2FaultRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stage2FaultRelay listen: %v", err)
	}
	r := &stage2FaultRelay{
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
	}
	r.latencyNS.Store(latency.Nanoseconds())
	r.mode.Store(int32(mode))
	r.wg.Add(1)
	go r.acceptLoop()
	return r
}

func (r *stage2FaultRelay) Addr() string { return r.ln.Addr().String() }
func (r *stage2FaultRelay) Port() uint16 { return uint16(r.ln.Addr().(*net.TCPAddr).Port) }
func (r *stage2FaultRelay) SetMode(m stage2FaultMode) {
	r.mode.Store(int32(m))
}
func (r *stage2FaultRelay) SetLatency(d time.Duration) {
	r.latencyNS.Store(d.Nanoseconds())
}

func (r *stage2FaultRelay) Stop() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	_ = r.ln.Close()
	r.mu.Lock()
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *stage2FaultRelay) acceptLoop() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		if r.closed.Load() {
			r.mu.Unlock()
			_ = c.Close()
			return
		}
		r.conns[c] = struct{}{}
		r.mu.Unlock()
		r.wg.Add(1)
		go r.handleConn(c)
	}
}

func (r *stage2FaultRelay) handleConn(c net.Conn) {
	defer r.wg.Done()
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
		_ = c.Close()
	}()

	connIdx := r.totalConns.Add(1)
	mode := stage2FaultMode(r.mode.Load())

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
		var lnB [1]byte
		if _, err := io.ReadFull(c, lnB[:]); err != nil {
			return
		}
		rest := make([]byte, int(lnB[0])+2)
		if _, err := io.ReadFull(c, rest); err != nil {
			return
		}
	case 0x04:
		var rest [18]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return
		}
	}

	if lat := time.Duration(r.latencyNS.Load()); lat > 0 {
		time.Sleep(lat)
	}

	// In ModeFlakySlowBoot, drop the 2nd readiness probe (#2 of 5) with a TCP RST before reply.
	if mode == ModeFlakySlowBoot && connIdx == 2 {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}

	// Send the 10-byte SOCKS5 CONNECT reply (12 bytes total downstream).
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	buf := make([]byte, 4096)
	if mode == ModeSOCKSOnlyBlackhole {
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}

	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	if mode == ModePostSOCKSUpstreamRST || mode == ModeDynamicPMTUTrigger {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		r.abruptReset.Add(1)
		return
	}

	if n >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
		mc := r.microCount.Add(1)
		if mode == ModeOneByteGarbageTLS {
			_, _ = c.Write([]byte("X"))
			return
		}
		if mode == ModeFlakySlowBoot && mc == 1 {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return
		}
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
		return
	}

	if _, err := c.Write(buf[:n]); err != nil {
		return
	}
	for {
		m, rerr := c.Read(buf)
		if m > 0 {
			if _, werr := c.Write(buf[:m]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func assertStage2NoGoroutineLeak(t *testing.T, baseG int) {
	t.Helper()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT2-01 (FI2-01 + FI2-02): Full-stack ProxyServer -> TunnelPool shadow promotion race
// (concurrent child_exit) + ActivePorts() shutdown port sweep + goroutine leak guard.
func TestStage2_IT01_ShadowPromotionRaceAndActivePortsSweep(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it2_01.log")
	metricsPath := filepath.Join(dir, "it2_01_metrics.ndjson")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT2-01 logger: %v", err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(metricsPath, logger.SessionID())
	if err != nil {
		t.Fatalf("IT2-01 metrics: %v", err)
	}
	defer metrics.Close()

	relay1 := startStage2FaultRelay(t, 5*time.Millisecond, ModeValidEchoAndTLS)
	defer relay1.Stop()
	relay2 := startStage2FaultRelay(t, 5*time.Millisecond, ModeValidEchoAndTLS)
	defer relay2.Stop()
	shadowRelay := startStage2FaultRelay(t, 5*time.Millisecond, ModeValidEchoAndTLS)
	defer shadowRelay.Stop()

	inspector := &mockPortInspector{
		listeners: []TCPListenerEntry{
			{Port: shadowRelay.Port(), PID: 77441},
		},
		images: map[uint32]string{77441: "gh.exe"},
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 100 * time.Millisecond
	cfg.ShadowOverlapCooldown = 5 * time.Minute
	cfg.SlowLaneDrainGrace = 150 * time.Millisecond
	cfg.ProbeInterval = 60 * time.Second
	cfg.UnderlayProbeInterval = 60 * time.Second
	cfg.BackoffMin = 50 * time.Millisecond
	cfg.BackoffMax = 100 * time.Millisecond
	cfg.HandoverMonitorEnabled = false

	g := NewGitHubGuard(cfg, logger, metrics)
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	advNow := func(d time.Duration) { nowMu.Lock(); now = now.Add(d); nowMu.Unlock() }
	g.nowFn = getNow

	var spawns atomic.Int32
	var cmdMu sync.Mutex
	var w2Cmd *exec.Cmd
	var killedW2 atomic.Bool

	deps := SupervisorDeps{
		GitHubGuard:            g,
		Metrics:                metrics,
		PortInspector:          inspector,
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          5 * time.Millisecond,
		BootQualitySampleDelay: 2 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			n := spawns.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if n == 2 {
				cmdMu.Lock()
				w2Cmd = cmd
				cmdMu.Unlock()
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			return 180 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5MicroPayload(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			if addr == shadowRelay.Addr() && killedW2.CompareAndSwap(false, true) {
				cmdMu.Lock()
				wc := w2Cmd
				cmdMu.Unlock()
				if wc != nil && wc.Process != nil {
					_ = wc.Process.Kill()
				}
			}
			return 180 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, metrics, g)
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) { return shadowRelay.Port(), nil }
	pool.workers[1].port = relay2.Port()
	pool.workers[1].addr = relay2.Addr()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("IT2-01 pool.Start: %v", err)
	}
	waitUntil(t, 4*time.Second, "IT2-01 both workers healthy", func() bool {
		return pool.HealthyCount() == 2
	})

	proxy := NewPooledProxyServer(cfg, pool, logger, metrics)
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT2-01 proxy.Start: %v", err)
	}

	liveConns := make([]net.Conn, 0, 2)
	for i := 0; i < 2; i++ {
		liveConns = append(liveConns, dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT2-01-LIVE-%d", i))))
	}

	oldW2 := pool.workers[1]
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	oldW2.SetEWMARTT(950 * time.Millisecond)

	pool.CheckSlowLaneEviction(getNow())
	advNow(200 * time.Millisecond)
	pool.CheckSlowLaneEviction(getNow())

	waitUntil(t, 4*time.Second, "IT2-01 shadow adopted after concurrent child_exit", func() bool {
		snap := pool.PoolSnapshot()
		return !snap.ShadowOverlapActive && snap.SlowLaneEvictions >= 1 && pool.workers[1] != oldW2 && pool.workers[1].State() == TunnelHealthy
	})

	// Hold brief window to verify 0 duplicate spawns on slot 1.
	time.Sleep(120 * time.Millisecond)
	if spawns.Load() != 3 {
		t.Fatalf("IT2-01 expected 3 spawns (0 duplicates), got %d", spawns.Load())
	}

	for i, c := range liveConns {
		msg := []byte(fmt.Sprintf("IT2-01-POST-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("IT2-01 live stream %d write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("IT2-01 live stream %d echo: got=%q err=%v", i, got, err)
		}
		_ = c.Close()
	}

	// Verify ActivePorts() contains shadowRelay.Port() before ordered shutdown.
	hasShadowPort := false
	for _, p := range pool.ActivePorts() {
		if p == shadowRelay.Port() {
			hasShadowPort = true
			break
		}
	}
	if !hasShadowPort {
		t.Fatalf("IT2-01 ActivePorts() missing shadowPort=%d: %v", shadowRelay.Port(), pool.ActivePorts())
	}

	sup := NewSupervisor(cfg, logger, deps)
	sup.poolMu.Lock()
	sup.activePool = pool
	sup.poolMu.Unlock()
	sup.proxyMu.Lock()
	sup.activeProxy = proxy
	sup.activeProxyPtr.Store(proxy)
	sup.proxyMu.Unlock()
	cancel()
	sup.executeOrderedShutdown()

	foundTermed := false
	for _, pid := range inspector.TerminatedCopy() {
		if pid == 77441 {
			foundTermed = true
			break
		}
	}
	if !foundTermed {
		t.Fatalf("IT2-01 expected CleanTargetPorts to sweep shadowPort=%d (pid 77441), termed=%v", shadowRelay.Port(), inspector.TerminatedCopy())
	}

	_ = logger.Close()
	_ = metrics.Close()
	relay1.Stop()
	relay2.Stop()
	shadowRelay.Stop()
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-02 (FI2-05 + FI2-06 + FI2-07): Real ProxyServer -> TunnelPool (sticky) under jitter +
// 59s interrupted dwell + 2 transient RSTs (0 flips), then 12 RSTs/blackhole -> <=15s failover & primary_switches incremented.
func TestStage2_IT02_StickyAntiFlapJitterAnd15sBlackholeFailover(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it2_02.log")
	metricsPath := filepath.Join(dir, "it2_02_metrics.ndjson")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT2-02 logger: %v", err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(metricsPath, logger.SessionID())
	if err != nil {
		t.Fatalf("IT2-02 metrics: %v", err)
	}
	defer metrics.Close()

	relay1 := startStage2FaultRelay(t, 5*time.Millisecond, ModeValidEchoAndTLS)
	defer relay1.Stop()
	relay2 := startStage2FaultRelay(t, 5*time.Millisecond, ModeValidEchoAndTLS)
	defer relay2.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"

	now := time.Date(2026, 12, 8, 18, 10, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	setNow := func(tVal time.Time) { nowMu.Lock(); now = tVal; nowMu.Unlock() }

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, metrics, nil)
	pool.nowFn = getNow
	defer pool.Close()
	pool.workers[1] = NewTunnelInstance("tunnel-2", relay2.Port(), cfg, SupervisorDeps{}, logger, metrics, nil)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(230 * time.Millisecond)
	pool.EvaluateRoutingMode(getNow())

	proxy := NewPooledProxyServer(cfg, pool, logger, metrics)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT2-02 proxy.Start: %v", err)
	}

	// FI2-05: 59s interrupted dwell + jitter -> 0 flips.
	pool.workers[0].SetEWMARTT(800 * time.Millisecond)
	pool.workers[1].SetEWMARTT(200 * time.Millisecond)
	pool.EvaluateRoutingMode(now.Add(1 * time.Second))
	pool.EvaluateRoutingMode(now.Add(59 * time.Second))
	pool.workers[0].SetEWMARTT(180 * time.Millisecond)
	pool.EvaluateRoutingMode(now.Add(60 * time.Second))
	pool.workers[0].SetEWMARTT(800 * time.Millisecond)
	pool.EvaluateRoutingMode(now.Add(61 * time.Second))
	pool.EvaluateRoutingMode(now.Add(130 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("IT2-02/FI2-05 expected 0 switches on interrupted dwell, got %d", pool.PrimarySwitches())
	}

	// Restore normal RTTs and inject 2 real transient RSTs on relay1 -> 0 flips!
	setNow(now.Add(135 * time.Second))
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(230 * time.Millisecond)
	relay1.SetMode(ModePostSOCKSUpstreamRST)
	for i := 0; i < 2; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT2-02 transient dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("TRANSIENT-RST-PAYLOAD"))
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 2*time.Second, "IT2-02 2 transient RST outcomes attributed", func() bool {
		return pool.workers[0].AttributableOutcomeCount(getNow()) == 2
	})
	pool.EvaluateRoutingMode(now.Add(140 * time.Second))
	pool.EvaluateRoutingMode(now.Add(160 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("IT2-02/FI2-06 expected 0 switches on 2 transient RSTs, got %d", pool.PrimarySwitches())
	}

	// FI2-07: Inject 12 post-SOCKS5 RSTs on relay1 -> >=20% loss, N>=10 -> <=15s failover to tunnel-2!
	tLoss := now.Add(165 * time.Second)
	setNow(tLoss)
	for i := 0; i < 12; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT2-02 sustained RST dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("SUSTAINED-RST-PAYLOAD"))
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 3*time.Second, "IT2-02 >=10 errors attributed on tunnel-1", func() bool {
		return pool.workers[0].AttributableOutcomeCount(getNow()) >= 10 && pool.workers[0].StreamErrorRate() >= 0.20
	})
	pool.EvaluateRoutingMode(tLoss)
	setNow(tLoss.Add(12 * time.Second))
	pool.EvaluateRoutingMode(tLoss.Add(12 * time.Second))

	if pool.PrimarySwitches() != 1 || pool.PoolSnapshot().StickyAnchorID != "tunnel-2" {
		t.Fatalf("IT2-02/FI2-07 expected failover to tunnel-2 within 12s (<=15s), switches=%d anchor=%q",
			pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}

	// Subsequent traffic through ProxyServer now succeeds cleanly via relay2.
	cOK := dialProxyEchoStream(t, proxyAddr, []byte("IT2-02-FAILOVER-ECHO-OK"))
	_ = cOK.Close()

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	_ = metrics.Close()
	relay1.Stop()
	relay2.Stop()

	rawLog, _ := os.ReadFile(logPath)
	if !containsAll(string(rawLog), "POOL_PRIMARY_SWITCH", "verified_sustained_loss") {
		t.Fatalf("IT2-02 missing POOL_PRIMARY_SWITCH verified_sustained_loss:\n%s", string(rawLog))
	}
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-03 (FI2-08): 16 goroutines AcquireEndpoint vs DrainAndClose + gen bump ->
// 0 draining leases, 0 activeStreams drift.
func TestStage2_IT03_ConcurrentAcquireVsDrainGenCAS(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it2_03.log"))
	if err != nil {
		t.Fatalf("IT2-03 logger: %v", err)
	}
	defer logger.Close()

	relay1 := startStage2FaultRelay(t, 1*time.Millisecond, ModeValidEchoAndTLS)
	defer relay1.Stop()
	relay2 := startStage2FaultRelay(t, 1*time.Millisecond, ModeValidEchoAndTLS)
	defer relay2.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	defer pool.Close()
	pool.workers[1] = NewTunnelInstance("tunnel-2", relay2.Port(), cfg, SupervisorDeps{}, logger, nil, nil)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(100 * time.Millisecond)
	pool.workers[1].SetEWMARTT(120 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT2-03 proxy.Start: %v", err)
	}

	var negativeObserved atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for gIdx := 0; gIdx < 16; gIdx++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				lease, err := pool.AcquireEndpoint(context.Background())
				if err == nil {
					if pool.workers[0].ActiveConns() < 0 || pool.workers[1].ActiveConns() < 0 {
						negativeObserved.Add(1)
					}
					runtime.Gosched()
					lease.Release()
				}
				if id%4 == 0 {
					c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", time.Second)
					if derr == nil {
						_, _ = c.Write([]byte("IT2-03-GEN-CAS-STREAM-PAYLOAD"))
						buf := make([]byte, 32)
						_, _ = c.Read(buf)
						_ = c.Close()
					}
				}
			}
		}(gIdx)
	}

	for i := 0; i < 30; i++ {
		w0 := pool.workers[0]
		w0.DrainAndClose(0)
		w0.stateMu.Lock()
		w0.generation.Add(1)
		w0.activeStreams.Store(0)
		w0.stateMu.Unlock()
		w0.setState(TunnelHealthy)
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wg.Wait()

	// Phase 2: Hold w0 draining and verify 16 goroutines acquire 0 draining leases on w0.
	pool.workers[0].DrainAndClose(0)
	var drainingLeases atomic.Int64
	var wg2 sync.WaitGroup
	for gIdx := 0; gIdx < 16; gIdx++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for i := 0; i < 50; i++ {
				lease, err := pool.AcquireEndpoint(context.Background())
				if err == nil {
					if lease.TunnelID == "tunnel-1" {
						drainingLeases.Add(1)
					}
					lease.Release()
				}
			}
		}()
	}
	wg2.Wait()

	cancel()
	proxy.Stop(true)

	if drainingLeases.Load() != 0 || negativeObserved.Load() != 0 {
		t.Fatalf("IT2-03/FI2-08 race failure: drainingLeases=%d negative=%d", drainingLeases.Load(), negativeObserved.Load())
	}
	if pool.workers[0].ActiveConns() != 0 || pool.workers[1].ActiveConns() != 0 {
		t.Fatalf("IT2-03/FI2-08 activeStreams drift: w0=%d w1=%d",
			pool.workers[0].ActiveConns(), pool.workers[1].ActiveConns())
	}

	pool.Close()
	_ = logger.Close()
	relay1.Stop()
	relay2.Stop()
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-04 (FI2-09 + FI2-10): Real ProxyServer relays ->
// (a) 12B SOCKS5 blackhole + 4 KiB upload = 0 LastWANBytesAt poisoning,
// (b) 12 post-SOCKS5 remote RSTs -> StreamErrorRate >= 0.20,
// (c) 15 client_cancel -> 0 blame.
func TestStage2_IT04_RealProxyWANLivenessAndAttribution(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it2_04.log"))
	if err != nil {
		t.Fatalf("IT2-04 logger: %v", err)
	}
	defer logger.Close()

	relay := startStage2FaultRelay(t, 2*time.Millisecond, ModeSOCKSOnlyBlackhole)
	defer relay.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay.Port()
	cfg.PoolSize = 1

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	defer pool.Close()
	w0 := pool.workers[0]
	w0.setState(TunnelHealthy)
	w0.SetEWMARTT(100 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT2-04 proxy.Start: %v", err)
	}

	// (a) FI2-09: 12B SOCKS5 blackhole + 4 KiB upload -> 0 LastWANBytesAt poisoning.
	cBH, _, err := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
	if err != nil {
		t.Fatalf("IT2-04(a) dialSOCKS5: %v", err)
	}
	if _, err := cBH.Write(makeDeterministicPayload(4096, 11)); err != nil {
		_ = cBH.Close()
		t.Fatalf("IT2-04(a) 4KiB write: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	_ = cBH.Close()
	time.Sleep(40 * time.Millisecond)
	if !w0.LastWANBytesAt().IsZero() || w0.TotalWANBytes() != 0 {
		t.Fatalf("IT2-04(a) 12B blackhole poisoned WAN liveness: last=%v total=%d", w0.LastWANBytesAt(), w0.TotalWANBytes())
	}

	// (c) FI2-10: 15 local client_cancel disconnects on healthy relay -> 0 blame.
	relay.SetMode(ModeValidEchoAndTLS)
	for i := 0; i < 15; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT2-04(c) dial %d: %v", i, derr)
		}
		if i%2 == 0 {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
		_ = c.Close()
	}
	time.Sleep(80 * time.Millisecond)
	if w0.StreamErrorRate() != 0.0 || w0.AttributableErrorsInWindow(time.Now()) != 0 {
		t.Fatalf("IT2-04(c) client_cancel blamed worker: errRate=%.4f errs=%d",
			w0.StreamErrorRate(), w0.AttributableErrorsInWindow(time.Now()))
	}

	// (b) 12 post-SOCKS5 remote RSTs -> StreamErrorRate >= 0.20, N >= 10.
	relay.SetMode(ModePostSOCKSUpstreamRST)
	for i := 0; i < 12; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT2-04(b) dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("POST-SOCKS-RST"))
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 2*time.Second, "IT2-04(b) 12 remote RSTs attributed", func() bool {
		return w0.AttributableOutcomeCount(time.Now()) >= 10 && w0.StreamErrorRate() >= 0.20
	})

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	relay.Stop()
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-05 (FI2-11): Real BootAndQualifyWithReservation -> slow link (650ms + 1 dropped probe +
// 1 dropped micro) = 100% BOOT_QUALITY_PROVISIONAL_ACCEPT (1 API call), dead/"X" = 0%.
func TestStage2_IT05_BootQuorumProvisionalSlowAndDeadReject(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it2_05.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT2-05 logger: %v", err)
	}
	defer logger.Close()

	// Real loopback SOCKS5 relay in ModeFlakySlowBoot (650ms latency + 1 dropped probe + 1 dropped micro-payload).
	slowRelay := startStage2FaultRelay(t, 650*time.Millisecond, ModeFlakySlowBoot)
	defer slowRelay.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = slowRelay.Port()
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 2
	cfg.BootMicroPayloadCheck = true
	cfg.BootFastLaneMaxRTT = 500 * time.Millisecond // forces 2/3 micro-payload quorum check on 650ms link!
	cfg.ProbeTimeout = 4 * time.Second
	cfg.BootTimeout = 10 * time.Second

	g := NewGitHubGuard(cfg, logger, nil)
	tiSlow := NewTunnelInstance("tunnel-1", slowRelay.Port(), cfg, SupervisorDeps{
		GitHubGuard:            g,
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
		ProbeFunc:             ProbeSOCKS5,
		MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
	}, logger, nil, g)

	// Underlay=120ms -> rho ~ 5.4 > 3.5 -> standard gate rejects slow_lane_vs_underlay_baseline,
	// ShouldProvisionalAccept admits provisionally on attempt 1 with 1 API call!
	_, qRep, _, bootErr := tiSlow.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 120.0 })
	tiSlow.TeardownChild()
	if bootErr != nil {
		t.Fatalf("IT2-05 slow flaky link expected provisional admission, got err=%v", bootErr)
	}
	if !qRep.Provisional || g.Snapshot().TotalAllowed != 1 {
		t.Fatalf("IT2-05 expected Provisional=true and 1 API call, got prov=%v calls=%d", qRep.Provisional, g.Snapshot().TotalAllowed)
	}

	// Dead child -> 0% admission.
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := uint16(deadLn.Addr().(*net.TCPAddr).Port)
	_ = deadLn.Close()
	cfgDead := cfg
	cfgDead.BootTimeout = 200 * time.Millisecond
	cfgDead.ProbeTimeout = 150 * time.Millisecond
	cfgDead.BootQualityMaxRetries = 0
	tiDead := NewTunnelInstance("tunnel-dead", deadPort, cfgDead, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		NewJob:        func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay: 5 * time.Millisecond,
		ProbeFunc:     ProbeSOCKS5,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("crash_stderr_255")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
	}, logger, nil, nil)
	if _, _, _, derr := tiDead.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 500.0 }); derr == nil {
		t.Fatal("IT2-05 dead child MUST have 0% admission")
	}

	// "X" garbage -> 0% admission.
	garbageRelay := startStage2FaultRelay(t, 5*time.Millisecond, ModeOneByteGarbageTLS)
	defer garbageRelay.Stop()
	cfgGarb := cfg
	cfgGarb.BootQualityMaxRetries = 0
	tiGarb := NewTunnelInstance("tunnel-garbage", garbageRelay.Port(), cfgGarb, SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          5 * time.Millisecond,
		BootQualitySampleDelay: 2 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc:             ProbeSOCKS5,
		MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
	}, logger, nil, nil)
	if _, _, _, gerr := tiGarb.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 500.0 }); gerr == nil {
		tiGarb.TeardownChild()
		t.Fatal("IT2-05 'X' garbage MUST have 0% admission")
	}
	tiGarb.TeardownChild()

	_ = logger.FlushSync()
	rawLog, _ := os.ReadFile(logPath)
	if !containsAll(string(rawLog), "BOOT_QUALITY_PROVISIONAL_ACCEPT", "BOOT_QUALITY_REJECT_FINAL") {
		t.Fatalf("IT2-05 missing expected boot logs:\n%s", string(rawLog))
	}
	_ = logger.Close()
	slowRelay.Stop()
	garbageRelay.Stop()
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-06 (FI2-12): 20.250.119.72:443 boots with copy_buffer_bytes==8192 in metrics;
// 20.99.88.77:443 triggers WORKER_PMTU576_DYNAMIC_ENABLED mid-session and subsequent ProxyServer relays switch to 8192 bytes.
func TestStage2_IT06_StaticAndDynamicPMTU576CopyBuffer(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "it2_06.log")
	metricsPath := filepath.Join(dir, "it2_06_metrics.ndjson")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("IT2-06 logger: %v", err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(metricsPath, logger.SessionID())
	if err != nil {
		t.Fatalf("IT2-06 metrics: %v", err)
	}
	defer metrics.Close()

	relay1 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer relay1.Stop()
	relay2 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer relay2.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay1.Port()
	cfg.PoolSize = 2
	cfg.PMTU576SafeMode = true
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true

	bootWorker := func(id string, port uint16, wanIP string) *TunnelInstance {
		ti := NewTunnelInstance(id, port, cfg, SupervisorDeps{
			PortInspector:          &mockPortInspector{},
			NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
			BootPollDelay:          5 * time.Millisecond,
			BootQualitySampleDelay: 2 * time.Millisecond,
			LookupWANRemote:        func(uint32) string { return wanIP },
			StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
				cmd := newHelperCmd("sleep_alive")
				cmd.Stderr = stderr
				if err := cmd.Start(); err != nil {
					return nil, err
				}
				return cmd, nil
			},
			ProbeFunc:             ProbeSOCKS5,
			MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
		}, logger, metrics, nil)
		_, _, _, berr := ti.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 120.0 })
		if berr != nil {
			t.Fatalf("IT2-06 boot %s (%s): %v", id, wanIP, berr)
		}
		return ti
	}

	w1 := bootWorker("tunnel-1", relay1.Port(), "20.250.119.72:443")
	w2 := bootWorker("tunnel-2", relay2.Port(), "20.99.88.77:443")
	if !w1.PMTU576Active() {
		t.Fatal("IT2-06 expected 20.250.119.72:443 to boot with PMTU576Active==true")
	}
	if w2.PMTU576Active() {
		t.Fatal("IT2-06 expected 20.99.88.77:443 to boot with PMTU576Active==false")
	}

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, metrics, nil)
	defer pool.Close()
	pool.SetUnderlayBaselineMS(120.0)
	pool.mu.Lock()
	pool.workers[0] = w1
	pool.workers[1] = w2
	pool.workerByID["tunnel-1"] = w1
	pool.workerByID["tunnel-2"] = w2
	pool.mu.Unlock()

	proxy := NewPooledProxyServer(cfg, pool, logger, metrics)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT2-06 proxy.Start: %v", err)
	}

	// Route 1 stream exclusively via w1 (20.250.119.72:443) -> copy_buffer_bytes == 8192.
	w2.setState(TunnelDegraded)
	c1 := dialProxyEchoStream(t, proxyAddr, []byte("IT2-06-STATIC-PMTU576"))
	_ = c1.Close()

	// Route 1 stream exclusively via w2 (20.99.88.77:443) -> copy_buffer_bytes == 16384.
	w1.setState(TunnelDegraded)
	w2.setState(TunnelHealthy)
	c2 := dialProxyEchoStream(t, proxyAddr, []byte("IT2-06-BEFORE-DYNAMIC"))
	_ = c2.Close()

	// Trigger >=3 remote RSTs on w2 via ModeDynamicPMTUTrigger -> flips w2.PMTU576Active() == true!
	relay2.SetMode(ModeDynamicPMTUTrigger)
	for i := 0; i < 4; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT2-06 dynamic trigger dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("DYNAMIC-PMTU-TRIGGER"))
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 2*time.Second, "IT2-06 w2 dynamic PMTU576 enabled", func() bool {
		return w2.PMTU576Active()
	})

	// Restore relay2 to valid echo and send a stream via w2 -> subsequent relay MUST use 8192 bytes!
	relay2.SetMode(ModeValidEchoAndTLS)
	c3 := dialProxyEchoStream(t, proxyAddr, []byte("IT2-06-AFTER-DYNAMIC"))
	_ = c3.Close()

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	_ = metrics.Close()
	relay1.Stop()
	relay2.Stop()

	rawLog, _ := os.ReadFile(logPath)
	if !containsAll(string(rawLog), "WORKER_PMTU576_DYNAMIC_ENABLED") {
		t.Fatalf("IT2-06 missing WORKER_PMTU576_DYNAMIC_ENABLED in log:\n%s", string(rawLog))
	}

	rawMetrics, _ := os.ReadFile(metricsPath)
	var sawT1_8192, sawT2_16384, sawT2_8192 bool
	for _, line := range strings.Split(strings.TrimSpace(string(rawMetrics)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if stream, _ := rec["stream"].(string); stream != "conn" {
			continue
		}
		data, _ := rec["data"].(map[string]any)
		if data == nil {
			continue
		}
		tid, _ := data["tunnel_id"].(string)
		cb, _ := data["copy_buffer_bytes"].(float64)
		if tid == "tunnel-1" && cb == 8192 {
			sawT1_8192 = true
		}
		if tid == "tunnel-2" && cb == 16384 {
			sawT2_16384 = true
		}
		if tid == "tunnel-2" && cb == 8192 {
			sawT2_8192 = true
		}
	}
	if !sawT1_8192 || !sawT2_16384 || !sawT2_8192 {
		t.Fatalf("IT2-06 copy_buffer_bytes transition check failed: t1_8k=%v t2_16k=%v t2_8k=%v\n%s",
			sawT1_8192, sawT2_16384, sawT2_8192, string(rawMetrics))
	}
	assertStage2NoGoroutineLeak(t, baseG)
}

// IT2-07: Stage 1 + Stage 3 UI preservation gate (verifies 15 untouched protected UI files against
// artifacts/stage2_baseline_sha256.json and DefaultPoolSize==3; ui_bridge.go, ui_assets/shell.css,
// and ui_assets/tabs/home.js are scoped Stage 3 dynamic 3-card UI updates).
func TestStage2_IT07_Stage1AndStage3UIPreservationGate(t *testing.T) {
	baseG := runtime.NumGoroutine()
	if DefaultPoolSize != 3 {
		t.Fatalf("IT2-07 scope guard violated: DefaultPoolSize=%d, want 3", DefaultPoolSize)
	}

	manifestRaw, err := os.ReadFile(filepath.Join("artifacts", "stage2_baseline_sha256.json"))
	if err != nil {
		t.Fatalf("IT2-07 read stage2_baseline_sha256.json: %v", err)
	}
	var baseline map[string]string
	if err := json.Unmarshal(manifestRaw, &baseline); err != nil {
		t.Fatalf("IT2-07 parse stage2_baseline_sha256.json: %v", err)
	}

	protectedUIFiles := []string{
		"webview2_windows.go",
		"ui_assets.go",
		"ui_unix.go",
		"ui_windows.go",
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

	for _, rel := range protectedUIFiles {
		wantHash, ok := baseline[rel]
		if !ok {
			wantHash, ok = baseline[strings.ReplaceAll(rel, "/", "\\")]
		}
		if !ok {
			t.Fatalf("IT2-07 baseline manifest missing %s", rel)
		}
		data, err := os.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			t.Fatalf("IT2-07 read %s: %v", rel, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			t.Fatalf("IT2-07 protected UI file %s modified! want=%s got=%s", rel, wantHash, gotHash)
		}
	}
	assertStage2NoGoroutineLeak(t, baseG)
}
