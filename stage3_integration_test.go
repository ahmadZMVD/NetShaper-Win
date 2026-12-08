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

// IT3-01 (FI3-01 + FI3-02): Pool=3 staggered cold-start (t1 < t2 < t3, TotalThrottled==0,
// ActivePorts contains all 3 ports, 60/60 proxied flows succeed), plus FI3-02 mid-stagger
// Close() cancellation (tunnel-3 never spawns, 0 leaked goroutines, 0 uncommitted reservations).
func TestStage3_IT01_Pool3StaggeredBootAnd3WayP2C(t *testing.T) {
	t.Run("FI3-01_StaggeredBootAnd3WayP2C", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		dir := t.TempDir()
		logger, err := NewEventLogger(filepath.Join(dir, "it3_01_a.log"))
		if err != nil {
			t.Fatalf("IT3-01 logger: %v", err)
		}
		defer logger.Close()

		r1 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
		defer r1.Stop()
		r2 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
		defer r2.Stop()
		r3 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
		defer r3.Stop()

		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.GHPort = r1.Port()
		cfg.PoolSize = 3
		cfg.WorkerBootStagger = 150 * time.Millisecond
		cfg.GitHubMinCallSpacing = 100 * time.Millisecond
		cfg.BootQualitySamples = 3
		cfg.BootQualityMaxRetries = 0
		cfg.BootMicroPayloadCheck = true
		cfg.ProbeInterval = 60 * time.Second
		cfg.UnderlayProbeInterval = 60 * time.Second
		cfg.BackoffMin = 50 * time.Millisecond
		cfg.BackoffMax = 100 * time.Millisecond
		cfg.HandoverMonitorEnabled = false

		g := NewGitHubGuard(cfg, logger, nil)
		var mu sync.Mutex
		spawnAt := make(map[uint16]time.Time)

		deps := SupervisorDeps{
			GitHubGuard:            g,
			PortInspector:          &mockPortInspector{},
			NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
			BootPollDelay:          5 * time.Millisecond,
			BootQualitySampleDelay: 2 * time.Millisecond,
			UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
				return 120 * time.Millisecond, "1.1.1.1:443", nil
			},
			StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
				mu.Lock()
				if _, seen := spawnAt[c.GHPort]; !seen {
					spawnAt[c.GHPort] = time.Now()
				}
				mu.Unlock()
				cmd := newHelperCmd("sleep_alive")
				cmd.Stderr = stderr
				if err := cmd.Start(); err != nil {
					return nil, err
				}
				return cmd, nil
			},
			ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
				if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
					return 0, err
				}
				switch addr {
				case r1.Addr():
					return 180 * time.Millisecond, nil
				case r2.Addr():
					return 260 * time.Millisecond, nil
				default:
					return 360 * time.Millisecond, nil
				}
			},
			MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
		}

		pool := NewTunnelPool(cfg, deps, logger, nil, g)
		pool.workers[1].port = r2.Port()
		pool.workers[1].addr = r2.Addr()
		pool.workers[2].port = r3.Port()
		pool.workers[2].addr = r3.Addr()

		ctx, cancel := context.WithCancel(context.Background())
		if err := pool.Start(ctx); err != nil {
			cancel()
			t.Fatalf("IT3-01 pool.Start: %v", err)
		}
		waitUntil(t, 6*time.Second, "IT3-01 all 3 workers healthy", func() bool {
			return pool.HealthyCount() == 3
		})

		mu.Lock()
		t1, ok1 := spawnAt[r1.Port()]
		t2, ok2 := spawnAt[r2.Port()]
		t3, ok3 := spawnAt[r3.Port()]
		mu.Unlock()
		if !ok1 || !ok2 || !ok3 || !t1.Before(t2) || !t2.Before(t3) {
			cancel()
			pool.Close()
			t.Fatalf("IT3-01 expected t1 < t2 < t3: ok=(%v,%v,%v) t1=%v t2=%v t3=%v", ok1, ok2, ok3, t1, t2, t3)
		}

		gs := g.Snapshot()
		if gs.TotalThrottled != 0 {
			cancel()
			pool.Close()
			t.Fatalf("IT3-01 expected TotalThrottled==0, got %d", gs.TotalThrottled)
		}

		activePorts := pool.ActivePorts()
		portSet := make(map[uint16]bool, len(activePorts))
		for _, p := range activePorts {
			portSet[p] = true
		}
		for _, wantP := range []uint16{r1.Port(), r2.Port(), r3.Port()} {
			if !portSet[wantP] {
				cancel()
				pool.Close()
				t.Fatalf("IT3-01 ActivePorts()=%v missing port %d", activePorts, wantP)
			}
		}

		proxy := NewPooledProxyServer(cfg, pool, logger, nil)
		proxyAddr, err := proxy.Start(ctx)
		if err != nil {
			cancel()
			pool.Close()
			t.Fatalf("IT3-01 proxy.Start: %v", err)
		}

		for i := 0; i < 60; i++ {
			c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-01-FLOW-%02d", i)))
			_ = c.Close()
		}

		cancel()
		proxy.Stop(true)
		pool.Close()
		_ = logger.Close()
		r1.Stop()
		r2.Stop()
		r3.Stop()
		assertStage1NoGoroutineLeak(t, baseG)
	})

	t.Run("FI3-02_MidStaggerCancelZeroLeak", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		dir := t.TempDir()
		logger, err := NewEventLogger(filepath.Join(dir, "it3_01_b.log"))
		if err != nil {
			t.Fatalf("IT3-01/FI3-02 logger: %v", err)
		}
		defer logger.Close()

		r1 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
		defer r1.Stop()
		r2 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
		defer r2.Stop()
		r3 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
		defer r3.Stop()

		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.GHPort = r1.Port()
		cfg.PoolSize = 3
		cfg.WorkerBootStagger = 350 * time.Millisecond
		cfg.GitHubMinCallSpacing = 0
		cfg.BootQualitySamples = 3
		cfg.BootQualityMaxRetries = 0
		cfg.BootMicroPayloadCheck = true
		cfg.ProbeInterval = 60 * time.Second
		cfg.UnderlayProbeInterval = 60 * time.Second
		cfg.HandoverMonitorEnabled = false

		g := NewGitHubGuard(cfg, logger, nil)
		var spawns atomic.Int32
		var t3Spawned atomic.Bool

		deps := SupervisorDeps{
			GitHubGuard:            g,
			PortInspector:          &mockPortInspector{},
			NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
			BootPollDelay:          5 * time.Millisecond,
			BootQualitySampleDelay: 2 * time.Millisecond,
			UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
				return 120 * time.Millisecond, "1.1.1.1:443", nil
			},
			StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
				spawns.Add(1)
				if c.GHPort == r3.Port() {
					t3Spawned.Store(true)
				}
				cmd := newHelperCmd("sleep_alive")
				cmd.Stderr = stderr
				if err := cmd.Start(); err != nil {
					return nil, err
				}
				return cmd, nil
			},
			ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
				if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
					return 0, err
				}
				return 180 * time.Millisecond, nil
			},
			MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
		}

		pool := NewTunnelPool(cfg, deps, logger, nil, g)
		pool.workers[1].port = r2.Port()
		pool.workers[1].addr = r2.Addr()
		pool.workers[2].port = r3.Port()
		pool.workers[2].addr = r3.Addr()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := pool.Start(ctx); err != nil {
			t.Fatalf("FI3-02 pool.Start: %v", err)
		}
		// Close immediately after tunnel-1 becomes ready and well before tunnel-3 stagger (700ms).
		time.Sleep(40 * time.Millisecond)
		pool.Close()

		if t3Spawned.Load() || spawns.Load() >= 3 {
			t.Fatalf("FI3-02 tunnel-3 should never spawn after mid-stagger Close(): t3Spawned=%v spawns=%d", t3Spawned.Load(), spawns.Load())
		}
		if gs := g.Snapshot(); gs.Reserved5Min != 0 {
			t.Fatalf("FI3-02 expected 0 uncommitted reservations, got %d", gs.Reserved5Min)
		}

		_ = logger.Close()
		r1.Stop()
		r2.Stop()
		r3.Stop()
		assertStage1NoGoroutineLeak(t, baseG)
	})
}

// IT3-02 (FI3-04): 3 live SOCKS5+TLS relays (T1=200ms, T2=240ms, T3=280ms) in sticky mode ->
// 10/10 hit T1; blackhole T1 -> failover <=15s & 10/10 hit T2; blackhole T2 -> failover <=15s & 10/10 hit T3.
func TestStage3_IT02_Pool3StickyCascadingFailover(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it3_02.log"))
	if err != nil {
		t.Fatalf("IT3-02 logger: %v", err)
	}
	defer logger.Close()

	r1 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r1.Stop()
	r2 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r2.Stop()
	r3 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r3.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = r1.Port()
	cfg.PoolSize = 3
	cfg.RoutingProfile = "sticky"

	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	setNow := func(tv time.Time) { nowMu.Lock(); now = tv; nowMu.Unlock() }

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	pool.nowFn = getNow
	defer pool.Close()
	pool.workers[1] = NewTunnelInstance("tunnel-2", r2.Port(), cfg, SupervisorDeps{}, logger, nil, nil)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.workers[2] = NewTunnelInstance("tunnel-3", r3.Port(), cfg, SupervisorDeps{}, logger, nil, nil)
	pool.workerByID["tunnel-3"] = pool.workers[2]

	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[2].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(240 * time.Millisecond)
	pool.workers[2].SetEWMARTT(280 * time.Millisecond)
	pool.EvaluateRoutingMode(getNow())

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("IT3-02 proxy.Start: %v", err)
	}

	// Phase 1: 10/10 flows hit T1 (r1).
	r1Before, r2Before, r3Before := r1.totalConns.Load(), r2.totalConns.Load(), r3.totalConns.Load()
	for i := 0; i < 10; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-02-T1-%d", i)))
		_ = c.Close()
	}
	if r1.totalConns.Load()-r1Before != 10 || r2.totalConns.Load() != r2Before || r3.totalConns.Load() != r3Before {
		t.Fatalf("IT3-02 phase 1 expected 10/10 on T1, got deltas r1=%d r2=%d r3=%d",
			r1.totalConns.Load()-r1Before, r2.totalConns.Load()-r2Before, r3.totalConns.Load()-r3Before)
	}

	// Phase 2: Blackhole T1 -> <=15s failover to T2, then 10/10 flows hit T2.
	r1.SetMode(ModePostSOCKSUpstreamRST)
	tBH1 := now.Add(10 * time.Second)
	setNow(tBH1)
	for i := 0; i < 12; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT3-02 T1 blackhole dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("IT3-02-BH1"))
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 3*time.Second, "IT3-02 T1 errors attributed", func() bool {
		return pool.workers[0].AttributableOutcomeCount(getNow()) >= 10 && pool.workers[0].StreamErrorRate() >= 0.20
	})
	pool.EvaluateRoutingMode(tBH1)
	setNow(tBH1.Add(12 * time.Second))
	pool.EvaluateRoutingMode(tBH1.Add(12 * time.Second))
	if pool.PoolSnapshot().StickyAnchorID != "tunnel-2" || pool.PrimarySwitches() != 1 {
		t.Fatalf("IT3-02 expected failover <=15s to tunnel-2, anchor=%q switches=%d",
			pool.PoolSnapshot().StickyAnchorID, pool.PrimarySwitches())
	}

	r1Before, r2Before, r3Before = r1.totalConns.Load(), r2.totalConns.Load(), r3.totalConns.Load()
	for i := 0; i < 10; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-02-T2-%d", i)))
		_ = c.Close()
	}
	if r2.totalConns.Load()-r2Before != 10 || r1.totalConns.Load() != r1Before || r3.totalConns.Load() != r3Before {
		t.Fatalf("IT3-02 phase 2 expected 10/10 on T2, got deltas r1=%d r2=%d r3=%d",
			r1.totalConns.Load()-r1Before, r2.totalConns.Load()-r2Before, r3.totalConns.Load()-r3Before)
	}

	// Phase 3: Blackhole T2 -> <=15s failover to T3, then 10/10 flows hit T3.
	r2.SetMode(ModePostSOCKSUpstreamRST)
	tBH2 := tBH1.Add(25 * time.Second)
	setNow(tBH2)
	for i := 0; i < 12; i++ {
		c, _, derr := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 2*time.Second)
		if derr != nil {
			t.Fatalf("IT3-02 T2 blackhole dial %d: %v", i, derr)
		}
		_, _ = c.Write([]byte("IT3-02-BH2"))
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_ = c.Close()
	}
	waitUntil(t, 3*time.Second, "IT3-02 T2 errors attributed", func() bool {
		return pool.workers[1].AttributableOutcomeCount(getNow()) >= 10 && pool.workers[1].StreamErrorRate() >= 0.20
	})
	pool.EvaluateRoutingMode(tBH2)
	setNow(tBH2.Add(12 * time.Second))
	pool.EvaluateRoutingMode(tBH2.Add(12 * time.Second))
	if pool.PoolSnapshot().StickyAnchorID != "tunnel-3" || pool.PrimarySwitches() != 2 {
		t.Fatalf("IT3-02 expected failover <=15s to tunnel-3, anchor=%q switches=%d",
			pool.PoolSnapshot().StickyAnchorID, pool.PrimarySwitches())
	}

	r1Before, r2Before, r3Before = r1.totalConns.Load(), r2.totalConns.Load(), r3.totalConns.Load()
	for i := 0; i < 10; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-02-T3-%d", i)))
		_ = c.Close()
	}
	if r3.totalConns.Load()-r3Before != 10 || r1.totalConns.Load() != r1Before || r2.totalConns.Load() != r2Before {
		t.Fatalf("IT3-02 phase 3 expected 10/10 on T3, got deltas r1=%d r2=%d r3=%d",
			r1.totalConns.Load()-r1Before, r2.totalConns.Load()-r2Before, r3.totalConns.Load()-r3Before)
	}

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	r1.Stop()
	r2.Stop()
	r3.Stop()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT3-03 (FI3-07): Triple-degraded Pool=3 (850/900/950ms on 120ms underlay) with 3 active streaming
// connections -> maxOverlap=1 shadow 180ms promotes into T3 (950ms) with 0 forced drops, new flows
// hit promoted tunnel, and executeOrderedShutdown sweeps all 3 static + ephemeral shadowPort.
func TestStage3_IT03_Pool3TripleDegradedShadowEscape(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it3_03.log"))
	if err != nil {
		t.Fatalf("IT3-03 logger: %v", err)
	}
	defer logger.Close()

	r1 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r1.Stop()
	r2 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r2.Stop()
	r3 := startStage2FaultRelay(t, 3*time.Millisecond, ModeValidEchoAndTLS)
	defer r3.Stop()
	shadowR := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer shadowR.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = r1.Port()
	cfg.PoolSize = 3
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 100 * time.Millisecond
	cfg.ShadowOverlapCooldown = 5 * time.Minute
	cfg.SoftDivertDwellWindow = 100 * time.Millisecond
	cfg.SlowLaneDrainGrace = 120 * time.Millisecond
	cfg.ProbeInterval = 60 * time.Second
	cfg.UnderlayProbeInterval = 60 * time.Second
	cfg.BackoffMin = 50 * time.Millisecond
	cfg.BackoffMax = 100 * time.Millisecond
	cfg.HandoverMonitorEnabled = false

	staticPorts := cfg.PoolPorts()
	inspector := &mockPortInspector{
		listeners: []TCPListenerEntry{
			{Port: staticPorts[0], PID: 88101},
			{Port: staticPorts[1], PID: 88102},
			{Port: staticPorts[2], PID: 88103},
			{Port: r2.Port(), PID: 88104},
			{Port: r3.Port(), PID: 88105},
			{Port: shadowR.Port(), PID: 88199},
		},
		images: map[uint32]string{
			88101: "gh.exe",
			88102: "gh.exe",
			88103: "gh.exe",
			88104: "gh.exe",
			88105: "gh.exe",
			88199: "gh.exe",
		},
	}

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 20, 10, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	advNow := func(d time.Duration) { nowMu.Lock(); now = now.Add(d); nowMu.Unlock() }
	g.nowFn = getNow

	deps := SupervisorDeps{
		GitHubGuard:            g,
		PortInspector:          inspector,
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          5 * time.Millisecond,
		BootQualitySampleDelay: 2 * time.Millisecond,
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			return 120 * time.Millisecond, "1.1.1.1:443", nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			if addr == shadowR.Addr() {
				return 180 * time.Millisecond, nil
			}
			return 200 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5MicroPayload(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			if addr == shadowR.Addr() {
				return 180 * time.Millisecond, nil
			}
			return 200 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, g)
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) { return shadowR.Port(), nil }
	pool.workers[1].port = r2.Port()
	pool.workers[1].addr = r2.Addr()
	pool.workers[2].port = r3.Port()
	pool.workers[2].addr = r3.Addr()

	ctx, cancel := context.WithCancel(context.Background())
	if err := pool.Start(ctx); err != nil {
		cancel()
		t.Fatalf("IT3-03 pool.Start: %v", err)
	}
	waitUntil(t, 5*time.Second, "IT3-03 all 3 workers healthy", func() bool {
		return pool.HealthyCount() == 3
	})

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		cancel()
		pool.Close()
		t.Fatalf("IT3-03 proxy.Start: %v", err)
	}

	// Open 3 active streaming connections and keep them open across shadow promotion.
	liveConns := make([]net.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		liveConns = append(liveConns, dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-03-LIVE-%d", i))))
	}

	oldT3 := pool.workers[2]
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	pool.workers[1].SetEWMARTT(900 * time.Millisecond)
	oldT3.SetEWMARTT(950 * time.Millisecond)

	pool.CheckSlowLaneEviction(getNow())
	advNow(150 * time.Millisecond)
	pool.CheckSlowLaneEviction(getNow())

	waitUntil(t, 5*time.Second, "IT3-03 shadow 180ms promoted into T3 slot", func() bool {
		snap := pool.PoolSnapshot()
		return !snap.ShadowOverlapActive && snap.SlowLaneEvictions >= 1 && pool.workers[2] != oldT3 && pool.workers[2].State() == TunnelHealthy
	})
	if pool.workers[2].Port() != shadowR.Port() {
		t.Fatalf("IT3-03 expected promoted T3 port=%d, got %d", shadowR.Port(), pool.workers[2].Port())
	}

	// Confirm 0 forced drops on all 3 pre-existing active streams.
	for i, c := range liveConns {
		msg := []byte(fmt.Sprintf("IT3-03-POST-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("IT3-03 live conn %d write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("IT3-03 live conn %d echo: got=%q err=%v", i, got, err)
		}
		_ = c.Close()
	}

	// Soft-divert remaining slow T1 & T2 so new flows hit promoted T3 (shadowR) 10/10.
	pool.CheckSlowLaneEviction(getNow())
	advNow(150 * time.Millisecond)
	pool.CheckSlowLaneEviction(getNow())
	shadBefore := shadowR.totalConns.Load()
	for i := 0; i < 10; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-03-NEW-%d", i)))
		_ = c.Close()
	}
	if shadowR.totalConns.Load()-shadBefore != 10 {
		t.Fatalf("IT3-03 expected 10/10 new flows on promoted shadow port, got %d", shadowR.totalConns.Load()-shadBefore)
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

	termed := make(map[uint32]bool)
	for _, pid := range inspector.TerminatedCopy() {
		termed[pid] = true
	}
	for _, wantPID := range []uint32{88101, 88102, 88103, 88199} {
		if !termed[wantPID] {
			t.Fatalf("IT3-03 executeOrderedShutdown missed sweeping PID %d (termed=%v)", wantPID, inspector.TerminatedCopy())
		}
	}

	_ = logger.Close()
	r1.Stop()
	r2.Stop()
	r3.Stop()
	shadowR.Stop()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT3-04 (FI3-06): T1=200ms, T2=1100ms, T3=1150ms on 120ms underlay -> both slow workers
// soft-divert (20/20 new flows -> T1), and at most 1 hard eviction runs at a time (>=2 online).
func TestStage3_IT04_Pool3EvictionIsolation2Of3Slow(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it3_04.log"))
	if err != nil {
		t.Fatalf("IT3-04 logger: %v", err)
	}
	defer logger.Close()

	r1 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer r1.Stop()
	r2 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer r2.Stop()
	r3 := startStage2FaultRelay(t, 2*time.Millisecond, ModeValidEchoAndTLS)
	defer r3.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = r1.Port()
	cfg.PoolSize = 3
	cfg.GitHubMinCallSpacing = 0
	cfg.ProbeInterval = 60 * time.Second
	cfg.UnderlayProbeInterval = 60 * time.Second
	cfg.SoftDivertDwellWindow = 20 * time.Second
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneDrainGrace = 5 * time.Second

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 20, 20, 0, 0, time.UTC)
	var nowMu sync.Mutex
	getNow := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	advNow := func(d time.Duration) { nowMu.Lock(); now = now.Add(d); nowMu.Unlock() }
	g.nowFn = getNow

	deps := SupervisorDeps{
		GitHubGuard:   g,
		PortInspector: &mockPortInspector{},
		NewJob:        func() (ProcessJob, error) { return failingJob{}, nil },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, g)
	pool.nowFn = getNow
	pool.workers[1] = NewTunnelInstance("tunnel-2", r2.Port(), cfg, deps, logger, nil, g)
	pool.workerByID["tunnel-2"] = pool.workers[1]
	pool.workers[2] = NewTunnelInstance("tunnel-3", r3.Port(), cfg, deps, logger, nil, g)
	pool.workerByID["tunnel-3"] = pool.workers[2]

	pool.SetUnderlayBaselineMS(120.0)
	for _, w := range pool.workers {
		w.setState(TunnelHealthy)
	}
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(1100 * time.Millisecond)
	pool.workers[2].SetEWMARTT(1150 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		pool.Close()
		t.Fatalf("IT3-04 proxy.Start: %v", err)
	}

	pool.CheckSlowLaneEviction(getNow())
	advNow(20 * time.Second)
	if ev := pool.CheckSlowLaneEviction(getNow()); ev != 0 {
		t.Fatalf("IT3-04 expected 0 evictions at 20s soft-divert, got %d", ev)
	}
	if !pool.workers[1].IsSlowLaneDegraded() || !pool.workers[2].IsSlowLaneDegraded() {
		t.Fatalf("IT3-04 expected T2 & T3 soft-diverted")
	}

	r1Before, r2Before, r3Before := r1.totalConns.Load(), r2.totalConns.Load(), r3.totalConns.Load()
	for i := 0; i < 20; i++ {
		c := dialProxyEchoStream(t, proxyAddr, []byte(fmt.Sprintf("IT3-04-FAST-%02d", i)))
		_ = c.Close()
	}
	if r1.totalConns.Load()-r1Before != 20 || r2.totalConns.Load() != r2Before || r3.totalConns.Load() != r3Before {
		t.Fatalf("IT3-04 expected 20/20 new flows on T1, got deltas r1=%d r2=%d r3=%d",
			r1.totalConns.Load()-r1Before, r2.totalConns.Load()-r2Before, r3.totalConns.Load()-r3Before)
	}

	advNow(10 * time.Second)
	ev1 := pool.CheckSlowLaneEviction(getNow())
	ev2 := pool.CheckSlowLaneEviction(getNow())
	if ev1 != 1 || ev2 != 0 {
		t.Fatalf("IT3-04 expected single-concurrent-eviction (ev1=1, ev2=0), got ev1=%d ev2=%d", ev1, ev2)
	}
	online := 0
	for _, w := range pool.workers {
		st := w.State()
		if (st == TunnelHealthy || st == TunnelDegraded) && !w.IsEvictionTriggered() {
			online++
		}
	}
	if online < 2 {
		t.Fatalf("IT3-04 expected >=2 online workers, got %d", online)
	}

	cancel()
	proxy.Stop(true)
	pool.Close()
	_ = logger.Close()
	r1.Stop()
	r2.Stop()
	r3.Stop()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT3-05 (FI3-09): SessionController 1Hz UISnapshotIPC JSON in Sticky (ACTIVE/BACKUP/STANDBY),
// Balanced (SHARED), and Disconnected (0 phantom RTTs, apiLimit5m==25, apiLimit1h==100, totalWorkers==3).
func TestStage3_IT05_Pool3UISnapshotBadgesAndStickySync(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "it3_05.log"))
	if err != nil {
		t.Fatalf("IT3-05 logger: %v", err)
	}
	defer logger.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.PoolSize = 3

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_it3_05.json"),
		CachePath:        filepath.Join(dir, "cache_it3_05.json"),
		SnapshotInterval: 50 * time.Millisecond,
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, ctrl.Guard())
	defer pool.Close()
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[2].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(240 * time.Millisecond)
	pool.workers[2].SetEWMARTT(280 * time.Millisecond)

	sup := NewSupervisor(cfg, logger, SupervisorDeps{GitHubGuard: ctrl.Guard()})
	sup.setState(StateHealthy)
	sup.activePoolPtr.Store(pool)
	ctrl.activeSup.Store(sup)
	ctrl.setCtrlState(CtrlRunning)

	decodeIPC := func(label string) UISnapshotIPC {
		ctrl.publishSnapshotNow()
		raw, err := MarshalSnapshotIPC(ctrl.Snapshot())
		if err != nil {
			t.Fatalf("IT3-05 %s MarshalSnapshotIPC: %v", label, err)
		}
		var env struct {
			Type string        `json:"type"`
			Data UISnapshotIPC `json:"data"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("IT3-05 %s Unmarshal: %v", label, err)
		}
		if env.Type != "snapshot" {
			t.Fatalf("IT3-05 %s type=%q, want snapshot", label, env.Type)
		}
		return env.Data
	}

	// 1. Sticky mode: ACTIVE on stickyAnchorID (tunnel-1), BACKUP (tunnel-2), STANDBY (tunnel-3).
	if err := ctrl.SetRoutingProfile("sticky"); err != nil {
		t.Fatalf("IT3-05 SetRoutingProfile(sticky): %v", err)
	}
	pool.SetRoutingProfile("sticky")
	pool.EvaluateRoutingMode(time.Now())
	pool.publishSnapshot()

	ipcSticky := decodeIPC("sticky")
	if ipcSticky.TotalWorkers != 3 || ipcSticky.APILimit5m != 25 || ipcSticky.APILimit1h != 100 {
		t.Fatalf("IT3-05 sticky pool/budget mismatch: total=%d limits=(%d,%d)",
			ipcSticky.TotalWorkers, ipcSticky.APILimit5m, ipcSticky.APILimit1h)
	}
	if ipcSticky.StickyAnchorID != "tunnel-1" || ipcSticky.ActiveTunnelID != "tunnel-1" {
		t.Fatalf("IT3-05 sticky anchor/active mismatch: anchor=%q active=%q",
			ipcSticky.StickyAnchorID, ipcSticky.ActiveTunnelID)
	}
	wantStickyBadges := map[string]string{
		"tunnel-1": "ACTIVE",
		"tunnel-2": "BACKUP",
		"tunnel-3": "STANDBY",
	}
	for _, w := range ipcSticky.Workers {
		if w.Badge != wantStickyBadges[w.ID] {
			t.Fatalf("IT3-05 sticky badge %s=%q, want %q", w.ID, w.Badge, wantStickyBadges[w.ID])
		}
		if (w.ID == "tunnel-1") != w.Active {
			t.Fatalf("IT3-05 sticky active flag %s=%v, want %v", w.ID, w.Active, w.ID == "tunnel-1")
		}
	}

	// 2. Balanced mode: all 3 healthy workers show SHARED.
	if err := ctrl.SetRoutingProfile("balanced"); err != nil {
		t.Fatalf("IT3-05 SetRoutingProfile(balanced): %v", err)
	}
	pool.SetRoutingProfile("balanced")
	pool.EvaluateRoutingMode(time.Now())
	pool.publishSnapshot()

	ipcBal := decodeIPC("balanced")
	if len(ipcBal.Workers) != 3 {
		t.Fatalf("IT3-05 balanced workers=%d, want 3", len(ipcBal.Workers))
	}
	for _, w := range ipcBal.Workers {
		if w.Badge != "SHARED" || !w.Active {
			t.Fatalf("IT3-05 balanced worker %s badge=%q active=%v, want SHARED & true", w.ID, w.Badge, w.Active)
		}
	}

	// 3. Disconnected state: 0 phantom RTTs, OFFLINE badges, apiLimit5m==25, apiLimit1h==100, totalWorkers==3.
	ctrl.setCtrlState(CtrlStopped)
	sup.setState(StateShutdown)
	ipcDisc := decodeIPC("disconnected")
	if ipcDisc.State != string(CtrlStopped) {
		t.Fatalf("IT3-05 disconnected state=%q, want STOPPED", ipcDisc.State)
	}
	if ipcDisc.AvgRttMs != 0 || ipcDisc.UnderlayMs != 0 {
		t.Fatalf("IT3-05 disconnected phantom RTT: avg=%d underlay=%d", ipcDisc.AvgRttMs, ipcDisc.UnderlayMs)
	}
	if ipcDisc.TotalWorkers != 3 || ipcDisc.APILimit5m != 25 || ipcDisc.APILimit1h != 100 {
		t.Fatalf("IT3-05 disconnected pool/budget mismatch: total=%d limits=(%d,%d)",
			ipcDisc.TotalWorkers, ipcDisc.APILimit5m, ipcDisc.APILimit1h)
	}
	for _, w := range ipcDisc.Workers {
		if w.EWMARTTMS != 0 || w.Badge != "OFFLINE" || w.Active {
			t.Fatalf("IT3-05 disconnected worker %s phantom telemetry: rtt=%d badge=%q active=%v",
				w.ID, w.EWMARTTMS, w.Badge, w.Active)
		}
	}

	ctrl.ShutdownAndWait(3 * time.Second)
	pool.Close()
	_ = logger.Close()
	assertStage1NoGoroutineLeak(t, baseG)
}

// IT3-06: BuildVersion=="v7.1.0" + 15 untouched protected Stage 3 UI files match
// artifacts/stage3_baseline_sha256.json byte-for-byte + home.js & shell.css dynamic 3-card invariants.
func TestStage3_IT06_FullStage1AndStage2RegressionZeroDrift(t *testing.T) {
	baseG := runtime.NumGoroutine()

	if BuildVersion != "v7.1.0" {
		t.Fatalf("IT3-06 BuildVersion=%q, want v7.1.0", BuildVersion)
	}

	manifestRaw, err := os.ReadFile(filepath.Join("artifacts", "stage3_baseline_sha256.json"))
	if err != nil {
		t.Fatalf("IT3-06 read stage3_baseline_sha256.json: %v", err)
	}
	var baseline map[string]string
	if err := json.Unmarshal(manifestRaw, &baseline); err != nil {
		t.Fatalf("IT3-06 parse stage3_baseline_sha256.json: %v", err)
	}

	protected15 := []string{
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
	for _, rel := range protected15 {
		wantHash, ok := baseline[rel]
		if !ok {
			wantHash, ok = baseline[strings.ReplaceAll(rel, "/", "\\")]
		}
		if !ok {
			t.Fatalf("IT3-06 baseline manifest missing %s", rel)
		}
		data, err := os.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			t.Fatalf("IT3-06 read %s: %v", rel, err)
		}
		sum := sha256.Sum256(data)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			t.Fatalf("IT3-06 protected Stage 3 UI file %s modified! want=%s got=%s", rel, wantHash, gotHash)
		}
	}

	homeRaw, err := os.ReadFile(filepath.FromSlash("ui_assets/tabs/home.js"))
	if err != nil {
		t.Fatalf("IT3-06 read home.js: %v", err)
	}
	homeText := string(homeRaw)
	for _, must := range []string{"0 / 3", "API 0/25", `data-count="3"`, "syncTunnelCardCount"} {
		if !strings.Contains(homeText, must) {
			t.Fatalf("IT3-06 home.js missing %q", must)
		}
	}
	for _, forbid := range []string{"stays in tray", "http://", "https://"} {
		if strings.Contains(homeText, forbid) {
			t.Fatalf("IT3-06 home.js contains forbidden string %q", forbid)
		}
	}

	cssRaw, err := os.ReadFile(filepath.FromSlash("ui_assets/shell.css"))
	if err != nil {
		t.Fatalf("IT3-06 read shell.css: %v", err)
	}
	cssText := string(cssRaw)
	for _, must := range []string{`.tunnel-stack[data-count="3"]`, `.tunnel-stack[data-count="4"]`, `.metric-stack`} {
		if !strings.Contains(cssText, must) {
			t.Fatalf("IT3-06 shell.css missing %q", must)
		}
	}

	assertStage1NoGoroutineLeak(t, baseG)
}
