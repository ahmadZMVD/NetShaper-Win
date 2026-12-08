package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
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

// startBlackholeSOCKS5Server completes the 12-byte SOCKS5 handshake+CONNECT reply,
// optionally reads and discards upstream bytes, and never sends >12B downstream.
func startBlackholeSOCKS5Server(t *testing.T, rstAfterFirstPayload bool) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole socks5: %v", err)
	}
	var wg sync.WaitGroup
	var closed atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if closed.Load() {
				_ = c.Close()
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				switch hdr[3] {
				case 0x01:
					var rest [6]byte
					if _, err := io.ReadFull(conn, rest[:]); err != nil {
						return
					}
				case 0x03:
					var lnB [1]byte
					if _, err := io.ReadFull(conn, lnB[:]); err != nil {
						return
					}
					rest := make([]byte, int(lnB[0])+2)
					if _, err := io.ReadFull(conn, rest); err != nil {
						return
					}
				case 0x04:
					var rest [18]byte
					if _, err := io.ReadFull(conn, rest[:]); err != nil {
						return
					}
				}
				// Exactly 12B total downstream (2B greet + 10B reply).
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				buf := make([]byte, 4096)
				if rstAfterFirstPayload {
					// Read first upstream application frame (or wait briefly) then force TCP RST.
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Read(buf)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = conn.Close()
					return
				}
				// Blackhole: drain all client uploads silently without ever sending >12B downstream.
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		closed.Store(true)
		_ = ln.Close()
		wg.Wait()
	}
}

// W0-A: simultaneous child_exit on worst + runShadowOverlapReplacement promotion ->
// adopts shadow, drains oldW, 0 dup workers.
func TestStage2_W0A_ShadowPromotionConcurrentChildExitZeroDup(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "w0a.log"))
	if err != nil {
		t.Fatalf("W0-A logger: %v", err)
	}
	defer logger.Close()

	shadowAddr, stopShadow := startSOCKS5ReplyServer(t, []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
	defer stopShadow()
	_, shadowPortStr, _ := net.SplitHostPort(shadowAddr)

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = 0
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 100 * time.Millisecond
	cfg.ShadowOverlapCooldown = 5 * time.Minute
	cfg.SlowLaneDrainGrace = 80 * time.Millisecond
	cfg.ProbeInterval = 60 * time.Second
	cfg.UnderlayProbeInterval = 60 * time.Second
	cfg.BackoffMin = 50 * time.Millisecond
	cfg.BackoffMax = 100 * time.Millisecond
	cfg.HandoverMonitorEnabled = false

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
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

	var spawns atomic.Int32
	var cmdMu sync.Mutex
	var worstCmd *exec.Cmd
	var killTriggered atomic.Bool

	deps := SupervisorDeps{
		GitHubGuard:            g,
		PortInspector:          &mockPortInspector{},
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
				worstCmd = cmd
				cmdMu.Unlock()
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == shadowAddr {
				return 180 * time.Millisecond, nil
			}
			return 200 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == shadowAddr {
				rtt, err := ProbeSOCKS5MicroPayload(ctx, shadowAddr, target, timeout)
				if err != nil {
					return 0, err
				}
				// Inject simultaneous child_exit on worst worker right before promotion!
				if killTriggered.CompareAndSwap(false, true) {
					cmdMu.Lock()
					wc := worstCmd
					cmdMu.Unlock()
					if wc != nil && wc.Process != nil {
						_ = wc.Process.Kill()
					}
				}
				_ = rtt
				return 180 * time.Millisecond, nil
			}
			return 200 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, g)
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) {
		var p int
		_, _ = fmt.Sscanf(shadowPortStr, "%d", &p)
		return uint16(p), nil
	}
	// Assign distinct placeholder ports for tunnel-1 and tunnel-2 so ProbeFunc distinguishes shadowAddr.
	pool.workers[0].port = 31001
	pool.workers[0].addr = "127.0.0.1:31001"
	pool.workers[1].port = 31002
	pool.workers[1].addr = "127.0.0.1:31002"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("W0-A pool.Start: %v", err)
	}
	waitUntil(t, 4*time.Second, "W0-A both workers healthy", func() bool {
		return pool.HealthyCount() == 2
	})

	oldWorst := pool.workers[1]
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	oldWorst.SetEWMARTT(950 * time.Millisecond)

	pool.CheckSlowLaneEviction(getNow())
	advNow(200 * time.Millisecond)
	pool.CheckSlowLaneEviction(getNow())

	waitUntil(t, 4*time.Second, "W0-A shadow promoted and adopted", func() bool {
		snap := pool.PoolSnapshot()
		return !snap.ShadowOverlapActive && snap.SlowLaneEvictions >= 1 && pool.workers[1] != oldWorst && pool.workers[1].State() == TunnelHealthy
	})

	// Give superviseWorker a brief window to confirm no duplicate replacement worker is spawned.
	time.Sleep(150 * time.Millisecond)
	if spawns.Load() != 3 {
		t.Fatalf("W0-A expected exactly 3 child spawns (2 initial + 1 shadow, 0 duplicate), got %d", spawns.Load())
	}
	if oldWorst.State() != TunnelDead {
		t.Fatalf("W0-A expected old worst worker drained to TunnelDead, got %s", oldWorst.State())
	}
	if gotPort := pool.workers[1].Port(); fmt.Sprintf("%d", gotPort) != shadowPortStr {
		t.Fatalf("W0-A expected slot 1 on shadowPort=%s, got %d", shadowPortStr, gotPort)
	}

	cancel()
	pool.Close()
	assertStage1NoGoroutineLeak(t, baseG)
}

// W0-B: promoted shadow on ephemeral port -> ActivePorts() & executeOrderedShutdown CleanTargetPorts receives shadowPort.
func TestStage2_W0B_ActivePortsAndShutdownSweepIncludesShadowPort(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "w0b.log"))
	if err != nil {
		t.Fatalf("W0-B logger: %v", err)
	}
	defer logger.Close()

	shadowAddr, stopShadow := startSOCKS5ReplyServer(t, []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
	defer stopShadow()
	_, shadowPortStr, _ := net.SplitHostPort(shadowAddr)
	var shadowPortU16 uint16
	_, _ = fmt.Sscanf(shadowPortStr, "%d", &shadowPortU16)

	inspector := &mockPortInspector{
		listeners: []TCPListenerEntry{
			{Port: shadowPortU16, PID: 88123},
		},
		images: map[uint32]string{
			88123: "gh.exe",
		},
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = 21081
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.DualSlowOverlapDwell = 100 * time.Millisecond
	cfg.SlowLaneDrainGrace = 50 * time.Millisecond

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 16, 10, 0, 0, time.UTC)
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
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 180 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			_, _ = ProbeSOCKS5MicroPayload(ctx, shadowAddr, target, timeout)
			return 180 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, g)
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) { return shadowPortU16, nil }
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	pool.workers[1].SetEWMARTT(950 * time.Millisecond)

	pool.CheckSlowLaneEviction(getNow())
	advNow(150 * time.Millisecond)
	pool.CheckSlowLaneEviction(getNow())

	waitUntil(t, 4*time.Second, "W0-B shadow promotion completed", func() bool {
		snap := pool.PoolSnapshot()
		return !snap.ShadowOverlapActive && snap.SlowLaneEvictions >= 1
	})

	activePorts := pool.ActivePorts()
	foundShadow := false
	for _, p := range activePorts {
		if p == shadowPortU16 {
			foundShadow = true
			break
		}
	}
	if !foundShadow {
		t.Fatalf("W0-B expected ActivePorts() to contain shadowPort=%d, got %v", shadowPortU16, activePorts)
	}

	sup := NewSupervisor(cfg, logger, deps)
	sup.poolMu.Lock()
	sup.activePool = pool
	sup.poolMu.Unlock()

	sup.executeOrderedShutdown()

	termed := inspector.TerminatedCopy()
	foundTermed := false
	for _, pid := range termed {
		if pid == 88123 {
			foundTermed = true
			break
		}
	}
	if !foundTermed {
		t.Fatalf("W0-B expected executeOrderedShutdown CleanTargetPorts to sweep shadowPort=%d (pid 88123), terminated=%v", shadowPortU16, termed)
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

// W0-C: streak-1 429 without Retry-After across 20 seeds -> all in [60s, 75s] with non-zero variance.
func TestStage2_W0C_Streak1RateLimitJitter60To75s(t *testing.T) {
	cfg := DefaultConfig()
	unique := make(map[time.Duration]struct{}, 20)
	for i := 0; i < 20; i++ {
		g := NewGitHubGuard(cfg, nil, nil)
		g.rng = rand.New(rand.NewPCG(uint64(1000+i), 20261208))
		cls, cd := g.RecordFailure("HTTP 429 Too Many Requests: secondary rate limit")
		if cls != FailureAPIRateLimit {
			t.Fatalf("W0-C seed %d expected FailureAPIRateLimit, got %s", i, cls)
		}
		if cd < 60*time.Second || cd > 75*time.Second {
			t.Fatalf("W0-C seed %d expected streak-1 cooldown in [60s, 75s], got %s", i, cd)
		}
		unique[cd] = struct{}{}
	}
	if len(unique) < 10 {
		t.Fatalf("W0-C expected non-zero variance across 20 seeds, got only %d distinct values", len(unique))
	}
}

// W1S2-A: stale challengerSince regression (loses t=0, wins t=1..59s, loses 1 tick t=60s ->
// 0 premature promotion; continuous 120s required in sticky).
func TestStage2_W1S2A_StaleChallengerSinceClearedSticky120s(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(120.0)

	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(230 * time.Millisecond)

	t0 := time.Date(2026, 12, 8, 16, 20, 0, 0, time.UTC)
	// Establish stickyAnchor = tunnel-1.
	pool.EvaluateRoutingMode(t0)
	if snap := pool.PoolSnapshot(); snap.StickyAnchorID != w1.ID() {
		t.Fatalf("W1S2-A expected initial anchor=%s, got %q", w1.ID(), snap.StickyAnchorID)
	}

	// t=1s: w1 degrades >= 700ms usability floor and loses badly to w2 (800ms vs 200ms).
	w1.SetEWMARTT(800 * time.Millisecond)
	w2.SetEWMARTT(200 * time.Millisecond)
	pool.EvaluateRoutingMode(t0.Add(1 * time.Second))
	pool.EvaluateRoutingMode(t0.Add(59 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("W1S2-A expected 0 switches at 58s, got %d", pool.PrimarySwitches())
	}

	// t=60s: w1 wins for 1 tick -> MUST immediately clear challengerID & challengerSince!
	w1.SetEWMARTT(180 * time.Millisecond)
	w2.SetEWMARTT(220 * time.Millisecond)
	pool.EvaluateRoutingMode(t0.Add(60 * time.Second))

	// t=61s: w1 loses again -> dwell clock MUST restart at t=61s!
	w1.SetEWMARTT(800 * time.Millisecond)
	w2.SetEWMARTT(200 * time.Millisecond)
	pool.EvaluateRoutingMode(t0.Add(61 * time.Second))

	// t=125s (124s after t=1s, but only 64s after t=61s) -> 0 premature promotion!
	pool.EvaluateRoutingMode(t0.Add(125 * time.Second))
	if pool.PrimarySwitches() != 0 || pool.PoolSnapshot().StickyAnchorID != w1.ID() {
		t.Fatalf("W1S2-A stale challengerSince regression: switches=%d anchor=%q", pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}

	// t=180s (119s continuous < 120s) -> still 0 switches!
	pool.EvaluateRoutingMode(t0.Add(180 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("W1S2-A promoted at 119s (<120s): switches=%d", pool.PrimarySwitches())
	}

	// t=181s (120s continuous >= 120s) -> promotes w2!
	pool.EvaluateRoutingMode(t0.Add(181 * time.Second))
	if pool.PrimarySwitches() != 1 || pool.PoolSnapshot().StickyAnchorID != w2.ID() {
		t.Fatalf("W1S2-A expected switch to %s after 120s continuous dwell, switches=%d anchor=%q",
			w2.ID(), pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}
}

// W1S2-B: sticky 2 transient errors (N=2 < 10) -> 0 switches; >=10 attributable errors (>=20%)
// sustained >=12s with clean peer (<0.10) -> switches with verified_sustained_loss.
func TestStage2_W1S2B_StickyMinSamplesAndVerifiedSustainedLoss(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w1s2b.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W1S2-B logger: %v", err)
	}
	defer logger.Close()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	pool.SetUnderlayBaselineMS(120.0)

	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(250 * time.Millisecond)
	w2.SetEWMARTT(775 * time.Millisecond) // even when w2 has worse QualityScore, clean peer must rescue lossy w1!

	now := time.Date(2026, 12, 8, 16, 30, 0, 0, time.UTC)
	pool.EvaluateRoutingMode(now)

	// 2 transient errors -> StreamErrorRate ~0.2775 >= 0.20, but N=2 < 10 -> 0 switches even after 30s!
	w1.RecordAttributableOutcome(now, false, StreamErrUpstreamReset)
	w1.RecordAttributableOutcome(now.Add(1*time.Second), false, StreamErrUpstreamReset)
	if w1.AttributableOutcomeCount(now.Add(1*time.Second)) != 2 {
		t.Fatalf("W1S2-B expected N=2, got %d", w1.AttributableOutcomeCount(now.Add(1*time.Second)))
	}
	pool.EvaluateRoutingMode(now.Add(2 * time.Second))
	pool.EvaluateRoutingMode(now.Add(25 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("W1S2-B expected 0 switches on N=2 (<10), got %d", pool.PrimarySwitches())
	}

	// Inject 8 more attributable errors (total N=10, error rate >= 0.20), clean peer w2 (< 0.10).
	tLoss := now.Add(30 * time.Second)
	for i := 0; i < 8; i++ {
		w1.RecordAttributableOutcome(tLoss, false, StreamErrUpstreamReset)
	}
	if w1.AttributableOutcomeCount(tLoss) < 10 || w1.StreamErrorRate() < 0.20 {
		t.Fatalf("W1S2-B expected N>=10 and errRate>=0.20, got N=%d err=%.3f", w1.AttributableOutcomeCount(tLoss), w1.StreamErrorRate())
	}

	pool.EvaluateRoutingMode(tLoss)
	pool.EvaluateRoutingMode(tLoss.Add(11 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("W1S2-B switched prematurely at 11s (<12s dwell)")
	}
	pool.EvaluateRoutingMode(tLoss.Add(12 * time.Second))
	if pool.PrimarySwitches() != 1 || pool.PoolSnapshot().StickyAnchorID != w2.ID() {
		t.Fatalf("W1S2-B expected switch to %s at 12s dwell, switches=%d anchor=%q",
			w2.ID(), pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}

	_ = logger.FlushSync()
	raw, _ := os.ReadFile(logPath)
	if !containsAll(string(raw), "POOL_PRIMARY_SWITCH", "verified_sustained_loss") {
		t.Fatalf("W1S2-B expected POOL_PRIMARY_SWITCH verified_sustained_loss in log:\n%s", string(raw))
	}
}

// W1S2-C: genuine blackhole/dead anchor while standby healthy -> <=15s failover.
func TestStage2_W1S2C_GenuineBlackholeFailoverWithin15s(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(120.0)

	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(230 * time.Millisecond)

	t0 := time.Date(2026, 12, 8, 16, 40, 0, 0, time.UTC)
	pool.EvaluateRoutingMode(t0)

	// Subcase 1: Dead anchor -> instant (<15ms << 15s) failover on AcquireEndpoint.
	w1.setState(TunnelDead)
	start := time.Now()
	lease, err := pool.AcquireEndpoint(context.Background())
	elapsed := time.Since(start)
	if err != nil || lease.TunnelID != w2.ID() || elapsed > 15*time.Second {
		t.Fatalf("W1S2-C dead anchor failover failed: lease=%+v err=%v elapsed=%s", lease, err, elapsed)
	}
	if lease.DecisionReason != "anchor_dead_or_blackholed" {
		lease.Release()
		t.Fatalf("W1S2-C expected DecisionReason=anchor_dead_or_blackholed, got %q", lease.DecisionReason)
	}
	lease.Release()

	// Subcase 2: Active blackhole on w2 (10 StreamErrPayloadTimeout outcomes) -> fails over back to recovered w1 in <=15s.
	w1.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)
	t1 := t0.Add(30 * time.Second)
	for i := 0; i < 10; i++ {
		pool.NotifyStreamOutcome(w2.ID(), w2.Generation(), false, StreamErrPayloadTimeout)
	}
	pool.nowFn = func() time.Time { return t1 }
	pool.EvaluateRoutingMode(t1)
	tFailover := t1.Add(12 * time.Second)
	pool.nowFn = func() time.Time { return tFailover }
	pool.EvaluateRoutingMode(tFailover)
	if pool.PoolSnapshot().StickyAnchorID != w1.ID() {
		t.Fatalf("W1S2-C expected <=12s blackhole failover to %s, got anchor=%q", w1.ID(), pool.PoolSnapshot().StickyAnchorID)
	}
}

// W1S2-D: concurrent AcquireEndpoint vs DrainAndClose + generation bump ->
// 0 draining leases, 0 activeStreams underflow/drift.
func TestStage2_W1S2D_ConcurrentAcquireVsDrainAndGenBump(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 32
	cfg.MaxActiveConns = 64
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	w0 := pool.workers[0]
	w1 := pool.workers[1]
	w0.setState(TunnelHealthy)
	w1.setState(TunnelHealthy)
	w0.SetEWMARTT(200 * time.Millisecond)
	w1.SetEWMARTT(220 * time.Millisecond)

	// Direct cross-generation ReleaseSlotForGen check: old-gen release MUST NOT corrupt new-gen activeStreams.
	gen1 := w0.Generation()
	if !w0.TryAcquireSlotForGen(32, gen1) {
		t.Fatal("W1S2-D initial TryAcquireSlotForGen failed")
	}
	w0.stateMu.Lock()
	w0.generation.Add(1)
	w0.activeStreams.Store(0)
	w0.stateMu.Unlock()
	gen2 := w0.Generation()
	if !w0.TryAcquireSlotForGen(32, gen2) {
		t.Fatal("W1S2-D gen2 TryAcquireSlotForGen failed")
	}
	w0.ReleaseSlotForGen(gen1) // stale gen1 release MUST be ignored!
	if got := w0.ActiveConns(); got != 1 {
		t.Fatalf("W1S2-D stale ReleaseSlotForGen(%d) corrupted gen2 activeStreams: got %d want 1", gen1, got)
	}
	w0.ReleaseSlotForGen(gen2)
	if got := w0.ActiveConns(); got != 0 {
		t.Fatalf("W1S2-D expected 0 after gen2 release, got %d", got)
	}

	var negativeObserved atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				lease, err := pool.AcquireEndpoint(context.Background())
				if err == nil {
					if w0.ActiveConns() < 0 || w1.ActiveConns() < 0 {
						negativeObserved.Add(1)
					}
					runtime.Gosched()
					lease.Release()
				}
			}
		}()
	}

	for cycle := 0; cycle < 40; cycle++ {
		w0.DrainAndClose(0)
		w0.stateMu.Lock()
		w0.generation.Add(1)
		w0.activeStreams.Store(0)
		w0.stateMu.Unlock()
		w0.setState(TunnelHealthy)
		time.Sleep(1 * time.Millisecond)
	}
	close(stop)
	wg.Wait()

	// Phase 2: While w0 is draining, 16 goroutines calling AcquireEndpoint must receive 0 leases on w0.
	w0.DrainAndClose(0)
	if w0.TryAcquireSlotForGen(32, w0.Generation()) {
		t.Fatal("W1S2-D TryAcquireSlotForGen succeeded on draining worker")
	}
	var drainingLeases atomic.Int64
	var wg2 sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for i := 0; i < 50; i++ {
				lease, err := pool.AcquireEndpoint(context.Background())
				if err == nil {
					if lease.TunnelID == w0.ID() {
						drainingLeases.Add(1)
					}
					lease.Release()
				}
			}
		}()
	}
	wg2.Wait()

	if drainingLeases.Load() != 0 {
		t.Fatalf("W1S2-D observed %d leases on draining worker", drainingLeases.Load())
	}
	if negativeObserved.Load() != 0 {
		t.Fatalf("W1S2-D observed %d negative activeStreams readings", negativeObserved.Load())
	}
	if w0.ActiveConns() != 0 || w1.ActiveConns() != 0 {
		t.Fatalf("W1S2-D activeStreams drift after quiesce: w0=%d w1=%d", w0.ActiveConns(), w1.ActiveConns())
	}
}

// W2S2-A: 12B SOCKS5 handshake+reply blackhole + 4 KiB client upload -> LastWANBytesAt NOT refreshed.
func TestStage2_W2S2A_12BSOCKS5ReplyPlus4KiBUploadNoPoison(t *testing.T) {
	baseG := runtime.NumGoroutine()
	bhAddr, stopBH := startBlackholeSOCKS5Server(t, false)
	defer stopBH()
	_, bhPortStr, _ := net.SplitHostPort(bhAddr)
	var bhPort uint16
	_, _ = fmt.Sscanf(bhPortStr, "%d", &bhPort)

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = bhPort
	cfg.PoolSize = 1

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	w0 := pool.workers[0]
	w0.setState(TunnelHealthy)
	w0.SetEWMARTT(100 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("W2S2-A proxy.Start: %v", err)
	}
	defer proxy.Stop(true)

	conn, _, err := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 3*time.Second)
	if err != nil {
		t.Fatalf("W2S2-A dialSOCKS5: %v", err)
	}
	if _, err := conn.Write(makeDeterministicPayload(4096, 7)); err != nil {
		_ = conn.Close()
		t.Fatalf("W2S2-A 4KiB write: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	_ = conn.Close()
	time.Sleep(50 * time.Millisecond)

	if !w0.LastWANBytesAt().IsZero() || w0.TotalWANBytes() != 0 {
		t.Fatalf("W2S2-A 12B SOCKS5 reply + 4KiB upload poisoned WAN telemetry: lastWAN=%v total=%d",
			w0.LastWANBytesAt(), w0.TotalWANBytes())
	}
	proxy.Stop(true)
	assertStage1NoGoroutineLeak(t, baseG)
}

// W2S2-B: local 1ms TCP dial succeeds + 12 remote RSTs post-SOCKS5 -> StreamErrorRate >= 0.20, N >= 10.
func TestStage2_W2S2B_LocalDialOKPlus12RemoteRSTs(t *testing.T) {
	baseG := runtime.NumGoroutine()
	rstAddr, stopRST := startBlackholeSOCKS5Server(t, true)
	defer stopRST()
	_, rstPortStr, _ := net.SplitHostPort(rstAddr)
	var rstPort uint16
	_, _ = fmt.Sscanf(rstPortStr, "%d", &rstPort)

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = rstPort
	cfg.PoolSize = 1

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	w0 := pool.workers[0]
	w0.setState(TunnelHealthy)
	w0.SetEWMARTT(100 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("W2S2-B proxy.Start: %v", err)
	}
	defer proxy.Stop(true)

	for i := 0; i < 12; i++ {
		conn, _, err := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 3*time.Second)
		if err != nil {
			t.Fatalf("W2S2-B dialSOCKS5 #%d: %v", i, err)
		}
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		buf := make([]byte, 64)
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		_, _ = conn.Read(buf)
		_ = conn.Close()
	}

	waitUntil(t, 3*time.Second, "W2S2-B attributable outcomes recorded", func() bool {
		return w0.AttributableOutcomeCount(time.Now()) >= 10 && w0.StreamErrorRate() >= 0.20
	})
	if errs := w0.AttributableErrorsInWindow(time.Now()); errs < 10 {
		t.Fatalf("W2S2-B expected >=10 attributable errors, got %d", errs)
	}
	proxy.Stop(true)
	assertStage1NoGoroutineLeak(t, baseG)
}

// W2S2-C: 15 local client_cancel disconnects while remote healthy -> 0 increase in worker StreamErrorRate().
func TestStage2_W2S2C_ClientCancelZeroWorkerBlame(t *testing.T) {
	baseG := runtime.NumGoroutine()
	relay := startFaultRelayServer(t, 2*time.Millisecond, relayModeValidTLS)
	defer relay.Stop()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = relay.Port()
	cfg.PoolSize = 1

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	w0 := pool.workers[0]
	w0.setState(TunnelHealthy)
	w0.SetEWMARTT(100 * time.Millisecond)

	proxy := NewPooledProxyServer(cfg, pool, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("W2S2-C proxy.Start: %v", err)
	}
	defer proxy.Stop(true)

	for i := 0; i < 15; i++ {
		conn, _, err := dialSOCKS5(ctx, proxyAddr, "1.1.1.1:443", 3*time.Second)
		if err != nil {
			t.Fatalf("W2S2-C dialSOCKS5 #%d: %v", i, err)
		}
		if i%2 == 0 {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
		_ = conn.Close()
	}
	time.Sleep(100 * time.Millisecond)

	if w0.StreamErrorRate() != 0.0 || w0.AttributableErrorsInWindow(time.Now()) != 0 {
		t.Fatalf("W2S2-C client_cancel poisoned worker: errRate=%.4f errs=%d",
			w0.StreamErrorRate(), w0.AttributableErrorsInWindow(time.Now()))
	}
	proxy.Stop(true)
	assertStage1NoGoroutineLeak(t, baseG)
}

// W3S2-A: 3/5 probe + 2/3 TLS micro-payload + bufferbloat -> 100% admission on attempt 1
// (BOOT_QUALITY_PROVISIONAL_ACCEPT, <=2 API calls for 2 tunnels).
func TestStage2_W3S2A_QuorumProbeMicroPayloadProvisionalAccept(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w3s2a.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W3S2-A logger: %v", err)
	}
	defer logger.Close()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = 0
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 2
	cfg.BootMicroPayloadCheck = true
	cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	underlayFn := func() float64 { return 500.0 }
	var peer1Median float64

	for idx, tid := range []string{"tunnel-1", "tunnel-2"} {
		var probeCalls atomic.Int32
		var microCalls atomic.Int32
		deps := SupervisorDeps{
			GitHubGuard:            g,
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
			ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
				n := probeCalls.Add(1)
				// Fail attempts #2 and #4 out of 5 -> succeeds on #1, #3, #5 (3/5 quorum) at 1400ms!
				if n == 2 || n == 4 {
					return 0, errors.New("transient packet loss")
				}
				return 1400 * time.Millisecond, nil
			},
			MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
				n := microCalls.Add(1)
				// Fail attempt #1, succeed #2 and #3 (2/3 quorum).
				if n == 1 {
					return 0, errors.New("micro attempt 1 dropped")
				}
				return 1400 * time.Millisecond, nil
			},
		}
		ti := NewTunnelInstance(tid, uint16(32081+idx), cfg, deps, logger, nil, g)
		_, qRep, _, err := ti.BootAndQualifyWithReservation(context.Background(), nil, func(string) float64 { return peer1Median }, underlayFn)
		if err != nil {
			t.Fatalf("W3S2-A %s failed boot: %v", tid, err)
		}
		if !qRep.Provisional || !ti.IsProvisional() || ti.State() != TunnelHealthy {
			t.Fatalf("W3S2-A %s expected provisional healthy admission, rep=%+v state=%s", tid, qRep, ti.State())
		}
		if idx == 0 {
			peer1Median = float64(qRep.P50MS)
		}
		ti.TeardownChild()
	}

	if snap := g.Snapshot(); snap.TotalAllowed > 2 {
		t.Fatalf("W3S2-A expected <= 2 API calls for 2 tunnels, got %d", snap.TotalAllowed)
	}
	_ = logger.FlushSync()
	raw, _ := os.ReadFile(logPath)
	if !containsAll(string(raw), "BOOT_QUALITY_PROVISIONAL_ACCEPT") {
		t.Fatalf("W3S2-A expected BOOT_QUALITY_PROVISIONAL_ACCEPT in log:\n%s", string(raw))
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

// W3S2-B: dead child or "X" non-TLS garbage -> 0% admission.
func TestStage2_W3S2B_DeadChildAndNonTLSGarbageZeroAdmission(t *testing.T) {
	baseG := runtime.NumGoroutine()
	garbageAddr, stopGarbage := startSOCKS5ReplyServer(t, []byte("X"))
	defer stopGarbage()
	_, gPortStr, _ := net.SplitHostPort(garbageAddr)
	var gPort uint16
	_, _ = fmt.Sscanf(gPortStr, "%d", &gPort)

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = gPort
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.BootMicroPayloadCheck = true
	cfg.BootTimeout = 200 * time.Millisecond
	cfg.ProbeTimeout = 150 * time.Millisecond

	// Subcase 1: dead child on unbound port
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("W3S2-B dead port listen: %v", err)
	}
	deadPort := uint16(deadLn.Addr().(*net.TCPAddr).Port)
	_ = deadLn.Close()

	g1 := NewGitHubGuard(cfg, nil, nil)
	tiDead := NewTunnelInstance("tunnel-dead", deadPort, cfg, SupervisorDeps{
		GitHubGuard:   g1,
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
	}, nil, nil, g1)
	if _, _, _, err := tiDead.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 500.0 }); err == nil {
		t.Fatal("W3S2-B dead child MUST be rejected (0% admission)")
	}

	// Subcase 2: "X" non-TLS garbage on real SOCKS5 micro-payload probe
	g2 := NewGitHubGuard(cfg, nil, nil)
	tiGarbage := NewTunnelInstance("tunnel-garbage", gPort, cfg, SupervisorDeps{
		GitHubGuard:            g2,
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
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 400 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: ProbeSOCKS5MicroPayload,
	}, nil, nil, g2)
	if _, _, _, err := tiGarbage.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 500.0 }); err == nil {
		tiGarbage.TeardownChild()
		t.Fatal("W3S2-B 'X' non-TLS garbage MUST be rejected (0% admission)")
	}
	tiGarbage.TeardownChild()
	assertStage1NoGoroutineLeak(t, baseG)
}

// W3S2-C: fast clean link (120ms underlay, 240ms tunnel) -> passes cleanly with <=1 micro-payload attempt.
func TestStage2_W3S2C_FastCleanLinkSingleMicroPayloadAttempt(t *testing.T) {
	baseG := runtime.NumGoroutine()
	cfg := DefaultConfig()
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 2
	cfg.BootMicroPayloadCheck = true
	cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond

	g := NewGitHubGuard(cfg, nil, nil)
	var microCalls atomic.Int32
	ti := NewTunnelInstance("tunnel-1", 32099, cfg, SupervisorDeps{
		GitHubGuard:            g,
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
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 240 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			microCalls.Add(1)
			return 240 * time.Millisecond, nil
		},
	}, nil, nil, g)

	_, qRep, _, err := ti.BootAndQualifyWithReservation(context.Background(), nil, nil, func() float64 { return 120.0 })
	if err != nil {
		t.Fatalf("W3S2-C fast clean boot failed: %v", err)
	}
	ti.TeardownChild()
	if !qRep.Accepted || qRep.Provisional {
		t.Fatalf("W3S2-C expected standard clean acceptance, got rep=%+v", qRep)
	}
	if microCalls.Load() != 1 {
		t.Fatalf("W3S2-C expected <=1 micro-payload attempt on fast clean link, got %d", microCalls.Load())
	}
	assertStage1NoGoroutineLeak(t, baseG)
}

// W4S2-A: IsPMTU576RelayIP("20.120.56.11:443")==true, "20.250.119.72:443"==true,
// CIDR "20.250.119.0/24"==true, "8.8.8.8:443"==false.
func TestStage2_W4S2A_PMTU576RelayIPAndCIDR(t *testing.T) {
	if !IsPMTU576RelayIP("20.120.56.11:443") {
		t.Fatal("W4S2-A expected 20.120.56.11:443 == true")
	}
	if !IsPMTU576RelayIP("20.250.119.72:443") {
		t.Fatal("W4S2-A expected 20.250.119.72:443 == true")
	}
	if !IsPMTU576RelayIPWithExtra("20.250.119.99:443", []string{"20.250.119.0/24"}) {
		t.Fatal("W4S2-A expected CIDR 20.250.119.0/24 match == true")
	}
	if IsPMTU576RelayIP("8.8.8.8:443") {
		t.Fatal("W4S2-A expected 8.8.8.8:443 == false")
	}
	if IsPMTU576RelayIP("") {
		t.Fatal("W4S2-A expected empty endpoint == false")
	}
}

// W4S2-B: unknown relay "20.99.88.77:443" starts PMTU576Active==false, receives >=3 attributable errors
// or >=350ms jitter / >=600ms RTT on <250ms underlay -> flips PMTU576Active==true & logs WORKER_PMTU576_DYNAMIC_ENABLED.
func TestStage2_W4S2B_DynamicPMTU576TriggerAndLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w4s2b.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W4S2-B logger: %v", err)
	}
	defer logger.Close()

	cfg := DefaultConfig()
	cfg.PMTU576SafeMode = true

	// Case 1: >= 3 attributable errors on <250ms underlay
	tiErr := NewTunnelInstance("tunnel-1", 33001, cfg, SupervisorDeps{}, logger, nil, nil)
	tiErr.SetWANRemote("20.99.88.77:443")
	if tiErr.PMTU576Active() {
		t.Fatal("W4S2-B expected unknown relay 20.99.88.77:443 to start PMTU576Active==false")
	}
	now := time.Date(2026, 12, 8, 17, 30, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		tiErr.RecordAttributableOutcome(now.Add(time.Duration(i)*time.Second), false, StreamErrPayloadTimeout)
	}
	// On congested >=250ms underlay, MUST NOT flip!
	if tiErr.maybeEnableDynamicPMTU576At(now.Add(3*time.Second), 280.0) || tiErr.PMTU576Active() {
		t.Fatal("W4S2-B must NOT trigger dynamic PMTU576 when underlay >= 250ms")
	}
	// On clean <250ms underlay, MUST flip & log!
	if !tiErr.maybeEnableDynamicPMTU576At(now.Add(3*time.Second), 120.0) || !tiErr.PMTU576Active() {
		t.Fatal("W4S2-B expected dynamic PMTU576 to flip true after 3 attributable errors on 120ms underlay")
	}

	// Case 2: >=350ms jitter && >=600ms RTT on <250ms underlay
	tiJit := NewTunnelInstance("tunnel-2", 33002, cfg, SupervisorDeps{}, logger, nil, nil)
	tiJit.SetWANRemote("20.99.88.77:443")
	tiJit.SetEWMARTT(650 * time.Millisecond)
	tiJit.ewmaJitterBits.Store(0x4079000000000000) // 400.0 ms
	if !tiJit.MaybeEnableDynamicPMTU576(120.0) || !tiJit.PMTU576Active() {
		t.Fatal("W4S2-B expected dynamic PMTU576 to flip true on >=600ms RTT & >=350ms jitter on 120ms underlay")
	}

	_ = logger.FlushSync()
	raw, _ := os.ReadFile(logPath)
	if count := strings.Count(string(raw), "WORKER_PMTU576_DYNAMIC_ENABLED"); count != 2 {
		t.Fatalf("W4S2-B expected 2 WORKER_PMTU576_DYNAMIC_ENABLED events, got %d:\n%s", count, string(raw))
	}
}
