package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"
)

// W3R-A: Default Pool=3 config, PoolPorts {1081,1082,1083}, EffectiveGitHubBudgets (25,100),
// PoolSize=2 -> (18,80), and explicit override (12,40) preserved.
func TestStage3_W3RA_DefaultPool3ConfigAndAutoBudget(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.PoolSize != 3 {
		t.Fatalf("W3R-A expected PoolSize=3, got %d", cfg.PoolSize)
	}
	if cfg.MaxActiveConns != 64 {
		t.Fatalf("W3R-A expected MaxActiveConns=64, got %d", cfg.MaxActiveConns)
	}
	if cfg.PerTunnelMaxConns != 32 {
		t.Fatalf("W3R-A expected PerTunnelMaxConns=32, got %d", cfg.PerTunnelMaxConns)
	}
	if cfg.WorkerBootStagger != 2500*time.Millisecond {
		t.Fatalf("W3R-A expected WorkerBootStagger=2.5s, got %s", cfg.WorkerBootStagger)
	}

	wantPorts := []uint16{1081, 1082, 1083}
	if gotPorts := cfg.PoolPorts(); !reflect.DeepEqual(gotPorts, wantPorts) {
		t.Fatalf("W3R-A PoolPorts()=%v, want %v", gotPorts, wantPorts)
	}

	b5, b1h := cfg.EffectiveGitHubBudgets()
	if b5 != 25 || b1h != 100 {
		t.Fatalf("W3R-A EffectiveGitHubBudgets()=(%d,%d), want (25,100)", b5, b1h)
	}
	g3 := NewGitHubGuard(cfg, nil, nil)
	gs3 := g3.Snapshot()
	if gs3.MaxCallsPer5Min != 25 || gs3.MaxCallsPerHour != 100 {
		t.Fatalf("W3R-A NewGitHubGuard(Pool=3) budgets=(%d,%d), want (25,100)", gs3.MaxCallsPer5Min, gs3.MaxCallsPerHour)
	}

	cfg2 := DefaultConfig()
	cfg2.PoolSize = 2
	b5p2, b1hp2 := cfg2.EffectiveGitHubBudgets()
	if b5p2 != 18 || b1hp2 != 80 {
		t.Fatalf("W3R-A PoolSize=2 EffectiveGitHubBudgets()=(%d,%d), want (18,80)", b5p2, b1hp2)
	}
	g2 := NewGitHubGuard(cfg2, nil, nil)
	gs2 := g2.Snapshot()
	if gs2.MaxCallsPer5Min != 18 || gs2.MaxCallsPerHour != 80 {
		t.Fatalf("W3R-A NewGitHubGuard(Pool=2) budgets=(%d,%d), want (18,80)", gs2.MaxCallsPer5Min, gs2.MaxCallsPerHour)
	}

	cfgOv := DefaultConfig()
	cfgOv.GitHubMaxCallsPer5Min = 12
	cfgOv.GitHubMaxCallsPerHour = 40
	b5ov, b1hov := cfgOv.EffectiveGitHubBudgets()
	if b5ov != 12 || b1hov != 40 {
		t.Fatalf("W3R-A explicit override EffectiveGitHubBudgets()=(%d,%d), want (12,40)", b5ov, b1hov)
	}
	gOv := NewGitHubGuard(cfgOv, nil, nil)
	gsOv := gOv.Snapshot()
	if gsOv.MaxCallsPer5Min != 12 || gsOv.MaxCallsPerHour != 40 {
		t.Fatalf("W3R-A NewGitHubGuard explicit budgets=(%d,%d), want (12,40)", gsOv.MaxCallsPer5Min, gsOv.MaxCallsPerHour)
	}
}

// W3R-B (FI3-03): All 6 permutations of [200ms, 320ms, 480ms] across 3 tunnels in balanced mode:
// N=6000 unsaturated picks -> rank1 in [0.64,0.69], rank2 in [0.31,0.36], rank3 == 0;
// holding PerTunnelMaxConns on rank1 & rank2 -> next 10 picks land 10/10 on rank3.
func TestStage3_W3RB_3WayP2CAll6PermutationsAndRank3Spill(t *testing.T) {
	perms := [][3]time.Duration{
		{200 * time.Millisecond, 320 * time.Millisecond, 480 * time.Millisecond},
		{200 * time.Millisecond, 480 * time.Millisecond, 320 * time.Millisecond},
		{320 * time.Millisecond, 200 * time.Millisecond, 480 * time.Millisecond},
		{320 * time.Millisecond, 480 * time.Millisecond, 200 * time.Millisecond},
		{480 * time.Millisecond, 200 * time.Millisecond, 320 * time.Millisecond},
		{480 * time.Millisecond, 320 * time.Millisecond, 200 * time.Millisecond},
	}

	const nPicks = 6000
	for pIdx, rtts := range perms {
		cfg := DefaultConfig()
		cfg.PoolSize = 3
		cfg.RoutingProfile = "balanced"
		pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
		pool.SetUnderlayBaselineMS(120.0)

		var rank1ID, rank2ID, rank3ID string
		for i := 0; i < 3; i++ {
			w := pool.workers[i]
			w.setState(TunnelHealthy)
			w.SetEWMARTT(rtts[i])
			switch rtts[i] {
			case 200 * time.Millisecond:
				rank1ID = w.ID()
			case 320 * time.Millisecond:
				rank2ID = w.ID()
			case 480 * time.Millisecond:
				rank3ID = w.ID()
			}
		}

		counts := map[string]int{}
		for i := 0; i < nPicks; i++ {
			lease, err := pool.AcquireEndpoint(context.Background())
			if err != nil {
				t.Fatalf("W3R-B perm %d pick %d AcquireEndpoint: %v", pIdx, i, err)
			}
			counts[lease.TunnelID]++
			lease.Release()
		}

		f1 := float64(counts[rank1ID]) / float64(nPicks)
		f2 := float64(counts[rank2ID]) / float64(nPicks)
		c3 := counts[rank3ID]
		if f1 < 0.64 || f1 > 0.69 {
			t.Fatalf("W3R-B perm %d (%v) rank1 share=%.4f out of [0.64,0.69] (counts=%v)", pIdx, rtts, f1, counts)
		}
		if f2 < 0.31 || f2 > 0.36 {
			t.Fatalf("W3R-B perm %d (%v) rank2 share=%.4f out of [0.31,0.36] (counts=%v)", pIdx, rtts, f2, counts)
		}
		if c3 != 0 {
			t.Fatalf("W3R-B perm %d (%v) rank3 unsaturated picks=%d, want 0", pIdx, rtts, c3)
		}

		// Hold PerTunnelMaxConns on rank1 and rank2 -> next 10 picks must land 10/10 on rank3.
		w1 := pool.workerByID[rank1ID]
		w2 := pool.workerByID[rank2ID]
		g1, g2 := w1.Generation(), w2.Generation()
		for k := 0; k < cfg.PerTunnelMaxConns; k++ {
			if !w1.TryAcquireSlotForGen(cfg.PerTunnelMaxConns, g1) {
				t.Fatalf("W3R-B perm %d failed holding slot %d on rank1", pIdx, k)
			}
			if !w2.TryAcquireSlotForGen(cfg.PerTunnelMaxConns, g2) {
				t.Fatalf("W3R-B perm %d failed holding slot %d on rank2", pIdx, k)
			}
		}

		for k := 0; k < 10; k++ {
			lease, err := pool.AcquireEndpoint(context.Background())
			if err != nil {
				t.Fatalf("W3R-B perm %d spill pick %d: %v", pIdx, k, err)
			}
			if lease.TunnelID != rank3ID {
				lease.Release()
				t.Fatalf("W3R-B perm %d spill pick %d landed on %s, want rank3=%s", pIdx, k, lease.TunnelID, rank3ID)
			}
			lease.Release()
		}

		for k := 0; k < cfg.PerTunnelMaxConns; k++ {
			w1.ReleaseSlotForGen(g1)
			w2.ReleaseSlotForGen(g2)
		}
		pool.Close()
	}
}

// W3R-C (FI3-05): Sticky 3 healthy (T1=200ms, T2=240ms, T3=280ms); capacity spillover to T2
// with DecisionReason=="capacity_spill" keeping stickyAnchor on T1; cascading death T1->T2
// (primarySwitches==1), then T2->T3 (primarySwitches==2, 10/10 leases on T3).
func TestStage3_W3RC_Sticky2StandbyCascadingFailoverAndSpill(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 3
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	pool.SetUnderlayBaselineMS(120.0)

	w1, w2, w3 := pool.workers[0], pool.workers[1], pool.workers[2]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w3.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(240 * time.Millisecond)
	w3.SetEWMARTT(280 * time.Millisecond)

	now := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)
	pool.EvaluateRoutingMode(now)
	if snap := pool.PoolSnapshot(); snap.StickyAnchorID != "tunnel-1" {
		t.Fatalf("W3R-C expected initial anchor tunnel-1, got %q", snap.StickyAnchorID)
	}

	// Fill T1 to PerTunnelMaxConns -> 33rd lease spills to T2 with DecisionReason=="capacity_spill"
	// while keeping stickyAnchor on tunnel-1.
	held := make([]UpstreamLease, 0, cfg.PerTunnelMaxConns)
	for i := 0; i < cfg.PerTunnelMaxConns; i++ {
		l, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("W3R-C acquire %d: %v", i, err)
		}
		if l.TunnelID != "tunnel-1" {
			t.Fatalf("W3R-C lease %d expected tunnel-1, got %s", i, l.TunnelID)
		}
		held = append(held, l)
	}
	spillLease, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("W3R-C spillover acquire: %v", err)
	}
	if spillLease.TunnelID != "tunnel-2" || spillLease.DecisionReason != "capacity_spill" {
		t.Fatalf("W3R-C spillover got tunnel=%s reason=%q, want tunnel-2 capacity_spill", spillLease.TunnelID, spillLease.DecisionReason)
	}
	if snap := pool.PoolSnapshot(); snap.StickyAnchorID != "tunnel-1" || pool.PrimarySwitches() != 0 {
		t.Fatalf("W3R-C spillover mutated anchor=%q switches=%d", snap.StickyAnchorID, pool.PrimarySwitches())
	}
	spillLease.Release()
	for _, l := range held {
		l.Release()
	}

	// Cascading death #1: T1 dies -> fails over to T2 (primarySwitches == 1).
	w1.setState(TunnelDead)
	l2, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("W3R-C post-T1-death acquire: %v", err)
	}
	if l2.TunnelID != "tunnel-2" {
		l2.Release()
		t.Fatalf("W3R-C expected failover to tunnel-2, got %s", l2.TunnelID)
	}
	l2.Release()
	if pool.PrimarySwitches() != 1 || pool.PoolSnapshot().StickyAnchorID != "tunnel-2" {
		t.Fatalf("W3R-C expected primarySwitches=1 anchor=tunnel-2, got switches=%d anchor=%q",
			pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}

	// Cascading death #2: T2 dies -> fails over to T3 (primarySwitches == 2, 10/10 leases on T3).
	w2.setState(TunnelDead)
	for i := 0; i < 10; i++ {
		l3, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("W3R-C post-T2-death acquire %d: %v", i, err)
		}
		if l3.TunnelID != "tunnel-3" {
			l3.Release()
			t.Fatalf("W3R-C lease %d expected tunnel-3, got %s", i, l3.TunnelID)
		}
		l3.Release()
	}
	if pool.PrimarySwitches() != 2 || pool.PoolSnapshot().StickyAnchorID != "tunnel-3" {
		t.Fatalf("W3R-C expected primarySwitches=2 anchor=tunnel-3, got switches=%d anchor=%q",
			pool.PrimarySwitches(), pool.PoolSnapshot().StickyAnchorID)
	}
}

// W3R-D (FI3-08): 2-peer arithmetic mean PeerFastMedianMS + Pool=3 single-concurrent-eviction cap
// (>=2 workers remain online).
func TestStage3_W3RD_Pool3EvictionConcurrencyCapAnd2PeerMean(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w3rd.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W3R-D logger: %v", err)
	}
	defer logger.Close()

	// Part 1: 2-peer arithmetic mean check on PeerFastMedianMS.
	cfgMed := DefaultConfig()
	cfgMed.PoolSize = 3
	poolMed := NewTunnelPool(cfgMed, SupervisorDeps{}, nil, nil, nil)
	poolMed.workers[0].setState(TunnelHealthy)
	poolMed.workers[1].setState(TunnelHealthy)
	poolMed.workers[2].setState(TunnelHealthy)
	poolMed.workers[0].SetEWMARTT(180 * time.Millisecond)
	poolMed.workers[1].SetEWMARTT(380 * time.Millisecond)
	poolMed.workers[2].SetEWMARTT(600 * time.Millisecond)
	if got := poolMed.PeerFastMedianMS("tunnel-3"); got != 280.0 {
		poolMed.Close()
		t.Fatalf("W3R-D PeerFastMedianMS(tunnel-3)=%.2f, want 280.0", got)
	}
	if got := poolMed.PeerFastMedianMS("tunnel-1"); got != 490.0 {
		poolMed.Close()
		t.Fatalf("W3R-D PeerFastMedianMS(tunnel-1)=%.2f, want 490.0", got)
	}
	if got := poolMed.PeerFastMedianMS("none"); got != 380.0 {
		poolMed.Close()
		t.Fatalf("W3R-D PeerFastMedianMS(none)=%.2f, want 380.0", got)
	}
	poolMed.Close()

	// Part 2: T1=200ms, T2=1100ms, T3=1150ms on 120ms underlay -> both soft-divert at 20s,
	// CheckSlowLaneEviction at 30s evicts ONLY 1, subsequent call while replacing returns 0 (>=2 online).
	cfg := DefaultConfig()
	cfg.PoolSize = 3
	cfg.LocalPort = 0
	cfg.GHPort = 0
	cfg.GitHubMinCallSpacing = 0
	cfg.ProbeInterval = 60 * time.Second
	cfg.UnderlayProbeInterval = 60 * time.Second
	cfg.SoftDivertDwellWindow = 20 * time.Second
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneDrainGrace = 5 * time.Second

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 19, 10, 0, 0, time.UTC)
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
	pool.SetUnderlayBaselineMS(120.0)
	for _, w := range pool.workers {
		w.setState(TunnelHealthy)
	}
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(1100 * time.Millisecond)
	pool.workers[2].SetEWMARTT(1150 * time.Millisecond)

	// t=0: start slow-lane dwell timers on T2 & T3.
	if ev := pool.CheckSlowLaneEviction(getNow()); ev != 0 {
		pool.Close()
		t.Fatalf("W3R-D t=0 expected 0 evictions, got %d", ev)
	}

	// t=20s: both T2 & T3 soft-divert cleanly without eviction yet.
	advNow(20 * time.Second)
	if ev := pool.CheckSlowLaneEviction(getNow()); ev != 0 {
		pool.Close()
		t.Fatalf("W3R-D t=20s expected 0 evictions, got %d", ev)
	}
	if !pool.workers[1].IsSlowLaneDegraded() || !pool.workers[2].IsSlowLaneDegraded() {
		pool.Close()
		t.Fatalf("W3R-D t=20s expected both T2 and T3 soft-diverted: T2=%v T3=%v",
			pool.workers[1].IsSlowLaneDegraded(), pool.workers[2].IsSlowLaneDegraded())
	}

	// t=30s: evicts ONLY 1 worker (T2), deferring T3 to maintain >= 2 online workers!
	advNow(10 * time.Second)
	ev1 := pool.CheckSlowLaneEviction(getNow())
	if ev1 != 1 {
		pool.Close()
		t.Fatalf("W3R-D t=30s expected exactly 1 eviction, got %d", ev1)
	}
	if !pool.workers[1].IsEvictionTriggered() || pool.workers[2].IsEvictionTriggered() {
		pool.Close()
		t.Fatalf("W3R-D expected T2 eviction triggered and T3 deferred: T2=%v T3=%v",
			pool.workers[1].IsEvictionTriggered(), pool.workers[2].IsEvictionTriggered())
	}
	if !pool.workers[2].IsSlowLaneDegraded() || pool.workers[2].State() != TunnelHealthy {
		pool.Close()
		t.Fatalf("W3R-D expected T3 kept online & soft-diverted, state=%s slow=%v",
			pool.workers[2].State(), pool.workers[2].IsSlowLaneDegraded())
	}

	// Subsequent call at t=35s while T2 is replacing must return 0 (>= 2 workers remain online).
	advNow(5 * time.Second)
	ev2 := pool.CheckSlowLaneEviction(getNow())
	if ev2 != 0 {
		pool.Close()
		t.Fatalf("W3R-D t=35s expected 0 concurrent evictions while replacement in flight, got %d", ev2)
	}
	online := 0
	for _, w := range pool.workers {
		st := w.State()
		if (st == TunnelHealthy || st == TunnelDegraded) && !w.IsEvictionTriggered() {
			online++
		}
	}
	if online < 2 {
		pool.Close()
		t.Fatalf("W3R-D expected >=2 online non-evicting workers, got %d", online)
	}

	pool.Close()
	_ = logger.FlushSync()
	_ = logger.Close()
	raw, _ := os.ReadFile(logPath)
	if !containsAll(string(raw), "WORKER_SLOW_LANE_EVICT_DEFERRED", "concurrent_replacement_in_flight") {
		t.Fatalf("W3R-D missing concurrent_replacement_in_flight defer log:\n%s", string(raw))
	}
	assertStage1NoGoroutineLeak(t, baseG)
}
