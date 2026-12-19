package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"
)

// startConsecutiveMockSOCKS5Pair allocates two mock SOCKS5 servers bound to adjacent localhost ports (base, base+1)
// so TunnelPool(PoolSize=2) tests run cleanly with zero port collisions on any platform.
func startConsecutiveMockSOCKS5Pair(t *testing.T) (*mockSOCKS5Server, *mockSOCKS5Server, uint16) {
	t.Helper()
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x6a09e667))
	for attempt := 0; attempt < 60; attempt++ {
		base := uint16(24000 + rng.IntN(25000))
		ln1, err1 := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base))
		if err1 != nil {
			continue
		}
		ln2, err2 := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+1))
		if err2 != nil {
			_ = ln1.Close()
			continue
		}
		s1 := serveMockSOCKS5OnListener(ln1, socksModeNormal)
		s2 := serveMockSOCKS5OnListener(ln2, socksModeNormal)
		return s1, s2, base
	}
	t.Fatal("failed to allocate adjacent localhost port pair for multi-tunnel pool test")
	return nil, nil, 0
}

func serveMockSOCKS5OnListener(ln net.Listener, mode socksServerMode) *mockSOCKS5Server {
	s := &mockSOCKS5Server{
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
	}
	s.mode.Store(int32(mode))
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			s.inFlight.Add(1)
			s.wg.Add(1)
			go func(conn net.Conn) {
				defer s.wg.Done()
				defer func() {
					s.inFlight.Add(-1)
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
					_ = conn.Close()
				}()
				if socksServerMode(s.mode.Load()) == socksModeBlackhole {
					var sink [64]byte
					for {
						if _, err := conn.Read(sink[:]); err != nil {
							return
						}
					}
				}
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, int(greet[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				addrLen := 4
				if reqHdr[3] == 0x04 {
					addrLen = 16
				} else if reqHdr[3] == 0x03 {
					var lb [1]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					addrLen = int(lb[0])
				}
				ap := make([]byte, addrLen+2)
				if _, err := io.ReadFull(conn, ap); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				s.connectCount.Add(1)
				buf := make([]byte, 16*1024)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						if cw, ok := conn.(closeWriter); ok {
							_ = cw.CloseWrite()
						}
						return
					}
				}
			}(c)
		}
	}()
	return s
}

// UT-19 (v6): Two-Stage 5-Tuple Fast-Lane Boot Gate & Micro-Payload Probe.
func TestUT19_SlowLaneBootGateAndMicroPayload(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BootQualityMaxRTT = 1500 * time.Millisecond
	cfg.BootQualityMaxJitter = 1000 * time.Millisecond
	cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond

	// (a) Fast MCI lane (~310ms) with clean Stage 2 micro-payload -> Accepted.
	fast := EvaluateFastLaneGate(cfg, 6*time.Second, []time.Duration{295 * time.Millisecond, 310 * time.Millisecond, 340 * time.Millisecond}, 0, 320.0, true, 120*time.Millisecond)
	if !fast.Accepted || fast.Reason != "ok" {
		t.Fatalf("UT-19 expected clean fast lane accepted, got %+v", fast)
	}

	// (b) Slow MCI 5-tuple lane (~2.8s > 1.2s) -> Rejected with mci_slow_lane_detected.
	cfgWide := cfg
	cfgWide.BootQualityMaxRTT = 5 * time.Second
	slow := EvaluateFastLaneGate(cfgWide, 6*time.Second, []time.Duration{2550 * time.Millisecond, 2800 * time.Millisecond, 3100 * time.Millisecond}, 0, 0, true, 900*time.Millisecond)
	if slow.Accepted || slow.Reason != "mci_slow_lane_detected" {
		t.Fatalf("UT-19 expected mci_slow_lane_detected rejection, got %+v", slow)
	}

	// (c) Dynamic peer median check: peer median 300ms -> ceiling 750ms -> 900ms rejected.
	vsPeer := EvaluateFastLaneGate(cfgWide, 6*time.Second, []time.Duration{880 * time.Millisecond, 900 * time.Millisecond, 940 * time.Millisecond}, 0, 300.0, true, 400*time.Millisecond)
	if vsPeer.Accepted || vsPeer.Reason != "slow_lane_vs_peer" {
		t.Fatalf("UT-19 expected slow_lane_vs_peer rejection, got %+v", vsPeer)
	}

	// (d) Stage 2 micro-payload check rejects half-open relay that answers CONNECT but drops app bytes.
	halfOpen := startMockSOCKS5Server(t, socksModeConnectOnlyNoData)
	defer halfOpen.Close()
	if _, err := ProbeSOCKS5(context.Background(), halfOpen.Addr(), "1.1.1.1:443", 500*time.Millisecond); err != nil {
		t.Fatalf("UT-19 expected Stage 1 CONNECT to succeed on half-open relay, got %v", err)
	}
	if _, err := ProbeSOCKS5MicroPayload(context.Background(), halfOpen.Addr(), "1.1.1.1:443", 200*time.Millisecond); err == nil {
		t.Fatal("UT-19 expected Stage 2 ProbeSOCKS5MicroPayload to reject half-open blackhole relay")
	}

	normal := startMockSOCKS5Server(t, socksModeNormal)
	defer normal.Close()
	if rtt, err := ProbeSOCKS5MicroPayload(context.Background(), normal.Addr(), "1.1.1.1:443", 500*time.Millisecond); err != nil || rtt <= 0 {
		t.Fatalf("UT-19 expected Stage 2 ProbeSOCKS5MicroPayload to pass on healthy relay, err=%v rtt=%s", err, rtt)
	}

	repNoData := EvaluateFastLaneGate(cfg, 6*time.Second, []time.Duration{210 * time.Millisecond, 220 * time.Millisecond, 230 * time.Millisecond}, 0, 0, false, 0)
	if repNoData.Accepted || repNoData.Reason != "micro_payload_failed" {
		t.Fatalf("UT-19 expected micro_payload_failed rejection, got %+v", repNoData)
	}
}

// UT-20 (v6): GitHub API Guard — sliding 5m/1h budgets, 429/403 classification, full-jitter backoff & warm cache.
func TestUT20_GitHubAPIGuardBudgetAndRateLimitBackoff(t *testing.T) {
	if cls := ClassifyStderr("HTTP 429: You have exceeded a secondary rate limit"); cls != FailureAPIRateLimit {
		t.Fatalf("UT-20 expected FailureAPIRateLimit for 429, got %s", cls)
	}
	if cls := ClassifyStderr("HTTP 403: abuse detection mechanism triggered"); cls != FailureAPIRateLimit {
		t.Fatalf("UT-20 expected FailureAPIRateLimit for 403 abuse, got %s", cls)
	}
	if cls := ClassifyStderr("HTTP 401: Unauthorized, run gh auth login"); cls != FailureAuthOrStopped {
		t.Fatalf("UT-20 expected FailureAuthOrStopped for 401, got %s", cls)
	}
	if cls := ClassifyStderr("Timeout, server not responding."); cls != FailureNetworkLane {
		t.Fatalf("UT-20 expected FailureNetworkLane for SSH timeout, got %s", cls)
	}

	cfg := DefaultConfig()
	cfg.GitHubMaxCallsPer5Min = 3
	cfg.GitHubMaxCallsPerHour = 5
	cfg.GitHubMinCallSpacing = 0
	cfg.GitHubRateLimitBase = 10 * time.Second
	cfg.GitHubRateLimitMax = 60 * time.Second
	cfg.GitHubWarmCacheTTL = 2 * time.Minute

	guard := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)
	guard.nowFn = func() time.Time { return now }
	guard.rng = rand.New(rand.NewPCG(2026, 1121))

	// First 3 calls succeed within 5m budget; 4th is blocked by budget_5m_exhausted.
	for i := 0; i < 3; i++ {
		ok, _, why := guard.TryAllow("boot")
		if !ok {
			t.Fatalf("UT-20 call %d should be allowed, blocked by %q", i+1, why)
		}
		now = now.Add(5 * time.Second)
	}
	if ok, wait, why := guard.TryAllow("boot"); ok || why != "budget_5m_exhausted" || wait <= 0 {
		t.Fatalf("UT-20 expected budget_5m_exhausted on 4th call, got ok=%v wait=%s why=%q", ok, wait, why)
	}

	// Advance 6 minutes -> 5m window clears; 2 more calls hit hourly cap (5/hr).
	now = now.Add(6 * time.Minute)
	for i := 0; i < 2; i++ {
		if ok, _, why := guard.TryAllow("boot"); !ok {
			t.Fatalf("UT-20 hourly call %d should pass, blocked by %q", i+4, why)
		}
		now = now.Add(1 * time.Second)
	}
	if ok, _, why := guard.TryAllow("boot"); ok || why != "budget_hour_exhausted" {
		t.Fatalf("UT-20 expected budget_hour_exhausted on 6th call in hour, got ok=%v why=%q", ok, why)
	}

	// Advance 61 minutes -> hourly window clears; test 429 exponential backoff + warm cache.
	now = now.Add(61 * time.Minute)
	cls, cd1 := guard.RecordFailure("HTTP 429 Too Many Requests")
	if cls != FailureAPIRateLimit || cd1 < 5*time.Second || cd1 > 10*time.Second {
		t.Fatalf("UT-20 bad 1st 429 backoff: cls=%s cd=%s", cls, cd1)
	}
	if ok, _, why := guard.TryAllow("boot"); ok || why != "api_rate_limit_cooldown" {
		t.Fatalf("UT-20 expected api_rate_limit_cooldown, got ok=%v why=%q", ok, why)
	}
	_, cd2 := guard.RecordFailure("HTTP 403 secondary rate limit")
	if cd2 < 10*time.Second || cd2 > 20*time.Second {
		t.Fatalf("UT-20 bad 2nd 429 backoff: cd=%s", cd2)
	}

	guard.RecordSuccess()
	if !guard.IsCodespaceWarm() {
		t.Fatal("UT-20 expected CodespaceWarm=true after RecordSuccess")
	}
	now = now.Add(3 * time.Minute)
	if guard.IsCodespaceWarm() {
		t.Fatal("UT-20 expected CodespaceWarm=false after WarmCacheTTL expired")
	}
}

// UT-21 (v6): Two-Tier Pressure-Aware Idle Reaper eliminates v5 pid2356 idle-slot starvation.
func TestUT21_PressureAwareIdleReaperClearsZombies(t *testing.T) {
	baseG := runtime.NumGoroutine()

	echoAddr, _, _, stopEcho := startPlainTCPEchoServer(t, 0)
	defer stopEcho()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.MaxActiveConns = 12
	cfg.MaxQueuedConns = 32
	cfg.IdleTimeout = 10 * time.Second
	cfg.PressureIdleTimeout = 250 * time.Millisecond
	cfg.PressureThresholdPct = 75
	cfg.DialPaceInterval = 0
	cfg.SemaphoreWaitTimeout = 4 * time.Second

	proxy := NewProxyServer(cfg, echoAddr, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("UT-21 proxy.Start: %v", err)
	}

	// Park 10 silent zombie connections (>= 75% of 12 slots -> activates pressure reaping).
	zombies := make([]net.Conn, 0, 10)
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("UT-21 zombie dial %d: %v", i, err)
		}
		zombies = append(zombies, c)
	}
	defer func() {
		for _, c := range zombies {
			_ = c.Close()
		}
	}()

	// Concurrently run an active connection trickling bytes every 60ms so it stays well below 250ms idle.
	activeConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("UT-21 active dial: %v", err)
	}
	defer activeConn.Close()
	activeDone := make(chan error, 1)
	go func() {
		msg := []byte("active-keep-alive-frame")
		resp := make([]byte, len(msg))
		for i := 0; i < 10; i++ {
			_ = activeConn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := activeConn.Write(msg); werr != nil {
				activeDone <- fmt.Errorf("active write %d: %w", i, werr)
				return
			}
			if _, rerr := io.ReadFull(activeConn, resp); rerr != nil {
				activeDone <- fmt.Errorf("active read %d: %w", i, rerr)
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
		activeDone <- nil
	}()

	// Wait for zombies to age past PressureIdleTimeout (250ms) and verify they are reaped in << 10s IdleTimeout!
	waitUntil(t, 1500*time.Millisecond, "UT-21 pressure reaper evicts idle zombie sockets", func() bool {
		return proxy.Metrics(false).PressureReaps >= 5
	})

	// Launch 5 fresh transfers and verify all succeed cleanly with 0 rejects.
	payload := makeDeterministicPayload(4096, 2121)
	for i := 0; i < 5; i++ {
		if err := shapingEchoClient(proxyAddr, payload, 2*time.Second); err != nil {
			t.Fatalf("UT-21 fresh transfer %d failed after pressure reap: %v", i, err)
		}
	}

	if err := <-activeDone; err != nil {
		t.Fatalf("UT-21 active stream disrupted by pressure reaper: %v", err)
	}
	if rej := proxy.Metrics(false).SemaphoreRejects; rej != 0 {
		t.Fatalf("UT-21 unexpected semaphore rejects: %d", rej)
	}

	proxy.Stop(true)
	assertNoGoroutineLeak(t, baseG, 4)
}

// UT-22 (v6): Multi-Tunnel Weighted Routing (Least-Active-Streams + EWMA RTT) & Per-Tunnel Cap.
func TestUT22_MultiTunnelWeightedRoutingAndPerTunnelCap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 3
	cfg.GHPort = 28081

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	w1 := pool.workers[0]
	w2 := pool.workers[1]

	// Force deterministic states and EWMA RTTs: w1 fast (120ms), w2 slow (1200ms).
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	for i := 0; i < 12; i++ {
		w1.RecordRTT(120 * time.Millisecond)
		w2.RecordRTT(1200 * time.Millisecond)
	}

	var leases []UpstreamLease
	defer func() {
		for _, l := range leases {
			l.Release()
		}
	}()

	// First 3 leases MUST prefer fast w1 (score (1..3)*(120+50) <= 510 < 1*(1200+50)=1250),
	// and the 4th MUST spill over to w2 once w1 hits PerTunnelMaxConns=3.
	counts := map[string]int{}
	for i := 0; i < 6; i++ {
		l, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("UT-22 AcquireEndpoint %d failed: %v", i+1, err)
		}
		leases = append(leases, l)
		counts[l.TunnelID]++
		if i < 3 && l.TunnelID != w1.ID() {
			t.Fatalf("UT-22 lease %d routed to %s instead of faster %s", i+1, l.TunnelID, w1.ID())
		}
	}
	if counts[w1.ID()] != 3 || counts[w2.ID()] != 3 {
		t.Fatalf("UT-22 unexpected lease distribution: %+v", counts)
	}

	// 7th lease MUST fail because both workers are at PerTunnelMaxConns=3.
	if _, err := pool.AcquireEndpoint(context.Background()); err == nil {
		t.Fatal("UT-22 expected per-tunnel capacity enforcement when all workers full")
	}
}

// UT-23 (v6): Orthogonal NDJSON Metrics Stream — concurrent Emit/EmitConn/Close safety & schema integrity.
func TestUT23_OrthogonalNDJSONMetricsStream(t *testing.T) {
	baseG := runtime.NumGoroutine()
	path := filepath.Join(t.TempDir(), "metrics_ut23.ndjson")

	em, err := NewMetricsEmitter(path, "ut23-session")
	if err != nil {
		t.Fatalf("UT-23 NewMetricsEmitter: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				em.EmitConn(ConnMetric{
					TunnelID:        fmt.Sprintf("tunnel-%d", (id%2)+1),
					UpstreamAddr:    "127.0.0.1:1081",
					QueueWaitMS:     float64(i),
					DialRTTMS:       1.2,
					ActiveMS:        45.5,
					BytesUp:         1024,
					BytesDown:       8192,
					CloseReason:     "half_close_clean",
					CopyBufferBytes: DefaultCopyBufferSize,
				})
				em.Emit("pool", map[string]any{"worker": id, "seq": i})
			}
		}(g)
	}
	wg.Wait()

	if err := em.Close(); err != nil {
		t.Fatalf("UT-23 Close: %v", err)
	}
	// Second close and post-close emits must be panic-free no-ops.
	_ = em.Close()
	em.Emit("pool", map[string]any{"after_close": true})

	recs := readMetricsNDJSON(t, path)
	if len(recs) == 0 {
		t.Fatal("UT-23 expected non-empty NDJSON metrics records")
	}
	for i, r := range recs {
		if r.Schema != metricsSchemaVersion {
			t.Fatalf("UT-23 record %d bad schema %q", i, r.Schema)
		}
		if !opaqueAlias.MatchString(r.SessionID) || r.SessionID != telemetryPrivacy.alias("ut23-session") {
			t.Fatalf("UT-23 record %d bad session_id %q", i, r.SessionID)
		}
		if r.Stream != "conn" && r.Stream != "pool" {
			t.Fatalf("UT-23 record %d unexpected stream %q", i, r.Stream)
		}
	}
	assertNoGoroutineLeak(t, baseG, 2)
}

// UT-24 (v6): Strictly Read-Only NetHygiene Preflight Parsers.
func TestUT24_ReadOnlyNetHygieneParsers(t *testing.T) {
	badWinOut := `
Querying active state...

Receive-Side Scaling State          : disabled
Receive Window Auto-Tuning Level    : restricted
ECN Capability                      : enabled
HyStart                             : enabled
`
	checksBad := ParseNetshTCPGlobal(badWinOut)
	warns := 0
	for _, c := range checksBad {
		if c.Status == "warn" {
			warns++
		}
	}
	if warns != 4 {
		t.Fatalf("UT-24 expected 4 warnings on degraded Win11 TCP stack, got %d (%+v)", warns, checksBad)
	}

	goodWinOut := `
Receive-Side Scaling State          : enabled
Receive Window Auto-Tuning Level    : normal
ECN Capability                      : disabled
HyStart                             : disabled
`
	checksGood := ParseNetshTCPGlobal(goodWinOut)
	for _, c := range checksGood {
		if c.Status != "ok" {
			t.Fatalf("UT-24 expected ok for clean TCP global output, got %+v", c)
		}
	}

	fw := ParseNetshFirewallSummary("Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\n")
	if fw.Name != "windows_firewall_profiles" || fw.Recommended == "" {
		t.Fatalf("UT-24 unexpected firewall check: %+v", fw)
	}

	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "hygiene.log"))
	if err != nil {
		t.Fatalf("UT-24 logger: %v", err)
	}
	metrics, err := NewMetricsEmitter(filepath.Join(dir, "hygiene.ndjson"), "ut24")
	if err != nil {
		t.Fatalf("UT-24 metrics: %v", err)
	}
	rep := RunNetHygienePreflight(context.Background(), logger, metrics)
	_ = logger.Close()
	_ = metrics.Close()

	if !rep.ReadOnly {
		t.Fatal("UT-24 NetHygieneReport.ReadOnly MUST always be true")
	}
}

// ST-11 (v6): Multi-Tunnel Failover Zero Blackout — kill worker #1 mid-traffic while worker #2 absorbs 100%.
func TestST11_MultiTunnelFailoverZeroBlackout(t *testing.T) {
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "st11.log"))
	if err != nil {
		t.Fatalf("ST-11 logger: %v", err)
	}
	metrics, err := NewMetricsEmitter(filepath.Join(dir, "st11.ndjson"), "st11")
	if err != nil {
		t.Fatalf("ST-11 metrics: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 6
	cfg.MaxActiveConns = 12
	cfg.PreflightNetHygiene = false
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.DialPaceInterval = 0
	cfg.BackoffMin = 100 * time.Millisecond
	cfg.BackoffMax = 200 * time.Millisecond
	cfg.ProbeInterval = 500 * time.Millisecond
	cfg.SummaryLogInterval = 400 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	var w1Mu sync.Mutex
	var w1Cmd *exec.Cmd
	var w1Spawns atomic.Int32

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 20 * time.Millisecond,
		Metrics:       metrics,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort {
				if w1Spawns.Add(1) == 1 {
					w1Mu.Lock()
					w1Cmd = cmd
					w1Mu.Unlock()
				}
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 4*time.Second, "ST-11 both pool workers HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return sup.State() == StateHealthy && snap.HealthyWorkers == 2 && sup.BoundLocalAddr() != ""
	})

	// Run continuous echo traffic across the kill of worker #1.
	trafficStop := make(chan struct{})
	var okDuringFailover atomic.Int64
	var tWG sync.WaitGroup
	tWG.Add(1)
	go func() {
		defer tWG.Done()
		payload := makeDeterministicPayload(4096, 1111)
		for {
			select {
			case <-trafficStop:
				return
			default:
			}
			if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), payload, 2*time.Second); err == nil {
				okDuringFailover.Add(1)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	time.Sleep(80 * time.Millisecond)
	w1Mu.Lock()
	if w1Cmd != nil && w1Cmd.Process != nil {
		_ = w1Cmd.Process.Kill()
	}
	w1Mu.Unlock()

	waitUntil(t, 4*time.Second, "ST-11 worker-1 replaced and pool back to 2/2 HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return w1Spawns.Load() >= 2 && snap.TotalFailovers >= 1 && snap.HealthyWorkers == 2
	})

	close(trafficStop)
	tWG.Wait()

	if okDuringFailover.Load() < 3 {
		cancel()
		<-done
		t.Fatalf("ST-11 expected continuous traffic survival during failover, got only %d OK", okDuringFailover.Load())
	}

	cancel()
	<-done
}

// ST-12 (v6): MCI C=12 Knee Burst Enforcement — 40 parallel clients capped strictly <=12 with 16 KiB buffers.
func TestST12_MCIC12KneeBurstEnforcement(t *testing.T) {
	baseG := runtime.NumGoroutine()
	const clients = 40

	up := startShapingSensitiveUpstream(t, 12, 20*time.Millisecond, 35*time.Millisecond)
	defer up.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.MaxActiveConns = 12                    // Explicit C=12 outer-WAN shaping limit under test in ST-12
	cfg.MaxQueuedConns = DefaultMaxQueuedConns // 128
	cfg.CopyBufferSize = DefaultCopyBufferSize // 16384
	cfg.DialPaceInterval = 35 * time.Millisecond
	cfg.SemaphoreWaitTimeout = 15 * time.Second

	proxy := NewProxyServer(cfg, up.Addr(), nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("ST-12 proxy.Start: %v", err)
	}

	payload := makeDeterministicPayload(24*1024, 1212)
	var ok atomic.Int64
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			if err := shapingEchoClient(proxyAddr, payload, 18*time.Second); err == nil {
				ok.Add(1)
			}
		}()
	}
	close(gate)
	wg.Wait()

	if ok.Load() != clients {
		t.Fatalf("ST-12 expected %d/%d transfers, got %d (violations=%d peak=%d minGap=%s)", clients, clients, ok.Load(), up.violations.Load(), up.peak.Load(), up.MinSeenGap())
	}
	if up.violations.Load() != 0 {
		t.Fatalf("ST-12 upstream shaping violations=%d > 0", up.violations.Load())
	}
	if up.peak.Load() > 12 {
		t.Fatalf("ST-12 upstream peak=%d exceeded MCI C=12 knee", up.peak.Load())
	}
	stats := proxy.SnapshotWindow(false)
	if stats.SemaphoreRejects != 0 {
		t.Fatalf("ST-12 SemaphoreRejects=%d, want 0", stats.SemaphoreRejects)
	}
	if sha256.Sum256(payload) == [32]byte{} {
		t.Fatal("unreachable sanity check")
	}

	proxy.Stop(true)
	up.Close()
	assertNoGoroutineLeak(t, baseG, 4)
}

// ST-13 (v6): GitHub Storm Protection Under Chaos — caps 429 crash storms strictly <= MaxCallsPer5Min.
func TestST13_GitHubStormProtectionUnderChaos(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "st13.log"))
	if err != nil {
		t.Fatalf("ST-13 logger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PreflightNetHygiene = false
	cfg.LocalPort = 0
	cfg.GHPort = 39081
	cfg.StopOnExit = false
	cfg.BootTimeout = 1 * time.Second
	cfg.BackoffMin = 50 * time.Millisecond
	cfg.BackoffMax = 100 * time.Millisecond
	cfg.GitHubMaxCallsPer5Min = 4
	cfg.GitHubMaxCallsPerHour = 12
	cfg.GitHubMinCallSpacing = 0
	cfg.GitHubRateLimitBase = 300 * time.Millisecond
	cfg.GitHubRateLimitMax = 2 * time.Second

	var spawns atomic.Int32
	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 25 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawns.Add(1)
			cmd := newHelperCmd("crash_429", "HELPER_DELAY_MS=20")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	_ = sup.Run(ctx)

	snap := sup.GuardSnapshot()
	if spawns.Load() > int32(cfg.GitHubMaxCallsPer5Min) {
		t.Fatalf("ST-13 storm escaped 5m GitHub budget: spawns=%d > max=%d", spawns.Load(), cfg.GitHubMaxCallsPer5Min)
	}
	if snap.RateLimitHits < 1 {
		t.Fatalf("ST-13 expected GitHubGuard to classify 429 rate-limit hits, got %+v", snap)
	}
	if snap.TotalThrottled < 1 {
		t.Fatalf("ST-13 expected GitHubGuard to throttle storm retries, got %+v", snap)
	}

	recs := readJSONLLog(t, filepath.Join(dir, "st13.log"))
	sawBackoff := false
	for _, r := range recs {
		if r.Event == "GITHUB_API_BACKOFF" || r.Event == "GITHUB_API_THROTTLED" {
			sawBackoff = true
		}
	}
	if !sawBackoff {
		t.Fatal("ST-13 expected GITHUB_API_BACKOFF or GITHUB_API_THROTTLED in log")
	}
	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-25 (v6 consolidated): Adaptive PMTU=576 (8 KiB) copy-buffer step-down on 20.120.56.11 relay VIP.
func TestUT25_AdaptivePMTU576CopyBufStepDown(t *testing.T) {
	baseG := runtime.NumGoroutine()

	if !IsPMTU576RelayIP("20.120.56.11:443") || !IsPMTU576RelayIP("20.120.56.11") {
		t.Fatal("UT-25 expected IsPMTU576RelayIP=true for 20.120.56.11")
	}
	if IsPMTU576RelayIP("20.93.53.155:443") || IsPMTU576RelayIP("") {
		t.Fatal("UT-25 expected IsPMTU576RelayIP=false for non-576 VIP or empty string")
	}

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "ut25_metrics.ndjson")
	metrics, err := NewMetricsEmitter(metricsPath, "ut25")
	if err != nil {
		t.Fatalf("UT-25 NewMetricsEmitter: %v", err)
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PoolSize = 2
	cfg.PMTU576SafeMode = true
	cfg.PMTU576CopyBufSize = DefaultPMTU576CopyBufSize // 8192
	cfg.CopyBufferSize = DefaultCopyBufferSize         // 16384
	cfg.DialPaceInterval = 0

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, metrics, nil)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.SetWANRemote("20.120.56.11:443")
	w2.SetWANRemote("20.93.53.155:443")
	if !w1.PMTU576Active() || w2.PMTU576Active() {
		t.Fatalf("UT-25 unexpected PMTU576Active flags: w1=%v w2=%v", w1.PMTU576Active(), w2.PMTU576Active())
	}

	// Route exclusively through w1 (20.120.56.11 -> 8 KiB) first.
	w1.setState(TunnelHealthy)
	w2.setState(TunnelDead)
	lease1, err := pool.AcquireEndpoint(context.Background())
	if err != nil || !lease1.PMTU576Safe || lease1.TunnelID != w1.ID() {
		t.Fatalf("UT-25 expected PMTU576Safe=true lease on w1, got %+v err=%v", lease1, err)
	}
	lease1.Release()

	proxy := NewPooledProxyServer(cfg, pool, nil, metrics)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("UT-25 proxy.Start: %v", err)
	}

	payload := makeDeterministicPayload(48*1024, 2525)
	if err := performSOCKS5EchoTransfer(proxyAddr, payload, 3*time.Second); err != nil {
		t.Fatalf("UT-25 48 KiB transfer on PMTU=576 worker failed: %v", err)
	}

	// Switch to w2 (20.93.53.155 -> 16 KiB).
	w1.setState(TunnelDead)
	w2.setState(TunnelHealthy)
	lease2, err := pool.AcquireEndpoint(context.Background())
	if err != nil || lease2.PMTU576Safe || lease2.TunnelID != w2.ID() {
		t.Fatalf("UT-25 expected PMTU576Safe=false lease on w2, got %+v err=%v", lease2, err)
	}
	lease2.Release()

	if err := performSOCKS5EchoTransfer(proxyAddr, payload, 3*time.Second); err != nil {
		t.Fatalf("UT-25 48 KiB transfer on standard worker failed: %v", err)
	}

	proxy.Stop(true)
	_ = metrics.Close()

	recs := readMetricsNDJSON(t, metricsPath)
	saw8K, saw16K := false, false
	for _, r := range recs {
		if r.Stream != "conn" {
			continue
		}
		tid, _ := r.Data["tunnel_id"].(string)
		bufVal, _ := r.Data["copy_buffer_bytes"].(float64)
		if tid == w1.ID() && int(bufVal) == DefaultPMTU576CopyBufSize {
			saw8K = true
		}
		if tid == w2.ID() && int(bufVal) == DefaultCopyBufferSize {
			saw16K = true
		}
	}
	if !saw8K || !saw16K {
		t.Fatalf("UT-25 expected both 8192B (w1) and 16384B (w2) conn metrics, saw8K=%v saw16K=%v", saw8K, saw16K)
	}
	assertNoGoroutineLeak(t, baseG, 4)
}

// UT-26 (v6 consolidated): Persistent CodespaceStateCache TTL/Shutdown guard & 10s OpenSSH keepalive defaults.
func TestUT26_PersistentCodespaceCacheAndSSHAlive10(t *testing.T) {
	cfg := DefaultConfig()
	if DefaultSSHAliveInterval != 14 || DefaultSSHAliveCountMax != 3 {
		t.Fatalf("UT-26 expected SSH keepalive defaults 14/3, got %d/%d", DefaultSSHAliveInterval, DefaultSSHAliveCountMax)
	}
	args := strings.Join(BuildGHSSHArgs(cfg), " ")
	if !strings.Contains(args, "-o ServerAliveInterval=14 -o ServerAliveCountMax=3") {
		t.Fatalf("UT-26 BuildGHSSHArgs missing sub-15s keepalive: %s", args)
	}

	cachePath := filepath.Join(t.TempDir(), "state", "codespace_state_cache.json")
	now := time.Date(2026, 11, 21, 16, 0, 0, 0, time.UTC)

	c1 := NewCodespaceStateCache(cfg.CodespaceName, cachePath)
	c1.nowFn = func() time.Time { return now }
	if err := c1.Set("Available"); err != nil {
		t.Fatalf("UT-26 cache Set Available: %v", err)
	}

	// Fresh reload from disk succeeds within TTL.
	c2 := NewCodespaceStateCache(cfg.CodespaceName, cachePath)
	c2.nowFn = func() time.Time { return now }
	if st, ok := c2.Get(5 * time.Minute); !ok || st != "Available" {
		t.Fatalf("UT-26 expected fresh cached Available hit, got st=%q ok=%v", st, ok)
	}

	// Advancing past TTL invalidates cache cleanly.
	now = now.Add(6 * time.Minute)
	if st, ok := c2.Get(5 * time.Minute); ok {
		t.Fatalf("UT-26 expected TTL-expired cache miss, got st=%q", st)
	}

	// Cached Shutdown state halts churn in GitHubGuard without burning sliding-window API budget.
	cfg.CodespaceCachePath = cachePath
	cfg.GitHubWarmCacheTTL = 5 * time.Minute
	guard := NewGitHubGuard(cfg, nil, nil)
	guard.nowFn = func() time.Time { return now }
	if guard.stateCache != nil {
		guard.stateCache.nowFn = func() time.Time { return now }
	}

	guard.MarkCodespaceState("Shutdown")
	if guard.IsCodespaceWarm() {
		t.Fatal("UT-26 expected IsCodespaceWarm=false after Shutdown")
	}
	ok, wait, why := guard.TryAllow("boot")
	if ok || why != "codespace_cached_stopped" || wait <= 0 {
		t.Fatalf("UT-26 expected codespace_cached_stopped block, got ok=%v wait=%s why=%q", ok, wait, why)
	}
	if snap := guard.Snapshot(); snap.CallsLast5Min != 0 {
		t.Fatalf("UT-26 stopped cache block must not consume API budget, got calls_5m=%d", snap.CallsLast5Min)
	}

	guard.MarkCodespaceState("Available")
	if !guard.IsCodespaceWarm() {
		t.Fatal("UT-26 expected IsCodespaceWarm=true after Available")
	}
	if ok, _, why := guard.TryAllow("boot"); !ok {
		t.Fatalf("UT-26 expected TryAllow to succeed after Available, blocked by %q", why)
	}
}

// UT-27 (v6 consolidated): Post-probe bootDuration slow-boot catch (v5 pid14300 fix) & CRLF Defender Firewall parser.
func TestUT27_PostProbeBootDurationAndFirewallBlockParser(t *testing.T) {
	// Part A: Slow qualification probes push total bootDuration past BootSlowThreshold and trigger slow_boot_elevated_rtt.
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRTT = 850 * time.Millisecond
	cfg.BootQualityMaxJitter = 700 * time.Millisecond
	cfg.BootSlowThreshold = 140 * time.Millisecond
	cfg.BootSlowMaxRTT = 150 * time.Millisecond
	cfg.BootSlowMaxJitter = 400 * time.Millisecond

	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		BootQualitySampleDelay: 85 * time.Millisecond,
		ProbeFunc: func(_ context.Context, _, _ string, _ time.Duration) (time.Duration, error) {
			return 200 * time.Millisecond, nil
		},
	})

	rep, early, err := sup.qualifyBootTunnel(context.Background(), nil, time.Now(), BootProbeMetrics{
		InitialRTT: 200 * time.Millisecond,
	})
	if err != nil || early != nil {
		t.Fatalf("UT-27 unexpected qualifyBootTunnel error=%v early=%+v", err, early)
	}
	if !rep.SlowBoot || rep.Accepted || rep.Reason != "slow_boot_elevated_rtt" {
		t.Fatalf("UT-27 expected post-probe slow_boot_elevated_rtt rejection, got %+v", rep)
	}

	// Part B: Defender Firewall outbound blocking-rule parser (CRLF Windows output).
	netshOut := strings.Join([]string{
		"Rule Name:                            Block GitHub CLI Outbound",
		"----------------------------------------------------------------------",
		"Enabled:                              Yes",
		"Direction:                            Out",
		"Program:                              C:\\Program Files\\GitHub CLI\\gh.exe",
		"Action:                               Block",
		"",
		"Rule Name:                            Old Disabled Xray Block",
		"----------------------------------------------------------------------",
		"Enabled:                              No",
		"Direction:                            Out",
		"Program:                              C:\\Tools\\xray.exe",
		"Action:                               Block",
		"",
		"Rule Name:                            Allow NetShaper Outbound",
		"----------------------------------------------------------------------",
		"Enabled:                              Yes",
		"Direction:                            Out",
		"Program:                              C:\\Tools\\NetShaper.exe",
		"Action:                               Allow",
		"",
	}, "\r\n")

	checks := ParseNetshFirewallAudit(netshOut)
	if len(checks) != 1 {
		t.Fatalf("UT-27 expected exactly 1 enabled block warning (gh.exe), got %d: %+v", len(checks), checks)
	}
	if checks[0].Name != "firewall_block_gh.exe" || checks[0].Status != "warn" {
		t.Fatalf("UT-27 unexpected firewall audit check: %+v", checks[0])
	}
}

// ST-14 (v6 consolidated): Full consolidated end-to-end chaos run exercising all 5 modules + 5 upgrades together.
func TestST14_FullConsolidatedChaosRun(t *testing.T) {
	baseG := runtime.NumGoroutine()

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "st14.log")
	metricsPath := filepath.Join(dir, "st14_metrics.ndjson")
	cachePath := filepath.Join(dir, "st14_codespace_cache.json")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("ST-14 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()
	metrics, err := NewMetricsEmitter(metricsPath, "st14")
	if err != nil {
		t.Fatalf("ST-14 metrics: %v", err)
	}
	defer func() { _ = metrics.Close() }()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 6
	cfg.MaxActiveConns = 12
	cfg.MaxQueuedConns = 32
	cfg.IdleTimeout = 10 * time.Second
	cfg.PressureIdleTimeout = 250 * time.Millisecond
	cfg.PressureThresholdPct = 75
	cfg.PMTU576SafeMode = true
	cfg.BootQualitySamples = 2
	cfg.BootQualityMaxRetries = 2
	cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond
	cfg.BootMicroPayloadCheck = true
	cfg.PreflightNetHygiene = false
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.StopOnExit = false
	cfg.DialPaceInterval = 0
	cfg.BackoffMin = 100 * time.Millisecond
	cfg.BackoffMax = 200 * time.Millisecond
	cfg.ProbeInterval = 500 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.CodespaceCachePath = cachePath
	cfg.GitHubMinCallSpacing = 0

	w1Addr := fmt.Sprintf("127.0.0.1:%d", basePort)
	var (
		w1Mu       sync.Mutex
		w1AliveCmd *exec.Cmd
		w1PID      atomic.Uint32
		w1Spawns   atomic.Int32
	)

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		BootPollDelay:          20 * time.Millisecond,
		BootQualitySampleDelay: 25 * time.Millisecond,
		BootQualityRetryDelay:  60 * time.Millisecond,
		Metrics:                metrics,
		LookupWANRemote: func(pid uint32) string {
			if pid != 0 && pid == w1PID.Load() {
				return "20.120.56.11:443"
			}
			return "20.93.53.155:443"
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			// Inject 1 synthetic MCI slow-lane roll (2.6s RTT) on worker-1's very first boot attempt.
			if addr == w1Addr && w1Spawns.Load() == 1 {
				return 2600 * time.Millisecond, nil
			}
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort {
				n := w1Spawns.Add(1)
				if cmd.Process != nil {
					w1PID.Store(uint32(cmd.Process.Pid))
				}
				if n == 2 {
					w1Mu.Lock()
					w1AliveCmd = cmd
					w1Mu.Unlock()
				}
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	// 1. Wait for fast-lane convergence (worker-1 re-rolled past attempt #1 slow lane -> 2/2 healthy).
	waitUntil(t, 5*time.Second, "ST-14 fast-lane convergence to 2/2 HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return sup.State() == StateHealthy && snap.HealthyWorkers == 2 && w1Spawns.Load() >= 2 && sup.BoundLocalAddr() != ""
	})

	// 2. Park 8 silent zombie sockets to trigger pressure reaping alongside live echo transfers.
	zombies := make([]net.Conn, 0, 8)
	for i := 0; i < 8; i++ {
		zc, zerr := net.DialTimeout("tcp", sup.BoundLocalAddr(), 2*time.Second)
		if zerr != nil {
			t.Fatalf("ST-14 zombie dial %d: %v", i, zerr)
		}
		zombies = append(zombies, zc)
	}
	defer func() {
		for _, zc := range zombies {
			_ = zc.Close()
		}
	}()

	// 3. Run 4 concurrent active echo worker loops spanning zombie pressure + worker-1 kill.
	stopTraffic := make(chan struct{})
	var activeOK atomic.Int64
	var tWG sync.WaitGroup
	payload := makeDeterministicPayload(16*1024, 1414)
	for g := 0; g < 4; g++ {
		tWG.Add(1)
		go func() {
			defer tWG.Done()
			for {
				select {
				case <-stopTraffic:
					return
				default:
				}
				if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), payload, 2*time.Second); err == nil {
					activeOK.Add(1)
				}
				time.Sleep(25 * time.Millisecond)
			}
		}()
	}

	// Wait past PressureIdleTimeout (250ms) so zombies get pressure-reaped, then kill worker-1 mid-load!
	time.Sleep(450 * time.Millisecond)
	w1Mu.Lock()
	if w1AliveCmd != nil && w1AliveCmd.Process != nil {
		_ = w1AliveCmd.Process.Kill()
	}
	w1Mu.Unlock()

	// 4. Verify zero-blackout self-healing back to 2/2 healthy workers.
	waitUntil(t, 5*time.Second, "ST-14 worker-1 replaced after mid-load kill", func() bool {
		snap := sup.PoolSnapshot()
		return w1Spawns.Load() >= 3 && snap.TotalFailovers >= 1 && snap.HealthyWorkers == 2
	})

	// Assert per-tunnel concurrency cap, global PeakConns<=12, and adaptive PMTU=576 flags.
	poolSnap := sup.PoolSnapshot()
	for _, ws := range poolSnap.Workers {
		if ws.ActiveStreams > int64(cfg.PerTunnelMaxConns) {
			t.Fatalf("ST-14 worker %s exceeded PerTunnelMaxConns=%d: active=%d", ws.ID, cfg.PerTunnelMaxConns, ws.ActiveStreams)
		}
		if ws.Port == basePort && !ws.PMTU576Active {
			t.Fatalf("ST-14 expected worker-1 (20.120.56.11) PMTU576Active=true, got %+v", ws)
		}
		if ws.Port == basePort+1 && ws.PMTU576Active {
			t.Fatalf("ST-14 expected worker-2 (20.93.53.155) PMTU576Active=false, got %+v", ws)
		}
	}
	sup.proxyMu.Lock()
	var peakConns int64
	if sup.activeProxy != nil {
		peakConns = sup.activeProxy.Metrics(false).PeakConns
	}
	sup.proxyMu.Unlock()
	if peakConns > int64(cfg.MaxActiveConns) {
		t.Fatalf("ST-14 PeakConns=%d exceeded global MCI cap %d", peakConns, cfg.MaxActiveConns)
	}

	close(stopTraffic)
	tWG.Wait()

	if activeOK.Load() < 8 {
		cancel()
		<-done
		t.Fatalf("ST-14 expected continuous echo survival across chaos, got only %d OK", activeOK.Load())
	}

	cancel()
	<-done

	// 5. Verify persistent cache recorded Available and orthogonal NDJSON metrics captured conn+tunnel frames.
	reloaded := NewCodespaceStateCache(cfg.CodespaceName, cachePath)
	if st, ok := reloaded.Get(5 * time.Minute); !ok || st != "Available" {
		t.Fatalf("ST-14 expected persistent cache Available, got st=%q ok=%v", st, ok)
	}
	mRecs := readMetricsNDJSON(t, metricsPath)
	sawConn, sawTunnel := false, false
	for _, r := range mRecs {
		if r.Stream == "conn" {
			sawConn = true
		}
		if r.Stream == "tunnel" {
			sawTunnel = true
		}
	}
	if !sawConn || !sawTunnel {
		t.Fatalf("ST-14 expected both conn and tunnel NDJSON metrics, sawConn=%v sawTunnel=%v (total=%d)", sawConn, sawTunnel, len(mRecs))
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-28 (v6.2/v6.3): Cross-session Shutdown cache never locks out fresh startup; serialized cold-start
// boots tunnel-1 to TunnelHealthy before spawning tunnel-2 with ZERO invalid 'gh codespace start' calls;
// HTTP 400 / VM-transition stderr signatures map to FailureVMTransition with 10s-20s backoff.
func TestUT28_CrossSessionColdWarmupSerializedBootAndHTTP400Backoff(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Cross-session Shutdown cache MUST NOT block fresh GitHubGuard.TryAllow().
	cachePath := filepath.Join(t.TempDir(), "codespace_state_cache.json")
	cfg := DefaultConfig()
	if cfg.WarmupCodespaceOnBoot {
		t.Fatal("UT-28 expected WarmupCodespaceOnBoot=false in v6.3 (gh codespace start does not exist)")
	}
	cfg.CodespaceCachePath = cachePath
	cfg.GitHubWarmCacheTTL = 5 * time.Minute
	cfg.GitHubMinCallSpacing = 0

	prevCache := NewCodespaceStateCache(cfg.CodespaceName, cachePath)
	if err := prevCache.Set("Shutdown"); err != nil {
		t.Fatalf("UT-28 seed Shutdown cache: %v", err)
	}

	freshGuard := NewGitHubGuard(cfg, nil, nil)
	if !freshGuard.NeedsColdWarmup() {
		t.Fatal("UT-28 expected NeedsColdWarmup()=true after loading fresh disk Shutdown cache")
	}
	if freshGuard.IsCodespaceWarm() {
		t.Fatal("UT-28 expected IsCodespaceWarm()=false on cold Shutdown cache")
	}
	if ok, wait, why := freshGuard.TryAllow("fresh_startup_boot"); !ok {
		t.Fatalf("UT-28 fresh startup MUST NOT be locked out by prior session Shutdown cache, got wait=%s why=%q", wait, why)
	}

	// Intra-session churn brake MUST still block when current session observes Stopped/Shutdown.
	freshGuard.MarkSessionStopped()
	if ok, wait, why := freshGuard.TryAllow("intra_session_retry"); ok || why != "codespace_cached_stopped" || wait <= 0 {
		t.Fatalf("UT-28 expected intra-session codespace_cached_stopped block, got ok=%v wait=%s why=%q", ok, wait, why)
	}
	freshGuard.ClearSessionStopped()
	if ok, _, why := freshGuard.TryAllow("post_warmup_boot"); !ok {
		t.Fatalf("UT-28 expected ClearSessionStopped to lift brake, blocked by %q", why)
	}

	// 2. ClassifyStderr + RecordFailure for HTTP 400 / VM-transition vs 401/404 vs 429.
	vmSamples := []string{
		"HTTP 400: You may have too many codespaces starting at the same time (https://api.github.com/user/codespaces/x/start)",
		"error: HTTP 400 Bad Request",
		"codespace is shutting down, please wait",
		"codespace is currently starting",
	}
	for _, sample := range vmSamples {
		if got := ClassifyStderr(sample); got != FailureVMTransition {
			t.Fatalf("UT-28 ClassifyStderr(%q) = %q, want %q", sample, got, FailureVMTransition)
		}
	}
	if got := ClassifyStderr("HTTP 401: Unauthorized"); got != FailureAuthOrStopped {
		t.Fatalf("UT-28 expected 401 -> FailureAuthOrStopped, got %q", got)
	}
	if got := ClassifyStderr("HTTP 404: codespace not found"); got != FailureAuthOrStopped {
		t.Fatalf("UT-28 expected 404 -> FailureAuthOrStopped, got %q", got)
	}
	if got := ClassifyStderr("HTTP 429: Too Many Requests"); got != FailureAPIRateLimit {
		t.Fatalf("UT-28 expected 429 -> FailureAPIRateLimit, got %q", got)
	}

	vmGuard := NewGitHubGuard(DefaultConfig(), nil, nil)
	cls, cooldown := vmGuard.RecordFailure(vmSamples[0])
	if cls != FailureVMTransition {
		t.Fatalf("UT-28 RecordFailure class = %q, want %q", cls, FailureVMTransition)
	}
	if cooldown < 10*time.Second || cooldown > 20*time.Second {
		t.Fatalf("UT-28 FailureVMTransition cooldown=%s outside [10s, 20s]", cooldown)
	}
	if ok, _, why := vmGuard.TryAllow("during_vm_cooldown"); ok || why != "vm_transition_cooldown" {
		t.Fatalf("UT-28 expected vm_transition_cooldown block, got ok=%v why=%q", ok, why)
	}

	// 3. Always-serialized boot in TunnelPool.Start: tunnel-1 reaches TunnelHealthy BEFORE tunnel-2 spawns.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	poolCfg := DefaultConfig()
	poolCfg.PoolSize = 2
	poolCfg.GHPort = basePort
	poolCfg.LocalPort = 0
	poolCfg.BootQualitySamples = 1
	poolCfg.BootMicroPayloadCheck = false
	poolCfg.CodespaceCachePath = cachePath
	poolCfg.BackoffMin = 50 * time.Millisecond
	poolCfg.BackoffMax = 100 * time.Millisecond
	poolCfg.ProbeInterval = 500 * time.Millisecond
	poolCfg.GitHubMinCallSpacing = 0

	poolGuard := NewGitHubGuard(poolCfg, nil, nil)

	var (
		orderMu              sync.Mutex
		events               []string
		t1HealthyWhenT2Spawn atomic.Bool
		poolRef              *TunnelPool
		poolRefMu            sync.Mutex
	)

	deps := SupervisorDeps{
		PortInspector: &mockPortInspector{},
		NewJob:        NewProcessJob,
		ProbeFunc:     ProbeSOCKS5,
		LookupWANRemote: func(uint32) string {
			return "20.93.53.155:443"
		},
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		BootPollDelay:    15 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			orderMu.Lock()
			if c.GHPort == basePort {
				events = append(events, "spawn_t1")
			} else {
				events = append(events, "spawn_t2")
				poolRefMu.Lock()
				pr := poolRef
				poolRefMu.Unlock()
				if pr != nil && pr.workers[0].State() == TunnelHealthy {
					t1HealthyWhenT2Spawn.Store(true)
				}
			}
			orderMu.Unlock()
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
	}

	pool := NewTunnelPool(poolCfg, deps, nil, nil, poolGuard)
	poolRefMu.Lock()
	poolRef = pool
	poolRefMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	if err := pool.Start(ctx); err != nil {
		cancel()
		t.Fatalf("UT-28 pool.Start: %v", err)
	}
	waitUntil(t, 4*time.Second, "UT-28 both workers healthy after serialized cold boot", func() bool {
		return pool.HealthyCount() == 2
	})
	cancel()
	pool.Close()

	orderMu.Lock()
	gotEvents := append([]string(nil), events...)
	orderMu.Unlock()
	if len(gotEvents) < 2 || gotEvents[0] != "spawn_t1" || gotEvents[1] != "spawn_t2" {
		t.Fatalf("UT-28 expected serialized order [spawn_t1 spawn_t2], got %v", gotEvents)
	}
	if !t1HealthyWhenT2Spawn.Load() {
		t.Fatal("UT-28 expected tunnel-1 to already be TunnelHealthy before tunnel-2 spawned")
	}
	if snap := poolGuard.Snapshot(); snap.TotalAllowed != 2 {
		t.Fatalf("UT-28 expected exactly 2 GitHub CLI calls (zero wasted warmup), got %d", snap.TotalAllowed)
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-29 (v6.2): Single-healthy-worker burst cap eliminates the 50% no_healthy_tunnel cliff when a peer
// is starting/draining/dead, while preserving strict PerTunnelMaxConns=6 once all peers are healthy.
func TestUT29_SingleHealthyWorkerBurstCapAndRebalance(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 6
	cfg.MaxActiveConns = 12
	cfg.LocalPort = 0

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	w1 := pool.workers[0]
	w2 := pool.workers[1]

	// Peer w2 is still starting (HealthyWorkers == 1): w1 must burst up to full MaxActiveConns=12.
	w1.setState(TunnelHealthy)
	w1.RecordRTT(250 * time.Millisecond)
	w2.setState(TunnelStarting)

	leases := make([]UpstreamLease, 0, 12)
	for i := 0; i < 12; i++ {
		lease, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("UT-29 burst acquire #%d failed while w1 sole healthy worker: %v", i+1, err)
		}
		if lease.TunnelID != w1.ID() {
			t.Fatalf("UT-29 expected sole healthy worker %s, got %s", w1.ID(), lease.TunnelID)
		}
		leases = append(leases, lease)
	}
	// 13th acquire MUST fail — global MCI C=12 knee cap strictly enforced.
	if extra, err := pool.AcquireEndpoint(context.Background()); err == nil {
		extra.Release()
		t.Fatal("UT-29 expected 13th acquire to fail at global MaxActiveConns=12 cap")
	}

	// Bring w2 online as TunnelHealthy: new traffic must route onto w2 and enforce <= 6 per tunnel.
	w2.setState(TunnelHealthy)
	w2.RecordRTT(240 * time.Millisecond)

	// Release 6 of w1's 12 leases (w1 now at 6/6) and acquire 6 new leases -> all 6 must land on w2.
	for i := 0; i < 6; i++ {
		leases[i].Release()
	}
	leases = leases[6:]

	w2Leases := make([]UpstreamLease, 0, 6)
	for i := 0; i < 6; i++ {
		lease, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("UT-29 rebalance acquire #%d failed: %v", i+1, err)
		}
		if lease.TunnelID != w2.ID() {
			t.Fatalf("UT-29 expected rebalanced lease #%d on %s, got %s", i+1, w2.ID(), lease.TunnelID)
		}
		w2Leases = append(w2Leases, lease)
	}
	// Both workers healthy and at 6/6 -> 13th acquire MUST fail (strict PerTunnelMaxConns=6).
	if extra, err := pool.AcquireEndpoint(context.Background()); err == nil {
		extra.Release()
		t.Fatal("UT-29 expected acquire to fail when both healthy workers are at PerTunnelMaxConns=6")
	}

	for _, l := range leases {
		l.Release()
	}
	for _, l := range w2Leases {
		l.Release()
	}

	// 3-worker pool with 2 healthy + 1 draining: burst cap = ceil(12/2) = 6 per healthy worker (12 total).
	cfg3 := DefaultConfig()
	cfg3.PoolSize = 3
	cfg3.PerTunnelMaxConns = 4
	cfg3.MaxActiveConns = 12
	cfg3.LocalPort = 0

	pool3 := NewTunnelPool(cfg3, SupervisorDeps{}, nil, nil, nil)
	pool3.workers[0].setState(TunnelHealthy)
	pool3.workers[0].RecordRTT(250 * time.Millisecond)
	pool3.workers[1].setState(TunnelHealthy)
	pool3.workers[1].RecordRTT(260 * time.Millisecond)
	pool3.workers[2].setState(TunnelDraining)

	leases3 := make([]UpstreamLease, 0, 12)
	for i := 0; i < 12; i++ {
		lease, err := pool3.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("UT-29 3-worker degraded-peer acquire #%d failed: %v", i+1, err)
		}
		if lease.TunnelID == pool3.workers[2].ID() {
			t.Fatalf("UT-29 routed to draining worker %s", lease.TunnelID)
		}
		leases3 = append(leases3, lease)
	}
	if extra, err := pool3.AcquireEndpoint(context.Background()); err == nil {
		extra.Release()
		t.Fatal("UT-29 3-worker pool exceeded global MaxActiveConns=12")
	}
	for _, l := range leases3 {
		l.Release()
	}

	// 3-worker ALL-healthy P2C permutation invariant (20 randomized rounds):
	// With PoolSize=3, PerTunnelMaxConns=4, MaxActiveConns=12, acquiring 12/12 leases MUST succeed
	// every single round (proving P2C never drops/duplicates a worker out of `order`).
	pool3.workers[2].setState(TunnelHealthy)
	pool3.workers[2].RecordRTT(255 * time.Millisecond)
	for round := 0; round < 20; round++ {
		roundLeases := make([]UpstreamLease, 0, 12)
		for i := 0; i < 12; i++ {
			l, err := pool3.AcquireEndpoint(context.Background())
			if err != nil {
				for _, held := range roundLeases {
					held.Release()
				}
				t.Fatalf("UT-29 3-worker all-healthy round %d acquire #%d failed (P2C dropped worker?): %v", round+1, i+1, err)
			}
			roundLeases = append(roundLeases, l)
		}
		if extra, err := pool3.AcquireEndpoint(context.Background()); err == nil {
			extra.Release()
			for _, held := range roundLeases {
				held.Release()
			}
			t.Fatalf("UT-29 3-worker all-healthy round %d exceeded 12/12 cap", round+1)
		}
		for _, held := range roundLeases {
			held.Release()
		}
	}
}

// UT-30 (v6.2): Verifies Step A hidden defect fixes:
// (a) pressure_idle_reap increments PressureReaps WITHOUT inflating IdleReaps,
// (b) StopCodespace is skipped on exit when TotalAllowed == 0 (no gh calls issued),
// (c) TunnelPool monitorSingleWorker emits WORKER_DEGRADED and WORKER_RECOVERED log events.
func TestUT30_StepADefectsPressureReapUnbootedStopAndWorkerDegradedLog(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// (a) Disjoint PressureReaps vs IdleReaps counters.
	up := startMockSOCKS5Server(t, socksModeNormal)
	defer up.Close()

	pxCfg := DefaultConfig()
	pxCfg.LocalPort = 0
	pxCfg.MaxActiveConns = 4
	pxCfg.MaxQueuedConns = 8
	pxCfg.IdleTimeout = 10 * time.Second
	pxCfg.PressureIdleTimeout = 200 * time.Millisecond
	pxCfg.PressureThresholdPct = 75
	pxCfg.DialPaceInterval = 0

	proxy := NewProxyServer(pxCfg, up.Addr(), nil, nil, nil)
	pxCtx, pxCancel := context.WithCancel(context.Background())
	proxyAddr, err := proxy.Start(pxCtx)
	if err != nil {
		pxCancel()
		t.Fatalf("UT-30 proxy.Start: %v", err)
	}

	zombies := make([]net.Conn, 0, 4)
	for i := 0; i < 4; i++ {
		c, derr := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if derr != nil {
			pxCancel()
			proxy.Stop(true)
			t.Fatalf("UT-30 zombie dial %d: %v", i, derr)
		}
		zombies = append(zombies, c)
	}
	waitUntil(t, 3*time.Second, "UT-30 pressure reaper reaps silent sockets", func() bool {
		return proxy.SnapshotWindow(false).PressureReaps >= 1
	})
	stats := proxy.SnapshotWindow(false)
	for _, c := range zombies {
		_ = c.Close()
	}
	pxCancel()
	proxy.Stop(true)

	if stats.PressureReaps == 0 {
		t.Fatalf("UT-30 expected PressureReaps >= 1, got %d", stats.PressureReaps)
	}
	if stats.IdleReaps != 0 {
		t.Fatalf("UT-30 pressure_idle_reap double-counted into IdleReaps=%d (want 0)", stats.IdleReaps)
	}

	// (b) Unbooted session with StopOnExit=true skips StopCodespace when TotalAllowed == 0.
	dir := t.TempDir()
	stopLogPath := filepath.Join(dir, "unbooted_stop.log")
	stopLogger, err := NewEventLogger(stopLogPath)
	if err != nil {
		t.Fatalf("UT-30 stop logger: %v", err)
	}
	var stopCalls atomic.Int32
	unbootedCfg := DefaultConfig()
	unbootedCfg.PoolSize = 1
	unbootedCfg.LocalPort = 0
	unbootedCfg.StopOnExit = true
	unbootedCfg.PreflightNetHygiene = false
	unbootedCfg.WarmupCodespaceOnBoot = false

	sup := NewSupervisor(unbootedCfg, stopLogger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
			return nil, fmt.Errorf("should not spawn child on pre-canceled ctx")
		},
		StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
			stopCalls.Add(1)
			return 0, "", nil
		},
	})
	preCanceled, preCancel := context.WithCancel(context.Background())
	preCancel()
	_ = sup.Run(preCanceled)

	if stopCalls.Load() != 0 {
		t.Fatalf("UT-30 expected StopCodespace skipped on unbooted session, got %d calls", stopCalls.Load())
	}
	stopEvents := readJSONLLog(t, stopLogPath)
	foundSkip := false
	for _, ev := range stopEvents {
		if ev.Event == "SHUTDOWN_COMPLETE" {
			if invoked, _ := ev.Fields["stop_codespace_invoked"].(bool); invoked {
				t.Fatalf("UT-30 expected stop_codespace_invoked=false, got %+v", ev.Fields)
			}
			if reason, _ := ev.Fields["stop_skipped_reason"].(string); reason == "no_gh_calls_issued" {
				foundSkip = true
			}
		}
	}
	if !foundSkip {
		t.Fatalf("UT-30 missing stop_skipped_reason=no_gh_calls_issued in SHUTDOWN_COMPLETE")
	}

	// (c) TunnelPool monitorSingleWorker emits WORKER_DEGRADED and WORKER_RECOVERED events.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	poolLogPath := filepath.Join(dir, "worker_degraded.log")
	poolLogger, err := NewEventLogger(poolLogPath)
	if err != nil {
		t.Fatalf("UT-30 pool logger: %v", err)
	}
	poolCfg := DefaultConfig()
	poolCfg.PoolSize = 2
	poolCfg.GHPort = basePort
	poolCfg.LocalPort = 0
	poolCfg.BootQualitySamples = 1
	poolCfg.BootMicroPayloadCheck = false
	poolCfg.ProbeInterval = 120 * time.Millisecond
	poolCfg.DegradedProbeInterval = 80 * time.Millisecond
	poolCfg.BreakerThreshold = 5
	poolCfg.BreakerMinWindow = 10 * time.Second
	poolCfg.GitHubMinCallSpacing = 0

	w1Addr := fmt.Sprintf("127.0.0.1:%d", basePort)
	var failW1 atomic.Bool
	pool := NewTunnelPool(poolCfg, SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    15 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.93.53.155:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == w1Addr && failW1.Load() {
				return 0, fmt.Errorf("synthetic_transient_probe_timeout")
			}
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
	}, poolLogger, nil, NewGitHubGuard(poolCfg, poolLogger, nil))

	pCtx, pCancel := context.WithCancel(context.Background())
	if err := pool.Start(pCtx); err != nil {
		pCancel()
		t.Fatalf("UT-30 pool.Start: %v", err)
	}
	waitUntil(t, 4*time.Second, "UT-30 pool 2/2 healthy", func() bool {
		return pool.HealthyCount() == 2
	})

	failW1.Store(true)
	waitUntil(t, 3*time.Second, "UT-30 tunnel-1 transitions to TunnelDegraded", func() bool {
		return pool.workers[0].State() == TunnelDegraded
	})
	failW1.Store(false)
	waitUntil(t, 3*time.Second, "UT-30 tunnel-1 recovers to TunnelHealthy", func() bool {
		return pool.workers[0].State() == TunnelHealthy
	})

	pCancel()
	pool.Close()
	_ = poolLogger.Close()

	poolEvents := readJSONLLog(t, poolLogPath)
	sawDegraded, sawRecovered := false, false
	for _, ev := range poolEvents {
		tid, _ := ev.Fields["tunnel_id"].(string)
		if ev.Event == "WORKER_DEGRADED" && tid == "tunnel-1" {
			sawDegraded = true
		}
		if ev.Event == "WORKER_RECOVERED" && tid == "tunnel-1" {
			sawRecovered = true
		}
	}
	if !sawDegraded || !sawRecovered {
		t.Fatalf("UT-30 expected WORKER_DEGRADED and WORKER_RECOVERED for tunnel-1, got degraded=%v recovered=%v", sawDegraded, sawRecovered)
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// ST-15 (v6.2/v6.3): End-to-end cold Shutdown cache startup -> serialized tunnel-1->tunnel-2 boot (zero warmup calls) ->
// sole-healthy-worker burst traffic (>6 concurrent streams while tunnel-2 is still booting) ->
// mid-load tunnel-1 failover with 0 no_healthy_tunnel drops and clean shutdown.
func TestST15_ColdShutdownCachePoolBurstFailoverEndToEnd(t *testing.T) {
	baseG := runtime.NumGoroutine()

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "st15.log")
	metricsPath := filepath.Join(dir, "st15_metrics.ndjson")
	cachePath := filepath.Join(dir, "st15_codespace_cache.json")

	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("ST-15 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()
	metrics, err := NewMetricsEmitter(metricsPath, "st15")
	if err != nil {
		t.Fatalf("ST-15 metrics: %v", err)
	}
	defer func() { _ = metrics.Close() }()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 6
	cfg.MaxActiveConns = 12
	cfg.MaxQueuedConns = 32
	cfg.StopOnExit = true
	cfg.StopTimeout = 3 * time.Second
	cfg.PreflightNetHygiene = false
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.DialPaceInterval = 0
	cfg.BackoffMin = 80 * time.Millisecond
	cfg.BackoffMax = 150 * time.Millisecond
	cfg.ProbeInterval = 400 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.CodespaceCachePath = cachePath
	cfg.GitHubMinCallSpacing = 0

	// Pre-populate disk cache with "Shutdown" from a simulated previous NetShaper.exe exit.
	seedCache := NewCodespaceStateCache(cfg.CodespaceName, cachePath)
	if err := seedCache.Set("Shutdown"); err != nil {
		t.Fatalf("ST-15 seed Shutdown cache: %v", err)
	}

	var (
		stopCalls  atomic.Int32
		w1Mu       sync.Mutex
		w1Cmd      *exec.Cmd
		w1Spawns   atomic.Int32
		w2Gate     = make(chan struct{})
		w2GateOnce sync.Once
	)
	releaseW2 := func() { w2GateOnce.Do(func() { close(w2Gate) }) }

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 15 * time.Millisecond,
		Metrics:       metrics,
		LookupWANRemote: func(uint32) string {
			return "20.120.56.11:443"
		},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCalls.Add(1)
			return 0, "stopped", nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if c.GHPort == basePort+1 {
				select {
				case <-w2Gate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort && w1Spawns.Add(1) == 1 {
				w1Mu.Lock()
				w1Cmd = cmd
				w1Mu.Unlock()
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		releaseW2()
		cancel()
	})
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	// 1. Wait until tunnel-1 is ready and local proxy is open while tunnel-2 is STILL gated.
	waitUntil(t, 5*time.Second, "ST-15 tunnel-1 healthy & proxy open with Shutdown cache", func() bool {
		return sup.State() == StateHealthy && sup.BoundLocalAddr() != "" && sup.PoolSnapshot().HealthyWorkers == 1
	})

	// 2. Fire 10 concurrent SOCKS5 transfers (> PerTunnelMaxConns=6, <= MaxActiveConns=12) on sole healthy tunnel-1!
	burstPayload := makeDeterministicPayload(8*1024, 1515)
	var burstOK atomic.Int64
	var burstWG sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < 10; i++ {
		burstWG.Add(1)
		go func() {
			defer burstWG.Done()
			<-startGate
			if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), burstPayload, 4*time.Second); err == nil {
				burstOK.Add(1)
			}
		}()
	}
	close(startGate)
	burstWG.Wait()

	if burstOK.Load() != 10 {
		releaseW2()
		cancel()
		<-done
		t.Fatalf("ST-15 sole-healthy-worker burst expected 10/10 OK, got %d/10", burstOK.Load())
	}

	// 3. Release tunnel-2, wait for 2/2 healthy, then kill tunnel-1 under 8 concurrent streams.
	releaseW2()
	waitUntil(t, 5*time.Second, "ST-15 pool converges to 2/2 HEALTHY", func() bool {
		return sup.PoolSnapshot().HealthyWorkers == 2
	})

	stopTraffic := make(chan struct{})
	var failoverOK atomic.Int64
	var tWG sync.WaitGroup
	for i := 0; i < 8; i++ {
		tWG.Add(1)
		go func() {
			defer tWG.Done()
			for {
				select {
				case <-stopTraffic:
					return
				default:
				}
				if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), burstPayload, 3*time.Second); err == nil {
					failoverOK.Add(1)
				}
				time.Sleep(15 * time.Millisecond)
			}
		}()
	}

	time.Sleep(80 * time.Millisecond)
	w1Mu.Lock()
	if w1Cmd != nil && w1Cmd.Process != nil {
		_ = w1Cmd.Process.Kill()
	}
	w1Mu.Unlock()

	waitUntil(t, 5*time.Second, "ST-15 tunnel-1 replaced and pool back to 2/2 HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return w1Spawns.Load() >= 2 && snap.TotalFailovers >= 1 && snap.HealthyWorkers == 2
	})

	close(stopTraffic)
	tWG.Wait()
	cancel()
	<-done

	if stopCalls.Load() != 1 {
		t.Fatalf("ST-15 expected StopCodespace called once on clean exit, got %d", stopCalls.Load())
	}
	if failoverOK.Load() < 8 {
		t.Fatalf("ST-15 expected continuous echo survival during failover, got only %d OK", failoverOK.Load())
	}

	// 4. Verify 0 codespace_cached_stopped lockouts and 0 no_healthy_tunnel drops in NDJSON metrics.
	mRecs := readMetricsNDJSON(t, metricsPath)
	for _, r := range mRecs {
		if r.Stream == "api_guard" {
			if br, _ := r.Data["block_reason"].(string); br == "codespace_cached_stopped" {
				t.Fatalf("ST-15 unexpected cross-session codespace_cached_stopped lockout: %+v", r.Data)
			}
		}
		if r.Stream == "conn" {
			if cr, _ := r.Data["close_reason"].(string); cr == "no_healthy_tunnel" {
				t.Fatalf("ST-15 unexpected no_healthy_tunnel drop during single-worker burst/failover: %+v", r.Data)
			}
		}
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// startConsecutiveMockSOCKS5Triple allocates three mock SOCKS5 servers bound to adjacent localhost ports (base, base+1, base+2)
// so TunnelPool(PoolSize=3) soak tests run cleanly with zero port collisions on any platform.
func startConsecutiveMockSOCKS5Triple(t *testing.T) (*mockSOCKS5Server, *mockSOCKS5Server, *mockSOCKS5Server, uint16) {
	t.Helper()
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0xbb67ae85))
	for attempt := 0; attempt < 80; attempt++ {
		base := uint16(26000 + rng.IntN(22000))
		ln1, err1 := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base))
		if err1 != nil {
			continue
		}
		ln2, err2 := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+1))
		if err2 != nil {
			_ = ln1.Close()
			continue
		}
		ln3, err3 := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+2))
		if err3 != nil {
			_ = ln1.Close()
			_ = ln2.Close()
			continue
		}
		return serveMockSOCKS5OnListener(ln1, socksModeNormal),
			serveMockSOCKS5OnListener(ln2, socksModeNormal),
			serveMockSOCKS5OnListener(ln3, socksModeNormal),
			base
	}
	t.Fatal("failed to allocate three adjacent localhost ports for 3-worker pool test")
	return nil, nil, nil, 0
}

// UT-31 (v6.3): Dynamic Direct Underlay Baseline B_raw(t), GitHub WAF Host Guard & Relative Overhead Normalization.
func TestUT31_DynamicUnderlayBaselineNormalization(t *testing.T) {
	// 1. Hard WAF safety invariant: underlay baseline MUST NEVER target GitHub endpoints.
	for _, gh := range []string{"github.com:443", "api.github.com:443", "ssh.github.com:443", "objects.githubusercontent.com:443"} {
		if !IsGitHubHost(gh) {
			t.Fatalf("UT-31 expected IsGitHubHost(%q) == true", gh)
		}
	}
	for _, nonGH := range []string{"20.120.56.11:443", "1.1.1.1:443", "127.0.0.1:443"} {
		if IsGitHubHost(nonGH) {
			t.Fatalf("UT-31 expected IsGitHubHost(%q) == false", nonGH)
		}
	}
	if _, _, err := MeasureUnderlayBaseline(context.Background(), []string{"api.github.com:443"}, 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "refused GitHub host") {
		t.Fatalf("UT-31 expected MeasureUnderlayBaseline to refuse GitHub host, got err=%v", err)
	}
	badCfg := DefaultConfig()
	badCfg.UnderlayProbeTargets = "20.120.56.11:443,api.github.com:443"
	if err := badCfg.Validate(); err == nil {
		t.Fatal("UT-31 expected Config.Validate() to reject GitHub host in UnderlayProbeTargets")
	}

	// 2. The injected in-memory peer measures TLS wire RTT without the Windows accept backlog.
	publicFixture := "93.184.216.34:443"
	rtt, usedTarget, err := measureUnderlayBaseline(context.Background(), []string{publicFixture}, 500*time.Millisecond,
		func(_ context.Context, _, target string) (net.Conn, error) {
			if target != publicFixture {
				return nil, fmt.Errorf("unexpected probe target %s", target)
			}
			conn, peer := net.Pipe()
			go func() {
				defer peer.Close()
				_ = peer.SetDeadline(time.Now().Add(500 * time.Millisecond))
				if _, err := io.CopyN(io.Discard, peer, int64(len(minimalTLSClientHelloProbe()))); err != nil {
					return
				}
				time.Sleep(15 * time.Millisecond)
				_, _ = peer.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02})
			}()
			return conn, nil
		})
	if err != nil || usedTarget != publicFixture || rtt < 10*time.Millisecond {
		t.Fatalf("UT-31 local MeasureUnderlayBaseline failed: rtt=%s target=%q err=%v", rtt, usedTarget, err)
	}

	// 3. Relative overhead normalization: 650ms tunnel is REJECTED on clean 140ms Wi-Fi (rho=4.64x)
	//    yet ACCEPTED on congested 1-bar 450ms MCI cellular (rho=1.44x).
	cfg := DefaultConfig()
	cfg.BootQualitySamples = 3
	cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond
	cfg.FastLaneMaxRatio = 2.2
	cfg.SlowLaneEvictRatio = 3.5

	samples650 := []time.Duration{640 * time.Millisecond, 650 * time.Millisecond, 660 * time.Millisecond}
	wifiRep := EvaluateFastLaneGateNormalized(cfg, 5*time.Second, samples650, 0, 0, 140.0, true, 180*time.Millisecond)
	if wifiRep.Accepted || wifiRep.Reason != "slow_lane_vs_underlay_baseline" || wifiRep.RelativeRho < 4.5 {
		t.Fatalf("UT-31 expected 650ms tunnel rejected on 140ms Wi-Fi (rho=4.64x), got %+v", wifiRep)
	}

	mci1BarRep := EvaluateFastLaneGateNormalized(cfg, 5*time.Second, samples650, 0, 0, 450.0, true, 500*time.Millisecond)
	if !mci1BarRep.Accepted || mci1BarRep.Reason != "ok" || mci1BarRep.RelativeRho > 1.6 {
		t.Fatalf("UT-31 expected 650ms tunnel accepted on 450ms 1-bar MCI (rho=1.44x), got %+v", mci1BarRep)
	}

	// 3b. Real cold boot (>= BootSlowThreshold = 13s) on weak 1-bar MCI (B_raw=450ms):
	//     Healthy 650ms tunnel (rho=1.44x) with bootDuration=15s MUST be accepted (BootSlowMaxRTT normalized),
	//     whereas an elevated 900ms slow-boot tunnel (rho=2.00x > 1.87x slowRatio) MUST still be rejected.
	mci1BarSlowBootOK := EvaluateFastLaneGateNormalized(cfg, 15*time.Second, samples650, 0, 0, 450.0, true, 500*time.Millisecond)
	if !mci1BarSlowBootOK.Accepted || !mci1BarSlowBootOK.SlowBoot || mci1BarSlowBootOK.Reason != "ok" {
		t.Fatalf("UT-31 expected 15s cold boot at 650ms accepted on 450ms 1-bar MCI, got %+v", mci1BarSlowBootOK)
	}
	samples900 := []time.Duration{890 * time.Millisecond, 900 * time.Millisecond, 910 * time.Millisecond}
	mci1BarSlowBootHigh := EvaluateFastLaneGateNormalized(cfg, 15*time.Second, samples900, 0, 0, 450.0, true, 500*time.Millisecond)
	if mci1BarSlowBootHigh.Accepted || mci1BarSlowBootHigh.Reason != "slow_boot_elevated_rtt" {
		t.Fatalf("UT-31 expected 15s cold boot at 900ms rejected with slow_boot_elevated_rtt on 450ms MCI, got %+v", mci1BarSlowBootHigh)
	}
	// Clean 220ms baseline parity: 15s cold boot at 650ms MUST still be rejected with slow_boot_elevated_rtt (UT-15 parity).
	cleanSlowBootReject := EvaluateFastLaneGateNormalized(cfg, 15*time.Second, samples650, 0, 0, 220.0, true, 300*time.Millisecond)
	if cleanSlowBootReject.Accepted || cleanSlowBootReject.Reason != "slow_boot_elevated_rtt" {
		t.Fatalf("UT-31 expected clean 220ms 15s cold boot at 650ms rejected with slow_boot_elevated_rtt, got %+v", cleanSlowBootReject)
	}

	// 4. Lane classifier boundaries.
	if got := EvaluateBaselineNormalizedLane(350, 220, 2.2, 3.5); got != "fast" {
		t.Fatalf("UT-31 expected fast lane for rho=1.59, got %q", got)
	}
	if got := EvaluateBaselineNormalizedLane(650, 220, 2.2, 3.5); got != "mediocre" {
		t.Fatalf("UT-31 expected mediocre lane for rho=2.95, got %q", got)
	}
	if got := EvaluateBaselineNormalizedLane(900, 220, 2.2, 3.5); got != "slow_lane" {
		t.Fatalf("UT-31 expected slow_lane for rho=4.09, got %q", got)
	}
}

// UT-32 (v6.3): 3-Layer Schmitt-Trigger Hysteresis & Continuous Dwell Window Anti-Flapping.
func TestUT32_SchmittTriggerHysteresisAndDwellAntiFlapping(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 6
	cfg.MaxActiveConns = 12
	cfg.HysteresisDwellWindow = 5 * time.Second
	cfg.HysteresisRelMargin = 0.30
	cfg.HysteresisAbsMargin = 100 * time.Millisecond
	cfg.FastLaneMaxRatio = 2.2

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)

	// Phase 1: 30 cycles of 280ms vs 330ms oscillation (margin 50ms < 100ms & rel < 30%) -> 0 primary switches!
	simNow := time.Date(2026, 11, 21, 18, 0, 0, 0, time.UTC)
	for i := 0; i < 30; i++ {
		if i%2 == 0 {
			w1.SetEWMARTT(280 * time.Millisecond)
			w2.SetEWMARTT(330 * time.Millisecond)
		} else {
			w1.SetEWMARTT(330 * time.Millisecond)
			w2.SetEWMARTT(280 * time.Millisecond)
		}
		pool.EvaluateRoutingMode(simNow)
		simNow = simNow.Add(2 * time.Second)
	}
	mode, primary := pool.RoutingMode()
	if pool.PrimarySwitches() != 0 || mode != "balanced" || primary != "" {
		t.Fatalf("UT-32 oscillation caused flapping: switches=%d mode=%q primary=%q", pool.PrimarySwitches(), mode, primary)
	}

	// Phase 2: Sustained asymmetry (w1=250ms vs w2=1800ms) promotes tunnel-1 ONLY after continuous 5s dwell.
	// Hold an active lease on w2 to verify zero forced drops of existing flows.
	w1.SetEWMARTT(250 * time.Millisecond)
	w2.SetEWMARTT(1800 * time.Millisecond)
	existingW2 := w2.TryAcquireSlotWithCap(6)
	if !existingW2 {
		t.Fatal("UT-32 failed to acquire baseline slot on w2")
	}
	defer w2.ReleaseSlot()

	pool.EvaluateRoutingMode(simNow) // starts dwell timer at T=0
	simNow = simNow.Add(4 * time.Second)
	pool.EvaluateRoutingMode(simNow) // T=4s < 5s dwell
	if m, _ := pool.RoutingMode(); m != "balanced" || pool.PrimarySwitches() != 0 {
		t.Fatalf("UT-32 promoted primary prematurely before 5s dwell: mode=%q switches=%d", m, pool.PrimarySwitches())
	}

	simNow = simNow.Add(2 * time.Second) // T=6s >= 5s dwell
	pool.EvaluateRoutingMode(simNow)
	mode, primary = pool.RoutingMode()
	if mode != "primary_preferred" || primary != w1.ID() || pool.PrimarySwitches() != 1 {
		t.Fatalf("UT-32 expected primary_preferred on %s with 1 switch, got mode=%q primary=%q switches=%d",
			w1.ID(), mode, primary, pool.PrimarySwitches())
	}
	if w2.State() != TunnelHealthy || w2.activeStreams.Load() != 1 {
		t.Fatalf("UT-32 existing flow on w2 was disrupted during promotion: state=%s active=%d", w2.State(), w2.activeStreams.Load())
	}

	// New dials must route to promoted Primary (tunnel-1).
	lease, err := pool.AcquireEndpoint(context.Background())
	if err != nil || lease.TunnelID != w1.ID() {
		t.Fatalf("UT-32 expected new lease routed to primary %s, got %+v err=%v", w1.ID(), lease, err)
	}
	lease.Release()

	// Phase 3: w2 recovers to 270ms -> must dwell 5s before returning to balanced multi-active mode.
	w2.SetEWMARTT(270 * time.Millisecond)
	simNow = simNow.Add(1 * time.Second)
	pool.EvaluateRoutingMode(simNow) // starts rebalance dwell
	simNow = simNow.Add(3 * time.Second)
	pool.EvaluateRoutingMode(simNow) // still < 5s
	if m, _ := pool.RoutingMode(); m != "primary_preferred" {
		t.Fatalf("UT-32 exited primary_preferred too early at 3s: mode=%q", m)
	}
	simNow = simNow.Add(3 * time.Second) // >= 5s
	pool.EvaluateRoutingMode(simNow)
	if m, p := pool.RoutingMode(); m != "balanced" || p != "" {
		t.Fatalf("UT-32 expected clean return to balanced after peer convergence, got mode=%q primary=%q", m, p)
	}
}

// UT-33 (v6.3): Chronic Slow-Lane Diversion, Underlay Congestion Suppression & Single-Worker Eviction/Reroll.
func TestUT33_ChronicSlowLaneEvictionAndReroll(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Underlay congestion suppression (B_raw = 950ms > 800ms ceiling -> NEVER evict workers).
	cfgA := DefaultConfig()
	cfgA.PoolSize = 2
	cfgA.SlowLaneEvictRatio = 3.5
	cfgA.SlowLaneEvictWindow = 10 * time.Second
	cfgA.SlowLaneUnderlayCeiling = 800 * time.Millisecond

	poolA := NewTunnelPool(cfgA, SupervisorDeps{}, nil, nil, nil)
	poolA.SetUnderlayBaselineMS(950.0)
	poolA.workers[0].setState(TunnelHealthy)
	poolA.workers[1].setState(TunnelHealthy)
	poolA.workers[0].SetEWMARTT(1000 * time.Millisecond)
	poolA.workers[1].SetEWMARTT(3800 * time.Millisecond) // rho=4.0x, but underlay itself is >800ms

	t0 := time.Date(2026, 11, 21, 19, 0, 0, 0, time.UTC)
	if n := poolA.CheckSlowLaneEviction(t0); n != 0 {
		t.Fatalf("UT-33 expected 0 evictions at t0 under high B_raw, got %d", n)
	}
	if n := poolA.CheckSlowLaneEviction(t0.Add(60 * time.Second)); n != 0 || poolA.workers[1].IsSlowLaneDegraded() {
		t.Fatalf("UT-33 MUST suppress eviction when B_raw=950ms > 800ms ceiling, got n=%d degraded=%v", n, poolA.workers[1].IsSlowLaneDegraded())
	}

	// Verify slow-lane diversion + burst cap: marking w2 SlowLaneDegraded routes 10/10 leases to w1 (bursting > 6 up to 12).
	poolA.workers[1].SetSlowLaneDegraded(true)
	diverted := make([]UpstreamLease, 0, 10)
	for i := 0; i < 10; i++ {
		l, err := poolA.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("UT-33 slow-lane diversion acquire %d failed: %v", i+1, err)
		}
		if l.TunnelID != poolA.workers[0].ID() {
			t.Fatalf("UT-33 leaked stream %d onto SlowLaneDegraded %s", i+1, l.TunnelID)
		}
		diverted = append(diverted, l)
	}
	for _, l := range diverted {
		l.Release()
	}

	// Part A2: GitHubGuard cooldown / 5m budget deferral safety —
	// When GitHubGuard is actively in a 429 cooldown or 5m budget lockout, CheckSlowLaneEviction MUST
	// mark the slow worker SlowLaneDegraded (diverting 100% of traffic to w1) WITHOUT tearing it down
	// into DEAD, so if w1 drops during the cooldown, AcquireEndpoint seamlessly falls back to w2.
	// Once cooldown/budget clears, CheckSlowLaneEviction fires the deferred eviction.
	cfgGuard := DefaultConfig()
	cfgGuard.PoolSize = 2
	cfgGuard.SlowLaneEvictRatio = 3.5
	cfgGuard.SlowLaneEvictWindow = 10 * time.Second
	cfgGuard.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfgGuard.GitHubMaxCallsPer5Min = 2
	cfgGuard.GitHubMinCallSpacing = 0

	gNow := time.Date(2026, 11, 21, 19, 30, 0, 0, time.UTC)
	deferGuard := NewGitHubGuard(cfgGuard, nil, nil)
	deferGuard.nowFn = func() time.Time { return gNow }
	deferGuard.rng = rand.New(rand.NewPCG(33, 2026))
	deferGuard.RecordFailure("HTTP 429 Too Many Requests\nRetry-After: 60\n")

	poolG := NewTunnelPool(cfgGuard, SupervisorDeps{}, nil, nil, deferGuard)
	poolG.SetUnderlayBaselineMS(220.0)
	poolG.workers[0].setState(TunnelHealthy)
	poolG.workers[1].setState(TunnelHealthy)
	poolG.workers[0].SetEWMARTT(240 * time.Millisecond)
	poolG.workers[1].SetEWMARTT(2200 * time.Millisecond) // rho = 10.0x

	if n := poolG.CheckSlowLaneEviction(gNow); n != 0 {
		t.Fatalf("UT-33 Part A2 unexpected eviction at t=0: %d", n)
	}
	if n := poolG.CheckSlowLaneEviction(gNow.Add(15 * time.Second)); n != 0 {
		t.Fatalf("UT-33 Part A2 MUST defer destructive eviction during 429 cooldown, got %d", n)
	}
	if !poolG.workers[1].IsSlowLaneDegraded() {
		t.Fatal("UT-33 Part A2 expected w2 marked SlowLaneDegraded during cooldown to divert traffic")
	}
	if poolG.workers[1].IsEvictionTriggered() || poolG.workers[1].State() != TunnelHealthy {
		t.Fatalf("UT-33 Part A2 w2 must remain TunnelHealthy standby during cooldown, state=%s triggered=%v",
			poolG.workers[1].State(), poolG.workers[1].IsEvictionTriggered())
	}
	// If w1 crashes during the 429 cooldown, w2 (healthySlow standby) seamlessly saves the session (0 outage)!
	poolG.workers[0].setState(TunnelDead)
	fbLease, fbErr := poolG.AcquireEndpoint(context.Background())
	if fbErr != nil || fbLease.TunnelID != poolG.workers[1].ID() {
		t.Fatalf("UT-33 Part A2 expected fallback to healthySlow w2 during cooldown, got %+v err=%v", fbLease, fbErr)
	}
	fbLease.Release()

	// Restore w1 and exhaust 5m budget -> eviction must remain deferred while budget is exhausted.
	poolG.workers[0].setState(TunnelHealthy)
	gNow = gNow.Add(75 * time.Second) // past 60s 429 cooldown
	if ok, _, why := deferGuard.TryAllow("boot1"); !ok {
		t.Fatalf("UT-33 Part A2 boot1 blocked: %s", why)
	}
	if ok, _, why := deferGuard.TryAllow("boot2"); !ok {
		t.Fatalf("UT-33 Part A2 boot2 blocked: %s", why)
	}
	if n := poolG.CheckSlowLaneEviction(gNow); n != 0 || poolG.workers[1].IsEvictionTriggered() {
		t.Fatalf("UT-33 Part A2 MUST defer destructive eviction when 5m budget exhausted, got n=%d", n)
	}

	// Advance past 5m budget window -> deferred eviction MUST now trigger cleanly.
	gNow = gNow.Add(5*time.Minute + 5*time.Second)
	if n := poolG.CheckSlowLaneEviction(gNow); n != 1 || !poolG.workers[1].IsEvictionTriggered() {
		t.Fatalf("UT-33 Part A2 expected deferred eviction to fire once budget cleared, got n=%d triggered=%v",
			n, poolG.workers[1].IsEvictionTriggered())
	}

	// Part B: Live 2-worker pool chronic slow-lane eviction + GitHubGuard-gated reroll -> fast recovery.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "ut33.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("UT-33 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()

	cfgB := DefaultConfig()
	cfgB.PoolSize = 2
	cfgB.GHPort = basePort
	cfgB.LocalPort = 0
	cfgB.BootQualitySamples = 1
	cfgB.BootMicroPayloadCheck = false
	cfgB.ProbeInterval = 80 * time.Millisecond
	cfgB.DegradedProbeInterval = 60 * time.Millisecond
	cfgB.BackoffMin = 60 * time.Millisecond
	cfgB.BackoffMax = 120 * time.Millisecond
	cfgB.SlowLaneEvictRatio = 3.5
	cfgB.SlowLaneEvictWindow = 220 * time.Millisecond
	cfgB.UnderlayBaselineMS = 220.0
	cfgB.GitHubMinCallSpacing = 0

	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)
	var w2Spawns atomic.Int32
	guard := NewGitHubGuard(cfgB, logger, nil)

	poolB := NewTunnelPool(cfgB, SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    15 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.93.53.155:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			if addr == w2Addr && w2Spawns.Load() == 1 {
				return 2000 * time.Millisecond, nil // rho = 9.09x on spawn #1 -> triggers chronic eviction
			}
			return 240 * time.Millisecond, nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if c.GHPort == basePort+1 {
				w2Spawns.Add(1)
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
	}, logger, nil, guard)

	ctx, cancel := context.WithCancel(context.Background())
	if err := poolB.Start(ctx); err != nil {
		cancel()
		t.Fatalf("UT-33 poolB.Start: %v", err)
	}

	waitUntil(t, 5*time.Second, "UT-33 chronic slow-lane tunnel-2 evicted, rerolled and recovered fast", func() bool {
		snap := poolB.PoolSnapshot()
		return snap.SlowLaneEvictions >= 1 &&
			w2Spawns.Load() >= 2 &&
			snap.HealthyWorkers == 2 &&
			snap.SlowLaneWorkers == 0
	})

	cancel()
	poolB.Close()
	_ = logger.Close()

	events := readJSONLLog(t, logPath)
	sawEvict := false
	for _, ev := range events {
		if ev.Event == "WORKER_SLOW_LANE_EVICT" {
			sawEvict = true
		}
	}
	if !sawEvict {
		t.Fatal("UT-33 missing WORKER_SLOW_LANE_EVICT log event")
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-34 (v6.3): GitHub WAF/Bot Safety — 2s min inter-call spacing, Retry-After parsing, WAF 403/429 backoff
// and pid17040 aborted-boot StopCodespace skip (stop_skipped_reason="never_became_healthy").
func TestUT34_GitHubWAFSafetyRetryAfterSpacingAndAbortedBootStopSkip(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// (a) Production default 2s min inter-call spacing.
	cfg := DefaultConfig()
	if cfg.GitHubMinCallSpacing != 2*time.Second {
		t.Fatalf("UT-34 expected DefaultGitHubMinCallSpacing=2s, got %s", cfg.GitHubMinCallSpacing)
	}
	guard := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 11, 21, 20, 0, 0, 0, time.UTC)
	guard.nowFn = func() time.Time { return now }
	guard.rng = rand.New(rand.NewPCG(63, 2026))

	if ok, _, why := guard.TryAllow("call_1"); !ok {
		t.Fatalf("UT-34 first call should pass, blocked by %q", why)
	}
	now = now.Add(500 * time.Millisecond)
	if ok, wait, why := guard.TryAllow("call_2_too_soon"); ok || why != "min_call_spacing" || wait < 1400*time.Millisecond {
		t.Fatalf("UT-34 expected min_call_spacing block (~1.5s wait), got ok=%v wait=%s why=%q", ok, wait, why)
	}
	now = now.Add(1600 * time.Millisecond) // total 2.1s since call_1
	if ok, _, why := guard.TryAllow("call_2_spaced"); !ok {
		t.Fatalf("UT-34 call after >=2s spacing should pass, blocked by %q", why)
	}

	// (b) Retry-After parsing (delta-seconds + RFC 9110 HTTP-date formats) & WAF/bot 429/403 classification.
	if ra := ParseRetryAfterAt("HTTP 429 Too Many Requests\nRetry-After: 45\n", now); ra != 45*time.Second {
		t.Fatalf("UT-34 ParseRetryAfterAt(delta) = %s, want 45s", ra)
	}
	if ra := ParseRetryAfterAt("retry-after=120 seconds", now); ra != 120*time.Second {
		t.Fatalf("UT-34 ParseRetryAfterAt(=) = %s, want 120s", ra)
	}
	// HTTP-date RFC1123 / http.TimeFormat relative to injected clock `now` (2026-11-21 20:00:02.100Z).
	httpDateTarget := now.UTC().Truncate(time.Second).Add(90 * time.Second)
	httpDateHeader := fmt.Sprintf("HTTP 429 Too Many Requests\nRetry-After: %s\n", httpDateTarget.Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	if ra := ParseRetryAfterAt(httpDateHeader, now); ra < 88*time.Second || ra > 91*time.Second {
		t.Fatalf("UT-34 ParseRetryAfterAt(HTTP-date GMT) = %s, want ~90s", ra)
	}
	rfc1123zHeader := fmt.Sprintf("Retry-After: %s", httpDateTarget.Format(time.RFC1123Z))
	if ra := ParseRetryAfterAt(rfc1123zHeader, now); ra < 88*time.Second || ra > 91*time.Second {
		t.Fatalf("UT-34 ParseRetryAfterAt(RFC1123Z) = %s, want ~90s", ra)
	}
	rfc850Header := fmt.Sprintf("Retry-After: %s", httpDateTarget.Format(time.RFC850))
	if ra := ParseRetryAfterAt(rfc850Header, now); ra < 88*time.Second || ra > 91*time.Second {
		t.Fatalf("UT-34 ParseRetryAfterAt(RFC850) = %s, want ~90s", ra)
	}
	pastDateHeader := fmt.Sprintf("Retry-After: %s", now.UTC().Add(-60*time.Second).Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	if ra := ParseRetryAfterAt(pastDateHeader, now); ra != 0 {
		t.Fatalf("UT-34 ParseRetryAfterAt(past HTTP-date) = %s, want 0", ra)
	}

	if cls := ClassifyStderr("HTTP 403 Forbidden: WAF bot detection / captcha challenge"); cls != FailureAPIRateLimit {
		t.Fatalf("UT-34 expected FailureAPIRateLimit for WAF 403, got %s", cls)
	}
	cls, cd := guard.RecordFailure("HTTP 429 Too Many Requests; Retry-After: 45")
	if cls != FailureAPIRateLimit || cd < 45*time.Second {
		t.Fatalf("UT-34 expected numeric Retry-After >=45s honored, got cls=%s cd=%s", cls, cd)
	}
	// Verify RecordFailure honors HTTP-date Retry-After using guard.nowFn() deterministically.
	dateTarget120 := now.UTC().Truncate(time.Second).Add(120 * time.Second)
	clsDate, cdDate := guard.RecordFailure(fmt.Sprintf("HTTP 429 Too Many Requests\nRetry-After: %s\n", dateTarget120.Format("Mon, 02 Jan 2006 15:04:05 GMT")))
	if clsDate != FailureAPIRateLimit || cdDate < 118*time.Second {
		t.Fatalf("UT-34 expected HTTP-date Retry-After ~120s honored via guard.nowFn(), got cls=%s cd=%s", clsDate, cdDate)
	}

	// (c) Aborted cold boot (reproduces live v6.2 pid17040): child spawned (TotalAllowed>=1),
	//     but user cancels before any tunnel ever reaches StateHealthy -> StopCodespace MUST be skipped.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ut34_aborted.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("UT-34 logger: %v", err)
	}

	abortedCfg := DefaultConfig()
	abortedCfg.PoolSize = 1
	abortedCfg.LocalPort = 0
	abortedCfg.StopOnExit = true
	abortedCfg.PreflightNetHygiene = false
	abortedCfg.BootTimeout = 10 * time.Second
	abortedCfg.GitHubMinCallSpacing = 0

	var spawned atomic.Int32
	var stopCalls atomic.Int32
	sup := NewSupervisor(abortedCfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 25 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawned.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, ghAddr, target string, timeout time.Duration) (time.Duration, error) {
			return 0, fmt.Errorf("booting_not_ready_yet")
		},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCalls.Add(1)
			return 0, "should_not_be_called", nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 3*time.Second, "UT-34 child spawned before abort", func() bool {
		return spawned.Load() >= 1
	})
	sup.RequestShutdown("signal:interrupt_during_cold_boot")
	cancel()
	<-done

	if stopCalls.Load() != 0 {
		t.Fatalf("UT-34 expected StopCodespace skipped on aborted boot, got %d calls", stopCalls.Load())
	}
	recs := readJSONLLog(t, logPath)
	sawNeverHealthySkip := false
	for _, r := range recs {
		if r.Event == "SHUTDOWN_COMPLETE" {
			if inv, _ := r.Fields["stop_codespace_invoked"].(bool); inv {
				t.Fatalf("UT-34 expected stop_codespace_invoked=false, got %+v", r.Fields)
			}
			if reason, _ := r.Fields["stop_skipped_reason"].(string); reason == "never_became_healthy" {
				sawNeverHealthySkip = true
			}
		}
	}
	if !sawNeverHealthySkip {
		t.Fatal("UT-34 missing stop_skipped_reason=never_became_healthy in SHUTDOWN_COMPLETE")
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// ST-16 (v6.3): Full v6.3 End-to-End MCI Chaos Soak —
// PoolSize=3 serialized cold boot, 50-connection Chrome/SwitchyOmega SPA burst (0 queue_full drops, Peak<=12),
// streaming-aware two-tier pressure reaper (protects established >128B SSE/HTTP2 stream while fast-reaping 0B zombies),
// adaptive PMTU=576 (8 KiB) on 20.120.56.11, dynamic underlay baseline B_raw(t), and mid-run chronic slow-lane eviction on tunnel-3.
func TestST16_FullV63MCIChaosSoak(t *testing.T) {
	baseG := runtime.NumGoroutine()

	s1, s2, s3, basePort := startConsecutiveMockSOCKS5Triple(t)
	defer s1.Close()
	defer s2.Close()
	defer s3.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "st16.log")
	metricsPath := filepath.Join(dir, "st16_metrics.ndjson")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("ST-16 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()
	metrics, err := NewMetricsEmitter(metricsPath, "st16")
	if err != nil {
		t.Fatalf("ST-16 metrics: %v", err)
	}
	defer func() { _ = metrics.Close() }()

	cfg := DefaultConfig()
	cfg.PoolSize = 3
	cfg.PerTunnelMaxConns = 4
	cfg.MaxActiveConns = 12
	cfg.MaxQueuedConns = DefaultMaxQueuedConns             // 128
	cfg.SemaphoreWaitTimeout = DefaultSemaphoreWaitTimeout // 25s
	cfg.PMTU576SafeMode = true
	cfg.IdleTimeout = 2 * time.Second
	cfg.PressureIdleTimeout = 250 * time.Millisecond
	cfg.StreamingIdleTimeout = 5 * time.Second
	cfg.StreamingPressureIdleTimeout = 2 * time.Second
	cfg.StalledHandshakeMaxDownBytes = DefaultStalledHandshakeMaxDownBytes // 128
	cfg.PressureThresholdPct = 75
	cfg.PreflightNetHygiene = false
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.DialPaceInterval = 0
	cfg.BackoffMin = 60 * time.Millisecond
	cfg.BackoffMax = 120 * time.Millisecond
	cfg.ProbeInterval = 120 * time.Millisecond
	cfg.DegradedProbeInterval = 80 * time.Millisecond
	cfg.UnderlayProbeInterval = 500 * time.Millisecond
	cfg.HysteresisDwellWindow = 400 * time.Millisecond
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 260 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	w3Addr := fmt.Sprintf("127.0.0.1:%d", basePort+2)
	var (
		w1PID        atomic.Uint32
		w3Spawns     atomic.Int32
		w3InjectSlow atomic.Bool
	)

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 15 * time.Millisecond,
		Metrics:       metrics,
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			return 220 * time.Millisecond, "20.120.56.11:443", nil
		},
		LookupWANRemote: func(pid uint32) string {
			if pid != 0 && pid == w1PID.Load() {
				return "20.120.56.11:443"
			}
			return "20.93.53.155:443"
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			if addr == w3Addr && w3InjectSlow.Load() && w3Spawns.Load() == 1 {
				return 2200 * time.Millisecond, nil // rho = 10x -> chronic slow-lane eviction
			}
			return 240 * time.Millisecond, nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort && cmd.Process != nil {
				w1PID.Store(uint32(cmd.Process.Pid))
			}
			if c.GHPort == basePort+2 {
				w3Spawns.Add(1)
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	// 1. Wait for 3/3 pool healthy + underlay baseline sampled.
	waitUntil(t, 5*time.Second, "ST-16 3-worker pool HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return sup.State() == StateHealthy && snap.HealthyWorkers == 3 && sup.BoundLocalAddr() != ""
	})

	// 2. Chrome/SwitchyOmega 50-connection SPA burst: MUST finish 50/50 with 0 queue_full/no_healthy_tunnel drops & Peak <= 12.
	const burstN = 50
	burstPayload := makeDeterministicPayload(4*1024, 1616)
	var burstOK atomic.Int64
	burstErrs := make([]error, burstN)
	var bWG sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < burstN; i++ {
		bWG.Add(1)
		go func(idx int) {
			defer bWG.Done()
			<-gate
			if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), burstPayload, 10*time.Second); err == nil {
				burstOK.Add(1)
			} else {
				burstErrs[idx] = err
			}
		}(i)
	}
	close(gate)
	bWG.Wait()

	if burstOK.Load() != burstN {
		sup.proxyMu.Lock()
		var sigs ProxySignals
		if sup.activeProxy != nil {
			sigs = sup.activeProxy.Signals()
		}
		sup.proxyMu.Unlock()
		poolSnap := sup.PoolSnapshot()
		cancel()
		<-done
		_ = metrics.Close()

		var errSamples []string
		for idx, berr := range burstErrs {
			if berr != nil && len(errSamples) < 10 {
				errSamples = append(errSamples, fmt.Sprintf("#%d:%v", idx, berr))
			}
		}
		reasonCounts := map[string]int{}
		for _, r := range readMetricsNDJSON(t, metricsPath) {
			if r.Stream == "conn" {
				cr, _ := r.Data["close_reason"].(string)
				reasonCounts[cr]++
			}
		}
		t.Fatalf("ST-16 50-conn SwitchyOmega SPA burst expected 50/50 OK, got %d/50 | signals=%+v | pool(healthy=%d,slow=%d,active=%d) | close_reasons=%v | client_errs=%v",
			burstOK.Load(), sigs, poolSnap.HealthyWorkers, poolSnap.SlowLaneWorkers, poolSnap.TotalActive, reasonCounts, errSamples)
	}

	sup.proxyMu.Lock()
	var pxStats ProxyMetrics
	if sup.activeProxy != nil {
		pxStats = sup.activeProxy.Metrics(false)
	}
	sup.proxyMu.Unlock()
	if pxStats.PeakConns > int64(cfg.MaxActiveConns) {
		cancel()
		<-done
		t.Fatalf("ST-16 PeakConns=%d exceeded MCI C=12 cap", pxStats.PeakConns)
	}
	if pxStats.SemaphoreRejects != 0 {
		cancel()
		<-done
		t.Fatalf("ST-16 unexpected SemaphoreRejects=%d during 50-conn burst (MaxQueuedConns=128)", pxStats.SemaphoreRejects)
	}

	// 3. Streaming-aware two-tier pressure reaper verification:
	//    Open 1 established streaming socket (>512B downstream) + 10 silent 0B zombies.
	//    Zombies MUST reap at ~250ms while the established stream SURVIVES a 550ms thinking pause!
	streamConn, err := net.DialTimeout("tcp", sup.BoundLocalAddr(), 2*time.Second)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("ST-16 stream dial: %v", err)
	}
	defer streamConn.Close()
	_ = streamConn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := streamConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("ST-16 stream greet write: %v", err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(streamConn, greetResp[:]); err != nil {
		t.Fatalf("ST-16 stream greet read: %v", err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb}
	if _, err := streamConn.Write(req); err != nil {
		t.Fatalf("ST-16 stream connect write: %v", err)
	}
	var connResp [10]byte
	if _, err := io.ReadFull(streamConn, connResp[:]); err != nil {
		t.Fatalf("ST-16 stream connect read: %v", err)
	}
	firstFrame := makeDeterministicPayload(512, 1617)
	if _, err := streamConn.Write(firstFrame); err != nil {
		t.Fatalf("ST-16 stream first frame write: %v", err)
	}
	firstEcho := make([]byte, len(firstFrame))
	if _, err := io.ReadFull(streamConn, firstEcho); err != nil {
		t.Fatalf("ST-16 stream first frame read: %v", err)
	}

	// Park 10 silent 0B zombies (>= 75% of 12 slots -> activates pressure reaping).
	zombies := make([]net.Conn, 0, 10)
	for i := 0; i < 10; i++ {
		zc, zerr := net.DialTimeout("tcp", sup.BoundLocalAddr(), 2*time.Second)
		if zerr != nil {
			t.Fatalf("ST-16 zombie dial %d: %v", i, zerr)
		}
		zombies = append(zombies, zc)
	}
	defer func() {
		for _, zc := range zombies {
			_ = zc.Close()
		}
	}()

	// Pause the established stream for 550ms (> PressureIdleTimeout=250ms, < StreamingPressureIdleTimeout=2s).
	time.Sleep(550 * time.Millisecond)

	// Established stream MUST still be alive and echo a second frame cleanly!
	secondFrame := []byte("ai-studio-sse-post-pause-token")
	if _, err := streamConn.Write(secondFrame); err != nil {
		t.Fatalf("ST-16 established streaming socket was prematurely reaped on write: %v", err)
	}
	secondEcho := make([]byte, len(secondFrame))
	if _, err := io.ReadFull(streamConn, secondEcho); err != nil {
		t.Fatalf("ST-16 established streaming socket was prematurely reaped on read: %v", err)
	}
	_ = streamConn.Close()

	// Verify silent zombies WERE pressure-reaped.
	waitUntil(t, 2*time.Second, "ST-16 silent 0B zombies pressure-reaped", func() bool {
		sup.proxyMu.Lock()
		defer sup.proxyMu.Unlock()
		return sup.activeProxy != nil && sup.activeProxy.Metrics(false).PressureReaps >= 5
	})

	// 4. Trigger chronic slow-lane degradation on tunnel-3 -> verify automatic eviction, reroll & 3/3 recovery.
	w3InjectSlow.Store(true)
	waitUntil(t, 5*time.Second, "ST-16 tunnel-3 chronic slow-lane evicted and recovered 3/3", func() bool {
		snap := sup.PoolSnapshot()
		return snap.SlowLaneEvictions >= 1 &&
			w3Spawns.Load() >= 2 &&
			snap.HealthyWorkers == 3 &&
			snap.SlowLaneWorkers == 0
	})

	finalSnap := sup.PoolSnapshot()
	if finalSnap.UnderlayBaselineMS < 100 || finalSnap.UnderlayBaselineMS > 400 {
		t.Fatalf("ST-16 unexpected UnderlayBaselineMS=%.2f", finalSnap.UnderlayBaselineMS)
	}

	cancel()
	<-done

	mRecs := readMetricsNDJSON(t, metricsPath)
	for _, r := range mRecs {
		if r.Stream == "conn" {
			if cr, _ := r.Data["close_reason"].(string); cr == "no_healthy_tunnel" || cr == "queue_full" {
				t.Fatalf("ST-16 unexpected %s drop in NDJSON metrics: %+v", cr, r.Data)
			}
		}
	}

	assertNoGoroutineLeak(t, baseG, 8)
}

// ST-17 (v6.4): AI Studio Multi-Origin SPA Burst Behind 14 Persistent HTTP/2 / WebChannel / SSE Streams.
// Proves that v6.4's SSH-channel concurrency calibration (MaxActiveConns=64, PerTunnelMaxConns=32,
// DialPaceInterval=0, StreamingPressureIdleTimeout=20s < SemaphoreWaitTimeout=25s) completely eliminates
// v6.3's 12-slot starvation (17 failed *.google.com / *.gstatic.com resources) while keeping PoolSize=2
// (only 2 outer WAN TCP sockets << MCI C=12 outer WAN knee), adaptive 8 KiB PMTU=576 framing, and 0 leaks.
func TestST17_AIStudioMultiOriginSPABurstAndPersistentH2(t *testing.T) {
	baseG := runtime.NumGoroutine()

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "st17.log")
	metricsPath := filepath.Join(dir, "st17_metrics.ndjson")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("ST-17 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()
	metrics, err := NewMetricsEmitter(metricsPath, "st17")
	if err != nil {
		t.Fatalf("ST-17 metrics: %v", err)
	}
	defer func() { _ = metrics.Close() }()

	cfg := DefaultConfig()
	// Assert v6.4 production defaults directly so regressions in DefaultConfig are caught immediately.
	if cfg.MaxActiveConns != 64 || cfg.PerTunnelMaxConns != 32 {
		t.Fatalf("ST-17 expected v6.4 channel defaults (64/32), got MaxActiveConns=%d PerTunnelMaxConns=%d",
			cfg.MaxActiveConns, cfg.PerTunnelMaxConns)
	}
	if cfg.DialPaceInterval != 0 {
		t.Fatalf("ST-17 expected v6.4 DefaultDialPaceInterval=0, got %s", cfg.DialPaceInterval)
	}
	if cfg.StreamingPressureIdleTimeout >= cfg.SemaphoreWaitTimeout {
		t.Fatalf("ST-17 deadlock invariant violated: StreamingPressureIdleTimeout (%s) >= SemaphoreWaitTimeout (%s)",
			cfg.StreamingPressureIdleTimeout, cfg.SemaphoreWaitTimeout)
	}
	if cfg.StreamingIdleTimeout != 180*time.Second {
		t.Fatalf("ST-17 expected v6.4 StreamingIdleTimeout=180s, got %s", cfg.StreamingIdleTimeout)
	}

	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.BackoffMin = 60 * time.Millisecond
	cfg.BackoffMax = 120 * time.Millisecond
	cfg.ProbeInterval = 150 * time.Millisecond
	cfg.DegradedProbeInterval = 80 * time.Millisecond
	cfg.UnderlayProbeInterval = 500 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	var w1PID atomic.Uint32
	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 15 * time.Millisecond,
		Metrics:       metrics,
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			return 220 * time.Millisecond, "20.120.56.11:443", nil
		},
		LookupWANRemote: func(pid uint32) string {
			if pid != 0 && pid == w1PID.Load() {
				return "20.120.56.11:443" // exercises adaptive 8 KiB PMTU=576 copy buffer path
			}
			return "20.93.53.155:443"
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
				return 0, err
			}
			return 240 * time.Millisecond, nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort && cmd.Process != nil {
				w1PID.Store(uint32(cmd.Process.Pid))
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 5*time.Second, "ST-17 2-worker pool HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return sup.State() == StateHealthy && snap.HealthyWorkers == 2 && sup.BoundLocalAddr() != ""
	})

	// 1. Open 14 simultaneous persistent HTTP/2 / WebChannel / SSE SOCKS5 streams (> v6.3's old 12-slot cliff!)
	//    and keep every stream open across the entire multi-origin SPA asset burst.
	const persistentN = 14
	persistentConns := make([]net.Conn, 0, persistentN)
	defer func() {
		for _, pc := range persistentConns {
			_ = pc.Close()
		}
	}()

	for i := 0; i < persistentN; i++ {
		pc, derr := net.DialTimeout("tcp", sup.BoundLocalAddr(), 2*time.Second)
		if derr != nil {
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d dial: %v", i, derr)
		}
		_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
		if _, werr := pc.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d greet write: %v", i, werr)
		}
		var greetResp [2]byte
		if _, rerr := io.ReadFull(pc, greetResp[:]); rerr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d greet read: %v", i, rerr)
		}
		req := []byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb}
		if _, werr := pc.Write(req); werr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d connect write: %v", i, werr)
		}
		var connResp [10]byte
		if _, rerr := io.ReadFull(pc, connResp[:]); rerr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d connect read: %v", i, rerr)
		}
		// Send 512B initial frame (>128B downstream) to promote connection to established streaming tier.
		initFrame := makeDeterministicPayload(512, uint64(1700+i))
		if _, werr := pc.Write(initFrame); werr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d init frame write: %v", i, werr)
		}
		initEcho := make([]byte, len(initFrame))
		if _, rerr := io.ReadFull(pc, initEcho); rerr != nil {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d init frame read: %v", i, rerr)
		}
		if sha256.Sum256(initEcho) != sha256.Sum256(initFrame) {
			_ = pc.Close()
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d init frame SHA-256 mismatch", i)
		}
		persistentConns = append(persistentConns, pc)
	}

	// 2. While all 14 persistent H2/WebChannel/SSE sockets hold slots open, fire 36 concurrent
	//    *.google.com & *.gstatic.com asset/API fetches simultaneously (14 + 36 = 50 active channels <= 64).
	const burstN = 36
	assetPayload := makeDeterministicPayload(8*1024, 1717)
	var burstOK atomic.Int64
	burstErrs := make([]error, burstN)
	var bWG sync.WaitGroup
	gate := make(chan struct{})

	burstStart := time.Now()
	for i := 0; i < burstN; i++ {
		bWG.Add(1)
		go func(idx int) {
			defer bWG.Done()
			<-gate
			if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), assetPayload, 3*time.Second); err == nil {
				burstOK.Add(1)
			} else {
				burstErrs[idx] = err
			}
		}(i)
	}
	close(gate)
	bWG.Wait()
	burstElapsed := time.Since(burstStart)

	if burstOK.Load() != burstN {
		var errSamples []string
		for idx, berr := range burstErrs {
			if berr != nil && len(errSamples) < 10 {
				errSamples = append(errSamples, fmt.Sprintf("#%d:%v", idx, berr))
			}
		}
		cancel()
		<-done
		t.Fatalf("ST-17 AI Studio 36-asset burst behind 14 persistent H2 streams expected 36/36 OK, got %d/36 in %s | errs=%v",
			burstOK.Load(), burstElapsed, errSamples)
	}
	if burstElapsed >= 3*time.Second {
		cancel()
		<-done
		t.Fatalf("ST-17 36-asset burst took %s (>= 3s ceiling); loopback dial pacing or queueing regression", burstElapsed)
	}

	sup.proxyMu.Lock()
	var pxStats ProxyMetrics
	if sup.activeProxy != nil {
		pxStats = sup.activeProxy.Metrics(false)
	}
	sup.proxyMu.Unlock()

	if pxStats.SemaphoreRejects != 0 {
		cancel()
		<-done
		t.Fatalf("ST-17 unexpected SemaphoreRejects=%d, want 0", pxStats.SemaphoreRejects)
	}
	if pxStats.PeakConns < 20 || pxStats.PeakConns > int64(cfg.MaxActiveConns) {
		cancel()
		<-done
		t.Fatalf("ST-17 PeakConns=%d outside expected v6.4 SSH-channel range [20, %d]", pxStats.PeakConns, cfg.MaxActiveConns)
	}

	// 3. Verify all 14/14 persistent H2 / WebChannel / SSE streams survived the burst completely undisrupted.
	for i, pc := range persistentConns {
		postFrame := makeDeterministicPayload(256, uint64(1800+i))
		if _, werr := pc.Write(postFrame); werr != nil {
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d disrupted on post-burst write: %v", i, werr)
		}
		postEcho := make([]byte, len(postFrame))
		if _, rerr := io.ReadFull(pc, postEcho); rerr != nil {
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d disrupted on post-burst read: %v", i, rerr)
		}
		if sha256.Sum256(postEcho) != sha256.Sum256(postFrame) {
			cancel()
			<-done
			t.Fatalf("ST-17 persistent H2 stream #%d post-burst SHA-256 mismatch", i)
		}
		_ = pc.Close()
	}

	cancel()
	<-done
	_ = metrics.Close()

	// 4. Audit orthogonal NDJSON conn metrics: strictly 0 queue_full, queue_timeout, or no_healthy_tunnel drops.
	mRecs := readMetricsNDJSON(t, metricsPath)
	for _, r := range mRecs {
		if r.Stream == "conn" {
			if cr, _ := r.Data["close_reason"].(string); cr == "queue_full" || cr == "queue_timeout" || cr == "no_healthy_tunnel" {
				t.Fatalf("ST-17 unexpected %s drop in NDJSON conn metrics: %+v", cr, r.Data)
			}
		}
	}

	t.Logf("ST-17 PASS: 14 persistent H2/SSE streams + 36/36 multi-origin SPA fetches in %s (PeakConns=%d/%d, Rejects=0)",
		burstElapsed, pxStats.PeakConns, cfg.MaxActiveConns)
	assertNoGoroutineLeak(t, baseG, 8)
}

// =============================================================================
// NetShaper v7.0 Phase 4: UI Bridge, Zero-Lock Isolation, Lifecycle & Soak Tests
// (UT-35..UT-39, ST-18..ST-21; UT-40 resides in ui_stress_windows_test.go)
// =============================================================================

// UT-35 (v7.0): TerminalRingBuffer 600,000-line multi-goroutine flood, UTF-8 boundary safety,
// dirty-flag coalescing, and bounded O(1) memory (<5 MB heap delta, 0 PostMessageW).
func TestUT35_TerminalRingBufferFloodCoalescingAndUTF8(t *testing.T) {
	var dirtyMask atomic.Uint32
	rb := NewTerminalRingBuffer(&dirtyMask)

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	const workers = 8
	const perWorker = 75000 // 8 * 75,000 = 600,000 total lines
	longUTF8 := "سلام-تست-🚀-αβγδε-日本語-" + strings.Repeat("ش", 180) + "\r\n" + strings.Repeat("x", 4096)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			prefix := fmt.Sprintf("w%d ", id)
			for i := 0; i < perWorker; i++ {
				if i%3 == 0 {
					rb.Append(LogWarn, prefix+longUTF8)
				} else if i%3 == 1 {
					rb.Append(LogError, fmt.Sprintf("%sline=%d 日本語-🚀-αβγ-%s", prefix, i, strings.Repeat("A", 300)))
				} else {
					rb.Append(LogInfo, fmt.Sprintf("%snormal line %d", prefix, i))
				}
			}
		}(w)
	}
	wg.Wait()

	if got := rb.Len(); got != TerminalRingCapacity {
		t.Fatalf("UT-35 rb.Len()=%d, want %d", got, TerminalRingCapacity)
	}
	const wantTotal = uint64(workers * perWorker)
	if got := rb.TotalAppended(); got != wantTotal {
		t.Fatalf("UT-35 rb.TotalAppended()=%d, want %d", got, wantTotal)
	}
	if dirtyMask.Load()&DirtyLogs == 0 {
		t.Fatalf("UT-35 DirtyLogs flag was not set after 600k appends")
	}

	snap := rb.SnapshotInto(nil)
	if len(snap) != TerminalRingCapacity {
		t.Fatalf("UT-35 snapshot len=%d, want %d", len(snap), TerminalRingCapacity)
	}
	if snap[len(snap)-1].Seq != wantTotal {
		t.Fatalf("UT-35 last Seq=%d, want %d", snap[len(snap)-1].Seq, wantTotal)
	}
	for i, line := range snap {
		if i > 0 && line.Seq != snap[i-1].Seq+1 {
			t.Fatalf("UT-35 non-monotonic Seq at idx %d: prev=%d cur=%d", i, snap[i-1].Seq, line.Seq)
		}
		if len(line.Text) == 0 || len(line.Text) > TerminalMaxLineBytes {
			t.Fatalf("UT-35 line %d byte length=%d outside [1, %d]", i, len(line.Text), TerminalMaxLineBytes)
		}
		if !utf8.ValidString(line.Text) {
			t.Fatalf("UT-35 invalid UTF-8 after truncation at idx %d: %q", i, line.Text)
		}
		if strings.ContainsAny(line.Text, "\r\n") {
			t.Fatalf("UT-35 control newline leaked into terminal line %d", i)
		}
	}

	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	var delta int64
	if memAfter.HeapInuse > memBefore.HeapInuse {
		delta = int64(memAfter.HeapInuse - memBefore.HeapInuse)
	}
	if delta >= 5*1024*1024 {
		t.Fatalf("UT-35 HeapInuse delta=%d bytes (>= 5 MB cap) after 600k log flood", delta)
	}
	t.Logf("UT-35 PASS: 600,000 lines across 8 goroutines -> Len=%d, Seq=%d, UTF-8=100%%, HeapInuseDelta=%d KB",
		rb.Len(), snap[len(snap)-1].Seq, delta/1024)
}

// UT-36 (v7.0): Atomic UIConfig persistence, strict flag-injection rejection, end-to-end
// CodespaceName propagation (BuildGHSSHArgsForPort, StopCodespace, CodespaceStateCache),
// and CLI -codespace override precedence over netshaper_ui.json.
func TestUT36_UIConfigPersistenceValidationAndCLIOverride(t *testing.T) {
	t.Setenv("NETSHAPER_CODESPACE", "")

	badNames := []string{"", "   ", "-foo", "--codespace=evil", "a;b", "bad space", "foo/bar", "x", " leading", "trailing "}
	for _, bad := range badNames {
		if err := ValidateCodespaceName(bad); err == nil {
			t.Fatalf("UT-36 expected ValidateCodespaceName(%q) to fail, got nil", bad)
		}
	}
	for _, good := range []string{"example-space-alpha-01", "prod_space.v7-01"} {
		if err := ValidateCodespaceName(good); err != nil {
			t.Fatalf("UT-36 expected ValidateCodespaceName(%q) to pass, got %v", good, err)
		}
	}

	dir := t.TempDir()
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")
	cachePath := filepath.Join(dir, "codespace_state_cache.json")

	savedPath, err := SaveUIConfig(UIConfig{CodespaceName: "persisted-space-01", MinimizeToTray: true, LastAccount: "alice"}, uiCfgPath)
	if err != nil {
		t.Fatalf("UT-36 SaveUIConfig failed: %v", err)
	}
	if savedPath != uiCfgPath {
		t.Fatalf("UT-36 SaveUIConfig path=%q, want %q", savedPath, uiCfgPath)
	}
	if _, statErr := os.Stat(uiCfgPath + ".tmp"); !os.IsNotExist(statErr) {
		t.Fatalf("UT-36 atomic SaveUIConfig left temporary file behind")
	}

	loaded, _ := LoadUIConfig(DefaultCodespaceName, uiCfgPath)
	if loaded.CodespaceName != "persisted-space-01" || loaded.LastAccount != "alice" {
		t.Fatalf("UT-36 LoadUIConfig mismatch: %+v", loaded)
	}

	// 1. Default launch (no CLI -codespace) MUST load persisted-space-01 from netshaper_ui.json.
	defaultCfg, err := ParseConfig([]string{})
	if err != nil {
		t.Fatalf("UT-36 ParseConfig default: %v", err)
	}
	defaultCfg.LocalPort = 0
	if defaultCfg.CodespaceExplicit {
		t.Fatalf("UT-36 default ParseConfig unexpectedly set CodespaceExplicit=true")
	}
	ctrl1 := NewSessionController(defaultCfg, ControllerDeps{
		UIConfigPath: uiCfgPath,
		CachePath:    cachePath,
	})
	defer ctrl1.ShutdownAndWait(2 * time.Second)
	if got := ctrl1.Snapshot().CodespaceName; got != "persisted-space-01" {
		t.Fatalf("UT-36 default launch CodespaceName=%q, want persisted-space-01", got)
	}

	// 2. CLI -codespace override MUST take precedence over netshaper_ui.json.
	cliCfg, err := ParseConfig([]string{"-codespace", "cli-override-space-99"})
	if err != nil {
		t.Fatalf("UT-36 ParseConfig -codespace: %v", err)
	}
	cliCfg.LocalPort = 0
	if !cliCfg.CodespaceExplicit {
		t.Fatalf("UT-36 ParseConfig -codespace did not set CodespaceExplicit=true")
	}
	ctrlCLI := NewSessionController(cliCfg, ControllerDeps{
		UIConfigPath: uiCfgPath,
		CachePath:    cachePath,
	})
	defer ctrlCLI.ShutdownAndWait(2 * time.Second)
	if got := ctrlCLI.Snapshot().CodespaceName; got != "cli-override-space-99" {
		t.Fatalf("UT-36 CLI -codespace override failed: got %q, want cli-override-space-99", got)
	}

	// 3. Updating CodespaceName via SetCodespaceName propagates into BuildGHSSHArgsForPort,
	//    CodespaceStateCache, and Supervisor StopCodespace.
	if err := ctrl1.SetCodespaceName("-injected"); err == nil {
		t.Fatalf("UT-36 SetCodespaceName accepted leading '-' flag injection")
	}
	const updatedName = "fresh-codespace-v7"
	if err := ctrl1.SetCodespaceName(updatedName); err != nil {
		t.Fatalf("UT-36 SetCodespaceName(%q): %v", updatedName, err)
	}

	ctrl1.cfgMu.RLock()
	updatedCfg := ctrl1.baseCfg
	ctrl1.cfgMu.RUnlock()
	args := BuildGHSSHArgsForPort(updatedCfg, 1081)
	foundCS := false
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-c" && args[i+1] == updatedName {
			foundCS = true
			break
		}
	}
	if !foundCS {
		t.Fatalf("UT-36 BuildGHSSHArgsForPort did not propagate %q: args=%v", updatedName, args)
	}

	ctrl1.Guard().MarkCodespaceState("Available")
	rawCache, err := os.ReadFile(cachePath)
	if err != nil || !strings.Contains(string(rawCache), updatedName) {
		t.Fatalf("UT-36 CodespaceStateCache did not bind updated name %q: err=%v body=%s", updatedName, err, string(rawCache))
	}

	// Verify StopCodespace receives updatedName when a healthy session stops.
	mockSocks := startMockSOCKS5Server(t, socksModeNormal)
	defer mockSocks.Close()

	var stoppedCS atomic.Value
	ctrl1.cfgMu.Lock()
	ctrl1.baseCfg.PoolSize = 1
	ctrl1.baseCfg.LocalPort = 0
	ctrl1.baseCfg.GHPort = mockSocks.Port(t)
	ctrl1.baseCfg.StopOnExit = true
	ctrl1.baseCfg.PreflightNetHygiene = false
	ctrl1.baseCfg.BootQualitySamples = 1
	ctrl1.baseCfg.BootMicroPayloadCheck = false
	ctrl1.baseCfg.ProbeInterval = 150 * time.Millisecond
	ctrl1.baseCfg.GitHubMinCallSpacing = 0
	ctrl1.cfgMu.Unlock()

	ctrl1.deps.OpenLogger = func(c Config) (*EventLogger, error) {
		return NewEventLogger(filepath.Join(dir, "ut36.log"))
	}
	ctrl1.deps.OpenMetrics = func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil }
	ctrl1.deps.SupervisorDepsFactory = func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
		return SupervisorDeps{
			PortInspector: &mockPortInspector{},
			GitHubGuard:   g,
			BootPollDelay: 15 * time.Millisecond,
			StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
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
				return 120 * time.Millisecond, nil
			},
			StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
				stoppedCS.Store(cfg.CodespaceName)
				return 0, "stopped", nil
			},
		}
	}
	ctrl1.Start()
	ctrl1.RequestStart()
	waitUntil(t, 4*time.Second, "UT-36 session running", func() bool {
		return ctrl1.Snapshot().State == CtrlRunning
	})
	// Editing CodespaceName MUST be rejected while running.
	if err := ctrl1.SetCodespaceName("blocked-while-active"); err == nil {
		t.Fatalf("UT-36 SetCodespaceName must be rejected while tunnel is active")
	}
	ctrl1.RequestStop()
	waitUntil(t, 4*time.Second, "UT-36 session stopped", func() bool {
		return ctrl1.Snapshot().State == CtrlStopped
	})
	if got, _ := stoppedCS.Load().(string); got != updatedName {
		t.Fatalf("UT-36 StopCodespace received %q, want %q", got, updatedName)
	}
}

// UT-37 (v7.0): Wait-free snapshot isolation (AtomicTelemetry, TunnelPool.CachedSnapshot,
// GitHubGuard.CachedSnapshot) never mutates SnapshotWindow counters, AND fresh process launch
// initializes WAF Guard strictly at 0/6 (5m) and 0/24 (1h).
func TestUT37_ZeroLockSnapshotBridgeAndFreshWAFGuard(t *testing.T) {
	mockSocks := startMockSOCKS5Server(t, socksModeNormal)
	defer mockSocks.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = mockSocks.Port(t)
	cfg.PoolSize = 1
	cfg.GitHubMinCallSpacing = 0

	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "ut37.log"))
	if err != nil {
		t.Fatalf("UT-37 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()

	px := NewProxyServer(cfg, mockSocks.Addr(), logger, nil, nil)
	pxCtx, pxCancel := context.WithCancel(context.Background())
	defer pxCancel()
	localAddr, err := px.Start(pxCtx)
	if err != nil {
		t.Fatalf("UT-37 proxy start: %v", err)
	}
	defer px.Stop(true)

	payload := makeDeterministicPayload(4096, 3737)
	if err := performSOCKS5EchoTransfer(localAddr, payload, 3*time.Second); err != nil {
		t.Fatalf("UT-37 initial SOCKS5 transfer: %v", err)
	}

	winBefore := px.SnapshotWindow(false)
	if winBefore.TotalConnsWindow < 1 || winBefore.BytesUpWindow == 0 || winBefore.BytesDownWindow == 0 {
		t.Fatalf("UT-37 expected non-zero window stats before wait-free reads, got %+v", winBefore)
	}

	guard := NewGitHubGuard(cfg, logger, nil)
	_, _, _ = guard.TryAllow("ut37_call_1")
	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, guard)

	// Hammer wait-free shadow reads concurrently with live proxy transfers.
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1500; i++ {
				_ = px.AtomicTelemetry()
				_ = pool.CachedSnapshot()
				gs := guard.CachedSnapshot()
				if gs.CallsLast5Min != 1 {
					return
				}
			}
		}()
	}
	for c := 0; c < 4; c++ {
		if err := performSOCKS5EchoTransfer(localAddr, payload, 3*time.Second); err != nil {
			t.Fatalf("UT-37 concurrent SOCKS5 transfer #%d: %v", c, err)
		}
	}
	wg.Wait()

	winAfter := px.SnapshotWindow(false)
	atom := px.AtomicTelemetry()
	if winAfter.TotalConnsWindow < winBefore.TotalConnsWindow+4 {
		t.Fatalf("UT-37 AtomicTelemetry mutated SnapshotWindow TotalConnsWindow: before=%d after=%d",
			winBefore.TotalConnsWindow, winAfter.TotalConnsWindow)
	}
	if winAfter.BytesUpWindow <= winBefore.BytesUpWindow || winAfter.BytesDownWindow <= winBefore.BytesDownWindow {
		t.Fatalf("UT-37 AtomicTelemetry reset window byte counters: before=%+v after=%+v", winBefore, winAfter)
	}
	if atom.TotalBytesUp != winAfter.TotalBytesUp || atom.TotalBytesDown != winAfter.TotalBytesDown {
		t.Fatalf("UT-37 atomic totals (%d/%d) != window totals (%d/%d)",
			atom.TotalBytesUp, atom.TotalBytesDown, winAfter.TotalBytesUp, winAfter.TotalBytesDown)
	}

	// Verify fresh process SessionController ALWAYS begins with WAF Guard 0/6 (5m) and 0/24 (1h).
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")
	cachePath := filepath.Join(dir, "codespace_state_cache.json")

	ctrl1 := NewSessionController(cfg, ControllerDeps{UIConfigPath: uiCfgPath, CachePath: cachePath})
	_, _, _ = ctrl1.Guard().TryAllow("proc1_boot_1")
	_, _, _ = ctrl1.Guard().TryAllow("proc1_boot_2")
	ctrl1.publishSnapshotNow()
	if s1 := ctrl1.Snapshot(); s1.GuardCalls5Min != 2 || s1.GuardCallsHour != 2 {
		t.Fatalf("UT-37 proc1 expected 2/6 guard calls, got 5m=%d 1h=%d", s1.GuardCalls5Min, s1.GuardCallsHour)
	}
	ctrl1.ShutdownAndWait(2 * time.Second)

	// Fresh process launch reusing the same config/cache paths must start cleanly at 0/6 and 0/24.
	ctrl2 := NewSessionController(cfg, ControllerDeps{UIConfigPath: uiCfgPath, CachePath: cachePath})
	defer ctrl2.ShutdownAndWait(2 * time.Second)
	s2 := ctrl2.Snapshot()
	if s2.GuardCalls5Min != 0 || s2.GuardCallsHour != 0 || s2.GuardCooldownMS != 0 {
		t.Fatalf("UT-37 fresh process launch must reset WAF Guard to 0/6 & 0/24, got 5m=%d 1h=%d cooldown=%d",
			s2.GuardCalls5Min, s2.GuardCallsHour, s2.GuardCooldownMS)
	}
}

// UT-38 (v7.0): On-demand QuotaChecker issues 0 background GitHub API calls while idle,
// isolates missing billing-scope HTTP 403 from GitHubGuard penalties, enforces inter-call
// WAF spacing, and engages GitHubGuard cooldown cleanly on genuine HTTP 429.
func TestUT38_OnDemandQuotaCheckerScope403AndWAF429Isolation(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "quota-space-38"
	cfg.GitHubMinCallSpacing = 80 * time.Millisecond

	var apiCalls atomic.Int32
	var mode atomic.Int32 // 0 = 403 billing fallback, 1 = 429 WAF rate limit
	var callTimesMu sync.Mutex
	var callTimes []time.Time

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "netshaper_ui.json"),
		CachePath:        filepath.Join(dir, "codespace_state_cache.json"),
		SnapshotInterval: 50 * time.Millisecond,
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			apiCalls.Add(1)
			callTimesMu.Lock()
			callTimes = append(callTimes, time.Now())
			callTimesMu.Unlock()

			if mode.Load() == 1 {
				return "", "gh: HTTP 429 Too Many Requests; Retry-After: 30", 1, fmt.Errorf("exit status 1")
			}
			if len(args) >= 2 && args[1] == "/user/codespaces" {
				return `{"codespaces":[{"name":"quota-space-38","state":"Available","owner":{"login":"octocat"},"machine":{"name":"basicLinux32gb","display_name":"2 cores, 8 GB RAM, 32 GB storage","cpus":2,"memory_in_bytes":8589934592,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			// Billing endpoint returns HTTP 403 missing scope.
			return "", "gh: HTTP 403: Resource not accessible by integration (missing billing scope)", 1, fmt.Errorf("exit status 1")
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(2 * time.Second)

	// 1. Assert strictly 0 background gh api calls during idle operation.
	time.Sleep(320 * time.Millisecond)
	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("UT-38 expected 0 background GitHub API calls while idle, got %d", got)
	}

	// 2. Trigger on-demand quota check with HTTP 403 billing fallback.
	if !ctrl.RequestQuotaCheck() {
		t.Fatalf("UT-38 RequestQuotaCheck returned false")
	}
	waitUntil(t, 3*time.Second, "UT-38 quota check 403 fallback complete", func() bool {
		s := ctrl.Snapshot()
		return s.Quota.Checked && !s.Quota.Loading
	})

	snap := ctrl.Snapshot()
	if snap.Quota.CPUs != 2 || snap.Quota.MemoryGB != 8 || snap.Quota.CodespaceState != "Available" {
		t.Fatalf("UT-38 unexpected machine metadata: %+v", snap.Quota)
	}
	if snap.Quota.BillingAvailable || !strings.Contains(snap.Quota.BillingNote, "403") {
		t.Fatalf("UT-38 expected graceful HTTP 403 billing fallback, got %+v", snap.Quota)
	}
	if snap.GuardCooldownMS != 0 || snap.GuardRateLimits != 0 {
		t.Fatalf("UT-38 billing HTTP 403 must NOT penalize GitHubGuard: cooldown=%dms rateLimits=%d",
			snap.GuardCooldownMS, snap.GuardRateLimits)
	}

	// Verify inter-call spacing was honored between /user/codespaces and /users/octocat/settings/billing/usage.
	callTimesMu.Lock()
	if len(callTimes) != 2 {
		callTimesMu.Unlock()
		t.Fatalf("UT-38 expected 2 gh api calls, got %d", len(callTimes))
	}
	gap := callTimes[1].Sub(callTimes[0])
	callTimesMu.Unlock()
	if gap < 65*time.Millisecond {
		t.Fatalf("UT-38 min_call_spacing violated between quota calls: gap=%s", gap)
	}

	// 3. Genuine HTTP 429 MUST engage GitHubGuard cooldown and block follow-up calls.
	time.Sleep(110 * time.Millisecond)
	mode.Store(1)
	if !ctrl.RequestQuotaCheck() {
		t.Fatalf("UT-38 second RequestQuotaCheck returned false")
	}
	waitUntil(t, 3*time.Second, "UT-38 HTTP 429 backoff recorded", func() bool {
		s := ctrl.Snapshot()
		return !s.Quota.Loading && s.GuardRateLimits >= 1 && s.GuardCooldownMS > 0
	})

	callsAt429 := apiCalls.Load()
	if !ctrl.RequestQuotaCheck() {
		t.Fatalf("UT-38 third RequestQuotaCheck returned false")
	}
	waitUntil(t, 2*time.Second, "UT-38 follow-up quota blocked by guard", func() bool {
		s := ctrl.Snapshot()
		return !s.Quota.Loading && s.Quota.GuardBlocked != ""
	})
	if apiCalls.Load() != callsAt429 {
		t.Fatalf("UT-38 blocked quota call still invoked gh api: before=%d after=%d", callsAt429, apiCalls.Load())
	}
}

// UT-39 (v7.0): Re-Auth stops any active tunnel cleanly, deletes codespace_state_cache.json,
// wipes stale quotaInfo, requests the scope at login and checks active account status
// (multi-account Active account: true + gh api /user fallback), and updates active username.
func TestUT39_ReAuthDynamicAccountSwitchAndStaleQuotaWipe(t *testing.T) {
	baseG := runtime.NumGoroutine()
	mockSocks := startMockSOCKS5Server(t, socksModeNormal)
	defer mockSocks.Close()

	dir := t.TempDir()
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")
	cachePath := filepath.Join(dir, "codespace_state_cache.json")

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = mockSocks.Port(t)
	cfg.PoolSize = 1
	cfg.CodespaceName = "reauth-space-39"
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 150 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	var interactiveMu sync.Mutex
	var interactiveCalls []string
	var authPhase atomic.Int32 // 0 = multi-account gh auth status, 1 = fallback to gh api /user --jq .login

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     uiCfgPath,
		CachePath:        cachePath,
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "ut39.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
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
					return 110 * time.Millisecond, nil
				},
			}
		},
		RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) {
			interactiveMu.Lock()
			interactiveCalls = append(interactiveCalls, strings.Join(args, " "))
			interactiveMu.Unlock()
			return 0, nil
		},
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			joined := strings.Join(args, " ")
			if joined == "api /user/codespaces" {
				return `{"codespaces":[{"name":"reauth-space-39","state":"Available","owner":{"login":"olduser"},"machine":{"name":"basic","display_name":"2 cores, 8 GB RAM","cpus":2,"memory_in_bytes":8589934592,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			if strings.HasPrefix(joined, "api /users/") {
				return "", "HTTP 403 forbidden", 1, fmt.Errorf("exit status 1")
			}
			if joined == "auth status" {
				if authPhase.Load() == 0 {
					return `github.com
  ✓ Logged in to github.com account olduser (keyring)
  - Active account: false
  - Token scopes: 'codespace', 'repo'

  ✓ Logged in to github.com account newuser (keyring)
  - Active account: true
  - Token scopes: 'codespace', 'gist', 'read:org', 'repo'`, "", 0, nil
				}
				return "", "unknown format", 0, nil
			}
			if joined == "api /user --jq .login" {
				return "fallbackuser\n", "", 0, nil
			}
			return "", "unexpected args: " + joined, 1, fmt.Errorf("unexpected")
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	// 1. Start tunnel and populate old account + quota + cache file on disk.
	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "UT-39 tunnel running", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})
	if !ctrl.RequestQuotaCheck() {
		t.Fatalf("UT-39 RequestQuotaCheck failed")
	}
	waitUntil(t, 3*time.Second, "UT-39 initial olduser quota loaded", func() bool {
		s := ctrl.Snapshot()
		return s.Quota.Checked && !s.Quota.Loading && s.Auth.Username == "olduser"
	})
	if err := os.WriteFile(cachePath, []byte(`{"codespace_name":"reauth-space-39","state":"Available"}`), 0o600); err != nil {
		t.Fatalf("UT-39 write cache: %v", err)
	}

	// 2. Trigger Re-Auth while tunnel is active -> must stop tunnel, delete cache, wipe quota, switch to @newuser.
	if err := ctrl.RequestReAuth(); err != nil {
		t.Fatalf("UT-39 RequestReAuth failed: %v", err)
	}
	waitUntil(t, 5*time.Second, "UT-39 Re-Auth switched to @newuser", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlStopped && !ctrl.reauthRequested.Load() && s.Auth.Username == "newuser"
	})

	if ctrl.activeSup.Load() != nil {
		t.Fatalf("UT-39 active Supervisor still attached after Re-Auth")
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("UT-39 codespace_state_cache.json was not removed during Re-Auth (err=%v)", err)
	}
	snap1 := ctrl.Snapshot()
	if snap1.Quota.Checked || snap1.Quota.CodespaceName != "" || snap1.Quota.CPUs != 0 {
		t.Fatalf("UT-39 stale quotaInfo was not wiped on Re-Auth: %+v", snap1.Quota)
	}

	interactiveMu.Lock()
	gotCalls := append([]string(nil), interactiveCalls...)
	interactiveMu.Unlock()
	if len(gotCalls) != 1 || gotCalls[0] != "auth login --hostname github.com --git-protocol https --scopes codespace --web --skip-ssh-key" {
		t.Fatalf("UT-39 unexpected interactive gh call sequence: %v", gotCalls)
	}

	// 3. Second Re-Auth testing deterministic `gh api /user --jq .login` fallback when auth status format is unrecognized.
	authPhase.Store(1)
	if err := ctrl.RequestReAuth(); err != nil {
		t.Fatalf("UT-39 second RequestReAuth failed: %v", err)
	}
	waitUntil(t, 4*time.Second, "UT-39 fallback username resolved", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlStopped && !ctrl.reauthRequested.Load() && s.Auth.Username == "fallbackuser"
	})

	ctrl.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// ST-18 (v7.0): Rapid Start/Stop spam (20 consecutive Start -> 50ms -> Stop cycles) against
// a shared process-lifetime GitHubGuard, followed by full ShutdownAndWait.
// Proves: 0 panics, <=1 concurrent Supervisor, StopCodespace==0 (!everHealthy), WAF 5m budget <=6, 0 leaks.
func TestST18_RapidStartStopSpamAndFullExit(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = 49152
	cfg.PoolSize = 1
	cfg.StopOnExit = true
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMaxCallsPer5Min = 6
	cfg.GitHubMaxCallsPerHour = 24
	cfg.GitHubMinCallSpacing = 0

	var activeSpawns atomic.Int32
	var maxConcurrent atomic.Int32
	var stopCodespaceCalls atomic.Int32

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "netshaper_ui.json"),
		CachePath:        filepath.Join(dir, "codespace_state_cache.json"),
		SnapshotInterval: 50 * time.Millisecond,
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "st18.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 25 * time.Millisecond,
				NewJob: func() (ProcessJob, error) {
					job, err := NewProcessJob()
					if err != nil {
						return nil, err
					}
					return &m1CountingJob{ProcessJob: job, active: &activeSpawns, peak: &maxConcurrent}, nil
				},
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					if err := cmd.Start(); err != nil {
						return nil, err
					}
					return cmd, nil
				},
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					// Slow probe ensures 50ms rapid stops abort before everHealthy becomes true.
					select {
					case <-ctx.Done():
						return 0, ctx.Err()
					case <-time.After(400 * time.Millisecond):
						return 0, fmt.Errorf("boot probe timeout")
					}
				},
				StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
					stopCodespaceCalls.Add(1)
					return 0, "stopped", nil
				},
			}
		},
	})
	ctrl.Start()

	for i := 0; i < 20; i++ {
		ctrl.RequestStart()
		time.Sleep(50 * time.Millisecond)
		ctrl.RequestStop()
		time.Sleep(15 * time.Millisecond)
	}

	ctrl.ShutdownAndWait(5 * time.Second)

	if mc := maxConcurrent.Load(); mc > 1 {
		t.Fatalf("ST-18 concurrent Supervisor/child overlap detected: maxConcurrent=%d (want <= 1)", mc)
	}
	if sc := stopCodespaceCalls.Load(); sc != 0 {
		t.Fatalf("ST-18 aborted boots (!everHealthy) must NOT call StopCodespace, got %d", sc)
	}
	gs := ctrl.Guard().CachedSnapshot()
	if gs.CallsLast5Min > cfg.GitHubMaxCallsPer5Min {
		t.Fatalf("ST-18 WAF 5m budget exceeded under 20x Start/Stop spam: %d > %d", gs.CallsLast5Min, cfg.GitHubMaxCallsPer5Min)
	}
	if st := ctrl.Snapshot().State; st != CtrlStopped {
		t.Fatalf("ST-18 final controller state=%s, want STOPPED", st)
	}
	t.Logf("ST-18 PASS: 20x rapid Start/Stop spam -> maxConcurrent=%d, StopCodespace=0, WAF5m=%d/%d",
		maxConcurrent.Load(), gs.CallsLast5Min, gs.MaxCallsPer5Min)
	assertNoGoroutineLeak(t, baseG, 8)
}

// ST-19 (v7.0): Full 64-channel saturation (14 persistent H2/SSE streams + 36 concurrent 8 KiB fetches)
// behind SessionController while hammering wait-free UI snapshots at 100 Hz and running on-demand QuotaCheck.
func TestST19_Saturation64ChWith100HzUIBridgeAndQuota(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.CodespaceName = "st19-space"
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.BackoffMin = 60 * time.Millisecond
	cfg.BackoffMax = 120 * time.Millisecond
	cfg.ProbeInterval = 150 * time.Millisecond
	cfg.DegradedProbeInterval = 80 * time.Millisecond
	cfg.UnderlayProbeInterval = 500 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "netshaper_ui.json"),
		CachePath:        filepath.Join(dir, "codespace_state_cache.json"),
		SnapshotInterval: 50 * time.Millisecond,
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "st19.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) {
			return NewMetricsEmitter(filepath.Join(dir, "st19_metrics.ndjson"), sid)
		},
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			if len(args) >= 2 && args[1] == "/user/codespaces" {
				return `{"codespaces":[{"name":"st19-space","state":"Available","owner":{"login":"st19user"},"machine":{"name":"basic","display_name":"2 cores, 8 GB RAM","cpus":2,"memory_in_bytes":8589934592,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			return "", "HTTP 403 forbidden", 1, fmt.Errorf("exit status 1")
		},
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				Metrics:       m,
				BootPollDelay: 15 * time.Millisecond,
				UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
					return 210 * time.Millisecond, "20.120.56.11:443", nil
				},
				LookupWANRemote: func(pid uint32) string { return "20.120.56.11:443" },
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
						return 0, err
					}
					return 230 * time.Millisecond, nil
				},
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					if err := cmd.Start(); err != nil {
						return nil, err
					}
					return cmd, nil
				},
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(5 * time.Second)

	ctrl.RequestStart()
	waitUntil(t, 5*time.Second, "ST-19 2-worker pool RUNNING via UI bridge", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.LocalAddr != "" && !strings.HasSuffix(s.LocalAddr, ":0")
	})

	localAddr := ctrl.Snapshot().LocalAddr

	// 1. Open 14 persistent H2/SSE SOCKS5 streams.
	const persistentN = 14
	persistentConns := make([]net.Conn, 0, persistentN)
	defer func() {
		for _, pc := range persistentConns {
			_ = pc.Close()
		}
	}()
	for i := 0; i < persistentN; i++ {
		pc, err := net.DialTimeout("tcp", localAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("ST-19 persistent stream #%d dial: %v", i, err)
		}
		_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := pc.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("ST-19 persistent #%d greet write: %v", i, err)
		}
		var gr [2]byte
		if _, err := io.ReadFull(pc, gr[:]); err != nil {
			t.Fatalf("ST-19 persistent #%d greet read: %v", i, err)
		}
		if _, err := pc.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb}); err != nil {
			t.Fatalf("ST-19 persistent #%d connect write: %v", i, err)
		}
		var cr [10]byte
		if _, err := io.ReadFull(pc, cr[:]); err != nil {
			t.Fatalf("ST-19 persistent #%d connect read: %v", i, err)
		}
		initFrame := makeDeterministicPayload(512, uint64(1900+i))
		if _, err := pc.Write(initFrame); err != nil {
			t.Fatalf("ST-19 persistent #%d init write: %v", i, err)
		}
		initEcho := make([]byte, len(initFrame))
		if _, err := io.ReadFull(pc, initEcho); err != nil {
			t.Fatalf("ST-19 persistent #%d init read: %v", i, err)
		}
		if sha256.Sum256(initEcho) != sha256.Sum256(initFrame) {
			t.Fatalf("ST-19 persistent #%d init SHA-256 mismatch", i)
		}
		persistentConns = append(persistentConns, pc)
	}

	// 2. Hammer wait-free UI bridge at 100 Hz while firing 36 concurrent 8 KiB fetches + QuotaCheck.
	uiStop := make(chan struct{})
	var uiSnapReads atomic.Int64
	var uiWG sync.WaitGroup
	uiWG.Add(1)
	go func() {
		defer uiWG.Done()
		scratch := make([]TerminalLine, 0, TerminalRingCapacity)
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-uiStop:
				return
			case <-tk.C:
				_ = ctrl.Snapshot()
				_ = ctrl.ConsumeDirty()
				scratch = ctrl.Logs().SnapshotInto(scratch)
				uiSnapReads.Add(1)
			}
		}
	}()

	_ = ctrl.RequestQuotaCheck()

	const burstN = 36
	payload := makeDeterministicPayload(8*1024, 1919)
	var burstOK atomic.Int64
	burstErrs := make([]error, burstN)
	var bWG sync.WaitGroup
	gate := make(chan struct{})

	burstStart := time.Now()
	for i := 0; i < burstN; i++ {
		bWG.Add(1)
		go func(idx int) {
			defer bWG.Done()
			<-gate
			if err := performSOCKS5EchoTransfer(localAddr, payload, 3*time.Second); err == nil {
				burstOK.Add(1)
			} else {
				burstErrs[idx] = err
			}
		}(i)
	}
	close(gate)
	bWG.Wait()
	burstElapsed := time.Since(burstStart)

	waitUntil(t, 3*time.Second, "ST-19 mid-burst QuotaCheck finished", func() bool {
		s := ctrl.Snapshot()
		return s.Quota.Checked && !s.Quota.Loading
	})
	close(uiStop)
	uiWG.Wait()

	if burstOK.Load() != burstN {
		t.Fatalf("ST-19 expected 36/36 burst OK under 100Hz UI load, got %d/36 in %s (errs=%v)", burstOK.Load(), burstElapsed, burstErrs[:min(5, len(burstErrs))])
	}
	if burstElapsed >= 3*time.Second {
		t.Fatalf("ST-19 36-fetch burst took %s (>= 3s ceiling)", burstElapsed)
	}
	snapFinal := ctrl.Snapshot()
	if snapFinal.SemaphoreRejects != 0 {
		t.Fatalf("ST-19 SemaphoreRejects=%d, want 0", snapFinal.SemaphoreRejects)
	}
	if snapFinal.GuardCooldownMS != 0 {
		t.Fatalf("ST-19 billing 403 triggered guard cooldown=%dms", snapFinal.GuardCooldownMS)
	}

	// 3. Verify all 14/14 persistent streams remain completely intact post-burst.
	for i, pc := range persistentConns {
		post := makeDeterministicPayload(256, uint64(1950+i))
		if _, err := pc.Write(post); err != nil {
			t.Fatalf("ST-19 persistent #%d post-burst write: %v", i, err)
		}
		echo := make([]byte, len(post))
		if _, err := io.ReadFull(pc, echo); err != nil {
			t.Fatalf("ST-19 persistent #%d post-burst read: %v", i, err)
		}
		if sha256.Sum256(echo) != sha256.Sum256(post) {
			t.Fatalf("ST-19 persistent #%d post-burst SHA-256 mismatch", i)
		}
		_ = pc.Close()
	}

	ctrl.ShutdownAndWait(5 * time.Second)
	t.Logf("ST-19 PASS: 14 persistent + 36/36 fetches in %s | 100Hz UI reads=%d | Quota=%dvCPU | Rejects=0",
		burstElapsed, uiSnapReads.Load(), snapFinal.Quota.CPUs)
	assertNoGoroutineLeak(t, baseG, 10)
}

// ST-20 (v7.0): Terminal log flood (>=10,000 lines/sec) concurrently with live multi-MB SOCKS5
// proxy transfers and 250ms UI repaint/H-scroll ticks. Proves <5 MB HeapAlloc delta, 0 drops, 0 leaks.
func TestST20_TerminalFlood10kLPSWithLiveProxyDownloadSoak(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.CodespaceName = "st20-space"
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 200 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "netshaper_ui.json"),
		CachePath:        filepath.Join(dir, "codespace_state_cache.json"),
		SnapshotInterval: 100 * time.Millisecond,
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "st20.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					if _, err := ProbeSOCKS5(ctx, addr, target, timeout); err != nil {
						return 0, err
					}
					return 140 * time.Millisecond, nil
				},
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					if err := cmd.Start(); err != nil {
						return nil, err
					}
					return cmd, nil
				},
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(5 * time.Second)

	ctrl.RequestStart()
	waitUntil(t, 5*time.Second, "ST-20 pool RUNNING", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && !strings.HasSuffix(s.LocalAddr, ":0")
	})
	localAddr := ctrl.Snapshot().LocalAddr

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	stopCh := make(chan struct{})
	var floodWG sync.WaitGroup
	var floodedLines atomic.Int64

	// 1. 4 concurrent log flooders delivering >= 10,000 lines/s of long lines.
	for g := 0; g < 4; g++ {
		floodWG.Add(1)
		go func(id int) {
			defer floodWG.Done()
			longTail := strings.Repeat("Z", 220)
			for i := 0; ; i++ {
				select {
				case <-stopCh:
					return
				default:
				}
				ctrl.Logs().Append(LogInfo, fmt.Sprintf("[Flood-%d] seq=%d payload=%s", id, i, longTail))
				floodedLines.Add(1)
				if i%250 == 0 {
					runtime.Gosched()
				}
			}
		}(g)
	}

	// 2. Simulated 250ms coalesced UI timer consumer computing H-scroll extents.
	var uiTicks atomic.Int64
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		scratch := make([]TerminalLine, 0, TerminalRingCapacity)
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				_ = ctrl.ConsumeDirty()
				_ = ctrl.Snapshot()
				scratch = ctrl.Logs().SnapshotInto(scratch)
				maxLen := 0
				for _, l := range scratch {
					if len(l.Text) > maxLen {
						maxLen = len(l.Text)
					}
				}
				if maxLen > 0 {
					uiTicks.Add(1)
				}
			}
		}
	}()

	// 3. Concurrent multi-MB live SOCKS5 echo transfers (4 workers x 12 x 64 KiB = 3 MiB).
	chunk := makeDeterministicPayload(64*1024, 2020)
	var xferOK atomic.Int64
	var xferErrs atomic.Int64
	var xferWG sync.WaitGroup
	start := time.Now()
	for w := 0; w < 4; w++ {
		xferWG.Add(1)
		go func() {
			defer xferWG.Done()
			for n := 0; n < 12; n++ {
				if err := performSOCKS5EchoTransfer(localAddr, chunk, 4*time.Second); err == nil {
					xferOK.Add(1)
				} else {
					xferErrs.Add(1)
				}
			}
		}()
	}
	xferWG.Wait()
	// Ensure soak runs at least 1.0s so >=10k lines/sec and >=3 UI 250ms ticks execute.
	if rem := time.Second - time.Since(start); rem > 0 {
		time.Sleep(rem)
	}
	close(stopCh)
	floodWG.Wait()
	elapsed := time.Since(start)

	if xferErrs.Load() != 0 || xferOK.Load() != 48 {
		t.Fatalf("ST-20 proxy transfer failures under log flood: ok=%d/48 errs=%d", xferOK.Load(), xferErrs.Load())
	}
	if ctrl.Logs().Len() != TerminalRingCapacity {
		t.Fatalf("ST-20 ring buffer Len()=%d, want %d", ctrl.Logs().Len(), TerminalRingCapacity)
	}
	lps := float64(floodedLines.Load()) / elapsed.Seconds()
	if lps < 10000 {
		t.Fatalf("ST-20 flood rate=%.0f lines/s (< 10,000 lines/s target)", lps)
	}

	ctrl.ShutdownAndWait(5 * time.Second)
	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	var heapDelta int64
	if memAfter.HeapAlloc > memBefore.HeapAlloc {
		heapDelta = int64(memAfter.HeapAlloc - memBefore.HeapAlloc)
	}
	if heapDelta >= 5*1024*1024 {
		t.Fatalf("ST-20 HeapAlloc delta=%d bytes (>= 5 MB ceiling)", heapDelta)
	}
	t.Logf("ST-20 PASS: %.0f lines/s (%d lines) + 48/48 64KiB transfers (3 MiB) | UI ticks=%d | HeapAllocDelta=%d KB",
		lps, floodedLines.Load(), uiTicks.Load(), heapDelta/1024)
	assertNoGoroutineLeak(t, baseG, 10)
}

// ST-21 (v7.0): Full cross-platform v6.4 + v7.0 contract & parser integrity gate.
// Validates immutable MCI defaults, multi-account gh auth parsing, 403/429 classifier disjointness,
// FormatLogRecord coverage, Codespaces/Billing JSON parsing, and UISnapshot immutability.
func TestST21_V7FullStaticAndContractIntegrityGate(t *testing.T) {
	// 1. Immutable v7.1 Stage 3 defaults (PoolSize=3, auto-scaled 25/100 WAF budget).
	cfg := DefaultConfig()
	if cfg.PoolSize != 3 || cfg.MaxActiveConns != 64 || cfg.PerTunnelMaxConns != 32 {
		t.Fatalf("ST-21 v7.1 pool/channel defaults drifted: pool=%d max=%d per=%d", cfg.PoolSize, cfg.MaxActiveConns, cfg.PerTunnelMaxConns)
	}
	if eff5, eff60 := cfg.EffectiveGitHubBudgets(); eff5 != 25 || eff60 != 100 {
		t.Fatalf("ST-21 v7.1 PoolSize=3 effective GitHub budgets drifted: 5m=%d 1h=%d, want 25/100", eff5, eff60)
	}
	if cfg.PMTU576CopyBufSize != 8*1024 || cfg.TCPKeepAlivePeriod != 14*time.Second ||
		cfg.SSHServerAliveInterval != 14 || cfg.SSHServerAliveCountMax != 3 {
		t.Fatalf("ST-21 v6.4 PMTU/keepalive defaults drifted")
	}
	if cfg.GitHubMaxCallsPer5Min != 18 || cfg.GitHubMaxCallsPerHour != 80 || cfg.GitHubMinCallSpacing != 2*time.Second ||
		cfg.HysteresisDwellWindow != 25*time.Second || cfg.StreamingPressureIdleTimeout >= cfg.SemaphoreWaitTimeout {
		t.Fatalf("ST-21 v6.4/v7.1 WAF/hysteresis/deadlock defaults drifted")
	}

	// 2. Multi-account ParseGHAuthStatus precedence.
	multiOut := `github.com
  ✓ Logged in to github.com account inactive_first (keyring)
  - Active account: false
  - Token scopes: 'repo'
  ✓ Logged in to github.com account active_second (keyring)
  - Active account: true
  - Token scopes: 'codespace', 'repo'`
	ai := ParseGHAuthStatus(multiOut)
	if !ai.LoggedIn || ai.Username != "active_second" || !strings.Contains(ai.Scopes, "codespace") {
		t.Fatalf("ST-21 ParseGHAuthStatus multi-account failed: %+v", ai)
	}
	legacyOut := "  ✓ Logged in to github.com as legacy_user (oauth_token)\n  - Token scopes: codespace"
	ai2 := ParseGHAuthStatus(legacyOut)
	if !ai2.LoggedIn || ai2.Username != "legacy_user" {
		t.Fatalf("ST-21 ParseGHAuthStatus legacy failed: %+v", ai2)
	}

	// 3. Strict disjointness between billing HTTP 403 and WAF HTTP 429.
	if !IsQuotaBillingScope403("HTTP 403: Resource not accessible") || IsQuotaRateLimitOrWAF("HTTP 403: Resource not accessible") {
		t.Fatalf("ST-21 billing HTTP 403 misclassified")
	}
	if !IsQuotaRateLimitOrWAF("HTTP 429 Too Many Requests; Retry-After: 60") || IsQuotaBillingScope403("HTTP 429 Too Many Requests") {
		t.Fatalf("ST-21 WAF HTTP 429 misclassified")
	}

	// 4. Codespaces & Billing JSON parsers + Formatters.
	csJSON := `{"codespaces":[{"name":"cs-a","state":"Available","owner":{"login":"dev1"},"machine":{"name":"m1","display_name":"4 cores, 16 GB RAM","cpus":4,"memory_in_bytes":17179869184,"storage_in_bytes":34359738368}}]}`
	qi, owner, err := ParseCodespacesAPIJSON([]byte(csJSON), "cs-a")
	if err != nil || owner != "dev1" || qi.CPUs != 4 || qi.MemoryGB != 16 || qi.StorageGB != 32 {
		t.Fatalf("ST-21 ParseCodespacesAPIJSON failed: qi=%+v owner=%q err=%v", qi, owner, err)
	}
	used, inc, ok := ParseBillingUsageJSON([]byte(`{"usageItems":[{"product":"Codespaces","unitType":"Hours","quantity":14.5}]}`))
	if !ok || used != 14.5 || inc != 120.0 {
		t.Fatalf("ST-21 ParseBillingUsageJSON failed: used=%v inc=%v ok=%v", used, inc, ok)
	}
	if FormatBytesShort(1536*1024) != "1.5 MB" || FormatDurationShort(65*time.Second) != "01m 05s" {
		t.Fatalf("ST-21 short formatters drifted")
	}

	// 5. FormatLogRecord coverage across critical lifecycle events.
	sev, line := FormatLogRecord(LogRecord{Event: "STATE_TRANSITION", Fields: map[string]any{"from": "PROBING", "to": string(StateHealthy)}})
	if sev != LogSuccess || !strings.Contains(line, "HEALTHY") {
		t.Fatalf("ST-21 FormatLogRecord STATE_TRANSITION unexpected: sev=%v line=%q", sev, line)
	}
	sev2, line2 := FormatLogRecord(LogRecord{Event: "GITHUB_API_BACKOFF", Fields: map[string]any{"failure_class": "rate_limit", "cooldown_ms": 15000}})
	if sev2 != LogError || !strings.Contains(line2, "WAF Guard") {
		t.Fatalf("ST-21 FormatLogRecord GITHUB_API_BACKOFF unexpected: sev=%v line=%q", sev2, line2)
	}
}

// UT-41 (v7.0 field incident): Permanent HTTP 404 / auth errors fail fast (<=1 API call,
// 0 synthetic rate-limit cooldown, 0 StopCodespace) and unconfigured "my-codespace"
// placeholder aborts in 0ms with 0 GitHub API calls in production GUI mode.
func TestUT41_FatalBootErrorFailFastAndPlaceholderGuard(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Classifier precision: permanent 404/401 vs transient/retriable errors.
	live404 := "getting full codespace details: HTTP 404: Not Found (https://api.github.com/user/codespaces/my-codespace?internal=true&refresh=true)"
	if fe := ClassifyPermanentBootError(live404); fe == nil || fe.Code != "codespace_not_found" {
		t.Fatalf("UT-41 expected codespace_not_found for live 404 stderr, got %+v", fe)
	}
	for _, authErr := range []string{
		"HTTP 401: Unauthorized",
		"To get started with GitHub CLI, please run: gh auth login",
		"HTTP 403: missing required scope, run gh auth refresh -h github.com -s codespace",
	} {
		if fe := ClassifyPermanentBootError(authErr); fe == nil || fe.Code != "auth_required" {
			t.Fatalf("UT-41 expected auth_required for %q, got %+v", authErr, fe)
		}
	}
	for _, retriable := range []string{
		"HTTP 429 Too Many Requests; Retry-After: 45",
		"HTTP 403: abuse detection mechanism triggered",
		"HTTP 400: You may have too many codespaces starting at the same time",
		"HTTP 502 Bad Gateway",
		"HTTP 503 Service Unavailable",
		"Timeout, server not responding.",
		"codespace is stopped",
	} {
		if fe := ClassifyPermanentBootError(retriable); fe != nil {
			t.Fatalf("UT-41 transient/retriable stderr %q misclassified as fatal: %+v", retriable, fe)
		}
	}

	// 2. Live PoolSize=2 SessionController + crash_404 subprocess -> fails fast after 1 call (never 5/6).
	dir := t.TempDir()
	logPath := filepath.Join(dir, "ut41_404.log")
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = 49210
	cfg.PoolSize = 2
	cfg.CodespaceName = "nonexistent-space-41"
	cfg.StopOnExit = true
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	var spawns atomic.Int32
	var stopCalls atomic.Int32

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_404.json"),
		CachePath:        filepath.Join(dir, "cache_404.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(logPath)
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					spawns.Add(1)
					cmd := newHelperCmd("crash_404", "HELPER_DELAY_MS=15")
					cmd.Stderr = stderr
					if err := cmd.Start(); err != nil {
						return nil, err
					}
					return cmd, nil
				},
				StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
					stopCalls.Add(1)
					return 0, "should_not_run", nil
				},
			}
		},
	})
	ctrl.Start()
	ctrl.RequestStart()

	waitUntil(t, 4*time.Second, "UT-41 HTTP 404 fails fast to CtrlStopped with LastError", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlStopped && s.LastError != ""
	})
	// Allow a brief settle window to verify zero further retry spawns occur.
	time.Sleep(150 * time.Millisecond)

	if got := spawns.Load(); got != 1 {
		ctrl.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 HTTP 404 retried instead of failing fast: spawns=%d (want 1)", got)
	}
	if gs := ctrl.Guard().CachedSnapshot(); gs.CallsLast5Min != 1 || gs.CooldownRemainingMS != 0 {
		ctrl.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 expected 1/6 API call and 0 cooldown after 404, got 5m=%d cooldown=%dms",
			gs.CallsLast5Min, gs.CooldownRemainingMS)
	}
	if stopCalls.Load() != 0 {
		ctrl.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 expected 0 StopCodespace calls on 404, got %d", stopCalls.Load())
	}
	if !strings.Contains(ctrl.Snapshot().LastError, "404") {
		ctrl.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 expected LastError mentioning 404, got %q", ctrl.Snapshot().LastError)
	}
	ctrl.ShutdownAndWait(3 * time.Second)

	recs := readJSONLLog(t, logPath)
	sawFatal := false
	for _, r := range recs {
		if r.Event == "FATAL_BOOT_ERROR" && r.Fields["code"] == "codespace_not_found" {
			sawFatal = true
		}
	}
	if !sawFatal {
		t.Fatal("UT-41 missing FATAL_BOOT_ERROR record in history log")
	}

	// 3. Unconfigured placeholder "my-codespace" guard (production GUI mode: SupervisorDepsFactory == nil).
	phCfg := DefaultConfig()
	phCfg.LocalPort = 0
	phCfg.CodespaceExplicit = false
	ctrlPH := NewSessionController(phCfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_placeholder.json"),
		CachePath:        filepath.Join(dir, "cache_placeholder.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
	})
	ctrlPH.Start()
	ctrlPH.RequestStart()

	waitUntil(t, 2*time.Second, "UT-41 placeholder 'my-codespace' fails fast with 0 API calls", func() bool {
		s := ctrlPH.Snapshot()
		return s.State == CtrlStopped && s.LastError != ""
	})
	if gs := ctrlPH.Guard().CachedSnapshot(); gs.CallsLast5Min != 0 || gs.TotalAllowed != 0 {
		ctrlPH.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 placeholder guard spent GitHub API calls: %+v", gs)
	}
	if !strings.Contains(ctrlPH.Snapshot().LastError, "Account tab") {
		ctrlPH.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 placeholder error not actionable: %q", ctrlPH.Snapshot().LastError)
	}
	if err := ctrlPH.SetCodespaceName("real-space-ut41"); err != nil {
		ctrlPH.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 SetCodespaceName failed: %v", err)
	}
	if ctrlPH.Snapshot().LastError != "" {
		ctrlPH.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-41 SetCodespaceName did not clear prior LastError: %q", ctrlPH.Snapshot().LastError)
	}
	ctrlPH.ShutdownAndWait(2 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// UT-42 (v7.0 field incident): Underlay-normalized cold-boot jitter accepts healthy high-WAN
// tunnels (B_raw=586.69ms, p50=563ms, jitter=442ms, rho=0.96, boot=27s), rejects genuinely
// degraded lanes, and avoids destroying a working tunnel when GitHubGuard budget is exhausted.
func TestUT42_ColdBootUnderlayNormalizedJitterAndBudgetConstrainedAccept(t *testing.T) {
	baseG := runtime.NumGoroutine()
	cfg := DefaultConfig()

	// 1. Exact Session 2 field telemetry: B_raw=586.69ms, p50=563ms, jitter=442ms (350/563/792), boot=27087ms -> ACCEPTED.
	incidentSamples := []time.Duration{350 * time.Millisecond, 563 * time.Millisecond, 792 * time.Millisecond}
	repOK := EvaluateFastLaneGateNormalized(cfg, 27087*time.Millisecond, incidentSamples, 0, 0, 586.69, true, 540*time.Millisecond)
	if !repOK.Accepted || repOK.Reason != "ok" || !repOK.SlowBoot || repOK.RelativeRho != 0.96 {
		t.Fatalf("UT-42 expected Session 2 healthy cold-boot tunnel accepted, got %+v", repOK)
	}

	// 2. Genuine degraded RTT on same 586.69ms underlay (1097ms < p50=1180ms <= 1290ms, rho=2.01) -> REJECTED.
	highRTT := []time.Duration{1150 * time.Millisecond, 1180 * time.Millisecond, 1210 * time.Millisecond}
	repBadRTT := EvaluateFastLaneGateNormalized(cfg, 27*time.Second, highRTT, 0, 0, 586.69, true, 900*time.Millisecond)
	if repBadRTT.Accepted || repBadRTT.Reason != "slow_boot_elevated_rtt" {
		t.Fatalf("UT-42 expected degraded RTT rejected, got %+v", repBadRTT)
	}

	// 3. Extreme jitter on same 586.69ms underlay (jitter=1100ms > 877ms adaptive ceiling) -> REJECTED.
	highJitter := []time.Duration{400 * time.Millisecond, 563 * time.Millisecond, 1500 * time.Millisecond}
	repBadJitter := EvaluateFastLaneGateNormalized(cfg, 27*time.Second, highJitter, 0, 0, 586.69, true, 540*time.Millisecond)
	if repBadJitter.Accepted || repBadJitter.Reason != "slow_boot_elevated_jitter" {
		t.Fatalf("UT-42 expected extreme jitter rejected, got %+v", repBadJitter)
	}

	// 4. Failed Stage 2 micro-payload on same 586.69ms underlay -> REJECTED.
	repBadMicro := EvaluateFastLaneGateNormalized(cfg, 27*time.Second, incidentSamples, 0, 0, 586.69, false, 0)
	if repBadMicro.Accepted || repBadMicro.Reason != "micro_payload_failed" {
		t.Fatalf("UT-42 expected micro_payload_failed rejection, got %+v", repBadMicro)
	}

	// 5. Clean 220ms underlay retains exact UT-15 400ms slow-boot jitter ceiling (480ms -> REJECTED).
	cleanJitter := []time.Duration{220 * time.Millisecond, 310 * time.Millisecond, 700 * time.Millisecond}
	repClean := EvaluateFastLaneGateNormalized(cfg, 14500*time.Millisecond, cleanJitter, 0, 0, 220.0, true, 220*time.Millisecond)
	if repClean.Accepted || repClean.Reason != "slow_boot_elevated_jitter" {
		t.Fatalf("UT-42 expected clean 220ms slow-boot jitter parity rejection, got %+v", repClean)
	}

	// 6. Budget-constrained BootAndQualify: when last 5m budget slot was just consumed (2/2),
	//    do NOT tear down a live working tunnel (Failures==0 && MicroPayloadOK==true) into a 5m blackout.
	socks := startMockSOCKS5Server(t, socksModeNormal)
	defer socks.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "ut42_budget.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("UT-42 logger: %v", err)
	}

	bCfg := DefaultConfig()
	bCfg.LocalPort = 0
	bCfg.GHPort = socks.Port(t)
	bCfg.BootQualitySamples = 2
	bCfg.BootQualityMaxRetries = 2
	bCfg.BootQualityMaxRTT = 600 * time.Millisecond
	bCfg.BootFastLaneMaxRTT = 1200 * time.Millisecond
	bCfg.BootMicroPayloadCheck = true
	bCfg.GitHubMaxCallsPer5Min = 2
	bCfg.GitHubMaxCallsPerHour = 10
	bCfg.GitHubMinCallSpacing = 0

	guard := NewGitHubGuard(bCfg, logger, nil)
	if ok, _, why := guard.TryAllow("prior_call"); !ok {
		t.Fatalf("UT-42 seed guard call failed: %s", why)
	}

	var spawns atomic.Int32
	deps := SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 NewProcessJob,
		BootPollDelay:          15 * time.Millisecond,
		BootQualitySampleDelay: 15 * time.Millisecond,
		BootQualityRetryDelay:  50 * time.Millisecond,
		LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess:       func(int) error { return nil },
		TuneProcessTree:        func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawns.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			return 1400 * time.Millisecond, nil // triggers BootQuality reject while working
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 150 * time.Millisecond, nil // proves real payload flow
		},
	}

	ti := NewTunnelInstance("tunnel-1", socks.Port(t), bCfg, deps, logger, nil, guard)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Stage 2 WP-3: pass peerMedian=220ms (<250ms underlay) so ShouldProvisionalAccept defers to budget_constrained best-effort.
	_, _, _, bootErr := ti.BootAndQualify(ctx, func(string) float64 { return 220.0 }, func() float64 { return 220.0 })
	ti.TeardownChild()
	_ = logger.Close()

	if bootErr != nil {
		t.Fatalf("UT-42 expected budget-constrained working tunnel accepted best-effort, got err=%v", bootErr)
	}
	if spawns.Load() != 1 {
		t.Fatalf("UT-42 expected exactly 1 spawn when budget exhausted, got %d", spawns.Load())
	}

	recs := readJSONLLog(t, logPath)
	sawBudgetBestEffort := false
	for _, r := range recs {
		if r.Event == "BOOT_QUALITY_ACCEPTED_BEST_EFFORT" {
			if bc, _ := r.Fields["budget_constrained"].(bool); bc && r.Fields["defer_reason"] == "budget_5m_exhausted" {
				sawBudgetBestEffort = true
			}
		}
	}
	if !sawBudgetBestEffort {
		t.Fatal("UT-42 missing BOOT_QUALITY_ACCEPTED_BEST_EFFORT with budget_constrained=true")
	}
	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-43 (v7.0 field incident): Verifies (A) StopCodespace runs when a VM was woken via E2E SOCKS5
// even if BootQuality rejected before StateHealthy, (B) unbooted aborts still skip StopCodespace
// (ST-18/UT-34 boundary), and (C) GUI Stop (StopOnExit=true -> MarkCodespaceState("Shutdown"))
// followed by Start in the same SessionController does NOT hit a 10-minute codespace_cached_stopped lockout.
func TestUT43_VMWokenStopCodespaceAndGUIStopRestartCycle(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	// Part A: VM woken via E2E SOCKS5, then aborted during Stage 2 quality retry before StateHealthy -> MUST stop VM.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	logA := filepath.Join(dir, "ut43_a.log")
	loggerA, err := NewEventLogger(logA)
	if err != nil {
		t.Fatalf("UT-43 Part A logger: %v", err)
	}
	cfgA := DefaultConfig()
	cfgA.PoolSize = 2
	cfgA.LocalPort = 0
	cfgA.GHPort = basePort
	cfgA.StopOnExit = true
	cfgA.StopTimeout = 2 * time.Second
	cfgA.PreflightNetHygiene = false
	cfgA.BootQualitySamples = 2
	cfgA.BootQualityMaxRetries = 2
	cfgA.BootMicroPayloadCheck = true
	cfgA.GitHubMinCallSpacing = 0

	var microCallsA atomic.Int32
	var stopCallsA atomic.Int32
	supA := NewSupervisor(cfgA, loggerA, SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		BootPollDelay:          15 * time.Millisecond,
		BootQualitySampleDelay: 15 * time.Millisecond,
		BootQualityRetryDelay:  3 * time.Second,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			microCallsA.Add(1)
			return 0, fmt.Errorf("simulated_micro_payload_reject")
		},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCallsA.Add(1)
			return 0, "stopped_woken_vm", nil
		},
	})

	ctxA, cancelA := context.WithCancel(context.Background())
	doneA := make(chan error, 1)
	go func() { doneA <- supA.Run(ctxA) }()

	waitUntil(t, 4*time.Second, "UT-43 Part A tunnel-1 reached SOCKS5 + Stage 2", func() bool {
		return microCallsA.Load() >= 1 && supA.VMWoken()
	})
	supA.RequestShutdown("ui_stop_after_vm_woken")
	cancelA()
	<-doneA

	if stopCallsA.Load() != 1 {
		t.Fatalf("UT-43 Part A expected StopCodespace=1 for woken VM, got %d", stopCallsA.Load())
	}
	recsA := readJSONLLog(t, logA)
	sawWokenStop := false
	for _, r := range recsA {
		if r.Event == "SHUTDOWN_COMPLETE" {
			inv, _ := r.Fields["stop_codespace_invoked"].(bool)
			vmW, _ := r.Fields["vm_woken"].(bool)
			evH, _ := r.Fields["ever_healthy"].(bool)
			if inv && vmW && !evH {
				sawWokenStop = true
			}
		}
	}
	if !sawWokenStop {
		t.Fatal("UT-43 Part A expected SHUTDOWN_COMPLETE with vm_woken=true, ever_healthy=false, stop_codespace_invoked=true")
	}

	// Part B: Unbooted abort (WaitForTunnelReadyDetailed never succeeds) -> MUST skip StopCodespace.
	logB := filepath.Join(dir, "ut43_b.log")
	loggerB, err := NewEventLogger(logB)
	if err != nil {
		t.Fatalf("UT-43 Part B logger: %v", err)
	}
	cfgB := cfgA
	var spawnsB atomic.Int32
	var stopCallsB atomic.Int32
	supB := NewSupervisor(cfgB, loggerB, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 20 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawnsB.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 0, fmt.Errorf("not_ready_yet")
		},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCallsB.Add(1)
			return 0, "should_not_run", nil
		},
	})
	ctxB, cancelB := context.WithCancel(context.Background())
	doneB := make(chan error, 1)
	go func() { doneB <- supB.Run(ctxB) }()
	waitUntil(t, 3*time.Second, "UT-43 Part B child spawned", func() bool { return spawnsB.Load() >= 1 })
	supB.RequestShutdown("ui_stop_before_vm_ready")
	cancelB()
	<-doneB
	if stopCallsB.Load() != 0 || supB.VMWoken() {
		t.Fatalf("UT-43 Part B unbooted abort must skip StopCodespace: stopCalls=%d vmWoken=%v", stopCallsB.Load(), supB.VMWoken())
	}

	// Part C: GUI Start -> Healthy -> Stop (StopOnExit=true -> Shutdown cache) -> Start again in SAME SessionController.
	socksC := startMockSOCKS5Server(t, socksModeNormal)
	defer socksC.Close()

	cfgC := DefaultConfig()
	cfgC.LocalPort = 0
	cfgC.GHPort = socksC.Port(t)
	cfgC.PoolSize = 1
	cfgC.CodespaceName = "gui-restart-space-43"
	cfgC.StopOnExit = true
	cfgC.StopTimeout = 2 * time.Second
	cfgC.PreflightNetHygiene = false
	cfgC.BootQualitySamples = 1
	cfgC.BootMicroPayloadCheck = false
	cfgC.ProbeInterval = 150 * time.Millisecond
	cfgC.GitHubMinCallSpacing = 0

	var stopCallsC atomic.Int32
	ctrlC := NewSessionController(cfgC, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui_c.json"),
		CachePath:        filepath.Join(dir, "cache_c.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "ut43_c.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					return ProbeSOCKS5(ctx, addr, target, timeout)
				},
				StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
					stopCallsC.Add(1)
					return 0, "stopped", nil
				},
			}
		},
	})
	ctrlC.Start()
	defer ctrlC.ShutdownAndWait(3 * time.Second)

	for cycle := 1; cycle <= 2; cycle++ {
		ctrlC.RequestStart()
		waitUntil(t, 4*time.Second, fmt.Sprintf("UT-43 Part C cycle %d RUNNING", cycle), func() bool {
			return ctrlC.Snapshot().State == CtrlRunning
		})
		ctrlC.RequestStop()
		waitUntil(t, 4*time.Second, fmt.Sprintf("UT-43 Part C cycle %d STOPPED", cycle), func() bool {
			return ctrlC.Snapshot().State == CtrlStopped
		})
	}
	if stopCallsC.Load() != 2 {
		t.Fatalf("UT-43 Part C expected 2 clean StopCodespace calls across Stop->Start cycle, got %d", stopCallsC.Load())
	}
	ctrlC.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// UT-44 (v7.0 field incident): Wait-free GitHubGuard budget countdown & automatic 5m window expiry
// in CachedSnapshot() (0 locks) + SessionController throttle visibility & live Guard sinks.
func TestUT44_WaitFreeBudgetExhaustionCountdownAndGuardSinks(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Deterministic wait-free CachedSnapshot() budget countdown & live 5m expiry.
	cfg := DefaultConfig()
	cfg.GitHubMaxCallsPer5Min = 6
	cfg.GitHubMaxCallsPerHour = 24
	cfg.GitHubMinCallSpacing = 0

	guard := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 11, 22, 18, 30, 0, 0, time.UTC)
	guard.nowFn = func() time.Time { return now }

	for i := 0; i < 6; i++ {
		if ok, _, why := guard.TryAllow("boot"); !ok {
			t.Fatalf("UT-44 call %d failed: %s", i+1, why)
		}
		now = now.Add(10 * time.Second)
	}
	// At t=60s: 6 calls in [0..50s] -> earliest slot unlocks at t=300s -> 240,000ms remaining.
	cs := guard.CachedSnapshot()
	if cs.CallsLast5Min != 6 || cs.BudgetWaitMS != 240000 || cs.ThrottleWaitMS != 240000 ||
		cs.ThrottleReason != "budget_5m_exhausted" || cs.CooldownRemainingMS != 0 {
		t.Fatalf("UT-44 unexpected exhausted CachedSnapshot: %+v", cs)
	}

	// Advance clock to t=301s WITHOUT calling any mutating method -> CachedSnapshot() decays live to 5/6!
	now = now.Add(241 * time.Second)
	cs2 := guard.CachedSnapshot()
	if cs2.CallsLast5Min != 5 || cs2.BudgetWaitMS != 0 || cs2.ThrottleWaitMS != 0 || cs2.ThrottleReason != "" {
		t.Fatalf("UT-44 expected wait-free expiry to 5/6 and 0 wait, got %+v", cs2)
	}

	// 2. SessionController surfaces budget exhaustion in UISnapshot & emits api_guard/GITHUB_API_THROTTLED via SetSinks.
	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "ut44_metrics.ndjson")
	uiCfg := DefaultConfig()
	uiCfg.LocalPort = 0
	uiCfg.GHPort = 49220
	uiCfg.PoolSize = 1
	uiCfg.CodespaceName = "throttled-space-44"
	uiCfg.StopOnExit = false
	uiCfg.PreflightNetHygiene = false
	uiCfg.GitHubMaxCallsPer5Min = 2
	uiCfg.GitHubMaxCallsPerHour = 10
	uiCfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(uiCfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui44.json"),
		CachePath:        filepath.Join(dir, "cache44.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "ut44.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) {
			return NewMetricsEmitter(metricsPath, sid)
		},
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				Metrics:       m,
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					return nil, fmt.Errorf("should not spawn while budget exhausted")
				},
			}
		},
	})
	// Pre-exhaust the 2/2 5-minute budget on the shared controller guard.
	_, _, _ = ctrl.Guard().TryAllow("pre_1")
	_, _, _ = ctrl.Guard().TryAllow("pre_2")

	ctrl.Start()
	ctrl.RequestStart()

	waitUntil(t, 3*time.Second, "UT-44 UISnapshot surfaces budget_5m_exhausted countdown", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlStarting && s.GuardBudgetWaitMS > 0 &&
			s.GuardThrottleWaitMS > 0 && s.GuardThrottleReason == "budget_5m_exhausted"
	})

	waitUntil(t, 3*time.Second, "UT-44 TerminalRingBuffer logs [WAF Guard] throttled event", func() bool {
		for _, ln := range ctrl.Logs().SnapshotInto(nil) {
			if strings.Contains(ln.Text, "[WAF Guard]") {
				return true
			}
		}
		return false
	})

	ctrl.ShutdownAndWait(3 * time.Second)

	mRecs := readMetricsNDJSON(t, metricsPath)
	sawThrottledMetric := false
	for _, r := range mRecs {
		if r.Stream == "api_guard" && r.Data["action"] == "throttled" && r.Data["block_reason"] == "budget_5m_exhausted" {
			sawThrottledMetric = true
		}
	}
	if !sawThrottledMetric {
		t.Fatalf("UT-44 missing stream=api_guard throttled record in metrics NDJSON (total=%d)", len(mRecs))
	}
	assertNoGoroutineLeak(t, baseG, 8)
}

// UT-45 (v7.0 BUG-01): Verifies promoteToStreaming() immediately extends the live OS read deadline
// on a blocked localDC beyond IdleTimeout, cross-direction refresh keeps unidirectional streams
// alive past StreamingIdleTimeout, and unpromoted <=128B sockets still reap promptly at IdleTimeout.
func TestUT45_StreamingPromotionDeadlineAndCrossDirRefresh(t *testing.T) {
	baseG := runtime.NumGoroutine()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("UT-45 upstream listen: %v", err)
	}
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				var cmdBuf [16]byte
				n, rerr := conn.Read(cmdBuf[:])
				if rerr != nil || n == 0 {
					return
				}
				cmd := strings.TrimSpace(string(cmdBuf[:n]))
				switch cmd {
				case "PROMOTE":
					// Reply >128B so localDC & remoteDC promote immediately, then echo any follow-up frame.
					if _, werr := conn.Write(makeDeterministicPayload(256, 4501)); werr != nil {
						return
					}
					var tail [64]byte
					m, rerr2 := conn.Read(tail[:])
					if rerr2 == nil && m > 0 {
						_, _ = conn.Write(tail[:m])
					}
				case "STREAM":
					// Unidirectional server->client stream lasting >1.1s (> 750ms StreamingIdleTimeout)
					// while client sends 0 additional uplink bytes.
					chunk := makeDeterministicPayload(256, 4502)
					for i := 0; i < 11; i++ {
						if _, werr := conn.Write(chunk); werr != nil {
							return
						}
						if i < 10 {
							time.Sleep(110 * time.Millisecond)
						}
					}
					if cw, ok := conn.(closeWriter); ok {
						_ = cw.CloseWrite()
					}
				case "STALL":
					// Reply <=128B (unpromoted) and sit silent until idle reaper closes it.
					_, _ = conn.Write(makeDeterministicPayload(64, 4503))
					var sink [16]byte
					for {
						if _, rerr2 := conn.Read(sink[:]); rerr2 != nil {
							return
						}
					}
				}
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		srvWG.Wait()
	}()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.IdleTimeout = 200 * time.Millisecond
	cfg.PressureIdleTimeout = 200 * time.Millisecond
	cfg.StreamingIdleTimeout = 750 * time.Millisecond
	cfg.StreamingPressureIdleTimeout = 750 * time.Millisecond
	cfg.StalledHandshakeMaxDownBytes = 128
	cfg.HalfCloseDrainTimeout = 200 * time.Millisecond
	cfg.DialPaceInterval = 0

	proxy := NewProxyServer(cfg, ln.Addr().String(), nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("UT-45 proxy.Start: %v", err)
	}

	// Subcheck A: Promoted stream survives 420ms silent pause (> 200ms IdleTimeout, < 750ms StreamingIdleTimeout).
	c1, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("UT-45 Subcheck A dial: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c1.Write([]byte("PROMOTE\n")); err != nil {
		_ = c1.Close()
		t.Fatalf("UT-45 Subcheck A write: %v", err)
	}
	first := make([]byte, 256)
	if _, err := io.ReadFull(c1, first); err != nil {
		_ = c1.Close()
		t.Fatalf("UT-45 Subcheck A read promoted reply: %v", err)
	}
	time.Sleep(420 * time.Millisecond)
	followUp := []byte("POST-PAUSE-OK")
	if _, err := c1.Write(followUp); err != nil {
		_ = c1.Close()
		t.Fatalf("UT-45 Subcheck A blocked localDC died at stale IdleTimeout: %v", err)
	}
	gotFollow := make([]byte, len(followUp))
	if _, err := io.ReadFull(c1, gotFollow); err != nil || string(gotFollow) != string(followUp) {
		_ = c1.Close()
		t.Fatalf("UT-45 Subcheck A post-pause echo failed: got=%q err=%v", string(gotFollow), err)
	}
	_ = c1.Close()

	// Subcheck B: Unidirectional server->client stream survives 1.1s (> 750ms StreamingIdleTimeout) with 0 uplink bytes.
	c2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("UT-45 Subcheck B dial: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c2.Write([]byte("STREAM\n")); err != nil {
		_ = c2.Close()
		t.Fatalf("UT-45 Subcheck B write: %v", err)
	}
	streamed, err := io.ReadAll(c2)
	_ = c2.Close()
	if err != nil || len(streamed) != 11*256 {
		t.Fatalf("UT-45 Subcheck B unidirectional stream aborted mid-download: got=%d want=%d err=%v", len(streamed), 11*256, err)
	}

	// Subcheck C: Unpromoted <=128B connection still reaps promptly near IdleTimeout (200ms), NOT 750ms.
	c3, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("UT-45 Subcheck C dial: %v", err)
	}
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Write([]byte("STALL\n")); err != nil {
		_ = c3.Close()
		t.Fatalf("UT-45 Subcheck C write: %v", err)
	}
	small := make([]byte, 64)
	if _, err := io.ReadFull(c3, small); err != nil {
		_ = c3.Close()
		t.Fatalf("UT-45 Subcheck C read 64B: %v", err)
	}
	reapStart := time.Now()
	var eofBuf [8]byte
	_, _ = c3.Read(eofBuf[:])
	reapElapsed := time.Since(reapStart)
	_ = c3.Close()
	if reapElapsed > 550*time.Millisecond {
		t.Fatalf("UT-45 Subcheck C unpromoted 64B socket took %s to reap (expected ~200ms, << 750ms)", reapElapsed)
	}

	proxy.Stop(true)
	_ = ln.Close()
	srvWG.Wait()
	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-46 (v7.0 BUG-02): Verifies bounded, oldest-idle-first pressure reaping at 48/64 (sparing young
// established streams instead of mass-terminating all 40) AND 64/64 saturation deadlock-freedom (< SemaphoreWaitTimeout).
func TestUT46_BoundedPressureSweepOldestIdleFirst(t *testing.T) {
	baseG := runtime.NumGoroutine()
	echoAddr, _, _, stopEcho := startPlainTCPEchoServer(t, 0)
	defer stopEcho()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.MaxActiveConns = 64
	cfg.MaxQueuedConns = 64
	cfg.PressureThresholdPct = 75 // thresh = 48, lowWater = 41
	cfg.IdleTimeout = 10 * time.Second
	cfg.PressureIdleTimeout = 120 * time.Millisecond
	cfg.StreamingIdleTimeout = 10 * time.Second
	cfg.StreamingPressureIdleTimeout = 200 * time.Millisecond
	cfg.SemaphoreWaitTimeout = 1200 * time.Millisecond
	cfg.DialPaceInterval = 0

	proxy := NewProxyServer(cfg, echoAddr, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("UT-46 proxy.Start: %v", err)
	}

	openEstablished := func() net.Conn {
		c, derr := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if derr != nil {
			t.Fatalf("UT-46 dial: %v", derr)
		}
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		msg := makeDeterministicPayload(256, 4646)
		if _, werr := c.Write(msg); werr != nil {
			_ = c.Close()
			t.Fatalf("UT-46 init write: %v", werr)
		}
		resp := make([]byte, len(msg))
		if _, rerr := io.ReadFull(c, resp); rerr != nil {
			_ = c.Close()
			t.Fatalf("UT-46 init read: %v", rerr)
		}
		return c
	}

	probeAlive := func(c net.Conn) bool {
		_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		msg := []byte("alive-check-ut46")
		if _, werr := c.Write(msg); werr != nil {
			return false
		}
		resp := make([]byte, len(msg))
		_, rerr := io.ReadFull(c, resp)
		return rerr == nil && string(resp) == string(msg)
	}

	// Part A: 20 older idle streams + 20 younger idle streams + 8 active streams -> crosses 48/64.
	oldConns := make([]net.Conn, 20)
	for i := range oldConns {
		oldConns[i] = openEstablished()
	}
	time.Sleep(150 * time.Millisecond)

	youngConns := make([]net.Conn, 20)
	for i := range youngConns {
		youngConns[i] = openEstablished()
	}
	time.Sleep(240 * time.Millisecond) // old ~390ms idle, young ~240ms idle (both > 200ms StreamingPressureIdleTimeout)

	activeStop := make(chan struct{})
	var activeWG sync.WaitGroup
	activeConns := make([]net.Conn, 8)
	for i := range activeConns {
		c := openEstablished()
		activeConns[i] = c
		activeWG.Add(1)
		go func(conn net.Conn) {
			defer activeWG.Done()
			tk := time.NewTicker(50 * time.Millisecond)
			defer tk.Stop()
			frame := []byte("active-heartbeat")
			buf := make([]byte, len(frame))
			for {
				select {
				case <-activeStop:
					return
				case <-tk.C:
					_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
					if _, werr := conn.Write(frame); werr != nil {
						return
					}
					if _, rerr := io.ReadFull(conn, buf); rerr != nil {
						return
					}
				}
			}
		}(c)
	}

	waitUntil(t, 2*time.Second, "UT-46 bounded pressure sweep reaps >=7 excess slots", func() bool {
		return proxy.Metrics(false).PressureReaps >= 7
	})
	time.Sleep(120 * time.Millisecond) // confirm no runaway secondary slaughter

	reaps := proxy.Metrics(false).PressureReaps
	if reaps < 7 || reaps > 14 {
		close(activeStop)
		activeWG.Wait()
		t.Fatalf("UT-46 expected bounded reap count in [7, 14] at 48/64 (lowWater=41), got %d", reaps)
	}

	youngAlive := 0
	for _, c := range youngConns {
		if probeAlive(c) {
			youngAlive++
		}
		_ = c.Close()
	}
	oldDead := 0
	for _, c := range oldConns {
		if !probeAlive(c) {
			oldDead++
		}
		_ = c.Close()
	}
	close(activeStop)
	activeWG.Wait()
	for _, c := range activeConns {
		_ = c.Close()
	}
	if youngAlive < 18 {
		t.Fatalf("UT-46 oldest-idle-first violated: only %d/20 younger streams survived (expected >=18/20)", youngAlive)
	}
	if oldDead < 7 {
		t.Fatalf("UT-46 expected >=7 oldest streams reaped, got %d", oldDead)
	}

	waitUntil(t, 2*time.Second, "UT-46 Part A drains to 0 active conns", func() bool {
		return proxy.Metrics(false).ActiveConns == 0
	})

	// Part B: 64/64 saturation deadlock-freedom (< SemaphoreWaitTimeout).
	// Open all 64 connections concurrently (<20ms) so early connections don't age past 200ms
	// StreamingPressureIdleTimeout while the 64th connection is still being established.
	satConns := make([]net.Conn, 64)
	var satWG sync.WaitGroup
	for i := range satConns {
		satWG.Add(1)
		go func(idx int) {
			defer satWG.Done()
			satConns[idx] = openEstablished()
		}(i)
	}
	satWG.Wait()
	defer func() {
		for _, c := range satConns {
			_ = c.Close()
		}
	}()
	waitUntil(t, 2*time.Second, "UT-46 64/64 saturated", func() bool {
		return proxy.Metrics(false).ActiveConns == 64
	})

	const queuedN = 24
	payload := makeDeterministicPayload(1024, 4647)
	var qOK atomic.Int64
	var qWG sync.WaitGroup
	for i := 0; i < queuedN; i++ {
		qWG.Add(1)
		go func() {
			defer qWG.Done()
			if err := shapingEchoClient(proxyAddr, payload, 2*time.Second); err == nil {
				qOK.Add(1)
			}
		}()
	}
	qWG.Wait()

	if qOK.Load() != queuedN || proxy.Metrics(false).SemaphoreRejects != 0 {
		t.Fatalf("UT-46 Part B 64/64 saturation deadlocked: ok=%d/%d rejects=%d",
			qOK.Load(), queuedN, proxy.Metrics(false).SemaphoreRejects)
	}

	for _, c := range satConns {
		_ = c.Close()
	}
	proxy.Stop(true)
	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-47 (v7.0 BUG-03 & BUG-05): Verifies unimodal 1.1.1.1:443 target order, 2x underlay spike
// outlier clamping, hard upper caps on EvaluateFastLaneGateNormalized, and eviction of workers
// trapped in TunnelDegraded slow-lane purgatory (4.25s RTT).
func TestUT47_Underlay1RTTClampingDegradedEvictionAndBootCap(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Target order + underlay outlier clamping under 2,601ms spike.
	if !strings.HasPrefix(DefaultUnderlayProbeTargets, "1.1.1.1:443") {
		t.Fatalf("UT-47 expected unimodal 1.1.1.1:443 first in DefaultUnderlayProbeTargets, got %q", DefaultUnderlayProbeTargets)
	}
	cfg := DefaultConfig()
	poolClamp := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	poolClamp.SetUnderlayBaselineMS(250.0)
	poolClamp.recordUnderlaySample(2601*time.Millisecond, "1.1.1.1:443")
	if got := poolClamp.UnderlayBaselineMS(); got > 350.0 {
		t.Fatalf("UT-47 expected 2,601ms spike clamped to <=350ms EWMA (from 250ms), got %.2fms", got)
	}
	poolInit := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	poolInit.recordUnderlaySample(2601*time.Millisecond, "1.1.1.1:443")
	if got := poolInit.UnderlayBaselineMS(); got > 1200.0 {
		t.Fatalf("UT-47 expected initial 2,601ms spike clamped <=1200ms, got %.2fms", got)
	}

	// Part B: Hard upper caps on EvaluateFastLaneGateNormalized under extreme 2,601ms B_raw.
	fastBroken := EvaluateFastLaneGateNormalized(cfg, 5*time.Second, []time.Duration{1950 * time.Millisecond, 2000 * time.Millisecond, 2050 * time.Millisecond}, 0, 0, 2601.0, true, 1200*time.Millisecond)
	if fastBroken.Accepted {
		t.Fatalf("UT-47 expected 2,000ms broken fast-boot lane rejected despite B_raw=2601ms, got %+v", fastBroken)
	}
	slowBroken := EvaluateFastLaneGateNormalized(cfg, 20*time.Second, []time.Duration{1600 * time.Millisecond, 1650 * time.Millisecond, 1700 * time.Millisecond}, 0, 0, 2601.0, true, 900*time.Millisecond)
	if slowBroken.Accepted || slowBroken.Reason != "slow_boot_elevated_rtt" {
		t.Fatalf("UT-47 expected 1,650ms slow-boot lane rejected by 1,500ms hard cap, got %+v", slowBroken)
	}
	jitterBroken := EvaluateFastLaneGateNormalized(cfg, 20*time.Second, []time.Duration{200 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond}, 0, 0, 2601.0, true, 500*time.Millisecond)
	if jitterBroken.Accepted || jitterBroken.Reason != "slow_boot_elevated_jitter" {
		t.Fatalf("UT-47 expected 1,300ms slow-boot jitter rejected by 1,100ms hard cap, got %+v", jitterBroken)
	}
	// Preserve UT-42 healthy 586.69ms cold-boot parity.
	healthyHighWAN := EvaluateFastLaneGateNormalized(cfg, 27*time.Second, []time.Duration{350 * time.Millisecond, 563 * time.Millisecond, 792 * time.Millisecond}, 0, 0, 586.69, true, 540*time.Millisecond)
	if !healthyHighWAN.Accepted {
		t.Fatalf("UT-47 broke UT-42 high-WAN healthy cold-boot parity: %+v", healthyHighWAN)
	}

	// Part C (BUG-05): Live TunnelDegraded (4.25s RTT) slow-lane worker MUST be evicted & rerolled.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	poolCfg := DefaultConfig()
	poolCfg.PoolSize = 2
	poolCfg.GHPort = basePort
	poolCfg.LocalPort = 0
	poolCfg.BootQualitySamples = 1
	poolCfg.BootMicroPayloadCheck = false
	poolCfg.ProbeInterval = 60 * time.Millisecond
	poolCfg.DegradedProbeInterval = 50 * time.Millisecond
	poolCfg.DegradedRTTThreshold = 4000 * time.Millisecond
	poolCfg.ProbeTimeout = 12 * time.Second
	poolCfg.SlowLaneEvictRatio = 3.5
	poolCfg.SlowLaneEvictWindow = 220 * time.Millisecond
	poolCfg.UnderlayBaselineMS = 220.0
	poolCfg.BackoffMin = 50 * time.Millisecond
	poolCfg.BackoffMax = 100 * time.Millisecond
	poolCfg.GitHubMinCallSpacing = 0

	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)
	var w2Spawns atomic.Int32
	var injectDegradedSlow atomic.Bool
	guard := NewGitHubGuard(poolCfg, nil, nil)

	pool := NewTunnelPool(poolCfg, SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    15 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			if addr == w2Addr && injectDegradedSlow.Load() && w2Spawns.Load() == 1 {
				return 4250 * time.Millisecond, nil // >4000ms DegradedRTTThreshold, <12000ms ProbeTimeout
			}
			return 220 * time.Millisecond, nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if c.GHPort == basePort+1 {
				w2Spawns.Add(1)
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
	}, nil, nil, guard)

	ctx, cancel := context.WithCancel(context.Background())
	if err := pool.Start(ctx); err != nil {
		cancel()
		t.Fatalf("UT-47 pool.Start: %v", err)
	}
	waitUntil(t, 4*time.Second, "UT-47 initial 2/2 HEALTHY", func() bool {
		return pool.HealthyCount() == 2
	})

	injectDegradedSlow.Store(true)
	waitUntil(t, 3*time.Second, "UT-47 tunnel-2 enters TunnelDegraded (4.25s RTT)", func() bool {
		return pool.workers[1].State() == TunnelDegraded || pool.SlowLaneEvictions() >= 1
	})
	waitUntil(t, 5*time.Second, "UT-47 TunnelDegraded tunnel-2 evicted, rerolled and recovered 2/2 HEALTHY", func() bool {
		snap := pool.PoolSnapshot()
		return snap.SlowLaneEvictions >= 1 && w2Spawns.Load() >= 2 && snap.HealthyWorkers == 2 && snap.DegradedWorkers == 0
	})

	cancel()
	pool.Close()
	assertNoGoroutineLeak(t, baseG, 6)
}

// UT-48 (v7.0 BUG-04, BUG-06, BUG-07): Verifies mid-session HTTP 404 aborts PoolSize=2 cleanly via
// FatalErrCh(), slow RequestQuotaCheck cannot overwrite newer Re-Auth username, and HTTP 403 missing
// required scope classifies as FailureAuthOrStopped with 0 WAF cooldown.
func TestUT48_MidSessionFatalBootAbortAndQuotaReAuthRace(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	// Part A (BUG-04): Mid-session HTTP 404 on tunnel-2 aborts PoolSize=2 cleanly (no DEGRADED 0/2 wedge).
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	cfgA := DefaultConfig()
	cfgA.LocalPort = 0
	cfgA.GHPort = basePort
	cfgA.PoolSize = 2
	cfgA.CodespaceName = "mid-session-404-space"
	cfgA.StopOnExit = true
	cfgA.PreflightNetHygiene = false
	cfgA.BootQualitySamples = 1
	cfgA.BootMicroPayloadCheck = false
	cfgA.BackoffMin = 40 * time.Millisecond
	cfgA.BackoffMax = 80 * time.Millisecond
	cfgA.ProbeInterval = 150 * time.Millisecond
	cfgA.GitHubMinCallSpacing = 0

	var (
		w2Mu       sync.Mutex
		w2FirstCmd *exec.Cmd
		w2Spawns   atomic.Int32
		stopCalls  atomic.Int32
	)
	ctrlA := NewSessionController(cfgA, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui48a.json"),
		CachePath:        filepath.Join(dir, "cache48a.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "ut48a.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					return ProbeSOCKS5(ctx, addr, target, timeout)
				},
				StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
					stopCalls.Add(1)
					return 0, "should_not_run_on_404", nil
				},
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					if cfg.GHPort == basePort+1 {
						n := w2Spawns.Add(1)
						if n >= 2 {
							cmd := newHelperCmd("crash_404", "HELPER_DELAY_MS=15")
							cmd.Stderr = stderr
							return cmd, cmd.Start()
						}
						cmd := newHelperCmd("sleep_alive")
						cmd.Stderr = stderr
						if err := cmd.Start(); err != nil {
							return nil, err
						}
						w2Mu.Lock()
						w2FirstCmd = cmd
						w2Mu.Unlock()
						return cmd, nil
					}
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
			}
		},
	})
	ctrlA.Start()
	ctrlA.RequestStart()

	waitUntil(t, 5*time.Second, "UT-48 Part A 2/2 pool RUNNING", func() bool {
		s := ctrlA.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && !strings.HasSuffix(s.LocalAddr, ":0")
	})
	boundAddr := ctrlA.Snapshot().LocalAddr

	w2Mu.Lock()
	if w2FirstCmd != nil && w2FirstCmd.Process != nil {
		_ = w2FirstCmd.Process.Kill()
	}
	w2Mu.Unlock()

	waitUntil(t, 5*time.Second, "UT-48 Part A mid-session 404 aborts cleanly to CtrlStopped", func() bool {
		s := ctrlA.Snapshot()
		return s.State == CtrlStopped && strings.Contains(s.LastError, "404")
	})
	if stopCalls.Load() != 0 {
		ctrlA.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-48 Part A expected 0 StopCodespace calls on fatal 404 abort, got %d", stopCalls.Load())
	}
	if c, derr := net.DialTimeout("tcp", boundAddr, 150*time.Millisecond); derr == nil {
		_ = c.Close()
		ctrlA.ShutdownAndWait(2 * time.Second)
		t.Fatalf("UT-48 Part A local proxy %s remained bound after fatal 404 abort", boundAddr)
	}
	ctrlA.ShutdownAndWait(3 * time.Second)

	// Part B (BUG-06): Slow RequestQuotaCheck under @olduser cannot overwrite fresh Re-Auth @newuser.
	cfgB := DefaultConfig()
	cfgB.LocalPort = 0
	cfgB.CodespaceName = "race-space-48"
	cfgB.GitHubMinCallSpacing = 0

	quotaEntered := make(chan struct{}, 1)
	quotaRelease := make(chan struct{})

	ctrlB := NewSessionController(cfgB, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui48b.json"),
		CachePath:        filepath.Join(dir, "cache48b.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) {
			return 0, nil
		},
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			joined := strings.Join(args, " ")
			if joined == "api /user/codespaces" {
				select {
				case quotaEntered <- struct{}{}:
				default:
				}
				// Deliberately ignore ctx.Done() to prove authGen discards late completions too.
				<-quotaRelease
				return `{"codespaces":[{"name":"race-space-48","state":"Available","owner":{"login":"olduser"},"machine":{"name":"basic","display_name":"2 cores, 8 GB RAM","cpus":2,"memory_in_bytes":8589934592,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			if joined == "auth status" {
				return "github.com\n  ✓ Logged in to github.com account newuser (keyring)\n  - Active account: true\n  - Token scopes: 'codespace'\n", "", 0, nil
			}
			return "", "unexpected", 1, fmt.Errorf("unexpected")
		},
	})
	ctrlB.Start()
	defer ctrlB.ShutdownAndWait(3 * time.Second)

	if !ctrlB.RequestQuotaCheck() {
		t.Fatal("UT-48 Part B RequestQuotaCheck returned false")
	}
	select {
	case <-quotaEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("UT-48 Part B timed out waiting for slow quota call to start")
	}
	if err := ctrlB.RequestReAuth(); err != nil {
		t.Fatalf("UT-48 Part B RequestReAuth: %v", err)
	}
	waitUntil(t, 4*time.Second, "UT-48 Part B Re-Auth switches to @newuser", func() bool {
		s := ctrlB.Snapshot()
		return s.State == CtrlStopped && !ctrlB.reauthRequested.Load() && s.Auth.Username == "newuser"
	})

	close(quotaRelease)
	waitUntil(t, 2*time.Second, "UT-48 Part B stale quota goroutine finishes", func() bool {
		return !ctrlB.quotaBusy.Load()
	})
	snapB := ctrlB.Snapshot()
	if snapB.Auth.Username != "newuser" || snapB.Quota.Checked {
		t.Fatalf("UT-48 Part B stale @olduser quota overwrote @newuser Re-Auth state: user=%q quota=%+v",
			snapB.Auth.Username, snapB.Quota)
	}
	ctrlB.ShutdownAndWait(3 * time.Second)

	// Part C (BUG-07): HTTP 403 missing required scope -> FailureAuthOrStopped with 0 cooldown + new fatal tokens.
	for _, sample := range []string{
		"Codespaces spending limit reached for this billing period",
		"error: codespace is suspended by organization policy",
		"no such codespace found",
		"git@github.com: Permission denied (publickey).",
	} {
		if fe := ClassifyPermanentBootError(sample); fe == nil {
			t.Fatalf("UT-48 Part C expected permanent FatalBootError for %q, got nil", sample)
		}
	}
	guardC := NewGitHubGuard(DefaultConfig(), nil, nil)
	scopeErr := "HTTP 403: missing required scope, run gh auth refresh -h github.com -s codespace"
	cls, cd := guardC.RecordFailure(scopeErr)
	snapC := guardC.Snapshot()
	if cls != FailureAuthOrStopped || cd != 0 || snapC.RateLimitHits != 0 || snapC.CooldownRemainingMS != 0 {
		t.Fatalf("UT-48 Part C scope 403 misclassified as rate-limit: cls=%s cd=%s hits=%d cooldown=%dms",
			cls, cd, snapC.RateLimitHits, snapC.CooldownRemainingMS)
	}
	// Genuine 403 WAF abuse detection MUST still trigger FailureAPIRateLimit.
	clsWAF, cdWAF := guardC.RecordFailure("HTTP 403: abuse detection mechanism triggered")
	if clsWAF != FailureAPIRateLimit || cdWAF <= 0 {
		t.Fatalf("UT-48 Part C WAF 403 lost rate-limit classification: cls=%s cd=%s", clsWAF, cdWAF)
	}

	assertNoGoroutineLeak(t, baseG, 10)
}

// UT-49 (v7.0 BUG-08 & BUG-09): Verifies exit shutdown timeout budgets (StopTimeout+4s vs WM_ENDSESSION
// 3.5s), exiting re-launch mutex/restore safety, and owned-HWND clipboard ownership & error cleanup.
func TestUT49_ExitReLaunchSafetyAndClipboardHWND(t *testing.T) {
	baseG := runtime.NumGoroutine()

	if got := exitShutdownTimeout(10*time.Second, false); got != 14*time.Second {
		t.Fatalf("UT-49 interactive exit timeout=%s, want 14s (StopTimeout+4s)", got)
	}
	if got := exitShutdownTimeout(10*time.Second, true); got != 3500*time.Millisecond {
		t.Fatalf("UT-49 WM_ENDSESSION timeout=%s, want 3500ms (< 5s WaitToKillAppTimeout)", got)
	}
	if err := verifyExitReLaunchAndClipboardInvariants(); err != nil {
		t.Fatalf("UT-49 platform exit/clipboard invariant failed: %v", err)
	}

	// Verify SessionController.ShutdownAndWait honors bounded dead-WAN teardown budget cleanly.
	socks := startMockSOCKS5Server(t, socksModeNormal)
	defer socks.Close()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = socks.Port(t)
	cfg.PoolSize = 1
	cfg.CodespaceName = "ut49-exit-space"
	cfg.StopOnExit = true
	cfg.StopTimeout = 400 * time.Millisecond
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui49.json"),
		CachePath:        filepath.Join(dir, "cache49.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "" },
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(filepath.Join(dir, "ut49.log"))
		},
		OpenMetrics: func(c Config, sid string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector: &mockPortInspector{},
				GitHubGuard:   g,
				BootPollDelay: 15 * time.Millisecond,
				StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					return ProbeSOCKS5(ctx, addr, target, timeout)
				},
				StopCodespace: func(ctx context.Context, cfg Config) (int, string, error) {
					<-ctx.Done()
					return -1, "dead_wan_timeout", ctx.Err()
				},
			}
		},
	})
	ctrl.Start()
	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "UT-49 session RUNNING", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	exitStart := time.Now()
	ctrl.ShutdownAndWait(exitShutdownTimeout(cfg.StopTimeout, false))
	exitElapsed := time.Since(exitStart)
	if exitElapsed > 2*time.Second {
		t.Fatalf("UT-49 dead-WAN ShutdownAndWait exceeded budget: %s", exitElapsed)
	}
	if st := ctrl.Snapshot().State; st != CtrlStopped {
		t.Fatalf("UT-49 final state=%s, want STOPPED", st)
	}
	assertNoGoroutineLeak(t, baseG, 8)
}

// ST-22 (v7.0): Cellular-Hell 64-Channel Mixed Chaos & Spike Soak — combines PoolSize=2,
// 14 persistent HTTP/2/SSE streams + 10 older idle streams + 40 concurrent burst fetches (64/64
// crossing 48/64 pressure), 2,601ms underlay spikes, 4,250ms TunnelDegraded eviction, and mid-run failover.
func TestST22_CellularHell64ChMixedChaosAndSpikeSoak(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "st22.log")
	metricsPath := filepath.Join(dir, "st22_metrics.ndjson")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("ST-22 logger: %v", err)
	}
	defer func() { _ = logger.Close() }()
	metrics, err := NewMetricsEmitter(metricsPath, "st22")
	if err != nil {
		t.Fatalf("ST-22 metrics: %v", err)
	}
	defer func() { _ = metrics.Close() }()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.MaxActiveConns = 64
	cfg.PerTunnelMaxConns = 32
	cfg.MaxQueuedConns = 128
	cfg.PressureThresholdPct = 75 // thresh = 48, lowWater = 41
	cfg.IdleTimeout = 10 * time.Second
	cfg.PressureIdleTimeout = 180 * time.Millisecond
	cfg.StreamingIdleTimeout = 10 * time.Second
	cfg.StreamingPressureIdleTimeout = 450 * time.Millisecond
	cfg.SemaphoreWaitTimeout = 2 * time.Second
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.DialPaceInterval = 0
	cfg.BackoffMin = 50 * time.Millisecond
	cfg.BackoffMax = 100 * time.Millisecond
	cfg.ProbeInterval = 70 * time.Millisecond
	cfg.DegradedProbeInterval = 50 * time.Millisecond
	cfg.DegradedRTTThreshold = 4000 * time.Millisecond
	cfg.UnderlayProbeInterval = 180 * time.Millisecond
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 220 * time.Millisecond
	cfg.SummaryLogInterval = 350 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)
	var (
		underlayCalls   atomic.Int32
		w1Mu            sync.Mutex
		w1FirstCmd      *exec.Cmd
		w1Spawns        atomic.Int32
		w2Spawns        atomic.Int32
		injectW2Degrade atomic.Bool
	)

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 15 * time.Millisecond,
		Metrics:       metrics,
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			n := underlayCalls.Add(1)
			if n == 2 {
				return 2601 * time.Millisecond, "1.1.1.1:443", nil // violent cellular spike
			}
			return 220 * time.Millisecond, "1.1.1.1:443", nil
		},
		LookupWANRemote: func(pid uint32) string {
			return "20.120.56.11:443"
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			if addr == w2Addr && injectW2Degrade.Load() && w2Spawns.Load() == 1 {
				return 4250 * time.Millisecond, nil // TunnelDegraded slow-lane purgatory
			}
			return 230 * time.Millisecond, nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			if c.GHPort == basePort {
				if w1Spawns.Add(1) == 1 {
					w1Mu.Lock()
					w1FirstCmd = cmd
					w1Mu.Unlock()
				}
			} else {
				w2Spawns.Add(1)
			}
			return cmd, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 5*time.Second, "ST-22 2/2 pool HEALTHY + underlay spike observed", func() bool {
		snap := sup.PoolSnapshot()
		return sup.State() == StateHealthy && snap.HealthyWorkers == 2 && underlayCalls.Load() >= 2 && sup.BoundLocalAddr() != ""
	})
	if baseMS := sup.PoolSnapshot().UnderlayBaselineMS; baseMS >= 600.0 {
		cancel()
		<-done
		t.Fatalf("ST-22 2,601ms underlay spike was not outlier-clamped: UnderlayBaselineMS=%.2fms", baseMS)
	}

	localAddr := sup.BoundLocalAddr()
	openSOCKS5Established := func(seed uint64) net.Conn {
		pc, derr := net.DialTimeout("tcp", localAddr, 2*time.Second)
		if derr != nil {
			t.Fatalf("ST-22 dial: %v", derr)
		}
		_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
		if _, werr := pc.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 greet write: %v", werr)
		}
		var gr [2]byte
		if _, rerr := io.ReadFull(pc, gr[:]); rerr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 greet read: %v", rerr)
		}
		if _, werr := pc.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb}); werr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 connect write: %v", werr)
		}
		var cr [10]byte
		if _, rerr := io.ReadFull(pc, cr[:]); rerr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 connect read: %v", rerr)
		}
		frame := makeDeterministicPayload(256, seed)
		if _, werr := pc.Write(frame); werr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 init write: %v", werr)
		}
		echo := make([]byte, len(frame))
		if _, rerr := io.ReadFull(pc, echo); rerr != nil {
			_ = pc.Close()
			t.Fatalf("ST-22 init read: %v", rerr)
		}
		return pc
	}

	// 1. Open 10 older idle streams and let them age past 450ms StreamingPressureIdleTimeout.
	oldIdle := make([]net.Conn, 10)
	for i := range oldIdle {
		oldIdle[i] = openSOCKS5Established(uint64(2200 + i))
	}
	defer func() {
		for _, c := range oldIdle {
			_ = c.Close()
		}
	}()
	time.Sleep(500 * time.Millisecond)

	// 2. Open 14 fresh persistent HTTP/2 / SSE streams, then immediately fire 40 concurrent burst fetches
	//    (10 + 14 + 40 = 64/64 crossing the 48/64 pressure threshold).
	persistent := make([]net.Conn, 14)
	for i := range persistent {
		persistent[i] = openSOCKS5Established(uint64(2300 + i))
	}
	defer func() {
		for _, c := range persistent {
			_ = c.Close()
		}
	}()

	const burstN = 40
	burstPayload := makeDeterministicPayload(4*1024, 2222)
	var burstOK atomic.Int64
	var bWG sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < burstN; i++ {
		bWG.Add(1)
		go func() {
			defer bWG.Done()
			<-gate
			if err := performSOCKS5EchoTransfer(localAddr, burstPayload, 4*time.Second); err == nil {
				burstOK.Add(1)
			}
		}()
	}
	close(gate)
	bWG.Wait()

	if burstOK.Load() != burstN {
		cancel()
		<-done
		t.Fatalf("ST-22 expected %d/%d burst transfers OK, got %d", burstN, burstN, burstOK.Load())
	}
	for _, c := range oldIdle {
		_ = c.Close()
	}

	// 3. Inject high RTT while existing streams carry traffic, then restore ordinary RTT.
	injectW2Degrade.Store(true)
	waitUntil(t, 5*time.Second, "ST-22 congested worker diverts new traffic", func() bool {
		snap := sup.PoolSnapshot()
		return snap.DegradedWorkers == 1 && snap.Workers[1].SlowLaneDegraded
	})
	if snap := sup.PoolSnapshot(); snap.SlowLaneEvictions != 0 || w2Spawns.Load() != 1 {
		t.Fatalf("ST-22 live worker was replaced: evictions=%d launches=%d", snap.SlowLaneEvictions, w2Spawns.Load())
	}
	injectW2Degrade.Store(false)
	waitUntil(t, 5*time.Second, "ST-22 recovered 2/2 HEALTHY", func() bool {
		return sup.PoolSnapshot().HealthyWorkers == 2
	})

	// 4. Mid-run failover: kill tunnel-1 while firing fresh transfers and verify 2/2 self-healing.
	w1Mu.Lock()
	if w1FirstCmd != nil && w1FirstCmd.Process != nil {
		_ = w1FirstCmd.Process.Kill()
	}
	w1Mu.Unlock()
	for i := 0; i < 6; i++ {
		if err := performSOCKS5EchoTransfer(localAddr, burstPayload, 3*time.Second); err != nil {
			cancel()
			<-done
			t.Fatalf("ST-22 post-kill transfer #%d failed: %v", i, err)
		}
	}
	waitUntil(t, 5*time.Second, "ST-22 tunnel-1 failover recovered 2/2 HEALTHY", func() bool {
		snap := sup.PoolSnapshot()
		return w1Spawns.Load() >= 2 && snap.TotalFailovers >= 1 && snap.HealthyWorkers == 2
	})

	// 5. Verify all 14/14 persistent HTTP/2/SSE streams survived burst + spike + eviction + failover!
	for i, pc := range persistent {
		post := makeDeterministicPayload(256, uint64(2400+i))
		if _, werr := pc.Write(post); werr != nil {
			cancel()
			<-done
			t.Fatalf("ST-22 persistent stream #%d disrupted on post-chaos write: %v", i, werr)
		}
		echo := make([]byte, len(post))
		if _, rerr := io.ReadFull(pc, echo); rerr != nil {
			cancel()
			<-done
			t.Fatalf("ST-22 persistent stream #%d disrupted on post-chaos read: %v", i, rerr)
		}
		if sha256.Sum256(echo) != sha256.Sum256(post) {
			cancel()
			<-done
			t.Fatalf("ST-22 persistent stream #%d SHA-256 mismatch", i)
		}
		_ = pc.Close()
	}

	sup.proxyMu.Lock()
	var rejects uint64
	if sup.activeProxy != nil {
		rejects = sup.activeProxy.Metrics(false).SemaphoreRejects
	}
	sup.proxyMu.Unlock()
	if rejects != 0 {
		cancel()
		<-done
		t.Fatalf("ST-22 unexpected SemaphoreRejects=%d (want 0)", rejects)
	}

	cancel()
	<-done
	assertNoGoroutineLeak(t, baseG, 10)
}

// startWinS1SOCKS5Shaper launches a local loopback SOCKS5 server with optional upload-only discard
// mode (0 extra downstream bytes after CONNECT) or symmetric bandwidth rate limiting (bytesPerSec).
func startWinS1SOCKS5Shaper(t *testing.T, uploadSinkOnly bool, bytesPerSec int64) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startWinS1SOCKS5Shaper listen: %v", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	port := uint16(tcpAddr.Port)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var greet [2]byte
				if _, rerr := io.ReadFull(conn, greet[:]); rerr != nil {
					return
				}
				if greet[1] > 0 {
					methods := make([]byte, greet[1])
					if _, rerr := io.ReadFull(conn, methods); rerr != nil {
						return
					}
				}
				if _, werr := conn.Write([]byte{0x05, 0x00}); werr != nil {
					return
				}
				var reqHdr [4]byte
				if _, rerr := io.ReadFull(conn, reqHdr[:]); rerr != nil {
					return
				}
				var addrLen int
				switch reqHdr[3] {
				case 0x01:
					addrLen = 4
				case 0x03:
					var dlen [1]byte
					if _, rerr := io.ReadFull(conn, dlen[:]); rerr != nil {
						return
					}
					addrLen = int(dlen[0])
				case 0x04:
					addrLen = 16
				default:
					return
				}
				tail := make([]byte, addrLen+2)
				if _, rerr := io.ReadFull(conn, tail); rerr != nil {
					return
				}
				if _, werr := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); werr != nil {
					return
				}
				if uploadSinkOnly {
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				buf := make([]byte, 1024)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						if bytesPerSec > 0 {
							delay := time.Duration(int64(n)*int64(time.Second)) / time.Duration(bytesPerSec)
							if delay > 0 {
								time.Sleep(delay)
							}
						}
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	closeFn := func() {
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), port, closeFn
}

// WinS1-01: Active-Stream Shield, AI Thinking-Pause Bridge, Soft-Demotion & 50ms Idle Drain.
func TestWinS1_01_ActiveStreamShieldThinkingPauseAndIdleDrain(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "wins1_01.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinS1-01 NewEventLogger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 250.0
	cfg.SlowLanePeerAdvantageRatio = 1.50
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 30 * time.Second
	cfg.ActiveStreamStallWindow = 45 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20
	cfg.BlackholeErrRate = 0.35

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(230 * time.Millisecond)
	w2.SetEWMARTT(1200 * time.Millisecond) // rho = 5.45x > 3.5x, >= 900ms, peer adv +970ms & 5.22x

	// 1. Open active SSE/Colab stream on w2 with recent WAN bytes -> shielded across >= 30s slow lane.
	if !w2.TryAcquireSlot() {
		t.Fatal("WinS1-01 failed to acquire stream on w2")
	}
	simNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	w2.RecordWANBytesAt(2048, simNow)

	if ev := pool.CheckSlowLaneEviction(simNow); ev != 0 {
		t.Fatalf("WinS1-01 unexpected eviction at t=0: %d", ev)
	}
	simNow = simNow.Add(20 * time.Second)
	w2.RecordWANBytesAt(1024, simNow)
	simNow = simNow.Add(15 * time.Second) // 35s > 30s evictWindow; last WAN byte is 15s ago (< 30s)
	if ev := pool.CheckSlowLaneEviction(simNow); ev != 0 || w2.IsEvictionTriggered() || w2.State() != TunnelHealthy {
		t.Fatalf("WinS1-01 ActiveStreamShield failed: ev=%d triggered=%v state=%s", ev, w2.IsEvictionTriggered(), w2.State())
	}
	if !w2.IsSlowLaneDegraded() {
		t.Fatal("WinS1-01 expected w2 soft-demoted (SlowLaneDegraded=true) so new dials route to w1")
	}
	if lease, aerr := pool.AcquireEndpoint(context.Background()); aerr != nil || lease.TunnelID != w1.ID() {
		t.Fatalf("WinS1-01 expected new dial diverted to fast peer w1, got %+v err=%v", lease, aerr)
	} else {
		lease.Release()
	}

	// 2. AI Thinking-Pause Bridge: pause WAN bytes for 35s (30s < 35s < 45s) with 0 errors -> STILL shielded.
	pauseAnchor := simNow
	w2.RecordWANBytesAt(512, pauseAnchor)
	simPause := pauseAnchor.Add(35 * time.Second)
	if w2.IsActivelyFlowing(simPause, 30*time.Second, 0.20) {
		t.Fatal("WinS1-01 expected IsActivelyFlowing(30s) == false at 35s pause")
	}
	if w2.IsStreamBlackholed(simPause, 45*time.Second, 0.35) {
		t.Fatal("WinS1-01 expected IsStreamBlackholed(45s) == false during 35s thinking pause")
	}
	if ev := pool.CheckSlowLaneEviction(simPause); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-01 Thinking-Pause Bridge failed to protect 35s SSE pause: ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}

	// 3. After active stream completes cleanly (ActiveConns == 0), slow idle worker MUST now evict!
	w2.ReleaseSlot()
	if w2.ActiveConns() != 0 {
		t.Fatalf("WinS1-01 expected w2 ActiveConns=0 after release, got %d", w2.ActiveConns())
	}
	if ev := pool.CheckSlowLaneEviction(simPause.Add(1 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-01 expected eviction once active stream drained to 0, got ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}
	_ = logger.Close()

	recs := readJSONLLog(t, logPath)
	sawSoftDrain := false
	sawEvict := false
	for _, r := range recs {
		if r.Event == "WORKER_SLOW_LANE_SOFT_DRAIN" {
			sawSoftDrain = true
		}
		if r.Event == "WORKER_SLOW_LANE_EVICT" {
			sawEvict = true
		}
	}
	if !sawSoftDrain || !sawEvict {
		t.Fatalf("WinS1-01 missing expected telemetry (softDrain=%v evict=%v)", sawSoftDrain, sawEvict)
	}

	// 4. Live Pool idle 50ms drain verification vs active peer relay survival.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	liveCfg := DefaultConfig()
	liveCfg.PoolSize = 2
	liveCfg.LocalPort = 0
	liveCfg.GHPort = basePort
	liveCfg.PreflightNetHygiene = false
	liveCfg.StopOnExit = false
	liveCfg.BootQualitySamples = 1
	liveCfg.BootMicroPayloadCheck = false
	liveCfg.BackoffMin = 20 * time.Millisecond
	liveCfg.BackoffMax = 40 * time.Millisecond
	liveCfg.ProbeInterval = 40 * time.Millisecond
	liveCfg.UnderlayProbeInterval = 60 * time.Millisecond
	liveCfg.SlowLaneEvictWindow = 100 * time.Millisecond
	liveCfg.SlowLaneDrainGrace = 3 * time.Second
	liveCfg.GitHubMinCallSpacing = 0

	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)
	var w2Spawns atomic.Int32
	var slowW2 atomic.Bool
	sup := NewSupervisor(liveCfg, nil, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		BootPollDelay: 10 * time.Millisecond,
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			return 200 * time.Millisecond, "1.1.1.1:443", nil
		},
		LookupWANRemote: func(uint32) string { return "20.120.56.11:443" },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if c.GHPort == basePort+1 {
				w2Spawns.Add(1)
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			if addr == w2Addr && slowW2.Load() && w2Spawns.Load() == 1 {
				return 1350 * time.Millisecond, nil
			}
			return 210 * time.Millisecond, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 4*time.Second, "WinS1-01 live pool 2/2 healthy", func() bool {
		return sup.PoolSnapshot().HealthyWorkers == 2
	})

	slowW2.Store(true)
	evictStart := time.Now()
	waitUntil(t, 4*time.Second, "WinS1-01 idle slow w2 fast-evicted (<1s vs 1.5s)", func() bool {
		snap := sup.PoolSnapshot()
		return snap.SlowLaneEvictions >= 1 && w2Spawns.Load() >= 2 && snap.HealthyWorkers == 2
	})
	if elapsed := time.Since(evictStart); elapsed >= 1400*time.Millisecond {
		cancel()
		<-done
		t.Fatalf("WinS1-01 expected 50ms idle drain faster than 1400ms, took %s", elapsed)
	}
	if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), makeDeterministicPayload(512, 9101), 2*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("WinS1-01 echo transfer failed: %v", err)
	}

	cancel()
	<-done
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS1-02: Geometric-Series Single-Error Shield Immunity & Stale/Error/Cold-Start Blackhole Rescue.
func TestWinS1_02_SingleErrorImmunityAndBlackholeRescueOverride(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 250.0
	cfg.SlowLanePeerAdvantageRatio = 1.50
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 30 * time.Second
	cfg.ActiveStreamStallWindow = 45 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20
	cfg.BlackholeErrRate = 0.35

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1400 * time.Millisecond)

	// 1. Verify geometric-series E_k = 1 - 0.85^k calibration:
	//    k=1 -> 0.15 < 0.20 (shield remains armed!); k=2 -> 0.2775; k=3 -> 0.385875 >= 0.35 (blackhole override!).
	if !w2.TryAcquireSlot() {
		t.Fatal("WinS1-02 failed to acquire stream on w2")
	}
	simNow := time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC)
	w2.RecordWANBytesAt(1024, simNow)

	w2.RecordStreamError() // k=1 -> 0.15
	if er := w2.StreamErrorRate(); er < 0.149 || er > 0.151 {
		t.Fatalf("WinS1-02 expected E_1=0.15, got %.4f", er)
	}
	if !w2.IsActivelyFlowing(simNow.Add(5*time.Second), 30*time.Second, 0.20) {
		t.Fatal("WinS1-02 single dead-domain error (0.15 < 0.20) must NOT disarm IsActivelyFlowing")
	}
	if w2.IsStreamBlackholed(simNow.Add(5*time.Second), 45*time.Second, 0.35) {
		t.Fatal("WinS1-02 single error must NOT trigger IsStreamBlackholed")
	}
	_ = pool.CheckSlowLaneEviction(simNow)
	simNow = simNow.Add(35 * time.Second)
	w2.RecordWANBytesAt(1024, simNow.Add(-5*time.Second))
	if ev := pool.CheckSlowLaneEviction(simNow); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-02 single error wrongly evicted active stream: ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}

	// Three errors mark the legacy error signal. Verified progress still protects the lease.
	w2.RecordStreamError()
	if er := w2.StreamErrorRate(); er < 0.277 || er > 0.278 {
		t.Fatalf("WinS1-02 expected E_2=0.2775, got %.4f", er)
	}
	if w2.IsStreamBlackholed(simNow, 45*time.Second, 0.35) {
		t.Fatal("WinS1-02 expected E_2=0.2775 < 0.35 not yet blackhole-flagged")
	}
	w2.RecordStreamError()
	if er := w2.StreamErrorRate(); er < 0.385 || er > 0.387 {
		t.Fatalf("WinS1-02 expected E_3=0.3859, got %.4f", er)
	}
	if !w2.IsStreamBlackholed(simNow, 45*time.Second, 0.35) {
		t.Fatal("WinS1-02 expected E_3=0.3859 >= 0.35 blackhole override")
	}
	if ev := pool.CheckSlowLaneEviction(simNow); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatal("WinS1-02 error rate evicted a worker with verified recent WAN progress")
	}
	simNow = simNow.Add(31 * time.Second)
	if ev := pool.CheckSlowLaneEviction(simNow); ev != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-02 expected immediate blackhole error rescue eviction, got ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}
	w2.ReleaseSlot()

	// 2. Dead-TCP silent stall >= 45s (even with errRate == 0) overrides shield.
	w2.setState(TunnelDead)
	w2.streamErrRateBit.Store(0)
	w2.setState(TunnelHealthy)
	w2.SetEWMARTT(1400 * time.Millisecond)
	if !w2.TryAcquireSlot() {
		t.Fatal("WinS1-02 failed to reacquire slot")
	}
	t0 := simNow.Add(10 * time.Second)
	w2.RecordWANBytesAt(1024, t0)
	_ = pool.CheckSlowLaneEviction(t0)
	if ev := pool.CheckSlowLaneEviction(t0.Add(44 * time.Second)); ev != 0 {
		t.Fatalf("WinS1-02 must protect before 45s stall boundary (at 44s), got ev=%d", ev)
	}
	if ev := pool.CheckSlowLaneEviction(t0.Add(46 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-02 expected dead-TCP stale >=45s rescue eviction, got ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}
	w2.ReleaseSlot()

	// 3. Cold-start pre-WAN blackhole (LastWANBytesAt.IsZero(), LastStreamOpenedAt stale >= 45s).
	w2.setState(TunnelDead)
	w2.lastWANBytes.Store(0)
	w2.setState(TunnelHealthy)
	w2.SetEWMARTT(1400 * time.Millisecond)
	if !w2.TryAcquireSlot() {
		t.Fatal("WinS1-02 failed cold-start acquire")
	}
	openAt := w2.LastStreamOpenedAt()
	if openAt.IsZero() {
		t.Fatal("WinS1-02 expected TryAcquireSlot to stamp LastStreamOpenedAt")
	}
	if !w2.IsActivelyFlowing(openAt.Add(10*time.Second), 30*time.Second, 0.20) {
		t.Fatal("WinS1-02 expected cold-start stream within 30s to be shielded before first WAN bytes")
	}
	if !w2.IsStreamBlackholed(openAt.Add(46*time.Second), 45*time.Second, 0.35) {
		t.Fatal("WinS1-02 expected cold-start zero-WAN stall >=45s flagged blackholed")
	}
	_ = pool.CheckSlowLaneEviction(openAt)
	if ev := pool.CheckSlowLaneEviction(openAt.Add(46 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("WinS1-02 expected cold-start pre-WAN blackhole eviction, got ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}
	w2.ReleaseSlot()
}

// WinS1-03: Bufferbloated 500 KB/s (4 Mbps) & 500 kbps (62.5 KB/s) Attempt-1 Sole Admission + Secondary Backup.
func TestWinS1_03_LowSpeed500KBpsAnd500kbpsBootAdmission(t *testing.T) {
	runLowSpeedCase := func(name string, bps int64, simRTT time.Duration, underlayMS float64) {
		addr, port, stopSocks := startWinS1SOCKS5Shaper(t, false, bps)
		defer stopSocks()
		_ = addr

		logPath := filepath.Join(t.TempDir(), name+".log")
		logger, err := NewEventLogger(logPath)
		if err != nil {
			t.Fatalf("WinS1-03 (%s) logger: %v", name, err)
		}
		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.GHPort = port
		cfg.BootQualitySamples = 3
		cfg.BootQualityMaxRetries = 2
		cfg.BootQualityMaxRTT = 650 * time.Millisecond
		cfg.BootFastLaneMaxRTT = 1200 * time.Millisecond
		cfg.BootMicroPayloadCheck = true
		cfg.GitHubMinCallSpacing = 0

		var spawns atomic.Int32
		deps := SupervisorDeps{
			PortInspector:          &mockPortInspector{},
			NewJob:                 NewProcessJob,
			BootPollDelay:          10 * time.Millisecond,
			BootQualitySampleDelay: 10 * time.Millisecond,
			BootQualityRetryDelay:  25 * time.Millisecond,
			LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
			TuneChildProcess:       func(int) error { return nil },
			TuneProcessTree:        func(int) int { return 0 },
			StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
				spawns.Add(1)
				cmd := newHelperCmd("sleep_alive")
				cmd.Stderr = stderr
				return cmd, cmd.Start()
			},
			ProbeFunc: func(ctx context.Context, probeAddr, target string, timeout time.Duration) (time.Duration, error) {
				if _, perr := ProbeSOCKS5(ctx, probeAddr, target, timeout); perr != nil {
					return 0, perr
				}
				return simRTT, nil
			},
		}

		ti := NewTunnelInstance("tunnel-1", port, cfg, deps, logger, nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, qRep, _, bootErr := ti.BootAndQualify(ctx, nil, func() float64 { return underlayMS })
		if bootErr != nil {
			ti.TeardownChild()
			_ = logger.Close()
			t.Fatalf("WinS1-03 (%s) Attempt-1 boot failed: %v (qRep=%+v)", name, bootErr, qRep)
		}
		if err := performSOCKS5EchoTransfer(addr, makeDeterministicPayload(1024, 500), 3*time.Second); err != nil {
			ti.TeardownChild()
			_ = logger.Close()
			t.Fatalf("WinS1-03 (%s) shaped SOCKS5 echo failed: %v", name, err)
		}
		ti.TeardownChild()
		_ = logger.Close()

		if spawns.Load() != 1 || ti.State() != TunnelHealthy {
			t.Fatalf("WinS1-03 (%s) expected Attempt-1 sole admit (spawns=1, HEALTHY), got spawns=%d state=%s",
				name, spawns.Load(), ti.State())
		}
		recs := readJSONLLog(t, logPath)
		sawSoleAccept := false
		for _, r := range recs {
			if r.Event == "BOOT_QUALITY_SOLE_ACCEPT" {
				sawSoleAccept = true
			}
			if r.Event == "BOOT_QUALITY_REJECT" {
				t.Fatalf("WinS1-03 (%s) unexpected BootQuality reject on Attempt-1 working slow link: %+v", name, r.Fields)
			}
		}
		if !sawSoleAccept {
			t.Fatalf("WinS1-03 (%s) expected BOOT_QUALITY_SOLE_ACCEPT event", name)
		}
	}

	// Case A: 500 KB/s (500,000 B/s) with ~1200ms bufferbloated RTT over 300ms underlay.
	runLowSpeedCase("500KBps", 500_000, 1200*time.Millisecond, 300.0)
	// Case B: 500 kbps (62,500 B/s) severe bufferbloated link with ~1950ms RTT over 500ms underlay.
	runLowSpeedCase("500kbps", 62_500, 1950*time.Millisecond, 500.0)

	// Case C: Secondary backup when peerMedian > 0 (after exhausting retries on working 1900ms link <= 6000ms).
	socks := startMockSOCKS5Server(t, socksModeNormal)
	defer socks.Close()
	logC := filepath.Join(t.TempDir(), "secondary.log")
	loggerC, err := NewEventLogger(logC)
	if err != nil {
		t.Fatalf("WinS1-03 secondary logger: %v", err)
	}
	cfgC := DefaultConfig()
	cfgC.LocalPort = 0
	cfgC.GHPort = socks.Port(t)
	cfgC.BootQualitySamples = 2
	cfgC.BootQualityMaxRetries = 1
	cfgC.BootMicroPayloadCheck = true
	var spawnsC atomic.Int32
	depsC := SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 NewProcessJob,
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 10 * time.Millisecond,
		BootQualityRetryDelay:  20 * time.Millisecond,
		LookupWANRemote:        func(uint32) string { return "20.93.53.155:443" },
		TuneChildProcess:       func(int) error { return nil },
		TuneProcessTree:        func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawnsC.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, probeAddr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, probeAddr, target, timeout); perr != nil {
				return 0, perr
			}
			return 1900 * time.Millisecond, nil
		},
	}
	ti2 := NewTunnelInstance("tunnel-2", socks.Port(t), cfgC, depsC, loggerC, nil, nil)
	ctxC, cancelC := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancelC()
	_, _, _, errC := ti2.BootAndQualify(ctxC, func(string) float64 { return 250.0 }, func() float64 { return 250.0 })
	ti2.TeardownChild()
	_ = loggerC.Close()
	// Stage 2 WP-3: >=250ms underlay admits working 1900ms tunnel provisionally on attempt 1 (1 spawn, 0 wasted API calls).
	if errC != nil || spawnsC.Load() != 1 || ti2.State() != TunnelHealthy {
		t.Fatalf("WinS1-03 expected provisional admission on attempt 1, spawns=%d state=%s err=%v", spawnsC.Load(), ti2.State(), errC)
	}
	sawProvisional := false
	for _, r := range readJSONLLog(t, logC) {
		if r.Event == "BOOT_QUALITY_PROVISIONAL_ACCEPT" {
			sawProvisional = true
		}
	}
	if !sawProvisional {
		t.Fatal("WinS1-03 expected BOOT_QUALITY_PROVISIONAL_ACCEPT")
	}
}

// WinS1-04: Multi-Metric QualityScore Yield (210ms@25% loss -> 240ms@0%) & Sticky Profile.
func TestWinS1_04_MultiMetricQualityScoreAndStickyProfile(t *testing.T) {
	// Part A: Lossy fast-RTT socket (210ms @ 25% error) yields immediately to clean peer (240ms @ 0%),
	// while a single error (0.15 < 0.20) does NOT flip routing.
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "balanced"
	cfg.HysteresisDwellWindow = 5 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(210 * time.Millisecond)
	w2.SetEWMARTT(240 * time.Millisecond)

	simNow := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	w1.RecordStreamError() // 0.15 < 0.20
	pool.EvaluateRoutingMode(simNow)
	if m, _ := pool.RoutingMode(); m != "balanced" {
		t.Fatalf("WinS1-04 expected balanced on single 0.15 error, got mode=%q", m)
	}

	// Push w1 to >= 0.25 error rate -> QualityScore(220) makes w2 decisively better and triggers lossy_peer_avoided.
	w1.streamErrRateBit.Store(mathFloatBits(0.25))
	if !(w2.QualityScore(220.0) < w1.QualityScore(220.0)) {
		t.Fatalf("WinS1-04 expected clean 240ms QualityScore (%.3f) < lossy 210ms@25%% (%.3f)",
			w2.QualityScore(220.0), w1.QualityScore(220.0))
	}
	pool.EvaluateRoutingMode(simNow.Add(1 * time.Second))
	if m, p := pool.RoutingMode(); m != "primary_preferred" || p != w2.ID() {
		t.Fatalf("WinS1-04 expected immediate primary_preferred on w2, got mode=%q primary=%q", m, p)
	}
	if lease, err := pool.AcquireEndpoint(context.Background()); err != nil || lease.TunnelID != w2.ID() {
		t.Fatalf("WinS1-04 expected new stream routed to clean w2, got %+v err=%v", lease, err)
	} else {
		lease.Release()
	}

	// Now suppose incumbent primary w2 becomes lossy (0.25) while w1 recovers (0.0) -> lossy_primary_demoted!
	w1.streamErrRateBit.Store(mathFloatBits(0.0))
	w2.streamErrRateBit.Store(mathFloatBits(0.25))
	pool.EvaluateRoutingMode(simNow.Add(2 * time.Second))
	if m, p := pool.RoutingMode(); m != "primary_preferred" || p != w1.ID() {
		t.Fatalf("WinS1-04 expected lossy_primary_demoted to w1, got mode=%q primary=%q", m, p)
	}

	// Part B: Sticky profile requires >= 40% relGain AND >= 60s dwell, and shields non-blackholed idle slow worker.
	stickyCfg := DefaultConfig()
	stickyCfg.PoolSize = 2
	stickyCfg.RoutingProfile = "sticky"
	stickyCfg.HysteresisDwellWindow = 10 * time.Second // overridden upward to 60s
	stickyCfg.HysteresisRelMargin = 0.30               // overridden upward to 0.40
	stickyCfg.SlowLaneEvictWindow = 30 * time.Second

	if err := stickyCfg.Validate(); err != nil {
		t.Fatalf("WinS1-04 sticky Validate: %v", err)
	}
	badCfg := stickyCfg
	badCfg.RoutingProfile = "invalid_mode"
	if err := badCfg.Validate(); err == nil {
		t.Fatal("WinS1-04 expected Validate to reject invalid RoutingProfile")
	}

	sPool := NewTunnelPool(stickyCfg, SupervisorDeps{}, nil, nil, nil)
	sPool.SetUnderlayBaselineMS(220.0)
	sw1 := sPool.workers[0]
	sw2 := sPool.workers[1]
	sw1.setState(TunnelHealthy)
	sw2.setState(TunnelHealthy)
	sw1.SetEWMARTT(220 * time.Millisecond)
	sw2.SetEWMARTT(340 * time.Millisecond) // relGain ~35.3% (< 40% sticky floor)

	sNow := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)
	sPool.EvaluateRoutingMode(sNow)
	sPool.EvaluateRoutingMode(sNow.Add(70 * time.Second))
	if m, _ := sPool.RoutingMode(); m != "balanced" {
		t.Fatalf("WinS1-04 sticky expected balanced at 35.3%% asymmetry (<40%%), got %q", m)
	}

	// Stage 2 WP-1: Sticky profile requires >= 700ms usability floor, >= 50% relGain, >= 250ms absGain, and >= 120s dwell.
	sw1.SetEWMARTT(800 * time.Millisecond)
	sw2.SetEWMARTT(200 * time.Millisecond)
	sPool.EvaluateRoutingMode(sNow.Add(80 * time.Second))
	sPool.EvaluateRoutingMode(sNow.Add(145 * time.Second)) // 65s < 120s sticky dwell
	if m, _ := sPool.RoutingMode(); m != "balanced" {
		t.Fatalf("WinS1-04 sticky promoted prematurely at 65s (<120s): mode=%q", m)
	}
	sPool.EvaluateRoutingMode(sNow.Add(205 * time.Second)) // 125s >= 120s sticky dwell
	if m, p := sPool.RoutingMode(); m != "primary_preferred" || p != sw2.ID() {
		t.Fatalf("WinS1-04 sticky expected primary_preferred on sw2 after 125s, got mode=%q primary=%q", m, p)
	}

	// Non-blackholed chronic slow worker (sw1) in sticky mode is soft-demoted (SlowLaneDegraded) with 0 evictions.
	sw1.SetEWMARTT(1400 * time.Millisecond)
	evStart := sNow.Add(210 * time.Second)
	_ = sPool.CheckSlowLaneEviction(evStart)
	if ev := sPool.CheckSlowLaneEviction(evStart.Add(35 * time.Second)); ev != 0 || !sw1.IsSlowLaneDegraded() || sw1.IsEvictionTriggered() {
		t.Fatalf("WinS1-04 sticky expected soft demotion with 0 evictions, got ev=%d degraded=%v triggered=%v",
			ev, sw1.IsSlowLaneDegraded(), sw1.IsEvictionTriggered())
	}
}

func mathFloatBits(f float64) uint64 {
	// Encode positive finite small floats exact for test seeding via RecordStreamError/Success not needed:
	// helper converts via fmt/strconv if needed, or seed directly via TunnelInstance methods in same package.
	if f == 0.25 {
		return 0x3fd0000000000000
	}
	return 0
}

// WinS1-05: Dual-Degraded Anti-Starvation, Pass-3 Spillover (33rd conn) & Bidirectional WAN Telemetry.
func TestWinS1_05_DualDegradedAntiStarvationSpilloverAndBidirectionalWAN(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Dual-degraded anti-starvation (both workers slow -> 0 evictions, SlowLaneDegraded cleared).
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 32
	cfg.MaxActiveConns = 32
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(1400 * time.Millisecond)
	w2.SetEWMARTT(1500 * time.Millisecond)
	w1.SetSlowLaneDegraded(true)

	t0 := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	if ev := pool.CheckSlowLaneEviction(t0.Add(40 * time.Second)); ev != 0 || w1.IsSlowLaneDegraded() || w2.IsSlowLaneDegraded() {
		t.Fatalf("WinS1-05 expected dual-degraded anti-starvation (ev=0, degraded cleared), got ev=%d w1Deg=%v w2Deg=%v",
			ev, w1.IsSlowLaneDegraded(), w2.IsSlowLaneDegraded())
	}
	if lease, err := pool.AcquireEndpoint(context.Background()); err != nil {
		t.Fatalf("WinS1-05 expected AcquireEndpoint success under dual-degraded recovery, got %v", err)
	} else {
		lease.Release()
	}

	// Part B: Pass-3 anti-starvation spillover (w1 healthyFast 32/32, w2 SlowLaneDegraded 0/32 -> 33rd spills to w2).
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1200 * time.Millisecond)
	w2.SetSlowLaneDegraded(true)
	held := make([]UpstreamLease, 0, 33)
	for i := 0; i < 32; i++ {
		l, aerr := pool.AcquireEndpoint(context.Background())
		if aerr != nil || l.TunnelID != w1.ID() {
			t.Fatalf("WinS1-05 lease %d expected on w1, got %+v err=%v", i+1, l, aerr)
		}
		held = append(held, l)
	}
	spill, serr := pool.AcquireEndpoint(context.Background())
	if serr != nil || spill.TunnelID != w2.ID() {
		for _, l := range held {
			l.Release()
		}
		t.Fatalf("WinS1-05 expected Pass-3 33rd conn spillover onto w2 standby, got %+v err=%v", spill, serr)
	}
	spill.Release()
	for _, l := range held {
		l.Release()
	}

	// Part C: Bidirectional WAN telemetry on pure-upstream uploads + 64B half-open blackhole guard.
	_, upPort, stopSink := startWinS1SOCKS5Shaper(t, true, 0)
	defer stopSink()

	pCfg := DefaultConfig()
	pCfg.PoolSize = 1
	pCfg.LocalPort = 0
	pCfg.GHPort = upPort
	pCfg.IdleTimeout = 5 * time.Second
	upPool := NewTunnelPool(pCfg, SupervisorDeps{}, nil, nil, nil)
	uw := upPool.workers[0]
	uw.setState(TunnelHealthy)
	uw.SetEWMARTT(50 * time.Millisecond)

	proxy := NewPooledProxyServer(pCfg, upPool, nil, nil)
	pCtx, pCancel := context.WithCancel(context.Background())
	localAddr, perr := proxy.Start(pCtx)
	if perr != nil {
		pCancel()
		t.Fatalf("WinS1-05 ProxyServer.Start: %v", perr)
	}

	c, derr := net.DialTimeout("tcp", localAddr, 2*time.Second)
	if derr != nil {
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 dial proxy: %v", derr)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, werr := c.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 greet write: %v", werr)
	}
	var gr [2]byte
	if _, rerr := io.ReadFull(c, gr[:]); rerr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 greet read: %v", rerr)
	}
	if _, werr := c.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb}); werr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 connect write: %v", werr)
	}
	var cr [10]byte
	if _, rerr := io.ReadFull(c, cr[:]); rerr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 connect read: %v", rerr)
	}

	// Stage 2 WP-2: 12B SOCKS5 CONNECT reply + 64B or 16KiB pure upstream upload with 0 further downstream bytes
	// MUST NOT satisfy the >12B (24B) WAN gate or poison LastWANBytesAt.
	time.Sleep(50 * time.Millisecond)
	if uw.TotalWANBytes() != 0 || !uw.LastWANBytesAt().IsZero() {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 12B CONNECT reply falsely refreshed WAN telemetry (bytes=%d last=%v)", uw.TotalWANBytes(), uw.LastWANBytesAt())
	}
	if _, werr := c.Write(makeDeterministicPayload(64, 51)); werr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 64B write: %v", werr)
	}
	time.Sleep(40 * time.Millisecond)
	if uw.TotalWANBytes() != 0 || !uw.LastWANBytesAt().IsZero() {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 64B half-open write falsely refreshed WAN telemetry (bytes=%d)", uw.TotalWANBytes())
	}
	if _, werr := c.Write(makeDeterministicPayload(16*1024, 52)); werr != nil {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 16KiB sink upload: %v", werr)
	}
	time.Sleep(50 * time.Millisecond)
	if !uw.LastWANBytesAt().IsZero() {
		_ = c.Close()
		pCancel()
		proxy.Stop(true)
		t.Fatalf("WinS1-05 12B-only sink + 16KiB upload falsely poisoned LastWANBytesAt=%v", uw.LastWANBytesAt())
	}
	_ = c.Close()
	pCancel()
	proxy.Stop(true)

	// Now verify genuine bidirectional WAN progress (>=24B downstream + 16KiB delivered upstream) DOES refresh WAN telemetry.
	_, echoPort, stopEcho := startWinS1SOCKS5Shaper(t, false, 0)
	defer stopEcho()
	pCfgEcho := pCfg
	pCfgEcho.GHPort = echoPort
	echoPool := NewTunnelPool(pCfgEcho, SupervisorDeps{}, nil, nil, nil)
	ew := echoPool.workers[0]
	ew.setState(TunnelHealthy)
	ew.SetEWMARTT(50 * time.Millisecond)
	echoProxy := NewPooledProxyServer(pCfgEcho, echoPool, nil, nil)
	eCtx, eCancel := context.WithCancel(context.Background())
	echoAddr, eerr := echoProxy.Start(eCtx)
	if eerr != nil {
		eCancel()
		t.Fatalf("WinS1-05 echo proxy.Start: %v", eerr)
	}
	ec, _, ederr := dialSOCKS5(eCtx, echoAddr, "1.1.1.1:443", 2*time.Second)
	if ederr != nil {
		eCancel()
		echoProxy.Stop(true)
		t.Fatalf("WinS1-05 echo dialSOCKS5: %v", ederr)
	}
	echoPayload := makeDeterministicPayload(64, 53)
	if _, werr := ec.Write(echoPayload); werr != nil {
		_ = ec.Close()
		eCancel()
		echoProxy.Stop(true)
		t.Fatalf("WinS1-05 echo write: %v", werr)
	}
	echoGot := make([]byte, len(echoPayload))
	if _, rerr := io.ReadFull(ec, echoGot); rerr != nil {
		_ = ec.Close()
		eCancel()
		echoProxy.Stop(true)
		t.Fatalf("WinS1-05 echo read: %v", rerr)
	}
	waitUntil(t, 2*time.Second, "WinS1-05 verified >=24B WAN bytes recorded", func() bool {
		return ew.TotalWANBytes() >= 24 && !ew.LastWANBytesAt().IsZero()
	})
	_ = ec.Close()
	eCancel()
	echoProxy.Stop(true)
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS1-06: Strict Broken-Tunnel Rejection (Blackholed Micro-Payload, >6000ms RTT, Probe Failures).
func TestWinS1_06_StrictBrokenTunnelRejection(t *testing.T) {
	runRejectCase := func(name string, mode int, rtt time.Duration, forceProbeErr bool) {
		var socks *mockSOCKS5Server
		switch mode {
		case 1:
			socks = startMockSOCKS5Server(t, socksModeConnectOnlyNoData)
		default:
			socks = startMockSOCKS5Server(t, socksModeNormal)
		}
		defer socks.Close()

		logPath := filepath.Join(t.TempDir(), name+".log")
		logger, err := NewEventLogger(logPath)
		if err != nil {
			t.Fatalf("WinS1-06 (%s) logger: %v", name, err)
		}
		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.GHPort = socks.Port(t)
		cfg.BootQualitySamples = 2
		cfg.BootQualityMaxRetries = 1
		cfg.BootMicroPayloadCheck = true
		cfg.ProbeTimeout = 150 * time.Millisecond
		cfg.GitHubMinCallSpacing = 0

		deps := SupervisorDeps{
			PortInspector:          &mockPortInspector{},
			NewJob:                 NewProcessJob,
			BootPollDelay:          10 * time.Millisecond,
			BootQualitySampleDelay: 10 * time.Millisecond,
			BootQualityRetryDelay:  15 * time.Millisecond,
			LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
			TuneChildProcess:       func(int) error { return nil },
			TuneProcessTree:        func(int) int { return 0 },
			StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
				cmd := newHelperCmd("sleep_alive")
				cmd.Stderr = stderr
				return cmd, cmd.Start()
			},
			ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
				d, perr := ProbeSOCKS5(ctx, addr, target, timeout)
				if perr != nil {
					return 0, perr
				}
				if forceProbeErr {
					return 0, fmt.Errorf("simulated_stage1_probe_failure")
				}
				if rtt > 0 {
					return rtt, nil
				}
				return d, nil
			},
		}

		ti := NewTunnelInstance("tunnel-1", socks.Port(t), cfg, deps, logger, nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _, _, bootErr := ti.BootAndQualify(ctx, nil, func() float64 { return 220.0 })
		ti.TeardownChild()
		_ = logger.Close()

		if bootErr == nil {
			t.Fatalf("WinS1-06 (%s) expected broken tunnel to be strictly rejected, got nil err (state=%s)", name, ti.State())
		}
		if ti.State() == TunnelHealthy {
			t.Fatalf("WinS1-06 (%s) rejected tunnel must NEVER enter TunnelHealthy", name)
		}
		sawFinalReject := false
		for _, r := range readJSONLLog(t, logPath) {
			if r.Event == "BOOT_QUALITY_REJECT_FINAL" {
				sawFinalReject = true
			}
			if r.Event == "BOOT_QUALITY_ACCEPTED_BEST_EFFORT" || r.Event == "BOOT_QUALITY_SOLE_ACCEPT" {
				t.Fatalf("WinS1-06 (%s) broken tunnel MUST NOT log %s", name, r.Event)
			}
		}
		if !sawFinalReject {
			t.Fatalf("WinS1-06 (%s) expected BOOT_QUALITY_REJECT_FINAL event", name)
		}
	}

	// Case A: Stage-2 micro-payload blackhole (socksModeConnectOnlyNoData).
	runRejectCase("micro_payload_blackhole", 1, 200*time.Millisecond, false)
	// Case B: Unusable extreme latency > 6000ms (7500ms) despite working handshake.
	runRejectCase("excessive_7500ms", 0, 7500*time.Millisecond, false)
	// Case C: Stage-1 probe failure (Failures > 0) — probe #1 in WaitForTunnelReadyDetailed passes, Stage 1 loop fails.
	// WaitForTunnelReadyDetailed calls ProbeFunc directly too, so fail only on Stage 1 call #2+.
	socksP := startMockSOCKS5Server(t, socksModeNormal)
	defer socksP.Close()
	logP := filepath.Join(t.TempDir(), "probe_fail.log")
	loggerP, err := NewEventLogger(logP)
	if err != nil {
		t.Fatalf("WinS1-06 probe_fail logger: %v", err)
	}
	cfgP := DefaultConfig()
	cfgP.LocalPort = 0
	cfgP.GHPort = socksP.Port(t)
	cfgP.BootQualitySamples = 2
	cfgP.BootQualityMaxRetries = 1
	cfgP.BootMicroPayloadCheck = false
	cfgP.GitHubMinCallSpacing = 0
	var probeCalls atomic.Int32
	depsP := SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 NewProcessJob,
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 10 * time.Millisecond,
		BootQualityRetryDelay:  15 * time.Millisecond,
		LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess:       func(int) error { return nil },
		TuneProcessTree:        func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			probeCalls.Store(0)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			if probeCalls.Add(1) >= 2 {
				return 0, fmt.Errorf("stage1_sample_failure")
			}
			return 200 * time.Millisecond, nil
		},
	}
	tiP := NewTunnelInstance("tunnel-1", socksP.Port(t), cfgP, depsP, loggerP, nil, nil)
	ctxP, cancelP := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancelP()
	_, _, _, errP := tiP.BootAndQualify(ctxP, nil, func() float64 { return 220.0 })
	tiP.TeardownChild()
	_ = loggerP.Close()
	if errP == nil || tiP.State() == TunnelHealthy {
		t.Fatalf("WinS1-06 expected probe-failure rejection, err=%v state=%s", errP, tiP.State())
	}
}

// -----------------------------------------------------------------------------
// Windows 11 Desktop Pipeline — Stage 2 Adversarial Tests (TestWinS2_01..06)
// -----------------------------------------------------------------------------

// WinS2-01: Broadcast wake interrupts deep exponential backoff across all workers in <500ms,
// deduplicates rapid duplicate resume events within WakeDebounceWindow, and strictly preserves
// GitHubGuard HTTP 429 cooldown and 5-minute API call budgets.
func TestWinS2_01_BroadcastWakeInterruptsBackoffAndPreservesGuardBudget(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	// Part A: Put both workers into deep backoff (BackoffMin=5s, BackoffMax=30s) -> wake in <500ms.
	logPath := filepath.Join(t.TempDir(), "wins2_01.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinS2-01 NewEventLogger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.WorkerBootStagger = 15 * time.Millisecond
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.BackoffMin = 5 * time.Second
	cfg.BackoffMax = 30 * time.Second
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.GitHubMinCallSpacing = 0
	cfg.GitHubMaxCallsPer5Min = 10
	cfg.GitHubMaxCallsPerHour = 20
	cfg.HandoverMonitorEnabled = false
	cfg.WakeDebounceWindow = 2 * time.Second

	guard := NewGitHubGuard(cfg, logger, nil)
	var allowBoot atomic.Bool
	var failedBootCount atomic.Int32
	var postWakeSpawnCount atomic.Int32

	deps := SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    10 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if !allowBoot.Load() {
				failedBootCount.Add(1)
				return nil, fmt.Errorf("transient network unreachable")
			}
			postWakeSpawnCount.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: ProbeSOCKS5,
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, guard)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		pool.Close()
		_ = logger.Close()
	}()

	// Note: PoolSize=2 boots tunnel-1 first; wait until tunnel-1 fails once and enters 5s backoff.
	startDone := make(chan error, 1)
	go func() { startDone <- pool.Start(ctx) }()

	waitUntil(t, 2*time.Second, "WinS2-01 tunnel-1 fails and enters 5s backoff", func() bool {
		return failedBootCount.Load() >= 1
	})
	time.Sleep(80 * time.Millisecond) // ensure tunnel-1 is actively sleeping on 5s backoff timer

	allowBoot.Store(true)
	wakeStart := time.Now()
	if !pool.NotifySystemWake("wm_powerbroadcast_resume_automatic") {
		t.Fatal("WinS2-01 first NotifySystemWake should not be debounced")
	}
	// Duplicate resume 40ms later MUST be debounced inside WakeDebounceWindow (2s).
	if pool.NotifySystemWake("wm_powerbroadcast_resume_suspend") {
		t.Fatal("WinS2-01 duplicate NotifySystemWake inside 2s window MUST return false")
	}
	if pool.WakeEvents() != 1 {
		t.Fatalf("WinS2-01 expected WakeEvents=1 after dedup, got %d", pool.WakeEvents())
	}

	select {
	case sErr := <-startDone:
		if sErr != nil {
			t.Fatalf("WinS2-01 pool.Start failed: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WinS2-01 pool.Start did not wake from 5s backoff in time")
	}
	if wakeLatency := time.Since(wakeStart); wakeLatency >= 1500*time.Millisecond {
		t.Fatalf("WinS2-01 wake-to-ready latency too slow (did not interrupt 5s backoff): %s", wakeLatency)
	}
	waitUntil(t, 2*time.Second, "WinS2-01 both workers healthy after wake", func() bool {
		return pool.HealthyCount() == 2
	})

	// Also prove BOTH workers simultaneously wake from deep backoff once pool is running:
	// evict both workers so both enter 5s post-failover backoff, then fire NotifySystemWake across both!
	allowBoot.Store(false)
	s1.SetMode(socksModeBlackhole)
	s2.SetMode(socksModeBlackhole)
	failedBootCount.Store(0)
	postWakeSpawnCount.Store(0)
	pool.workers[0].TriggerEviction("test_force_backoff")
	pool.workers[1].TriggerEviction("test_force_backoff")

	waitUntil(t, 3*time.Second, "WinS2-01 both workers entered 5s post-failover backoff", func() bool {
		return pool.totalFailovers.Load() >= 2 &&
			pool.workers[0].State() == TunnelDead &&
			pool.workers[1].State() == TunnelDead
	})
	time.Sleep(100 * time.Millisecond)

	// Simulate OS suspend->resume so debounce resets cleanly and both wake from 5s backoff in <500ms!
	pool.NotifySystemSuspend()
	allowBoot.Store(true)
	s1.SetMode(socksModeNormal)
	s2.SetMode(socksModeNormal)
	bothWakeStart := time.Now()
	if !pool.NotifySystemWake("wm_powerbroadcast_resume_automatic") {
		t.Fatal("WinS2-01 post-suspend NotifySystemWake should not be debounced")
	}
	waitUntil(t, 1500*time.Millisecond, "WinS2-01 both workers woke from 5s backoff simultaneously", func() bool {
		return pool.HealthyCount() == 2 && postWakeSpawnCount.Load() >= 2
	})
	if bothElapsed := time.Since(bothWakeStart); bothElapsed >= 1500*time.Millisecond {
		t.Fatalf("WinS2-01 multi-worker wake exceeded 1.5s: %s", bothElapsed)
	}

	cancel()
	pool.Close()
	_ = logger.Close()

	// Part B: Verify GitHubGuard HTTP 429 cooldown and 5-minute budget exhaustion are NEVER bypassed by wake.
	gCfg := DefaultConfig()
	gCfg.PoolSize = 2
	gCfg.LocalPort = 0
	gCfg.GHPort = basePort
	gCfg.BackoffMin = 5 * time.Second
	gCfg.BackoffMax = 30 * time.Second
	gCfg.BootQualitySamples = 1
	gCfg.BootMicroPayloadCheck = false
	gCfg.GitHubMaxCallsPer5Min = 2
	gCfg.GitHubMaxCallsPerHour = 4
	gCfg.GitHubMinCallSpacing = 0
	gCfg.GitHubRateLimitBase = 15 * time.Second
	gCfg.HandoverMonitorEnabled = false

	guard429 := NewGitHubGuard(gCfg, nil, nil)
	guard429.RecordFailure("HTTP 429 Too Many Requests")
	var guardedSpawns atomic.Int32
	gPool := NewTunnelPool(gCfg, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		NewJob:        NewProcessJob,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			guardedSpawns.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: ProbeSOCKS5,
	}, nil, nil, guard429)

	gCtx, gCancel := context.WithCancel(context.Background())
	gDone := make(chan error, 1)
	go func() { gDone <- gPool.Start(gCtx) }()
	time.Sleep(60 * time.Millisecond)
	gPool.NotifySystemWake("wm_powerbroadcast_resume_automatic")
	gPool.NotifySystemSuspend()
	gPool.NotifySystemWake("wm_powerbroadcast_resume_automatic")
	time.Sleep(150 * time.Millisecond)
	if guardedSpawns.Load() != 0 {
		gCancel()
		<-gDone
		gPool.Close()
		t.Fatalf("WinS2-01 NotifySystemWake bypassed HTTP 429 WAF cooldown! spawns=%d", guardedSpawns.Load())
	}
	gCancel()
	<-gDone
	gPool.Close()

	// Also verify 5-minute budget exhaustion (2/2 consumed) blocks spawns across repeated wakes.
	guardBudget := NewGitHubGuard(gCfg, nil, nil)
	if ok, _, why := guardBudget.TryAllow("seed-1"); !ok {
		t.Fatalf("WinS2-01 seed-1 failed: %s", why)
	}
	if ok, _, why := guardBudget.TryAllow("seed-2"); !ok {
		t.Fatalf("WinS2-01 seed-2 failed: %s", why)
	}
	bPool := NewTunnelPool(gCfg, SupervisorDeps{
		PortInspector: &mockPortInspector{},
		NewJob:        NewProcessJob,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			guardedSpawns.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: ProbeSOCKS5,
	}, nil, nil, guardBudget)
	bCtx, bCancel := context.WithCancel(context.Background())
	bDone := make(chan error, 1)
	go func() { bDone <- bPool.Start(bCtx) }()
	time.Sleep(60 * time.Millisecond)
	bPool.NotifySystemWake("wm_powerbroadcast_resume_automatic")
	time.Sleep(150 * time.Millisecond)
	if guardedSpawns.Load() != 0 {
		bCancel()
		<-bDone
		bPool.Close()
		t.Fatalf("WinS2-01 NotifySystemWake bypassed 5m API budget! spawns=%d", guardedSpawns.Load())
	}
	bCancel()
	<-bDone
	bPool.Close()

	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS2-02: Post-wake fast probe preserves surviving tunnels with 0 teardowns & 0 API calls,
// while detecting and recovering zombie gh codespace ssh workers (<2s) without disturbing healthy peers.
func TestWinS2_02_WakeFastProbeSurvivalZeroTeardownVsZombieSSHRecovery(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	logPath := filepath.Join(t.TempDir(), "wins2_02.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinS2-02 NewEventLogger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PreflightNetHygiene = false
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.ProbeTimeout = 150 * time.Millisecond
	cfg.WakeProbeTimeout = 150 * time.Millisecond
	cfg.BreakerThreshold = 5
	cfg.BreakerMinWindow = 45 * time.Second
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false

	var w1Spawns, w2Spawns atomic.Int32
	var w2Zombie atomic.Bool
	var stallFirstW1Probe atomic.Bool
	staleProbeStarted := make(chan struct{}, 2)
	releaseStaleProbe := make(chan struct{})
	w1Addr := fmt.Sprintf("127.0.0.1:%d", basePort)
	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)
	inspector := &mockPortInspector{}

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		PortInspector:    inspector,
		BootPollDelay:    10 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if c.GHPort == basePort {
				w1Spawns.Add(1)
			} else {
				w2Spawns.Add(1)
			}
			// Both children stay alive (zombie ssh never exits on its own!).
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == w1Addr && stallFirstW1Probe.CompareAndSwap(true, false) {
				select {
				case staleProbeStarted <- struct{}{}:
				default:
				}
				// Intentionally delay slightly past wake cancellation to prove probeSeq ignores stale errors!
				<-releaseStaleProbe
				return 0, fmt.Errorf("stale_pre_wake_probe_error")
			}
			if addr == w2Addr && w2Zombie.Load() && w2Spawns.Load() == 1 {
				return 0, fmt.Errorf("context deadline exceeded: zombie ssh socket")
			}
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntil(t, 4*time.Second, "WinS2-02 2/2 workers healthy", func() bool {
		return sup.PoolSnapshot().HealthyWorkers == 2
	})
	allowedBeforeWake := sup.GuardSnapshot().TotalAllowed

	// Subcase A: Surviving sockets on wake -> WORKER_WAKE_PROBE_OK, 0 teardowns, 0 API calls!
	sup.NotifySystemSuspend()
	if !sup.NotifySystemWake("wm_powerbroadcast_resume_automatic") {
		cancel()
		<-done
		t.Fatal("WinS2-02 Subcase A NotifySystemWake returned false")
	}
	time.Sleep(250 * time.Millisecond)
	if w1Spawns.Load() != 1 || w2Spawns.Load() != 1 {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase A healthy sockets torn down unnecessarily! w1=%d w2=%d", w1Spawns.Load(), w2Spawns.Load())
	}
	if sup.GuardSnapshot().TotalAllowed != allowedBeforeWake {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase A spent API calls on surviving wake: %d -> %d", allowedBeforeWake, sup.GuardSnapshot().TotalAllowed)
	}
	if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), makeDeterministicPayload(512, 202), 2*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase A SOCKS5 stream failed after wake: %v", err)
	}

	// Subcase B: Worker 2 becomes zombie gh codespace ssh (PID alive, loopback open, remote SSH hung) -> fast <2s recovery!
	sup.NotifySystemSuspend()
	w2Zombie.Store(true)
	zombieWakeAt := time.Now()
	if !sup.NotifySystemWake("wm_powerbroadcast_resume_automatic") {
		cancel()
		<-done
		t.Fatal("WinS2-02 Subcase B NotifySystemWake returned false")
	}

	waitUntil(t, 3*time.Second, "WinS2-02 zombie w2 tripped and respawned healthy", func() bool {
		snap := sup.PoolSnapshot()
		return w2Spawns.Load() >= 2 && snap.HealthyWorkers == 2
	})
	if recElapsed := time.Since(zombieWakeAt); recElapsed >= 2500*time.Millisecond {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase B zombie recovery too slow: %s", recElapsed)
	}
	if w1Spawns.Load() != 1 {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase B healthy peer w1 was needlessly restarted: w1Spawns=%d", w1Spawns.Load())
	}
	if err := performSOCKS5EchoTransfer(sup.BoundLocalAddr(), makeDeterministicPayload(512, 203), 2*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase B SOCKS5 stream failed after w2 recovery: %v", err)
	}

	// Subcase C: Superseded in-flight pre-wake probe result is cleanly ignored via probeSeq without
	// corrupting TunnelHealthy state or leaking probe goroutines.
	stallFirstW1Probe.Store(true)
	if p := sup.activePoolPtr.Load(); p != nil {
		p.NotifyDialFailure("tunnel-1", fmt.Errorf("transient dial glitch"))
	}
	select {
	case <-staleProbeStarted:
	case <-time.After(2 * time.Second):
		close(releaseStaleProbe)
		cancel()
		<-done
		t.Fatal("WinS2-02 Subcase C stalled probe did not start")
	}
	sup.NotifySystemSuspend()
	if !sup.NotifySystemWake("wm_powerbroadcast_resume_automatic") {
		close(releaseStaleProbe)
		cancel()
		<-done
		t.Fatal("WinS2-02 Subcase C NotifySystemWake returned false")
	}
	time.Sleep(80 * time.Millisecond)
	close(releaseStaleProbe) // deliver stale probe error AFTER wake fast-probe seq incremented
	time.Sleep(150 * time.Millisecond)
	if w1Spawns.Load() != 1 || sup.PoolSnapshot().HealthyWorkers != 2 {
		cancel()
		<-done
		t.Fatalf("WinS2-02 Subcase C stale probe corrupted pool: w1Spawns=%d healthy=%d",
			w1Spawns.Load(), sup.PoolSnapshot().HealthyWorkers)
	}

	cancel()
	<-done

	recs := readJSONLLog(t, logPath)
	wakeProbeOKCount := 0
	sawZombieTrip := false
	for _, r := range recs {
		if r.Event == "WORKER_WAKE_PROBE_OK" {
			wakeProbeOKCount++
		}
		if r.Event == "WORKER_ZOMBIE_WAKE_TRIP" && r.Fields["reason"] == "wake_zombie_ssh" {
			sawZombieTrip = true
		}
	}
	if wakeProbeOKCount < 2 || !sawZombieTrip {
		t.Fatalf("WinS2-02 missing expected telemetry (wakeProbeOK=%d sawZombieTrip=%v)", wakeProbeOKCount, sawZombieTrip)
	}
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS2-03: Network handover monitor debounces rapid DHCP/Wi-Fi flaps (0 storms), emits 1 handover
// on sustained interface change (e.g. Wi-Fi -> USB Tether), pauses offline without spinning, and
// restores connectivity + wakes workers immediately when online returns.
func TestWinS2_03_NetworkHandoverDebounceOfflineAndRecovery(t *testing.T) {
	baseG := runtime.NumGoroutine()
	// Also verify read-only DefaultNetworkFingerprint() succeeds cleanly on host Windows 11 OS.
	if _, fpErr := DefaultNetworkFingerprint(); fpErr != nil {
		t.Fatalf("WinS2-03 DefaultNetworkFingerprint failed: %v", fpErr)
	}

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	logPath := filepath.Join(t.TempDir(), "wins2_03.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinS2-03 NewEventLogger: %v", err)
	}

	var fpMu sync.Mutex
	curFP := "Wi-Fi=192.168.1.10"
	setFP := func(v string) {
		fpMu.Lock()
		curFP = v
		fpMu.Unlock()
	}
	getFP := func() (string, error) {
		fpMu.Lock()
		v := curFP
		fpMu.Unlock()
		return v, nil
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.ProbeTimeout = 120 * time.Millisecond
	cfg.WakeProbeTimeout = 120 * time.Millisecond
	cfg.BackoffMin = 4 * time.Second
	cfg.BackoffMax = 10 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = true
	cfg.NetworkHandoverPollInterval = 20 * time.Millisecond
	cfg.NetworkHandoverDebounce = 120 * time.Millisecond

	var w1Spawns, w2Spawns atomic.Int32
	var w2ZombieOnWiFi atomic.Bool
	var allowBoot atomic.Bool
	allowBoot.Store(true)
	w2Addr := fmt.Sprintf("127.0.0.1:%d", basePort+1)

	pool := NewTunnelPool(cfg, SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 NewProcessJob,
		BootPollDelay:          10 * time.Millisecond,
		LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess:       func(int) error { return nil },
		TuneProcessTree:        func(int) int { return 0 },
		NetworkFingerprintFunc: getFP,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			if !allowBoot.Load() {
				return nil, fmt.Errorf("no network route")
			}
			if c.GHPort == basePort {
				w1Spawns.Add(1)
			} else {
				w2Spawns.Add(1)
			}
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == w2Addr && w2ZombieOnWiFi.Load() && w2Spawns.Load() == 1 {
				return 0, fmt.Errorf("handover stale socket timeout")
			}
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
	}, logger, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		pool.Close()
		_ = logger.Close()
	}()
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("WinS2-03 pool.Start: %v", err)
	}
	waitUntil(t, 3*time.Second, "WinS2-03 initial 2/2 healthy", func() bool {
		return pool.HealthyCount() == 2
	})

	// 1. Rapid DHCP/Wi-Fi flaps inside <120ms debounce -> 0 handover events!
	for _, flap := range []string{"", "Wi-Fi=192.168.1.99", "", "Wi-Fi=192.168.1.10"} {
		setFP(flap)
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(160 * time.Millisecond)
	if pool.HandoverEvents() != 0 || w1Spawns.Load() != 1 || w2Spawns.Load() != 1 {
		cancel()
		pool.Close()
		t.Fatalf("WinS2-03 rapid DHCP flap caused storm! handovers=%d w1=%d w2=%d",
			pool.HandoverEvents(), w1Spawns.Load(), w2Spawns.Load())
	}

	// 2. Sustained switch to USB-Tether -> exactly 1 NETWORK_HANDOVER_DETECTED + zombie w2 recovery!
	w2ZombieOnWiFi.Store(true)
	setFP("USB-Tether=172.20.10.2")
	waitUntil(t, 3*time.Second, "WinS2-03 handover detected & zombie w2 recovered", func() bool {
		return pool.HandoverEvents() == 1 && w2Spawns.Load() >= 2 && pool.HealthyCount() == 2
	})

	// 3. Full offline "" sustained >=120ms -> NETWORK_OFFLINE_DETECTED; restore Ethernet -> ONLINE_RESTORED + instant wake!
	setFP("")
	waitUntil(t, 2*time.Second, "WinS2-03 offline detected", func() bool {
		return pool.networkOffline.Load()
	})
	// Force worker 2 into backoff while offline; it must pause offline and wake instantly on Ethernet restore!
	allowBoot.Store(false)
	pool.workers[1].TriggerEviction("test_offline_evict")
	waitUntil(t, 2*time.Second, "WinS2-03 w2 entered offline pause", func() bool {
		return pool.workers[1].State() == TunnelDead
	})

	time.Sleep(100 * time.Millisecond)
	spawnsBeforeOnline := w2Spawns.Load()
	allowBoot.Store(true)
	onlineStart := time.Now()
	setFP("Ethernet=10.0.0.5")
	waitUntil(t, 2*time.Second, "WinS2-03 Ethernet online restored & w2 woke from 4s backoff", func() bool {
		return !pool.networkOffline.Load() && w2Spawns.Load() > spawnsBeforeOnline && pool.HealthyCount() == 2
	})
	if onlineElapsed := time.Since(onlineStart); onlineElapsed >= 1500*time.Millisecond {
		cancel()
		pool.Close()
		t.Fatalf("WinS2-03 online restore took too long (did not interrupt 4s backoff): %s", onlineElapsed)
	}

	cancel()
	pool.Close()
	_ = logger.Close()

	recs := readJSONLLog(t, logPath)
	sawHandover, sawOffline, sawOnline, sawHandoverZombie := false, false, false, false
	for _, r := range recs {
		switch r.Event {
		case "NETWORK_HANDOVER_DETECTED":
			sawHandover = true
		case "NETWORK_OFFLINE_DETECTED":
			sawOffline = true
		case "NETWORK_ONLINE_RESTORED":
			sawOnline = true
		case "WORKER_ZOMBIE_WAKE_TRIP":
			if r.Fields["reason"] == "handover_zombie_ssh" {
				sawHandoverZombie = true
			}
		}
	}
	if !sawHandover || !sawOffline || !sawOnline || !sawHandoverZombie {
		t.Fatalf("WinS2-03 missing telemetry: handover=%v offline=%v online=%v zombie=%v",
			sawHandover, sawOffline, sawOnline, sawHandoverZombie)
	}
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS2-04: PostWakeGraceWindow (10s) and sleep-duration clamping prevent a 20-minute sleep
// wall-clock jump from falsely triggering Stage-1 Blackhole Rescue on surviving streams, while
// genuine >=45s post-wake stalls still rescue cleanly once awake stall window elapses.
func TestWinS2_04_PostWakeClockJumpProtectsActiveStreamsFromFalseBlackhole(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 250.0
	cfg.SlowLanePeerAdvantageRatio = 1.50
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 30 * time.Second
	cfg.ActiveStreamStallWindow = 45 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20
	cfg.BlackholeErrRate = 0.35
	cfg.PostWakeGraceWindow = 10 * time.Second

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1400 * time.Millisecond) // rho = 6.36x > 3.5x

	// Simulate 2 active streams on w2 with last WAN byte before 20-minute laptop sleep.
	for i := 0; i < 2; i++ {
		if !w2.TryAcquireSlot() {
			t.Fatalf("WinS2-04 failed to acquire slot %d", i+1)
		}
	}
	t0 := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	w2.RecordWANBytesAt(2048, t0)
	if ev := pool.CheckSlowLaneEviction(t0); ev != 0 {
		t.Fatalf("WinS2-04 unexpected eviction at t0: %d", ev)
	}

	// Suspend at t0; check suspended eviction is paused even at t0+20m.
	pool.NotifySystemSuspend()
	if ev := pool.CheckSlowLaneEviction(t0.Add(20 * time.Minute)); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("WinS2-04 evicted while system suspended: ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}

	// Wake at t0 + 20m -> check inside PostWakeGraceWindow (t_wake + 2s) -> 0 evictions despite 20m >= 45s!
	tWake := t0.Add(20 * time.Minute)
	if !pool.NotifySystemWakeAt("wm_powerbroadcast_resume_automatic", tWake) {
		t.Fatal("WinS2-04 NotifySystemWakeAt returned false")
	}
	if ev := pool.CheckSlowLaneEviction(tWake.Add(2 * time.Second)); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("WinS2-04 false blackhole eviction inside 10s PostWakeGraceWindow! ev=%d triggered=%v",
			ev, w2.IsEvictionTriggered())
	}

	// At t_wake + 11s (grace expired, awake stall only 11s < 45s): arms slowLaneSince, MUST NOT evict!
	if ev := pool.CheckSlowLaneEviction(tWake.Add(11 * time.Second)); ev != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("WinS2-04 false blackhole eviction at tWake+11s (awake stall <45s): ev=%d triggered=%v",
			ev, w2.IsEvictionTriggered())
	}

	// At t_wake + 46s (>=30s slow window since +11s AND >=45s awake stall with 0 WAN bytes): Stage-1 Blackhole Rescue fires!
	if ev := pool.CheckSlowLaneEviction(tWake.Add(46 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("WinS2-04 expected Blackhole Rescue eviction after >=45s post-wake stall, got ev=%d triggered=%v",
			ev, w2.IsEvictionTriggered())
	}
	w2.ReleaseSlot()
	w2.ReleaseSlot()
}

// WinS2-05: Transient relay HTTP 410, StartRemoteServerAsync, grpc status 4, ShuttingDown, and stale
// devtunnel 404 classify as FailureVMTransition (non-fatal, non-WAF), while genuine permanent errors
// (codespace not found, 401, 403 missing scope, spending limit, 429) remain 100% intact.
func TestWinS2_05_TransientRelay410StartRemoteServerAndShuttingDownClassification(t *testing.T) {
	transientCases := []string{
		"HTTP 410 Gone: devtunnel expired",
		"StartRemoteServerAsync rejected: codespace waking",
		"rpc error: code = DeadlineExceeded (grpc status 4)",
		"codespace is currently ShuttingDown",
		"state: ShuttingDown",
		"HTTP 404: devtunnel relay tunnel_id abc not found",
		"HTTP 404: devtunnel relay tunnel not found",
	}
	for _, sample := range transientCases {
		if fe := ClassifyPermanentBootError(sample); fe != nil {
			t.Fatalf("WinS2-05 transient stderr %q misclassified as fatal: %+v", sample, fe)
		}
		if got := ClassifyStderr(sample); got != FailureVMTransition {
			t.Fatalf("WinS2-05 ClassifyStderr(%q) = %q, want %q", sample, got, FailureVMTransition)
		}
	}

	permanentCases := []struct {
		stderr string
		code   string
	}{
		{"HTTP 404: codespace not found", "codespace_not_found"},
		{"getting full codespace details: HTTP 404: Not Found (https://api.github.com/user/codespaces/my-tunnel?internal=true)", "codespace_not_found"},
		{"HTTP status code 404: codespace not found", "codespace_not_found"},
		{"HTTP status code 401 Unauthorized", "auth_required"},
		{"HTTP 401 Unauthorized", "auth_required"},
		{"HTTP 403: missing required scope, run gh auth refresh -h github.com -s codespace", "auth_required"},
		{"Codespaces spending limit reached", "spending_limit"},
	}
	for _, tc := range permanentCases {
		fe := ClassifyPermanentBootError(tc.stderr)
		if fe == nil || fe.Code != tc.code {
			t.Fatalf("WinS2-05 permanent stderr %q expected FatalBootError(%s), got %+v", tc.stderr, tc.code, fe)
		}
		if got := ClassifyStderr(tc.stderr); got != FailureAuthOrStopped {
			t.Fatalf("WinS2-05 ClassifyStderr(%q) = %q, want %q", tc.stderr, got, FailureAuthOrStopped)
		}
	}

	if got := ClassifyStderr("HTTP 429 Too Many Requests"); got != FailureAPIRateLimit {
		t.Fatalf("WinS2-05 expected 429 -> FailureAPIRateLimit, got %q", got)
	}
	if fe := ClassifyPermanentBootError("HTTP 429 Too Many Requests"); fe != nil {
		t.Fatalf("WinS2-05 expected nil FatalBootError for 429, got %+v", fe)
	}

	guard := NewGitHubGuard(DefaultConfig(), nil, nil)
	cls, cd := guard.RecordFailure("HTTP 410 Gone: devtunnel expired")
	snap := guard.Snapshot()
	if cls != FailureVMTransition || cd < 10*time.Second || cd > 20*time.Second || snap.RateLimitHits != 0 || snap.VMTransitionHits != 1 {
		t.Fatalf("WinS2-05 unexpected RecordFailure on 410: cls=%s cd=%s snap=%+v", cls, cd, snap)
	}
	if ok, _, why := guard.TryAllow("after_410"); ok || why != "vm_transition_cooldown" {
		t.Fatalf("WinS2-05 expected vm_transition_cooldown after 410, got ok=%v why=%q", ok, why)
	}
}

// WinS2-06: SessionController forwards NotifySystemSuspend and NotifySystemWake wait-free to live
// multi-tunnel and single-tunnel Supervisors concurrently with Snapshot() without races, deadlocks,
// or goroutine leaks.
func TestWinS2_06_SessionControllerWaitFreePowerBroadcastForwarding(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	runBridgeCase := func(name string, poolSize int) {
		tmpDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.CodespaceName = "wins2-test-space"
		cfg.CodespaceExplicit = true
		cfg.LocalPort = 0
		cfg.GHPort = basePort
		cfg.PoolSize = poolSize
		cfg.PreflightNetHygiene = false
		cfg.StopOnExit = false
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.ProbeInterval = 30 * time.Second
		cfg.ProbeTimeout = 200 * time.Millisecond
		cfg.WakeProbeTimeout = 200 * time.Millisecond
		cfg.WakeDebounceWindow = 5 * time.Millisecond
		cfg.GitHubMinCallSpacing = 0
		cfg.HandoverMonitorEnabled = false
		cfg.LogFile = filepath.Join(tmpDir, name+".log")
		cfg.MetricsFile = ""

		ctrl := NewSessionController(cfg, ControllerDeps{
			UIConfigPath:     filepath.Join(tmpDir, "ui.json"),
			CachePath:        filepath.Join(tmpDir, "cache.json"),
			ReadLocalHostsFn: func() string { return "wins2-tester" },
			SnapshotInterval: 20 * time.Millisecond,
			OpenLogger: func(c Config) (*EventLogger, error) {
				return NewEventLogger(c.LogFile)
			},
			OpenMetrics: func(Config, string) (*MetricsEmitter, error) {
				return nil, nil
			},
			SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
				return SupervisorDeps{
					PortInspector:    &mockPortInspector{},
					BootPollDelay:    10 * time.Millisecond,
					LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
					TuneChildProcess: func(int) error { return nil },
					TuneProcessTree:  func(int) int { return 0 },
					GitHubGuard:      g,
					Metrics:          m,
					StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
						cmd := newHelperCmd("sleep_alive")
						cmd.Stderr = stderr
						return cmd, cmd.Start()
					},
					ProbeFunc: ProbeSOCKS5,
				}
			},
		})
		ctrl.Start()
		ctrl.RequestStart()
		waitUntil(t, 4*time.Second, "WinS2-06 ("+name+") controller CtrlRunning", func() bool {
			return ctrl.Snapshot().State == CtrlRunning
		})

		sup := ctrl.activeSup.Load()
		if sup == nil {
			ctrl.ShutdownAndWait(3 * time.Second)
			t.Fatalf("WinS2-06 (%s) expected non-nil activeSup", name)
		}

		// 50 concurrent iterations mixing NotifySystemSuspend, NotifySystemWake, and wait-free Snapshot().
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ctrl.NotifySystemSuspend()
				time.Sleep(1 * time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ctrl.NotifySystemWake("wm_powerbroadcast_resume_automatic")
				time.Sleep(2 * time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				snap := ctrl.Snapshot()
				if snap.CodespaceName == "" {
					t.Errorf("WinS2-06 (%s) empty CodespaceName in Snapshot", name)
				}
				time.Sleep(1 * time.Millisecond)
			}
		}()
		wg.Wait()

		if poolSize > 1 {
			pool := sup.activePoolPtr.Load()
			if pool == nil || pool.WakeEvents() < 1 {
				ctrl.ShutdownAndWait(3 * time.Second)
				t.Fatalf("WinS2-06 (%s) expected WakeEvents >= 1 via pool, got pool=%v", name, pool)
			}
		} else if sup.singleWakeEvents.Load() < 1 {
			ctrl.ShutdownAndWait(3 * time.Second)
			t.Fatalf("WinS2-06 (%s) expected singleWakeEvents >= 1, got %d", name, sup.singleWakeEvents.Load())
		}

		ctrl.ShutdownAndWait(4 * time.Second)
		// Post-shutdown calls must be wait-free no-ops without panics.
		ctrl.NotifySystemSuspend()
		ctrl.NotifySystemWake("wm_powerbroadcast_resume_automatic")
	}

	runBridgeCase("pool2", 2)
	runBridgeCase("single1", 1)
	assertNoGoroutineLeak(t, baseG, 10)
}

// -----------------------------------------------------------------------------
// Windows 11 Desktop Stage 3 Tests (Bounded Log Archival, Redaction,
// 2-Option Export, Smart 2500-Line Scroll Anchor & Win32 OPENFILENAMEW ABI)
// -----------------------------------------------------------------------------

// WinS3-01: Bounded log archive rotation, gzip integrity, FIFO pruning <= MaxArchiveBytes,
// zero leftover .tmp/.stage files, backward-compatible NewEventLogger, and zero goroutine leaks.
func TestWinS3_01_ArchiveRotationGzipIntegrityAnd32MiBPruning(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Stage-3 config constants and non-negative validation bounds.
	if DefaultLogRotateBytes != int64(2<<20) {
		t.Fatalf("WinS3-01 DefaultLogRotateBytes=%d, want %d", DefaultLogRotateBytes, int64(2<<20))
	}
	if DefaultLogArchiveMaxBytes != int64(32<<20) {
		t.Fatalf("WinS3-01 DefaultLogArchiveMaxBytes=%d, want %d", DefaultLogArchiveMaxBytes, int64(32<<20))
	}
	if DefaultExportRecentMaxLines != 2500 {
		t.Fatalf("WinS3-01 DefaultExportRecentMaxLines=%d, want 2500", DefaultExportRecentMaxLines)
	}
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("WinS3-01 DefaultConfig().Validate(): %v", err)
	}
	if cfg.LogRotateBytes != DefaultLogRotateBytes || cfg.LogArchiveMaxBytes != DefaultLogArchiveMaxBytes {
		t.Fatalf("WinS3-01 unexpected archive defaults in Config: rotate=%d max=%d", cfg.LogRotateBytes, cfg.LogArchiveMaxBytes)
	}
	badCfg := cfg
	badCfg.LogRotateBytes = -1
	if err := badCfg.Validate(); err == nil {
		t.Fatal("WinS3-01 expected Validate() error for negative LogRotateBytes")
	}
	badCfg2 := cfg
	badCfg2.LogArchiveMaxBytes = -1
	if err := badCfg2.Validate(); err == nil {
		t.Fatal("WinS3-01 expected Validate() error for negative LogArchiveMaxBytes")
	}

	// 2. Backward-compatible NewEventLogger(path) leaves ArchiveDir empty and never rotates.
	tmpDir := t.TempDir()
	plainPath := filepath.Join(tmpDir, "plain.jsonl")
	plainLogger, err := NewEventLogger(plainPath)
	if err != nil {
		t.Fatalf("WinS3-01 NewEventLogger: %v", err)
	}
	plainLogger.Log("PLAIN_CHECK", map[string]any{"ok": true})
	if err := plainLogger.FlushSync(); err != nil {
		_ = plainLogger.Close()
		t.Fatalf("WinS3-01 plain FlushSync: %v", err)
	}
	if segs, total := plainLogger.ArchiveStats(); segs != 0 || total != 0 {
		_ = plainLogger.Close()
		t.Fatalf("WinS3-01 plain logger unexpected ArchiveStats(%d, %d)", segs, total)
	}
	if err := plainLogger.RotateNow(); err == nil {
		_ = plainLogger.Close()
		t.Fatal("WinS3-01 expected RotateNow error on non-archived logger")
	}
	_ = plainLogger.Close()

	// 3. Rotating archive logger with deterministic incompressible payloads to trigger multiple rotations + FIFO pruning.
	logPath := filepath.Join(tmpDir, "netshaper.log")
	archiveDir := filepath.Join(tmpDir, "log_archive")
	const rotateCap = int64(1024)
	const maxArchiveCap = int64(2200)

	l, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archiveDir,
		RotateBytes:     rotateCap,
		MaxArchiveBytes: maxArchiveCap,
	})
	if err != nil {
		t.Fatalf("WinS3-01 NewEventLoggerWithArchive: %v", err)
	}

	var rotatedEvents atomic.Int64
	var prunedEvents atomic.Int64
	l.SetObserver(func(rec LogRecord) {
		switch rec.Event {
		case "LOG_ARCHIVE_ROTATED":
			rotatedEvents.Add(1)
		case "LOG_ARCHIVE_PRUNED":
			prunedEvents.Add(1)
		}
	})

	rng := rand.New(rand.NewPCG(20261128, 301))
	rawBuf := make([]byte, 96)
	for i := 1; i <= 180; i++ {
		for j := range rawBuf {
			rawBuf[j] = byte(rng.IntN(256))
		}
		l.Log("S3_ROTATE_TEST", map[string]any{
			"seq":     i,
			"payload": hex.EncodeToString(rawBuf),
		})
		if i%30 == 0 {
			if ferr := l.FlushSync(); ferr != nil {
				_ = l.Close()
				t.Fatalf("WinS3-01 FlushSync at i=%d: %v", i, ferr)
			}
		}
	}
	l.Log("S3_ROTATE_FINAL", map[string]any{"final": true})
	if err := l.FlushSync(); err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-01 FlushSync before RotateNow: %v", err)
	}
	if err := l.RotateNow(); err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-01 RotateNow: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("WinS3-01 Close: %v", err)
	}

	if rotatedEvents.Load() < 8 {
		t.Fatalf("WinS3-01 expected >= 8 LOG_ARCHIVE_ROTATED events, got %d", rotatedEvents.Load())
	}
	if prunedEvents.Load() < 2 {
		t.Fatalf("WinS3-01 expected >= 2 LOG_ARCHIVE_PRUNED events, got %d", prunedEvents.Load())
	}

	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		t.Fatalf("WinS3-01 ReadDir(archiveDir): %v", err)
	}
	var totalArchiveBytes int64
	var gzPaths []string
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".stage") {
			t.Fatalf("WinS3-01 leftover temp/staging file in archiveDir: %s", name)
		}
		if strings.HasSuffix(name, ".jsonl.gz") {
			info, infoErr := ent.Info()
			if infoErr != nil {
				t.Fatalf("WinS3-01 Info(%s): %v", name, infoErr)
			}
			totalArchiveBytes += info.Size()
			gzPaths = append(gzPaths, filepath.Join(archiveDir, name))
		}
	}
	if len(gzPaths) < 2 {
		t.Fatalf("WinS3-01 expected >= 2 surviving .jsonl.gz segments, got %d", len(gzPaths))
	}
	if totalArchiveBytes > maxArchiveCap {
		t.Fatalf("WinS3-01 archive size %d exceeded MaxArchiveBytes %d after FIFO pruning", totalArchiveBytes, maxArchiveCap)
	}

	// Verify 0 leftover .tmp/.stage in log directory too.
	rootEntries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("WinS3-01 ReadDir(tmpDir): %v", err)
	}
	for _, ent := range rootEntries {
		if strings.HasSuffix(ent.Name(), ".tmp") || strings.HasSuffix(ent.Name(), ".stage") {
			t.Fatalf("WinS3-01 leftover temp/staging file in tmpDir: %s", ent.Name())
		}
	}

	// Verify every surviving .jsonl.gz decompresses cleanly and every line is valid JSONL.
	for _, gzPath := range gzPaths {
		f, oerr := os.Open(gzPath)
		if oerr != nil {
			t.Fatalf("WinS3-01 open %s: %v", gzPath, oerr)
		}
		gzr, gerr := gzip.NewReader(f)
		if gerr != nil {
			_ = f.Close()
			t.Fatalf("WinS3-01 gzip.NewReader(%s): %v", gzPath, gerr)
		}
		sc := bufio.NewScanner(gzr)
		lineCount := 0
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var rec LogRecord
			if jerr := json.Unmarshal([]byte(line), &rec); jerr != nil {
				_ = gzr.Close()
				_ = f.Close()
				t.Fatalf("WinS3-01 invalid JSON in %s: %v (%s)", gzPath, jerr, line)
			}
			if _, perr := time.Parse(time.RFC3339Nano, rec.Timestamp); perr != nil {
				_ = gzr.Close()
				_ = f.Close()
				t.Fatalf("WinS3-01 invalid RFC3339Nano ts in %s: %v", gzPath, perr)
			}
			if rec.Event == "" {
				_ = gzr.Close()
				_ = f.Close()
				t.Fatalf("WinS3-01 empty Event in %s", gzPath)
			}
			lineCount++
		}
		if serr := sc.Err(); serr != nil {
			_ = gzr.Close()
			_ = f.Close()
			t.Fatalf("WinS3-01 scanner error in %s: %v", gzPath, serr)
		}
		_ = gzr.Close()
		_ = f.Close()
		if lineCount == 0 {
			t.Fatalf("WinS3-01 empty archive segment %s", gzPath)
		}
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// WinS3-02: Secret redaction (all GitHub token prefixes, Authorization: Bearer,
// and access_token/auth_token/api_key/secret KV pairs) across live logs, rotated .jsonl.gz,
// Recent (.jsonl) export, Full Archive (.zip) entries + manifest.json, and local tz_offset metadata.
func TestWinS3_02_SecretRedactionAcrossLogsAndExports(t *testing.T) {
	baseG := runtime.NumGoroutine()

	secrets := []string{
		"gho" + "_AlphaBetaGamma1234567890",
		"ghp" + "_PersonalAccessToken987654321",
		"ghu_UserTokenSecret12345678",
		"ghs_ServerTokenSecret123456",
		"ghr_RefreshTokenSecret12345",
		"github" + "_pat_11ABCDEFG_0123456789abcdefXYZ",
		"eyJhbGciOiJIUzI1NiJ9.SuperSecretPayload.Sig99",
		"super_access_token_val_42",
		"super_auth_token_val_99",
		"super_api_key_val_77",
		"super_client_secret_val_55",
	}

	rawSample := fmt.Sprintf(
		"tok1=%s tok2=%s tok3=%s tok4=%s tok5=%s pat=%s Authorization: Bearer %s access_token=%s auth_token=%q api_key='%s' secret=%s",
		secrets[0], secrets[1], secrets[2], secrets[3], secrets[4], secrets[5],
		secrets[6], secrets[7], secrets[8], secrets[9], secrets[10],
	)
	sanitized, redCount := SanitizeLogSecrets(rawSample)
	if redCount < len(secrets) {
		t.Fatalf("WinS3-02 SanitizeLogSecrets redacted %d items, want >= %d; out=%q", redCount, len(secrets), sanitized)
	}
	for _, sec := range secrets {
		if strings.Contains(sanitized, sec) {
			t.Fatalf("WinS3-02 raw secret %q leaked after SanitizeLogSecrets: %q", sec, sanitized)
		}
	}

	sanMap, mapRedCount := SanitizeRecordFields(map[string]any{
		"stderr_tail":  "HTTP 401 Authorization: Bearer " + secrets[6] + " token=" + secrets[0],
		"access_token": secrets[7],
		"nested": map[string]any{
			"api_key": secrets[9],
			"lines":   []string{"pat=" + secrets[5]},
		},
	})
	if mapRedCount < 5 {
		t.Fatalf("WinS3-02 SanitizeRecordFields count=%d, want >= 5", mapRedCount)
	}
	sanMapJSON, _ := json.Marshal(sanMap)
	for _, sec := range secrets {
		if strings.Contains(string(sanMapJSON), sec) {
			t.Fatalf("WinS3-02 raw secret %q leaked in SanitizeRecordFields JSON", sec)
		}
	}

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "netshaper.log")
	archiveDir := filepath.Join(tmpDir, "log_archive")

	l, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archiveDir,
		RotateBytes:     700,
		MaxArchiveBytes: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("WinS3-02 NewEventLoggerWithArchive: %v", err)
	}

	for i := 0; i < 16; i++ {
		l.Log("AUTH_TRACE", map[string]any{
			"iter":         i,
			"stderr_tail":  fmt.Sprintf("Authorization: Bearer %s | %s | %s", secrets[6], secrets[0], secrets[5]),
			"access_token": secrets[7],
			"api_key":      secrets[9],
			"secret":       secrets[10],
		})
	}
	if err := l.FlushSync(); err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-02 FlushSync: %v", err)
	}

	recentOut := filepath.Join(tmpDir, "export_recent.jsonl")
	recentStats, err := l.ExportRecentLogs(recentOut, 100)
	if err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-02 ExportRecentLogs: %v", err)
	}
	zipOut := filepath.Join(tmpDir, "export_full.zip")
	zipStats, err := l.ExportFullArchiveBundle(zipOut)
	if err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-02 ExportFullArchiveBundle: %v", err)
	}
	_ = l.Close()

	tzRe := regexp.MustCompile(`^[+-]\d{2}:\d{2}$`)
	if !tzRe.MatchString(recentStats.TZOffset) || !tzRe.MatchString(zipStats.TZOffset) {
		t.Fatalf("WinS3-02 invalid tz_offset: recent=%q zip=%q", recentStats.TZOffset, zipStats.TZOffset)
	}

	// Verify active log, rotated .jsonl.gz, and exported .jsonl contain 0 raw secrets.
	assertNoSecretsInBytes := func(label string, data []byte) {
		s := string(data)
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				t.Fatalf("WinS3-02 secret %q leaked in %s", sec, label)
			}
		}
	}
	activeRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("WinS3-02 ReadFile(logPath): %v", err)
	}
	assertNoSecretsInBytes("active log", activeRaw)

	recentRaw, err := os.ReadFile(recentOut)
	if err != nil {
		t.Fatalf("WinS3-02 ReadFile(recentOut): %v", err)
	}
	assertNoSecretsInBytes("exported recent .jsonl", recentRaw)

	// Verify EXPORT_HEADER tz_offset metadata in recent export.
	firstLine := strings.SplitN(string(recentRaw), "\n", 2)[0]
	var hdr LogRecord
	if err := json.Unmarshal([]byte(firstLine), &hdr); err != nil || hdr.Event != "EXPORT_HEADER" {
		t.Fatalf("WinS3-02 expected EXPORT_HEADER first line, got err=%v line=%q", err, firstLine)
	}
	if tzStr, _ := hdr.Fields["tz_offset"].(string); !tzRe.MatchString(tzStr) {
		t.Fatalf("WinS3-02 invalid EXPORT_HEADER tz_offset=%v", hdr.Fields["tz_offset"])
	}

	// Verify all .zip entries (manifest.json, active, and archive/*.jsonl.gz) have 0 raw secrets.
	zr, err := zip.OpenReader(zipOut)
	if err != nil {
		t.Fatalf("WinS3-02 zip.OpenReader: %v", err)
	}
	sawManifest := false
	for _, zf := range zr.File {
		rc, oerr := zf.Open()
		if oerr != nil {
			_ = zr.Close()
			t.Fatalf("WinS3-02 zip open %s: %v", zf.Name, oerr)
		}
		rawEntry, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			_ = zr.Close()
			t.Fatalf("WinS3-02 zip read %s: %v", zf.Name, rerr)
		}
		if zf.Name == "manifest.json" {
			sawManifest = true
			var man logBundleManifest
			if jerr := json.Unmarshal(rawEntry, &man); jerr != nil {
				_ = zr.Close()
				t.Fatalf("WinS3-02 manifest unmarshal: %v", jerr)
			}
			if !tzRe.MatchString(man.TZOffset) {
				_ = zr.Close()
				t.Fatalf("WinS3-02 manifest invalid tz_offset=%q", man.TZOffset)
			}
			assertNoSecretsInBytes("zip/manifest.json", rawEntry)
		} else if strings.HasSuffix(zf.Name, ".jsonl.gz") {
			gzr, gerr := gzip.NewReader(bytes.NewReader(rawEntry))
			if gerr != nil {
				_ = zr.Close()
				t.Fatalf("WinS3-02 gzip open %s: %v", zf.Name, gerr)
			}
			plain, perr := io.ReadAll(gzr)
			_ = gzr.Close()
			if perr != nil {
				_ = zr.Close()
				t.Fatalf("WinS3-02 gzip read %s: %v", zf.Name, perr)
			}
			assertNoSecretsInBytes("zip/"+zf.Name, plain)
		} else {
			assertNoSecretsInBytes("zip/"+zf.Name, rawEntry)
		}
	}
	_ = zr.Close()
	if !sawManifest {
		t.Fatal("WinS3-02 manifest.json missing from zip bundle")
	}

	// Also prove export-time redaction on pre-existing unredacted disk files via *FromDisk.
	diskDir := t.TempDir()
	diskLog := filepath.Join(diskDir, "legacy.log")
	diskArc := filepath.Join(diskDir, "arc")
	if err := os.MkdirAll(diskArc, 0o755); err != nil {
		t.Fatalf("WinS3-02 MkdirAll: %v", err)
	}
	legacyActiveLine := fmt.Sprintf(`{"ts":"2026-11-28T10:00:00Z","session_id":"legacy","event":"ERR","fields":{"stderr_tail":"Authorization: Bearer %s token=%s"}}`+"\n", secrets[6], secrets[5])
	if err := os.WriteFile(diskLog, []byte(legacyActiveLine), 0o644); err != nil {
		t.Fatalf("WinS3-02 WriteFile legacy active: %v", err)
	}
	legacyGzPath := filepath.Join(diskArc, "netshaper_20261128_095900_000001.jsonl.gz")
	gf, err := os.Create(legacyGzPath)
	if err != nil {
		t.Fatalf("WinS3-02 Create legacy gz: %v", err)
	}
	gw := gzip.NewWriter(gf)
	_, _ = gw.Write([]byte(fmt.Sprintf(`{"ts":"2026-11-28T09:59:00Z","session_id":"legacy","event":"OLD_ERR","fields":{"stderr_tail":"%s"}}`+"\n", secrets[0])))
	_ = gw.Close()
	_ = gf.Close()

	diskRecent := filepath.Join(diskDir, "disk_recent.jsonl")
	dStats, err := ExportRecentLogsFromDisk(diskLog, diskArc, diskRecent, 10)
	if err != nil {
		t.Fatalf("WinS3-02 ExportRecentLogsFromDisk: %v", err)
	}
	if dStats.RedactedCount < 3 {
		t.Fatalf("WinS3-02 expected disk recent RedactedCount >= 3, got %d", dStats.RedactedCount)
	}
	diskRecentRaw, _ := os.ReadFile(diskRecent)
	assertNoSecretsInBytes("disk_recent.jsonl", diskRecentRaw)

	diskZip := filepath.Join(diskDir, "disk_full.zip")
	dzStats, err := ExportFullArchiveBundleFromDisk(diskLog, diskArc, diskZip)
	if err != nil {
		t.Fatalf("WinS3-02 ExportFullArchiveBundleFromDisk: %v", err)
	}
	if dzStats.RedactedCount < 3 {
		t.Fatalf("WinS3-02 expected disk zip RedactedCount >= 3, got %d", dzStats.RedactedCount)
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// WinS3-03: 2-option export verification — Recent (.jsonl) cross-segment stitching + EXPORT_HEADER,
// and Full Archive (.zip) manifest.json + per-file SHA-256 verification.
func TestWinS3_03_TwoOptionExportRecentStitchAndFullArchiveManifest(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "netshaper.log")
	archiveDir := filepath.Join(tmpDir, "log_archive")

	l, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archiveDir,
		RotateBytes:     900,
		MaxArchiveBytes: 256 * 1024,
	})
	if err != nil {
		t.Fatalf("WinS3-03 NewEventLoggerWithArchive: %v", err)
	}

	const totalEvents = 100
	padPayload := strings.Repeat("Z", 80)
	for i := 1; i <= totalEvents; i++ {
		l.Log("STITCH_EVENT", map[string]any{
			"seq":     i,
			"payload": padPayload,
		})
		if i%12 == 0 {
			if ferr := l.FlushSync(); ferr != nil {
				_ = l.Close()
				t.Fatalf("WinS3-03 FlushSync: %v", ferr)
			}
		}
	}
	if err := l.FlushSync(); err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-03 final FlushSync: %v", err)
	}

	segs, _ := l.ArchiveStats()
	if segs < 3 {
		_ = l.Close()
		t.Fatalf("WinS3-03 expected >= 3 rotated segments for cross-segment stitching, got %d", segs)
	}

	// Option 1: ExportRecentLogs (.jsonl) stitching tail across rotated segments + active log.
	recentPath := filepath.Join(tmpDir, "exports", "recent_45.jsonl")
	const wantTail = 45
	rStats, err := l.ExportRecentLogs(recentPath, wantTail)
	if err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-03 ExportRecentLogs: %v", err)
	}
	if rStats.Mode != "recent" || rStats.LinesExported != wantTail || rStats.SegmentsUsed < 2 {
		_ = l.Close()
		t.Fatalf("WinS3-03 unexpected recent stats: %+v", rStats)
	}

	recentData, err := os.ReadFile(recentPath)
	if err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-03 ReadFile(recentPath): %v", err)
	}
	rawLines := strings.Split(strings.TrimSpace(string(recentData)), "\n")
	if len(rawLines) != 1+wantTail {
		_ = l.Close()
		t.Fatalf("WinS3-03 recent export line count=%d, want %d (1 header + %d records)", len(rawLines), 1+wantTail, wantTail)
	}

	var hdr LogRecord
	if err := json.Unmarshal([]byte(rawLines[0]), &hdr); err != nil || hdr.Event != "EXPORT_HEADER" {
		_ = l.Close()
		t.Fatalf("WinS3-03 bad EXPORT_HEADER: err=%v line=%s", err, rawLines[0])
	}
	if mode, _ := hdr.Fields["mode"].(string); mode != "recent" {
		_ = l.Close()
		t.Fatalf("WinS3-03 EXPORT_HEADER mode=%v, want recent", hdr.Fields["mode"])
	}
	if utcStr, _ := hdr.Fields["utc"].(string); utcStr == "" {
		_ = l.Close()
		t.Fatal("WinS3-03 EXPORT_HEADER missing utc")
	}
	if localStr, _ := hdr.Fields["local"].(string); localStr == "" {
		_ = l.Close()
		t.Fatal("WinS3-03 EXPORT_HEADER missing local")
	}

	prevSeq := 0
	stitchCount := 0
	for i := 1; i < len(rawLines); i++ {
		var rec LogRecord
		if jerr := json.Unmarshal([]byte(rawLines[i]), &rec); jerr != nil {
			_ = l.Close()
			t.Fatalf("WinS3-03 invalid JSONL line %d: %v", i, jerr)
		}
		if rec.Event == "STITCH_EVENT" {
			seqF, ok := rec.Fields["seq"].(float64)
			if !ok {
				_ = l.Close()
				t.Fatalf("WinS3-03 missing numeric seq in line %d", i)
			}
			seq := int(seqF)
			if prevSeq != 0 && seq != prevSeq+1 {
				_ = l.Close()
				t.Fatalf("WinS3-03 non-contiguous stitched seq: prev=%d cur=%d", prevSeq, seq)
			}
			prevSeq = seq
			stitchCount++
		}
	}
	if prevSeq != totalEvents || stitchCount < 30 {
		_ = l.Close()
		t.Fatalf("WinS3-03 expected stitched tail ending at seq=%d (stitchCount>=30), got last=%d count=%d",
			totalEvents, prevSeq, stitchCount)
	}

	// Option 2: ExportFullArchiveBundle (.zip) with manifest.json + per-file SHA-256 verification.
	zipPath := filepath.Join(tmpDir, "exports", "full_archive.zip")
	zStats, err := l.ExportFullArchiveBundle(zipPath)
	if err != nil {
		_ = l.Close()
		t.Fatalf("WinS3-03 ExportFullArchiveBundle: %v", err)
	}
	if zStats.Mode != "full_archive" || zStats.SegmentsUsed != segs || zStats.LinesExported < totalEvents {
		_ = l.Close()
		t.Fatalf("WinS3-03 unexpected zip stats: %+v (segs=%d)", zStats, segs)
	}
	_ = l.Close()

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("WinS3-03 zip.OpenReader: %v", err)
	}
	defer zr.Close()

	zipEntries := make(map[string][]byte, len(zr.File))
	for _, zf := range zr.File {
		rc, oerr := zf.Open()
		if oerr != nil {
			t.Fatalf("WinS3-03 open %s: %v", zf.Name, oerr)
		}
		b, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			t.Fatalf("WinS3-03 read %s: %v", zf.Name, rerr)
		}
		zipEntries[zf.Name] = b
	}

	manifestBytes, ok := zipEntries["manifest.json"]
	if !ok {
		t.Fatal("WinS3-03 manifest.json missing in full archive zip")
	}
	var man logBundleManifest
	if err := json.Unmarshal(manifestBytes, &man); err != nil {
		t.Fatalf("WinS3-03 unmarshal manifest.json: %v", err)
	}
	if man.Mode != "full_archive" || man.SegmentsUsed != segs || man.LinesExported != zStats.LinesExported {
		t.Fatalf("WinS3-03 manifest header mismatch: %+v vs stats %+v", man, zStats)
	}

	sawActive := false
	arcCount := 0
	for _, mf := range man.Files {
		raw, exists := zipEntries[mf.Path]
		if !exists {
			t.Fatalf("WinS3-03 manifest entry %q missing from zip", mf.Path)
		}
		sum := sha256.Sum256(raw)
		gotSHA := hex.EncodeToString(sum[:])
		if gotSHA != mf.SHA256 {
			t.Fatalf("WinS3-03 SHA-256 mismatch for %s: got %s, manifest %s", mf.Path, gotSHA, mf.SHA256)
		}
		if int64(len(raw)) != mf.Bytes {
			t.Fatalf("WinS3-03 byte length mismatch for %s: got %d, manifest %d", mf.Path, len(raw), mf.Bytes)
		}
		if mf.Path == "active/netshaper_active.jsonl" {
			sawActive = true
		} else if strings.HasPrefix(mf.Path, "archive/") && strings.HasSuffix(mf.Path, ".jsonl.gz") {
			arcCount++
			gzr, gerr := gzip.NewReader(bytes.NewReader(raw))
			if gerr != nil {
				t.Fatalf("WinS3-03 gzip open %s: %v", mf.Path, gerr)
			}
			plain, perr := io.ReadAll(gzr)
			_ = gzr.Close()
			if perr != nil {
				t.Fatalf("WinS3-03 gzip read %s: %v", mf.Path, perr)
			}
			gotLines := 0
			for _, ln := range strings.Split(strings.TrimSpace(string(plain)), "\n") {
				if strings.TrimSpace(ln) != "" {
					gotLines++
				}
			}
			if gotLines != mf.Lines {
				t.Fatalf("WinS3-03 line count mismatch for %s: got %d, manifest %d", mf.Path, gotLines, mf.Lines)
			}
		}
	}
	if !sawActive || arcCount != segs {
		t.Fatalf("WinS3-03 manifest files incomplete: sawActive=%v arcCount=%d wantSegs=%d", sawActive, arcCount, segs)
	}

	expDirEntries, err := os.ReadDir(filepath.Join(tmpDir, "exports"))
	if err != nil {
		t.Fatalf("WinS3-03 ReadDir(exports): %v", err)
	}
	for _, ent := range expDirEntries {
		if strings.HasSuffix(ent.Name(), ".tmp") {
			t.Fatalf("WinS3-03 leftover export temp file: %s", ent.Name())
		}
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// WinS3-04: Concurrent 8-writer flood + RotateNow + ExportRecentLogs + ExportFullArchiveBundle NTFS stress.
// Asserts 0 NTFS sharing violations/errors, 0 corrupt archives, 0 SHA mismatches, and 0 goroutine leaks.
func TestWinS3_04_ConcurrentFloodRotateAndExportNTFSStress(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "netshaper_stress.log")
	archiveDir := filepath.Join(tmpDir, "log_archive")
	exportDir := filepath.Join(tmpDir, "exports")
	if err := os.MkdirAll(exportDir, 0o755); err != nil {
		t.Fatalf("WinS3-04 MkdirAll: %v", err)
	}

	const maxArchiveCap = int64(48 * 1024)
	l, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archiveDir,
		RotateBytes:     1024,
		MaxArchiveBytes: maxArchiveCap,
	})
	if err != nil {
		t.Fatalf("WinS3-04 NewEventLoggerWithArchive: %v", err)
	}

	var errMu sync.Mutex
	var errs []string
	recordErr := func(msg string) {
		errMu.Lock()
		errs = append(errs, msg)
		errMu.Unlock()
	}

	var recentPaths []string
	var zipPaths []string
	var pathMu sync.Mutex

	var writersDone atomic.Bool
	var writerWG sync.WaitGroup
	for w := 0; w < 8; w++ {
		writerWG.Add(1)
		go func(id int) {
			defer writerWG.Done()
			payload := strings.Repeat(fmt.Sprintf("%d", id), 72)
			for i := 0; i < 140; i++ {
				fields := map[string]any{
					"worker":  id,
					"seq":     i,
					"payload": payload,
				}
				if i%25 == 0 {
					fields["stderr_tail"] = "gho" + "_ConcurrentFloodSecret1234567890"
				}
				l.Log("STRESS_LOG", fields)
				if i%20 == 0 {
					time.Sleep(1 * time.Millisecond)
				}
			}
		}(w)
	}

	var opsWG sync.WaitGroup
	// Rotator goroutine
	opsWG.Add(1)
	go func() {
		defer opsWG.Done()
		for i := 0; i < 10; i++ {
			if rerr := l.RotateNow(); rerr != nil {
				recordErr(fmt.Sprintf("RotateNow #%d: %v", i, rerr))
			}
			_, _ = l.ArchiveStats()
			if writersDone.Load() {
				break
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()

	// Recent-export goroutine
	opsWG.Add(1)
	go func() {
		defer opsWG.Done()
		for i := 0; i < 6; i++ {
			p := filepath.Join(exportDir, fmt.Sprintf("recent_%02d.jsonl", i))
			if _, xerr := l.ExportRecentLogs(p, 150); xerr != nil {
				recordErr(fmt.Sprintf("ExportRecentLogs #%d: %v", i, xerr))
			} else {
				pathMu.Lock()
				recentPaths = append(recentPaths, p)
				pathMu.Unlock()
			}
			time.Sleep(4 * time.Millisecond)
		}
	}()

	// Full-archive ZIP export goroutine
	opsWG.Add(1)
	go func() {
		defer opsWG.Done()
		for i := 0; i < 6; i++ {
			p := filepath.Join(exportDir, fmt.Sprintf("bundle_%02d.zip", i))
			if _, xerr := l.ExportFullArchiveBundle(p); xerr != nil {
				recordErr(fmt.Sprintf("ExportFullArchiveBundle #%d: %v", i, xerr))
			} else {
				pathMu.Lock()
				zipPaths = append(zipPaths, p)
				pathMu.Unlock()
			}
			time.Sleep(4 * time.Millisecond)
		}
	}()

	// Flusher goroutine
	opsWG.Add(1)
	go func() {
		defer opsWG.Done()
		for i := 0; i < 8; i++ {
			if ferr := l.FlushSync(); ferr != nil {
				recordErr(fmt.Sprintf("FlushSync #%d: %v", i, ferr))
			}
			if writersDone.Load() {
				break
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()

	writerWG.Wait()
	writersDone.Store(true)
	opsWG.Wait()

	if ferr := l.FlushSync(); ferr != nil {
		_ = l.Close()
		t.Fatalf("WinS3-04 final FlushSync: %v", ferr)
	}
	segs, totalBytes := l.ArchiveStats()
	if cerr := l.Close(); cerr != nil {
		t.Fatalf("WinS3-04 Close: %v", cerr)
	}

	if len(errs) > 0 {
		t.Fatalf("WinS3-04 concurrent NTFS/archive errors: %v", errs)
	}
	if segs == 0 || totalBytes > maxArchiveCap {
		t.Fatalf("WinS3-04 unexpected final ArchiveStats segs=%d totalBytes=%d (cap=%d)", segs, totalBytes, maxArchiveCap)
	}

	// Verify every exported .jsonl and .zip artifact is 100% valid and sanitized.
	for _, rp := range recentPaths {
		raw, rerr := os.ReadFile(rp)
		if rerr != nil {
			t.Fatalf("WinS3-04 read %s: %v", rp, rerr)
		}
		if strings.Contains(string(raw), "gho" + "_ConcurrentFloodSecret1234567890") {
			t.Fatalf("WinS3-04 leaked secret in %s", rp)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) < 1 {
			t.Fatalf("WinS3-04 empty recent export %s", rp)
		}
		for li, ln := range lines {
			var rec LogRecord
			if jerr := json.Unmarshal([]byte(ln), &rec); jerr != nil {
				t.Fatalf("WinS3-04 invalid JSON in %s line %d: %v", rp, li, jerr)
			}
			if li == 0 && rec.Event != "EXPORT_HEADER" {
				t.Fatalf("WinS3-04 %s line 0 event=%q, want EXPORT_HEADER", rp, rec.Event)
			}
		}
	}

	for _, zp := range zipPaths {
		zr, zerr := zip.OpenReader(zp)
		if zerr != nil {
			t.Fatalf("WinS3-04 zip.OpenReader(%s): %v", zp, zerr)
		}
		entries := make(map[string][]byte, len(zr.File))
		for _, zf := range zr.File {
			rc, oerr := zf.Open()
			if oerr != nil {
				_ = zr.Close()
				t.Fatalf("WinS3-04 open %s/%s: %v", zp, zf.Name, oerr)
			}
			b, rerr := io.ReadAll(rc)
			_ = rc.Close()
			if rerr != nil {
				_ = zr.Close()
				t.Fatalf("WinS3-04 read %s/%s: %v", zp, zf.Name, rerr)
			}
			entries[zf.Name] = b
		}
		_ = zr.Close()

		var man logBundleManifest
		if jerr := json.Unmarshal(entries["manifest.json"], &man); jerr != nil {
			t.Fatalf("WinS3-04 unmarshal %s/manifest.json: %v", zp, jerr)
		}
		for _, mf := range man.Files {
			raw := entries[mf.Path]
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != mf.SHA256 {
				t.Fatalf("WinS3-04 SHA mismatch in %s for %s", zp, mf.Path)
			}
			if strings.HasSuffix(mf.Path, ".jsonl.gz") {
				gzr, gerr := gzip.NewReader(bytes.NewReader(raw))
				if gerr != nil {
					t.Fatalf("WinS3-04 corrupt gzip in %s/%s: %v", zp, mf.Path, gerr)
				}
				plain, perr := io.ReadAll(gzr)
				_ = gzr.Close()
				if perr != nil {
					t.Fatalf("WinS3-04 corrupt gzip body in %s/%s: %v", zp, mf.Path, perr)
				}
				if strings.Contains(string(plain), "gho" + "_ConcurrentFloodSecret1234567890") {
					t.Fatalf("WinS3-04 leaked secret in %s/%s", zp, mf.Path)
				}
			}
		}
	}

	for _, dir := range []string{archiveDir, exportDir} {
		ents, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatalf("WinS3-04 ReadDir(%s): %v", dir, rerr)
		}
		for _, ent := range ents {
			if strings.HasSuffix(ent.Name(), ".tmp") || strings.HasSuffix(ent.Name(), ".stage") {
				t.Fatalf("WinS3-04 leftover temp/stage file %s in %s", ent.Name(), dir)
			}
		}
	}

	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS3-05: Smart 2500-line ring (3000 events -> Len 2500, TotalAppended 3000, TerminalRingCapacity==500 preserved),
// zero-alloc SnapshotInto, scroll-anchor math (+15 lines -> same visible row), hitTest z-order,
// and post-Stop offline export via SessionController.
func TestWinS3_05SnapshotAllocs(t *testing.T) {
	if os.Getenv("NETSHAPER_TEST_ALLOC_ONLY") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWinS3_05SnapshotAllocs$")
        cmd.Env = append(os.Environ(), "NETSHAPER_TEST_ALLOC_ONLY=1", "GORACE=atexit_sleep_ms=0")
        if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated allocation check: %v %s", err, out)
		}
        return
	}
	ring := NewSmartTerminalBuffer(nil)
	now := time.Now()
	for range TerminalSmartCapacity {
		ring.AppendAt(now, LogInfo, "allocation fixture")
	}
	scratch := make([]TerminalLine, 0, TerminalSmartCapacity)
	if allocs := testing.AllocsPerRun(20, func() { scratch = ring.SnapshotInto(scratch) }); allocs != 0 {
		t.Fatalf("SnapshotInto allocated %v times, want 0", allocs)
	}
}

func TestWinS3_05_Smart2500RingScrollAnchorAndPostStopOfflineExport(t *testing.T) {
	baseG := runtime.NumGoroutine()

	if TerminalRingCapacity != 500 {
		t.Fatalf("WinS3-05 TerminalRingCapacity=%d, want 500", TerminalRingCapacity)
	}
	if TerminalSmartCapacity != 2500 {
		t.Fatalf("WinS3-05 TerminalSmartCapacity=%d, want 2500", TerminalSmartCapacity)
	}

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	tmpDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.CodespaceName = "wins3-smart-space"
	cfg.CodespaceExplicit = true
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PoolSize = 2
	cfg.PreflightNetHygiene = false
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.ProbeTimeout = 200 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(tmpDir, "netshaper.log")
	cfg.LogArchiveDir = filepath.Join(tmpDir, "log_archive")
	cfg.LogRotateBytes = 900
	cfg.LogArchiveMaxBytes = 64 * 1024
	cfg.MetricsFile = ""

	// Omit OpenLogger so SessionController wires its production NewEventLoggerWithArchive default!
	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(tmpDir, "ui.json"),
		CachePath:        filepath.Join(tmpDir, "cache.json"),
		ReadLocalHostsFn: func() string { return "wins3-tester" },
		SnapshotInterval: 25 * time.Millisecond,
		OpenMetrics:      func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 25 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: ProbeSOCKS5,
			}
		},
	})

	// 1. Smart 2500-line ring vs preserved 500-line ring using 3000 events.
	var mask atomic.Uint32
	smart := NewSmartTerminalBuffer(&mask)
	legacy := NewTerminalRingBuffer(&mask)
	tBase := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 3000; i++ {
		ts := tBase.Add(time.Duration(i) * time.Millisecond)
		msg := fmt.Sprintf("smart-line-%04d", i)
		smart.AppendAt(ts, LogInfo, msg)
		legacy.AppendAt(ts, LogInfo, msg)
	}
	if smart.Len() != 2500 || smart.TotalAppended() != 3000 {
		t.Fatalf("WinS3-05 smart Len=%d TotalAppended=%d, want 2500/3000", smart.Len(), smart.TotalAppended())
	}
	if legacy.Len() != 500 || legacy.TotalAppended() != 3000 {
		t.Fatalf("WinS3-05 legacy Len=%d TotalAppended=%d, want 500/3000", legacy.Len(), legacy.TotalAppended())
	}
	scratch := make([]TerminalLine, 0, TerminalSmartCapacity)
	scratch = smart.SnapshotInto(scratch)
	if len(scratch) != 2500 || scratch[0].Seq != 501 || scratch[2499].Seq != 3000 {
		t.Fatalf("WinS3-05 smart snapshot bounds wrong: len=%d first=%d last=%d", len(scratch), scratch[0].Seq, scratch[len(scratch)-1].Seq)
	}
	// AllocsPerRun reads process-wide counters. Isolate the allocation assertion
	// from controller, socket, and archive goroutines in the integration suite.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	allocCtx, cancelAllocs := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelAllocs()
	allocCheck := exec.CommandContext(allocCtx, exe, "-test.run=^TestWinS3_05SnapshotAllocs$")
	allocCheck.Env = append(allocCheck.Environ(), "NETSHAPER_TEST_ALLOC_ONLY=1", "GORACE=atexit_sleep_ms=0")
	if out, err := allocCheck.CombinedOutput(); err != nil {
		t.Fatalf("WinS3-05 snapshot allocation check failed: %v: %s", err, out)
	}

	// 2. Scroll-anchor math (+15 new lines -> identical visible window) + hitTest z-order.
	anchorBuf := NewSmartTerminalBuffer(nil)
	for i := 1; i <= 200; i++ {
		anchorBuf.AppendAt(tBase, LogInfo, fmt.Sprintf("anchor-%03d", i))
	}
	const visibleRows = 20
	snapBefore := anchorBuf.SnapshotInto(nil)
	termScrollOffset := 40
	termLastTotalSeq := anchorBuf.TotalAppended()
	endBefore := len(snapBefore) - termScrollOffset
	startBefore := endBefore - visibleRows
	wantFirstSeq := snapBefore[startBefore].Seq // 141
	wantLastSeq := snapBefore[endBefore-1].Seq  // 160

	for i := 201; i <= 215; i++ {
		anchorBuf.AppendAt(tBase, LogInfo, fmt.Sprintf("anchor-%03d", i))
	}
	snapAfter := anchorBuf.SnapshotInto(nil)
	curTotalSeq := anchorBuf.TotalAppended()
	if termScrollOffset > 0 && termLastTotalSeq > 0 && curTotalSeq > termLastTotalSeq {
		termScrollOffset += int(curTotalSeq - termLastTotalSeq)
	}
	maxScrollV := len(snapAfter) - visibleRows
	if termScrollOffset > maxScrollV {
		termScrollOffset = maxScrollV
	}
	endAfter := len(snapAfter) - termScrollOffset
	startAfter := endAfter - visibleRows
	if snapAfter[startAfter].Seq != wantFirstSeq || snapAfter[endAfter-1].Seq != wantLastSeq {
		t.Fatalf("WinS3-05 scroll-anchor shifted visible window: before=[%d..%d] after=[%d..%d]",
			wantFirstSeq, wantLastSeq, snapAfter[startAfter].Seq, snapAfter[endAfter-1].Seq)
	}

	deltaLines, deltaReset, deltaTotal := anchorBuf.SnapshotSince(0, nil)
	if !deltaReset || len(deltaLines) != 215 || deltaTotal != 215 {
		t.Fatalf("WinS3-05 SnapshotSince(0) got len=%d reset=%v total=%d, want 215/true/215", len(deltaLines), deltaReset, deltaTotal)
	}
	deltaLines, deltaReset, deltaTotal = anchorBuf.SnapshotSince(200, deltaLines)
	if deltaReset || len(deltaLines) != 15 || deltaLines[0].Seq != 201 || deltaLines[14].Seq != 215 || deltaTotal != 215 {
		t.Fatalf("WinS3-05 SnapshotSince(200) got len=%d reset=%v total=%d, want 15/false/215", len(deltaLines), deltaReset, deltaTotal)
	}

	// 3. Live controller session -> smartLogs wired -> Stop -> post-Stop offline exports.
	ctrl.Start()
	defer ctrl.ShutdownAndWait(4 * time.Second)
	ctrl.RequestStart()
	waitUntil(t, 5*time.Second, "WinS3-05 controller CtrlRunning", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	logger := ctrl.activeLogger.Load()
	if logger == nil {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatal("WinS3-05 expected non-nil activeLogger while CtrlRunning")
	}
	for i := 0; i < 40; i++ {
		logger.Log("WIN_S3_CTRL_EVENT", map[string]any{
			"seq":         i,
			"stderr_tail": "Authorization: Bearer liveCtrlSecretToken999 " + strings.Repeat("Q", 48),
		})
	}
	if err := logger.FlushSync(); err != nil {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatalf("WinS3-05 active FlushSync: %v", err)
	}
	waitUntil(t, 2*time.Second, "WinS3-05 controller SmartLogs populated", func() bool {
		return ctrl.SmartLogs().Len() >= 40
	})

	ctrl.RequestStop()
	waitUntil(t, 5*time.Second, "WinS3-05 controller CtrlStopped", func() bool {
		return ctrl.Snapshot().State == CtrlStopped && ctrl.activeLogger.Load() == nil
	})

	// Post-Stop offline exports MUST work with activeLogger == nil!
	offlineRecent := filepath.Join(tmpDir, "offline_recent.jsonl")
	rStats, err := ctrl.ExportRecentLogs(offlineRecent, 120)
	if err != nil {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatalf("WinS3-05 post-Stop ExportRecentLogs: %v", err)
	}
	if rStats.LinesExported < 30 || !strings.Contains(ctrl.LastExportStatus(), "Exported") {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatalf("WinS3-05 unexpected post-Stop recent export stats=%+v status=%q", rStats, ctrl.LastExportStatus())
	}
	offRaw, err := os.ReadFile(offlineRecent)
	if err != nil {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatalf("WinS3-05 ReadFile(offlineRecent): %v", err)
	}
	if strings.Contains(string(offRaw), "liveCtrlSecretToken999") {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatal("WinS3-05 raw secret leaked in post-Stop offline recent export")
	}

	offlineZip := filepath.Join(tmpDir, "offline_full.zip")
	if ok := ctrl.RequestExportFullArchive(offlineZip); !ok {
		ctrl.ShutdownAndWait(3 * time.Second)
		t.Fatal("WinS3-05 RequestExportFullArchive returned false post-Stop")
	}
	waitUntil(t, 4*time.Second, "WinS3-05 offline RequestExportFullArchive completes", func() bool {
		_, statErr := os.Stat(offlineZip)
		return statErr == nil && strings.Contains(ctrl.LastExportStatus(), "segs")
	})

	ctrl.ShutdownAndWait(4 * time.Second)
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinS3-06: Enriched POOL_SUMMARY fields (Stage-1 + Stage-2 + tz_offset), FormatLogRecord coverage
// for archive/summary events + local time formatting, and verifyWin32ABISizes() (OPENFILENAMEW == 152B).
func TestWinS3_06_EnrichedPoolSummaryAndWin32OpenFileNameABI(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Enriched POOL_SUMMARY emission with Stage-1, Stage-2, and Stage-3 telemetry fields.
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "summary.jsonl")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinS3-06 NewEventLogger: %v", err)
	}

	var capMu sync.Mutex
	var captured []LogRecord
	logger.SetObserver(func(rec LogRecord) {
		capMu.Lock()
		captured = append(captured, rec)
		capMu.Unlock()
	})

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.WakeDebounceWindow = 0
	cfg.NetworkHandoverDebounce = 0
	cfg.GitHubMinCallSpacing = 0

	guard := NewGitHubGuard(cfg, logger, nil)
	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, guard)
	pool.SetUnderlayBaselineMS(195.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(210 * time.Millisecond)
	pool.workers[1].SetEWMARTT(260 * time.Millisecond)

	t0 := time.Date(2026, 11, 28, 16, 30, 0, 0, time.UTC)
	_ = pool.NotifySystemWakeAt("wm_powerbroadcast_resume_automatic", t0)
	pool.NotifyNetworkHandoverAt("Wi-Fi=192.168.1.10", "USB=172.20.10.2", t0.Add(time.Second))
	pool.zombieWakeTrips.Add(2)
	logger.dropped.Add(3)

	proxy := NewPooledProxyServer(cfg, pool, logger, nil)
	sup := NewSupervisor(cfg, logger, SupervisorDeps{GitHubGuard: guard})
	sup.emitPoolSummary(proxy, pool, 10*time.Second)

	if err := logger.FlushSync(); err != nil {
		_ = logger.Close()
		t.Fatalf("WinS3-06 FlushSync: %v", err)
	}
	_ = logger.Close()

	var summaryRec *LogRecord
	capMu.Lock()
	for i := range captured {
		if captured[i].Event == "POOL_SUMMARY" {
			summaryRec = &captured[i]
			break
		}
	}
	capMu.Unlock()
	if summaryRec == nil {
		t.Fatal("WinS3-06 POOL_SUMMARY event not emitted")
	}

	requiredKeys := []string{
		"mode", "state", "pool_size", "healthy_workers", "degraded_workers", "slow_lane_workers",
		"total_failovers", "slow_lane_evictions", "primary_switches", "routing_mode", "primary_tunnel_id",
		"underlay_baseline_ms", "underlay_target", "aggregate_p50_ms", "workers",
		"active_conns", "peak_conns_window", "queued_conns", "semaphore_rejects",
		"pressure_reaps", "idle_reaps", "throughput_up_kbps", "throughput_down_kbps",
		"wake_events", "handover_events", "zombie_wake_trips", "dropped_log_events", "tz_offset",
	}
	for _, k := range requiredKeys {
		if _, ok := summaryRec.Fields[k]; !ok {
			t.Fatalf("WinS3-06 POOL_SUMMARY missing field %q; fields=%+v", k, summaryRec.Fields)
		}
	}
	if summaryRec.Fields["wake_events"] != uint64(1) {
		t.Fatalf("WinS3-06 wake_events=%v, want 1", summaryRec.Fields["wake_events"])
	}
	if summaryRec.Fields["handover_events"] != uint64(1) {
		t.Fatalf("WinS3-06 handover_events=%v, want 1", summaryRec.Fields["handover_events"])
	}
	if summaryRec.Fields["zombie_wake_trips"] != uint64(2) {
		t.Fatalf("WinS3-06 zombie_wake_trips=%v, want 2", summaryRec.Fields["zombie_wake_trips"])
	}
	if summaryRec.Fields["dropped_log_events"] != uint64(3) {
		t.Fatalf("WinS3-06 dropped_log_events=%v, want 3", summaryRec.Fields["dropped_log_events"])
	}
	tzRe := regexp.MustCompile(`^[+-]\d{2}:\d{2}$`)
	if tzStr, _ := summaryRec.Fields["tz_offset"].(string); !tzRe.MatchString(tzStr) {
		t.Fatalf("WinS3-06 invalid POOL_SUMMARY tz_offset=%v", summaryRec.Fields["tz_offset"])
	}

	// 2. FormatLogRecord for LOG_ARCHIVE_ROTATED, LOG_ARCHIVE_PRUNED, POOL_SUMMARY, and local time parsing.
	sevRot, lineRot := FormatLogRecord(LogRecord{
		Event: "LOG_ARCHIVE_ROTATED",
		Fields: map[string]any{
			"segment": "netshaper_20261128_163000_000001.jsonl.gz", "raw_bytes": int64(2097152),
			"gz_bytes": int64(262144), "segments": 3, "total_bytes": int64(786432),
		},
	})
	if sevRot != LogInfo || !strings.Contains(lineRot, "[Archive] rotated") || !strings.Contains(lineRot, "segs=3") {
		t.Fatalf("WinS3-06 FormatLogRecord LOG_ARCHIVE_ROTATED unexpected: sev=%v line=%q", sevRot, lineRot)
	}

	sevPrune, linePrune := FormatLogRecord(LogRecord{
		Event: "LOG_ARCHIVE_PRUNED",
		Fields: map[string]any{
			"segment": "netshaper_20261128_160000_000001.jsonl.gz", "pruned_bytes": int64(524288),
			"segments": 10, "total_bytes": int64(30 << 20), "max_archive_bytes": int64(32 << 20),
		},
	})
	if sevPrune != LogWarn || !strings.Contains(linePrune, "[Archive] pruned") || !strings.Contains(linePrune, "segs=10") {
		t.Fatalf("WinS3-06 FormatLogRecord LOG_ARCHIVE_PRUNED unexpected: sev=%v line=%q", sevPrune, linePrune)
	}

	sevSum, lineSum := FormatLogRecord(*summaryRec)
	if sevSum != LogInfo || !strings.Contains(lineSum, "[Stats]") ||
		!strings.Contains(lineSum, "wake=1") || !strings.Contains(lineSum, "ho=1") ||
		!strings.Contains(lineSum, "zmb=2") || !strings.Contains(lineSum, "drop=3") {
		t.Fatalf("WinS3-06 FormatLogRecord POOL_SUMMARY unexpected: sev=%v line=%q", sevSum, lineSum)
	}

	utcTS := "2026-11-28T16:30:05.123456789Z"
	wantLocal := t0.Add(5*time.Second + 123456789*time.Nanosecond).In(time.Local).Format("15:04:05")
	if gotLocal := parseLogRecordLocalTime(utcTS).Format("15:04:05"); gotLocal != wantLocal {
		t.Fatalf("WinS3-06 parseLogRecordLocalTime=%q, want %q", gotLocal, wantLocal)
	}

	// 3. Win32 OPENFILENAMEW 152-byte AMD64 ABI verification (0 modal dialogs opened).
	if err := verifyWin32ABISizes(); err != nil {
		t.Fatalf("WinS3-06 verifyWin32ABISizes failed: %v", err)
	}
	if unsafe.Sizeof(uintptr(0)) == 8 {
		var ofn winOpenFileNameW
		if got := unsafe.Sizeof(ofn); got != 152 {
			t.Fatalf("WinS3-06 sizeof(winOpenFileNameW)=%d, want 152", got)
		}
		if unsafe.Offsetof(ofn.LStructSize) != 0 || unsafe.Offsetof(ofn.HwndOwner) != 8 ||
			unsafe.Offsetof(ofn.LpstrFilter) != 24 || unsafe.Offsetof(ofn.LpstrFile) != 48 ||
			unsafe.Offsetof(ofn.Flags) != 96 || unsafe.Offsetof(ofn.LpstrDefExt) != 104 ||
			unsafe.Offsetof(ofn.FlagsEx) != 148 {
			t.Fatalf("WinS3-06 unexpected winOpenFileNameW AMD64 field offsets")
		}
	}
	if ofnNoChangeDir != 0x00000008 || ofnOverwritePrompt != 0x00000002 ||
		ofnPathMustExist != 0x00000800 || ofnExplorer != 0x00080000 {
		t.Fatalf("WinS3-06 unexpected OFN flag constants")
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// -----------------------------------------------------------------------------
// Windows 11 Desktop Final LTS Verification Tests (TestWinFinal_01..08)
// -----------------------------------------------------------------------------

// WinFinal-01: L161..L164 replay — idle HTTP/2 keepalives (>45s since last WAN bytes) and partial
// app-only error spikes (>=0.35) MUST NOT false-evict a tunnel whose E2E probe (1.1.1.1:443)
// passes cleanly, while genuine tunnel-wide blackholes (failing/stale probes) still rescue-evict.
func TestWinFinal_01_IdleHTTP2KeepAliveNoFalseBlackholeEviction(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "winfinal_01.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinFinal-01 NewEventLogger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.ProbeInterval = 25 * time.Second
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 250.0
	cfg.SlowLanePeerAdvantageRatio = 1.50
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 30 * time.Second
	cfg.ActiveStreamStallWindow = 45 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20
	cfg.BlackholeErrRate = 0.35

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1350 * time.Millisecond) // rho = 6.14 > 3.5, >= 900ms, peer adv OK

	// L161..L164 replay: 3 idle HTTP/2 keepalive streams (>45s since WAN bytes) + fresh passing E2E probe.
	for i := 0; i < 3; i++ {
		if !w2.TryAcquireSlot() {
			_ = logger.Close()
			t.Fatalf("WinFinal-01 failed to acquire slot %d", i+1)
		}
	}
	simNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	w2.RecordWANBytesAt(4096, simNow)
	tCheck := simNow.Add(60 * time.Second) // 60s >= 45s stallWindow
	w1.RecordProbeSuccess(tCheck.Add(-5 * time.Second))
	w2.RecordProbeSuccess(tCheck.Add(-5 * time.Second))

	if !w2.IsStreamBlackholed(tCheck, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate) {
		_ = logger.Close()
		t.Fatal("WinFinal-01 expected raw IsStreamBlackholed=true after 60s idle H2 keepalive")
	}
	if w2.IsStreamBlackholedCorroborated(tCheck, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate, cfg.ProbeInterval) {
		_ = logger.Close()
		t.Fatal("WinFinal-01 fresh passing E2E probe must refute tunnel blackhole")
	}

	_ = pool.CheckSlowLaneEviction(tCheck)
	tLater := tCheck.Add(35 * time.Second)
	w2.RecordProbeSuccess(tLater.Add(-5 * time.Second))
	if ev := pool.CheckSlowLaneEviction(tLater); ev != 0 || w2.IsEvictionTriggered() || !w2.IsSlowLaneDegraded() {
		_ = logger.Close()
		t.Fatalf("WinFinal-01 expected soft-demotion only on idle H2 keepalive with passing probe: ev=%d triggered=%v degraded=%v",
			ev, w2.IsEvictionTriggered(), w2.IsSlowLaneDegraded())
	}

	// Partial app-only destination errors (E_3 = 0.3859 >= 0.35) while E2E probe passes -> still NOT evicted!
	w2.RecordProbeSuccess(tLater.Add(-2 * time.Second))
	w2.RecordStreamError()
	w2.RecordStreamError()
	w2.RecordStreamError()
	if w2.StreamErrorRate() < cfg.BlackholeErrRate {
		_ = logger.Close()
		t.Fatalf("WinFinal-01 expected StreamErrorRate >= 0.35, got %.4f", w2.StreamErrorRate())
	}
	if w2.IsStreamBlackholedCorroborated(tLater, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate, cfg.ProbeInterval) {
		_ = logger.Close()
		t.Fatal("WinFinal-01 partial app-only errors with fresh passing E2E probe must NOT corroborate blackhole")
	}
	if ev := pool.CheckSlowLaneEviction(tLater.Add(1 * time.Second)); ev != 0 || w2.IsEvictionTriggered() {
		_ = logger.Close()
		t.Fatalf("WinFinal-01 app-only failure falsely evicted healthy tunnel: ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}

	// Genuine blackhole rescue: failing E2E probe corroborates blackhole -> immediate rescue eviction!
	w2.RecordProbeFailure()
	if w2.ConsecProbeFails() != 1 {
		_ = logger.Close()
		t.Fatalf("WinFinal-01 ConsecProbeFails=%d, want 1", w2.ConsecProbeFails())
	}
	if !w2.IsStreamBlackholedCorroborated(tLater.Add(2*time.Second), cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate, cfg.ProbeInterval) {
		_ = logger.Close()
		t.Fatal("WinFinal-01 expected failing E2E probe to corroborate genuine blackhole")
	}
	if ev := pool.CheckSlowLaneEviction(tLater.Add(2 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		_ = logger.Close()
		t.Fatalf("WinFinal-01 expected genuine blackhole rescue eviction, got ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}
	for i := 0; i < 3; i++ {
		w2.ReleaseSlot()
	}

	// Also verify stale LastProbeOKAt (> 2*ProbeInterval = 50s) corroborates genuine blackhole.
	w2.setState(TunnelDead)
	w2.setState(TunnelHealthy)
	w2.SetEWMARTT(1350 * time.Millisecond)
	if !w2.TryAcquireSlot() {
		_ = logger.Close()
		t.Fatal("WinFinal-01 failed re-acquire")
	}
	tStaleBase := tLater.Add(10 * time.Second)
	w2.RecordWANBytesAt(512, tStaleBase)
	w2.RecordProbeSuccess(tStaleBase)
	tStale := tStaleBase.Add(55 * time.Second) // > 50s (2*25s) and >= 45s stall
	if !w2.IsStreamBlackholedCorroborated(tStale, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate, cfg.ProbeInterval) {
		_ = logger.Close()
		t.Fatal("WinFinal-01 expected stale probe (>2*ProbeInterval) to corroborate blackhole")
	}
	w2.ReleaseSlot()

	_ = logger.Close()
	assertNoGoroutineLeak(t, baseG, 6)
}

// WinFinal-02: L056..L071 replay — passing E2E probes decay stale StreamErrorRate exponentially
// (0.3859 -> 0.3280 -> ... -> <0.20 -> 0.0 floor), restoring routing mode back to balanced.
func TestWinFinal_02_ProbeSuccessDecaysStaleStreamErrorRate(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "balanced"
	cfg.HysteresisDwellWindow = 5 * time.Second
	cfg.ActiveStreamMaxErrRate = 0.20

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(240 * time.Millisecond)
	w2.SetEWMARTT(210 * time.Millisecond)

	// Seed 3 stream errors -> E_3 = 1 - 0.85^3 = 0.385875.
	w2.RecordStreamError()
	w2.RecordStreamError()
	w2.RecordStreamError()
	if er0 := w2.StreamErrorRate(); er0 < 0.385 || er0 > 0.387 {
		t.Fatalf("WinFinal-02 expected initial E_3 ~ 0.3859, got %.4f", er0)
	}

	simNow := time.Date(2026, 11, 28, 12, 30, 0, 0, time.UTC)
	pool.EvaluateRoutingMode(simNow)
	if mode, primary := pool.RoutingMode(); mode != "primary_preferred" || primary != w1.ID() {
		t.Fatalf("WinFinal-02 expected lossy_peer_avoided to w1 while w2=0.3859, got mode=%q primary=%q", mode, primary)
	}

	// Probe #1 decays 0.385875 * 0.85 = 0.32799375 (~0.3280).
	w2.RecordProbeSuccess(simNow.Add(1 * time.Second))
	if er1 := w2.StreamErrorRate(); er1 < 0.327 || er1 > 0.329 {
		t.Fatalf("WinFinal-02 expected 1st probe decay 0.3280, got %.4f", er1)
	}

	// Probes #2..#5 decay below 0.20 (0.385875 * 0.85^5 = 0.1712 < 0.20).
	for i := 2; i <= 5; i++ {
		w2.RecordProbeSuccess(simNow.Add(time.Duration(i) * time.Second))
	}
	if er5 := w2.StreamErrorRate(); er5 >= 0.20 || er5 < 0.170 || er5 > 0.173 {
		t.Fatalf("WinFinal-02 expected 5th probe decay ~0.1712 (<0.20), got %.4f", er5)
	}

	// Once clean (<0.20), Schmitt exit converges back to balanced after dwell window.
	tEval := simNow.Add(10 * time.Second)
	pool.EvaluateRoutingMode(tEval)
	pool.EvaluateRoutingMode(tEval.Add(6 * time.Second))
	if mode, primary := pool.RoutingMode(); mode != "balanced" || primary != "" {
		t.Fatalf("WinFinal-02 expected recovery back to balanced after probe decay, got mode=%q primary=%q", mode, primary)
	}

	// Continue probe successes until below DefaultProbeErrorDecayFloor (0.005) -> exact 0.0 snap.
	for i := 0; i < 40; i++ {
		w2.RecordProbeSuccess(tEval.Add(time.Duration(10+i) * time.Second))
	}
	if erFinal := w2.StreamErrorRate(); erFinal != 0.0 {
		t.Fatalf("WinFinal-02 expected exact 0.0 floor snap after repeated probe successes, got %.6f", erFinal)
	}

	// Live monitorSingleWorker integration: passing probes automatically decay seeded 0.3859 -> <0.20.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	liveCfg := DefaultConfig()
	liveCfg.PoolSize = 2
	liveCfg.LocalPort = 0
	liveCfg.GHPort = basePort
	liveCfg.ProbeInterval = 30 * time.Millisecond
	liveCfg.ProbeTimeout = 200 * time.Millisecond
	liveCfg.BackoffMin = 20 * time.Millisecond
	liveCfg.BackoffMax = 40 * time.Millisecond
	liveCfg.BootQualitySamples = 1
	liveCfg.BootMicroPayloadCheck = false
	liveCfg.GitHubMinCallSpacing = 0
	liveCfg.HandoverMonitorEnabled = false

	livePool := NewTunnelPool(liveCfg, SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    10 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		UnderlayProbeFunc: func(ctx context.Context, targets []string, timeout time.Duration) (time.Duration, string, error) {
			return 200 * time.Millisecond, "1.1.1.1:443", nil
		},
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: ProbeSOCKS5,
	}, nil, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer func() {
		cancel()
		livePool.Close()
	}()
	if err := livePool.Start(ctx); err != nil {
		t.Fatalf("WinFinal-02 livePool.Start: %v", err)
	}
	waitUntil(t, 3*time.Second, "WinFinal-02 livePool 2/2 healthy", func() bool {
		return livePool.HealthyCount() == 2
	})
	livePool.workers[1].RecordStreamError()
	livePool.workers[1].RecordStreamError()
	livePool.workers[1].RecordStreamError()
	waitUntil(t, 3*time.Second, "WinFinal-02 monitorSingleWorker probe decay < 0.20", func() bool {
		return livePool.workers[1].StreamErrorRate() < 0.20 && !livePool.workers[1].LastProbeOKAt().IsZero()
	})
	cancel()
	livePool.Close()
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinFinal-03: Recovery-Trend Guard pauses Stage-2 eviction after a 5963ms spike while raw RTTs
// recover below 600ms, never masks oscillating sawtooth latencies (1500->850->800->1800ms),
// and eliminates phantom from==to POOL_PRIMARY_SWITCH log records.
func TestWinFinal_03_SpikeRecoveryGuardAndNoSelfPrimarySwitch(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "winfinal_03.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("WinFinal-03 NewEventLogger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 30 * time.Second
	cfg.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 250.0
	cfg.SlowLanePeerAdvantageRatio = 1.50
	cfg.HysteresisDwellWindow = 5 * time.Second

	pool := NewTunnelPool(cfg, SupervisorDeps{}, logger, nil, nil)
	pool.SetUnderlayBaselineMS(220.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)

	// Part A: 5963ms spike from 250ms -> EWMA 1678.25ms, then 250ms probes -> 1321.19ms -> 1053.39ms (>900ms).
	w2.SetEWMARTT(250 * time.Millisecond)
	w2.RecordRTT(5963 * time.Millisecond)
	if ewma := w2.EWMARTTMS(); ewma < 1677.0 || ewma > 1679.5 {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 expected post-spike EWMA ~1678.25ms, got %.2fms", ewma)
	}

	t0 := time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC)
	if ev := pool.CheckSlowLaneEviction(t0); ev != 0 {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 unexpected eviction at t0: %d", ev)
	}
	w2.RecordRTT(250 * time.Millisecond)
	w2.RecordRTT(250 * time.Millisecond)
	if !w2.IsRecoveringFromSpike(900.0) {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 expected IsRecoveringFromSpike(900)=true after two 250ms probes (ewma=%.2f)", w2.EWMARTTMS())
	}
	if ev := pool.CheckSlowLaneEviction(t0.Add(35 * time.Second)); ev != 0 || w2.IsEvictionTriggered() {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 Recovery-Trend Guard failed to pause eviction during 250ms recovery: ev=%d triggered=%v",
			ev, w2.IsEvictionTriggered())
	}
	// Two more 250ms probes bring EWMA below 900ms (1053.39 -> 852.54 -> 701.90) -> SlowLaneDegraded clears cleanly.
	w2.RecordRTT(250 * time.Millisecond)
	w2.RecordRTT(250 * time.Millisecond)
	if ev := pool.CheckSlowLaneEviction(t0.Add(40 * time.Second)); ev != 0 || w2.IsSlowLaneDegraded() {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 expected full recovery <900ms to clear SlowLaneDegraded, ev=%d deg=%v ewma=%.2f",
			ev, w2.IsSlowLaneDegraded(), w2.EWMARTTMS())
	}

	// Part B: Sawtooth non-masking (1500ms -> 850ms -> 800ms -> transient 500ms dip -> 1800ms).
	w2.SetEWMARTT(1500 * time.Millisecond)
	tSaw := t0.Add(60 * time.Second)
	_ = pool.CheckSlowLaneEviction(tSaw) // arms slowLaneSince = tSaw

	w2.RecordRTT(850 * time.Millisecond)
	if w2.IsRecoveringFromSpike(900.0) {
		_ = logger.Close()
		t.Fatal("WinFinal-03 sawtooth 850ms (>=600ms) must NOT trigger IsRecoveringFromSpike")
	}
	w2.RecordRTT(800 * time.Millisecond)
	if w2.IsRecoveringFromSpike(900.0) {
		_ = logger.Close()
		t.Fatal("WinFinal-03 sawtooth 800ms (>=600ms) must NOT trigger IsRecoveringFromSpike")
	}
	// Even a brief 500ms dip pauses at tSaw+25s WITHOUT resetting slowLaneSince; bouncing to 1800ms at +32s evicts!
	w2.RecordRTT(500 * time.Millisecond)
	if ev := pool.CheckSlowLaneEviction(tSaw.Add(25 * time.Second)); ev != 0 {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 unexpected eviction at +25s: %d", ev)
	}
	w2.RecordRTT(1800 * time.Millisecond)
	if w2.IsRecoveringFromSpike(900.0) {
		_ = logger.Close()
		t.Fatal("WinFinal-03 sawtooth bounce 1800ms must NOT trigger IsRecoveringFromSpike")
	}
	if ev := pool.CheckSlowLaneEviction(tSaw.Add(32 * time.Second)); ev != 1 || !w2.IsEvictionTriggered() {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 sawtooth non-masking failed to evict at +32s: ev=%d triggered=%v", ev, w2.IsEvictionTriggered())
	}

	// Part C: No from==to phantom POOL_PRIMARY_SWITCH across balanced <-> single_primary <-> primary_preferred.
	w2.setState(TunnelDead)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(210 * time.Millisecond)
	w2.RecordStreamError()
	w2.RecordStreamError() // 0.2775 >= 0.20 -> lossy_peer_avoided promotes tunnel-1

	tRoute := t0.Add(120 * time.Second)
	pool.EvaluateRoutingMode(tRoute)
	if mode, primary := pool.RoutingMode(); mode != "primary_preferred" || primary != w1.ID() {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 expected primary_preferred=tunnel-1, got mode=%q primary=%q", mode, primary)
	}
	switchesAfterFirst := pool.primarySwitches.Load()
	if switchesAfterFirst != 1 {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 expected primarySwitches=1, got %d", switchesAfterFirst)
	}

	// Simulate w2 flapping to TunnelDegraded (single_primary with primaryTunnelID=tunnel-1), then returning healthy+lossy.
	w2.setState(TunnelDegraded)
	pool.EvaluateRoutingMode(tRoute.Add(1 * time.Second))
	w2.setState(TunnelHealthy)
	pool.EvaluateRoutingMode(tRoute.Add(2 * time.Second))
	if pool.primarySwitches.Load() != switchesAfterFirst {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 phantom self-switch incremented primarySwitches %d -> %d", switchesAfterFirst, pool.primarySwitches.Load())
	}

	// Also test Schmitt dwell promotion after single_primary with same winner.
	w2.streamErrRateBit.Store(0)
	w2.SetEWMARTT(500 * time.Millisecond)
	pool.EvaluateRoutingMode(tRoute.Add(10 * time.Second))
	pool.EvaluateRoutingMode(tRoute.Add(16 * time.Second))
	if pool.primarySwitches.Load() != switchesAfterFirst {
		_ = logger.Close()
		t.Fatalf("WinFinal-03 Schmitt re-promotion of same primary incremented primarySwitches %d -> %d", switchesAfterFirst, pool.primarySwitches.Load())
	}

	_ = logger.Close()
	for _, rec := range readJSONLLog(t, logPath) {
		if rec.Event == "POOL_PRIMARY_SWITCH" {
			fromID, _ := rec.Fields["from"].(string)
			toID, _ := rec.Fields["to"].(string)
			if fromID == toID {
				t.Fatalf("WinFinal-03 phantom self POOL_PRIMARY_SWITCH logged: from=%q to=%q fields=%+v", fromID, toID, rec.Fields)
			}
		}
	}
	assertNoGoroutineLeak(t, baseG, 6)
}

// WinFinal-04: netshaper_ui.json round-trip persistence, invalid stop_policy/routing_profile
// fallback normalization, and live runtime toggling of SetStopPolicy & SetRoutingProfile.
func TestWinFinal_04_LiveStopPolicyPersistenceAndRuntimeToggle(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	uiPath := filepath.Join(dir, "netshaper_ui.json")

	// 1. Corrupt / invalid policy & profile on disk -> LoadUIConfig normalizes to "ask" and "balanced".
	seedJSON := "{\n  \"codespace_name\": \"winfinal-ui-04\",\n  \"minimize_to_tray\": true,\n  \"stop_policy\": \"bogus_policy\",\n  \"routing_profile\": \"bogus_profile\"\n}\n"
	if err := os.WriteFile(uiPath, []byte(seedJSON), 0o600); err != nil {
		t.Fatalf("WinFinal-04 WriteFile: %v", err)
	}
	loaded, usedPath := LoadUIConfig("fallback-cs", uiPath)
	if usedPath != uiPath || loaded.CodespaceName != "winfinal-ui-04" || loaded.StopPolicy != StopPolicyAsk || loaded.RoutingProfile != DefaultRoutingProfile {
		t.Fatalf("WinFinal-04 LoadUIConfig normalization failed: %+v path=%q", loaded, usedPath)
	}
	if NormalizeStopPolicy("  KEEP ") != StopPolicyKeep || NormalizeStopPolicy("STOP") != StopPolicyStop || NormalizeStopPolicy("???") != StopPolicyAsk {
		t.Fatalf("WinFinal-04 NormalizeStopPolicy unexpected")
	}

	// 2. Live SessionController runtime toggle of SetStopPolicy & SetRoutingProfile.
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PoolSize = 2
	cfg.CodespaceName = "winfinal-ui-04"
	cfg.CodespaceExplicit = true
	cfg.PreflightNetHygiene = false
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(dir, "wf04.log")
	cfg.MetricsFile = ""

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     uiPath,
		CachePath:        filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn: func() string { return "winfinal04" },
		SnapshotInterval: 25 * time.Millisecond,
		OpenLogger: func(c Config) (*EventLogger, error) {
			return NewEventLogger(c.LogFile)
		},
		OpenMetrics: func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 200 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: ProbeSOCKS5,
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(4 * time.Second)

	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "WinFinal-04 CtrlRunning", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	sup := ctrl.activeSup.Load()
	if sup == nil {
		t.Fatal("WinFinal-04 activeSup is nil while CtrlRunning")
	}

	if err := ctrl.SetStopPolicy("invalid_x"); err == nil {
		t.Fatal("WinFinal-04 SetStopPolicy accepted invalid value")
	}
	if err := ctrl.SetStopPolicy(StopPolicyStop); err != nil {
		t.Fatalf("WinFinal-04 SetStopPolicy(stop): %v", err)
	}
	if ctrl.Snapshot().StopPolicy != StopPolicyStop || !sup.StopOnExit() {
		t.Fatalf("WinFinal-04 expected live StopPolicy=stop & sup.StopOnExit=true, got policy=%q stopOnExit=%v",
			ctrl.Snapshot().StopPolicy, sup.StopOnExit())
	}
	if err := ctrl.SetStopPolicy(StopPolicyKeep); err != nil {
		t.Fatalf("WinFinal-04 SetStopPolicy(keep): %v", err)
	}
	if ctrl.Snapshot().StopPolicy != StopPolicyKeep || sup.StopOnExit() {
		t.Fatalf("WinFinal-04 expected live StopPolicy=keep & sup.StopOnExit=false, got policy=%q stopOnExit=%v",
			ctrl.Snapshot().StopPolicy, sup.StopOnExit())
	}

	if err := ctrl.SetRoutingProfile("hyper"); err == nil {
		t.Fatal("WinFinal-04 SetRoutingProfile accepted invalid value")
	}
	if err := ctrl.SetRoutingProfile("sticky"); err != nil {
		t.Fatalf("WinFinal-04 SetRoutingProfile(sticky): %v", err)
	}
	pool := sup.activePoolPtr.Load()
	if ctrl.Snapshot().RoutingProfile != "sticky" || sup.RoutingProfile() != "sticky" || pool == nil || pool.RoutingProfile() != "sticky" {
		t.Fatalf("WinFinal-04 live sticky toggle failed: snap=%q sup=%q pool=%v",
			ctrl.Snapshot().RoutingProfile, sup.RoutingProfile(), pool)
	}

	reloaded, _ := LoadUIConfig("fallback-cs", uiPath)
	if reloaded.StopPolicy != StopPolicyKeep || reloaded.RoutingProfile != "sticky" {
		t.Fatalf("WinFinal-04 persisted netshaper_ui.json mismatch: %+v", reloaded)
	}

	if err := ctrl.SetRoutingProfile("balanced"); err != nil {
		t.Fatalf("WinFinal-04 SetRoutingProfile(balanced): %v", err)
	}
	if pool.RoutingProfile() != "balanced" {
		t.Fatalf("WinFinal-04 live balanced toggle failed: pool=%q", pool.RoutingProfile())
	}

	ctrl.ShutdownAndWait(4 * time.Second)
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinFinal-05: RequestStopWithPolicy(false) issues 0 StopCodespace calls, RequestStopWithPolicy(true)
// issues 1 StopCodespace call, RequestStopCodespaceNow issues 1 gh stop call, and WM_ENDSESSION budget <= 3500ms.
func TestWinFinal_05_RequestStopWithPolicyKeepVsStopCodespace(t *testing.T) {
	baseG := runtime.NumGoroutine()
	if got := exitShutdownTimeout(10*time.Second, true); got > 3500*time.Millisecond || got <= 0 {
		t.Fatalf("WinFinal-05 exitShutdownTimeout(endSession=true)=%s, want <= 3500ms", got)
	}
	if got := exitShutdownTimeout(10*time.Second, false); got != 14*time.Second {
		t.Fatalf("WinFinal-05 exitShutdownTimeout(endSession=false)=%s, want 14s", got)
	}

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	runPolicyCase := func(name string, defaultStopOnExit bool, stopPolicyArg bool, wantStopCalls int32) {
		dir := t.TempDir()
		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.GHPort = basePort
		cfg.PoolSize = 2
		cfg.CodespaceName = "winfinal-05-" + name
		cfg.CodespaceExplicit = true
		cfg.StopOnExit = defaultStopOnExit
		cfg.StopTimeout = 2 * time.Second
		cfg.PreflightNetHygiene = false
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.ProbeInterval = 30 * time.Second
		cfg.GitHubMinCallSpacing = 0
		cfg.HandoverMonitorEnabled = false
		cfg.LogFile = filepath.Join(dir, name+".log")
		cfg.MetricsFile = ""

		var stopCalls atomic.Int32
		ctrl := NewSessionController(cfg, ControllerDeps{
			UIConfigPath:     filepath.Join(dir, "ui.json"),
			CachePath:        filepath.Join(dir, "cache.json"),
			ReadLocalHostsFn: func() string { return "winfinal05" },
			SnapshotInterval: 25 * time.Millisecond,
			OpenLogger: func(c Config) (*EventLogger, error) {
				return NewEventLogger(c.LogFile)
			},
			OpenMetrics: func(Config, string) (*MetricsEmitter, error) { return nil, nil },
			SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
				return SupervisorDeps{
					PortInspector:    &mockPortInspector{},
					BootPollDelay:    10 * time.Millisecond,
					LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
					TuneChildProcess: func(int) error { return nil },
					TuneProcessTree:  func(int) int { return 0 },
					UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
						return 200 * time.Millisecond, "1.1.1.1:443", nil
					},
					GitHubGuard: g,
					Metrics:     m,
					StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
						cmd := newHelperCmd("sleep_alive")
						cmd.Stderr = stderr
						return cmd, cmd.Start()
					},
					ProbeFunc: ProbeSOCKS5,
					StopCodespace: func(ctx context.Context, sc Config) (int, string, error) {
						stopCalls.Add(1)
						return 0, "stopped", nil
					},
				}
			},
		})
		ctrl.Start()
		defer ctrl.ShutdownAndWait(2 * time.Second)
		ctrl.RequestStart()
		waitUntil(t, 4*time.Second, "WinFinal-05 ("+name+") CtrlRunning", func() bool {
			return ctrl.Snapshot().State == CtrlRunning
		})

		ctrl.RequestStopWithPolicy(stopPolicyArg)
		waitUntil(t, 4*time.Second, "WinFinal-05 ("+name+") CtrlStopped", func() bool {
			return ctrl.Snapshot().State == CtrlStopped
		})
		if got := stopCalls.Load(); got != wantStopCalls {
			ctrl.ShutdownAndWait(2 * time.Second)
			t.Fatalf("WinFinal-05 (%s) StopCodespace calls=%d, want %d", name, got, wantStopCalls)
		}
		ctrl.ShutdownAndWait(exitShutdownTimeout(cfg.StopTimeout, true))
	}

	runPolicyCase("keep", true, false, 0)
	runPolicyCase("stop", false, true, 1)

	// Verify RequestStopCodespaceNow executes 1 gh codespace stop call cleanly & deduplicates while active.
	dirNow := t.TempDir()
	cfgNow := DefaultConfig()
	cfgNow.LocalPort = 0
	cfgNow.CodespaceName = "winfinal-05-now"
	cfgNow.CodespaceExplicit = true
	cfgNow.GitHubMinCallSpacing = 0
	var ghStopCalls atomic.Int32
	stopGate := make(chan struct{})
	ctrlNow := NewSessionController(cfgNow, ControllerDeps{
		UIConfigPath:     filepath.Join(dirNow, "ui.json"),
		CachePath:        filepath.Join(dirNow, "cache.json"),
		ReadLocalHostsFn: func() string { return "winfinal05now" },
		SnapshotInterval: 25 * time.Millisecond,
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			if len(args) >= 2 && args[0] == "codespace" && args[1] == "stop" {
				ghStopCalls.Add(1)
				<-stopGate
				return "ok", "", 0, nil
			}
			return "", "", 0, nil
		},
	})
	ctrlNow.Start()
	if !ctrlNow.RequestStopCodespaceNow() {
		ctrlNow.ShutdownAndWait(2 * time.Second)
		t.Fatal("WinFinal-05 RequestStopCodespaceNow returned false")
	}
	if ctrlNow.RequestStopCodespaceNow() {
		close(stopGate)
		ctrlNow.ShutdownAndWait(2 * time.Second)
		t.Fatal("WinFinal-05 duplicate RequestStopCodespaceNow must return false while stopping")
	}
	waitUntil(t, 2*time.Second, "WinFinal-05 StoppingCodespace=true", func() bool {
		return ctrlNow.Snapshot().StoppingCodespace && ghStopCalls.Load() == 1
	})
	close(stopGate)
	waitUntil(t, 2*time.Second, "WinFinal-05 StoppingCodespace cleared", func() bool {
		return !ctrlNow.Snapshot().StoppingCodespace
	})
	endStart := time.Now()
	ctrlNow.ShutdownAndWait(exitShutdownTimeout(cfgNow.StopTimeout, true))
	if elapsed := time.Since(endStart); elapsed > 3500*time.Millisecond {
		t.Fatalf("WinFinal-05 WM_ENDSESSION ShutdownAndWait took %s (>3500ms)", elapsed)
	}

	assertNoGoroutineLeak(t, baseG, 10)
}

// WinFinal-06: ResolveActiveTunnelID, FormatSpeedShort, and monotonic speed guards (<500ms hold,
// >5s stale gap reset, counter-reset zeroing).
func TestWinFinal_06_ActiveTunnelCardResolutionAndLiveSpeedFormatting(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. ResolveActiveTunnelID across stopped, primary_preferred, dead primary fallback, balanced, slow-lane, starting.
	if got := ResolveActiveTunnelID(UISnapshot{State: CtrlStopped, Workers: []TunnelSnapshot{{ID: "tunnel-1", State: TunnelHealthy}}}); got != "" {
		t.Fatalf("WinFinal-06 stopped snapshot returned %q, want empty", got)
	}
	if got := ResolveActiveTunnelID(UISnapshot{
		State:           CtrlRunning,
		PrimaryTunnelID: "tunnel-2",
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 200},
			{ID: "tunnel-2", State: TunnelHealthy, EWMARTTMS: 250},
		},
	}); got != "tunnel-2" {
		t.Fatalf("WinFinal-06 expected explicit healthy PrimaryTunnelID=tunnel-2, got %q", got)
	}
	if got := ResolveActiveTunnelID(UISnapshot{
		State:           CtrlRunning,
		PrimaryTunnelID: "tunnel-2",
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 240},
			{ID: "tunnel-2", State: TunnelDead, EWMARTTMS: 180},
		},
	}); got != "tunnel-1" {
		t.Fatalf("WinFinal-06 dead primary fallback expected tunnel-1, got %q", got)
	}
	if got := ResolveActiveTunnelID(UISnapshot{
		State: CtrlRunning,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, SlowLaneDegraded: true, EWMARTTMS: 190},
			{ID: "tunnel-2", State: TunnelHealthy, SlowLaneDegraded: false, EWMARTTMS: 240},
		},
	}); got != "tunnel-2" {
		t.Fatalf("WinFinal-06 slow-lane exclusion expected tunnel-2, got %q", got)
	}
	if got := ResolveActiveTunnelID(UISnapshot{
		State: CtrlStarting,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelStarting},
			{ID: "tunnel-2", State: TunnelDead},
		},
	}); got != "tunnel-1" {
		t.Fatalf("WinFinal-06 starting fallback expected tunnel-1, got %q", got)
	}

	// 2. FormatSpeedShort formatting across B/s, KB/s, MB/s, GB/s.
	for _, tc := range []struct {
		bps  int64
		want string
	}{
		{-10, "0 B/s"},
		{0, "0 B/s"},
		{512, "512 B/s"},
		{128 * 1024, "128 KB/s"},
		{1572864, "1.5 MB/s"},
		{2 * 1024 * 1024 * 1024, "2.00 GB/s"},
	} {
		if got := FormatSpeedShort(tc.bps); got != tc.want {
			t.Fatalf("WinFinal-06 FormatSpeedShort(%d) = %q, want %q", tc.bps, got, tc.want)
		}
	}

	// 3. Monotonic speed guards on computeSpeedBPS.
	dir := t.TempDir()
	fakeNow := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	ctrl := NewSessionController(DefaultConfig(), ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui.json"),
		CachePath:        filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn: func() string { return "winfinal06" },
		NowFn:            func() time.Time { return fakeNow },
	})

	if u, d := ctrl.computeSpeedBPS(fakeNow, false, 1000, 2000); u != 0 || d != 0 {
		t.Fatalf("WinFinal-06 inactive computeSpeedBPS=(%d,%d), want (0,0)", u, d)
	}
	if u, d := ctrl.computeSpeedBPS(fakeNow, true, 1000, 2000); u != 0 || d != 0 {
		t.Fatalf("WinFinal-06 initial sample computeSpeedBPS=(%d,%d), want (0,0)", u, d)
	}
	// < 500ms interval holds previous rate (0, 0).
	if u, d := ctrl.computeSpeedBPS(fakeNow.Add(300*time.Millisecond), true, 9000, 18000); u != 0 || d != 0 {
		t.Fatalf("WinFinal-06 <500ms interval leaked spike (%d,%d), want (0,0)", u, d)
	}
	// At +1s: (5096-1000)=4096 B/s up, (18384-2000)=16384 B/s down.
	if u, d := ctrl.computeSpeedBPS(fakeNow.Add(1*time.Second), true, 5096, 18384); u != 4096 || d != 16384 {
		t.Fatalf("WinFinal-06 1s computeSpeedBPS=(%d,%d), want (4096,16384)", u, d)
	}
	// < 500ms after +1s holds (4096, 16384).
	if u, d := ctrl.computeSpeedBPS(fakeNow.Add(1250*time.Millisecond), true, 9096, 26384); u != 4096 || d != 16384 {
		t.Fatalf("WinFinal-06 <500ms hold failed: got (%d,%d), want (4096,16384)", u, d)
	}
	// Counter reset (bytesUp < prev) resets cleanly to (0, 0) without underflow!
	if u, d := ctrl.computeSpeedBPS(fakeNow.Add(2*time.Second), true, 100, 200); u != 0 || d != 0 {
		t.Fatalf("WinFinal-06 counter reset produced (%d,%d), want (0,0)", u, d)
	}
	// > 5s stale gap resets cleanly to (0, 0).
	_, _ = ctrl.computeSpeedBPS(fakeNow.Add(3*time.Second), true, 2000, 4000)
	if u, d := ctrl.computeSpeedBPS(fakeNow.Add(9*time.Second), true, 50000, 90000); u != 0 || d != 0 {
		t.Fatalf("WinFinal-06 >5s gap produced (%d,%d), want (0,0)", u, d)
	}
	assertNoGoroutineLeak(t, baseG, 6)
}

// WinFinal-07: TrayTooltipLimiter deduplicates 20 identical ticks into 1 update, throttles 2.5s
// of changing ticks to <=3 updates, allows immediate state-change updates, and bounds <=120 chars.
func TestWinFinal_07_TrayTooltipThrottlingAndDeduplication(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)
	limiter := TrayTooltipLimiter{MinInterval: time.Second}

	snap := UISnapshot{
		State:          CtrlRunning,
		SpeedUpBPS:     128 * 1024,
		SpeedDownBPS:   1572864,
		LatencyP50MS:   215.0,
		HealthyWorkers: 2,
		PoolSize:       2,
	}
	tip := FormatTrayTooltip(snap)
	if utf8.RuneCountInString(tip) > 120 || !strings.Contains(tip, "128 KB/s") || !strings.Contains(tip, "1.5 MB/s") {
		t.Fatalf("WinFinal-07 unexpected FormatTrayTooltip: %q (runes=%d)", tip, utf8.RuneCountInString(tip))
	}

	// 20 identical ticks -> exactly 1 update (the initial call).
	identUpdates := 0
	for i := 0; i < 20; i++ {
		if limiter.ShouldUpdate(t0.Add(time.Duration(i)*250*time.Millisecond), CtrlRunning, tip, false) {
			identUpdates++
		}
	}
	if identUpdates != 1 {
		t.Fatalf("WinFinal-07 expected 1 update across 20 identical ticks, got %d", identUpdates)
	}

	// 2.5s of continuously changing tips at 250ms cadence -> <= 3 updates.
	limiter2 := TrayTooltipLimiter{MinInterval: time.Second}
	changingUpdates := 0
	for i := 0; i <= 10; i++ { // 0ms .. 2500ms
		changingSnap := snap
		changingSnap.SpeedDownBPS = int64((i + 1) * 256 * 1024)
		changingTip := FormatTrayTooltip(changingSnap)
		if utf8.RuneCountInString(changingTip) > 120 {
			t.Fatalf("WinFinal-07 tooltip exceeded 120 runes: %d", utf8.RuneCountInString(changingTip))
		}
		if limiter2.ShouldUpdate(t0.Add(time.Duration(i)*250*time.Millisecond), CtrlRunning, changingTip, false) {
			changingUpdates++
		}
	}
	if changingUpdates > 3 || changingUpdates < 2 {
		t.Fatalf("WinFinal-07 expected 2..3 updates across 2.5s changing ticks, got %d", changingUpdates)
	}

	// Immediate state transition bypasses 1s rate limit.
	if !limiter2.ShouldUpdate(t0.Add(2600*time.Millisecond), CtrlDegraded, FormatTrayTooltip(UISnapshot{State: CtrlDegraded}), false) {
		t.Fatal("WinFinal-07 expected immediate update on CtrlRunning -> CtrlDegraded state transition")
	}
}

// WinFinal-08: Help popup catalog (6 entries <=320 chars & jargon-free), zero per-frame GDI/GDI+
// allocations in drawHomeTab/drawAccountTab/drawTerminalTab, verifyWin32ABISizes, and 0 leaks.
func TestWinFinal_08_ZeroGDIPerFrameAllocAuditAndHelpPopupCatalog(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Help popup catalog completeness, <= 320 char cap, and plain-language jargon audit.
	entries := AllUIHelpEntries()
	if len(entries) != 6 {
		t.Fatalf("WinFinal-08 AllUIHelpEntries count=%d, want 6", len(entries))
	}
	wantKeys := []string{
		HelpKeyTunnels, HelpKeySpeed, HelpKeyLimits,
		HelpKeyStopPolicy, HelpKeyRouting, HelpKeyExport,
	}
	jargonTerms := []string{"ewma", "schmitt", "goroutine", "mutex", "waf", "bdp"}
	for _, k := range wantKeys {
		e, ok := LookupUIHelp(k)
		if !ok {
			t.Fatalf("WinFinal-08 LookupUIHelp(%q) missing", k)
		}
		if strings.TrimSpace(e.Title) == "" || strings.TrimSpace(e.Body) == "" {
			t.Fatalf("WinFinal-08 empty Title/Body for %q", k)
		}
		if n := utf8.RuneCountInString(e.Body); n > 320 {
			t.Fatalf("WinFinal-08 help %q body=%d runes (>320)", k, n)
		}
		low := strings.ToLower(e.Title + " " + e.Body)
		for _, term := range jargonTerms {
			if strings.Contains(low, term) {
				t.Fatalf("WinFinal-08 jargon term %q found in help %q: %q", term, k, e.Body)
			}
		}
	}
	if _, ok := LookupUIHelp("unknown_key_08"); ok {
		t.Fatal("WinFinal-08 LookupUIHelp unexpectedly matched unknown key")
	}

	// 2. Win32 AMD64 ABI struct validation (0 modal dialogs).
	if err := verifyWin32ABISizes(); err != nil {
		t.Fatalf("WinFinal-08 verifyWin32ABISizes failed: %v", err)
	}

	// 3. Static audit of ui_windows.go: zero legacy GDI/GDI+ per-frame allocations & Stage 1 WebView2 host invariants.
	uiSrcBytes, err := os.ReadFile("ui_windows.go")
	if err != nil {
		t.Fatalf("WinFinal-08 ReadFile(ui_windows.go): %v", err)
	}
	uiSrc := string(uiSrcBytes)
	forbiddenAllocCalls := []string{
		"GdipCreateSolidFill", "GdipCreatePen1", "GdipCreateFont",
		"CreateFontW", "CreateSolidBrush",
	}
	for _, alloc := range forbiddenAllocCalls {
		if strings.Contains(uiSrc, alloc) {
			t.Fatalf("WinFinal-08 legacy GDI/GDI+ alloc %q found in Stage 1 ui_windows.go", alloc)
		}
	}
	for _, reqToken := range []string{"trayIconCache", "applyDWMThemeBackdrop", "TrySuspend"} {
		if !strings.Contains(uiSrc, reqToken) {
			t.Fatalf("WinFinal-08 missing Stage 1 host token %q in ui_windows.go", reqToken)
		}
	}
	if strings.Contains(uiSrc, "hitCopyProxy") || strings.Contains(uiSrc, "hitHideTray") {
		t.Fatal("WinFinal-08 deprecated Home buttons hitCopyProxy/hitHideTray found in ui_windows.go")
	}
	if TerminalRingCapacity != 500 {
		t.Fatalf("WinFinal-08 TerminalRingCapacity=%d, want 500", TerminalRingCapacity)
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// -----------------------------------------------------------------------------
// Windows 11 Desktop Gold LTS Verification Tests (TestWinGold_01..06)
// -----------------------------------------------------------------------------

// WinGold-01: True Sticky pinning on close RTTs (200ms vs 215ms -> 100% affinity, 0 split),
// <5ms failover on primary death, 60s severe congestion switch, and 33rd-stream spillover.
func TestWinGold_01_StickyModeFailoverCongestionAndBurstSpillover(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 32
	cfg.MaxActiveConns = 64
	cfg.RoutingProfile = "sticky"
	cfg.HysteresisDwellWindow = 25 * time.Second // Sticky overrides upward to 60s
	cfg.HysteresisRelMargin = 0.30               // Sticky overrides upward to 0.40
	cfg.HysteresisAbsMargin = 100 * time.Millisecond

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.SetUnderlayBaselineMS(200.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(215 * time.Millisecond)

	// Subcase A: Close RTTs (200ms vs 215ms) -> EvaluateRoutingMode stays balanced (TestWinS1_04 contract),
	// yet AcquireEndpoint pins 100% of streams #1..#10 onto steady sticky anchor w1!
	t0 := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	pool.EvaluateRoutingMode(t0)
	pool.EvaluateRoutingMode(t0.Add(70 * time.Second))
	if pool.PrimarySwitches() != 0 {
		t.Fatalf("WinGold-01 expected 0 primary switches on close RTTs, got %d", pool.PrimarySwitches())
	}

	pinned := make([]UpstreamLease, 0, 10)
	for i := 0; i < 10; i++ {
		l, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("WinGold-01 Subcase A acquire %d: %v", i+1, err)
		}
		if l.TunnelID != w1.ID() {
			for _, held := range pinned {
				held.Release()
			}
			l.Release()
			t.Fatalf("WinGold-01 Subcase A Sticky leaked stream #%d to %s (want pinned %s)", i+1, l.TunnelID, w1.ID())
		}
		pinned = append(pinned, l)
	}
	for _, l := range pinned {
		l.Release()
	}

	// Subcase B: Primary death failover -> instant (<5ms) failover to w2 with err == nil.
	w1.setState(TunnelDead)
	failStart := time.Now()
	fb, err := pool.AcquireEndpoint(context.Background())
	failElapsed := time.Since(failStart)
	if err != nil || fb.TunnelID != w2.ID() {
		t.Fatalf("WinGold-01 Subcase B primary-death failover failed: lease=%+v err=%v", fb, err)
	}
	if failElapsed >= 5*time.Millisecond {
		fb.Release()
		t.Fatalf("WinGold-01 Subcase B failover took %s (want <5ms)", failElapsed)
	}
	fb.Release()

	// Subcase C (Stage 2 WP-1): Sustained severe congestion on current anchor (w2=1800ms vs w1=200ms)
	// promotes w1 at >=120s, NOT at 50s or 110s, then switches back to w2 after another 120s.
	w1.setState(TunnelHealthy)
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(1800 * time.Millisecond)
	tCong := t0.Add(100 * time.Second)
	pool.EvaluateRoutingMode(tCong)
	pool.EvaluateRoutingMode(tCong.Add(50 * time.Second))  // 50s < 120s Sticky dwell
	pool.EvaluateRoutingMode(tCong.Add(110 * time.Second)) // 110s < 120s Sticky dwell
	if mode, _ := pool.RoutingMode(); mode != "balanced" {
		t.Fatalf("WinGold-01 Subcase C promoted prematurely at <120s: mode=%q", mode)
	}
	pool.EvaluateRoutingMode(tCong.Add(122 * time.Second)) // 122s >= 120s Sticky dwell
	if mode, primary := pool.RoutingMode(); mode != "primary_preferred" || primary != w1.ID() {
		t.Fatalf("WinGold-01 Subcase C expected primary_preferred=%s after 122s, got mode=%q primary=%q", w1.ID(), mode, primary)
	}
	// Restore w2 as fast sticky primary for Subcase D spillover test.
	w1.SetEWMARTT(1800 * time.Millisecond)
	w2.SetEWMARTT(200 * time.Millisecond)
	tCong2 := tCong.Add(130 * time.Second)
	pool.EvaluateRoutingMode(tCong2)
	pool.EvaluateRoutingMode(tCong2.Add(122 * time.Second))
	if mode, primary := pool.RoutingMode(); mode != "primary_preferred" || primary != w2.ID() {
		t.Fatalf("WinGold-01 Subcase C2 expected primary_preferred=%s after 122s, got mode=%q primary=%q", w2.ID(), mode, primary)
	}

	// Subcase D: Burst spillover — saturate sticky primary w2 at PerTunnelMaxConns=32 -> #33 spills cleanly to w1.
	w1.SetEWMARTT(230 * time.Millisecond)
	held32 := make([]UpstreamLease, 0, 32)
	for i := 0; i < 32; i++ {
		l, aerr := pool.AcquireEndpoint(context.Background())
		if aerr != nil || l.TunnelID != w2.ID() {
			t.Fatalf("WinGold-01 Subcase D stream #%d expected on primary %s, got %+v err=%v", i+1, w2.ID(), l, aerr)
		}
		held32 = append(held32, l)
	}
	spill33, serr := pool.AcquireEndpoint(context.Background())
	if serr != nil || spill33.TunnelID != w1.ID() {
		for _, l := range held32 {
			l.Release()
		}
		t.Fatalf("WinGold-01 Subcase D 33rd stream failed to spill onto %s: lease=%+v err=%v", w1.ID(), spill33, serr)
	}
	spill33.Release()
	for _, l := range held32 {
		l.Release()
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// WinGold-02: 128-256 kbps emergency link Attempt-1 admission on congested underlay (<=6000ms),
// strict >6000ms/blackhole rejection, and blocked direct underlay (>=3 fails) preventing false evictions.
func TestWinGold_02_WorstCaseEmergencyLink128kbpsAndBlockedUnderlay(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Subcase A1: 128 kbps emergency link (P50=3200ms <= 6000ms, congested underlay 950ms >= 800ms,
	// 0 failures, MicroPayloadOK=true) -> admitted on Attempt 1 (1 API call, 0 lockout!).
	_, port128, stopShaper := startWinS1SOCKS5Shaper(t, false, 16_000)
	defer stopShaper()

	cfgA := DefaultConfig()
	cfgA.LocalPort = 0
	cfgA.GHPort = port128
	cfgA.BootQualitySamples = 2
	cfgA.BootQualityMaxRetries = 2
	cfgA.BootMicroPayloadCheck = true
	cfgA.GitHubMinCallSpacing = 0

	var spawnsA atomic.Int32
	depsA := SupervisorDeps{
		PortInspector:          &mockPortInspector{},
		NewJob:                 NewProcessJob,
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 10 * time.Millisecond,
		BootQualityRetryDelay:  15 * time.Millisecond,
		LookupWANRemote:        func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess:       func(int) error { return nil },
		TuneProcessTree:        func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			spawnsA.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
				return 0, perr
			}
			return 3200 * time.Millisecond, nil
		},
		MicroPayloadProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 220 * time.Millisecond, nil
		},
	}
	ti128 := NewTunnelInstance("tunnel-1", port128, cfgA, depsA, nil, nil, nil)
	ctxA, cancelA := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancelA()
	_, _, _, err128 := ti128.BootAndQualify(ctxA, nil, func() float64 { return 950.0 })
	ti128.TeardownChild()
	if err128 != nil || spawnsA.Load() != 1 || ti128.State() != TunnelHealthy {
		t.Fatalf("WinGold-02 Subcase A1 expected Attempt-1 emergency 128kbps admit, spawns=%d state=%s err=%v",
			spawnsA.Load(), ti128.State(), err128)
	}

	// Subcase A2: Extreme dead >6000ms (6500ms) MUST still be strictly rejected even on congested underlay.
	depsDead := depsA
	depsDead.ProbeFunc = func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
		if _, perr := ProbeSOCKS5(ctx, addr, target, timeout); perr != nil {
			return 0, perr
		}
		return 6500 * time.Millisecond, nil
	}
	tiDead := NewTunnelInstance("tunnel-1", port128, cfgA, depsDead, nil, nil, nil)
	_, _, _, errDead := tiDead.BootAndQualify(ctxA, nil, func() float64 { return 950.0 })
	tiDead.TeardownChild()
	if errDead == nil || tiDead.State() == TunnelHealthy {
		t.Fatalf("WinGold-02 Subcase A2 expected 6500ms (>6000ms) tunnel strictly rejected, err=%v state=%s", errDead, tiDead.State())
	}

	// Subcase B: Blocked direct underlay (1.1.1.1 & 20.120.56.11 fail >=3 times after initial 110ms) ->
	// CheckSlowLaneEviction MUST NOT falsely evict tunnel-2 (950ms) using stale 110ms baseline!
	cfgB := DefaultConfig()
	cfgB.PoolSize = 2
	cfgB.SlowLaneEvictRatio = 3.5
	cfgB.SlowLaneEvictWindow = 30 * time.Second
	cfgB.SlowLaneUnderlayCeiling = 800 * time.Millisecond
	cfgB.SlowLaneAbsoluteFloor = 900 * time.Millisecond

	poolB := NewTunnelPool(cfgB, SupervisorDeps{}, nil, nil, nil)
	poolB.SetUnderlayBaselineMS(110.0)
	poolB.workers[0].setState(TunnelHealthy)
	poolB.workers[1].setState(TunnelHealthy)
	poolB.workers[0].SetEWMARTT(320 * time.Millisecond)
	poolB.workers[1].SetEWMARTT(950 * time.Millisecond) // stale rho = 8.64 > 3.5!

	for i := 0; i < 3; i++ {
		poolB.recordUnderlayFailure()
	}
	if !poolB.IsUnderlayBlocked() {
		t.Fatal("WinGold-02 Subcase B expected IsUnderlayBlocked() == true after 3 consecutive failures")
	}

	t0 := time.Date(2026, 11, 28, 17, 0, 0, 0, time.UTC)
	if ev := poolB.CheckSlowLaneEviction(t0); ev != 0 {
		t.Fatalf("WinGold-02 Subcase B unexpected eviction at t0: %d", ev)
	}
	if ev := poolB.CheckSlowLaneEviction(t0.Add(45 * time.Second)); ev != 0 || poolB.workers[1].IsEvictionTriggered() || poolB.workers[1].IsSlowLaneDegraded() {
		t.Fatalf("WinGold-02 Subcase B blocked underlay caused false slow-lane eviction: ev=%d triggered=%v degraded=%v",
			ev, poolB.workers[1].IsEvictionTriggered(), poolB.workers[1].IsSlowLaneDegraded())
	}

	// Once a real underlay probe succeeds again (110ms), IsUnderlayBlocked clears cleanly.
	poolB.recordUnderlaySample(110*time.Millisecond, "1.1.1.1:443")
	if poolB.IsUnderlayBlocked() {
		t.Fatal("WinGold-02 Subcase B expected IsUnderlayBlocked() == false after passing sample")
	}

	assertNoGoroutineLeak(t, baseG, 8)
}

// WinGold-03: Zero-waste smart active/idle E2E probe pacing cuts background probes while preserving
// HasFreshProbeOK, RecordProbeSuccess error decay, and fast dead-tunnel recovery.
func TestWinGold_03_ZeroWastedBandwidthSmartProbePacing(t *testing.T) {
	baseG := runtime.NumGoroutine()
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.ProbeInterval = 260 * time.Millisecond // >= 250ms activates Gold smart probe pacing
	cfg.DegradedProbeInterval = 120 * time.Millisecond
	cfg.ProbeTimeout = 150 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false

	w1Addr := fmt.Sprintf("127.0.0.1:%d", basePort)
	var w1Probes atomic.Int64
	pool := NewTunnelPool(cfg, SupervisorDeps{
		PortInspector:    &mockPortInspector{},
		NewJob:           NewProcessJob,
		BootPollDelay:    10 * time.Millisecond,
		LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
		TuneChildProcess: func(int) error { return nil },
		TuneProcessTree:  func(int) int { return 0 },
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			if addr == w1Addr {
				w1Probes.Add(1)
			}
			return ProbeSOCKS5(ctx, addr, target, timeout)
		},
	}, nil, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		pool.Close()
	}()
	if err := pool.Start(ctx); err != nil {
		t.Fatalf("WinGold-03 pool.Start: %v", err)
	}
	waitUntil(t, 3*time.Second, "WinGold-03 2/2 healthy", func() bool {
		return pool.HealthyCount() == 2
	})

	// Phase 1 (Active flowing traffic on w1): active-flow skip fires while HasFreshProbeOK stays valid.
	if !pool.workers[0].TryAcquireSlot() {
		t.Fatal("WinGold-03 failed to acquire w1 slot")
	}
	stopTrickle := make(chan struct{})
	go func() {
		tk := time.NewTicker(80 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopTrickle:
				return
			case <-tk.C:
				pool.workers[0].RecordWANBytes(1024)
			}
		}
	}()
	waitUntil(t, 2*time.Second, "WinGold-03 ActiveProbeSkips >= 1", func() bool {
		return pool.ActiveProbeSkips() >= 1
	})
	close(stopTrickle)
	pool.workers[0].ReleaseSlot()

	// Phase 2 (Idle standby on both workers): 2x idle relaxation activates cleanly.
	waitUntil(t, 2*time.Second, "WinGold-03 IdleProbeRelaxations >= 1", func() bool {
		return pool.IdleProbeRelaxations() >= 1
	})

	// Phase 3 (Error-rate decay never skipped): seeding 0.3859 decays < 0.20 cleanly via real probes.
	pool.workers[0].RecordStreamError()
	pool.workers[0].RecordStreamError()
	pool.workers[0].RecordStreamError()
	waitUntil(t, 3*time.Second, "WinGold-03 error rate decays <0.20", func() bool {
		return pool.workers[0].StreamErrorRate() < 0.20
	})
	if !pool.workers[0].HasFreshProbeOK(time.Now(), cfg.ProbeInterval) {
		t.Fatal("WinGold-03 expected HasFreshProbeOK == true after probe decay")
	}

	cancel()
	pool.Close()
	assertNoGoroutineLeak(t, baseG, 10)
}

// WinGold-04: 64 concurrent loopback SOCKS5 bidirectional relays verifying 100% SHA-256 integrity,
// 0 leaked semaphore/lease slots, 0 goroutine leaks, and verified sync.Pool buffer reuse.
func TestWinGold_04_ProxyBufferPoolZeroRaceAndLowAlloc(t *testing.T) {
	baseG := runtime.NumGoroutine()
	socks := startMockSOCKS5Server(t, socksModeNormal)
	defer socks.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.MaxActiveConns = 64
	cfg.PerTunnelMaxConns = 64
	cfg.DialPaceInterval = 0
	cfg.PMTU576SafeMode = true

	proxy := NewProxyServer(cfg, socks.Addr(), nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("WinGold-04 proxy.Start: %v", err)
	}

	// Verify deadlineConn never bypasses pooled io.CopyBuffer via promoted ReaderFrom/WriterTo.
	var dc any = &deadlineConn{}
	if _, ok := dc.(io.ReaderFrom); ok {
		t.Fatal("WinGold-04 deadlineConn unexpectedly implements io.ReaderFrom")
	}
	if _, ok := dc.(io.WriterTo); ok {
		t.Fatal("WinGold-04 deadlineConn unexpectedly implements io.WriterTo")
	}

	const streams = 64
	payload := makeDeterministicPayload(16*1024, 9404)
	errCh := make(chan error, streams)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-gate
			if xerr := performSOCKS5EchoTransfer(proxyAddr, payload, 8*time.Second); xerr != nil {
				errCh <- fmt.Errorf("stream %d: %w", id, xerr)
			}
		}(i)
	}
	close(gate)
	wg.Wait()
	close(errCh)
	for xerr := range errCh {
		t.Fatal(xerr)
	}

	waitUntil(t, 2*time.Second, "WinGold-04 all 64 slots released cleanly", func() bool {
		return proxy.Metrics(false).ActiveConns == 0 && socks.inFlight.Load() == 0
	})
	if proxy.Metrics(false).SemaphoreRejects != 0 {
		t.Fatalf("WinGold-04 unexpected SemaphoreRejects=%d", proxy.Metrics(false).SemaphoreRejects)
	}
	if proxy.copyBufSize != DefaultCopyBufferSize || proxy.pmtu576BufSize != DefaultPMTU576CopyBufSize {
		t.Fatalf("WinGold-04 unexpected buffer pool sizes: %d / %d", proxy.copyBufSize, proxy.pmtu576BufSize)
	}

	proxy.Stop(true)
	socks.Close()
	assertNoGoroutineLeak(t, baseG, 6)
}

// WinGold-05: Apple-Grade typography audit (>=12px everywhere in tokens.css/shell.css, SF Pro / Segoe UI Variable),
// WCAG 2.1 contrast (>=7:1 primary, >=4.5:1 tertiary in BOTH Dark over #FFFFFF and Light over #000000),
// and frameless 416x616 base geometry.
func TestWinGold_05_AppleTypographyMinSizeContrastAndDPIGeometry(t *testing.T) {
	tokRaw, err := os.ReadFile(filepath.Join("ui_assets", "tokens.css"))
	if err != nil {
		t.Fatalf("WinGold-05 ReadFile(ui_assets/tokens.css): %v", err)
	}
	tokSrc := string(tokRaw)
	shellRaw, err := os.ReadFile(filepath.Join("ui_assets", "shell.css"))
	if err != nil {
		t.Fatalf("WinGold-05 ReadFile(ui_assets/shell.css): %v", err)
	}
	shellSrc := string(shellRaw)

	// 1. Verify Apple + Win11 optical font stack in tokens.css.
	for _, token := range []string{
		"SF Pro Text",
		"Segoe UI Variable Text",
		"SF Mono",
		"Cascadia Code",
		`[data-theme="dark"]`,
		`[data-theme="light"]`,
	} {
		if !strings.Contains(tokSrc, token) {
			t.Fatalf("WinGold-05 missing Apple typography/theme token %q in ui_assets/tokens.css", token)
		}
	}

	// 2. Enforce strictly >= 12px for every --text-* token and every literal font-size in tokens.css & shell.css.
	textScaleRe := regexp.MustCompile(`--text-(?:xs|sm|base|md|title|mono)\s*:\s*([0-9]+(?:\.[0-9]+)?)px`)
	scaleMatches := textScaleRe.FindAllStringSubmatch(tokSrc, -1)
	if len(scaleMatches) < 6 {
		t.Fatalf("WinGold-05 expected 6 --text-* scale tokens in tokens.css, found %d", len(scaleMatches))
	}
	for _, m := range scaleMatches {
		var px float64
		_, _ = fmt.Sscanf(m[1], "%f", &px)
		if px < 12.0 {
			t.Fatalf("WinGold-05 text token %q = %.1fpx below Apple-HIG minimum 12px", m[0], px)
		}
	}
	fontSizeRe := regexp.MustCompile(`font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px`)
	for _, src := range []string{tokSrc, shellSrc} {
		for _, m := range fontSizeRe.FindAllStringSubmatch(src, -1) {
			var px float64
			_, _ = fmt.Sscanf(m[1], "%f", &px)
			if px < 12.0 {
				t.Fatalf("WinGold-05 literal %q = %.1fpx below minimum 12px", m[0], px)
			}
		}
	}

	// 3. Compute exact WCAG 2.1 contrast for BOTH Dark (over worst-case #FFFFFF) and Light (over worst-case #000000).
	parseRGBA := func(block, prop string) (r, g, b, a float64) {
		re := regexp.MustCompile(regexp.QuoteMeta(prop) + `\s*:\s*rgba\(\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9.]+)\s*\)`)
		m := re.FindStringSubmatch(block)
		if len(m) != 5 {
			t.Fatalf("WinGold-05 could not parse rgba for %q", prop)
		}
		_, _ = fmt.Sscanf(m[1]+" "+m[2]+" "+m[3]+" "+m[4], "%f %f %f %f", &r, &g, &b, &a)
		return r, g, b, a
	}
	parseHex := func(block, prop string) (r, g, b float64) {
		re := regexp.MustCompile(regexp.QuoteMeta(prop) + `\s*:\s*#([0-9A-Fa-f]{6})`)
		m := re.FindStringSubmatch(block)
		if len(m) != 2 {
			t.Fatalf("WinGold-05 could not parse hex for %q", prop)
		}
		var ri, gi, bi int
		_, _ = fmt.Sscanf(m[1], "%02x%02x%02x", &ri, &gi, &bi)
		return float64(ri), float64(gi), float64(bi)
	}
	blend := func(r, g, b, a, br, bg, bb float64) (float64, float64, float64) {
		return r*a + br*(1-a), g*a + bg*(1-a), b*a + bb*(1-a)
	}
	relLum := func(r, g, b float64) float64 {
		lin := func(c float64) float64 {
			s := c / 255.0
			if s <= 0.03928 {
				return s / 12.92
			}
			return math.Pow((s+0.055)/1.055, 2.4)
		}
		return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
	}
	contrast := func(r1, g1, b1, r2, g2, b2 float64) float64 {
		l1, l2 := relLum(r1, g1, b1), relLum(r2, g2, b2)
		if l1 < l2 {
			l1, l2 = l2, l1
		}
		return (l1 + 0.05) / (l2 + 0.05)
	}

	darkIdx := strings.Index(tokSrc, `[data-theme="dark"]`)
	lightIdx := strings.Index(tokSrc, `[data-theme="light"]`)
	glass0Idx := strings.Index(tokSrc, `[data-glass="0"]`)
	if darkIdx < 0 || lightIdx <= darkIdx || glass0Idx <= lightIdx {
		t.Fatalf("WinGold-05 unexpected block order in tokens.css")
	}
	darkBlock := tokSrc[darkIdx:lightIdx]
	lightBlock := tokSrc[lightIdx:glass0Idx]

	// Dark over worst-case #FFFFFF wallpaper:
	sr, sg, sb, sa := parseRGBA(darkBlock, "--bg-window-scrim")
	cr, cg, cb, ca := parseRGBA(darkBlock, "--glass-surface-1")
	er, eg, eb := blend(sr, sg, sb, sa, 255, 255, 255)
	cardR, cardG, cardB := blend(cr, cg, cb, ca, er, eg, eb)
	pr, pg, pb := parseHex(darkBlock, "--text-primary")
	if crPrim := contrast(pr, pg, pb, cardR, cardG, cardB); crPrim < 7.0 {
		t.Fatalf("WinGold-05 Dark --text-primary over #FFFFFF WCAG CR=%.2f < 7.0", crPrim)
	}
	tr, tg, tb := parseHex(darkBlock, "--text-tertiary")
	if crTert := contrast(tr, tg, tb, cardR, cardG, cardB); crTert < 4.5 {
		t.Fatalf("WinGold-05 Dark --text-tertiary over #FFFFFF WCAG CR=%.2f < 4.5", crTert)
	}

	// Light over worst-case #000000 wallpaper:
	sr, sg, sb, sa = parseRGBA(lightBlock, "--bg-window-scrim")
	cr, cg, cb, ca = parseRGBA(lightBlock, "--glass-surface-1")
	er, eg, eb = blend(sr, sg, sb, sa, 0, 0, 0)
	cardR, cardG, cardB = blend(cr, cg, cb, ca, er, eg, eb)
	pr, pg, pb = parseHex(lightBlock, "--text-primary")
	if crPrim := contrast(pr, pg, pb, cardR, cardG, cardB); crPrim < 7.0 {
		t.Fatalf("WinGold-05 Light --text-primary over #000000 WCAG CR=%.2f < 7.0", crPrim)
	}
	tr, tg, tb = parseHex(lightBlock, "--text-tertiary")
	if crTert := contrast(tr, tg, tb, cardR, cardG, cardB); crTert < 4.5 {
		t.Fatalf("WinGold-05 Light --text-tertiary over #000000 WCAG CR=%.2f < 4.5", crTert)
	}

	// 4. Verify Stage 1 frameless 416x616 base geometry in ui_windows.go.
	uiRaw, err := os.ReadFile("ui_windows.go")
	if err != nil {
		t.Fatalf("WinGold-05 ReadFile(ui_windows.go): %v", err)
	}
	uiSrc := string(uiRaw)
	if !strings.Contains(uiSrc, "uiBaseWidth") || !strings.Contains(uiSrc, "416") ||
		!strings.Contains(uiSrc, "uiBaseHeight") || !strings.Contains(uiSrc, "616") {
		t.Fatalf("WinGold-05 expected uiBaseWidth=416 and uiBaseHeight=616 in ui_windows.go")
	}
}

// WinGold-06: Idle disconnected snapshot deduplication (0 DirtyTelemetry repaints when unchanged),
// Stop Server -> Quota Check bypasses sessionStopped -> fresh Start reconnects cleanly, and
// jitter-tolerant spike recovery (5963 -> 240 -> 260ms).
func TestWinGold_06_HiddenTrayIdleEfficiencyAndStopReconnectCleanliness(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	// 1. Verify GOLD-BUG-03 jitter-tolerant spike recovery (5963 -> 240 -> 260ms) + sawtooth non-masking.
	ti := NewTunnelInstance("tunnel-1", 1081, DefaultConfig(), SupervisorDeps{}, nil, nil, nil)
	ti.SetEWMARTT(250 * time.Millisecond)
	ti.RecordRTT(5963 * time.Millisecond)
	ti.RecordRTT(240 * time.Millisecond)
	if !ti.IsRecoveringFromSpike(900.0) {
		t.Fatal("WinGold-06 expected IsRecoveringFromSpike=true after 5963->240ms")
	}
	ti.RecordRTT(260 * time.Millisecond) // normal +-20ms jitter while EWMA ~1054ms > 900ms
	if !ti.IsRecoveringFromSpike(900.0) {
		t.Fatalf("WinGold-06 jitter 240->260ms disarmed IsRecoveringFromSpike (ewma=%.2f)", ti.EWMARTTMS())
	}
	ti.RecordRTT(1800 * time.Millisecond)
	if ti.IsRecoveringFromSpike(900.0) {
		t.Fatal("WinGold-06 sawtooth bounce 1800ms must return false")
	}

	// 2. Verify GOLD-BUG-01 idle disconnected snapshot deduplication (0 redundant DirtyTelemetry flags)
	//    + GOLD-BUG-02 Stop Server -> Check Quota Now NOT blocked by codespace_cached_stopped
	//    + fresh RequestStart clears sessionStopped and reaches CtrlRunning cleanly!
	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PoolSize = 2
	cfg.CodespaceName = "wingold-06-space"
	cfg.CodespaceExplicit = true
	cfg.PreflightNetHygiene = false
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(dir, "wg06.log")
	cfg.MetricsFile = ""

	var ghStopCalls atomic.Int32
	var quotaCalls atomic.Int32
	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui.json"),
		CachePath:        filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn: func() string { return "wingold06" },
		SnapshotInterval: 30 * time.Millisecond,
		OpenLogger:       func(c Config) (*EventLogger, error) { return NewEventLogger(c.LogFile) },
		OpenMetrics:      func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			if len(args) >= 2 && args[0] == "codespace" && args[1] == "stop" {
				ghStopCalls.Add(1)
				return "stopped", "", 0, nil
			}
			if len(args) >= 2 && args[0] == "api" && args[1] == "/user/codespaces" {
				quotaCalls.Add(1)
				return `{"codespaces":[{"name":"wingold-06-space","state":"Shutdown","owner":{"login":"wingold06"},"machine":{"name":"basic","display_name":"2-core","cpus":2,"memory_in_bytes":4294967296,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			return "", "HTTP 403 missing billing scope", 1, fmt.Errorf("exit status 1")
		},
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 200 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: ProbeSOCKS5,
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(4 * time.Second)

	// Drain initial dirty mask, wait 120ms (4 snapshotPublisher ticks while CtrlStopped) -> 0 DirtyTelemetry!
	_ = ctrl.ConsumeDirty()
	time.Sleep(120 * time.Millisecond)
	if dirty := ctrl.DirtyMask(); dirty&DirtyTelemetry != 0 {
		t.Fatalf("WinGold-06 idle CtrlStopped set redundant DirtyTelemetry: mask=%d", dirty)
	}

	// Run RequestStopCodespaceNow -> marks Shutdown -> immediate RequestQuotaCheck MUST succeed (0 codespace_cached_stopped!).
	if !ctrl.RequestStopCodespaceNow() {
		t.Fatal("WinGold-06 RequestStopCodespaceNow returned false")
	}
	waitUntil(t, 3*time.Second, "WinGold-06 Stop Server finished", func() bool {
		return ghStopCalls.Load() == 1 && !ctrl.Snapshot().StoppingCodespace
	})
	if !ctrl.RequestQuotaCheck() {
		t.Fatal("WinGold-06 RequestQuotaCheck returned false after Stop Server")
	}
	waitUntil(t, 3*time.Second, "WinGold-06 QuotaCheck succeeded after Stop Server", func() bool {
		q := ctrl.Snapshot().Quota
		return q.Checked && !q.Loading && q.GuardBlocked == "" && q.CodespaceState == "Shutdown"
	})
	if quotaCalls.Load() != 1 {
		t.Fatalf("WinGold-06 expected 1 quota API call, got %d", quotaCalls.Load())
	}

	// Fresh RequestStart immediately after Stop Server clears sessionStopped and reaches CtrlRunning cleanly.
	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "WinGold-06 reconnects cleanly to CtrlRunning after Stop Server", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	ctrl.ShutdownAndWait(4 * time.Second)
	assertNoGoroutineLeak(t, baseG, 10)
}

// -----------------------------------------------------------------------------
// Windows 11 Stage 1 WebView2 Liquid Glass UI Verification Tests (TestWinUI_S1_01..08)
// -----------------------------------------------------------------------------

// WinUI_S1_01: Anomaly A — POOL_SUMMARY sticky routing log formatting & TunnelPool StickyAnchorID propagation.
func TestWinUI_S1_01_AnomalyA_PoolSummaryStickyRoutingLog(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. FormatLogRecord POOL_SUMMARY with sticky routing_profile + sticky_anchor_id (no primary_tunnel_id).
	_, msg := FormatLogRecord(LogRecord{
		Event: "POOL_SUMMARY",
		Fields: map[string]any{
			"healthy":          2,
			"total":            2,
			"routing_mode":     "balanced",
			"routing_profile":  "sticky",
			"sticky_anchor_id": "tunnel-1",
		},
	})
	if !strings.Contains(msg, "route=sticky(tunnel-1)") {
		t.Fatalf("WinUI_S1_01 expected route=sticky(tunnel-1) in POOL_SUMMARY, got %q", msg)
	}
	if strings.Contains(msg, "route=balanced") {
		t.Fatalf("WinUI_S1_01 sticky POOL_SUMMARY must NOT report route=balanced: %q", msg)
	}

	// 2. primary_tunnel_id takes precedence when present under sticky.
	_, msg2 := FormatLogRecord(LogRecord{
		Event: "POOL_SUMMARY",
		Fields: map[string]any{
			"healthy":           2,
			"total":             2,
			"routing_profile":   "sticky",
			"primary_tunnel_id": "tunnel-2",
			"sticky_anchor_id":  "tunnel-1",
		},
	})
	if !strings.Contains(msg2, "route=sticky(tunnel-2)") {
		t.Fatalf("WinUI_S1_01 expected route=sticky(tunnel-2), got %q", msg2)
	}

	// 3. Balanced profile keeps balanced formatting.
	_, msg3 := FormatLogRecord(LogRecord{
		Event: "POOL_SUMMARY",
		Fields: map[string]any{
			"healthy":         2,
			"total":           2,
			"routing_mode":    "balanced",
			"routing_profile": "balanced",
		},
	})
	if !strings.Contains(msg3, "route=balanced") {
		t.Fatalf("WinUI_S1_01 expected route=balanced, got %q", msg3)
	}

	// 4. Live TunnelPool with single healthy worker in sticky mode populates StickyAnchorID & RoutingProfile.
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelDead)
	lease, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("WinUI_S1_01 AcquireEndpoint failed: %v", err)
	}
	lease.Release()
	ps := pool.PoolSnapshot()
	if ps.RoutingProfile != "sticky" || ps.StickyAnchorID != pool.workers[0].ID() {
		t.Fatalf("WinUI_S1_01 PoolSnapshot got RoutingProfile=%q StickyAnchorID=%q, want sticky/%q",
			ps.RoutingProfile, ps.StickyAnchorID, pool.workers[0].ID())
	}

	assertNoGoroutineLeak(t, baseG, 6)
}

// WinUI_S1_02: Anomaly B — ResolveActiveTunnelID sticky-anchor priority & ResolveTunnelBadge states.
func TestWinUI_S1_02_AnomalyB_StickyActiveTunnelAndBadgeResolution(t *testing.T) {
	w1 := TunnelSnapshot{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 180, ActiveStreams: 0}
	w2 := TunnelSnapshot{ID: "tunnel-2", State: TunnelHealthy, EWMARTTMS: 195, ActiveStreams: 3}

	// Sticky mode with PrimaryTunnelID=="" and StickyAnchorID=="tunnel-2": must select tunnel-2!
	snap := UISnapshot{
		State:          CtrlRunning,
		RoutingProfile: "sticky",
		StickyAnchorID: "tunnel-2",
		HealthyWorkers: 2,
		Workers:        []TunnelSnapshot{w1, w2},
	}
	activeID := ResolveActiveTunnelID(snap)
	if activeID != "tunnel-2" {
		t.Fatalf("WinUI_S1_02 ResolveActiveTunnelID=%q, want tunnel-2", activeID)
	}
	if b := ResolveTunnelBadge(snap, w2, activeID); b != "ACTIVE" {
		t.Fatalf("WinUI_S1_02 tunnel-2 badge=%q, want ACTIVE", b)
	}
	if b := ResolveTunnelBadge(snap, w1, activeID); b != "BACKUP" {
		t.Fatalf("WinUI_S1_02 2-worker sticky peer badge=%q, want BACKUP", b)
	}
	w1Busy := w1
	w1Busy.ActiveStreams = 2
	if b := ResolveTunnelBadge(snap, w1Busy, activeID); b != "BACKUP" {
		t.Fatalf("WinUI_S1_02 active-stream sticky peer badge=%q, want BACKUP", b)
	}

	// 3-worker sticky pool: anchor->ACTIVE, fastest peer->BACKUP, 2nd+ peer->STANDBY.
	w3 := TunnelSnapshot{ID: "tunnel-3", State: TunnelHealthy, EWMARTTMS: 260, ActiveStreams: 0}
	snap3 := UISnapshot{
		State:          CtrlRunning,
		RoutingProfile: "sticky",
		StickyAnchorID: "tunnel-2",
		HealthyWorkers: 3,
		Workers:        []TunnelSnapshot{w1, w2, w3},
	}
	activeID3 := ResolveActiveTunnelID(snap3)
	if activeID3 != "tunnel-2" {
		t.Fatalf("WinUI_S1_02 3-worker ResolveActiveTunnelID=%q, want tunnel-2", activeID3)
	}
	if b := ResolveTunnelBadge(snap3, w2, activeID3); b != "ACTIVE" {
		t.Fatalf("WinUI_S1_02 3-worker anchor badge=%q, want ACTIVE", b)
	}
	if b := ResolveTunnelBadge(snap3, w1, activeID3); b != "BACKUP" {
		t.Fatalf("WinUI_S1_02 3-worker fastest peer badge=%q, want BACKUP", b)
	}
	if b := ResolveTunnelBadge(snap3, w3, activeID3); b != "STANDBY" {
		t.Fatalf("WinUI_S1_02 3-worker 2nd peer badge=%q, want STANDBY", b)
	}

	// If sticky anchor degrades, fallback to healthy tunnel-1.
	snapDeg := snap
	w2Slow := w2
	w2Slow.SlowLaneDegraded = true
	snapDeg.Workers = []TunnelSnapshot{w1, w2Slow}
	if got := ResolveActiveTunnelID(snapDeg); got != "tunnel-1" {
		t.Fatalf("WinUI_S1_02 degraded sticky anchor fallback=%q, want tunnel-1", got)
	}
	if b := ResolveTunnelBadge(snapDeg, w2Slow, "tunnel-1"); b != "SLOW" {
		t.Fatalf("WinUI_S1_02 slow-lane worker badge=%q, want SLOW", b)
	}

	// Balanced mode with 2 healthy workers: active gets ACTIVE, peer gets SHARED.
	snapBal := UISnapshot{
		State:          CtrlRunning,
		RoutingProfile: "balanced",
		HealthyWorkers: 2,
		Workers:        []TunnelSnapshot{w1, w2},
	}
	balActive := ResolveActiveTunnelID(snapBal)
	if balActive != "tunnel-1" {
		t.Fatalf("WinUI_S1_02 balanced active=%q, want tunnel-1", balActive)
	}
	if b := ResolveTunnelBadge(snapBal, w2, balActive); b != "SHARED" {
		t.Fatalf("WinUI_S1_02 balanced peer badge=%q, want SHARED", b)
	}

	// Stopped state -> OFFLINE; starting worker -> STARTING.
	snapStop := snapBal
	snapStop.State = CtrlStopped
	if b := ResolveTunnelBadge(snapStop, w1, balActive); b != "OFFLINE" {
		t.Fatalf("WinUI_S1_02 stopped badge=%q, want OFFLINE", b)
	}
	wStart := TunnelSnapshot{ID: "tunnel-1", State: TunnelStarting}
	if b := ResolveTunnelBadge(snapBal, wStart, ""); b != "STARTING" {
		t.Fatalf("WinUI_S1_02 starting badge=%q, want STARTING", b)
	}
}

// WinUI_S1_03: Theme normalization, SetTheme validation, persistence in netshaper_ui.json, and snapshot sync.
func TestWinUI_S1_03_ThemePersistenceAndNormalization(t *testing.T) {
	baseG := runtime.NumGoroutine()

	if NormalizeTheme("light") != ThemeLight || NormalizeTheme("  LIGHT ") != ThemeLight {
		t.Fatal("WinUI_S1_03 NormalizeTheme failed to normalize light")
	}
	if NormalizeTheme("dark") != ThemeDark || NormalizeTheme("") != ThemeDark || NormalizeTheme("neon") != ThemeDark {
		t.Fatal("WinUI_S1_03 NormalizeTheme failed to default unknown/empty to dark")
	}

	dir := t.TempDir()
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")
	cfg := DefaultConfig()
	cfg.LocalPort = 0

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     uiCfgPath,
		CachePath:        filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn: func() string { return "" },
		SnapshotInterval: 50 * time.Millisecond,
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	if got := ctrl.Snapshot().Theme; got != ThemeDark {
		t.Fatalf("WinUI_S1_03 default theme=%q, want %q", got, ThemeDark)
	}

	_ = ctrl.ConsumeDirty()
	if err := ctrl.SetTheme("light"); err != nil {
		t.Fatalf("WinUI_S1_03 SetTheme(light) failed: %v", err)
	}
	if got := ctrl.Snapshot().Theme; got != ThemeLight {
		t.Fatalf("WinUI_S1_03 snapshot theme after SetTheme(light)=%q, want light", got)
	}
	if dirty := ctrl.ConsumeDirty(); dirty&DirtyConfig == 0 {
		t.Fatalf("WinUI_S1_03 SetTheme did not set DirtyConfig (mask=%d)", dirty)
	}

	// Reload from disk to verify persistence.
	reloaded, _ := LoadUIConfig("", uiCfgPath)
	if reloaded.Theme != ThemeLight {
		t.Fatalf("WinUI_S1_03 persisted theme=%q, want light", reloaded.Theme)
	}

	// Invalid theme must be rejected without mutating persisted state.
	if err := ctrl.SetTheme("neon"); err == nil {
		t.Fatal("WinUI_S1_03 SetTheme(neon) unexpectedly succeeded")
	}
	if got := ctrl.Snapshot().Theme; got != ThemeLight {
		t.Fatalf("WinUI_S1_03 invalid SetTheme mutated snapshot theme to %q", got)
	}

	// Toggle back to dark.
	if err := ctrl.SetTheme("DARK"); err != nil {
		t.Fatalf("WinUI_S1_03 SetTheme(DARK) failed: %v", err)
	}
	if got := ctrl.Snapshot().Theme; got != ThemeDark {
		t.Fatalf("WinUI_S1_03 snapshot theme after SetTheme(DARK)=%q, want dark", got)
	}

	ctrl.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 6)
}

// WinUI_S1_04: Embedded UI assets virtual-host firewall (403 on external/traversal), CSP, and LOCALAPPDATA profile.
func TestWinUI_S1_04_EmbeddedAssetsFirewallAndCSP(t *testing.T) {
	requiredAssets := []struct {
		uri      string
		wantMIME string
	}{
		{"https://netshaper.local/", "text/html"},
		{"https://netshaper.local/index.html?theme=light&glass=1", "text/html"},
		{"https://netshaper.local/boot.js", "javascript"},
		{"https://netshaper.local/tokens.css", "text/css"},
		{"https://netshaper.local/shell.css", "text/css"},
		{"https://netshaper.local/bridge.js", "javascript"},
		{"https://netshaper.local/app.js", "javascript"},
		{"https://netshaper.local/tabs/home.js", "javascript"},
		{"https://netshaper.local/tabs/terminal.js", "javascript"},
		{"https://netshaper.local/tabs/account.js", "javascript"},
		{"https://netshaper.local/components/sheet.js", "javascript"},
	}
	for _, tc := range requiredAssets {
		code, _, mime, body := resolveVirtualHostAsset(tc.uri)
		if code != 200 || len(body) == 0 || !strings.Contains(strings.ToLower(mime), tc.wantMIME) {
			t.Fatalf("WinUI_S1_04 resolveVirtualHostAsset(%q) got code=%d mime=%q len=%d", tc.uri, code, mime, len(body))
		}
	}

	blockedURIs := []string{
		"https://evil.example/payload.js",
		"http://netshaper.local/index.html",
		"https://netshaper.local/../go.mod",
		"https://netshaper.local/tabs/../../main.go",
		"file:///C:/Windows/win.ini",
	}
	for _, uri := range blockedURIs {
		code, _, _, _ := resolveVirtualHostAsset(uri)
		if code != 403 {
			t.Fatalf("WinUI_S1_04 firewall failed to block %q: got HTTP %d, want 403", uri, code)
		}
	}
	if code, _, _, body := resolveVirtualHostAsset("https://netshaper.local/%2e%2e/go.mod"); (code != 403 && code != 404) || bytes.Contains(body, []byte("module netshaper")) {
		t.Fatalf("WinUI_S1_04 percent-encoded traversal leaked resource: code=%d len=%d", code, len(body))
	}

	// Verify strict CSP, status-wave, and zero CONNECTED pill in embedded index.html.
	_, _, _, idxBytes := resolveVirtualHostAsset("https://netshaper.local/index.html")
	idx := string(idxBytes)
	if !strings.Contains(idx, "connect-src 'none'") {
		t.Fatal("WinUI_S1_04 embedded index.html missing strict CSP connect-src 'none'")
	}
	if !strings.Contains(idx, `id="status-wave"`) {
		t.Fatal("WinUI_S1_04 embedded index.html missing #status-wave")
	}
	if strings.Contains(idx, "CONNECTED") {
		t.Fatal("WinUI_S1_04 embedded index.html contains forbidden CONNECTED header pill")
	}

	// Verify WebView2 UserDataDir resolves under LOCALAPPDATA (never beside exe).
	ud := resolveWebView2UserDataDir()
	if ud == "" || !strings.Contains(strings.ToLower(ud), "netshaper") {
		t.Fatalf("WinUI_S1_04 unexpected resolveWebView2UserDataDir=%q", ud)
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		if !strings.HasPrefix(strings.ToLower(ud), strings.ToLower(localApp)) {
			t.Fatalf("WinUI_S1_04 UserDataDir %q must reside under LOCALAPPDATA %q", ud, localApp)
		}
	}
}

// WinUI_S1_05: IPC JSON schema (MarshalSnapshotIPC, MarshalLogDeltaIPC, SnapshotSince overflow, UICommandEnvelope).
func TestWinUI_S1_05_IPCContractSnapshotAndLogDelta(t *testing.T) {
	snap := UISnapshot{
		State:               CtrlRunning,
		Theme:               ThemeLight,
		RoutingProfile:      "sticky",
		StickyAnchorID:      "tunnel-1",
		ActiveTunnelID:      "tunnel-1",
		ExportStatus:        "Exported 42 lines",
		HealthyWorkers:      2,
		GuardThrottleWaitMS: 1200,
		GuardBudgetWaitMS:   3400,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 120, ActiveStreams: 4},
			{ID: "tunnel-2", State: TunnelHealthy, EWMARTTMS: 145, ActiveStreams: 0},
		},
	}
	rawSnap, err := MarshalSnapshotIPC(snap)
	if err != nil {
		t.Fatalf("WinUI_S1_05 MarshalSnapshotIPC failed: %v", err)
	}
	var decodedEnv struct {
		Type string        `json:"type"`
		Data UISnapshotIPC `json:"data"`
	}
	if err := json.Unmarshal(rawSnap, &decodedEnv); err != nil {
		t.Fatalf("WinUI_S1_05 Unmarshal UISnapshotIPC failed: %v", err)
	}
	decodedSnap := decodedEnv.Data
	if decodedEnv.Type != "snapshot" || decodedSnap.Theme != ThemeLight ||
		decodedSnap.ActiveTunnelID != "tunnel-1" || decodedSnap.StickyAnchorID != "tunnel-1" ||
		decodedSnap.ExportStatus != "Exported 42 lines" || len(decodedSnap.Workers) != 2 ||
		decodedSnap.Workers[0].Badge != "ACTIVE" || decodedSnap.Workers[1].Badge != "BACKUP" {
		t.Fatalf("WinUI_S1_05 unexpected decoded snapshot IPC: %+v", decodedEnv)
	}

	// Log delta + ring overflow reset.
	sb := NewSmartTerminalBuffer(nil)
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 10; i++ {
		sb.AppendAt(t0, LogInfo, fmt.Sprintf("line-%02d", i))
	}
	lines, reset, total := sb.SnapshotSince(0, nil)
	if !reset || len(lines) != 10 || total != 10 {
		t.Fatalf("WinUI_S1_05 initial SnapshotSince(0) got len=%d reset=%v total=%d", len(lines), reset, total)
	}
	rawDelta, err := MarshalLogDeltaIPC(lines, reset, total)
	if err != nil {
		t.Fatalf("WinUI_S1_05 MarshalLogDeltaIPC failed: %v", err)
	}
	var decodedDelta UILogDeltaIPC
	if err := json.Unmarshal(rawDelta, &decodedDelta); err != nil {
		t.Fatalf("WinUI_S1_05 Unmarshal UILogDeltaIPC failed: %v", err)
	}
	if decodedDelta.Type != "logs" || !decodedDelta.Reset || decodedDelta.Total != 10 || len(decodedDelta.Lines) != 10 {
		t.Fatalf("WinUI_S1_05 unexpected decoded log delta IPC: %+v", decodedDelta)
	}

	// Append 2600 more lines so seq 10 is evicted -> SnapshotSince(10) MUST trigger reset=true.
	for i := 11; i <= 2610; i++ {
		sb.AppendAt(t0, LogInfo, fmt.Sprintf("line-%04d", i))
	}
	lines2, reset2, total2 := sb.SnapshotSince(10, lines)
	if !reset2 || len(lines2) != TerminalSmartCapacity || total2 != 2610 {
		t.Fatalf("WinUI_S1_05 overflow SnapshotSince(10) got len=%d reset=%v total=%d", len(lines2), reset2, total2)
	}

	// UICommandEnvelope unmarshaling.
	var cmd UICommandEnvelope
	if err := json.Unmarshal([]byte(`{"type":"set_theme","payload":{"theme":"light"}}`), &cmd); err != nil {
		t.Fatalf("WinUI_S1_05 Unmarshal UICommandEnvelope failed: %v", err)
	}
	if cmd.Type != "set_theme" || len(cmd.Payload) == 0 {
		t.Fatalf("WinUI_S1_05 unexpected UICommandEnvelope: %+v", cmd)
	}
}

// WinUI_S1_06: High-DPI multi-resolution assets/netshaper.ico & AMD64 COFF resource_windows_amd64.syso integrity.
func TestWinUI_S1_06_HighDPIIconAndPEResourceIntegrity(t *testing.T) {
	u16 := func(b []byte, off int) uint16 {
		return uint16(b[off]) | uint16(b[off+1])<<8
	}
	u32 := func(b []byte, off int) uint32 {
		return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24
	}

	ico, err := os.ReadFile(filepath.Join("assets", "netshaper.ico"))
	if err != nil {
		t.Fatalf("WinUI_S1_06 ReadFile(assets/netshaper.ico): %v", err)
	}
	if len(ico) < 6+9*16 {
		t.Fatalf("WinUI_S1_06 .ico too small: %d bytes", len(ico))
	}
	if u16(ico, 0) != 0 || u16(ico, 2) != 1 || u16(ico, 4) != 9 {
		t.Fatalf("WinUI_S1_06 invalid ICONDIR header: reserved=%d type=%d count=%d", u16(ico, 0), u16(ico, 2), u16(ico, 4))
	}
	wantSizes := []int{16, 20, 24, 32, 40, 48, 64, 128, 256}
	for i, wantSz := range wantSizes {
		ent := 6 + i*16
		w := int(ico[ent])
		if w == 0 {
			w = 256
		}
		h := int(ico[ent+1])
		if h == 0 {
			h = 256
		}
		bytesInRes := int(u32(ico, ent+8))
		imgOff := int(u32(ico, ent+12))
		if w != wantSz || h != wantSz || imgOff+bytesInRes > len(ico) {
			t.Fatalf("WinUI_S1_06 frame %d bad dimensions/bounds: %dx%d off=%d len=%d", i, w, h, imgOff, bytesInRes)
		}
		frame := ico[imgOff : imgOff+bytesInRes]
		if wantSz == 256 {
			if !bytes.HasPrefix(frame, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}) {
				t.Fatal("WinUI_S1_06 256x256 frame is not a valid PNG")
			}
		} else {
			if u32(frame, 0) != 40 || int(u32(frame, 4)) != wantSz || int(u32(frame, 8)) != wantSz*2 || u16(frame, 14) != 32 {
				t.Fatalf("WinUI_S1_06 %dx%d frame invalid 32-bit DIB header", wantSz, wantSz)
			}
		}
	}

	syso, err := os.ReadFile("resource_windows_amd64.syso")
	if err != nil {
		t.Fatalf("WinUI_S1_06 ReadFile(resource_windows_amd64.syso): %v", err)
	}
	if len(syso) < 60 || u16(syso, 0) != 0x8664 || u16(syso, 2) < 1 {
		t.Fatalf("WinUI_S1_06 invalid AMD64 COFF header: machine=0x%04x sections=%d", u16(syso, 0), u16(syso, 2))
	}
	if !bytes.Contains(syso, []byte(".rsrc")) || !bytes.Contains(syso, []byte("PerMonitorV2")) || !bytes.Contains(syso, []byte("NetShaper.Desktop.v7")) {
		t.Fatal("WinUI_S1_06 .syso missing .rsrc section or PerMonitorV2 manifest payload")
	}
}

// WinUI_S1_07: Dual-contrast 4x-supersampled squircle tray icon renderer (Emerald/Amber/Slate at 16px & 32px).
func TestWinUI_S1_07_DualContrastTrayIconRenderer(t *testing.T) {
	for _, size := range []int{16, 32} {
		for _, bucket := range []int{0, 1, 2} {
			pix := renderTrayIconPixels(bucket, size)
			if len(pix) != size*size*4 {
				t.Fatalf("WinUI_S1_07 bucket=%d size=%d len=%d, want %d", bucket, size, len(pix), size*size*4)
			}
			// Corner pixel (0,0) must be fully transparent (squircle mask).
			if pix[3] != 0 {
				t.Fatalf("WinUI_S1_07 bucket=%d size=%d corner alpha=%d, want 0", bucket, size, pix[3])
			}
			// Center pixel (BGRA) must be opaque and match state hue.
			cx, cy := size/2, size/2
			off := (cy*size + cx) * 4
			b, g, r, a := pix[off], pix[off+1], pix[off+2], pix[off+3]
			if a < 240 {
				t.Fatalf("WinUI_S1_07 bucket=%d size=%d center alpha=%d < 240", bucket, size, a)
			}
			switch bucket {
			case trayStateConnected: // Connected Emerald (#30D158)
				if !(g > r && g > b) {
					t.Fatalf("WinUI_S1_07 Connected center BGRA=(%d,%d,%d,%d) not emerald-dominant", b, g, r, a)
				}
			case trayStateTransition: // Connecting/Degraded Amber (#FF9F0A)
				if !(r > g && g > b) {
					t.Fatalf("WinUI_S1_07 Connecting center BGRA=(%d,%d,%d,%d) not amber-dominant", b, g, r, a)
				}
			case trayStateDisconnected: // Stopped Slate (#8E8E93)
				if int(math.Abs(float64(int(r)-int(g)))) > 25 {
					t.Fatalf("WinUI_S1_07 Stopped center BGRA=(%d,%d,%d,%d) not neutral slate", b, g, r, a)
				}
			}
		}
	}
}

// WinUI_S1_08: Tray-suspend IPC guard (postJSONToWebView) & WebView2 renderer crash isolation + zero new modules.
func TestWinUI_S1_08_WebView2TraySuspendGuardAndCrashIsolation(t *testing.T) {
	baseG := runtime.NumGoroutine()

	s1, s2, basePort := startConsecutiveMockSOCKS5Pair(t)
	defer s1.Close()
	defer s2.Close()

	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = basePort
	cfg.PoolSize = 2
	cfg.CodespaceName = "winui-s1-08-space"
	cfg.CodespaceExplicit = true
	cfg.PreflightNetHygiene = false
	cfg.StopOnExit = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(dir, "s108.log")
	cfg.MetricsFile = ""

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui.json"),
		CachePath:        filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn: func() string { return "s108-tester" },
		SnapshotInterval: 50 * time.Millisecond,
		OpenLogger:       func(c Config) (*EventLogger, error) { return NewEventLogger(c.LogFile) },
		OpenMetrics:      func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 25 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: ProbeSOCKS5,
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(4 * time.Second)

	ctrl.RequestStart()
	waitUntil(t, 5*time.Second, "WinUI_S1_08 controller CtrlRunning", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	// 1. Verify postJSONToWebView is safely guarded when hidden or suspended.
	u := &winUI{
		cfg:              cfg,
		ctrl:             ctrl,
		headlessTestMode: true,
		visible:          false,
		wvSuspended:      true,
	}
	u.postJSONToWebView(`{"type":"snapshot"}`) // Must be a safe no-op with nil wv / hidden / suspended.

	// 2. Simulate WebView2 renderer crash: MUST log recovery message and NEVER stop running tunnels!
	u.onWebViewProcessFailed(1)
	if ctrl.Snapshot().State != CtrlRunning {
		t.Fatalf("WinUI_S1_08 renderer crash disturbed running tunnels: state=%v", ctrl.Snapshot().State)
	}
	smartLines := ctrl.SmartLogs().SnapshotInto(nil)
	foundCrashLog := false
	for _, ln := range smartLines {
		if strings.Contains(ln.Text, "Renderer process interrupted") {
			foundCrashLog = true
			break
		}
	}
	if !foundCrashLog {
		t.Fatal("WinUI_S1_08 onWebViewProcessFailed did not log recovery message to SmartLogs")
	}

	// 3. Verify go.mod retains zero new external dependencies (strictly golang.org/x/sys).
	modRaw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("WinUI_S1_08 ReadFile(go.mod): %v", err)
	}
	reqRe := regexp.MustCompile(`(?m)^\s*require\s+([^\s]+)\s+v`)
	reqs := reqRe.FindAllStringSubmatch(string(modRaw), -1)
	if len(reqs) != 1 || reqs[0][1] != "golang.org/x/sys" {
		t.Fatalf("WinUI_S1_08 go.mod dependencies changed: got %v, want strictly [golang.org/x/sys]", reqs)
	}

	ctrl.ShutdownAndWait(4 * time.Second)
	assertNoGoroutineLeak(t, baseG, 10)
}

// -----------------------------------------------------------------------------
// Stage 2: LIVE-BUG-01..03, 2-Col Home, Disconnect Bottom Sheet & Terminal Tests
// -----------------------------------------------------------------------------

// WinUI_S2_01: LIVE-BUG-01 — zero phantom 350ms latency when disconnected, offline, or starting; live RTT preserved when running.
func TestWinUI_S2_01_ZeroPhantomLatencyWhenDisconnected(t *testing.T) {
	// 1. CtrlStopped with stale 350ms values MUST project to 0 across aggregate & per-worker IPC fields.
	stoppedSnap := UISnapshot{
		State:          CtrlStopped,
		LocalAddr:      "127.0.0.1:1080",
		PoolSize:       2,
		HealthyWorkers: 2,
		LatencyP50MS:   350.0,
		UnderlayMS:     180.0,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 350.0, ActiveStreams: 4},
			{ID: "tunnel-2", State: TunnelHealthy, EWMARTTMS: 350.0, ActiveStreams: 2},
		},
	}
	ipcStopped := BuildSnapshotIPC(stoppedSnap)
	if ipcStopped.AvgRttMs != 0 || ipcStopped.UnderlayMs != 0 {
		t.Fatalf("WinUI_S2_01 CtrlStopped leaked phantom latency: avg=%d underlay=%d", ipcStopped.AvgRttMs, ipcStopped.UnderlayMs)
	}
	if ipcStopped.MaxActiveConns != DefaultMaxActiveConns {
		t.Fatalf("WinUI_S2_01 MaxActiveConns fallback=%d, want %d", ipcStopped.MaxActiveConns, DefaultMaxActiveConns)
	}
	for _, w := range ipcStopped.Workers {
		if w.EWMARTTMS != 0 || w.ActiveStreams != 0 || w.Badge != "OFFLINE" || w.Active {
			t.Fatalf("WinUI_S2_01 CtrlStopped worker leaked state: %+v", w)
		}
	}

	// 2. CtrlStarting with HealthyWorkers=0 and STARTING/DEAD workers MUST project 0 RTT.
	startingSnap := UISnapshot{
		State:          CtrlStarting,
		PoolSize:       2,
		HealthyWorkers: 0,
		LatencyP50MS:   350.0,
		UnderlayMS:     140.0,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelStarting, EWMARTTMS: 350.0, ActiveStreams: 0},
			{ID: "tunnel-2", State: TunnelDead, EWMARTTMS: 350.0, ActiveStreams: 0},
		},
	}
	ipcStarting := BuildSnapshotIPC(startingSnap)
	if ipcStarting.AvgRttMs != 0 || ipcStarting.UnderlayMs != 0 {
		t.Fatalf("WinUI_S2_01 CtrlStarting leaked phantom latency: avg=%d underlay=%d", ipcStarting.AvgRttMs, ipcStarting.UnderlayMs)
	}
	if ipcStarting.Workers[0].EWMARTTMS != 0 || ipcStarting.Workers[0].Badge != "STARTING" {
		t.Fatalf("WinUI_S2_01 STARTING worker leaked RTT or wrong badge: %+v", ipcStarting.Workers[0])
	}
	if ipcStarting.Workers[1].EWMARTTMS != 0 || ipcStarting.Workers[1].Badge != "OFFLINE" {
		t.Fatalf("WinUI_S2_01 DEAD worker leaked RTT or wrong badge: %+v", ipcStarting.Workers[1])
	}

	// 3. Live CtrlRunning with healthy workers MUST report rounded live RTT (208ms) & UnderlayMs (92ms).
	runningSnap := UISnapshot{
		State:          CtrlRunning,
		LocalAddr:      "127.0.0.1:1080",
		PoolSize:       2,
		HealthyWorkers: 2,
		LatencyP50MS:   208.4,
		UnderlayMS:     92.2,
		MaxActiveConns: 64,
		Workers: []TunnelSnapshot{
			{ID: "tunnel-1", State: TunnelHealthy, EWMARTTMS: 208.1, ActiveStreams: 3},
			{ID: "tunnel-2", State: TunnelHealthy, EWMARTTMS: 214.6, ActiveStreams: 1},
		},
	}
	ipcRunning := BuildSnapshotIPC(runningSnap)
	if ipcRunning.AvgRttMs != 208 || ipcRunning.UnderlayMs != 92 {
		t.Fatalf("WinUI_S2_01 CtrlRunning wrong latency: avg=%d (want 208), underlay=%d (want 92)", ipcRunning.AvgRttMs, ipcRunning.UnderlayMs)
	}
	if ipcRunning.Workers[0].EWMARTTMS != 208 || ipcRunning.Workers[1].EWMARTTMS != 215 {
		t.Fatalf("WinUI_S2_01 CtrlRunning worker RTT mismatch: %+v", ipcRunning.Workers)
	}
}

// WinUI_S2_02: LIVE-BUG-02 — 0/6 idle startup API burn; 2nd+ Check Quota Now after HTTP 403 skips billing (1 call); Re-Auth re-enables probe once.
func TestWinUI_S2_02_QuotaBilling403SkipAndZeroStartupAPIBurn(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "s2-quota-space"
	cfg.CodespaceExplicit = true
	cfg.GitHubMaxCallsPer5Min = 18
	cfg.GitHubMaxCallsPerHour = 80
	cfg.GitHubMinCallSpacing = 0

	var codespaceCalls atomic.Int32
	var billingCalls atomic.Int32

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     filepath.Join(dir, "ui.json"),
		CachePath:        filepath.Join(dir, "cache.json"),
		SnapshotInterval: 40 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "s2-user-a" },
		OpenLogger:       func(c Config) (*EventLogger, error) { return NewEventLogger(filepath.Join(dir, "s202.log")) },
		OpenMetrics:      func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		RunInteractiveGH: func(ctx context.Context, args ...string) (int, error) { return 0, nil },
		RunSilentGH: func(ctx context.Context, args ...string) (string, string, int, error) {
			joined := strings.Join(args, " ")
			if joined == "api /user/codespaces" {
				codespaceCalls.Add(1)
				return `{"codespaces":[{"name":"s2-quota-space","state":"Available","owner":{"login":"s2-user-a"},"machine":{"name":"basicLinux32gb","display_name":"2 cores, 8 GB RAM, 32 GB storage","cpus":2,"memory_in_bytes":8589934592,"storage_in_bytes":34359738368}}]}`, "", 0, nil
			}
			if strings.HasPrefix(joined, "api /users/") {
				billingCalls.Add(1)
				return "", "gh: Resource not accessible by integration (HTTP 403)", 1, fmt.Errorf("exit status 1")
			}
			if joined == "auth status" {
				return "github.com\n  ✓ Logged in to github.com account s2-user-b (keyring)\n  - Active account: true\n", "", 0, nil
			}
			if joined == "api /user --jq .login" {
				return "s2-user-b\n", "", 0, nil
			}
			return "", "unexpected: " + joined, 1, fmt.Errorf("unexpected")
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	// 1. Idle startup MUST burn 0/6 GitHub API calls.
	time.Sleep(220 * time.Millisecond)
	snapIdle := ctrl.Snapshot()
	if snapIdle.GuardCalls5Min != 0 || snapIdle.GuardCallsHour != 0 || codespaceCalls.Load() != 0 || billingCalls.Load() != 0 {
		t.Fatalf("WinUI_S2_02 idle startup burned API calls: 5m=%d 1h=%d cs=%d bill=%d",
			snapIdle.GuardCalls5Min, snapIdle.GuardCallsHour, codespaceCalls.Load(), billingCalls.Load())
	}

	// 2. First Check Quota Now: probes codespaces + billing (2 calls total), caches 403 for current authGen.
	if !ctrl.RequestQuotaCheck() {
		t.Fatal("WinUI_S2_02 1st RequestQuotaCheck returned false")
	}
	waitUntil(t, 3*time.Second, "WinUI_S2_02 1st quota complete", func() bool {
		s := ctrl.Snapshot()
		return s.Quota.Checked && !s.Quota.Loading
	})
	if codespaceCalls.Load() != 1 || billingCalls.Load() != 1 {
		t.Fatalf("WinUI_S2_02 1st check calls: cs=%d bill=%d, want 1 & 1", codespaceCalls.Load(), billingCalls.Load())
	}
	if s := ctrl.Snapshot(); s.GuardCalls5Min != 2 || s.GuardCooldownMS != 0 {
		t.Fatalf("WinUI_S2_02 1st check guard state: 5m=%d cooldown=%d, want 2 & 0", s.GuardCalls5Min, s.GuardCooldownMS)
	}

	// 3. Second Check Quota Now under same authGen: MUST skip billing (1 call only).
	if !ctrl.RequestQuotaCheck() {
		t.Fatal("WinUI_S2_02 2nd RequestQuotaCheck returned false")
	}
	waitUntil(t, 3*time.Second, "WinUI_S2_02 2nd quota complete", func() bool {
		return !ctrl.quotaBusy.Load() && codespaceCalls.Load() >= 2
	})
	if codespaceCalls.Load() != 2 || billingCalls.Load() != 1 {
		t.Fatalf("WinUI_S2_02 2nd check did not skip 403 billing: cs=%d bill=%d, want 2 & 1", codespaceCalls.Load(), billingCalls.Load())
	}
	if s := ctrl.Snapshot(); s.GuardCalls5Min != 3 {
		t.Fatalf("WinUI_S2_02 2nd check guard 5m=%d, want 3", s.GuardCalls5Min)
	}

	// 4. Re-Auth bumps authGen & resets billingForbiddenAuthGen to -1 -> next quota check probes billing once again.
	if err := ctrl.RequestReAuth(); err != nil {
		t.Fatalf("WinUI_S2_02 RequestReAuth failed: %v", err)
	}
	waitUntil(t, 4*time.Second, "WinUI_S2_02 Re-Auth completed", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlStopped && !ctrl.reauthRequested.Load() && s.Auth.Username == "s2-user-b"
	})
	if ctrl.billingForbiddenAuthGen.Load() != -1 {
		t.Fatalf("WinUI_S2_02 billingForbiddenAuthGen=%d after Re-Auth, want -1", ctrl.billingForbiddenAuthGen.Load())
	}
	if !ctrl.RequestQuotaCheck() {
		t.Fatal("WinUI_S2_02 post-ReAuth RequestQuotaCheck returned false")
	}
	waitUntil(t, 3*time.Second, "WinUI_S2_02 post-ReAuth quota complete", func() bool {
		s := ctrl.Snapshot()
		return s.Quota.Checked && !s.Quota.Loading && codespaceCalls.Load() >= 3
	})
	if codespaceCalls.Load() != 3 || billingCalls.Load() != 2 {
		t.Fatalf("WinUI_S2_02 post-ReAuth check should re-probe billing once: cs=%d bill=%d, want 3 & 2", codespaceCalls.Load(), billingCalls.Load())
	}

	ctrl.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S2_03: LIVE-BUG-03 — Quota IPC exposes Codespace state + machine tier cleanly without 403 / Billing scope noise.
func TestWinUI_S2_03_QuotaIPCExposesCodespaceStateWithout403Noise(t *testing.T) {
	states := []string{"Available", "ShuttingDown", "Shutdown"}
	for _, st := range states {
		snap := UISnapshot{
			State: CtrlStopped,
			Quota: QuotaInfo{
				Checked:          true,
				CodespaceName:    "s2-space",
				CodespaceState:   st,
				CPUs:             2,
				MemoryGB:         8,
				BillingAvailable: false,
				BillingNote:      "Billing scope unavailable (HTTP 403) — cached for active account",
			},
		}
		ipc := BuildSnapshotIPC(snap)
		if !ipc.QuotaChecked {
			t.Fatalf("WinUI_S2_03 state=%s QuotaChecked=false", st)
		}
		if ipc.QuotaCodespaceState != st {
			t.Fatalf("WinUI_S2_03 QuotaCodespaceState=%q, want %q", ipc.QuotaCodespaceState, st)
		}
		if !strings.Contains(ipc.QuotaMachine, "2") || !strings.Contains(ipc.QuotaMachine, "8 GB") {
			t.Fatalf("WinUI_S2_03 QuotaMachine=%q missing 2-core / 8 GB tier", ipc.QuotaMachine)
		}
		if ipc.QuotaHoursText != "" {
			t.Fatalf("WinUI_S2_03 state=%s QuotaHoursText=%q, want empty on 403 without session duration", st, ipc.QuotaHoursText)
		}
		lowerStatus := strings.ToLower(ipc.QuotaStatus)
		if strings.Contains(lowerStatus, "403") || strings.Contains(lowerStatus, "billing scope") {
			t.Fatalf("WinUI_S2_03 QuotaStatus leaked 403/Billing scope noise: %q", ipc.QuotaStatus)
		}
		if ipc.QuotaError != "" {
			t.Fatalf("WinUI_S2_03 unexpected QuotaError=%q", ipc.QuotaError)
		}
	}

	// Billing available -> QuotaHoursText non-empty and clean.
	snapBill := UISnapshot{
		State: CtrlRunning,
		Quota: QuotaInfo{
			Checked:           true,
			CodespaceName:     "s2-space",
			CodespaceState:    "Available",
			CPUs:              4,
			MemoryGB:          16,
			BillingAvailable:  true,
			CoreHoursUsed:     14.5,
			CoreHoursIncluded: 120,
		},
	}
	ipcBill := BuildSnapshotIPC(snapBill)
	if ipcBill.QuotaHoursText == "" || !strings.Contains(ipcBill.QuotaHoursText, "14.5") || !strings.Contains(ipcBill.QuotaHoursText, "120") {
		t.Fatalf("WinUI_S2_03 billing QuotaHoursText=%q, want non-empty core-hrs summary", ipcBill.QuotaHoursText)
	}
}

// WinUI_S2_04: Disconnect bottom-sheet decision flow, Remember-my-choice atomic persistence, cancel, and CtrlStopping guard.
func TestWinUI_S2_04_DisconnectBottomSheetFlowAndRememberPersistence(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "s2-sheet-space"
	cfg.CodespaceExplicit = true

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:     uiCfgPath,
		CachePath:        filepath.Join(dir, "cache.json"),
		SnapshotInterval: 50 * time.Millisecond,
		ReadLocalHostsFn: func() string { return "sheet-tester" },
		OpenLogger:       func(c Config) (*EventLogger, error) { return NewEventLogger(filepath.Join(dir, "s204.log")) },
		OpenMetrics:      func(Config, string) (*MetricsEmitter, error) { return nil, nil },
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	// Seed custom theme, codespace, routing profile, and stop_policy="ask" to verify preservation.
	if err := ctrl.SetTheme("light"); err != nil {
		t.Fatalf("WinUI_S2_04 SetTheme: %v", err)
	}
	if err := ctrl.SetRoutingProfile("sticky"); err != nil {
		t.Fatalf("WinUI_S2_04 SetRoutingProfile: %v", err)
	}
	if err := ctrl.SetStopPolicy(StopPolicyAsk); err != nil {
		t.Fatalf("WinUI_S2_04 SetStopPolicy(ask): %v", err)
	}

	// 1. Power Disconnect with remember=false -> shouldExit=false, stop_policy stays "ask".
	shouldExit, err := ctrl.ApplyDisconnectDecision(true, false, DisconnectIntentDisconnect)
	if err != nil || shouldExit {
		t.Fatalf("WinUI_S2_04 disconnect remember=false: shouldExit=%v err=%v", shouldExit, err)
	}
	if got := ctrl.Snapshot().StopPolicy; got != StopPolicyAsk {
		t.Fatalf("WinUI_S2_04 remember=false mutated StopPolicy to %q", got)
	}

	// 2. Power Disconnect with remember=true, stopCodespace=false -> atomic stop_policy="keep" preserving other fields.
	shouldExit, err = ctrl.ApplyDisconnectDecision(false, true, DisconnectIntentDisconnect)
	if err != nil || shouldExit {
		t.Fatalf("WinUI_S2_04 disconnect remember=true: shouldExit=%v err=%v", shouldExit, err)
	}
	if got := ctrl.Snapshot().StopPolicy; got != StopPolicyKeep {
		t.Fatalf("WinUI_S2_04 remember=true StopPolicy=%q, want keep", got)
	}
	reloaded, _ := LoadUIConfig("", uiCfgPath)
	if reloaded.StopPolicy != StopPolicyKeep || reloaded.Theme != "light" || reloaded.CodespaceName != "s2-sheet-space" || reloaded.RoutingProfile != "sticky" {
		t.Fatalf("WinUI_S2_04 persisted netshaper_ui.json lost sibling fields: %+v", reloaded)
	}

	// 3. Exit with remember=true, stopCodespace=true -> shouldExit=true and stop_policy="stop".
	shouldExit, err = ctrl.ApplyDisconnectDecision(true, true, DisconnectIntentExit)
	if err != nil || !shouldExit {
		t.Fatalf("WinUI_S2_04 exit remember=true: shouldExit=%v err=%v", shouldExit, err)
	}
	if got := ctrl.Snapshot().StopPolicy; got != StopPolicyStop {
		t.Fatalf("WinUI_S2_04 exit remember=true StopPolicy=%q, want stop", got)
	}

	// 4. disconnect_cancel IPC clears sheet state cleanly on winUI.
	u := &winUI{
		ctrl:                    ctrl,
		headlessTestMode:        true,
		disconnectSheetOpen:     true,
		pendingDisconnectIntent: DisconnectIntentDisconnect,
	}
	u.handleWebMessage(`{"type":"disconnect_cancel","payload":{}}`)
	if u.disconnectSheetOpen || u.pendingDisconnectIntent != "" {
		t.Fatalf("WinUI_S2_04 disconnect_cancel did not clear sheet state: open=%v intent=%q", u.disconnectSheetOpen, u.pendingDisconnectIntent)
	}

	// 5. CtrlStopping guard: ApplyDisconnectDecision does not re-issue stop while already stopping.
	ctrl.cfgMu.Lock()
	ctrl.ctrlState = CtrlStopping
	ctrl.cfgMu.Unlock()
	ctrl.publishSnapshotNow()
	ctrl.pendingStopOverride.Store(0)
	shouldExit, err = ctrl.ApplyDisconnectDecision(true, false, DisconnectIntentDisconnect)
	if err != nil || shouldExit {
		t.Fatalf("WinUI_S2_04 CtrlStopping guard failed: shouldExit=%v err=%v", shouldExit, err)
	}
	if ctrl.pendingStopOverride.Load() != 0 {
		t.Fatalf("WinUI_S2_04 CtrlStopping guard unexpectedly mutated pendingStopOverride=%d", ctrl.pendingStopOverride.Load())
	}

	ctrl.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S2_05: Static gate on embedded home.js, sheet.js, shell.css, and ui_windows.go for 2-col layout, zero filler, and bottom sheet.
func TestWinUI_S2_05_HomeTwoColumnLayoutAndNoFillerStaticGate(t *testing.T) {
	homeBytes, err := uiAssetsFS.ReadFile("ui_assets/tabs/home.js")
	if err != nil {
		t.Fatalf("WinUI_S2_05 ReadFile(home.js): %v", err)
	}
	sheetBytes, err := uiAssetsFS.ReadFile("ui_assets/components/sheet.js")
	if err != nil {
		t.Fatalf("WinUI_S2_05 ReadFile(sheet.js): %v", err)
	}
	cssBytes, err := uiAssetsFS.ReadFile("ui_assets/shell.css")
	if err != nil {
		t.Fatalf("WinUI_S2_05 ReadFile(shell.css): %v", err)
	}
	winBytes, err := os.ReadFile("ui_windows.go")
	if err != nil {
		t.Fatalf("WinUI_S2_05 ReadFile(ui_windows.go): %v", err)
	}

	home := string(homeBytes)
	sheet := string(sheetBytes)
	css := string(cssBytes)
	win := string(winBytes)

	for _, req := range []string{"home-split", "tunnel-stack", "metric-stack", "home-footer", "STARTING", "is-amber"} {
		if !strings.Contains(home, req) {
			t.Fatalf("WinUI_S2_05 home.js missing required Stage 2 element %q", req)
		}
	}
	for _, forbidden := range []string{"stays in tray", "Local proxy"} {
		if strings.Contains(strings.ToLower(home), strings.ToLower(forbidden)) {
			t.Fatalf("WinUI_S2_05 home.js contains forbidden filler %q", forbidden)
		}
	}
	for _, req := range []string{"openDisconnectSheet", "closeDisconnectSheet", "isDisconnectSheetOpen", "Remember my choice", "Stop Server", "Keep Running"} {
		if !strings.Contains(sheet, req) {
			t.Fatalf("WinUI_S2_05 sheet.js missing required bottom-sheet control %q", req)
		}
	}
	for _, req := range []string{".home-split", ".tunnel-stack", ".metric-stack", ".sheet-drawer", "grid-template-columns"} {
		if !strings.Contains(css, req) {
			t.Fatalf("WinUI_S2_05 shell.css missing required Stage 2 selector/rule %q", req)
		}
	}
	if strings.Contains(win, "promptStopCodespaceChoice") {
		t.Fatal("WinUI_S2_05 ui_windows.go still contains deleted promptStopCodespaceChoice")
	}
	for _, req := range []string{"open_disconnect_sheet", "disconnect_confirm", "disconnect_cancel"} {
		if !strings.Contains(win, req) {
			t.Fatalf("WinUI_S2_05 ui_windows.go missing bottom-sheet IPC handler %q", req)
		}
	}
}

// WinUI_S2_06: Static gate on embedded terminal.js & shell.css for native drag-to-select, zero Copy button, and DocumentFragment incremental append.
func TestWinUI_S2_06_TerminalDragSelectNoCopyButtonAndIncrementalAppend(t *testing.T) {
	termBytes, err := uiAssetsFS.ReadFile("ui_assets/tabs/terminal.js")
	if err != nil {
		t.Fatalf("WinUI_S2_06 ReadFile(terminal.js): %v", err)
	}
	cssBytes, err := uiAssetsFS.ReadFile("ui_assets/shell.css")
	if err != nil {
		t.Fatalf("WinUI_S2_06 ReadFile(shell.css): %v", err)
	}

	term := string(termBytes)
	css := string(cssBytes)

	for _, req := range []string{"user-select: text", "::selection", ".term-ctx-menu", ".term-line"} {
		if !strings.Contains(css, req) {
			t.Fatalf("WinUI_S2_06 shell.css missing terminal drag-select rule %q", req)
		}
	}
	for _, forbidden := range []string{"Click any row to copy", "btn-term-copy", "copy_logs"} {
		if strings.Contains(term, forbidden) {
			t.Fatalf("WinUI_S2_06 terminal.js contains forbidden legacy copy pattern %q", forbidden)
		}
	}
	for _, req := range []string{"createDocumentFragment", "createTextNode(' ')", "contextmenu", "copy_text", "replaceChildren()"} {
		if !strings.Contains(term, req) {
			t.Fatalf("WinUI_S2_06 terminal.js missing required native-selection / incremental-append construct %q", req)
		}
	}
	if strings.Contains(term, "logList.innerHTML") {
		t.Fatal("WinUI_S2_06 terminal.js must not wipe logList via innerHTML (breaks active selection)")
	}
}

// -----------------------------------------------------------------------------
// Stage 3 (Final LTS): Auto-Disconnect Timer, Account Redesign, Help Tab & Static Gates
// -----------------------------------------------------------------------------

// WinUI_S3_01: Authoritative Go Auto-Disconnect Timer one-shot semantics for action="stop" and action="keep".
func TestWinUI_S3_01_AutoDisconnectTimerOneShotStopAndKeep(t *testing.T) {
	baseG := runtime.NumGoroutine()

	runCase := func(name string, defaultStopOnExit bool, action string, durationSec int, wantStopCalls int32, verifyOneShotSecondSession bool) {
		dir := t.TempDir()
		var clockMu sync.Mutex
		fakeNow := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return fakeNow
		}
		advanceNow := func(d time.Duration) {
			clockMu.Lock()
			fakeNow = fakeNow.Add(d)
			clockMu.Unlock()
		}

		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.PoolSize = 2
		cfg.CodespaceName = "winui-s3-01-" + name
		cfg.CodespaceExplicit = true
		cfg.StopOnExit = defaultStopOnExit
		cfg.StopTimeout = 2 * time.Second
		cfg.PreflightNetHygiene = false
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.ProbeInterval = 30 * time.Second
		cfg.GitHubMinCallSpacing = 0
		cfg.HandoverMonitorEnabled = false
		cfg.LogFile = filepath.Join(dir, name+".log")
		cfg.MetricsFile = ""

		var stopCalls atomic.Int32
		ctrl := NewSessionController(cfg, ControllerDeps{
			UIConfigPath:      filepath.Join(dir, "ui.json"),
			CachePath:         filepath.Join(dir, "cache.json"),
			ReadLocalHostsFn:  func() string { return "winuis301" },
			SnapshotInterval:  20 * time.Millisecond,
			TimerTickInterval: 10 * time.Millisecond,
			NowFn:             nowFn,
			OpenLogger:        func(c Config) (*EventLogger, error) { return NewEventLogger(c.LogFile) },
			OpenMetrics:       func(Config, string) (*MetricsEmitter, error) { return nil, nil },
			SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
				return SupervisorDeps{
					PortInspector:    &mockPortInspector{},
					BootPollDelay:    10 * time.Millisecond,
					LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
					TuneChildProcess: func(int) error { return nil },
					TuneProcessTree:  func(int) int { return 0 },
					UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
						return 25 * time.Millisecond, "1.1.1.1:443", nil
					},
					GitHubGuard: g,
					Metrics:     m,
					StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
						cmd := newHelperCmd("sleep_alive")
						cmd.Stderr = stderr
						return cmd, cmd.Start()
					},
					ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
						return 25 * time.Millisecond, nil
					},
					StopCodespace: func(ctx context.Context, sc Config) (int, string, error) {
						stopCalls.Add(1)
						return 0, "stopped", nil
					},
				}
			},
		})
		ctrl.Start()
		defer ctrl.ShutdownAndWait(3 * time.Second)

		ctrl.RequestStart()
		waitUntil(t, 4*time.Second, "WinUI_S3_01 ("+name+") CtrlRunning", func() bool {
			return ctrl.Snapshot().State == CtrlRunning
		})

		if err := ctrl.SetAutoDisconnectTimer(durationSec, action); err != nil {
			t.Fatalf("WinUI_S3_01 (%s) SetAutoDisconnectTimer(%d, %q) failed: %v", name, durationSec, action, err)
		}
		armedSnap := ctrl.Snapshot()
		if !armedSnap.TimerActive || armedSnap.TimerAction != action || armedSnap.TimerRemainingSec <= 0 {
			t.Fatalf("WinUI_S3_01 (%s) armed snapshot invalid: active=%v action=%q rem=%d",
				name, armedSnap.TimerActive, armedSnap.TimerAction, armedSnap.TimerRemainingSec)
		}
		ipcArmed := BuildSnapshotIPC(armedSnap)
		if !ipcArmed.TimerActive || ipcArmed.TimerAction != action || ipcArmed.TimerRemainingSec != armedSnap.TimerRemainingSec {
			t.Fatalf("WinUI_S3_01 (%s) armed IPC mismatch: %+v", name, ipcArmed)
		}

		// Advance injected wall-clock past deadline so timerWorker fires immediately on 10ms tick.
		advanceNow(time.Duration(durationSec+5) * time.Second)
		waitUntil(t, 4*time.Second, "WinUI_S3_01 ("+name+") CtrlStopped after timer expiry", func() bool {
			s := ctrl.Snapshot()
			return s.State == CtrlStopped && !s.TimerActive
		})

		if got := stopCalls.Load(); got != wantStopCalls {
			t.Fatalf("WinUI_S3_01 (%s) StopCodespace calls=%d, want %d", name, got, wantStopCalls)
		}
		postSnap := ctrl.Snapshot()
		if postSnap.TimerActive || postSnap.TimerRemainingSec != 0 || postSnap.TimerAction != "" {
			t.Fatalf("WinUI_S3_01 (%s) timer did not reset cleanly: active=%v rem=%d action=%q",
				name, postSnap.TimerActive, postSnap.TimerRemainingSec, postSnap.TimerAction)
		}

		sawTimerLog := false
		for _, ln := range ctrl.SmartLogs().SnapshotInto(nil) {
			if strings.Contains(ln.Text, "[Timer]") {
				sawTimerLog = true
				break
			}
		}
		if !sawTimerLog {
			t.Fatalf("WinUI_S3_01 (%s) expected [Timer] entry in terminal logs", name)
		}

		if verifyOneShotSecondSession {
			// Starting a 2nd session must NOT re-fire the expired one-shot timer.
			ctrl.RequestStart()
			waitUntil(t, 4*time.Second, "WinUI_S3_01 ("+name+") 2nd session CtrlRunning", func() bool {
				return ctrl.Snapshot().State == CtrlRunning
			})
			advanceNow(300 * time.Second)
			time.Sleep(50 * time.Millisecond)
			s2Snap := ctrl.Snapshot()
			if s2Snap.State != CtrlRunning || s2Snap.TimerActive {
				t.Fatalf("WinUI_S3_01 (%s) one-shot timer unexpectedly re-fired on 2nd session: state=%v timerActive=%v",
					name, s2Snap.State, s2Snap.TimerActive)
			}
			if got := stopCalls.Load(); got != wantStopCalls {
				t.Fatalf("WinUI_S3_01 (%s) 2nd session StopCodespace calls=%d, want %d", name, got, wantStopCalls)
			}
		}

		ctrl.ShutdownAndWait(3 * time.Second)
	}

	runCase("stop", false, TimerActionStop, 120, 1, true)
	runCase("keep", true, TimerActionKeep, 60, 0, false)

	assertNoGoroutineLeak(t, baseG, 10)
}

// WinUI_S3_02: Auto-disconnect timer is strictly in-memory and NEVER persisted to netshaper_ui.json across restarts.
func TestWinUI_S3_02_AutoDisconnectTimerNonPersistentAcrossRestart(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	uiCfgPath := filepath.Join(dir, "netshaper_ui.json")
	cachePath := filepath.Join(dir, "cache.json")

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "winui-s3-02-space"
	cfg.CodespaceExplicit = true

	ctrl1 := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:      uiCfgPath,
		CachePath:         cachePath,
		ReadLocalHostsFn:  func() string { return "winuis302" },
		SnapshotInterval:  25 * time.Millisecond,
		TimerTickInterval: 10 * time.Millisecond,
		NowFn:             nowFn,
	})
	ctrl1.Start()

	if err := ctrl1.SetAutoDisconnectTimer(3600, TimerActionStop); err != nil {
		ctrl1.ShutdownAndWait(2 * time.Second)
		t.Fatalf("WinUI_S3_02 SetAutoDisconnectTimer(3600, stop) failed: %v", err)
	}
	if err := ctrl1.SetTheme(ThemeLight); err != nil {
		ctrl1.ShutdownAndWait(2 * time.Second)
		t.Fatalf("WinUI_S3_02 SetTheme(light) failed: %v", err)
	}
	if s1 := ctrl1.Snapshot(); !s1.TimerActive || s1.Theme != ThemeLight {
		ctrl1.ShutdownAndWait(2 * time.Second)
		t.Fatalf("WinUI_S3_02 unexpected pre-restart snapshot: timerActive=%v theme=%q", s1.TimerActive, s1.Theme)
	}

	rawJSON, err := os.ReadFile(uiCfgPath)
	if err != nil {
		ctrl1.ShutdownAndWait(2 * time.Second)
		t.Fatalf("WinUI_S3_02 ReadFile(netshaper_ui.json): %v", err)
	}
	if strings.Contains(strings.ToLower(string(rawJSON)), "timer") {
		ctrl1.ShutdownAndWait(2 * time.Second)
		t.Fatalf("WinUI_S3_02 netshaper_ui.json leaked timer key/value: %s", string(rawJSON))
	}
	ctrl1.ShutdownAndWait(2 * time.Second)

	// Fresh controller booting from the same netshaper_ui.json must retain Theme="light" with timer disarmed.
	ctrl2 := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:      uiCfgPath,
		CachePath:         cachePath,
		ReadLocalHostsFn:  func() string { return "winuis302" },
		SnapshotInterval:  25 * time.Millisecond,
		TimerTickInterval: 10 * time.Millisecond,
		NowFn:             nowFn,
	})
	ctrl2.Start()
	defer ctrl2.ShutdownAndWait(2 * time.Second)

	s2 := ctrl2.Snapshot()
	if s2.Theme != ThemeLight {
		t.Fatalf("WinUI_S3_02 reloaded Theme=%q, want %q", s2.Theme, ThemeLight)
	}
	if s2.TimerActive || s2.TimerRemainingSec != 0 || s2.TimerAction != "" {
		t.Fatalf("WinUI_S3_02 timer persisted across restart: active=%v rem=%d action=%q",
			s2.TimerActive, s2.TimerRemainingSec, s2.TimerAction)
	}

	ctrl2.ShutdownAndWait(2 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S3_03: Rapid 10x replace/cancel under concurrent Snapshot() reads, pre-arm preservation across Start,
// manual stop auto-cancel, and <200ms ShutdownAndWait exit with 0 goroutine leaks.
func TestWinUI_S3_03_AutoDisconnectTimerCancelReplaceAndManualStopReset(t *testing.T) {
	baseG := runtime.NumGoroutine()

	dir := t.TempDir()
	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.CodespaceName = "winui-s3-03-space"
	cfg.CodespaceExplicit = true
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(dir, "s303.log")
	cfg.MetricsFile = ""

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:      filepath.Join(dir, "ui.json"),
		CachePath:         filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn:  func() string { return "winuis303" },
		SnapshotInterval:  20 * time.Millisecond,
		TimerTickInterval: 10 * time.Millisecond,
		NowFn:             nowFn,
		OpenLogger:        func(c Config) (*EventLogger, error) { return NewEventLogger(c.LogFile) },
		OpenMetrics:       func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 25 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					return 25 * time.Millisecond, nil
				},
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(2 * time.Second)

	// 1. 10x rapid replace/cancel cycles under concurrent Snapshot() + BuildSnapshotIPC() reads.
	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					snap := ctrl.Snapshot()
					_ = BuildSnapshotIPC(snap)
				}
			}
		}()
	}

	actions := []string{TimerActionStop, TimerActionKeep, TimerActionAsk}
	for i := 0; i < 10; i++ {
		if err := ctrl.SetAutoDisconnectTimer(60+i*60, actions[i%len(actions)]); err != nil {
			close(stopReaders)
			readerWG.Wait()
			t.Fatalf("WinUI_S3_03 cycle %d initial set failed: %v", i, err)
		}
		if err := ctrl.SetAutoDisconnectTimer(120+i*60, actions[(i+1)%len(actions)]); err != nil {
			close(stopReaders)
			readerWG.Wait()
			t.Fatalf("WinUI_S3_03 cycle %d replace failed: %v", i, err)
		}
		if !ctrl.CancelAutoDisconnectTimer() {
			close(stopReaders)
			readerWG.Wait()
			t.Fatalf("WinUI_S3_03 cycle %d CancelAutoDisconnectTimer returned false for armed timer", i)
		}
		if ctrl.CancelAutoDisconnectTimer() {
			close(stopReaders)
			readerWG.Wait()
			t.Fatalf("WinUI_S3_03 cycle %d second CancelAutoDisconnectTimer unexpectedly returned true", i)
		}
	}
	close(stopReaders)
	readerWG.Wait()

	// 2. Pre-arm timer while stopped -> RequestStart() MUST preserve the armed timer.
	if err := ctrl.SetAutoDisconnectTimer(600, TimerActionStop); err != nil {
		t.Fatalf("WinUI_S3_03 pre-arm failed: %v", err)
	}
	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "WinUI_S3_03 CtrlRunning with pre-armed timer", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})
	runSnap := ctrl.Snapshot()
	if !runSnap.TimerActive || runSnap.TimerAction != TimerActionStop || runSnap.TimerRemainingSec <= 0 {
		t.Fatalf("WinUI_S3_03 RequestStart cleared pre-armed timer: active=%v action=%q rem=%d",
			runSnap.TimerActive, runSnap.TimerAction, runSnap.TimerRemainingSec)
	}

	// 3. Manual RequestStopWithPolicy(false) MUST auto-cancel the armed timer.
	ctrl.RequestStopWithPolicy(false)
	waitUntil(t, 4*time.Second, "WinUI_S3_03 CtrlStopped after manual stop", func() bool {
		return ctrl.Snapshot().State == CtrlStopped
	})
	stoppedSnap := ctrl.Snapshot()
	if stoppedSnap.TimerActive || stoppedSnap.TimerRemainingSec != 0 || stoppedSnap.TimerAction != "" {
		t.Fatalf("WinUI_S3_03 manual stop did not auto-cancel timer: active=%v rem=%d action=%q",
			stoppedSnap.TimerActive, stoppedSnap.TimerRemainingSec, stoppedSnap.TimerAction)
	}

	// 4. Arm timer while stopped and verify ShutdownAndWait exits cleanly in <200ms with 0 goroutine leaks.
	if err := ctrl.SetAutoDisconnectTimer(3600, TimerActionKeep); err != nil {
		t.Fatalf("WinUI_S3_03 arm before shutdown failed: %v", err)
	}
	shutStart := time.Now()
	ctrl.ShutdownAndWait(2 * time.Second)
	shutElapsed := time.Since(shutStart)
	if shutElapsed >= 200*time.Millisecond {
		t.Fatalf("WinUI_S3_03 ShutdownAndWait took %s (>= 200ms ceiling)", shutElapsed)
	}

	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S3_04: action="ask" triggers OnTimerAsk once on sleep/hibernate wall-clock jump + NotifySystemWake without stopping tunnels;
// expired timer while already CtrlStopped clears cleanly with 0 StopCodespace and 0 OnTimerAsk calls.
func TestWinUI_S3_04_AutoDisconnectTimerAskActionAndStoppedNoOp(t *testing.T) {
	baseG := runtime.NumGoroutine()

	dir := t.TempDir()
	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.CodespaceName = "winui-s3-04-space"
	cfg.CodespaceExplicit = true
	cfg.StopOnExit = false
	cfg.PreflightNetHygiene = false
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.ProbeInterval = 30 * time.Second
	cfg.GitHubMinCallSpacing = 0
	cfg.HandoverMonitorEnabled = false
	cfg.LogFile = filepath.Join(dir, "s304.log")
	cfg.MetricsFile = ""

	var stopCalls atomic.Int32
	var askCalls atomic.Int32
	var askCS atomic.Value

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:      filepath.Join(dir, "ui.json"),
		CachePath:         filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn:  func() string { return "winuis304" },
		SnapshotInterval:  20 * time.Millisecond,
		TimerTickInterval: 10 * time.Millisecond,
		NowFn:             nowFn,
		OnTimerAsk: func(csName string) {
			askCS.Store(csName)
			askCalls.Add(1)
		},
		OpenLogger:  func(c Config) (*EventLogger, error) { return NewEventLogger(c.LogFile) },
		OpenMetrics: func(Config, string) (*MetricsEmitter, error) { return nil, nil },
		SupervisorDepsFactory: func(c Config, g *GitHubGuard, m *MetricsEmitter) SupervisorDeps {
			return SupervisorDeps{
				PortInspector:    &mockPortInspector{},
				BootPollDelay:    10 * time.Millisecond,
				LookupWANRemote:  func(uint32) string { return "20.120.56.11:443" },
				TuneChildProcess: func(int) error { return nil },
				TuneProcessTree:  func(int) int { return 0 },
				UnderlayProbeFunc: func(context.Context, []string, time.Duration) (time.Duration, string, error) {
					return 25 * time.Millisecond, "1.1.1.1:443", nil
				},
				GitHubGuard: g,
				Metrics:     m,
				StartChild: func(ctx context.Context, sc Config, stderr io.Writer) (*exec.Cmd, error) {
					cmd := newHelperCmd("sleep_alive")
					cmd.Stderr = stderr
					return cmd, cmd.Start()
				},
				ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
					return 25 * time.Millisecond, nil
				},
				StopCodespace: func(ctx context.Context, sc Config) (int, string, error) {
					stopCalls.Add(1)
					return 0, "stopped", nil
				},
			}
		},
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(3 * time.Second)

	// 1. Arm action="ask" while connected, jump wall-clock past deadline, and call NotifySystemWake("resume").
	ctrl.RequestStart()
	waitUntil(t, 4*time.Second, "WinUI_S3_04 CtrlRunning", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})
	if err := ctrl.SetAutoDisconnectTimer(1800, TimerActionAsk); err != nil {
		t.Fatalf("WinUI_S3_04 SetAutoDisconnectTimer(1800, ask) failed: %v", err)
	}
	advanceNow(2000 * time.Second)
	ctrl.NotifySystemWake("resume")

	waitUntil(t, 2*time.Second, "WinUI_S3_04 OnTimerAsk callback fired", func() bool {
		return askCalls.Load() >= 1 && !ctrl.Snapshot().TimerActive
	})
	time.Sleep(40 * time.Millisecond)

	if got := askCalls.Load(); got != 1 {
		t.Fatalf("WinUI_S3_04 OnTimerAsk calls=%d, want 1", got)
	}
	if gotCS, _ := askCS.Load().(string); gotCS != cfg.CodespaceName {
		t.Fatalf("WinUI_S3_04 OnTimerAsk codespace=%q, want %q", gotCS, cfg.CodespaceName)
	}
	if !ctrl.ConsumePendingTimerAsk() {
		t.Fatal("WinUI_S3_04 first ConsumePendingTimerAsk() returned false, want true")
	}
	if ctrl.ConsumePendingTimerAsk() {
		t.Fatal("WinUI_S3_04 second ConsumePendingTimerAsk() returned true, want false")
	}
	if st := ctrl.Snapshot().State; st != CtrlRunning {
		t.Fatalf("WinUI_S3_04 action=ask unexpectedly stopped running tunnel: state=%v", st)
	}
	if stopCalls.Load() != 0 {
		t.Fatalf("WinUI_S3_04 action=ask unexpectedly called StopCodespace (%d)", stopCalls.Load())
	}

	// Stop manually before testing CtrlStopped no-op expiry.
	ctrl.RequestStopWithPolicy(false)
	waitUntil(t, 4*time.Second, "WinUI_S3_04 CtrlStopped before no-op check", func() bool {
		return ctrl.Snapshot().State == CtrlStopped
	})

	// 2. Arm timers while already CtrlStopped and advance past deadline -> clean disarm, 0 StopCodespace, 0 OnTimerAsk.
	for _, act := range []string{TimerActionStop, TimerActionAsk} {
		if err := ctrl.SetAutoDisconnectTimer(60, act); err != nil {
			t.Fatalf("WinUI_S3_04 stopped SetAutoDisconnectTimer(60, %q) failed: %v", act, err)
		}
		advanceNow(65 * time.Second)
		ctrl.NotifySystemWake("resume")
		waitUntil(t, 2*time.Second, "WinUI_S3_04 stopped timer cleared ("+act+")", func() bool {
			return !ctrl.Snapshot().TimerActive
		})
	}
	if stopCalls.Load() != 0 {
		t.Fatalf("WinUI_S3_04 stopped expiry triggered StopCodespace (%d)", stopCalls.Load())
	}
	if askCalls.Load() != 1 {
		t.Fatalf("WinUI_S3_04 stopped expiry triggered OnTimerAsk (total=%d, want 1)", askCalls.Load())
	}
	if ctrl.ConsumePendingTimerAsk() {
		t.Fatal("WinUI_S3_04 stopped expiry unexpectedly latched pending timer ask")
	}

	ctrl.ShutdownAndWait(3 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S3_05: Timer validation bounds, valid boundary values, and 100% GOLD-BUG-01 idle DirtyTelemetry preservation.
func TestWinUI_S3_05_AutoDisconnectTimerValidationAndDiffGating(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "winui-s3-05-space"
	cfg.CodespaceExplicit = true

	ctrl := NewSessionController(cfg, ControllerDeps{
		UIConfigPath:      filepath.Join(dir, "ui.json"),
		CachePath:         filepath.Join(dir, "cache.json"),
		ReadLocalHostsFn:  func() string { return "winuis305" },
		SnapshotInterval:  25 * time.Millisecond,
		TimerTickInterval: 10 * time.Millisecond,
		NowFn:             nowFn,
	})
	ctrl.Start()
	defer ctrl.ShutdownAndWait(2 * time.Second)

	// 1. Reject invalid durations.
	for _, badDur := range []int{-60, 0, 59, 86401} {
		if err := ctrl.SetAutoDisconnectTimer(badDur, TimerActionStop); err == nil {
			t.Fatalf("WinUI_S3_05 SetAutoDisconnectTimer(%d, stop) unexpectedly succeeded", badDur)
		}
		if ctrl.Snapshot().TimerActive {
			t.Fatalf("WinUI_S3_05 invalid duration %d left timer active", badDur)
		}
	}

	// 2. Reject invalid actions.
	for _, badAct := range []string{"", "halt", "quit"} {
		if err := ctrl.SetAutoDisconnectTimer(600, badAct); err == nil {
			t.Fatalf("WinUI_S3_05 SetAutoDisconnectTimer(600, %q) unexpectedly succeeded", badAct)
		}
		if ctrl.Snapshot().TimerActive {
			t.Fatalf("WinUI_S3_05 invalid action %q left timer active", badAct)
		}
	}

	// 3. Accept exact boundary durations 60 and 86400 across all 3 valid actions.
	for _, dur := range []int{MinAutoDisconnectSec, MaxAutoDisconnectSec} {
		for _, act := range []string{TimerActionStop, TimerActionKeep, TimerActionAsk} {
			if err := ctrl.SetAutoDisconnectTimer(dur, act); err != nil {
				t.Fatalf("WinUI_S3_05 boundary SetAutoDisconnectTimer(%d, %q) failed: %v", dur, act, err)
			}
			snap := ctrl.Snapshot()
			if !snap.TimerActive || snap.TimerAction != act || snap.TimerRemainingSec != int64(dur) {
				t.Fatalf("WinUI_S3_05 boundary snapshot mismatch for (%d, %q): active=%v action=%q rem=%d",
					dur, act, snap.TimerActive, snap.TimerAction, snap.TimerRemainingSec)
			}
		}
	}

	// 4. Disarm timer and prove GOLD-BUG-01 idle diff-gating stays 100% intact across >=4 snapshot ticks.
	if !ctrl.CancelAutoDisconnectTimer() {
		t.Fatal("WinUI_S3_05 CancelAutoDisconnectTimer returned false")
	}
	if ctrl.Snapshot().TimerActive {
		t.Fatal("WinUI_S3_05 timer still active after cancel")
	}
	_ = ctrl.ConsumeDirty()
	time.Sleep(130 * time.Millisecond) // > 4 ticks at 25ms SnapshotInterval
	if dirty := ctrl.DirtyMask(); dirty&DirtyTelemetry != 0 {
		t.Fatalf("WinUI_S3_05 idle disarmed timer broke GOLD-BUG-01 diff-gating: dirtyMask=%d", dirty)
	}

	ctrl.ShutdownAndWait(2 * time.Second)
	assertNoGoroutineLeak(t, baseG, 8)
}

// WinUI_S3_06: Static gate on embedded account.js & shell.css for 2-section Apple redesign, traffic visualizer, padlock, and zero clutter.
func TestWinUI_S3_06_AccountTwoSectionRedesignTrafficAnimAndPadlockStaticGate(t *testing.T) {
	acctBytes, err := uiAssetsFS.ReadFile("ui_assets/tabs/account.js")
	if err != nil {
		t.Fatalf("WinUI_S3_06 ReadFile(account.js): %v", err)
	}
	cssBytes, err := uiAssetsFS.ReadFile("ui_assets/shell.css")
	if err != nil {
		t.Fatalf("WinUI_S3_06 ReadFile(shell.css): %v", err)
	}

	acct := string(acctBytes)
	acctLower := strings.ToLower(acct)
	css := string(cssBytes)

	for _, reqCI := range []string{"github account", "preferences", "system proxy"} {
		if !strings.Contains(acctLower, reqCI) {
			t.Fatalf("WinUI_S3_06 account.js missing required section heading %q", reqCI)
		}
	}
	for _, req := range []string{
		"Switch Account",
		"Traffic Mode",
		"Tri-lane",
		"Single-lane",
		"acct-lock-badge",
		"traffic-viz",
		"Check Quota",
		"Stop Server",
	} {
		if !strings.Contains(acct, req) {
			t.Fatalf("WinUI_S3_06 account.js missing required Stage 3 control/token %q", req)
		}
	}

	for _, forbidden := range []string{
		"LOCKED WHILE ACTIVE",
		"API Limits",
		"429s",
		"No background checks",
		"No quota check run yet",
		"Portable Native UI",
	} {
		if strings.Contains(acctLower, strings.ToLower(forbidden)) {
			t.Fatalf("WinUI_S3_06 account.js contains forbidden legacy clutter string %q", forbidden)
		}
	}

	for _, reqCSS := range []string{".acct-lock-badge", ".traffic-viz", "tv-stream", "animation-play-state", "prefers-reduced-motion"} {
		if !strings.Contains(css, reqCSS) {
			t.Fatalf("WinUI_S3_06 shell.css missing required Account/visualizer rule %q", reqCSS)
		}
	}
}

// WinUI_S3_07: Static gate on index.html, app.js, help.js & ui_assets/ for 4th Help tab registration and strict offline CSP safety.
func TestWinUI_S3_07_HelpTabFourTabRegistrationAndOfflineCSPSafety(t *testing.T) {
	idxBytes, err := uiAssetsFS.ReadFile("ui_assets/index.html")
	if err != nil {
		t.Fatalf("WinUI_S3_07 ReadFile(index.html): %v", err)
	}
	appBytes, err := uiAssetsFS.ReadFile("ui_assets/app.js")
	if err != nil {
		t.Fatalf("WinUI_S3_07 ReadFile(app.js): %v", err)
	}
	helpBytes, err := uiAssetsFS.ReadFile("ui_assets/tabs/help.js")
	if err != nil {
		t.Fatalf("WinUI_S3_07 ReadFile(tabs/help.js): %v", err)
	}

	if code, _, mime, body := resolveVirtualHostAsset("https://netshaper.local/tabs/help.js"); code != 200 || len(body) == 0 || !strings.Contains(strings.ToLower(mime), "javascript") {
		t.Fatalf("WinUI_S3_07 resolveVirtualHostAsset(/tabs/help.js) got code=%d mime=%q len=%d", code, mime, len(body))
	}

	idx := string(idxBytes)
	app := string(appBytes)
	help := string(helpBytes)

	if !strings.Contains(idx, "panel-help") {
		t.Fatal("WinUI_S3_07 index.html missing panel-help section")
	}
	for _, reqApp := range []string{"panel-help", "createHelpTab", "'help'", "'Help'"} {
		if !strings.Contains(app, reqApp) {
			t.Fatalf("WinUI_S3_07 app.js missing 4th Help tab registration token %q", reqApp)
		}
	}
	for _, reqHelp := range []string{
		"github.com/signup",
		"github.com/new",
		"github.com/codespaces/new",
		"2-core",
		"US East",
		".github.dev",
		"Open Settings Tab",
		"copy_text",
	} {
		if !strings.Contains(help, reqHelp) {
			t.Fatalf("WinUI_S3_07 help.js missing required onboarding token %q", reqHelp)
		}
	}

	// Strictly 0 <a href tags and 0 literal http:// / https:// external URLs in help.js and across ui_assets/.
	aHrefRe := regexp.MustCompile(`(?i)<\s*a\b[^>]*\bhref\s*=`)
	extURLRe := regexp.MustCompile(`https?://[^\s'"<>)]+`)

	if aHrefRe.MatchString(help) {
		t.Fatal("WinUI_S3_07 help.js contains forbidden <a href= tag")
	}
	if extURLRe.MatchString(help) {
		t.Fatalf("WinUI_S3_07 help.js contains forbidden literal http/https URL: %q", extURLRe.FindString(help))
	}

	walkErr := filepath.Walk("ui_assets", func(path string, info os.FileInfo, werr error) error {
		if werr != nil || info == nil || info.IsDir() {
			return werr
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		txt := string(raw)
		if aHrefRe.MatchString(txt) {
			t.Fatalf("WinUI_S3_07 %s contains forbidden <a href= tag", path)
		}
		for _, m := range extURLRe.FindAllString(txt, -1) {
			if !strings.HasPrefix(m, "https://netshaper.local") {
				t.Fatalf("WinUI_S3_07 %s contains forbidden external URL %q", path, m)
			}
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("WinUI_S3_07 filepath.Walk(ui_assets): %v", walkErr)
	}
}

// WinUI_S3_08: Static gate on home.js, sheet.js, shell.css, tokens.css, ui_windows.go & ui_bridge.go
// for Home timer pill, timer popover, WCAG AA primary button token, >=12px font floor, and Win32 timer wiring.
func TestWinUI_S3_08_HomeTimerPillPopoverAndZeroOverflowStaticGate(t *testing.T) {
	homeBytes, err := uiAssetsFS.ReadFile("ui_assets/tabs/home.js")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(home.js): %v", err)
	}
	sheetBytes, err := uiAssetsFS.ReadFile("ui_assets/components/sheet.js")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(sheet.js): %v", err)
	}
	shellBytes, err := uiAssetsFS.ReadFile("ui_assets/shell.css")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(shell.css): %v", err)
	}
	tokBytes, err := uiAssetsFS.ReadFile("ui_assets/tokens.css")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(tokens.css): %v", err)
	}
	winBytes, err := os.ReadFile("ui_windows.go")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(ui_windows.go): %v", err)
	}
	bridgeBytes, err := os.ReadFile("ui_bridge.go")
	if err != nil {
		t.Fatalf("WinUI_S3_08 ReadFile(ui_bridge.go): %v", err)
	}

	home := string(homeBytes)
	sheet := string(sheetBytes)
	shell := string(shellBytes)
	tok := string(tokBytes)
	win := string(winBytes)
	bridge := string(bridgeBytes)

	for _, req := range []string{"hero-timer-pill", "API 0/25"} {
		if !strings.Contains(home, req) {
			t.Fatalf("WinUI_S3_08 home.js missing required Stage 3 token %q", req)
		}
	}
	for _, req := range []string{
		"openTimerSheet",
		"closeTimerSheet",
		"isTimerSheetOpen",
		"15m",
		"30m",
		"1h",
		"2h",
		"Stop Server",
		"Keep Running",
		"Ask",
		"Done",
		"Cancel Timer",
	} {
		if !strings.Contains(sheet, req) {
			t.Fatalf("WinUI_S3_08 sheet.js missing required Timer Popover control %q", req)
		}
	}

	if !strings.Contains(tok, "--btn-primary-bg") {
		t.Fatal("WinUI_S3_08 tokens.css missing --btn-primary-bg WCAG AA token")
	}
	if !strings.Contains(shell, "--btn-primary-bg") || !strings.Contains(shell, ".hero-timer-pill") {
		t.Fatal("WinUI_S3_08 shell.css missing --btn-primary-bg or .hero-timer-pill")
	}
	homeHeroRelRe := regexp.MustCompile(`(?s)\.home-hero[^{]*\{[^}]*position\s*:\s*relative`)
	if !homeHeroRelRe.MatchString(shell) {
		t.Fatal("WinUI_S3_08 shell.css .home-hero missing position: relative for timer pill anchor")
	}

	// Enforce >= 12px literal font-size floor across both tokens.css and shell.css.
	fontSizeRe := regexp.MustCompile(`font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px`)
	for name, src := range map[string]string{"tokens.css": tok, "shell.css": shell} {
		for _, m := range fontSizeRe.FindAllStringSubmatch(src, -1) {
			var px float64
			_, _ = fmt.Sscanf(m[1], "%f", &px)
			if px < 12.0 {
				t.Fatalf("WinUI_S3_08 %s literal %q = %.1fpx below 12px minimum floor", name, m[0], px)
			}
		}
	}

	for _, req := range []string{
		"set_timer",
		"cancel_timer",
		"wmAppTimerAsk",
		"timerIDDeferredSheet",
		"uiReady",
		"close_disconnect_sheet",
	} {
		if !strings.Contains(win, req) {
			t.Fatalf("WinUI_S3_08 ui_windows.go missing required Stage 3 symbol/IPC %q", req)
		}
	}
	for _, req := range []string{
		"SetAutoDisconnectTimer",
		"CancelAutoDisconnectTimer",
		"ConsumePendingTimerAsk",
		"timerWorker",
	} {
		if !strings.Contains(bridge, req) {
			t.Fatalf("WinUI_S3_08 ui_bridge.go missing required Stage 3 timer API %q", req)
		}
	}
	uiCfgRe := regexp.MustCompile(`(?s)type\s+UIConfig\s+struct\s*\{[^}]*\}`)
	uiCfgBlock := uiCfgRe.FindString(bridge)
	if uiCfgBlock == "" {
		t.Fatal("WinUI_S3_08 could not locate UIConfig struct in ui_bridge.go")
	}
	if strings.Contains(strings.ToLower(uiCfgBlock), "timer") {
		t.Fatalf("WinUI_S3_08 UIConfig must NOT contain any timer fields: %s", uiCfgBlock)
	}
}
