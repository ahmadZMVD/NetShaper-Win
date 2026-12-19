package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type failingJob struct{}

func (failingJob) Assign(int) error { return nil }
func (failingJob) Close() error     { return nil }

// W2-A: 6 consecutive proven pre-network failures (NewJob fails before cmd.Start)
// must refund all 6 tokens (0 burned) so the 7th call succeeds immediately.
func TestStage1_W2A_PreNetworkRefund(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GitHubMaxCallsPer5Min = 6
	cfg.GitHubMaxCallsPerHour = 24
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualityMaxRetries = 0

	g := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	deps := SupervisorDeps{
		NewJob: func() (ProcessJob, error) {
			return nil, errors.New("mock CreateJobObjectW access denied")
		},
		StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
			t.Fatal("StartChild should not be reached when NewJob fails")
			return nil, errors.New("unreachable")
		},
		PortInspector: &mockPortInspector{},
	}

	ti := NewTunnelInstance("tunnel-1", 1081, cfg, deps, nil, nil, g)
	for i := 0; i < 6; i++ {
		_, _, _, err := ti.BootAndQualify(context.Background(), nil, nil)
		if err == nil {
			t.Fatalf("W2-A attempt %d expected error from NewJob failure", i+1)
		}
	}

	snap := g.Snapshot()
	if snap.CallsLast5Min != 0 || snap.TotalAllowed != 0 {
		t.Fatalf("W2-A expected 0 calls burned on pre-network failures, got calls5m=%d totalAllowed=%d", snap.CallsLast5Min, snap.TotalAllowed)
	}
	if snap.RefundedPreNetwork != 6 {
		t.Fatalf("W2-A expected 6 pre-network refunds, got %d", snap.RefundedPreNetwork)
	}

	res, wait, why := g.Reserve("recovery_after_pre_net", GuardClassRecovery)
	if res == nil || wait != 0 || why != "" {
		t.Fatalf("W2-A 7th call should succeed immediately, got res=%v wait=%s why=%q", res, wait, why)
	}
	res.RefundPreNetwork("test_cleanup")
}

// W2-B: 6 opaque child failures AFTER cmd.Start succeeds must keep all 6 tokens committed (no refund abuse).
func TestStage1_W2B_PostSpawnNoRefund(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GitHubMaxCallsPer5Min = 6
	cfg.GitHubMaxCallsPerHour = 24
	cfg.GitHubMinCallSpacing = 0
	cfg.BootTimeout = 80 * time.Millisecond
	cfg.ProbeTimeout = 30 * time.Millisecond
	cfg.BootQualityMaxRetries = 0

	g := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	deps := SupervisorDeps{
		NewJob:        func() (ProcessJob, error) { return failingJob{}, nil },
		PortInspector: &mockPortInspector{},
		BootPollDelay: 10 * time.Millisecond,
		StartChild: func(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		ProbeFunc: func(ctx context.Context, addr, target string, timeout time.Duration) (time.Duration, error) {
			return 0, errors.New("readiness timeout")
		},
	}

	ti := NewTunnelInstance("tunnel-1", 1081, cfg, deps, nil, nil, g)
	for i := 0; i < 6; i++ {
		_, _, _, err := ti.BootAndQualify(context.Background(), nil, nil)
		if err == nil {
			t.Fatalf("W2-B attempt %d expected readiness timeout error", i+1)
		}
	}

	snap := g.Snapshot()
	if snap.CallsLast5Min != 6 || snap.TotalAllowed != 6 || snap.RefundedPreNetwork != 0 {
		t.Fatalf("W2-B expected 6 committed and 0 refunded after cmd.Start, got calls5m=%d totalAllowed=%d refunded=%d",
			snap.CallsLast5Min, snap.TotalAllowed, snap.RefundedPreNetwork)
	}
}

// W2-C: Generic 403 policy errors must NOT trigger rate-limit cooldown; real 429 Retry-After: 600
// must be honored verbatim (not clipped to 300s) and not cleared by stale RecordSuccess().
func TestStage1_W2C_403PolicyAndRetryAfter600(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.GitHubMaxCallsPer5Min != 18 || cfg.GitHubMaxCallsPerHour != 80 {
		t.Fatalf("W2-C expected Stage 1 defaults 18/80, got %d/%d", cfg.GitHubMaxCallsPer5Min, cfg.GitHubMaxCallsPerHour)
	}
	g := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }
	g.rng = rand.New(rand.NewPCG(71, 2026))

	for _, msg := range []string{
		"HTTP 403: access forbidden by policy",
		"HTTP 403: Resource not accessible by integration",
		"HTTP 403 Forbidden: Must have admin rights",
	} {
		cls, cd := g.RecordFailure(msg)
		if cls == FailureAPIRateLimit || cd != 0 {
			t.Fatalf("W2-C policy 403 %q must not trigger rate limit: got cls=%s cd=%s", msg, cls, cd)
		}
	}
	if ok, why := g.CanAllowNonConsuming(); !ok {
		t.Fatalf("W2-C guard should remain unblocked after policy 403, got %q", why)
	}

	cls, cd := g.RecordFailure("HTTP 429 Too Many Requests\nRetry-After: 600\n")
	if cls != FailureAPIRateLimit {
		t.Fatalf("W2-C expected FailureAPIRateLimit for 429, got %s", cls)
	}
	if cd != 600*time.Second {
		t.Fatalf("W2-C expected exact 600s Retry-After honored without 300s clipping, got %s", cd)
	}

	// Stale RecordSuccess() must NOT wipe an active server-mandated Retry-After cooldown.
	now = now.Add(10 * time.Second)
	g.RecordSuccess()
	if ok, wait, why := g.TryAllow("after_stale_success"); ok || why != "api_rate_limit_cooldown" || wait < 585*time.Second {
		t.Fatalf("W2-C RecordSuccess must not erase active server Retry-After cooldown: ok=%v wait=%s why=%q", ok, wait, why)
	}
}

// W2-D: Priority reserve test — flood GuardClassOptional (UI Quota) until denied,
// verify 3 slots remain immediately available for GuardClassRecovery.
func TestStage1_W2D_PriorityReserveOptionalVsRecovery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GitHubMinCallSpacing = 0
	g := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	optAllowed := 0
	for i := 0; i < 30; i++ {
		res, _, why := g.Reserve("ui_quota_codespaces", GuardClassOptional)
		if res == nil {
			if why != "optional_reserve_5m" {
				t.Fatalf("W2-D expected optional_reserve_5m denial, got %q", why)
			}
			break
		}
		res.Commit()
		optAllowed++
	}
	if optAllowed != 22 {
		t.Fatalf("W2-D expected 22 optional calls allowed out of 25 (3 reserved), got %d", optAllowed)
	}

	for i := 0; i < 3; i++ {
		res, _, why := g.Reserve(fmt.Sprintf("recovery_%d", i), GuardClassRecovery)
		if res == nil {
			t.Fatalf("W2-D recovery slot %d/3 denied (%q) despite priority reserve", i+1, why)
		}
		res.Commit()
	}
	if res, _, why := g.Reserve("recovery_over_cap", GuardClassRecovery); res != nil || why != "budget_5m_exhausted" {
		t.Fatalf("W2-D 26th call should hit budget_5m_exhausted, got res=%v why=%q", res, why)
	}
}

// W2-E: 20 goroutines calling CodespaceStateCache.Set concurrently must produce 0 collisions and valid JSON.
func TestStage1_W2E_CodespaceCacheConcurrentSet(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "codespace_state_cache.json")
	cache := NewCodespaceStateCache("stage1-space", cachePath)

	var wg sync.WaitGroup
	var errCount atomic.Int64
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				st := "Available"
				if (id+i)%2 == 1 {
					st = "Shutdown"
				}
				if err := cache.Set(st); err != nil {
					errCount.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("W2-E expected 0 concurrent Set errors, got %d", errCount.Load())
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("W2-E ReadFile: %v", err)
	}
	var entry codespaceStateCacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatalf("W2-E invalid JSON on disk: %v (%s)", err, string(raw))
	}
	if entry.Codespace != "stage1-space" || (entry.State != "Available" && entry.State != "Shutdown") {
		t.Fatalf("W2-E unexpected entry: %+v", entry)
	}
}

// W2-F: Ordered shutdown `stop` while active server 429 cooldown is set must defer cleanly without invoking gh.
func TestStage1_W2F_OrderedShutdownStopRespectsCooldown(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w2f.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W2-F logger: %v", err)
	}

	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.GHPort = 0
	cfg.PoolSize = 1
	cfg.StopOnExit = true
	cfg.GitHubMinCallSpacing = 0

	var stopCalls atomic.Int32
	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		GitHubGuard:   g,
		PortInspector: &mockPortInspector{},
		StopCodespace: func(ctx context.Context, c Config) (int, string, error) {
			stopCalls.Add(1)
			return 0, "", nil
		},
	})
	// Simulate that session issued a call and became healthy, then hit a server 429 cooldown before shutdown.
	res, _, _ := g.Reserve("sim_boot", GuardClassRecovery)
	res.Commit()
	sup.everHealthy.Store(true)
	g.RecordFailure("HTTP 429 Too Many Requests\nRetry-After: 120\n")

	sup.executeOrderedShutdown()

	if stopCalls.Load() != 0 {
		t.Fatalf("W2-F expected 0 StopCodespace invocations during 429 cooldown, got %d", stopCalls.Load())
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("W2-F read log: %v", err)
	}
	if !containsAll(string(raw), "CODESPACE_STOP_DEFERRED_COOLDOWN", "SHUTDOWN_COMPLETE") {
		t.Fatalf("W2-F expected CODESPACE_STOP_DEFERRED_COOLDOWN in log, got:\n%s", string(raw))
	}
}

func containsAll(hay string, needles ...string) bool {
	for _, n := range needles {
		if !stringContains(hay, n) {
			return false
		}
	}
	return true
}

func stringContains(hay, needle string) bool {
	return len(needle) == 0 || (len(hay) >= len(needle) && indexString(hay, needle) >= 0)
}

func indexString(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func startRawReplyServer(t *testing.T, reply []byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw reply: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				if len(reply) > 0 {
					_, _ = conn.Write(reply)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startSOCKS5ReplyServer(t *testing.T, reply []byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 reply: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var g [3]byte
				if _, err := io.ReadFull(conn, g[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				switch hdr[3] {
				case 0x01:
					var rest [6]byte
					_, _ = io.ReadFull(conn, rest[:])
				case 0x03:
					var lnB [1]byte
					_, _ = io.ReadFull(conn, lnB[:])
					rest := make([]byte, int(lnB[0])+2)
					_, _ = io.ReadFull(conn, rest)
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				if len(reply) > 0 {
					_, _ = conn.Write(reply)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

// W3-A: 1-byte "X", plaintext HTTP, 0-length TLS header, and truncated <5B must ALL be rejected.
func TestStage1_W3A_RejectsGarbageAndPlaintextTLSProbe(t *testing.T) {
	badPayloads := [][]byte{
		[]byte("X"),
		[]byte("HTTP/1.1 200 OK\r\n\r\n"),
		{0x16, 0x03, 0x03, 0x00, 0x00},
		{0x16, 0x03, 0x03},
	}
	for i, payload := range badPayloads {
		directAddr, stopDirect := startRawReplyServer(t, payload)
		if _, _, err := probeDirectTLSWithDial(context.Background(), "93.184.216.34:443", 400*time.Millisecond,
			func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, directAddr)
			}); err == nil {
			stopDirect()
			t.Fatalf("W3-A case %d (%q) MUST be rejected by probeDirectTLS", i, payload)
		}
		stopDirect()

		socksAddr, stopSocks := startSOCKS5ReplyServer(t, payload)
		if _, err := ProbeSOCKS5MicroPayload(context.Background(), socksAddr, "1.1.1.1:443", 400*time.Millisecond); err == nil {
			stopSocks()
			t.Fatalf("W3-A case %d (%q) MUST be rejected by ProbeSOCKS5MicroPayload", i, payload)
		}
		stopSocks()
	}
}

// W3-B: Valid TLS ServerHello (0x16 0x03 0x03) and TLS Alert (0x15 0x03 0x03) must pass with distinct outcomes.
func TestStage1_W3B_AcceptsValidTLSServerHelloAndAlert(t *testing.T) {
	helloReply := []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00}
	alertReply := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	dHello, stop1 := startRawReplyServer(t, helloReply)
	defer stop1()
	rtt, outcome, err := probeDirectTLSWithDial(context.Background(), "93.184.216.34:443", 500*time.Millisecond,
		func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, dHello)
		})
	if err != nil || rtt <= 0 || outcome != TLSProbeServerHello {
		t.Fatalf("W3-B direct ServerHello failed: rtt=%s outcome=%s err=%v", rtt, outcome, err)
	}

	sAlert, stop2 := startSOCKS5ReplyServer(t, alertReply)
	defer stop2()
	rtt2, outcome2, err2 := ProbeSOCKS5MicroPayloadWithOutcome(context.Background(), sAlert, "1.1.1.1:443", 500*time.Millisecond)
	if err2 != nil || rtt2 <= 0 || outcome2 != TLSProbeAlert {
		t.Fatalf("W3-B SOCKS5 TLS Alert failed: rtt=%s outcome=%s err=%v", rtt2, outcome2, err2)
	}
}

// W3-C: Reopen failure AND gzip compression failure during EventLogger rotation must NEVER delete .stage bytes.
func TestStage1_W3C_NonDestructiveLogRotationOnFaults(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w3c.log")
	archDir := filepath.Join(dir, "archive")

	logger, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archDir,
		RotateBytes:     1024,
		MaxArchiveBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("W3-C NewEventLoggerWithArchive: %v", err)
	}

	// Fault 1: Inject OpenFile failure right after Rename(logPath -> stagingPath).
	openFault := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		return nil, errors.New("injected AV lock on reopen")
	}
	logger.openFileFn.Store(&openFault)
	for i := 0; i < 15; i++ {
		logger.Log("W3C_TEST_EVENT", map[string]any{"seq": i})
	}
	_ = logger.FlushSync()
	preBytes, err := os.ReadFile(logPath)
	if err != nil || len(preBytes) == 0 {
		t.Fatalf("W3-C expected non-empty log before rotate, err=%v len=%d", err, len(preBytes))
	}
	if err := logger.RotateNow(); err == nil {
		t.Fatal("W3-C expected RotateNow to return error on injected OpenFile failure")
	}
	// Original bytes must survive either rolled back to logPath or intact in archive/*.stage.
	rolledBack, rbErr := os.ReadFile(logPath)
	stages, _ := filepath.Glob(filepath.Join(archDir, "*.stage"))
	if rbErr == nil && bytes.Equal(rolledBack, preBytes) {
		// Rolled back intact!
	} else if len(stages) > 0 {
		stBytes, _ := os.ReadFile(stages[0])
		if !bytes.Equal(stBytes, preBytes) {
			t.Fatalf("W3-C staging bytes mismatch: got %d want %d", len(stBytes), len(preBytes))
		}
	} else {
		t.Fatalf("W3-C log bytes lost after OpenFile failure! rbErr=%v stages=%v", rbErr, stages)
	}
	if logger.RotationErrors() == 0 {
		t.Fatal("W3-C expected RotationErrors > 0")
	}

	// Fault 2: Restore openFileFn, inject compress failure -> .stage must remain 100% intact.
	logger.openFileFn.Store(nil)
	compressFault := func(stagingPath, gzTmpPath string) (int64, error) {
		_ = os.WriteFile(gzTmpPath, []byte("partial"), 0o644)
		return 0, errors.New("injected disk full during gzip")
	}
	logger.compressFn.Store(&compressFault)
	// Ensure active file has fresh data to rotate.
	for i := 0; i < 15; i++ {
		logger.Log("W3C_TEST_EVENT_2", map[string]any{"seq": i})
	}
	_ = logger.FlushSync()
	if err := logger.RotateNow(); err == nil {
		t.Fatal("W3-C expected RotateNow to fail on injected gzip error")
	}
	stages2, _ := filepath.Glob(filepath.Join(archDir, "*.stage"))
	if len(stages2) == 0 {
		t.Fatal("W3-C expected .stage preserved on disk after gzip failure, found 0")
	}
	// Restore compressFn and verify recovery archives the orphan .stage cleanly on next logger startup.
	_ = logger.Close()
	logger2, err := NewEventLoggerWithArchive(logPath, LogArchiveConfig{
		ArchiveDir:      archDir,
		RotateBytes:     1024,
		MaxArchiveBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("W3-C recovery logger: %v", err)
	}
	_ = logger2.FlushSync()
	_ = logger2.Close()

	remainingStages, _ := filepath.Glob(filepath.Join(archDir, "*.stage"))
	if len(remainingStages) != 0 {
		t.Fatalf("W3-C expected orphan .stage files recovered on startup, remaining=%v", remainingStages)
	}
	gzs, _ := filepath.Glob(filepath.Join(archDir, "*.jsonl.gz"))
	if len(gzs) == 0 {
		t.Fatal("W3-C expected recovered .jsonl.gz archive segment")
	}
}

// W1-A: Dual-degraded (850ms / 950ms on 120ms underlay) escapes via Probe-Before-Evict Shadow Overlap
// with a fast 180ms shadow candidate, 0 forced stream drops, and 1 committed guard token.
func TestStage1_W1A_DualDegradedShadowEscape(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w1a.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W1-A logger: %v", err)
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
	cfg.SlowLaneAbsoluteFloor = DefaultSlowLaneAbsoluteFloor
	cfg.DualSlowOverlapDwell = 30 * time.Second
	cfg.ShadowOverlapCooldown = 5 * time.Minute
	cfg.SlowLaneDrainGrace = 120 * time.Millisecond

	if cfg.SlowLaneAbsoluteFloor != 700*time.Millisecond {
		t.Fatalf("W1-A expected DefaultSlowLaneAbsoluteFloor=700ms, got %s", cfg.SlowLaneAbsoluteFloor)
	}

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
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

	var shadowSpawns atomic.Int32
	deps := SupervisorDeps{
		GitHubGuard:            g,
		PortInspector:          &mockPortInspector{},
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 5 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			shadowSpawns.Add(1)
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
	pool.shadowPortAllocFn = func() (uint16, error) {
		var p int
		_, _ = fmt.Sscanf(shadowPortStr, "%d", &p)
		return uint16(p), nil
	}
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	pool.workers[1].SetEWMARTT(950 * time.Millisecond)

	// Hold an active stream on worst worker (workers[1]) to prove 0 forced drops on promotion.
	if !pool.workers[1].TryAcquireSlot() {
		t.Fatal("W1-A failed to acquire active slot on worst worker")
	}

	// t=0: starts dualSlowSince; t=+31s: launches shadow overlap replacement!
	pool.CheckSlowLaneEviction(getNow())
	advNow(31 * time.Second)
	pool.CheckSlowLaneEviction(getNow())

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap := pool.PoolSnapshot()
		if !snap.ShadowOverlapActive && snap.SlowLaneEvictions >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	snap := pool.PoolSnapshot()
	if snap.SlowLaneEvictions < 1 || shadowSpawns.Load() != 1 {
		t.Fatalf("W1-A expected shadow promotion: evictions=%d shadowSpawns=%d snap=%+v", snap.SlowLaneEvictions, shadowSpawns.Load(), snap)
	}
	if pool.workers[1].EWMARTTMS() >= 700.0 {
		t.Fatalf("W1-A expected promoted fast shadow in slot 1 (<700ms), got %.2fms", pool.workers[1].EWMARTTMS())
	}
	if g.Snapshot().TotalAllowed != 1 {
		t.Fatalf("W1-A expected exactly 1 committed guard token, got %d", g.Snapshot().TotalAllowed)
	}
	// Release active stream cleanly; verify 0 panic/forced drop.
	pool.workers[1].ReleaseSlot()
	pool.Close()
}

// W1-B: Common-mode slow shadow (900ms vs 850/950ms) is discarded, both incumbents stay serving,
// and 5-minute anti-storm cooldown blocks repeated shadow boots.
func TestStage1_W1B_CommonModeSlowShadowDiscardedAntiStorm(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "w1b.log")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatalf("W1-B logger: %v", err)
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
	cfg.DualSlowOverlapDwell = 30 * time.Second
	cfg.ShadowOverlapCooldown = 5 * time.Minute

	g := NewGitHubGuard(cfg, logger, nil)
	now := time.Date(2026, 12, 8, 13, 10, 0, 0, time.UTC)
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

	var shadowSpawns atomic.Int32
	deps := SupervisorDeps{
		GitHubGuard:            g,
		PortInspector:          &mockPortInspector{},
		NewJob:                 func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay:          10 * time.Millisecond,
		BootQualitySampleDelay: 5 * time.Millisecond,
		StartChild: func(ctx context.Context, c Config, stderr io.Writer) (*exec.Cmd, error) {
			shadowSpawns.Add(1)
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
			_, _ = ProbeSOCKS5MicroPayload(ctx, shadowAddr, target, timeout)
			return 900 * time.Millisecond, nil
		},
	}

	pool := NewTunnelPool(cfg, deps, logger, nil, g)
	pool.nowFn = getNow
	pool.shadowPortAllocFn = func() (uint16, error) {
		var p int
		_, _ = fmt.Sscanf(shadowPortStr, "%d", &p)
		return uint16(p), nil
	}
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(850 * time.Millisecond)
	pool.workers[1].SetEWMARTT(950 * time.Millisecond)
	origW1 := pool.workers[0]
	origW2 := pool.workers[1]

	pool.CheckSlowLaneEviction(getNow())
	advNow(31 * time.Second)
	pool.CheckSlowLaneEviction(getNow())

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if !pool.PoolSnapshot().ShadowOverlapActive && g.Snapshot().TotalAllowed >= 1 {
			// Wait slightly for discard log to flush
			time.Sleep(80 * time.Millisecond)
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if pool.workers[0] != origW1 || pool.workers[1] != origW2 {
		t.Fatal("W1-B expected both incumbents retained untouched when shadow is common-mode slow")
	}
	if pool.PoolSnapshot().SlowLaneEvictions != 0 {
		t.Fatalf("W1-B expected 0 evictions on common-mode discard, got %d", pool.PoolSnapshot().SlowLaneEvictions)
	}

	// Advance 4 minutes (< 5m cooldown) and run CheckSlowLaneEviction repeatedly -> MUST NOT spawn a 2nd shadow!
	advNow(4 * time.Minute)
	pool.CheckSlowLaneEviction(getNow())
	advNow(35 * time.Second)
	pool.CheckSlowLaneEviction(getNow())
	time.Sleep(100 * time.Millisecond)

	if shadowSpawns.Load() != 1 || g.Snapshot().TotalAllowed != 1 {
		t.Fatalf("W1-B anti-storm cooldown violated: shadowSpawns=%d totalAllowed=%d", shadowSpawns.Load(), g.Snapshot().TotalAllowed)
	}
	_ = logger.FlushSync()
	raw, _ := os.ReadFile(logPath)
	if !containsAll(string(raw), "SHADOW_REPLACEMENT_DISCARDED") {
		t.Fatalf("W1-B expected SHADOW_REPLACEMENT_DISCARDED in log:\n%s", string(raw))
	}
	pool.Close()
}

// W1-C: 200ms fast peer + 1100ms slow peer with active trickle (200B/20s) + 2 transient underlay errors:
// new flows soft-divert in <=45s (20s dwell), flicker does NOT clear slowLaneDegraded, and 0 active streams drop.
func TestStage1_W1C_FastSoftDiversionTrickleShieldNoRegression(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	if cfg.SoftDivertDwellWindow > 25*time.Second {
		t.Fatalf("W1-C SoftDivertDwellWindow=%s too slow for <=45s SLA", cfg.SoftDivertDwellWindow)
	}
	if cfg.ElevatedProbeInterval > 12*time.Second {
		t.Fatalf("W1-C ElevatedProbeInterval=%s too slow for <=45s SLA", cfg.ElevatedProbeInterval)
	}

	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	now := time.Date(2026, 12, 8, 13, 20, 0, 0, time.UTC)
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(1100 * time.Millisecond)

	// Hold active trickling stream on slow workers[1].
	if !pool.workers[1].TryAcquireSlot() {
		t.Fatal("W1-C acquire trickle slot failed")
	}
	defer pool.workers[1].ReleaseSlot()
	pool.workers[1].RecordWANBytesAt(200, now)
	pool.workers[1].RecordProbeSuccess(now)

	// t=0: start dwell; t=21s (<=45s): soft-diversion MUST engage while active trickle stream stays alive!
	pool.CheckSlowLaneEviction(now)
	ev := pool.CheckSlowLaneEviction(now.Add(21 * time.Second))
	if ev != 0 {
		t.Fatalf("W1-C ActiveStreamShield must prevent hard eviction of trickle stream, got ev=%d", ev)
	}
	if !pool.workers[1].IsSlowLaneDegraded() || pool.workers[1].State() != TunnelHealthy {
		t.Fatalf("W1-C expected workers[1] soft-diverted (SlowLaneDegraded=true, TunnelHealthy), got slow=%v state=%s",
			pool.workers[1].IsSlowLaneDegraded(), pool.workers[1].State())
	}

	// Inject 2 transient underlay probe errors (<3 threshold): soft-diversion MUST remain active (flicker immunity).
	pool.recordUnderlayFailure()
	pool.recordUnderlayFailure()
	pool.CheckSlowLaneEviction(now.Add(25 * time.Second))
	if !pool.workers[1].IsSlowLaneDegraded() {
		t.Fatal("W1-C 2 transient underlay probe errors must NOT clear slowLaneDegraded")
	}

	// 10/10 new connections must divert to fast workers[0].
	for i := 0; i < 10; i++ {
		lease, err := pool.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatalf("W1-C AcquireEndpoint %d failed: %v", i, err)
		}
		if lease.TunnelID != pool.workers[0].ID() {
			lease.Release()
			t.Fatalf("W1-C new flow %d leaked to slow worker %s", i, lease.TunnelID)
		}
		lease.Release()
	}
}

// W1-D: Concurrent UI Quota + Eviction at the last budget slot: no TOCTOU 0-worker blackout.
func TestStage1_W1D_AtomicEvictionReservationNoTOCTOU(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.GitHubMaxCallsPer5Min = 4
	cfg.GitHubMaxCallsPerHour = 10
	cfg.GitHubRecoveryReserve5Min = 1
	cfg.GitHubMinCallSpacing = 0
	cfg.SlowLaneEvictWindow = 10 * time.Second

	g := NewGitHubGuard(cfg, nil, nil)
	now := time.Date(2026, 12, 8, 13, 30, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }

	// Consume 3/4 slots (leaving 1 reserved exclusively for recovery).
	for i := 0; i < 3; i++ {
		res, _, why := g.Reserve("ui_quota_codespaces", GuardClassOptional)
		if res == nil {
			t.Fatalf("W1-D pre-fill %d failed: %s", i, why)
		}
		res.Commit()
	}
	// 4th UI quota call MUST be denied while eviction atomically claims the last slot!
	if optRes, _, why := g.Reserve("ui_quota_codespaces", GuardClassOptional); optRes != nil || why != "optional_reserve_5m" {
		t.Fatalf("W1-D expected optional_reserve_5m at last slot, got res=%v why=%q", optRes, why)
	}

	pool := NewTunnelPool(cfg, SupervisorDeps{GitHubGuard: g}, nil, nil, g)
	pool.SetUnderlayBaselineMS(120.0)
	pool.workers[0].setState(TunnelHealthy)
	pool.workers[1].setState(TunnelHealthy)
	pool.workers[0].SetEWMARTT(200 * time.Millisecond)
	pool.workers[1].SetEWMARTT(1200 * time.Millisecond)

	pool.CheckSlowLaneEviction(now)
	ev := pool.CheckSlowLaneEviction(now.Add(11 * time.Second))
	if ev != 1 {
		t.Fatalf("W1-D expected eviction to atomically hold the reserved recovery slot, got ev=%d", ev)
	}
	pending := pool.workers[1].TakePendingEvictReservation()
	if pending == nil {
		t.Fatal("W1-D expected pending atomic GuardReservation attached to evicted worker")
	}
	// Verify DrainAndClose does NOT prematurely refund pendingEvictRes before replacement boot.
	pool.workers[1].SetPendingEvictReservation(pending)
	pool.workers[1].DrainAndClose(0)
	if gotAfterDrain := pool.workers[1].TakePendingEvictReservation(); gotAfterDrain != pending || pending.IsCommitted() {
		t.Fatalf("W1-D DrainAndClose prematurely cleared pending reservation: got=%v want=%v", gotAfterDrain, pending)
	}
	// Budget is now 4/4 (including the uncommitted reservation); a second eviction MUST defer BEFORE draining!
	pool.workers[1].ResetEvictionState()
	pool.workers[1].SetEWMARTT(1200 * time.Millisecond)
	pool.CheckSlowLaneEviction(now.Add(12 * time.Second))
	if ev2 := pool.CheckSlowLaneEviction(now.Add(25 * time.Second)); ev2 != 0 {
		t.Fatalf("W1-D expected 0 evictions when recovery slot is already held, got %d", ev2)
	}
	pending.RefundPreNetwork("test_cleanup")
}
