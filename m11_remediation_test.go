package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFix01_ShutdownStopHonorsStopTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		limit, delay time.Duration
		success      bool
	}{
		{"cellular", 5 * time.Second, 2200 * time.Millisecond, true},
		{"timeout", 300 * time.Millisecond, time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.StopOnExit = true
			cfg.StopTimeout = tc.limit
			cfg.GitHubMinCallSpacing = 0
			cfg.CodespaceCachePath = ""
			done := make(chan struct{})
			s := NewSupervisor(cfg, nil, SupervisorDeps{StopCodespace: func(ctx context.Context, _ Config) (int, string, error) {
				defer close(done)
				timer := time.NewTimer(tc.delay)
				defer timer.Stop()
				select {
				case <-timer.C:
					return 0, "", nil
				case <-ctx.Done():
					return -1, "", ctx.Err()
				}
			}})
			res, _, why := s.guard.Reserve("boot", GuardClassRecovery)
			if res == nil {
				t.Fatal(why)
			}
			res.Commit()
			s.vmWoken.Store(true)
			start := time.Now()
			s.executeOrderedShutdown()
			elapsed := time.Since(start)
			select {
			case <-done:
			default:
				t.Fatal("stop did not return")
			}
			if s.guard.sessionStopped != tc.success || (!tc.success && (elapsed < 290*time.Millisecond || elapsed >= 600*time.Millisecond)) {
				t.Fatalf("shutdown state=%v elapsed=%s", s.guard.sessionStopped, elapsed)
			}
		})
	}
	t.Run("local", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.StopOnExit = false
		s := NewSupervisor(cfg, nil, SupervisorDeps{StopCodespace: func(context.Context, Config) (int, string, error) { t.Error("unexpected stop"); return 1, "", nil }})
		p := new(ProxyServer)
		p.connWG.Add(1)
		defer p.connWG.Done()
		s.activeProxy = p
		start := time.Now()
		s.executeOrderedShutdown()
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("stalled proxy took %s", elapsed)
		}
	})
}

func fixBridge(t *testing.T, r *HardenedResolver, dial publicDialFunc, g *ConcurrencyGovernor) *LocalTransportBridge {
	t.Helper()
	b := newLocalTransportBridge(r, true, dial)
	b.governor = g
	if err := b.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := b.Close(ctx); err != nil {
			t.Error(err)
		}
		r.Close()
	})
	return b
}
func fixConnect(t *testing.T, b *LocalTransportBridge, host string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", b.address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(12 * time.Second))
	fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", host, host, b.auth)
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status=%d", resp.StatusCode)
	}
	return c, reader
}
func fixResolver(delay time.Duration) *HardenedResolver {
	return newHardenedResolver([]dohProvider{{exchange: func(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
		select {
		case <-time.After(delay):
			return m5DNSReply(q, [4]byte{93, 184, 216, 34}), delay, nil
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}}}, time.Now)
}
func fixEcho(ctx context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}

// Observe application writes before TCP can combine them.
type fixFirstWrite struct {
	net.Conn
	first bool
	sizes chan int
}

func (c *fixFirstWrite) Write(p []byte) (int, error) {
	if !c.first {
		c.first = true
		c.sizes <- len(p)
		if len(p) != 2 {
			return len(p), nil
		}
	}
	return c.Conn.Write(p)
}
func TestFix02_DoHCompatTLSAndCellularBudgets(t *testing.T) {
	t.Run("DPI", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(m5DNSReply(q, [4]byte{93, 184, 216, 34}))
		}))
		srv.EnableHTTP2 = true
		srv.StartTLS()
		defer srv.Close()
		sizes := make(chan int, 32)
		dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &fixFirstWrite{Conn: c, sizes: sizes}, nil
		}
		r, err := newConfiguredResolver("1.1.1.1=example.com", dial, false, true)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		r.providers[0].transport.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		resolve := func(host string, want ...bool) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			result, err := r.Resolve(ctx, host)
			if err != nil || len(result.Addrs) != 1 {
				t.Fatalf("DoH lookup failed %v", err)
			}
			for _, split := range want {
				select {
				case n := <-sizes:
					if (n == 2) != split {
						t.Fatalf("initial write=%d split=%v", n, split)
					}
				default:
					t.Fatal("missing initial write")
				}
			}
		}
		resolve("cold.example", true)
		r.closeIdleConnections()
		resolve("warm.example", true)
		r.FlushOnNetworkChange(2)
		resolve("moved.example", true)
	})
	t.Run("slow", func(t *testing.T) {
		r := fixResolver(1350 * time.Millisecond)
		defer r.Close()
		if _, err := r.Resolve(t.Context(), "relay.example"); err != nil {
			t.Fatal(err)
		}
		if result, err := r.Resolve(t.Context(), "relay.example"); err != nil || result.Tier != "cache" {
			t.Fatal("missing cached result")
		}
	})
	t.Run("independent", func(t *testing.T) {
		slow := fixResolver(3200 * time.Millisecond)
		slow.providers[0].tlsDial = newAdaptiveTLSDialer(true, nil)
		b := fixBridge(t, slow, func(ctx context.Context, n, a string) (net.Conn, error) {
			select {
			case <-time.After(1200 * time.Millisecond):
				return fixEcho(ctx, n, a)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}, nil)
		fixConnect(t, b, "relay.example")
	})
}

func TestFix03_DNSWireUnderscoreEDNSAndServfail(t *testing.T) {
	host := "relay.example"
	q := dnsQuery(host, dnsA)
	label := []byte{3, '_', 't', 'm', 0xc0, 12}
	if _, err := canonicalPublicHost("_tm.relay.example"); err == nil {
		t.Fatal("query accepted underscore")
	}
	p := m5DNSReply(q)
	p[7] = 2
	p[11] = 1
	p = append(p, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 45, 0, 6)
	p = append(p, label...)
	p = append(p, label...)
	p = append(p, 0, 1, 0, 1, 0, 0, 0, 20, 0, 4, 93, 184, 216, 34)
	p = append(p, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	ans, err := decodeDNSAnswer(p, q, host, dnsA)
	if err != nil || len(ans.addresses) != 1 || ans.addresses[0].String() != "93.184.216.34" {
		t.Errorf("CNAME/OPT %v", err)
	}
	nx := m5DNSReply(q)
	nx[3] = 0x83
	nx[9] = 1
	nx = append(nx, 0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 30, 0, 30, 0xc0, 12, 5, 'a', '.', 'b', '_', '1', 0xc0, 12)
	nx = append(nx, make([]byte, 20)...)
	nx[len(nx)-1] = 5
	if ans, err := decodeDNSAnswer(nx, q, host, dnsA); err != nil || !ans.nxdomain || ans.ttl != 5*time.Second {
		t.Errorf("SOA %v", err)
	}
	now := time.Now()
	var calls atomic.Int32
	r := newHardenedResolver([]dohProvider{{exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		reply := m5DNSReply(q)
		reply[3] |= 2
		if calls.Add(1) == 2 {
			reply[3] = 0x85
		}
		return reply, 0, nil
	}}, {exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		if binary.BigEndian.Uint16(q[len(q)-4:]) == dnsAAAA {
			return m5DNSReply(q), 0, nil
		}
		return m5DNSReply(q, [4]byte{93, 184, 216, 34}), 0, nil
	}}}, func() time.Time { return now })
	defer r.Close()
	for range 2 {
		body, _, _ := r.providers[0].exchange(t.Context(), q)
		_, err := decodeDNSAnswer(body, q, host, dnsA)
		if err == nil || errors.Is(err, errDNSNoData) {
			t.Error("provider failure classified as empty")
		}
		r.scoreResult(0, 1, 0, err)
	}
	if a := r.providers[0]; a.score >= 0.8 || a.failures != 2 || !a.circuitUntil.After(now) {
		t.Error("circuit did not open")
	}
	if _, err := r.Resolve(t.Context(), host); err != nil || calls.Load() != 2 {
		t.Fatal("failed provider retried")
	}
	q = dnsQuery(host, dnsAAAA)
	_, err = decodeDNSAnswer(m5DNSReply(q), q, host, dnsAAAA)
	before := r.providers[1].score
	r.scoreResult(1, 1, 0, err)
	if !errors.Is(err, errDNSNoData) || r.providers[1].score != before || r.providers[1].failures != 0 {
		t.Error("empty AAAA penalized")
	}
}
func TestFix04_GHVersionSemverCheck(t *testing.T) {
	for _, tc := range []struct {
		banner string
		want   bool
	}{
		{"gh version 2.61.9 (2024-01-01)", false}, {"gh version 2.62.0 (2024-11-06)", true}, {"gh version 2.62.1 (2025-01-01)", true},
		{"gh version 2.63.0 (2025-02-01)", true}, {"gh version 2.100.0 (2026-01-01)", true}, {"gh version 3.0.0", true},
		{"gh version v2.62.0-rc1", true}, {"gh version 2.62.0.", false}, {"gh version 3.x.0", false}, {"gh version 3.0.0-", false},
		{"gh version 999999999999999999999.1.2", false}, {"unknown", false}, {"unavailable", false}, {"", false},
	} {
		if ghVersionAtLeast(tc.banner, 2, 62, 0) != tc.want {
			t.Errorf("unexpected eligibility for %q", tc.banner)
		}
	}
}

func TestFix05_PermanentSecretsSurviveEphemeralChurn(t *testing.T) {
	b := fixBridge(t, fixResolver(0), fixEcho, nil)
	const name = "synthetic-workspace-canary"
	r := newTelemetryRedactor()
	r.RegisterSecretLiteral(name)
	r.RegisterSecretLiteral(name)
	r.RegisterSecretLiteral(b.token)
	for i := range 100 {
		r.RegisterEphemeralSecret(fmt.Sprintf("launch-%03d", i))
	}
	if len(r.permanent) != 2 || len(r.ephemeral) != 64 {
		t.Fatal("secret bounds violated")
	}
	for i := 36; i < 100; i++ {
		if clean, _ := r.ScrubString(fmt.Sprintf("launch-%03d", i)); clean != redactedValue {
			t.Fatal("recent launch literal leaked")
		}
	}
	telemetryPrivacy.RegisterSecretLiteral(name)
	for range 50 {
		_, retire, err := b.reserveDispatch(holdDispatch(nil))
		if err != nil {
			t.Fatal(err)
		}
		retire()
	}
	for _, value := range []string{name, b.token, strings.TrimPrefix(b.auth, "Basic ")} {
		if clean, _ := telemetryPrivacy.ScrubString(value); clean != redactedValue {
			t.Error("session literal leaked")
		}
	}
}

func TestFix06_DeadPeerHoldResetAndAdaptivePacer(t *testing.T) {
	w := NewTunnelInstance("fixture", 60000, DefaultConfig(), SupervisorDeps{}, nil, nil, nil)
	now := time.Now()
	start := now.Add(-time.Minute)
	w.setState(TunnelDegraded)
	h := &w.deadPeerHold
	for _, step := range []int{15, 30, 60, 120} {
		if !h.confirm(now, start, 3, false, true) || h.until.Sub(now) != time.Duration(step)*time.Second {
			t.Fatal("unexpected backoff")
		}
		now = h.until
	}
	w.setState(TunnelHealthy)
	if !h.confirm(now, start, 3, false, true) || h.until.Sub(now) != 15*time.Second {
		t.Error("recovery retained old hold")
	}
	var recorder m8Recorder
	p := new(uploadPacer)
	writer := uploadWriter{ctx: t.Context(), dst: &recorder, pressure: func() bool { return true }, pacer: p}
	if _, err := writer.Write(make([]byte, 1400)); err != nil || p.credit != 8600 {
		t.Fatal("unexpected fallback credit")
	}
	p = new(uploadPacer)
	writer.pacer = p
	writer.uplink = new(uplinkEstimator)
	if writer.uplink.rateBitsPerSecond() != 1_000_000 {
		t.Fatal("no-sample rate")
	}
	writer.uplink.observe(now, 1)
	writer.uplink.observe(now.Add(time.Second), 1_000_000)
	if writer.uplink.rateBitsPerSecond() != 8_000_000 {
		t.Fatal("estimated throughput")
	}
	if _, err := writer.Write(make([]byte, 1400)); err != nil || p.credit != 14984 {
		t.Error("observed rate ignored")
	}
	if _, err := writer.Write(make([]byte, 256)); err != nil || p.consecutiveInteractive != 1 {
		t.Fatal("interactive write lost priority")
	}
	if _, err := writer.Write(make([]byte, 2800)); err != nil || recorder.largest != 1420 || p.consecutiveInteractive != 0 {
		t.Fatal("bulk chunk violation")
	}
	// Model a bulk grant already waiting at the front of its FIFO.
	p.queue[0].PushBack(1400)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := p.grant(ctx, 256, 8_000_000); err != nil {
		t.Fatal("interactive write blocked by pending bulk")
	}

}

func TestFix07_ManagedBridgeSupportsPoolSize4PlusShadowAndDoH(t *testing.T) {
	for _, size := range []int{3, 4} {
		cfg := DefaultConfig()
		cfg.PoolSize = size
		cfg.ManagedTransport = true
		cfg.FlowAdapt = true
		r := fixResolver(0)
		s := NewSupervisor(cfg, nil, SupervisorDeps{resolver: r})
		g := s.deps.flowGovernor
		t.Cleanup(g.Close)
		b := fixBridge(t, r, fixEcho, g)
		now := time.Now()
		g.observe(flowWindow{at: now, active: 4, rate: 100, p95: time.Millisecond})
		for i := 1; i <= 2; i++ {
			g.observe(flowWindow{at: now.Add(time.Duration(i) * time.Second), active: 4, rate: 30, p95: 3 * time.Millisecond})
		}
		for i := 0; i < size; i++ {
			fixConnect(t, b, fmt.Sprintf("worker%d.devtunnels.ms", i))
		}
		for range size + 1 {
			fixConnect(t, b, "api.github.com")
		}
		fixConnect(t, b, "shadow.devtunnels.ms")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		doh, err := g.dialer(flowControl, fixEcho)(ctx, "tcp", "offline")
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if active, _, _ := g.stats(); active != 2*(size+1)+1 {
			t.Error("lease count mismatch")
		}
		doh.Close()
	}
}

func TestFix08_BridgeLateHello(t *testing.T) {
	b := fixBridge(t, fixResolver(0), fixEcho, nil)
	c, r := fixConnect(t, b, "late.example")
	hello := m6Hello(1501)
	c.Write(hello[:4])
	time.Sleep(2700 * time.Millisecond)
	if _, err := c.Write(hello[4:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(hello))
	if _, err := io.ReadFull(r, reply); err != nil || !bytes.Equal(hello, reply) {
		t.Fatalf("late TLS response %v", err)
	}
}
func TestFix08_BridgeStalledWrite(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) { return a, nil }, nil)
	c, _ := fixConnect(t, b, "silent.example")
	c.Write(m6Hello(1501))
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	a.SetReadDeadline(time.Now().Add(-time.Second))
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatal("no timeout closure")
	}
	waitUntil(t, time.Second, "untrack blocked upstream writer", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.active) == 0
	})
}

func TestFix09_ParserStderrPrivacy(t *testing.T) {
	if os.Getenv("NS_TEST_FLAG_DIAGNOSTIC") == "1" {
		ParseConfig([]string{"--pool-size=canary-invalid"})
		ParseConfig([]string{"--help"})
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFix09_ParserStderrPrivacy$")
	cmd.Env = append(os.Environ(), "NS_TEST_FLAG_DIAGNOSTIC=1", "NETSHAPER_CODESPACE=canary-environment", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	if err != nil || bytes.Contains(out, []byte("canary-")) {
		t.Fatalf("sensitive flag diagnostics err=%v", err)
	}
}

func TestFix10_EpochRejectsLateLookup(t *testing.T) {
	ready := make(chan struct{})
	r := newHardenedResolver([]dohProvider{{exchange: func(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
		close(ready)
		<-ctx.Done()
		return m5DNSReply(q, [4]byte{93, 184, 216, 34}), 0, nil
	}}}, time.Now)
	defer r.Close()
	go func() { <-ready; r.FlushOnNetworkChange(2) }()
	if result, err := r.Resolve(t.Context(), "moving.example"); err == nil || len(result.Addrs) != 0 {
		t.Error("late address crossed epoch")
	}
}
func TestFix10_EpochRejectsLateDial(t *testing.T) {
	ready := make(chan *LocalTransportBridge, 1)
	consumed := make(chan struct{})
	b := fixBridge(t, fixResolver(0), func(ctx context.Context, n, a string) (net.Conn, error) {
		(&bridgeChildBackend{bridge: <-ready}).NetworkChanged()
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			// Wait for a second write so the first record is fully accepted.
			buf := make([]byte, 280)
			if _, err := io.ReadFull(server, buf[:279]); err != nil {
				return
			}
			close(consumed)
			if _, err := io.ReadFull(server, buf[279:]); err == nil {
				server.Write(buf[:279])
			}
		}()
		return client, nil
	}, nil)
	ready <- b
	c, reader := fixConnect(t, b, "moving.example")
	c.Write(m6Hello(279))
	// Wait for the bridge to consume the first record before the next write.
	select {
	case <-consumed:
	case <-time.After(time.Second):
		t.Fatal("first write stalled")
	}
	c.Write([]byte{0})
	if _, err := io.ReadFull(reader, make([]byte, 279)); err != nil {
		t.Fatal(err)
	}
	b.tls.mu.Lock()
	defer b.tls.mu.Unlock()
	if len(b.tls.strategies) != 0 {
		t.Error("pre-handover connection populated new strategy")
	}
}

func TestFix10_ResetReleasesDoHDial(t *testing.T) {
	for _, closing := range []bool{false, true} {
		started := make(chan struct{}, 1)
		finished := make(chan struct{}, 1)
		unblock := make(chan struct{})
		r, err := newConfiguredResolver("1.1.1.1=example.com", func(ctx context.Context, _, _ string) (net.Conn, error) {
			started <- struct{}{}
			select {
			case <-ctx.Done():
			case <-unblock:
			}
			finished <- struct{}{}
			return nil, context.Canceled
		}, false, true)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); r.Resolve(t.Context(), "inflight.example") }()
		select {
		case <-started:
		case <-time.After(time.Second):
			close(unblock)
			r.Close()
			t.Fatal("no DoH dial")
		}
		if closing {
			r.Close()
		} else {
			r.FlushOnNetworkChange(2)
		}
		select {
		case <-finished:
		case <-time.After(500 * time.Millisecond):
			t.Errorf("detached DoH dial remained active, closing=%v", closing)
		}
		close(unblock)
		r.Close()
		<-done
	}
}

func TestFix11_ShadowPreservesLiveIncumbent(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.GitHubMinCallSpacing = 0
	cfg.BootQualitySamples = 3
	cfg.BootQualityMaxRetries = 0
	cfg.SlowLaneDrainGrace = 5 * time.Millisecond
	probe := func(context.Context, string, string, time.Duration) (time.Duration, error) {
		return 180 * time.Millisecond, nil
	}
	var launches atomic.Int32
	deps := SupervisorDeps{
		PortInspector: &mockPortInspector{},
		NewJob:        func() (ProcessJob, error) { return failingJob{}, nil },
		BootPollDelay: 10 * time.Millisecond, BootQualitySampleDelay: 5 * time.Millisecond,
		StartChild: func(_ context.Context, _ Config, stderr io.Writer) (*exec.Cmd, error) {
			launches.Add(1)
			cmd := newHelperCmd("sleep_alive")
			cmd.Stderr = stderr
			return cmd, cmd.Start()
		},
		ProbeFunc: probe, MicroPayloadProbeFunc: probe,
	}
	p := NewTunnelPool(cfg, deps, nil, nil, NewGitHubGuard(cfg, nil, nil))
	defer p.Close()
	p.shadowPortAllocFn = func() (uint16, error) { return 62401, nil }
	p.SetUnderlayBaselineMS(120)
	old := p.workers[1]
	now := time.Now()
	for i, w := range p.workers {
		w.setState(TunnelHealthy)
		w.SetEWMARTT(time.Duration(850+i*100) * time.Millisecond)
		if !w.TryAcquireSlot() {
			t.Fatal("initial lease")
		}
		defer w.ReleaseSlotForGen(w.Generation())
		w.RecordWANForGen(w.Generation(), 1501, now)
	}
	p.CheckSlowLaneEviction(now)
	now = now.Add(31 * time.Second)
	for _, w := range p.snapshotWorkers() {
		w.RecordWANForGen(w.Generation(), 1501, now)
	}
	p.CheckSlowLaneEviction(now)
	waitUntil(t, 3*time.Second, "qualified shadow with all incumbents live", func() bool {
		return p.SlowLaneEvictions() == 1 && old.State() == TunnelDraining
	})
	// Retain the lease past the former forced-drain deadline.
	time.Sleep(80 * time.Millisecond)
	next := p.snapshotWorkers()[1]
	if next == old || next.Port() != 62401 || next.State() != TunnelHealthy || old.State() != TunnelDraining || old.ActiveConns() != 1 {
		t.Fatal("shadow did not isolate the retired generation")
	}
	if p.NotifyWANBytesForGen(old.ID(), old.Generation(), 1024) {
		t.Fatal("retired callback credited to new worker")
	}
	old.ReleaseSlotForGen(old.Generation())
	waitUntil(t, time.Second, "retired child released", func() bool { return old.State() == TunnelDead })
	if launches.Load() != 1 {
		t.Fatal("duplicate shadow")
	}
}

func TestFix12_StalledPressureDrainsToLowWater(t *testing.T) {
	for _, batch := range []int{3, 4} {
		t.Run(fmt.Sprintf("first-%d", batch), func(t *testing.T) { checkStaggeredReaping(t, batch) })
	}
}

func checkStaggeredReaping(t *testing.T, batch int) {
	cfg := DefaultConfig()
	cfg.MaxActiveConns = 12
	cfg.PressureThresholdPct = 75
	cfg.PressureIdleTimeout = 250 * time.Millisecond
	cfg.StreamingPressureIdleTimeout = 2 * time.Second
	p := NewProxyServer(cfg, "", nil, nil, nil)
	now := time.Now()
	var relays []*activeRelay
	for i := range 11 {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		r := &activeRelay{localDC: &deadlineConn{Conn: a}, remoteDC: &deadlineConn{Conn: b}}
		r.touchAt(now)
		if i < batch {
			r.touchAt(now.Add(-time.Second))
		}
		if i == 10 {
			r.downBytes.Store(512)
		}
		p.relays[r] = struct{}{}
		relays = append(relays, r)
		p.recordActiveDelta(1)
	}
	p.sweepPressureIdleRelays()
	for _, r := range relays[:batch] {
		if !r.pressureReaped.Load() {
			t.Fatal("initial stalled relay survived")
		}
		delete(p.relays, r)
		p.recordActiveDelta(-1)
	}
	// Seven or eight remain active, below the trigger but still at or above low water.
	for _, r := range relays[batch:] {
		r.touchAt(now.Add(-time.Second))
	}
	p.sweepPressureIdleRelays()
	for _, r := range relays[batch:10] {
		if !r.pressureReaped.Load() {
			t.Fatal("staggered stalled cohort stranded at or above low water")
		}
		delete(p.relays, r)
		p.recordActiveDelta(-1)
	}
	if relays[10].pressureReaped.Load() {
		t.Fatal("established stream reaped early")
	}
	p.sweepPressureIdleRelays()
	relays[10].downBytes.Store(0)
	p.sweepPressureIdleRelays()
	if relays[10].pressureReaped.Load() {
		t.Fatal("pressure persisted below low water")
	}
}

func TestFix13_SummaryPreservesSessionPeak(t *testing.T) {
	p := NewProxyServer(DefaultConfig(), "", nil, nil, nil)
	for range 50 {
		p.recordActiveDelta(1)
	}
	for range 32 {
		p.recordActiveDelta(-1)
	}
	if p.SnapshotWindow(true).PeakConns != 50 {
		t.Fatal("window missed burst")
	}
	if p.Metrics(false).PeakConns != 50 || p.AtomicTelemetry().PeakConns != 50 {
		t.Error("summary erased independently observed peak")
	}
	if p.SnapshotWindow(false).PeakConns != 18 {
		t.Error("old peak leaked into next window")
	}
	if p.Metrics(true).PeakConns != 50 || p.Metrics(false).PeakConns != 18 {
		t.Error("explicit peak reset did not isolate callers")
	}
}

func TestFix14_BridgeParentCancellation(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	r := newHardenedResolver([]dohProvider{{exchange: func(ctx context.Context, _ []byte) ([]byte, time.Duration, error) {
		// The AAAA fallback can enter with an already canceled context.
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, 0, ctx.Err()
	}}}, time.Now)
	b := fixBridge(t, r, fixEcho, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodConnect, "cold.example:443", nil)
	req.Header.Set("Proxy-Authorization", b.auth)
	done := make(chan struct{})
	go func() { defer close(done); b.ServeHTTP(httptest.NewRecorder(), req) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("lookup missing")
	}
	cancel()
	deadline := time.After(time.Second)
	for _, ch := range []chan struct{}{done, stopped} {
		select {
		case <-ch:
		case <-deadline:
			t.Fatal("lookup outlived parent")
		}
	}
}

func TestFix14_BridgeColdFailoverCompatTLSBudget(t *testing.T) {
	if bridgeResolveTimeout != 15500*time.Millisecond || bridgeResolveTimeout < compatDoHAttemptBudget+normalDoHAttemptBudget {
		t.Fatal("insufficient cold failover budget")
	}
	base := runtime.NumGoroutine()
	t.Cleanup(func() { assertNoGoroutineLeak(t, base, 0) })
	var calls [2]atomic.Int32
	var servers [2]*httptest.Server
	for i := range servers {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			calls[i].Add(1)
			q, err := io.ReadAll(req.Body)
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			if i == 0 {
				// Stall the body so the attempt deadline, not the header timer, fires.
				w.(http.Flusher).Flush()
				select {
				case <-req.Context().Done():
				case <-time.After(7 * time.Second):
					t.Error("primary was not canceled")
				}
				return
			}
			time.Sleep(900 * time.Millisecond)
			w.Write(m5DNSReply(q, [4]byte{93, 184, 216, 34}))
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		servers[i] = server
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		i := 0
		if address == "9.9.9.9:443" {
			i = 1
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", servers[i].Listener.Addr().String())
	}
	r, err := newConfiguredResolver("1.1.1.1=example.com,9.9.9.9=example.com", dial, true, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range servers {
		r.providers[i].transport.TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	}
	b := fixBridge(t, r, fixEcho, nil)
	start := time.Now()
	fixConnect(t, b, "cold.example")
	if time.Since(start) < 6400*time.Millisecond || calls[0].Load() != 1 || calls[1].Load() != 1 {
		t.Fatal("expected one cold failover after full compat timeout")
	}
}

func TestFix06_DisabledPacingAvoidsLeaseCallback(t *testing.T) {
	var lease UpstreamLease
	for _, enabled := range []bool{false, true} {
		w := &TunnelInstance{cfg: Config{PaceUpload: enabled}}
		allocs := testing.AllocsPerRun(100, func() { lease = makeLease(w, 0, "test") })
		t.Logf("pace=%t allocations=%g", enabled, allocs)
		if (lease.uploadPressure != nil) != enabled {
			t.Errorf("unexpected upload callback for pacing=%t", enabled)
		}
		if enabled && lease.uploadPressure != nil {
			w.uplinkSaturated.Store(true)
			if !lease.uploadPressure() || makeLease(w, 1, "test").uploadPressure() {
				t.Fatal("invalid generation pressure")
			}
		}
	}
}
