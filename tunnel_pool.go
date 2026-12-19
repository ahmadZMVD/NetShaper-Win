package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// StreamErrorClass classifies verified E2E stream completion outcomes for worker attribution.
type StreamErrorClass string

const (
	StreamErrNone           StreamErrorClass = "none"
	StreamErrClientCancel   StreamErrorClass = "client_cancel"
	StreamErrLoopbackRefuse StreamErrorClass = "loopback_refused"
	StreamErrSOCKSConnect   StreamErrorClass = "socks_connect_fail"
	StreamErrUpstreamReset  StreamErrorClass = "upstream_reset"
	StreamErrPayloadTimeout StreamErrorClass = "payload_timeout"
)

// UpstreamLease represents a single routed stream slot leased from the TunnelPool (or single endpoint).
type UpstreamLease struct {
	TunnelID        string
	Addr            string
	PMTU576Safe     bool
	Generation      uint64
	DecisionReason  string
	RoutingProfile  string
	RoutingMode     string
	SelectedPolicy  string
	PMTU576ActiveFn func() bool
	uploadPressure  func() bool
	release         func()
}

// IsPMTU576Active reports the live PMTU=576 state of the leased worker (falling back to PMTU576Safe).
func (l UpstreamLease) IsPMTU576Active() bool {
	if l.PMTU576ActiveFn != nil {
		return l.PMTU576ActiveFn()
	}
	return l.PMTU576Safe
}

// Release frees the per-tunnel slot when the relayed client connection closes.
func (l UpstreamLease) Release() {
	if l.release != nil {
		l.release()
	}
}

// UpstreamSelector decouples ProxyServer from single-tunnel vs multi-tunnel pool routing.
type UpstreamSelector interface {
	AcquireEndpoint(ctx context.Context) (UpstreamLease, error)
	NotifyDialFailure(tunnelID string, err error)
	NotifyDialSuccess(tunnelID string, rtt time.Duration)
	NotifyWANBytes(tunnelID string, n uint64)
}

type generationProgressNotifier interface {
	NotifyWANBytesForGen(string, uint64, uint64) bool
	NotifyDialFailureForGen(string, uint64, error) bool
}

type dialFailureNotice struct {
	generation uint64
	err        error
}

// StreamOutcomeNotifier is an optional sub-interface implemented by *TunnelPool and type-asserted
// by ProxyServer to attribute verified end-to-end stream outcomes to the exact lease generation.
type StreamOutcomeNotifier interface {
	NotifyStreamOutcome(tunnelID string, gen uint64, success bool, errClass StreamErrorClass)
}

var (
	_ UpstreamSelector      = (*TunnelPool)(nil)
	_ StreamOutcomeNotifier = (*TunnelPool)(nil)
)

type stickyAnchorState struct {
	ID     string
	Gen    uint64
	Reason string
}

// PoolSnapshot summarizes aggregate TunnelPool health, dynamic underlay baseline, hysteresis routing mode,
// chronic slow-lane evictions, and per-worker telemetry.
type PoolSnapshot struct {
	PoolSize            int              `json:"pool_size"`
	HealthyWorkers      int              `json:"healthy_workers"`
	DegradedWorkers     int              `json:"degraded_workers"`
	SlowLaneWorkers     int              `json:"slow_lane_workers"`
	TotalActive         int64            `json:"total_active"`
	TotalFailovers      int64            `json:"total_failovers"`
	SlowLaneEvictions   int64            `json:"slow_lane_evictions"`
	EvictDeferredCount  int64            `json:"evict_deferred_count"`
	ShadowOverlapActive bool             `json:"shadow_overlap_active"`
	DualSlowDwellSec    float64          `json:"dual_slow_dwell_s"`
	PrimarySwitches     int64            `json:"primary_switches"`
	WakeEvents          uint64           `json:"wake_events"`
	HandoverEvents      uint64           `json:"handover_events"`
	ZombieWakeTrips     uint64           `json:"zombie_wake_trips"`
	RoutingMode         string           `json:"routing_mode"`
	RoutingProfile      string           `json:"routing_profile"`
	PrimaryTunnelID     string           `json:"primary_tunnel_id"`
	StickyAnchorID      string           `json:"sticky_anchor_id,omitempty"`
	UnderlayBaselineMS  float64          `json:"underlay_baseline_ms"`
	UnderlayTarget      string           `json:"underlay_target"`
	Workers             []TunnelSnapshot `json:"workers"`
	AggregateP50MS      float64          `json:"aggregate_p50_ms"`
}

// TunnelPool orchestrates 1..4 (recommended 2..3) parallel TunnelInstance workers with:
//   - Always-serialized tunnel-1 -> TunnelHealthy -> tunnel-2..N cold-start (zero 'gh codespace start' calls).
//   - Dynamic direct underlay baseline B_raw(t) measurement (never touching GitHub API).
//   - 3-layer Schmitt-trigger hysteresis & continuous dwell window (25s default) for anti-flapping routing.
//   - Chronic slow-lane diversion & single-worker eviction strictly gated by GitHubGuard.
type TunnelPool struct {
	cfg     Config
	deps    SupervisorDeps
	logger  *EventLogger
	metrics *MetricsEmitter
	guard   *GitHubGuard

	mu                 sync.RWMutex
	workers            []*TunnelInstance
	workerByID         map[string]*TunnelInstance
	pendingShadow      []*TunnelInstance
	retiring           *TunnelInstance // previous shadow incumbent, kept until its leases finish
	trackedShadowPorts map[uint16]struct{}
	dialFailChs        map[string]chan dialFailureNotice
	fastProbeChs       map[string]chan struct{}
	totalFailovers     atomic.Int64
	slowLaneEvictions  atomic.Int64
	primarySwitches    atomic.Int64

	wakeMu             sync.Mutex
	wakeCh             chan struct{}
	wakeGen            atomic.Uint64
	suspended          atomic.Bool
	lastWakeNano       atomic.Int64
	lastWakeNotifyNano atomic.Int64
	lastWakeReason     atomic.Pointer[string]
	networkOffline     atomic.Bool
	handoverPollNowCh  chan struct{}
	wakeEvents         atomic.Uint64
	handoverEvents     atomic.Uint64
	zombieWakeTrips    atomic.Uint64
	nowFn              func() time.Time

	underlayMu          sync.RWMutex
	underlayRawMS       float64
	underlayTarget      string
	underlaySampled     bool
	underlayProbeRun    atomic.Uint64
	underlayLastOK      monotonicStamp
	underlayConsecFails atomic.Int32

	hystMu              sync.RWMutex
	routingMode         string // "balanced", "primary_preferred", "single_primary", "degraded"
	primaryTunnelID     string
	challengerID        string
	challengerSince     time.Time
	lossyPrimarySince   time.Time
	rebalanceSince      time.Time
	dualSlowSince       time.Time
	lastShadowFailedAt  time.Time
	routingProfile      atomic.Pointer[string]
	stickyAnchor        atomic.Pointer[stickyAnchorState]
	activeProbeSkips    atomic.Uint64
	idleProbeRelaxed    atomic.Uint64
	shadowOverlapActive atomic.Bool
	evictDeferredCount  atomic.Int64

	shadowPortAllocFn func() (uint16, error)
	shadowCancelMu    sync.Mutex
	shadowCancel      context.CancelFunc
	shadowWG          sync.WaitGroup
	poolCtx           context.Context
	baseCancel        context.CancelFunc

	fatalErrCh chan error
	vmWoken    atomic.Bool
	onVMWoken  atomic.Pointer[func()]

	cancel        context.CancelFunc
	launcherWG    sync.WaitGroup
	wg            sync.WaitGroup
	started       atomic.Bool
	closed        atomic.Bool
	publishedSnap atomic.Pointer[PoolSnapshot]
}

// NewTunnelPool allocates PoolSize independent TunnelInstance workers on GHPort..GHPort+PoolSize-1.
func NewTunnelPool(
	cfg Config,
	deps SupervisorDeps,
	logger *EventLogger,
	metrics *MetricsEmitter,
	guard *GitHubGuard,
) *TunnelPool {
	ports := cfg.PoolPorts()
	workers := make([]*TunnelInstance, 0, len(ports))
	byID := make(map[string]*TunnelInstance, len(ports))
	failChs := make(map[string]chan dialFailureNotice, len(ports))
	fastChs := make(map[string]chan struct{}, len(ports))
	for i, port := range ports {
		id := fmt.Sprintf("tunnel-%d", i+1)
		w := NewTunnelInstance(id, port, cfg, deps, logger, metrics, guard)
		workers = append(workers, w)
		byID[id] = w
		failChs[id] = make(chan dialFailureNotice, 16)
		fastChs[id] = make(chan struct{}, 1)
	}
	initBase := cfg.UnderlayBaselineMS
	if initBase <= 0 {
		initBase = DefaultUnderlayBaselineMS
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	pool := &TunnelPool{
		cfg:                cfg,
		deps:               deps,
		logger:             logger,
		metrics:            metrics,
		guard:              guard,
		workers:            workers,
		workerByID:         byID,
		pendingShadow:      make([]*TunnelInstance, len(ports)),
		trackedShadowPorts: make(map[uint16]struct{}),
		dialFailChs:        failChs,
		fastProbeChs:       fastChs,
		wakeCh:             make(chan struct{}),
		handoverPollNowCh:  make(chan struct{}, 1),
		nowFn:              time.Now,
		underlayRawMS:      initBase,
		routingMode:        "balanced",
		fatalErrCh:         make(chan error, 1),
		poolCtx:            baseCtx,
		baseCancel:         baseCancel,
	}
	pool.SetRoutingProfile(cfg.RoutingProfile)
	for _, w := range workers {
		w.SetOnVMReached(pool.markVMWoken)
		w.SetWakeSignalFn(pool.wakeSignal)
	}
	pool.publishSnapshot()
	return pool
}

func (p *TunnelPool) now() time.Time {
	if p != nil && p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *TunnelPool) wakeSignal() <-chan struct{} {
	p.wakeMu.Lock()
	ch := p.wakeCh
	p.wakeMu.Unlock()
	return ch
}

func (p *TunnelPool) broadcastWake() uint64 {
	gen := p.wakeGen.Add(1)
	p.wakeMu.Lock()
	old := p.wakeCh
	p.wakeCh = make(chan struct{})
	close(old)
	p.wakeMu.Unlock()
	return gen
}

func (p *TunnelPool) snapshotWorkers() []*TunnelInstance {
	p.mu.RLock()
	workers := append([]*TunnelInstance(nil), p.workers...)
	p.mu.RUnlock()
	return workers
}

func (p *TunnelPool) workerForID(tunnelID string) *TunnelInstance {
	p.mu.RLock()
	w := p.workerByID[tunnelID]
	p.mu.RUnlock()
	return w
}

func (p *TunnelPool) loadStickyAnchor() stickyAnchorState {
	if ptr := p.stickyAnchor.Load(); ptr != nil {
		return *ptr
	}
	return stickyAnchorState{}
}

func (p *TunnelPool) storeStickyAnchor(id string, gen uint64, reason string) {
	st := stickyAnchorState{ID: id, Gen: gen, Reason: reason}
	p.stickyAnchor.Store(&st)
}

func (p *TunnelPool) takePendingShadow(workerIdx int) *TunnelInstance {
	p.mu.Lock()
	defer p.mu.Unlock()
	if workerIdx < 0 || workerIdx >= len(p.pendingShadow) {
		return nil
	}
	promoted := p.pendingShadow[workerIdx]
	p.pendingShadow[workerIdx] = nil
	return promoted
}

// ActivePorts returns the sorted unique union of configured PoolPorts, active worker ports,
// unconsumed pendingShadow ports, and tracked shadow ports allocated by this pool.
func (p *TunnelPool) ActivePorts() []uint16 {
	if p == nil {
		return nil
	}
	portSet := make(map[uint16]struct{})
	add := func(port uint16) {
		if port > 0 {
			portSet[port] = struct{}{}
		}
	}
	for _, port := range p.cfg.PoolPorts() {
		add(port)
	}
	p.mu.RLock()
	for _, w := range p.workers {
		if w != nil {
			add(w.Port())
		}
	}
	for _, ps := range p.pendingShadow {
		if ps != nil {
			add(ps.Port())
		}
	}
	if p.retiring != nil {
		add(p.retiring.Port())
	}
	for port := range p.trackedShadowPorts {
		add(port)
	}
	p.mu.RUnlock()

	out := make([]uint16, 0, len(portSet))
	for port := range portSet {
		out = append(out, port)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (p *TunnelPool) signalAllFastProbes() {
	workers := p.snapshotWorkers()
	for _, w := range workers {
		if ch, ok := p.fastProbeChs[w.ID()]; ok {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

func (p *TunnelPool) lastWakeTriggerReason() string {
	if ptr := p.lastWakeReason.Load(); ptr != nil && *ptr != "" {
		return *ptr
	}
	return "system_wake"
}

// WakeEvents returns the number of deduplicated system-wake broadcasts handled by this pool.
func (p *TunnelPool) WakeEvents() uint64 {
	if p == nil {
		return 0
	}
	return p.wakeEvents.Load()
}

// HandoverEvents returns the number of debounced network interface handover events observed.
func (p *TunnelPool) HandoverEvents() uint64 {
	if p == nil {
		return 0
	}
	return p.handoverEvents.Load()
}

// ZombieWakeTrips returns the number of zombie SSH workers tripped by fast post-wake/handover probes.
func (p *TunnelPool) ZombieWakeTrips() uint64 {
	if p == nil {
		return 0
	}
	return p.zombieWakeTrips.Load()
}

// NotifySystemSuspend pauses slow-lane clock-jump eviction while Windows is suspended or in Modern Standby.
func (p *TunnelPool) NotifySystemSuspend() {
	if p == nil || p.closed.Load() {
		return
	}
	p.lastWakeNotifyNano.Store(0)
	was := p.suspended.Swap(true)
	if !was && p.logger != nil {
		p.logger.Log("SYSTEM_SUSPEND_DETECTED", map[string]any{"mode": "multi_tunnel_pool"})
	}
}

// NotifySystemWake debounces duplicate OS resume events, broadcasts an instant wakeup to all sleeping
// workers (preserving GitHubGuard budgets), arms PostWakeGraceWindow, and triggers fast probe checks.
func (p *TunnelPool) NotifySystemWake(reason string) bool {
	return p.NotifySystemWakeAt(reason, p.now())
}

// NotifySystemWakeAt is the clock-injectable core of NotifySystemWake.
func (p *TunnelPool) NotifySystemWakeAt(reason string, now time.Time) bool {
	if p == nil || p.closed.Load() {
		return false
	}
	debounce := p.cfg.WakeDebounceWindow
	if debounce < 0 {
		debounce = DefaultWakeDebounceWindow
	}
	nowNS := now.UnixNano()
	for {
		prevNS := p.lastWakeNotifyNano.Load()
		if prevNS > 0 && debounce > 0 {
			diff := time.Duration(nowNS - prevNS)
			if diff >= 0 && diff < debounce {
				p.suspended.Store(false)
				return false
			}
		}
		if p.lastWakeNotifyNano.CompareAndSwap(prevNS, nowNS) {
			break
		}
	}

	p.suspended.Store(false)
	p.lastWakeNano.Store(nowNS)
	if reason == "" {
		reason = "system_wake"
	}
	rCopy := reason
	p.lastWakeReason.Store(&rCopy)
	evNum := p.wakeEvents.Add(1)
	p.deps.resetNetworkTransport()
	if p.logger != nil {
		p.logger.Log("SYSTEM_WAKE_DETECTED", map[string]any{
			"reason":      reason,
			"wake_events": evNum,
		})
	}
	for _, w := range p.snapshotWorkers() {
		w.ResetAttributableOutcomes()
	}
	p.broadcastWake()
	p.signalAllFastProbes()
	select {
	case p.handoverPollNowCh <- struct{}{}:
	default:
	}
	return true
}

// NotifyNetworkHandover logs a verified interface/IP transition, grants PostWakeGraceWindow,
// broadcasts wakeup to sleeping workers, and triggers fast verification probes across all workers.
func (p *TunnelPool) NotifyNetworkHandover(oldFP, newFP string) {
	p.NotifyNetworkHandoverAt(oldFP, newFP, p.now())
}

// NotifyNetworkHandoverAt is the clock-injectable core of NotifyNetworkHandover.
func (p *TunnelPool) NotifyNetworkHandoverAt(oldFP, newFP string, now time.Time) {
	if p == nil || p.closed.Load() {
		return
	}
	p.suspended.Store(false)
	p.lastWakeNano.Store(now.UnixNano())
	rCopy := "handover_network_change"
	p.lastWakeReason.Store(&rCopy)
	evNum := p.handoverEvents.Add(1)
	p.deps.resetNetworkTransport()
	if p.logger != nil {
		p.logger.Log("NETWORK_HANDOVER_DETECTED", map[string]any{
			"prev_fp":         telemetryEpoch(oldFP),
			"new_fp":          telemetryEpoch(newFP),
			"epoch_id":        telemetryEpoch(newFP),
			"handover_events": evNum,
		})
	}
	for _, w := range p.snapshotWorkers() {
		w.ResetAttributableOutcomes()
	}
	p.broadcastWake()
	p.signalAllFastProbes()
}

// SetOnVMWoken registers an optional callback fired once any worker proves the Codespace VM reachable.
func (p *TunnelPool) SetOnVMWoken(fn func()) {
	if p == nil {
		return
	}
	if fn == nil {
		p.onVMWoken.Store(nil)
		return
	}
	p.onVMWoken.Store(&fn)
}

// HasWokenVM reports whether any pool worker has completed an E2E SOCKS5 handshake with the VM.
func (p *TunnelPool) HasWokenVM() bool {
	if p == nil {
		return false
	}
	return p.vmWoken.Load()
}

func (p *TunnelPool) markVMWoken() {
	if p == nil {
		return
	}
	p.vmWoken.Store(true)
	if cb := p.onVMWoken.Load(); cb != nil && *cb != nil {
		(*cb)()
	}
}

func (p *TunnelPool) reportFatalError(err error) {
	if p == nil || err == nil {
		return
	}
	select {
	case p.fatalErrCh <- err:
	default:
	}
}

// FatalErrCh returns a channel signaled when any worker encounters a permanent, non-retriable
// boot or runtime failure (e.g. HTTP 404 deleted codespace or HTTP 401 revoked token).
func (p *TunnelPool) FatalErrCh() <-chan error {
	if p == nil {
		return nil
	}
	return p.fatalErrCh
}

// UnderlayBaselineMS returns the current EWMA-smoothed direct underlay baseline B_raw(t) in milliseconds.
func (p *TunnelPool) UnderlayBaselineMS() float64 {
	p.underlayMu.RLock()
	v := p.underlayRawMS
	p.underlayMu.RUnlock()
	if v < 50.0 {
		return 50.0
	}
	return v
}

// SetUnderlayBaselineMS explicitly sets B_raw(t) (used by underlayBaselineLoop and deterministic unit tests).
func (p *TunnelPool) SetUnderlayBaselineMS(ms float64) {
	if ms < 50.0 {
		ms = 50.0
	}
	p.underlayMu.Lock()
	p.underlayRawMS = ms
	p.underlaySampled = true
	p.underlayMu.Unlock()
}

func (p *TunnelPool) recordUnderlaySample(d time.Duration, target string) {
	const (
		maxInitialUnderlayMS  = 1200.0
		maxUnderlaySpikeRatio = 2.0
	)
	ms := float64(d.Microseconds()) / 1000.0
	if ms < 10.0 {
		ms = 10.0
	}
	p.underlayMu.Lock()
	clampedMS := ms
	if !p.underlaySampled {
		if clampedMS > maxInitialUnderlayMS {
			clampedMS = maxInitialUnderlayMS
		}
		p.underlayRawMS = clampedMS
		p.underlaySampled = true
	} else {
		maxStep := math.Max(p.underlayRawMS, 50.0) * maxUnderlaySpikeRatio
		if clampedMS > maxStep {
			clampedMS = maxStep
		}
		p.underlayRawMS = 0.70*p.underlayRawMS + 0.30*clampedMS
	}
	p.underlayTarget = target
	cur := p.underlayRawMS
	p.underlayMu.Unlock()
	p.underlayProbeRun.Add(1)
	p.underlayLastOK.Set(p.now())
	p.underlayConsecFails.Store(0)

	if p.metrics != nil {
		p.metrics.Emit("pool", map[string]any{
			"event":                "underlay_baseline",
			"sample_ms":            round2(ms),
			"clamped_sample_ms":    round2(clampedMS),
			"underlay_baseline_ms": round2(cur),
			"target":               target,
		})
	}
}

func (p *TunnelPool) recordUnderlayFailure() {
	p.underlayConsecFails.Add(1)
}

func (p *TunnelPool) hasUnderlaySample() bool {
	p.underlayMu.RLock()
	ok := p.underlaySampled
	p.underlayMu.RUnlock()
	return ok
}

// IsUnderlayBlocked reports true when >= 3 consecutive direct underlay probes failed
// (e.g., ISP filtering blocks direct 1.1.1.1:443 / 20.120.56.11:443 while DevTunnels still works).
func (p *TunnelPool) IsUnderlayBlocked() bool {
	return p.underlayConsecFails.Load() >= 3
}

func (p *TunnelPool) totalActiveStreams() int64 {
	workers := p.snapshotWorkers()
	var total int64
	for _, w := range workers {
		total += w.ActiveConns()
	}
	return total
}

// ActiveProbeSkips returns the total number of E2E probes skipped due to fresh active WAN traffic.
func (p *TunnelPool) ActiveProbeSkips() uint64 {
	if p == nil {
		return 0
	}
	return p.activeProbeSkips.Load()
}

// IdleProbeRelaxations returns the total number of E2E probe intervals relaxed 2x during idle standby.
func (p *TunnelPool) IdleProbeRelaxations() uint64 {
	if p == nil {
		return 0
	}
	return p.idleProbeRelaxed.Load()
}

// RoutingMode returns the current Schmitt-trigger routing mode and primary tunnel ID.
func (p *TunnelPool) RoutingMode() (mode string, primaryID string) {
	p.hystMu.RLock()
	defer p.hystMu.RUnlock()
	return p.routingMode, p.primaryTunnelID
}

func normalizeRoutingProfile(profile string) string {
	if strings.ToLower(strings.TrimSpace(profile)) == "sticky" {
		return "sticky"
	}
	return DefaultRoutingProfile
}

// SetRoutingProfile atomically updates the live routing profile ("balanced" | "sticky", defaulting "balanced").
func (p *TunnelPool) SetRoutingProfile(profile string) {
	if p == nil {
		return
	}
	norm := normalizeRoutingProfile(profile)
	p.routingProfile.Store(&norm)
}

// RoutingProfile returns the active normalized routing profile ("balanced" or "sticky").
func (p *TunnelPool) RoutingProfile() string {
	if p == nil {
		return DefaultRoutingProfile
	}
	if ptr := p.routingProfile.Load(); ptr != nil && *ptr != "" {
		return *ptr
	}
	return normalizeRoutingProfile(p.cfg.RoutingProfile)
}

// PrimarySwitches returns the total number of sustained Schmitt-trigger primary promotions/switches.
func (p *TunnelPool) PrimarySwitches() int64 {
	return p.primarySwitches.Load()
}

// SlowLaneEvictions returns the total number of chronic slow-lane worker evictions triggered.
func (p *TunnelPool) SlowLaneEvictions() int64 {
	return p.slowLaneEvictions.Load()
}

// Start launches the direct underlay baseline probe loop, routing/eviction watchdog, and pool worker
// supervision loops, waiting until at least one worker is TunnelHealthy (or ctx cancels).
//
// v6.3 GitHub WAF & Cold-Start Safety:
//   - NEVER invokes nonexistent `gh codespace start`.
//   - When PoolSize > 1, ALWAYS boots tunnel-1 to TunnelHealthy BEFORE spawning tunnel-2..N so concurrent
//     `gh codespace ssh` invocations never collide on GitHub's `/start` VM lock (0 HTTP 400 races) and
//     peer workers inherit live tunnel-1 median RTT for fast-lane qualification.
func (p *TunnelPool) Start(ctx context.Context) error {
	if !p.started.CompareAndSwap(false, true) {
		return errors.New("tunnel pool already started")
	}
	if p.baseCancel != nil {
		p.baseCancel()
	}
	poolCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.shadowCancelMu.Lock()
	p.poolCtx = poolCtx
	p.shadowCancelMu.Unlock()

	// Start direct underlay baseline loop + hysteresis/eviction evaluator (never touches GitHub API).
	p.wg.Add(1)
	go p.underlayAndHysteresisLoop(poolCtx)
	if p.cfg.HandoverMonitorEnabled {
		p.wg.Add(1)
		go p.runNetworkHandoverMonitor(poolCtx)
	}

	firstReady := make(chan struct{}, len(p.workers))
	needSerializedBoot := len(p.workers) > 1

	if needSerializedBoot {
		p.wg.Add(1)
		go p.superviseWorker(poolCtx, 0, p.workers[0], firstReady)

		select {
		case <-firstReady:
		case fatalErr := <-p.fatalErrCh:
			p.Close()
			return fatalErr
		case <-ctx.Done():
			p.Close()
			return ctx.Err()
		}

		// tunnel-1 is now TunnelHealthy and has marked the Codespace VM "Available";
		// spawn secondary workers sequentially with WorkerBootStagger spacing so
		// consecutive `gh codespace ssh` calls never trip GitHubGuard min_call_spacing
		// or race GitHub's single-start VM lock.
		stagger := p.cfg.WorkerBootStagger
		if stagger <= 0 {
			stagger = DefaultWorkerBootStagger
		}
		if stagger == DefaultWorkerBootStagger && p.cfg.GitHubMinCallSpacing == 0 && p.cfg.BackoffMin > 0 && p.cfg.BackoffMin < 100*time.Millisecond {
			stagger = 15 * time.Millisecond
		}
		p.launcherWG.Add(1)
		go func() {
			defer p.launcherWG.Done()
			for idx := 1; idx < len(p.workers); idx++ {
				tm := time.NewTimer(stagger)
				select {
				case <-poolCtx.Done():
					tm.Stop()
					return
				case <-tm.C:
				}
				if poolCtx.Err() != nil {
					return
				}
				p.mu.RLock()
				w := p.workers[idx]
				p.mu.RUnlock()
				p.wg.Add(1)
				go p.superviseWorker(poolCtx, idx, w, firstReady)
			}
		}()
		p.publishSnapshot()
		return nil
	}

	for idx, w := range p.workers {
		p.wg.Add(1)
		go p.superviseWorker(poolCtx, idx, w, firstReady)
	}

	select {
	case <-firstReady:
		p.publishSnapshot()
		return nil
	case fatalErr := <-p.fatalErrCh:
		p.Close()
		return fatalErr
	case <-ctx.Done():
		p.Close()
		return ctx.Err()
	}
}

func (p *TunnelPool) underlayAndHysteresisLoop(ctx context.Context) {
	defer p.wg.Done()

	underlayInterval := p.cfg.UnderlayProbeInterval
	if underlayInterval <= 0 {
		underlayInterval = DefaultUnderlayProbeInterval
	}
	underlayTimeout := p.cfg.UnderlayProbeTimeout
	if underlayTimeout <= 0 {
		underlayTimeout = DefaultUnderlayProbeTimeout
	}
	targets := p.cfg.ParsedUnderlayTargets()

	runUnderlay := func() {
		if p.deps.UnderlayProbeFunc == nil || p.suspended.Load() || p.networkOffline.Load() {
			return
		}
		pctx, pcancel := context.WithTimeout(ctx, underlayTimeout)
		rtt, usedTarget, err := p.deps.UnderlayProbeFunc(pctx, targets, underlayTimeout)
		pcancel()
		if err == nil && rtt > 0 {
			p.recordUnderlaySample(rtt, usedTarget)
		} else if ctx.Err() == nil && !p.suspended.Load() && !p.networkOffline.Load() {
			p.recordUnderlayFailure()
		}
	}

	// Run one initial non-blocking baseline check if UnderlayProbeFunc is provided.
	if p.deps.UnderlayProbeFunc != nil {
		runUnderlay()
	}

	underlayTicker := time.NewTicker(underlayInterval)
	defer underlayTicker.Stop()

	evalInterval := 1 * time.Second
	if p.cfg.HysteresisDwellWindow > 0 && p.cfg.HysteresisDwellWindow/4 < evalInterval {
		evalInterval = p.cfg.HysteresisDwellWindow / 4
		if evalInterval < 25*time.Millisecond {
			evalInterval = 25 * time.Millisecond
		}
	}
	if p.cfg.SlowLaneEvictWindow > 0 && p.cfg.SlowLaneEvictWindow/4 < evalInterval {
		evalInterval = p.cfg.SlowLaneEvictWindow / 4
		if evalInterval < 25*time.Millisecond {
			evalInterval = 25 * time.Millisecond
		}
	}
	evalTicker := time.NewTicker(evalInterval)
	defer evalTicker.Stop()

	idleUnderlaySkips := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-underlayTicker.C:
			if underlayInterval >= 5*time.Second && p.totalActiveStreams() == 0 && p.hasUnderlaySample() && !p.IsUnderlayBlocked() {
				if idleUnderlaySkips < 3 {
					idleUnderlaySkips++
					continue
				}
			}
			idleUnderlaySkips = 0
			runUnderlay()
			p.publishSnapshot()
		case <-evalTicker.C:
			now := time.Now()
			p.CheckSlowLaneEviction(now)
			p.EvaluateRoutingMode(now)
			p.publishSnapshot()
		}
	}
}

// EvaluateRoutingMode executes Layer 1 (Fast Multi-Active TCP HoL Balance) and Layer 2
// (Schmitt-Trigger Hysteresis + Continuous Dwell Primary Promotion + Lossy-Peer Yield).
// Safe to invoke directly with simulated timestamps in deterministic unit tests.
func (p *TunnelPool) EvaluateRoutingMode(now time.Time) {
	workers := p.snapshotWorkers()

	baselineMS := p.UnderlayBaselineMS()
	relMargin := p.cfg.HysteresisRelMargin
	if relMargin <= 0 {
		relMargin = DefaultHysteresisRelMargin
	}
	absMarginMS := float64(p.cfg.HysteresisAbsMargin.Milliseconds())
	if absMarginMS <= 0 {
		absMarginMS = float64(DefaultHysteresisAbsMargin.Milliseconds())
	}
	dwell := p.cfg.HysteresisDwellWindow
	if dwell <= 0 {
		dwell = DefaultHysteresisDwellWindow
	}
	fastRatio := p.cfg.FastLaneMaxRatio
	if fastRatio < 1.0 {
		fastRatio = DefaultFastLaneMaxRatio
	}
	maxErrRate := p.cfg.ActiveStreamMaxErrRate
	if maxErrRate <= 0 {
		maxErrRate = DefaultActiveStreamMaxErrRate
	}
	profile := p.RoutingProfile()

	stickyDwell := p.cfg.StickyHysteresisDwell
	if stickyDwell <= 0 {
		stickyDwell = DefaultStickyHysteresisDwell
	}
	stickyRelMargin := p.cfg.StickyHysteresisRelMargin
	if stickyRelMargin <= 0 {
		stickyRelMargin = DefaultStickyHysteresisRelMargin
	}
	stickyAbsMarginMS := float64(p.cfg.StickyHysteresisAbsMargin.Milliseconds())
	if stickyAbsMarginMS <= 0 {
		stickyAbsMarginMS = float64(DefaultStickyHysteresisAbsMargin.Milliseconds())
	}
	stickyLossMinSamples := p.cfg.StickyLossMinSamples
	if stickyLossMinSamples <= 0 {
		stickyLossMinSamples = DefaultStickyLossMinSamples
	}
	stickyLossDwell := p.cfg.StickyLossDwell
	if stickyLossDwell <= 0 {
		stickyLossDwell = DefaultStickyLossDwell
	}
	stickyUsabilityFloorMS := float64(DefaultStickyUsabilityFloor.Milliseconds())

	var healthyFast []*TunnelInstance
	for _, w := range workers {
		if w.State() == TunnelHealthy && !w.IsSlowLaneDegraded() && !w.draining.Load() {
			healthyFast = append(healthyFast, w)
		}
	}

	p.hystMu.Lock()
	defer p.hystMu.Unlock()

	if len(healthyFast) == 0 {
		p.routingMode = "degraded"
		p.primaryTunnelID = ""
		p.challengerID = ""
		p.challengerSince = time.Time{}
		p.rebalanceSince = time.Time{}
		p.lossyPrimarySince = time.Time{}
		return
	}
	if len(healthyFast) == 1 {
		sole := healthyFast[0]
		p.routingMode = "single_primary"
		p.primaryTunnelID = sole.ID()
		p.challengerID = ""
		p.challengerSince = time.Time{}
		p.rebalanceSince = time.Time{}
		p.lossyPrimarySince = time.Time{}
		if profile == "sticky" {
			cur := p.loadStickyAnchor()
			if cur.ID == "" {
				p.storeStickyAnchor(sole.ID(), sole.Generation(), "initial_anchor")
			} else if cur.ID != sole.ID() {
				switchReason := classifyStickyAnchorDeparture(workers, cur.ID)
				p.storeStickyAnchor(sole.ID(), sole.Generation(), switchReason)
				p.primarySwitches.Add(1)
				p.logPrimarySwitchLocked(cur.ID, sole.ID(), switchReason, baselineMS, 0, 0)
			} else if cur.Gen != sole.Generation() {
				p.storeStickyAnchor(sole.ID(), sole.Generation(), cur.Reason)
			}
		}
		return
	}

	// Sort healthy non-slow-lane workers by multi-metric QualityScore (lowest = best).
	sort.SliceStable(healthyFast, func(i, j int) bool {
		return healthyFast[i].QualityScore(baselineMS) < healthyFast[j].QualityScore(baselineMS)
	})
	best := healthyFast[0]
	worst := healthyFast[len(healthyFast)-1]

	// Sticky profile: atomic stickyAnchor is the single source of truth. Never overwrite stickyAnchor
	// on routine peer jitter; only move on anchor departure, slow_lane_soft_divert, verified_sustained_loss,
	// or sustained_sticky_challenger (incumbent >= 700ms usability floor + 50% rel + 250ms abs for 120s).
	if profile == "sticky" {
		cur := p.loadStickyAnchor()
		var anchorW *TunnelInstance
		if cur.ID != "" {
			for _, w := range healthyFast {
				if w.ID() == cur.ID {
					anchorW = w
					break
				}
			}
		}
		if anchorW == nil {
			if cur.ID == "" {
				initW := best
				if p.primaryTunnelID != "" {
					for _, w := range healthyFast {
						if w.ID() == p.primaryTunnelID {
							initW = w
							break
						}
					}
				}
				p.storeStickyAnchor(initW.ID(), initW.Generation(), "initial_anchor")
				if p.routingMode == "single_primary" || p.routingMode == "degraded" || p.routingMode == "" {
					p.routingMode = "balanced"
					p.primaryTunnelID = ""
				}
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.rebalanceSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				return
			}
			switchReason := classifyStickyAnchorDeparture(workers, cur.ID)
			p.storeStickyAnchor(best.ID(), best.Generation(), switchReason)
			p.routingMode = "primary_preferred"
			p.primaryTunnelID = best.ID()
			p.challengerID = ""
			p.challengerSince = time.Time{}
			p.rebalanceSince = time.Time{}
			p.lossyPrimarySince = time.Time{}
			p.primarySwitches.Add(1)
			p.logPrimarySwitchLocked(cur.ID, best.ID(), switchReason, baselineMS, 0, 0)
			return
		}
		if anchorW.Generation() != cur.Gen {
			p.storeStickyAnchor(anchorW.ID(), anchorW.Generation(), cur.Reason)
		}

		compareAgainst := anchorW
		if p.routingMode == "single_primary" || p.routingMode == "degraded" || p.routingMode == "" {
			p.routingMode = "balanced"
			p.primaryTunnelID = ""
		}
		p.rebalanceSince = time.Time{}

		// Verified sustained attributable loss: evaluate against best clean peer (< 0.10 errRate,
		// ID != compareAgainst.ID()) BEFORE the best.ID() == compareAgainst.ID() early return so a
		// lossy incumbent that still outranks a slower clean peer by QualityScore cannot mask loss.
		var bestCleanPeer *TunnelInstance
		for _, w := range healthyFast {
			if w.ID() != compareAgainst.ID() && w.StreamErrorRate() < 0.10 {
				bestCleanPeer = w
				break
			}
		}
		incLossy := bestCleanPeer != nil &&
			compareAgainst.AttributableOutcomeCount(now) >= stickyLossMinSamples &&
			compareAgainst.StreamErrorRate() >= maxErrRate
		if incLossy {
			if p.lossyPrimarySince.IsZero() {
				p.lossyPrimarySince = now
			} else if now.Sub(p.lossyPrimarySince) >= stickyLossDwell {
				prevAnchor := compareAgainst.ID()
				p.storeStickyAnchor(bestCleanPeer.ID(), bestCleanPeer.Generation(), "verified_sustained_loss")
				p.routingMode = "primary_preferred"
				p.primaryTunnelID = bestCleanPeer.ID()
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.rebalanceSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				p.primarySwitches.Add(1)
				p.logPrimarySwitchLocked(prevAnchor, bestCleanPeer.ID(), "verified_sustained_loss", baselineMS, 1.0, compareAgainst.EWMARTTMS()-bestCleanPeer.EWMARTTMS())
				return
			}
		} else {
			p.lossyPrimarySince = time.Time{}
		}

		if best.ID() == compareAgainst.ID() {
			p.challengerID = ""
			p.challengerSince = time.Time{}
			return
		}

		// Sustained sticky challenger: incumbent >= 700ms usability floor AND relGain >= 0.50 AND absGain >= 250ms for 120s.
		incScore := compareAgainst.QualityScore(baselineMS)
		bestScore := best.QualityScore(baselineMS)
		relGain := 0.0
		if incScore > 0 {
			relGain = (incScore - bestScore) / incScore
		}
		absGainMS := compareAgainst.EWMARTTMS() - best.EWMARTTMS()
		if compareAgainst.EWMARTTMS() >= stickyUsabilityFloorMS && relGain >= stickyRelMargin && absGainMS >= stickyAbsMarginMS {
			if p.challengerID != best.ID() {
				p.challengerID = best.ID()
				p.challengerSince = now
			} else if now.Sub(p.challengerSince) >= stickyDwell {
				prevAnchor := compareAgainst.ID()
				p.storeStickyAnchor(best.ID(), best.Generation(), "sustained_sticky_challenger")
				p.routingMode = "primary_preferred"
				p.primaryTunnelID = best.ID()
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				p.primarySwitches.Add(1)
				p.logPrimarySwitchLocked(prevAnchor, best.ID(), "sustained_sticky_challenger", baselineMS, relGain, absGainMS)
			}
			return
		}
		p.challengerID = ""
		p.challengerSince = time.Time{}
		return
	}

	// Determine the reference incumbent/peer for balanced Schmitt-trigger comparison.
	var compareAgainst *TunnelInstance
	if p.routingMode == "primary_preferred" && p.primaryTunnelID != "" {
		for _, w := range healthyFast {
			if w.ID() == p.primaryTunnelID {
				compareAgainst = w
				break
			}
		}
	}

	// Case A: Already in primary_preferred and current primary is still healthy.
	if compareAgainst != nil {
		if best.ID() == compareAgainst.ID() {
			p.challengerID = ""
			p.challengerSince = time.Time{}
			p.lossyPrimarySince = time.Time{}
		} else {
			// Immediate anti-drop demotion if incumbent primary suffers high stream error rate while peer is clean.
			if compareAgainst.StreamErrorRate() >= maxErrRate && best.StreamErrorRate() < maxErrRate {
				prevPrimary := p.primaryTunnelID
				p.primaryTunnelID = best.ID()
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				p.rebalanceSince = time.Time{}
				p.primarySwitches.Add(1)
				p.logPrimarySwitchLocked(prevPrimary, best.ID(), "lossy_primary_demoted", baselineMS, 1.0, compareAgainst.EWMARTTMS()-best.EWMARTTMS())
				return
			}

			// Check if challenger beats current primary by BOTH >= relMargin AND >= absMarginMS.
			incScore := compareAgainst.QualityScore(baselineMS)
			bestScore := best.QualityScore(baselineMS)
			relGain := 0.0
			if incScore > 0 {
				relGain = (incScore - bestScore) / incScore
			}
			absGainMS := compareAgainst.EWMARTTMS() - best.EWMARTTMS()

			if relGain >= relMargin && absGainMS >= absMarginMS {
				p.rebalanceSince = time.Time{}
				if p.challengerID != best.ID() {
					p.challengerID = best.ID()
					p.challengerSince = now
				} else if now.Sub(p.challengerSince) >= dwell {
					prevPrimary := p.primaryTunnelID
					p.primaryTunnelID = best.ID()
					p.challengerID = ""
					p.challengerSince = time.Time{}
					p.lossyPrimarySince = time.Time{}
					p.primarySwitches.Add(1)
					p.logPrimarySwitchLocked(prevPrimary, best.ID(), "schmitt_challenger_dwell_met", baselineMS, relGain, absGainMS)
				}
				return
			}
			p.challengerID = ""
			p.challengerSince = time.Time{}
		}

		// Check Schmitt exit condition: all healthy workers must be fast (rho <= FastLaneMaxRatio) AND
		// clean (StreamErrorRate < maxErrRate) with gap below half the entry margin for >= dwell.
		allFast := true
		allClean := true
		for _, w := range healthyFast {
			if w.Rho(baselineMS) > fastRatio {
				allFast = false
			}
			if w.StreamErrorRate() >= maxErrRate {
				allClean = false
			}
		}
		worstScore := worst.QualityScore(baselineMS)
		bestScore := best.QualityScore(baselineMS)
		relGap := 0.0
		if worstScore > 0 {
			relGap = (worstScore - bestScore) / worstScore
		}
		absGapMS := math.Abs(worst.EWMARTTMS() - best.EWMARTTMS())

		if allFast && allClean && (relGap < relMargin*0.5 || absGapMS < absMarginMS*0.5) {
			if p.rebalanceSince.IsZero() {
				p.rebalanceSince = now
			} else if now.Sub(p.rebalanceSince) >= dwell {
				prevPrimary := p.primaryTunnelID
				p.routingMode = "balanced"
				p.primaryTunnelID = ""
				p.rebalanceSince = time.Time{}
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				p.logPrimarySwitchLocked(prevPrimary, "balanced", "fast_peers_converged", baselineMS, relGap, absGapMS)
			}
		} else {
			p.rebalanceSince = time.Time{}
		}
		return
	}

	// Case B: Currently balanced (or former primary left healthyFast).
	worstScore := worst.QualityScore(baselineMS)
	bestScore := best.QualityScore(baselineMS)
	relGain := 0.0
	if worstScore > 0 {
		relGain = (worstScore - bestScore) / worstScore
	}
	absGainMS := worst.EWMARTTMS() - best.EWMARTTMS()

	// Immediate lossy-peer avoidance: if worst worker has >= maxErrRate while best is clean,
	// promote best immediately to shield new connections even when RTTs are close.
	if worst.StreamErrorRate() >= maxErrRate && best.StreamErrorRate() < maxErrRate {
		prevPrimary := p.primaryTunnelID
		p.routingMode = "primary_preferred"
		p.primaryTunnelID = best.ID()
		p.challengerID = ""
		p.challengerSince = time.Time{}
		p.lossyPrimarySince = time.Time{}
		p.rebalanceSince = time.Time{}
		if prevPrimary != best.ID() {
			p.primarySwitches.Add(1)
			p.logPrimarySwitchLocked(prevPrimary, best.ID(), "lossy_peer_avoided", baselineMS, relGain, absGainMS)
		}
		return
	}

	// Check whether `best` clearly dominates `worst` by BOTH >= relMargin AND >= absMarginMS for dwell.
	if relGain >= relMargin && absGainMS >= absMarginMS {
		if p.challengerID != best.ID() {
			p.challengerID = best.ID()
			p.challengerSince = now
		} else if now.Sub(p.challengerSince) >= dwell {
			prevPrimary := p.primaryTunnelID
			p.routingMode = "primary_preferred"
			p.primaryTunnelID = best.ID()
			p.challengerID = ""
			p.challengerSince = time.Time{}
			p.lossyPrimarySince = time.Time{}
			p.rebalanceSince = time.Time{}
			if prevPrimary != best.ID() {
				p.primarySwitches.Add(1)
				p.logPrimarySwitchLocked(prevPrimary, best.ID(), "schmitt_primary_promoted", baselineMS, relGain, absGainMS)
			}
		}
	} else {
		p.routingMode = "balanced"
		p.primaryTunnelID = ""
		p.challengerID = ""
		p.challengerSince = time.Time{}
		p.lossyPrimarySince = time.Time{}
		p.rebalanceSince = time.Time{}
	}
}

func classifyStickyAnchorDeparture(workers []*TunnelInstance, prevID string) string {
	for _, w := range workers {
		if w != nil && w.ID() == prevID {
			if w.State() == TunnelHealthy && w.IsSlowLaneDegraded() && !w.draining.Load() {
				return "slow_lane_soft_divert"
			}
			break
		}
	}
	return "anchor_dead_or_blackholed"
}

func (p *TunnelPool) logPrimarySwitchLocked(fromID, toID, reason string, baselineMS, relGain, absGainMS float64) {
	if p.logger != nil {
		p.logger.Log("POOL_PRIMARY_SWITCH", map[string]any{
			"from":                 fromID,
			"to":                   toID,
			"routing_mode":         p.routingMode,
			"reason":               reason,
			"underlay_baseline_ms": round2(baselineMS),
			"rel_gain":             round2(relGain),
			"abs_gain_ms":          round2(absGainMS),
			"primary_switches":     p.primarySwitches.Load(),
		})
	}
	if p.metrics != nil {
		p.metrics.Emit("pool", map[string]any{
			"event":                "primary_switch",
			"from":                 fromID,
			"to":                   toID,
			"routing_mode":         p.routingMode,
			"reason":               reason,
			"underlay_baseline_ms": round2(baselineMS),
			"rel_gain":             round2(relGain),
			"abs_gain_ms":          round2(absGainMS),
		})
	}
}

// CheckSlowLaneEviction executes Layer 3 (Anti-Drop Stage 1):
//   - Never blames workers when direct underlay B_raw > SlowLaneUnderlayCeiling (800ms) or when all peers are degraded.
//   - Requires sustained slowness above SlowLaneAbsoluteFloor (900ms) and clear peer advantage (>=250ms AND >=1.50x)
//     unless active streams are blackholed.
//   - Shields healthy workers with active/thinking-pause streams (ActiveStreamShield) via soft-demotion only
//     (WORKER_SLOW_LANE_SOFT_DRAIN), while allowing Blackhole Rescue Override (>=45s stall or >=35% errors).
func (p *TunnelPool) CheckSlowLaneEviction(now time.Time) int {
	workers := p.snapshotWorkers()

	if len(workers) < 2 {
		return 0
	}

	// Stage 2: Guard against OS sleep wall-clock jumps before post-wake fast probes finish.
	wakeGrace := p.cfg.PostWakeGraceWindow
	if wakeGrace < 0 {
		wakeGrace = DefaultPostWakeGraceWindow
	}
	inWakeGrace := p.suspended.Load()
	var lastWake time.Time
	if lastWakeNS := p.lastWakeNano.Load(); lastWakeNS > 0 {
		lastWake = time.Unix(0, lastWakeNS)
		if diff := now.Sub(lastWake); diff >= 0 && diff < wakeGrace {
			inWakeGrace = true
		}
	}
	if inWakeGrace {
		for _, w := range workers {
			w.stateMu.Lock()
			w.slowLaneSince = time.Time{}
			w.stateMu.Unlock()
		}
		return 0
	}

	baselineMS := p.UnderlayBaselineMS()
	underlayCeilingMS := float64(p.cfg.SlowLaneUnderlayCeiling.Milliseconds())
	if underlayCeilingMS <= 0 {
		underlayCeilingMS = float64(DefaultSlowLaneUnderlayCeiling.Milliseconds())
	}
	evictRatio := p.cfg.SlowLaneEvictRatio
	if evictRatio <= 1.0 {
		evictRatio = DefaultSlowLaneEvictRatio
	}
	evictWindow := p.cfg.SlowLaneEvictWindow
	if evictWindow <= 0 {
		evictWindow = DefaultSlowLaneEvictWindow
	}
	absFloorMS := float64(p.cfg.SlowLaneAbsoluteFloor.Milliseconds())
	if absFloorMS <= 0 {
		absFloorMS = float64(DefaultSlowLaneAbsoluteFloor.Milliseconds())
	}
	peerAdvMS := p.cfg.SlowLanePeerAdvantageMS
	if peerAdvMS <= 0 {
		peerAdvMS = DefaultSlowLanePeerAdvantageMS
	}
	peerAdvRatio := p.cfg.SlowLanePeerAdvantageRatio
	if peerAdvRatio < 1.0 {
		peerAdvRatio = DefaultSlowLanePeerAdvantageRatio
	}
	livenessWindow := p.cfg.ActiveStreamLivenessWindow
	if livenessWindow <= 0 {
		livenessWindow = DefaultActiveStreamLivenessWindow
	}
	stallWindow := p.cfg.ActiveStreamStallWindow
	if stallWindow <= 0 {
		stallWindow = DefaultActiveStreamStallWindow
	}
	maxErrRate := p.cfg.ActiveStreamMaxErrRate
	if maxErrRate <= 0 {
		maxErrRate = DefaultActiveStreamMaxErrRate
	}
	blackholeErrRate := p.cfg.BlackholeErrRate
	if blackholeErrRate <= 0 {
		blackholeErrRate = DefaultBlackholeErrRate
	}
	shieldEnabled := p.cfg.ActiveStreamShieldEnabled
	profile := p.RoutingProfile()
	probeInterval := p.cfg.ProbeInterval
	if probeInterval <= 0 {
		probeInterval = DefaultProbeInterval
	}

	// If the direct underlay itself is congested (>800ms) OR blocked/unreachable (>=3 consecutive fails),
	// NEVER blame or evict individual workers using a stale baseline!
	// Note: 1-2 transient probe errors (<3) do NOT satisfy IsUnderlayBlocked(), preserving flicker immunity.
	if baselineMS > underlayCeilingMS || p.IsUnderlayBlocked() {
		p.hystMu.Lock()
		p.dualSlowSince = time.Time{}
		p.hystMu.Unlock()
		for _, w := range workers {
			w.stateMu.Lock()
			w.slowLaneSince = time.Time{}
			w.stateMu.Unlock()
			if w.IsSlowLaneDegraded() {
				w.SetSlowLaneDegraded(false)
			}
			w.ResetEvictionState()
		}
		return 0
	}

	// Count healthy clean fast peers and find best fast peer RTT.
	healthyFastCount := 0
	bestFastPeerRTTMS := math.MaxFloat64
	for _, w := range workers {
		if w.State() == TunnelHealthy && !w.IsSlowLaneDegraded() && w.Rho(baselineMS) <= evictRatio && w.StreamErrorRate() < maxErrRate {
			healthyFastCount++
			rttMS := w.EWMARTTMS()
			if rttMS > 0 && rttMS < bestFastPeerRTTMS {
				bestFastPeerRTTMS = rttMS
			}
		}
	}

	// Dual-degraded escape via Probe-Before-Evict Shadow Overlap when healthyFastCount == 0.
	// Keeps both incumbents serving (clearing SlowLaneDegraded) while booting a shadow candidate on healthy underlay.
	if healthyFastCount == 0 {
		shadowUnderlayMax := p.cfg.ShadowUnderlayMaxMS
		if shadowUnderlayMax <= 0 {
			shadowUnderlayMax = DefaultShadowUnderlayMaxMS
		}
		dualSlowDwell := p.cfg.DualSlowOverlapDwell
		if dualSlowDwell <= 0 {
			dualSlowDwell = DefaultDualSlowOverlapDwell
		}
		shadowCooldown := p.cfg.ShadowOverlapCooldown
		if shadowCooldown <= 0 {
			shadowCooldown = DefaultShadowOverlapCooldown
		}

		allHealthySlow := false
		healthyWorkers := 0
		worstIdx := -1
		var worstW *TunnelInstance
		worstRTT := -1.0
		worstQuality := -1.0

		for idx, w := range workers {
			st := w.State()
			if st == TunnelHealthy || st == TunnelDegraded {
				w.stateMu.Lock()
				w.slowLaneSince = time.Time{}
				w.stateMu.Unlock()
				if w.IsSlowLaneDegraded() {
					w.SetSlowLaneDegraded(false)
				}
				w.ResetEvictionState()
				if st == TunnelHealthy {
					healthyWorkers++
					rttMS := w.EWMARTTMS()
					rho := w.Rho(baselineMS)
					// An overlap changes routing for new leases only. Existing
					// leases keep the incumbent until they finish.
					if rttMS >= absFloorMS && rho > evictRatio {
						q := w.QualityScore(baselineMS)
						if rttMS > worstRTT || (rttMS == worstRTT && q > worstQuality) {
							worstRTT = rttMS
							worstQuality = q
							worstIdx = idx
							worstW = w
						}
					}
				}
			}
		}
		if healthyWorkers >= 2 && worstW != nil {
			allHealthySlow = true
			for _, w := range workers {
				if w.State() == TunnelHealthy {
					if w.EWMARTTMS() < absFloorMS || w.Rho(baselineMS) <= evictRatio {
						allHealthySlow = false
						break
					}
				}
			}
		}

		underlayHealthyForShadow := baselineMS > 0 && baselineMS <= shadowUnderlayMax && !p.IsUnderlayBlocked()
		if !allHealthySlow || !underlayHealthyForShadow {
			p.hystMu.Lock()
			p.dualSlowSince = time.Time{}
			p.hystMu.Unlock()
			return 0
		}

		p.hystMu.Lock()
		if p.dualSlowSince.IsZero() {
			p.dualSlowSince = now
		}
		dualDwell := now.Sub(p.dualSlowSince)
		cooldownOK := p.lastShadowFailedAt.IsZero() || now.Sub(p.lastShadowFailedAt) >= shadowCooldown
		p.hystMu.Unlock()

		if dualDwell >= dualSlowDwell && cooldownOK && p.deps.StartChild != nil && !p.closed.Load() {
			if p.shadowOverlapActive.CompareAndSwap(false, true) {
				p.mu.RLock()
				draining := p.retiring != nil
				p.mu.RUnlock()
				if draining {
					p.shadowOverlapActive.Store(false)
					return 0
				}
				var res *GuardReservation
				var deferWhy string
				if p.guard != nil {
					res, _, deferWhy = p.guard.Reserve("shadow_overlap_replace:"+worstW.ID(), GuardClassRecovery)
				}
				if p.guard != nil && res == nil {
					p.shadowOverlapActive.Store(false)
					p.evictDeferredCount.Add(1)
					if worstW.MarkEvictDeferLogged() {
						if p.logger != nil {
							p.logger.Log("WORKER_SLOW_LANE_EVICT_DEFERRED", map[string]any{
								"tunnel_id":            worstW.ID(),
								"port":                 worstW.Port(),
								"defer_reason":         deferWhy,
								"ewma_rtt_ms":          round2(worstW.EWMARTTMS()),
								"underlay_baseline_ms": round2(baselineMS),
								"dual_slow_dwell_s":    round2(dualDwell.Seconds()),
							})
						}
						if p.metrics != nil {
							p.metrics.Emit("tunnel", map[string]any{
								"tunnel_id":    worstW.ID(),
								"event":        "slow_lane_evict_deferred",
								"defer_reason": deferWhy,
							})
						}
					}
					return 0
				}

				p.shadowCancelMu.Lock()
				parentCtx := p.poolCtx
				if parentCtx == nil {
					parentCtx = context.Background()
				}
				shadowCtx, shadowCancel := context.WithCancel(parentCtx)
				p.shadowCancel = shadowCancel
				p.shadowCancelMu.Unlock()

				p.shadowWG.Add(1)
				go p.runShadowOverlapReplacement(shadowCtx, shadowCancel, worstIdx, worstW, res, baselineMS, absFloorMS)
			}
		}
		return 0
	}

	p.hystMu.Lock()
	p.dualSlowSince = time.Time{}
	p.hystMu.Unlock()

	softDivertWindow := p.cfg.SoftDivertDwellWindow
	if softDivertWindow <= 0 {
		softDivertWindow = DefaultSoftDivertDwellWindow
	}
	if evictWindow < softDivertWindow {
		softDivertWindow = evictWindow
	}

	evicted := 0
	for _, w := range workers {
		st := w.State()
		if st != TunnelHealthy && st != TunnelDegraded {
			w.stateMu.Lock()
			w.slowLaneSince = time.Time{}
			w.stateMu.Unlock()
			continue
		}
		rho := w.Rho(baselineMS)
		lastWAN := w.LastWANBytesAt()
		liveWAN := w.ActiveConns() > 0 && freshSample(now, lastWAN, livenessWindow)
		if liveWAN && w.EWMARTTMS() > math.Max(700, 3.5*baselineMS) {
			w.uplinkSaturated.Store(true)
			if healthyFastCount >= 1 {
				w.SetSlowLaneDegraded(true)
			}
		} else if w.HasConsecutiveRecoveryProbes() || !freshSample(now, lastWAN, stallWindow) {
			w.uplinkSaturated.Store(false)
		}
		if rho > evictRatio {
			rttMS := w.EWMARTTMS()
			errRate := w.StreamErrorRate()
			blackholed := w.IsStreamBlackholedCorroborated(now, stallWindow, blackholeErrRate, probeInterval)
			lastProgress := w.LastWANBytesAt()
			if lastProgress.IsZero() {
				lastProgress = w.LastStreamOpenedAt()
			}
			// Exclude OS sleep duration from silent stall detection so surviving streams receive a full
			// post-wake ActiveStreamStallWindow before Blackhole Rescue triggers.
			sleepJumpProtected := !lastWake.IsZero() && !now.Before(lastWake) && !lastProgress.After(lastWake) && now.Sub(lastWake) < stallWindow
			if blackholed && sleepJumpProtected && errRate < blackholeErrRate {
				blackholed = false
			}
			peerAdvOK := true
			if bestFastPeerRTTMS < math.MaxFloat64 && bestFastPeerRTTMS > 0 {
				if (rttMS-bestFastPeerRTTMS) < peerAdvMS || (rttMS/bestFastPeerRTTMS) < peerAdvRatio {
					peerAdvOK = false
				}
			}

			// Do not blame a healthy worker below the absolute latency floor or without
			// clear peer advantage (>=200ms AND >=1.50x) unless its streams are blackholed.
			if !blackholed && st == TunnelHealthy && (rttMS < absFloorMS || !peerAdvOK) {
				w.stateMu.Lock()
				w.slowLaneSince = time.Time{}
				w.stateMu.Unlock()
				if w.IsSlowLaneDegraded() && w.HasConsecutiveRecoveryProbes() {
					w.SetSlowLaneDegraded(false)
					w.ResetEvictionState()
				} else if !w.IsSlowLaneDegraded() {
					w.ResetEvictionState()
				}
				continue
			}

			w.stateMu.Lock()
			if w.slowLaneSince.IsZero() {
				w.slowLaneSince = now
			}
			elapsed := now.Sub(w.slowLaneSince)
			w.stateMu.Unlock()

			// Decoupled Fast Soft-Diversion (<= 45s): route 100% of NEW flows to fast peer(s)
			// as soon as softDivertWindow (20s) elapses while keeping live streams uninterrupted.
			if elapsed >= softDivertWindow && healthyFastCount >= 1 {
				w.SetSlowLaneDegraded(true)

				flowing := w.IsActivelyFlowing(now, livenessWindow, maxErrRate)
				thinkingPause := false
				if w.ActiveConns() > 0 && errRate < maxErrRate && !blackholed {
					if !lastProgress.IsZero() && (now.Sub(lastProgress) < stallWindow || sleepJumpProtected) {
						thinkingPause = true
					}
				}
				probeCorroboratedAlive := w.HasFreshProbeOK(now, probeInterval)
				shieldActive := shieldEnabled && (flowing || thinkingPause || (w.ActiveConns() > 0 && !blackholed && probeCorroboratedAlive))
				stickyProtected := profile == "sticky" && (st == TunnelHealthy || p.loadStickyAnchor().ID == w.ID() || liveWAN)

				if liveWAN || !blackholed && (shieldActive || stickyProtected) {
					if w.MarkSoftDrainLogged() {
						if p.logger != nil {
							p.logger.Log("WORKER_SLOW_LANE_SOFT_DRAIN", map[string]any{
								"tunnel_id":            w.ID(),
								"port":                 w.Port(),
								"worker_state":         string(st),
								"active_conns":         w.ActiveConns(),
								"stream_error_rate":    round2(errRate),
								"thinking_pause":       thinkingPause,
								"sticky_protected":     stickyProtected,
								"ewma_rtt_ms":          round2(rttMS),
								"underlay_baseline_ms": round2(baselineMS),
								"relative_rho":         round2(rho),
								"healthy_fast_peers":   healthyFastCount,
							})
						}
						if p.metrics != nil {
							p.metrics.Emit("tunnel", map[string]any{
								"tunnel_id":    w.ID(),
								"port":         w.Port(),
								"event":        "slow_lane_soft_drain",
								"active_conns": w.ActiveConns(),
								"relative_rho": round2(rho),
							})
						}
					}
					continue
				}

				if p.cfg.HealthConfirm || elapsed < evictWindow && !blackholed {
					continue
				}

				if !blackholed && w.IsRecoveringFromSpike(absFloorMS) {
					// Pause destructive eviction while raw probes show clean recovery (< 2/3 absFloorMS),
					// WITHOUT resetting slowLaneSince so oscillating sawtooth latencies cannot mask forever.
					continue
				}

				// Stage 2 (Destructive Reroll): atomically reserve GitHubGuard recovery slot BEFORE
				// draining or tearing down w (zero TOCTOU 0-worker blackout).
				if evicted == 0 && !w.IsEvictionTriggered() {
					// Stage 3: Single-Concurrent-Eviction Cap at PoolSize >= 3 â€” keep >= 2 workers online
					// and serialize destructive replacements to at most 1 in-flight unless blackholed.
					if len(workers) >= 3 && !blackholed {
						inFlight := 0
						onlineCount := 0
						for _, peer := range workers {
							if peer == nil {
								continue
							}
							pst := peer.State()
							if pst == TunnelStarting || pst == TunnelDraining || peer.IsEvictionTriggered() {
								inFlight++
							}
							if (pst == TunnelHealthy || pst == TunnelDegraded) && !peer.IsEvictionTriggered() {
								onlineCount++
							}
						}
						if inFlight >= 1 || onlineCount <= 2 {
							w.SetSlowLaneDegraded(true)
							p.evictDeferredCount.Add(1)
							if w.MarkEvictDeferLogged() {
								if p.logger != nil {
									p.logger.Log("WORKER_SLOW_LANE_EVICT_DEFERRED", map[string]any{
										"tunnel_id":            w.ID(),
										"port":                 w.Port(),
										"worker_state":         string(st),
										"defer_reason":         "concurrent_replacement_in_flight",
										"in_flight":            inFlight,
										"online_count":         onlineCount,
										"ewma_rtt_ms":          round2(rttMS),
										"underlay_baseline_ms": round2(baselineMS),
										"relative_rho":         round2(rho),
										"healthy_fast_peers":   healthyFastCount,
									})
								}
								if p.metrics != nil {
									p.metrics.Emit("tunnel", map[string]any{
										"tunnel_id":    w.ID(),
										"port":         w.Port(),
										"event":        "slow_lane_evict_deferred",
										"defer_reason": "concurrent_replacement_in_flight",
										"relative_rho": round2(rho),
									})
								}
							}
							continue
						}
					}
					var evictRes *GuardReservation
					if p.guard != nil {
						var deferReason string
						evictRes, _, deferReason = p.guard.Reserve("slow_lane_evict:"+w.ID(), GuardClassRecovery)
						if evictRes == nil {
							p.evictDeferredCount.Add(1)
							if w.MarkEvictDeferLogged() {
								if p.logger != nil {
									p.logger.Log("WORKER_SLOW_LANE_EVICT_DEFERRED", map[string]any{
										"tunnel_id":            w.ID(),
										"port":                 w.Port(),
										"worker_state":         string(st),
										"defer_reason":         deferReason,
										"ewma_rtt_ms":          round2(rttMS),
										"underlay_baseline_ms": round2(baselineMS),
										"relative_rho":         round2(rho),
										"healthy_fast_peers":   healthyFastCount,
									})
								}
								if p.metrics != nil {
									p.metrics.Emit("tunnel", map[string]any{
										"tunnel_id":    w.ID(),
										"port":         w.Port(),
										"event":        "slow_lane_evict_deferred",
										"defer_reason": deferReason,
										"relative_rho": round2(rho),
									})
								}
							}
							continue
						}
					}

					if w.MarkEvictionTriggered() {
						opID := ""
						if evictRes != nil {
							opID = evictRes.OperationID
							w.SetPendingEvictReservation(evictRes)
						}
						p.slowLaneEvictions.Add(1)
						evicted++
						if p.logger != nil {
							p.logger.Log("WORKER_SLOW_LANE_EVICT", map[string]any{
								"tunnel_id":            w.ID(),
								"port":                 w.Port(),
								"operation_id":         opID,
								"worker_state":         string(st),
								"blackhole_override":   blackholed,
								"active_conns":         w.ActiveConns(),
								"ewma_rtt_ms":          round2(rttMS),
								"underlay_baseline_ms": round2(baselineMS),
								"relative_rho":         round2(rho),
								"evict_ratio":          evictRatio,
								"slow_duration_ms":     elapsed.Milliseconds(),
								"healthy_fast_peers":   healthyFastCount,
							})
						}
						if p.metrics != nil {
							p.metrics.Emit("tunnel", map[string]any{
								"tunnel_id":            w.ID(),
								"port":                 w.Port(),
								"operation_id":         opID,
								"event":                "slow_lane_evict",
								"ewma_rtt_ms":          round2(rttMS),
								"underlay_baseline_ms": round2(baselineMS),
								"relative_rho":         round2(rho),
							})
						}
						w.TriggerEviction("chronic_slow_lane")
					} else if evictRes != nil {
						evictRes.RefundPreNetwork("eviction_already_triggered")
					}
				}
			}
		} else {
			w.stateMu.Lock()
			w.slowLaneSince = time.Time{}
			w.stateMu.Unlock()
			if w.IsSlowLaneDegraded() && w.HasConsecutiveRecoveryProbes() {
				w.SetSlowLaneDegraded(false)
				w.ResetEvictionState()
			} else if !w.IsSlowLaneDegraded() {
				w.ResetEvictionState()
			}
		}
	}
	return evicted
}

func (p *TunnelPool) allocateShadowPort() (uint16, error) {
	if p.shadowPortAllocFn != nil {
		return p.shadowPortAllocFn()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		addr := ln.Addr().(*net.TCPAddr)
		port := uint16(addr.Port)
		_ = ln.Close()
		if port > 0 && port != p.cfg.LocalPort && port != 10808 {
			return port, nil
		}
	}
	cand := p.cfg.GHPort + uint16(len(p.workers)) + 10
	if cand == 0 || cand == p.cfg.LocalPort || cand == 10808 {
		cand += 11
	}
	return cand, nil
}

func (p *TunnelPool) runShadowOverlapReplacement(
	shadowCtx context.Context,
	shadowCancel context.CancelFunc,
	worstIdx int,
	worst *TunnelInstance,
	res *GuardReservation,
	baselineMS float64,
	absFloorMS float64,
) {
	defer p.shadowWG.Done()
	defer shadowCancel()
	defer p.shadowOverlapActive.Store(false)
	defer func() {
		if res != nil && !res.IsCommitted() {
			res.RefundPreNetwork("shadow_aborted_pre_spawn")
		}
	}()

	opID := ""
	if res != nil {
		opID = res.OperationID
	}
	if shadowCtx.Err() != nil || p.closed.Load() {
		return
	}

	shadowPort, portErr := p.allocateShadowPort()
	if portErr != nil {
		p.hystMu.Lock()
		p.lastShadowFailedAt = p.now()
		p.hystMu.Unlock()
		return
	}
	p.mu.Lock()
	p.trackedShadowPorts[shadowPort] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.trackedShadowPorts, shadowPort)
		p.mu.Unlock()
	}()

	shadow := NewTunnelInstance(worst.ID(), shadowPort, p.cfg, p.deps, p.logger, p.metrics, p.guard)
	shadow.generation.Store(worst.Generation())
	shadow.SetOnVMReached(p.markVMWoken)
	shadow.SetWakeSignalFn(p.wakeSignal)

	exitCh, qRep, _, bootErr := shadow.BootAndQualifyWithReservation(shadowCtx, res, p.PeerFastMedianMS, p.UnderlayBaselineMS)
	if bootErr != nil || shadowCtx.Err() != nil || p.closed.Load() {
		shadow.DrainAndClose(0)
		_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{shadowPort}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
		p.hystMu.Lock()
		p.lastShadowFailedAt = p.now()
		p.dualSlowSince = time.Time{}
		p.hystMu.Unlock()
		if p.logger != nil {
			p.logger.Log("SHADOW_REPLACEMENT_DISCARDED", map[string]any{
				"tunnel_id":            worst.ID(),
				"shadow_port":          shadowPort,
				"operation_id":         opID,
				"reason":               "boot_failed",
				"underlay_baseline_ms": round2(baselineMS),
			})
		}
		p.publishSnapshot()
		return
	}

	shadowMS := float64(qRep.P50MS)
	if shadowMS <= 0 {
		shadowMS = shadow.EWMARTTMS()
	}
	worstMS := worst.EWMARTTMS()
	gainAbs := worstMS - shadowMS
	gainRatio := 1.0
	if worstMS > 0 {
		gainRatio = shadowMS / worstMS
	}
	promote := shadowMS < absFloorMS || (gainRatio <= 0.75 && gainAbs >= 200.0)

	if !promote {
		shadow.DrainAndClose(0)
		_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{shadowPort}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
		p.hystMu.Lock()
		p.lastShadowFailedAt = p.now()
		p.dualSlowSince = time.Time{}
		p.hystMu.Unlock()
		if p.logger != nil {
			p.logger.Log("SHADOW_REPLACEMENT_DISCARDED", map[string]any{
				"tunnel_id":            worst.ID(),
				"shadow_port":          shadowPort,
				"operation_id":         opID,
				"reason":               "common_mode_not_faster",
				"shadow_ms":            round2(shadowMS),
				"worst_ms":             round2(worstMS),
				"underlay_baseline_ms": round2(baselineMS),
			})
		}
		if p.metrics != nil {
			p.metrics.Emit("tunnel", map[string]any{
				"tunnel_id":    worst.ID(),
				"operation_id": opID,
				"event":        "shadow_replacement_discarded",
				"shadow_ms":    round2(shadowMS),
				"worst_ms":     round2(worstMS),
			})
		}
		p.publishSnapshot()
		return
	}

	// Atomically promote W_shadow into worstIdx slot while preserving live streams on old worst via async drain.
	shadow.childMu.Lock()
	shadow.bootExitCh = exitCh
	shadow.childMu.Unlock()

	p.mu.Lock()
	if p.closed.Load() || shadowCtx.Err() != nil || worstIdx < 0 || worstIdx >= len(p.workers) || p.workers[worstIdx] != worst ||
		p.retiring != nil {
		p.mu.Unlock()
		shadow.DrainAndClose(0)
		_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{shadowPort}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
		return
	}
	worst.draining.Store(true)
	p.retiring = worst
	p.workers[worstIdx] = shadow
	p.workerByID[worst.ID()] = shadow
	started := p.started.Load()
	var prevPending *TunnelInstance
	if started {
		prevPending = p.pendingShadow[worstIdx]
		p.pendingShadow[worstIdx] = shadow
	}
	p.mu.Unlock()
	if prevPending != nil && prevPending != shadow {
		p.shadowWG.Add(1)
		go func(stale *TunnelInstance) {
			defer p.shadowWG.Done()
			stale.DrainAndClose(0)
			_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{stale.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
		}(prevPending)
	}

	p.hystMu.Lock()
	p.dualSlowSince = time.Time{}
	p.hystMu.Unlock()
	p.slowLaneEvictions.Add(1)

	if p.logger != nil {
		p.logger.Log("SHADOW_REPLACEMENT_PROMOTED", map[string]any{
			"old_id":               worst.ID(),
			"old_port":             worst.Port(),
			"shadow_port":          shadowPort,
			"shadow_ms":            round2(shadowMS),
			"worst_ms":             round2(worstMS),
			"underlay_baseline_ms": round2(baselineMS),
			"operation_id":         opID,
			"generation":           shadow.Generation(),
		})
	}
	if p.metrics != nil {
		p.metrics.Emit("tunnel", map[string]any{
			"tunnel_id":    worst.ID(),
			"port":         shadowPort,
			"operation_id": opID,
			"event":        "shadow_replacement_promoted",
			"shadow_ms":    round2(shadowMS),
			"worst_ms":     round2(worstMS),
		})
	}

	if started {
		worst.TriggerEviction("shadow_promoted")
	} else {
		p.drainReplacedWorker(worst)
	}
	p.publishSnapshot()
}

// A qualified overlap can make progress without interrupting a live upload.
// Keep at most one extra child. Pool cancellation always interrupts the wait.
func (p *TunnelPool) drainReplacedWorker(old *TunnelInstance) {
	p.shadowCancelMu.Lock()
	done := p.poolCtx.Done()
	p.shadowCancelMu.Unlock()
	p.shadowWG.Add(1)
	go func() {
		defer p.shadowWG.Done()
		old.setState(TunnelDraining)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
	drain:
		for old.ActiveConns() > 0 {
			select {
			case <-done:
				break drain
			case <-ticker.C:
			}
		}
		old.DrainAndClose(0)
		_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{old.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
		p.mu.Lock()
		if p.retiring == old {
			p.retiring = nil
		}
		p.mu.Unlock()
	}()
}

// PeerFastMedianMS returns the median EWMA RTT across healthy non-slow-lane peer workers excluding excludeID.
func (p *TunnelPool) PeerFastMedianMS(excludeID string) float64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var vals []float64
	for _, w := range p.workers {
		if w.ID() == excludeID {
			continue
		}
		if w.State() == TunnelHealthy && !w.IsSlowLaneDegraded() {
			if rtt := w.EWMARTTMS(); rtt > 0 {
				vals = append(vals, rtt)
			}
		}
	}
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	n := len(vals)
	if n%2 == 1 {
		return vals[n/2]
	}
	return (vals[n/2-1] + vals[n/2]) / 2.0
}

// HealthyCount returns the number of workers currently in TunnelHealthy state.
func (p *TunnelPool) HealthyCount() int {
	return p.healthyPeersExcluding("")
}

func (p *TunnelPool) healthyPeersExcluding(id string) int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	n := 0
	for _, w := range p.workers {
		if w != nil && w.ID() != id && w.State() == TunnelHealthy && (id == "" || !w.draining.Load()) {
			n++
		}
	}
	return n
}

// AcquireEndpoint implements v6.3/v6.4 hysteresis-aware, baseline-normalized weighted routing:
//   - Prefers TunnelHealthy workers that are NOT SlowLaneDegraded.
//   - In primary_preferred mode (promoted via 3-layer Schmitt-trigger dwell), prefers PrimaryTunnelID first.
//   - When >= 2 fast workers are balanced, distributes across <= PerTunnelMaxConns (default 32) to halve TCP HoL stall radius.
//   - When any peer is starting/draining/dead/degraded/SlowLaneDegraded, surviving healthy fast worker(s)
//     burst smoothly up to MaxActiveConns (default 64 SSH channels over 1 outer WAN TCP socket, zero no_healthy_tunnel cliff).
func (p *TunnelPool) AcquireEndpoint(ctx context.Context) (chosen UpstreamLease, resultErr error) {
	if err := ctx.Err(); err != nil {
		return UpstreamLease{}, err
	}
	workers := p.snapshotWorkers()

	var healthyFast []*TunnelInstance
	var healthySlow []*TunnelInstance
	var degraded []*TunnelInstance
	for _, w := range workers {
		if w == nil || w.draining.Load() {
			continue
		}
		switch w.State() {
		case TunnelHealthy:
			if w.IsSlowLaneDegraded() {
				healthySlow = append(healthySlow, w)
			} else {
				healthyFast = append(healthyFast, w)
			}
		case TunnelDegraded:
			degraded = append(degraded, w)
		}
	}

	candidates := healthyFast
	allowDegraded := false
	if len(candidates) == 0 {
		candidates = healthySlow
		allowDegraded = true
	}
	if len(candidates) == 0 {
		candidates = degraded
		allowDegraded = true
	}
	if len(candidates) == 0 {
		return UpstreamLease{}, errors.New("no healthy upstream tunnel workers available")
	}

	perTunnelCap := p.cfg.PerTunnelMaxConns
	if perTunnelCap < 1 {
		perTunnelCap = DefaultPerTunnelMaxConns
	}
	globalCap := p.cfg.MaxActiveConns
	if globalCap < perTunnelCap {
		globalCap = perTunnelCap
	}

	mode, primaryID := p.RoutingMode()
	profile := p.RoutingProfile()
	policy := "ordered"
	defer func() {
		if resultErr == nil {
			chosen.RoutingProfile = profile
			chosen.RoutingMode = mode
			chosen.SelectedPolicy = policy
			if chosen.DecisionReason == "capacity_spill" {
				chosen.SelectedPolicy = "spill"
			}
		}
	}()

	// Sticky profile: atomic stickyAnchor (ID, Gen, Reason) is the single source of truth.
	if profile == "sticky" && len(healthyFast) > 0 {
		policy = "anchor"
		cur := p.loadStickyAnchor()
		var anchorW *TunnelInstance
		if cur.ID != "" {
			for _, w := range healthyFast {
				if w.ID() == cur.ID && w.Generation() == cur.Gen {
					anchorW = w
					break
				}
			}
		}

		// Case 1: Current anchor is TunnelHealthy && !IsSlowLaneDegraded() && Generation() == cur.Gen.
		if anchorW != nil {
			if anchorW.TryAcquireSlotForGen(perTunnelCap, cur.Gen) {
				return makeLease(anchorW, cur.Gen, "same_anchor"), nil
			}
			// If anchor is still healthy/non-slow/same-gen, it hit perTunnelCap: spill ONLY this lease
			// to standby WITHOUT changing stickyAnchor.
			if anchorW.State() == TunnelHealthy && !anchorW.IsSlowLaneDegraded() && !anchorW.draining.Load() && anchorW.Generation() == cur.Gen {
				var standbys []*TunnelInstance
				for _, w := range healthyFast {
					if w.ID() != anchorW.ID() {
						standbys = append(standbys, w)
					}
				}
				if len(standbys) > 0 {
					sort.SliceStable(standbys, func(i, j int) bool {
						return standbys[i].RoutingScore() < standbys[j].RoutingScore()
					})
					if lease, ok := tryAcquireFromOrderForGen(standbys, perTunnelCap, false, "capacity_spill"); ok {
						return lease, nil
					}
				}
				// Pass 2 (Burst Cap when peer is absent/down): allow surviving fast workers to burst up to MaxActiveConns
				// WITHOUT altering stickyAnchor.
				if len(healthyFast) < len(workers) {
					burstCap := perTunnelCap
					if len(healthyFast) == 1 {
						burstCap = globalCap
					} else {
						burstCap = (globalCap + len(healthyFast) - 1) / len(healthyFast)
					}
					if burstCap > globalCap {
						burstCap = globalCap
					}
					if burstCap > perTunnelCap {
						if anchorW.TryAcquireSlotForGen(burstCap, cur.Gen) {
							return makeLease(anchorW, cur.Gen, "same_anchor"), nil
						}
						if len(standbys) > 0 {
							if lease, ok := tryAcquireFromOrderForGen(standbys, burstCap, false, "capacity_spill"); ok {
								return lease, nil
							}
						}
					}
				}
				// Pass 3 (Anti-Starvation Spillover onto healthySlow/degraded) WITHOUT altering stickyAnchor.
				if len(healthySlow) > 0 {
					spill := append([]*TunnelInstance(nil), healthySlow...)
					sort.SliceStable(spill, func(i, j int) bool {
						return spill[i].RoutingScore() < spill[j].RoutingScore()
					})
					if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
						return lease, nil
					}
				}
				if len(degraded) > 0 {
					spill := append([]*TunnelInstance(nil), degraded...)
					sort.SliceStable(spill, func(i, j int) bool {
						return spill[i].RoutingScore() < spill[j].RoutingScore()
					})
					if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
						return lease, nil
					}
				}
				return UpstreamLease{}, errors.New("all healthy upstream tunnel workers at per-tunnel capacity")
			}
		}

		// Case 2: Anchor is unset, unavailable, degraded, soft-diverted, or stale-gen.
		// Pick best healthy non-slow candidate, acquire, update stickyAnchor, increment primarySwitches
		// if changed from prior anchor, and log switch reason.
		baselineMS := p.UnderlayBaselineMS()
		sortedFast := append([]*TunnelInstance(nil), healthyFast...)
		sort.SliceStable(sortedFast, func(i, j int) bool {
			si := sortedFast[i].QualityScore(baselineMS)
			sj := sortedFast[j].QualityScore(baselineMS)
			if si != sj {
				return si < sj
			}
			return sortedFast[i].ID() < sortedFast[j].ID()
		})
		switchReason := "initial_anchor"
		if cur.ID != "" {
			switchReason = classifyStickyAnchorDeparture(workers, cur.ID)
		}

		commitStickyMove := func(chosenID string, chosenGen uint64) {
			p.hystMu.Lock()
			curNow := p.loadStickyAnchor()
			if curNow == cur {
				p.storeStickyAnchor(chosenID, chosenGen, switchReason)
				p.challengerID = ""
				p.challengerSince = time.Time{}
				p.rebalanceSince = time.Time{}
				p.lossyPrimarySince = time.Time{}
				if curNow.ID != "" && curNow.ID != chosenID {
					p.primaryTunnelID = chosenID
					if len(healthyFast) == 1 {
						p.routingMode = "single_primary"
					} else {
						p.routingMode = "primary_preferred"
					}
					p.primarySwitches.Add(1)
					p.logPrimarySwitchLocked(curNow.ID, chosenID, switchReason, baselineMS, 0, 0)
				} else if len(healthyFast) == 1 {
					p.routingMode = "single_primary"
					p.primaryTunnelID = chosenID
				}
			}
			p.hystMu.Unlock()
		}

		if lease, ok := tryAcquireFromOrderForGen(sortedFast, perTunnelCap, false, switchReason); ok {
			commitStickyMove(lease.TunnelID, lease.Generation)
			return lease, nil
		}
		if len(healthyFast) < len(workers) {
			burstCap := perTunnelCap
			if len(healthyFast) == 1 {
				burstCap = globalCap
			} else {
				burstCap = (globalCap + len(healthyFast) - 1) / len(healthyFast)
			}
			if burstCap > globalCap {
				burstCap = globalCap
			}
			if burstCap > perTunnelCap {
				if lease, ok := tryAcquireFromOrderForGen(sortedFast, burstCap, false, switchReason); ok {
					commitStickyMove(lease.TunnelID, lease.Generation)
					return lease, nil
				}
			}
		}
		if len(healthySlow) > 0 {
			spill := append([]*TunnelInstance(nil), healthySlow...)
			sort.SliceStable(spill, func(i, j int) bool {
				return spill[i].RoutingScore() < spill[j].RoutingScore()
			})
			if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
				return lease, nil
			}
		}
		if len(degraded) > 0 {
			spill := append([]*TunnelInstance(nil), degraded...)
			sort.SliceStable(spill, func(i, j int) bool {
				return spill[i].RoutingScore() < spill[j].RoutingScore()
			})
			if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
				return lease, nil
			}
		}
		return UpstreamLease{}, errors.New("all healthy upstream tunnel workers at per-tunnel capacity")
	}

	order := make([]*TunnelInstance, len(candidates))
	copy(order, candidates)
	decisionReason := "balanced"
	if allowDegraded {
		decisionReason = "degraded_fallback"
	}

	if mode == "primary_preferred" && primaryID != "" && len(order) >= 2 {
		decisionReason = "primary_preferred"
		policy = "primary"
		// Place promoted Primary first, then order remaining candidates by RoutingScore.
		sort.SliceStable(order, func(i, j int) bool {
			if order[i].ID() == primaryID {
				return true
			}
			if order[j].ID() == primaryID {
				return false
			}
			return order[i].RoutingScore() < order[j].RoutingScore()
		})
	} else if len(order) > 2 {
		policy = "p2c"
		// Power-of-Two-Choices for >2 balanced fast workers with single-snapshot score stability
		// and lossless permutation swaps so every candidate worker stays in `order` exactly once.
		scores := make([]float64, len(order))
		for k, w := range order {
			scores[k] = w.RoutingScore()
		}
		i := rand.IntN(len(order))
		j := rand.IntN(len(order) - 1)
		if j >= i {
			j++
		}
		if scores[j] < scores[i] {
			i, j = j, i
		}
		order[0], order[i] = order[i], order[0]
		scores[0], scores[i] = scores[i], scores[0]
		if j == 0 {
			j = i
		}
		order[1], order[j] = order[j], order[1]
		scores[1], scores[j] = scores[j], scores[1]
		if len(order) > 3 {
			remIdx := make([]int, len(order)-2)
			for k := range remIdx {
				remIdx[k] = k
			}
			sort.SliceStable(remIdx, func(x, y int) bool {
				return scores[2+remIdx[x]] < scores[2+remIdx[y]]
			})
			remWorkers := make([]*TunnelInstance, len(remIdx))
			for k, idx := range remIdx {
				remWorkers[k] = order[2+idx]
			}
			copy(order[2:], remWorkers)
		}
	} else {
		sort.SliceStable(order, func(i, j int) bool {
			return order[i].RoutingScore() < order[j].RoutingScore()
		})
	}

	// Pass 1: honor nominal PerTunnelMaxConns across candidate workers (halves TCP HoL blast radius).
	// tryAcquireFromOrderForGen eliminates concurrent slot-turnover TOCTOU scan misses without spinning
	// when all workers are genuinely full (UT-22 / UT-29 return immediately).
	if lease, ok := tryAcquireFromOrderForGen(order, perTunnelCap, allowDegraded, decisionReason); ok {
		return lease, nil
	}

	// Pass 2 (Burst Cap): when any peer is starting/draining/dead/degraded/slow-lane-evicted
	// (len(healthyFast) < len(workers)), allow surviving fast worker(s) to absorb up to MaxActiveConns.
	if len(healthyFast) < len(workers) {
		burstCap := perTunnelCap
		if len(healthyFast) == 1 {
			burstCap = globalCap
		} else if len(healthyFast) >= 2 {
			burstCap = (globalCap + len(healthyFast) - 1) / len(healthyFast)
		} else if len(healthySlow) > 0 {
			burstCap = (globalCap + len(healthySlow) - 1) / len(healthySlow)
		} else if len(degraded) > 0 {
			burstCap = (globalCap + len(degraded) - 1) / len(degraded)
		}
		if burstCap < perTunnelCap {
			burstCap = perTunnelCap
		}
		if burstCap > globalCap {
			burstCap = globalCap
		}
		if burstCap > perTunnelCap {
			sort.SliceStable(order, func(i, j int) bool {
				ai := order[i].activeStreams.Load()
				aj := order[j].activeStreams.Load()
				if ai != aj {
					return ai < aj
				}
				return order[i].RoutingScore() < order[j].RoutingScore()
			})
			if lease, ok := tryAcquireFromOrderForGen(order, burstCap, allowDegraded, decisionReason); ok {
				return lease, nil
			}
		}
	}

	// Pass 3 (Anti-Starvation Spillover): when healthyFast worker(s) have saturated nominal/burst
	// slots, spill overflow streams onto surviving healthySlow or degraded standbys rather than dropping.
	if len(healthyFast) > 0 {
		if len(healthySlow) > 0 {
			spill := make([]*TunnelInstance, len(healthySlow))
			copy(spill, healthySlow)
			sort.SliceStable(spill, func(i, j int) bool {
				return spill[i].RoutingScore() < spill[j].RoutingScore()
			})
			if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
				return lease, nil
			}
		}
		if len(degraded) > 0 {
			spill := make([]*TunnelInstance, len(degraded))
			copy(spill, degraded)
			sort.SliceStable(spill, func(i, j int) bool {
				return spill[i].RoutingScore() < spill[j].RoutingScore()
			})
			if lease, ok := tryAcquireFromOrderForGen(spill, perTunnelCap, true, "capacity_spill"); ok {
				return lease, nil
			}
		}
	}

	return UpstreamLease{}, errors.New("all healthy upstream tunnel workers at per-tunnel capacity")
}

func makeLease(w *TunnelInstance, gen uint64, reason string) UpstreamLease {
	lease := UpstreamLease{
		TunnelID:        w.ID(),
		Addr:            w.Addr(),
		PMTU576Safe:     w.PMTU576Active(),
		Generation:      gen,
		DecisionReason:  reason,
		PMTU576ActiveFn: w.PMTU576Active,
		release: func() {
			w.ReleaseSlotForGen(gen)
		},
	}
	if w.cfg.PaceUpload {
		lease.uploadPressure = func() bool {
			return w.Generation() == gen && w.uplinkSaturated.Load()
		}
	}
	return lease
}

// tryAcquireFromOrderForGen scans `order` in preference order for a generation-verified slot under capLimit.
// If the initial scan misses due to concurrent slot turnover, it performs bounded rescans sorted by
// activeStreams ascending ONLY when an eligible worker with a free slot is currently observed.
func tryAcquireFromOrderForGen(order []*TunnelInstance, capLimit int, allowDegraded bool, decisionReason string) (UpstreamLease, bool) {
	acquireOne := func(w *TunnelInstance) (UpstreamLease, bool) {
		gen := w.Generation()
		var ok bool
		if allowDegraded {
			ok = w.tryAcquireSlotForGenAllowDegraded(capLimit, gen)
		} else {
			ok = w.TryAcquireSlotForGen(capLimit, gen)
		}
		if ok {
			return makeLease(w, gen, decisionReason), true
		}
		return UpstreamLease{}, false
	}
	for _, w := range order {
		if lease, ok := acquireOne(w); ok {
			return lease, true
		}
	}
	for retry := 0; retry < 6; retry++ {
		hasFree := false
		for _, w := range order {
			if w.draining.Load() {
				continue
			}
			st := w.State()
			if !allowDegraded && (st != TunnelHealthy || w.IsSlowLaneDegraded()) {
				continue
			}
			if allowDegraded && st != TunnelHealthy && st != TunnelDegraded {
				continue
			}
			if w.activeStreams.Load() < int64(capLimit) {
				hasFree = true
				break
			}
		}
		if !hasFree {
			return UpstreamLease{}, false
		}
		sort.SliceStable(order, func(i, j int) bool {
			return order[i].activeStreams.Load() < order[j].activeStreams.Load()
		})
		for _, w := range order {
			if lease, ok := acquireOne(w); ok {
				return lease, true
			}
		}
	}
	return UpstreamLease{}, false
}

// NotifyDialFailure feeds loopback dial failures directly to the owning worker's supervision loop
// and immediately updates its live stream error rate without waiting for the 25s probe cadence.
func (p *TunnelPool) NotifyDialFailure(tunnelID string, err error) {
	if w := p.workerForID(tunnelID); w != nil {
		p.NotifyDialFailureForGen(tunnelID, w.Generation(), err)
	}
}

func (p *TunnelPool) NotifyDialFailureForGen(tunnelID string, gen uint64, err error) bool {
	w := p.workerForID(tunnelID)
	if w == nil {
		return false
	}
	errClass := StreamErrSOCKSConnect
	if isConnRefused(err) {
		errClass = StreamErrLoopbackRefuse
	}
	if !w.recordOutcomeForGen(gen, p.now(), false, errClass) {
		return false
	}
	w.dialFailures.Add(1)
	if ch := p.dialFailChs[tunnelID]; ch != nil {
		select {
		case ch <- dialFailureNotice{generation: gen, err: err}:
		default:
		}
	}
	return true
}

// NotifyDialSuccess is a safe no-op: local loopback tcp.Dial success does not prove E2E tunnel
// health and must not mask real stream failures. Verified outcomes arrive via NotifyStreamOutcome.
func (p *TunnelPool) NotifyDialSuccess(_ string, _ time.Duration) {}

// NotifyWANBytes marks verified downstream WAN progress on the owning worker.
func (p *TunnelPool) NotifyWANBytes(tunnelID string, n uint64) {
	if w := p.workerForID(tunnelID); w != nil {
		w.RecordWANForGen(w.Generation(), n, p.now())
	}
}

func (p *TunnelPool) NotifyWANBytesForGen(tunnelID string, gen, n uint64) bool {
	w := p.workerForID(tunnelID)
	return w != nil && w.RecordWANForGen(gen, n, p.now())
}

// NotifyStreamOutcome implements StreamOutcomeNotifier, attributing verified E2E stream completions
// to the worker only when its generation still matches gen, ignoring StreamErrClientCancel, and
// checking dynamic mid-session PMTU=576 step-down.
func (p *TunnelPool) NotifyStreamOutcome(tunnelID string, gen uint64, success bool, errClass StreamErrorClass) {
	if p == nil || errClass == StreamErrClientCancel {
		return
	}
	w := p.workerForID(tunnelID)
	now := p.now()
	if w == nil || !w.recordOutcomeForGen(gen, now, success, errClass) {
		return
	}
	w.maybeEnableDynamicPMTU576At(now, p.UnderlayBaselineMS())
}

// PoolSnapshot returns a complete, thread-safe snapshot of all pool workers, underlay baseline, and hysteresis state.
func (p *TunnelPool) PoolSnapshot() PoolSnapshot {
	workers := p.snapshotWorkers()

	baselineMS := p.UnderlayBaselineMS()
	p.underlayMu.RLock()
	underlayTarget := p.underlayTarget
	p.underlayMu.RUnlock()
	mode, primaryID := p.RoutingMode()

	snaps := make([]TunnelSnapshot, 0, len(workers))
	healthy := 0
	degraded := 0
	slowLane := 0
	var totalActive int64
	var rtts []float64
	for _, w := range workers {
		s := w.SnapshotWithBaseline(baselineMS)
		snaps = append(snaps, s)
		totalActive += s.ActiveStreams
		if s.SlowLaneDegraded {
			slowLane++
		}
		switch s.State {
		case TunnelHealthy:
			healthy++
			if s.EWMARTTMS > 0 {
				rtts = append(rtts, s.EWMARTTMS)
			}
		case TunnelDegraded:
			degraded++
		}
	}
	_, p50, _, _ := computeRTTStats(rtts)
	stickyAnchor := ""
	if cur := p.loadStickyAnchor(); cur.ID != "" {
		for _, s := range snaps {
			if s.ID == cur.ID && s.State == TunnelHealthy && !s.SlowLaneDegraded {
				stickyAnchor = cur.ID
				break
			}
		}
	}
	p.hystMu.RLock()
	dualSince := p.dualSlowSince
	p.hystMu.RUnlock()
	var dualDwellSec float64
	if !dualSince.IsZero() {
		dualDwellSec = round2(p.now().Sub(dualSince).Seconds())
		if dualDwellSec < 0 {
			dualDwellSec = 0
		}
	}
	return PoolSnapshot{
		PoolSize:            len(workers),
		HealthyWorkers:      healthy,
		DegradedWorkers:     degraded,
		SlowLaneWorkers:     slowLane,
		TotalActive:         totalActive,
		TotalFailovers:      p.totalFailovers.Load(),
		SlowLaneEvictions:   p.slowLaneEvictions.Load(),
		EvictDeferredCount:  p.evictDeferredCount.Load(),
		ShadowOverlapActive: p.shadowOverlapActive.Load(),
		DualSlowDwellSec:    dualDwellSec,
		PrimarySwitches:     p.primarySwitches.Load(),
		WakeEvents:          p.wakeEvents.Load(),
		HandoverEvents:      p.handoverEvents.Load(),
		ZombieWakeTrips:     p.zombieWakeTrips.Load(),
		RoutingMode:         mode,
		RoutingProfile:      p.RoutingProfile(),
		PrimaryTunnelID:     primaryID,
		StickyAnchorID:      stickyAnchor,
		UnderlayBaselineMS:  round2(baselineMS),
		UnderlayTarget:      underlayTarget,
		Workers:             snaps,
		AggregateP50MS:      round2(p50),
	}
}

// publishSnapshot stores an immutable PoolSnapshot copy for wait-free UI observation.
func (p *TunnelPool) publishSnapshot() {
	if p == nil {
		return
	}
	snap := p.PoolSnapshot()
	p.publishedSnap.Store(&snap)
}

// CachedSnapshot returns the latest wait-free published PoolSnapshot with 0 mutex acquisitions.
func (p *TunnelPool) CachedSnapshot() PoolSnapshot {
	if p == nil {
		return PoolSnapshot{}
	}
	if ptr := p.publishedSnap.Load(); ptr != nil {
		return *ptr
	}
	return PoolSnapshot{PoolSize: p.cfg.PoolSize, RoutingMode: "starting"}
}

// Close shuts down every worker supervision loop and tears down all JobObjects cleanly.
func (p *TunnelPool) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	p.shadowCancelMu.Lock()
	sc := p.shadowCancel
	p.shadowCancelMu.Unlock()
	if sc != nil {
		sc()
	}
	if p.baseCancel != nil {
		p.baseCancel()
	}
	if p.cancel != nil {
		p.cancel()
	}
	p.launcherWG.Wait()
	p.wg.Wait()
	p.shadowWG.Wait()
	p.mu.Lock()
	workers := append([]*TunnelInstance(nil), p.workers...)
	pending := make([]*TunnelInstance, 0, len(p.pendingShadow))
	for i, ps := range p.pendingShadow {
		if ps != nil {
			pending = append(pending, ps)
			p.pendingShadow[i] = nil
		}
	}
	p.mu.Unlock()
	seen := make(map[*TunnelInstance]struct{}, len(workers)+len(pending))
	for _, ps := range pending {
		if ps == nil {
			continue
		}
		seen[ps] = struct{}{}
		if res := ps.TakePendingEvictReservation(); res != nil {
			res.RefundIfUncommitted("pool_closed")
		}
		ps.DrainAndClose(0)
	}
	for _, w := range workers {
		if w == nil {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		if res := w.TakePendingEvictReservation(); res != nil {
			res.RefundIfUncommitted("pool_closed")
		}
		w.TeardownChild()
	}
	p.publishSnapshot()
}

func (p *TunnelPool) runNetworkHandoverMonitor(ctx context.Context) {
	defer p.wg.Done()
	fpFn := p.deps.NetworkFingerprintFunc
	if fpFn == nil {
		fpFn = DefaultNetworkFingerprint
	}
	poll := p.cfg.NetworkHandoverPollInterval
	if poll <= 0 {
		poll = DefaultNetworkHandoverPollInterval
	}
	debounce := p.cfg.NetworkHandoverDebounce
	if debounce < 0 {
		debounce = DefaultNetworkHandoverDebounce
	}

	committedFP, err := fpFn()
	if err != nil {
		committedFP = ""
	}
	if committedFP == "" {
		p.networkOffline.Store(true)
	}
	tracker := networkEpochTracker{initialized: true, current: committedFP, debounce: debounce}

	evalFP := func(now time.Time) {
		curFP, ferr := fpFn()
		if ferr != nil {
			return
		}
		oldFP := tracker.current
		if !tracker.Observe(curFP, now) {
			return
		}

		if curFP == "" {
			p.deps.resetNetworkTransport()
			p.networkOffline.Store(true)
			if p.logger != nil {
				p.logger.Log("NETWORK_OFFLINE_DETECTED", map[string]any{"prev_fp": telemetryEpoch(oldFP)})
			}
		} else if oldFP == "" {
			p.networkOffline.Store(false)
			if p.logger != nil {
				p.logger.Log("NETWORK_ONLINE_RESTORED", map[string]any{"new_fp": telemetryEpoch(curFP)})
			}
			p.NotifyNetworkHandover(oldFP, curFP)
		} else {
			p.networkOffline.Store(false)
			p.NotifyNetworkHandover(oldFP, curFP)
		}
	}

	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			evalFP(now)
		case <-p.handoverPollNowCh:
			evalFP(p.now())
		}
	}
}

func (p *TunnelPool) zombieRespawnStagger(workerIdx int) time.Duration {
	if workerIdx <= 0 {
		return 0
	}
	unit := 600 * time.Millisecond
	if p.cfg.GitHubMinCallSpacing == 0 && p.cfg.BackoffMin > 0 && p.cfg.BackoffMin < 100*time.Millisecond {
		unit = p.cfg.BackoffMin * 3
	}
	return time.Duration(workerIdx) * unit
}

func (p *TunnelPool) wakeProbeTimeout() time.Duration {
	wt := p.cfg.WakeProbeTimeout
	if wt <= 0 {
		wt = DefaultWakeProbeTimeout
	}
	if p.cfg.ProbeTimeout > 0 && p.cfg.ProbeTimeout < wt {
		wt = p.cfg.ProbeTimeout
	}
	return wt
}

func (p *TunnelPool) superviseWorker(ctx context.Context, workerIdx int, w *TunnelInstance, firstReady chan<- struct{}) {
	defer p.wg.Done()
	attempt := 0
	signaledReady := false
	failCh := p.dialFailChs[w.ID()]
	var carriedRes *GuardReservation
	defer func() {
		if carriedRes != nil && !carriedRes.IsCommitted() {
			carriedRes.RefundPreNetwork("supervise_worker_exit")
		}
		if res := w.TakePendingEvictReservation(); res != nil && !res.IsCommitted() {
			res.RefundPreNetwork("supervise_worker_exit")
		}
	}()

	adoptPendingShadow := func() bool {
		promoted := p.takePendingShadow(workerIdx)
		if promoted == nil {
			return false
		}
		if carriedRes != nil && !carriedRes.IsCommitted() {
			carriedRes.RefundPreNetwork("shadow_promoted")
		}
		carriedRes = nil
		oldW := w
		if res := oldW.TakePendingEvictReservation(); res != nil && !res.IsCommitted() {
			res.RefundPreNetwork("shadow_promoted")
		}
		p.drainReplacedWorker(oldW)
		w = promoted
		attempt = 0
		return true
	}

	for {
		if ctx.Err() != nil {
			w.DrainAndClose(200 * time.Millisecond)
			return
		}
		if adoptPendingShadow() {
			continue
		}

		var exitCh <-chan ChildExitResult
		if promotedExit := w.takeBootExitCh(); promotedExit != nil {
			exitCh = promotedExit
		} else {
			preBootGen := p.wakeGen.Load()
			if carriedRes == nil {
				carriedRes = w.TakePendingEvictReservation()
			}
			pendingRes := carriedRes
			carriedRes = nil
			var err error
			exitCh, _, _, err = w.BootAndQualifyWithReservation(ctx, pendingRes, p.PeerFastMedianMS, p.UnderlayBaselineMS)
			if err != nil {
				var fatalErr *FatalBootError
				if errors.As(err, &fatalErr) {
					w.DrainAndClose(100 * time.Millisecond)
					p.reportFatalError(fatalErr)
					p.publishSnapshot()
					return
				}
				if ctx.Err() != nil {
					w.DrainAndClose(200 * time.Millisecond)
					return
				}
				if adoptPendingShadow() {
					continue
				}
				wakeCh := p.wakeSignal()
				if p.wakeGen.Load() != preBootGen && !p.networkOffline.Load() {
					attempt = 0
					_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{w.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
					continue
				}
				if p.networkOffline.Load() {
					select {
					case <-ctx.Done():
						return
					case <-wakeCh:
						attempt = 0
						_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{w.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
						continue
					}
				}
				attempt++
				backoff := ComputeBackoff(attempt, p.cfg.BackoffMin, p.cfg.BackoffMax, nil)
				tm := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					tm.Stop()
					return
				case <-wakeCh:
					tm.Stop()
					attempt = 0
				case <-tm.C:
				}
				_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{w.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)
				continue
			}
		}

		attempt = 0
		if !signaledReady {
			signaledReady = true
			select {
			case firstReady <- struct{}{}:
			default:
			}
		}
		p.publishSnapshot()

		// Supervise this individual worker until crash, breaker trip, chronic slow-lane eviction, shadow promotion, wake zombie, or shutdown.
		reason := p.monitorSingleWorker(ctx, w, exitCh, failCh)
		if ctx.Err() == nil && reason != "fatal_boot_error" {
			if adoptPendingShadow() {
				continue
			}
		}
		if reason == "fatal_boot_error" {
			if res := w.TakePendingEvictReservation(); res != nil && !res.IsCommitted() {
				res.RefundPreNetwork("fatal_boot_error")
			}
			w.DrainAndClose(100 * time.Millisecond)
			p.publishSnapshot()
			return
		}
		if ctx.Err() != nil {
			if res := w.TakePendingEvictReservation(); res != nil && !res.IsCommitted() {
				res.RefundPreNetwork("shutdown_before_replacement")
			}
			w.DrainAndClose(200 * time.Millisecond)
			p.publishSnapshot()
			return
		}

		// Preserve any atomic GuardReservation across DrainAndClose -> backoff -> replacement boot.
		if carriedRes == nil {
			carriedRes = w.TakePendingEvictReservation()
		}

		// Single-worker failure/eviction isolation: gracefully drain & replace ONLY this worker while peers carry traffic!
		w.restarts.Add(1)
		p.totalFailovers.Add(1)
		p.publishSnapshot()
		if p.logger != nil {
			peers := p.healthyPeersExcluding(w.ID())
			p.logger.Log("POOL_WORKER_FAILOVER", map[string]any{
				"tunnel_id":                    w.ID(),
				"port":                         w.Port(),
				"reason":                       reason,
				"healthy_peers":                peers,
				"healthy_peers_excluding_self": peers,
				"worker_restarts":              w.restarts.Load(),
				"total_failovers":              p.totalFailovers.Load(),
			})
		}
		drainTimeout := 300 * time.Millisecond
		if reason == "chronic_slow_lane" {
			if w.ActiveConns() > 0 {
				drainTimeout = p.cfg.SlowLaneDrainGrace
				if drainTimeout <= 0 {
					drainTimeout = DefaultSlowLaneDrainGrace
				}
			} else {
				drainTimeout = 50 * time.Millisecond
			}
		}

		preDrainGen := p.wakeGen.Load()
		w.DrainAndClose(drainTimeout)
		_, _ = CleanTargetPorts(p.deps.PortInspector, []uint16{w.Port()}, uint32(os.Getpid()), DefaultCleanupAllowedImages, p.logger)

		if reason == "wake_zombie_ssh" || reason == "handover_zombie_ssh" {
			attempt = 0
			if stagger := p.zombieRespawnStagger(workerIdx); stagger > 0 {
				stm := time.NewTimer(stagger)
				select {
				case <-ctx.Done():
					stm.Stop()
					return
				case <-stm.C:
				}
			}
			continue
		}

		wakeCh := p.wakeSignal()
		if p.wakeGen.Load() != preDrainGen && !p.networkOffline.Load() {
			attempt = 0
			continue
		}
		if p.networkOffline.Load() {
			select {
			case <-ctx.Done():
				return
			case <-wakeCh:
				attempt = 0
				continue
			}
		}

		attempt++
		backoff := ComputeBackoff(attempt, p.cfg.BackoffMin, p.cfg.BackoffMax, nil)
		tm := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			tm.Stop()
			return
		case <-wakeCh:
			tm.Stop()
			attempt = 0
		case <-tm.C:
		}
	}
}

func (p *TunnelPool) monitorSingleWorker(
	ctx context.Context,
	w *TunnelInstance,
	exitCh <-chan ChildExitResult,
	failCh <-chan dialFailureNotice,
) string {
	probeInterval := p.cfg.ProbeInterval
	if probeInterval <= 0 {
		probeInterval = DefaultProbeInterval
	}
	degradedInterval := p.cfg.DegradedProbeInterval
	if degradedInterval <= 0 || degradedInterval > probeInterval {
		degradedInterval = probeInterval
	}
	refusedThresh := p.cfg.LoopbackRefusedThreshold
	if refusedThresh < 1 {
		refusedThresh = DefaultLoopbackRefusedThreshold
	}

	probeTimer := time.NewTimer(probeInterval)
	defer probeTimer.Stop()

	consecRefused := 0
	consecProbeFails := 0
	consecActiveSkips := 0
	var firstFailAt time.Time
	servingSince := p.now()

	fastProbeCh := p.fastProbeChs[w.ID()]
	probeResCh := make(chan asyncProbeResult, 4)
	probeInFlight := false
	var probeSeq uint64
	wakeConfirmPending := false
	wakeTriggerReason := ""
	var wakeCheckStartedAt time.Time
	var wakeConfirmTimer *time.Timer
	var wakeConfirmCh <-chan time.Time
	var probeCancel context.CancelFunc
	var probeWG sync.WaitGroup

	stopWakeConfirm := func() {
		if wakeConfirmTimer != nil {
			if !wakeConfirmTimer.Stop() {
				select {
				case <-wakeConfirmTimer.C:
				default:
				}
			}
			wakeConfirmTimer = nil
		}
		wakeConfirmCh = nil
	}
	cancelProbe := func() {
		if probeCancel != nil {
			probeCancel()
			probeCancel = nil
		}
	}
	defer func() {
		stopWakeConfirm()
		cancelProbe()
		probeWG.Wait()
	}()

	startProbeWithOpts := func(timeout time.Duration, isWakeFast bool) {
		if probeInFlight {
			return
		}
		probeSeq++
		mySeq := probeSeq
		probeInFlight = true
		pctx, pcancel := context.WithCancel(ctx)
		probeCancel = pcancel
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			rtt, err := p.deps.ProbeFunc(pctx, w.Addr(), p.cfg.ProbeTarget, timeout)
			select {
			case probeResCh <- asyncProbeResult{seq: mySeq, isWakeFast: isWakeFast, rtt: rtt, err: err}:
			case <-pctx.Done():
			}
		}()
	}

	resetTimer := func(d time.Duration) {
		if !probeTimer.Stop() {
			select {
			case <-probeTimer.C:
			default:
			}
		}
		probeTimer.Reset(d)
	}

	isElevatedSlow := func() bool {
		absFloorMS := float64(p.cfg.SlowLaneAbsoluteFloor.Milliseconds())
		if absFloorMS <= 0 {
			absFloorMS = float64(DefaultSlowLaneAbsoluteFloor.Milliseconds())
		}
		evictRatio := p.cfg.SlowLaneEvictRatio
		if evictRatio <= 1.0 {
			evictRatio = DefaultSlowLaneEvictRatio
		}
		baselineMS := p.UnderlayBaselineMS()
		return w.EWMARTTMS() >= absFloorMS && w.Rho(baselineMS) > evictRatio
	}

	nextHealthyProbeDelay := func() time.Duration {
		if isElevatedSlow() {
			elev := p.cfg.ElevatedProbeInterval
			if elev <= 0 {
				elev = DefaultElevatedProbeInterval
			}
			if elev < probeInterval {
				return elev
			}
			return probeInterval
		}
		if probeInterval >= 250*time.Millisecond &&
			w.State() == TunnelHealthy &&
			!w.IsSlowLaneDegraded() &&
			w.ActiveConns() == 0 &&
			w.StreamErrorRate() == 0 &&
			consecProbeFails == 0 {
			p.idleProbeRelaxed.Add(1)
			return probeInterval * 2
		}
		return probeInterval
	}

	for {
		select {
		case <-ctx.Done():
			return "shutdown"
		case evictReason := <-w.evictCh:
			cancelProbe()
			return evictReason
		case res := <-exitCh:
			cancelProbe()
			if p.guard != nil {
				p.guard.RecordFailure(res.StderrTail)
			}
			if p.logger != nil {
				p.logger.Log("WORKER_CHILD_EXIT", map[string]any{
					"tunnel_id":   w.ID(),
					"port":        w.Port(),
					"exit_code":   res.ExitCode,
					"uptime_ms":   res.Uptime.Milliseconds(),
					"stderr_tail": res.StderrTail,
				})
			}
			if fatalErr := ClassifyPermanentBootError(res.StderrTail); fatalErr != nil && ctx.Err() == nil {
				if p.logger != nil {
					p.logger.Log("FATAL_BOOT_ERROR", map[string]any{
						"tunnel_id":   w.ID(),
						"port":        w.Port(),
						"code":        fatalErr.Code,
						"message":     fatalErr.Message,
						"stderr_tail": res.StderrTail,
					})
				}
				p.reportFatalError(fatalErr)
				return "fatal_boot_error"
			}
			return "child_exit"
		case <-fastProbeCh:
			if p.networkOffline.Load() {
				continue
			}
			consecActiveSkips = 0
			stopWakeConfirm()
			wakeConfirmPending = false
			cancelProbe()
			probeInFlight = false
			wakeTriggerReason = p.lastWakeTriggerReason()
			wakeCheckStartedAt = time.Now()
			startProbeWithOpts(p.wakeProbeTimeout(), true)
		case <-wakeConfirmCh:
			wakeConfirmCh = nil
			wakeConfirmTimer = nil
			startProbeWithOpts(p.wakeProbeTimeout(), true)
		case notice := <-failCh:
			if notice.generation != w.Generation() {
				continue
			}
			derr := notice.err
			consecActiveSkips = 0
			if isConnRefused(derr) {
				consecRefused++
				if consecRefused >= refusedThresh {
					return "loopback_conn_refused"
				}
			} else {
				consecRefused = 0
			}
			if !wakeConfirmPending {
				startProbeWithOpts(p.cfg.ProbeTimeout, false)
			}
		case <-probeTimer.C:
			if wakeConfirmPending {
				continue
			}
			if p.suspended.Load() || p.networkOffline.Load() {
				resetTimer(probeInterval)
				continue
			}
			if probeInterval >= 250*time.Millisecond &&
				!isElevatedSlow() &&
				w.State() == TunnelHealthy &&
				!w.IsSlowLaneDegraded() &&
				w.ActiveConns() > 0 &&
				w.StreamErrorRate() == 0 &&
				consecProbeFails == 0 &&
				consecActiveSkips < 1 {
				lastWAN := w.LastWANBytesAt()
				if !lastWAN.IsZero() && p.now().Sub(lastWAN) < probeInterval {
					consecActiveSkips++
					p.activeProbeSkips.Add(1)
					resetTimer(probeInterval)
					continue
				}
			}
			consecActiveSkips = 0
			startProbeWithOpts(p.cfg.ProbeTimeout, false)
		case res := <-probeResCh:
			if res.seq != probeSeq {
				continue
			}
			probeInFlight = false
			cancelProbe()
			if ctx.Err() != nil {
				return "shutdown"
			}
			now := p.now()
			if res.isWakeFast {
				if res.err == nil {
					stopWakeConfirm()
					wakeConfirmPending = false
					consecProbeFails = 0
					consecRefused = 0
					firstFailAt = time.Time{}
					w.RecordRTT(res.rtt)
					w.RecordProbeSuccess(now)
					w.maybeEnableDynamicPMTU576At(p.now(), p.UnderlayBaselineMS())
					if p.logger != nil {
						p.logger.Log("WORKER_WAKE_PROBE_OK", map[string]any{
							"tunnel_id": w.ID(),
							"port":      w.Port(),
							"rtt_ms":    res.rtt.Milliseconds(),
							"trigger":   wakeTriggerReason,
						})
					}
					if p.cfg.DegradedRTTThreshold > 0 && res.rtt > p.cfg.DegradedRTTThreshold {
						w.setState(TunnelDegraded)
						resetTimer(degradedInterval)
					} else {
						prevState := w.State()
						w.setState(TunnelHealthy)
						if prevState == TunnelDegraded && p.logger != nil {
							p.logger.Log("WORKER_RECOVERED", map[string]any{
								"tunnel_id":             w.ID(),
								"port":                  w.Port(),
								"recovery_probe_rtt_ms": res.rtt.Milliseconds(),
							})
						}
						resetTimer(nextHealthyProbeDelay())
					}
					continue
				}

				if !isConnRefused(res.err) && !wakeConfirmPending {
					wakeConfirmPending = true
					wakeConfirmTimer = time.NewTimer(250 * time.Millisecond)
					wakeConfirmCh = wakeConfirmTimer.C
					continue
				}

				stopWakeConfirm()
				wakeConfirmPending = false
				w.RecordProbeFailure()
				p.zombieWakeTrips.Add(1)
				tripReason := "wake_zombie_ssh"
				if strings.HasPrefix(wakeTriggerReason, "handover") {
					tripReason = "handover_zombie_ssh"
				}
				var elapsedMS int64
				if !wakeCheckStartedAt.IsZero() {
					elapsedMS = now.Sub(wakeCheckStartedAt).Milliseconds()
				}
				if p.logger != nil {
					p.logger.Log("WORKER_ZOMBIE_WAKE_TRIP", map[string]any{
						"tunnel_id":  w.ID(),
						"port":       w.Port(),
						"trigger":    wakeTriggerReason,
						"reason":     tripReason,
						"probe_err":  res.err.Error(),
						"elapsed_ms": elapsedMS,
					})
				}
				return tripReason
			}
			if res.err != nil {
				consecProbeFails++
				w.RecordProbeFailure()
				if firstFailAt.IsZero() {
					firstFailAt = now
				}
				if isConnRefused(res.err) {
					consecRefused++
					if consecRefused >= refusedThresh {
						return "loopback_conn_refused"
					}
				}
				minWin := p.cfg.BreakerMinWindow
				freshWin := minWin
				if freshWin <= 0 {
					freshWin = p.cfg.ProbeTimeout
				}
				lastWAN := w.LastWANBytesAt()
				wanRecent := freshSample(now, lastWAN, freshWin)
				if p.cfg.HealthConfirm {
					if wanRecent {
						consecProbeFails = 0
					}
					if w.deadPeerHold.confirm(now, servingSince, consecProbeFails, wanRecent, p.hasHealthyUnderlay(now) && p.healthyPeersExcluding(w.ID()) > 0) {
						return "sustained_e2e_blackhole"
					}
				} else if consecProbeFails >= p.cfg.BreakerThreshold && now.Sub(firstFailAt) >= minWin && !wanRecent {
					return "sustained_e2e_blackhole"
				}
				prevState := w.State()
				w.setState(TunnelDegraded)
				if prevState != TunnelDegraded && p.logger != nil {
					p.logger.Log("WORKER_DEGRADED", map[string]any{
						"tunnel_id":            w.ID(),
						"port":                 w.Port(),
						"reason":               "e2e_probe_failed",
						"consecutive_failures": consecProbeFails,
						"error":                res.err.Error(),
					})
				}
				if p.cfg.HealthConfirm {
					resetTimer(2 * time.Second)
				} else {
					resetTimer(degradedInterval)
				}
				continue
			}

			w.RecordRTT(res.rtt)
			w.NoteRecoveryProbe(float64(res.rtt.Microseconds())/1000.0, p.UnderlayBaselineMS())
			w.RecordProbeSuccess(now)
			w.maybeEnableDynamicPMTU576At(p.now(), p.UnderlayBaselineMS())
			consecProbeFails = 0
			consecRefused = 0
			firstFailAt = time.Time{}
			if p.cfg.DegradedRTTThreshold > 0 && res.rtt > p.cfg.DegradedRTTThreshold {
				prevState := w.State()
				w.setState(TunnelDegraded)
				if prevState != TunnelDegraded && p.logger != nil {
					p.logger.Log("WORKER_DEGRADED", map[string]any{
						"tunnel_id":    w.ID(),
						"port":         w.Port(),
						"reason":       "high_rtt_bufferbloat",
						"probe_rtt_ms": res.rtt.Milliseconds(),
						"threshold_ms": p.cfg.DegradedRTTThreshold.Milliseconds(),
					})
				}
				resetTimer(degradedInterval)
				continue
			}
			prevState := w.State()
			w.setState(TunnelHealthy)
			if prevState == TunnelDegraded && p.logger != nil {
				p.logger.Log("WORKER_RECOVERED", map[string]any{
					"tunnel_id":             w.ID(),
					"port":                  w.Port(),
					"recovery_probe_rtt_ms": res.rtt.Milliseconds(),
				})
			}
			resetTimer(nextHealthyProbeDelay())
		}
	}
}
