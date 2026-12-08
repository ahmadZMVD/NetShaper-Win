package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const attributableOutcomeWindow = 60 * time.Second

type attributableOutcome struct {
	at       time.Time
	success  bool
	errClass StreamErrorClass
}

// TunnelState enumerates the lifecycle states of an individual upstream tunnel worker in the v6 pool.
type TunnelState string

const (
	TunnelStarting TunnelState = "STARTING"
	TunnelHealthy  TunnelState = "HEALTHY"
	TunnelDegraded TunnelState = "DEGRADED"
	TunnelDraining TunnelState = "DRAINING"
	TunnelDead     TunnelState = "DEAD"
)

// TunnelSnapshot summarizes per-worker health, EWMA latency/jitter, baseline-normalized rho, active streams, and WAN endpoint.
type TunnelSnapshot struct {
	ID               string      `json:"id"`
	Port             uint16      `json:"port"`
	Addr             string      `json:"addr"`
	State            TunnelState `json:"state"`
	SlowLaneDegraded bool        `json:"slow_lane_degraded"`
	PID              int64       `json:"pid"`
	WANRemote        string      `json:"wan_remote"`
	PMTU576Active    bool        `json:"pmtu576_active"`
	ActiveStreams    int64       `json:"active_streams"`
	MaxStreams       int         `json:"max_streams"`
	EWMARTTMS        float64     `json:"ewma_rtt_ms"`
	EWMAJitterMS     float64     `json:"ewma_jitter_ms"`
	RelativeRho      float64     `json:"relative_rho"`
	StreamErrorRate  float64     `json:"stream_error_rate"`
	TotalRouted      uint64      `json:"total_routed"`
	DialFailures     uint64      `json:"dial_failures"`
	BootRetries      int         `json:"boot_retries"`
	Restarts         int64       `json:"restarts"`
	LastBootMS       int64       `json:"last_boot_ms"`
}

// TunnelInstance owns one `gh codespace ssh -D 127.0.0.1:<port>` worker with independent JobObject,
// EcoQoS/priority tuning, per-tunnel concurrency semaphore, EWMA RTT/jitter + live stream outcome tracking,
// chronic slow-lane eviction signaling, and graceful drain.
type TunnelInstance struct {
	id   string
	port uint16
	addr string
	cfg  Config
	deps SupervisorDeps

	logger  *EventLogger
	metrics *MetricsEmitter
	guard   *GitHubGuard

	maxStreams           int
	activeStreams        atomic.Int64
	totalRouted          atomic.Uint64
	totalWANBytes        atomic.Uint64
	dialFailures         atomic.Uint64
	restarts             atomic.Int64
	lastWANBytes         atomic.Int64 // UnixNano
	healthySinceNano     atomic.Int64 // UnixNano
	lastStreamOpenedNano atomic.Int64 // UnixNano
	lastProbeOKNano      atomic.Int64 // UnixNano
	consecProbeFails     atomic.Int32
	ewmaRTTBits          atomic.Uint64
	ewmaJitterBits       atomic.Uint64
	lastRTTBits          atomic.Uint64
	prevRTTBits          atomic.Uint64
	streamErrRateBit     atomic.Uint64
	slowLaneDegraded     atomic.Bool
	draining             atomic.Bool
	pmtu576Active        atomic.Bool
	provisional          atomic.Bool
	evictionTriggered    atomic.Bool
	evictDeferLogged     atomic.Bool
	softDrainLogged      atomic.Bool
	vmReached            atomic.Bool
	generation           atomic.Uint64
	recoveryGoodProbes   atomic.Int32
	pendingEvictRes      atomic.Pointer[GuardReservation]
	bootExitCh           <-chan ChildExitResult

	stateMu       sync.RWMutex
	state         TunnelState
	lastBootMS    int64
	bootRetries   int
	wanRemote     string
	slowLaneSince time.Time
	onVMReached   func()
	wakeSignalFn  func() <-chan struct{}

	outcomesMu sync.Mutex
	outcomes   []attributableOutcome

	evictCh chan string

	childMu    sync.Mutex
	job        ProcessJob
	cmd        *exec.Cmd
	ring       *StderrRingBuffer
	waitDoneCh chan struct{}
	pid        atomic.Int64
}

// NewTunnelInstance creates a dedicated upstream tunnel worker bound to cfg.GHHost:port.
func NewTunnelInstance(
	id string,
	port uint16,
	cfg Config,
	deps SupervisorDeps,
	logger *EventLogger,
	metrics *MetricsEmitter,
	guard *GitHubGuard,
) *TunnelInstance {
	capPer := cfg.PerTunnelMaxConns
	if capPer < 1 {
		capPer = DefaultPerTunnelMaxConns
	}
	ti := &TunnelInstance{
		id:         id,
		port:       port,
		addr:       cfg.GHAddrForPort(port),
		cfg:        cfg,
		deps:       deps,
		logger:     logger,
		metrics:    metrics,
		guard:      guard,
		maxStreams: capPer,
		state:      TunnelStarting,
		evictCh:    make(chan string, 1),
	}
	ti.ewmaRTTBits.Store(math.Float64bits(350.0))
	ti.ewmaJitterBits.Store(math.Float64bits(0.0))
	ti.lastRTTBits.Store(math.Float64bits(0.0))
	ti.prevRTTBits.Store(math.Float64bits(0.0))
	ti.streamErrRateBit.Store(math.Float64bits(0.0))
	return ti
}

func (t *TunnelInstance) ID() string   { return t.id }
func (t *TunnelInstance) Port() uint16 { return t.port }
func (t *TunnelInstance) Addr() string { return t.addr }

// SetOnVMReached registers an optional callback fired once a real E2E SOCKS5 handshake succeeds
// through this worker (proving the Codespace VM has woken to Available).
func (t *TunnelInstance) SetOnVMReached(fn func()) {
	t.stateMu.Lock()
	t.onVMReached = fn
	t.stateMu.Unlock()
}

// SetWakeSignalFn registers an optional broadcast wake channel provider used to interrupt
// BootQualityRetryDelay sleeps immediately when the OS wakes or network interfaces change.
func (t *TunnelInstance) SetWakeSignalFn(fn func() <-chan struct{}) {
	t.stateMu.Lock()
	t.wakeSignalFn = fn
	t.stateMu.Unlock()
}

func (t *TunnelInstance) currentWakeSignal() <-chan struct{} {
	t.stateMu.RLock()
	fn := t.wakeSignalFn
	t.stateMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// Generation returns the monotonically increasing boot/promotion generation for this worker.
func (t *TunnelInstance) Generation() uint64 {
	if t == nil {
		return 0
	}
	return t.generation.Load()
}

// SetPendingEvictReservation attaches an atomic GuardReservation held before worker drain.
func (t *TunnelInstance) SetPendingEvictReservation(res *GuardReservation) {
	if t == nil {
		return
	}
	if prev := t.pendingEvictRes.Swap(res); prev != nil && prev != res {
		prev.RefundIfUncommitted("replaced_pending_reservation")
	}
}

// TakePendingEvictReservation atomically consumes and returns any pending GuardReservation.
func (t *TunnelInstance) TakePendingEvictReservation() *GuardReservation {
	if t == nil {
		return nil
	}
	return t.pendingEvictRes.Swap(nil)
}

func (t *TunnelInstance) takeBootExitCh() <-chan ChildExitResult {
	t.childMu.Lock()
	ch := t.bootExitCh
	t.bootExitCh = nil
	t.childMu.Unlock()
	return ch
}

// HasReachedVM reports whether this worker has proven the Codespace VM reachable via SOCKS5.
func (t *TunnelInstance) HasReachedVM() bool {
	return t.vmReached.Load()
}

func (t *TunnelInstance) State() TunnelState {
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	return t.state
}

// IsSlowLaneDegraded reports whether this worker has been flagged as trapped in a chronic slow 5-tuple lane.
func (t *TunnelInstance) IsSlowLaneDegraded() bool {
	return t.slowLaneDegraded.Load()
}

// SetSlowLaneDegraded marks or clears the chronic slow-lane degradation flag on this worker.
func (t *TunnelInstance) SetSlowLaneDegraded(degraded bool) {
	prev := t.slowLaneDegraded.Swap(degraded)
	if prev != degraded && t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id":          t.id,
			"port":               t.port,
			"event":              "slow_lane_flag_change",
			"slow_lane_degraded": degraded,
		})
	}
}

// IsEvictionTriggered reports whether a destructive slow-lane DrainAndClose reroll has already been signaled.
func (t *TunnelInstance) IsEvictionTriggered() bool {
	return t.evictionTriggered.Load()
}

// MarkEvictionTriggered atomically claims the single destructive eviction signal for this slow-lane episode.
func (t *TunnelInstance) MarkEvictionTriggered() bool {
	return t.evictionTriggered.CompareAndSwap(false, true)
}

// MarkEvictDeferLogged returns true once per slow-lane deferral episode so deferred logs don't spam.
func (t *TunnelInstance) MarkEvictDeferLogged() bool {
	return t.evictDeferLogged.CompareAndSwap(false, true)
}

// MarkSoftDrainLogged returns true once per slow-lane soft-drain shielding episode so logs don't spam.
func (t *TunnelInstance) MarkSoftDrainLogged() bool {
	return t.softDrainLogged.CompareAndSwap(false, true)
}

// ResetEvictionState clears pending eviction/deferral/soft-drain markers after recovery or worker restart.
func (t *TunnelInstance) ResetEvictionState() {
	t.evictionTriggered.Store(false)
	t.evictDeferLogged.Store(false)
	t.softDrainLogged.Store(false)
}

// TriggerEviction signals this worker's monitor loop to drain active streams and reroll via GitHubGuard.
func (t *TunnelInstance) TriggerEviction(reason string) bool {
	select {
	case t.evictCh <- reason:
		return true
	default:
		return false
	}
}

func (t *TunnelInstance) drainEvictSignal() {
	for {
		select {
		case <-t.evictCh:
		default:
			return
		}
	}
}

// IsProvisional reports whether this worker was provisionally admitted under slow-link boot tolerance.
func (t *TunnelInstance) IsProvisional() bool {
	if t == nil {
		return false
	}
	return t.provisional.Load()
}

// PMTU576Active reports whether this worker is using adaptive 8 KiB copy buffer step-down
// (either from a known PMTU=576 relay VIP or dynamic mid-session step-down).
func (t *TunnelInstance) PMTU576Active() bool {
	if t == nil {
		return false
	}
	return t.pmtu576Active.Load()
}

// SetPMTU576Active atomically sets whether this worker uses adaptive 8 KiB PMTU=576 framing.
func (t *TunnelInstance) SetPMTU576Active(active bool, reason string) {
	if t == nil {
		return
	}
	prev := t.pmtu576Active.Swap(active)
	if prev != active && t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id":      t.id,
			"port":           t.port,
			"event":          "pmtu576_change",
			"pmtu576_active": active,
			"reason":         reason,
		})
	}
}

// MaybeEnableDynamicPMTU576 checks runtime RTT/jitter/attributable-error signals and enables
// adaptive 8 KiB framing mid-session when ShouldEnableDynamicPMTU576 triggers.
func (t *TunnelInstance) MaybeEnableDynamicPMTU576(baselineMS float64) bool {
	return t.maybeEnableDynamicPMTU576At(time.Now(), baselineMS)
}

func (t *TunnelInstance) maybeEnableDynamicPMTU576At(now time.Time, baselineMS float64) bool {
	if t == nil || !t.cfg.PMTU576SafeMode {
		return false
	}
	if t.pmtu576Active.Load() {
		return false
	}
	ewmaRTT := t.EWMARTTMS()
	ewmaJitter := t.EWMAJitterMS()
	recentErrs := t.AttributableErrorsInWindow(now)
	if !ShouldEnableDynamicPMTU576(ewmaRTT, ewmaJitter, baselineMS, recentErrs) {
		return false
	}
	if !t.pmtu576Active.CompareAndSwap(false, true) {
		return false
	}
	if t.logger != nil {
		t.stateMu.RLock()
		wan := t.wanRemote
		t.stateMu.RUnlock()
		t.logger.Log("WORKER_PMTU576_DYNAMIC_ENABLED", map[string]any{
			"tunnel_id":            t.id,
			"port":                 t.port,
			"wan_remote":           wan,
			"ewma_rtt_ms":          round2(ewmaRTT),
			"ewma_jitter_ms":       round2(ewmaJitter),
			"underlay_baseline_ms": round2(baselineMS),
			"recent_attr_errors":   recentErrs,
		})
	}
	if t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id":          t.id,
			"port":               t.port,
			"event":              "pmtu576_dynamic_enabled",
			"pmtu576_active":     true,
			"ewma_rtt_ms":        round2(ewmaRTT),
			"ewma_jitter_ms":     round2(ewmaJitter),
			"recent_attr_errors": recentErrs,
		})
	}
	return true
}

// SetWANRemote updates the observed WAN remote endpoint and recalculates PMTU576Active.
func (t *TunnelInstance) SetWANRemote(wan string) {
	active := t.cfg.PMTU576SafeMode && IsPMTU576RelayIPWithExtra(wan, t.cfg.PMTU576ExtraRelays)
	t.stateMu.Lock()
	t.wanRemote = wan
	t.stateMu.Unlock()
	t.pmtu576Active.Store(active)
}

func (t *TunnelInstance) setState(next TunnelState) {
	t.stateMu.Lock()
	prev := t.state
	t.state = next
	if next == TunnelDraining || next == TunnelDead {
		t.draining.Store(true)
	} else {
		t.draining.Store(false)
	}
	if next == TunnelStarting || next == TunnelDead {
		t.slowLaneSince = time.Time{}
	}
	t.stateMu.Unlock()
	if next == TunnelHealthy {
		if prev != TunnelHealthy || t.healthySinceNano.Load() == 0 {
			t.healthySinceNano.Store(time.Now().UnixNano())
		}
	} else {
		t.healthySinceNano.Store(0)
	}
	if next == TunnelStarting || next == TunnelDead {
		t.slowLaneDegraded.Store(false)
		t.provisional.Store(false)
		t.lastStreamOpenedNano.Store(0)
		t.lastProbeOKNano.Store(0)
		t.consecProbeFails.Store(0)
		t.prevRTTBits.Store(0)
		t.ResetEvictionState()
		t.ResetAttributableOutcomes()
	}
	if prev != next && t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id": t.id,
			"port":      t.port,
			"event":     "state_change",
			"from":      string(prev),
			"to":        string(next),
		})
	}
}

// EWMARTTMS returns the smoothed EWMA RTT in milliseconds for weighted routing decisions.
func (t *TunnelInstance) EWMARTTMS() float64 {
	return math.Float64frombits(t.ewmaRTTBits.Load())
}

// EWMAJitterMS returns the smoothed EWMA jitter (consecutive RTT delta) in milliseconds.
func (t *TunnelInstance) EWMAJitterMS() float64 {
	return math.Float64frombits(t.ewmaJitterBits.Load())
}

// StreamErrorRate returns the exponentially smoothed live per-stream error rate in [0, 1].
func (t *TunnelInstance) StreamErrorRate() float64 {
	return math.Float64frombits(t.streamErrRateBit.Load())
}

// Rho computes this worker's baseline-normalized relative overhead EWMA_RTT / max(baselineMS, 50ms).
func (t *TunnelInstance) Rho(baselineMS float64) float64 {
	return ComputeRelativeOverhead(t.EWMARTTMS(), baselineMS)
}

// RecordRTT updates the EWMA RTT estimator (alpha=0.25) and EWMA jitter estimator (alpha=0.25).
func (t *TunnelInstance) RecordRTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms <= 0 {
		ms = 1.0
	}
	prevSample := math.Float64frombits(t.lastRTTBits.Swap(math.Float64bits(ms)))
	if prevSample > 0 {
		t.prevRTTBits.Store(math.Float64bits(prevSample))
		delta := math.Abs(ms - prevSample)
		for {
			oldJBits := t.ewmaJitterBits.Load()
			oldJ := math.Float64frombits(oldJBits)
			nextJ := 0.75*oldJ + 0.25*delta
			if t.ewmaJitterBits.CompareAndSwap(oldJBits, math.Float64bits(nextJ)) {
				break
			}
		}
	}
	for {
		oldBits := t.ewmaRTTBits.Load()
		oldVal := math.Float64frombits(oldBits)
		nextVal := 0.75*oldVal + 0.25*ms
		if oldVal <= 0 {
			nextVal = ms
		}
		if t.ewmaRTTBits.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
			break
		}
	}
}

// NoteRecoveryProbe tracks consecutive clean probe samples (< 550ms or rho <= 2.5)
// so transient single-probe blips do not prematurely clear SlowLaneDegraded.
func (t *TunnelInstance) NoteRecoveryProbe(sampleMS, baselineMS float64) {
	rho := ComputeRelativeOverhead(sampleMS, baselineMS)
	if sampleMS < 550.0 || rho <= 2.5 {
		t.recoveryGoodProbes.Add(1)
	} else {
		t.recoveryGoodProbes.Store(0)
	}
}

// HasConsecutiveRecoveryProbes reports whether >= 2 consecutive good probes have been observed.
func (t *TunnelInstance) HasConsecutiveRecoveryProbes() bool {
	return t.recoveryGoodProbes.Load() >= 2
}

// SetEWMARTT directly initializes the EWMA RTT (used after fresh boot qualification or deterministic tests).
func (t *TunnelInstance) SetEWMARTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms <= 0 {
		ms = 1.0
	}
	t.ewmaRTTBits.Store(math.Float64bits(ms))
	t.lastRTTBits.Store(math.Float64bits(ms))
	t.prevRTTBits.Store(0)
	if ms < 550.0 {
		t.recoveryGoodProbes.Store(2)
	} else {
		t.recoveryGoodProbes.Store(0)
	}
}

// RecordAttributableOutcome updates the worker's EWMA stream error rate and appends to the
// rolling 60s attributable outcome window. StreamErrClientCancel is strictly ignored so local
// browser aborts / context cancellations never poison worker health.
func (t *TunnelInstance) RecordAttributableOutcome(now time.Time, success bool, errClass StreamErrorClass) {
	if t == nil {
		return
	}
	if errClass == StreamErrClientCancel {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	if success {
		for {
			oldBits := t.streamErrRateBit.Load()
			oldVal := math.Float64frombits(oldBits)
			nextVal := 0.85 * oldVal
			if nextVal < 0.0001 {
				nextVal = 0.0
			}
			if t.streamErrRateBit.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
				break
			}
		}
	} else {
		for {
			oldBits := t.streamErrRateBit.Load()
			oldVal := math.Float64frombits(oldBits)
			nextVal := 0.85*oldVal + 0.15
			if nextVal > 1.0 {
				nextVal = 1.0
			}
			if t.streamErrRateBit.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
				break
			}
		}
	}
	cutoff := now.Add(-attributableOutcomeWindow)
	t.outcomesMu.Lock()
	t.pruneOutcomesLocked(cutoff)
	t.outcomes = append(t.outcomes, attributableOutcome{
		at:       now,
		success:  success,
		errClass: errClass,
	})
	t.outcomesMu.Unlock()
}

func (t *TunnelInstance) pruneOutcomesLocked(cutoff time.Time) {
	if len(t.outcomes) == 0 {
		return
	}
	n := 0
	for _, o := range t.outcomes {
		if !o.at.Before(cutoff) {
			t.outcomes[n] = o
			n++
		}
	}
	t.outcomes = t.outcomes[:n]
}

// AttributableOutcomeCount returns the number of attributable stream outcomes recorded within the rolling 60s window.
func (t *TunnelInstance) AttributableOutcomeCount(now time.Time) int {
	if t == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-attributableOutcomeWindow)
	t.outcomesMu.Lock()
	defer t.outcomesMu.Unlock()
	t.pruneOutcomesLocked(cutoff)
	return len(t.outcomes)
}

// AttributableErrorsInWindow returns the number of attributable stream failures within the rolling 60s window.
func (t *TunnelInstance) AttributableErrorsInWindow(now time.Time) int {
	if t == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-attributableOutcomeWindow)
	t.outcomesMu.Lock()
	defer t.outcomesMu.Unlock()
	t.pruneOutcomesLocked(cutoff)
	errs := 0
	for _, o := range t.outcomes {
		if !o.success {
			errs++
		}
	}
	return errs
}

// ResetAttributableOutcomes clears the rolling 60s attributable outcome window (on boot, gen bump, or wake).
func (t *TunnelInstance) ResetAttributableOutcomes() {
	if t == nil {
		return
	}
	t.outcomesMu.Lock()
	t.outcomes = t.outcomes[:0]
	t.outcomesMu.Unlock()
}

// RecordStreamSuccess updates the live per-stream error rate downward without waiting for the 25s probe tick.
func (t *TunnelInstance) RecordStreamSuccess() {
	t.RecordAttributableOutcome(time.Now(), true, StreamErrNone)
}

// RecordStreamError updates the live per-stream error rate upward immediately on dial/stream failure.
func (t *TunnelInstance) RecordStreamError() {
	t.RecordAttributableOutcome(time.Now(), false, StreamErrUpstreamReset)
}

// RecordWANBytes records verified bidirectional WAN activity on this tunnel worker.
func (t *TunnelInstance) RecordWANBytes(n uint64) {
	t.RecordWANBytesAt(n, time.Now())
}

// RecordWANBytesAt records verified WAN byte progress at a caller-supplied timestamp (used in deterministic tests).
func (t *TunnelInstance) RecordWANBytesAt(n uint64, at time.Time) {
	if n > 0 {
		t.totalWANBytes.Add(n)
		t.lastWANBytes.Store(at.UnixNano())
	}
}

// TotalWANBytes returns the cumulative verified WAN bytes transferred through this worker.
func (t *TunnelInstance) TotalWANBytes() uint64 {
	return t.totalWANBytes.Load()
}

// ActiveConns returns the current number of active multiplexed streams routed through this worker.
func (t *TunnelInstance) ActiveConns() int64 {
	return t.activeStreams.Load()
}

// LastWANBytesAt returns the most recent verified WAN progress timestamp on this worker.
func (t *TunnelInstance) LastWANBytesAt() time.Time {
	ns := t.lastWANBytes.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// HealthySince returns when this worker last entered TunnelHealthy (zero if not currently healthy).
func (t *TunnelInstance) HealthySince() time.Time {
	ns := t.healthySinceNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// LastStreamOpenedAt returns when the most recent stream slot was acquired on this worker.
func (t *TunnelInstance) LastStreamOpenedAt() time.Time {
	ns := t.lastStreamOpenedNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// IsActivelyFlowing reports whether this worker has live streams that saw verified WAN progress
// (or cold-start stream open) within livenessWindow and a low stream error rate (< maxErrRate).
func (t *TunnelInstance) IsActivelyFlowing(now time.Time, livenessWindow time.Duration, maxErrRate float64) bool {
	if t.activeStreams.Load() <= 0 {
		return false
	}
	if livenessWindow <= 0 {
		livenessWindow = DefaultActiveStreamLivenessWindow
	}
	if maxErrRate <= 0 {
		maxErrRate = DefaultActiveStreamMaxErrRate
	}
	if t.StreamErrorRate() >= maxErrRate {
		return false
	}
	lastWAN := t.LastWANBytesAt()
	if !lastWAN.IsZero() {
		return now.Sub(lastWAN) <= livenessWindow
	}
	opened := t.LastStreamOpenedAt()
	if !opened.IsZero() {
		return now.Sub(opened) <= livenessWindow
	}
	return false
}

// RecordProbeSuccess marks a passing end-to-end tunnel probe at `at`, clears consecutive probe failures,
// and decays stale StreamErrorRate exponentially by DefaultProbeErrorDecayFactor (0.85, floor < 0.005 -> 0.0).
func (t *TunnelInstance) RecordProbeSuccess(at time.Time) {
	if at.IsZero() {
		at = time.Now()
	}
	t.lastProbeOKNano.Store(at.UnixNano())
	t.consecProbeFails.Store(0)
	for {
		oldBits := t.streamErrRateBit.Load()
		oldVal := math.Float64frombits(oldBits)
		if oldVal == 0 {
			break
		}
		nextVal := oldVal * DefaultProbeErrorDecayFactor
		if nextVal < DefaultProbeErrorDecayFloor {
			nextVal = 0.0
		}
		if t.streamErrRateBit.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
			break
		}
	}
}

// RecordProbeFailure records an end-to-end tunnel probe failure for blackhole corroboration.
func (t *TunnelInstance) RecordProbeFailure() {
	t.consecProbeFails.Add(1)
}

// LastProbeOKAt returns the timestamp of the most recent passing E2E probe on this worker.
func (t *TunnelInstance) LastProbeOKAt() time.Time {
	ns := t.lastProbeOKNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// ConsecProbeFails returns the current count of consecutive failing E2E probes on this worker.
func (t *TunnelInstance) ConsecProbeFails() int32 {
	return t.consecProbeFails.Load()
}

// HasFreshProbeOK reports whether a passing E2E probe occurred within 2*probeInterval with 0 consecutive failures.
func (t *TunnelInstance) HasFreshProbeOK(now time.Time, probeInterval time.Duration) bool {
	if t.consecProbeFails.Load() > 0 {
		return false
	}
	lastOK := t.LastProbeOKAt()
	if lastOK.IsZero() {
		return false
	}
	if probeInterval <= 0 {
		probeInterval = DefaultProbeInterval
	}
	sinceOK := now.Sub(lastOK)
	return sinceOK >= -5*time.Second && sinceOK <= 2*probeInterval
}

// IsStreamBlackholed reports whether active streams on this worker are genuinely dead/blackholed
// (exceeding blackholeErrRate or having no verified WAN progress for >= stallWindow) so recovery overrides shield.
func (t *TunnelInstance) IsStreamBlackholed(now time.Time, stallWindow time.Duration, blackholeErrRate float64) bool {
	if t.activeStreams.Load() <= 0 {
		return false
	}
	if stallWindow <= 0 {
		stallWindow = DefaultActiveStreamStallWindow
	}
	if blackholeErrRate <= 0 {
		blackholeErrRate = DefaultBlackholeErrRate
	}
	if t.StreamErrorRate() >= blackholeErrRate {
		return true
	}
	lastWAN := t.LastWANBytesAt()
	if !lastWAN.IsZero() {
		return now.Sub(lastWAN) >= stallWindow
	}
	opened := t.LastStreamOpenedAt()
	if !opened.IsZero() {
		return now.Sub(opened) >= stallWindow
	}
	return false
}

// IsStreamBlackholedCorroborated requires tunnel-level corroboration before overriding ActiveStreamShield:
// if E2E probes are running, a fresh passing probe with 0 consecutive probe failures refutes tunnel-wide
// blackholing (e.g., idle HTTP/2 keepalives or partial app-only destination failures). When no probe has
// ever completed (LastProbeOKAt().IsZero()), it falls back to IsStreamBlackholed for synthetic unit tests.
func (t *TunnelInstance) IsStreamBlackholedCorroborated(
	now time.Time,
	stallWindow time.Duration,
	blackholeErrRate float64,
	probeInterval time.Duration,
) bool {
	if !t.IsStreamBlackholed(now, stallWindow, blackholeErrRate) {
		return false
	}
	if t.consecProbeFails.Load() > 0 {
		return true
	}
	if t.lastProbeOKNano.Load() == 0 {
		return true
	}
	return !t.HasFreshProbeOK(now, probeInterval)
}

// IsRecoveringFromSpike reports whether recent raw RTT probes have dropped cleanly below 2/3 of absFloorMS
// (< 600ms at default 900ms) while EWMA RTT is still elevated solely due to spike decay inertia.
func (t *TunnelInstance) IsRecoveringFromSpike(absFloorMS float64) bool {
	if absFloorMS <= 0 {
		absFloorMS = float64(DefaultSlowLaneAbsoluteFloor.Milliseconds())
	}
	strictCeiling := absFloorMS * (2.0 / 3.0)
	prev := math.Float64frombits(t.prevRTTBits.Load())
	last := math.Float64frombits(t.lastRTTBits.Load())
	ewma := t.EWMARTTMS()
	// Allow normal Iranian +-20ms jitter once consecutive raw samples stay strictly below
	// 2/3 of absFloorMS (< 600ms at 900ms), while still rejecting sawtooth dips (e.g. 850/800/1800ms).
	return prev > 0 && last > 0 && last < strictCeiling && last < ewma && (last <= prev || prev < strictCeiling)
}

// TryAcquireSlot non-blockingly claims one per-tunnel stream slot up to nominal PerTunnelMaxConns.
func (t *TunnelInstance) TryAcquireSlot() bool {
	return t.TryAcquireSlotWithCap(t.maxStreams)
}

// TryAcquireSlotWithCap non-blockingly claims one stream slot if activeStreams < capLimit.
// Used by TunnelPool.AcquireEndpoint to allow surviving healthy worker(s) to burst up to MaxActiveConns
// during peer startup/degradation/slow-lane-eviction without artificial no_healthy_tunnel drops.
func (t *TunnelInstance) TryAcquireSlotWithCap(capLimit int) bool {
	if capLimit < 1 {
		return false
	}
	for {
		cur := t.activeStreams.Load()
		if cur >= int64(capLimit) {
			return false
		}
		if t.activeStreams.CompareAndSwap(cur, cur+1) {
			t.totalRouted.Add(1)
			t.lastStreamOpenedNano.Store(time.Now().UnixNano())
			return true
		}
	}
}

// TryAcquireSlotForGen non-blockingly claims one stream slot strictly for expectedGen when the
// worker is TunnelHealthy, not draining, and not slow-lane degraded. Re-checks all invariants
// after CAS and rolls back on any concurrent transition race.
func (t *TunnelInstance) TryAcquireSlotForGen(capLimit int, expectedGen uint64) bool {
	if t == nil || capLimit < 1 {
		return false
	}
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	if t.state != TunnelHealthy || t.draining.Load() || t.slowLaneDegraded.Load() || t.generation.Load() != expectedGen {
		return false
	}
	for {
		cur := t.activeStreams.Load()
		if cur >= int64(capLimit) {
			return false
		}
		if t.activeStreams.CompareAndSwap(cur, cur+1) {
			if t.state != TunnelHealthy || t.draining.Load() || t.slowLaneDegraded.Load() || t.generation.Load() != expectedGen {
				for {
					c := t.activeStreams.Load()
					if c <= 0 || t.activeStreams.CompareAndSwap(c, c-1) {
						break
					}
				}
				return false
			}
			t.totalRouted.Add(1)
			t.lastStreamOpenedNano.Store(time.Now().UnixNano())
			return true
		}
	}
}

// tryAcquireSlotForGenAllowDegraded claims a spillover slot on a healthy-slow or degraded worker
// while strictly blocking TunnelStarting, TunnelDraining, TunnelDead, draining, and stale-gen workers.
func (t *TunnelInstance) tryAcquireSlotForGenAllowDegraded(capLimit int, expectedGen uint64) bool {
	if t == nil || capLimit < 1 {
		return false
	}
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	if (t.state != TunnelHealthy && t.state != TunnelDegraded) || t.draining.Load() || t.generation.Load() != expectedGen {
		return false
	}
	for {
		cur := t.activeStreams.Load()
		if cur >= int64(capLimit) {
			return false
		}
		if t.activeStreams.CompareAndSwap(cur, cur+1) {
			if (t.state != TunnelHealthy && t.state != TunnelDegraded) || t.draining.Load() || t.generation.Load() != expectedGen {
				for {
					c := t.activeStreams.Load()
					if c <= 0 || t.activeStreams.CompareAndSwap(c, c-1) {
						break
					}
				}
				return false
			}
			t.totalRouted.Add(1)
			t.lastStreamOpenedNano.Store(time.Now().UnixNano())
			return true
		}
	}
}

// ReleaseSlot frees one per-tunnel stream slot.
func (t *TunnelInstance) ReleaseSlot() {
	for {
		cur := t.activeStreams.Load()
		if cur <= 0 {
			return
		}
		if t.activeStreams.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// ReleaseSlotForGen frees one per-tunnel stream slot ONLY if the worker is still on gen,
// ensuring late releases from a previous generation never corrupt a new generation's activeStreams.
func (t *TunnelInstance) ReleaseSlotForGen(gen uint64) {
	if t == nil {
		return
	}
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	if t.generation.Load() != gen {
		return
	}
	for {
		if t.generation.Load() != gen {
			return
		}
		cur := t.activeStreams.Load()
		if cur <= 0 {
			return
		}
		if t.activeStreams.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// QualityScore returns the multi-metric normalized lane quality score (lower is better),
// combining relative overhead rho_i, normalized jitter, live stream error rate, and saturation load ratio.
func (t *TunnelInstance) QualityScore(baselineMS float64) float64 {
	denom := baselineMS
	if denom < 50.0 {
		denom = 50.0
	}
	rho := t.Rho(denom)
	jitterNorm := t.EWMAJitterMS() / denom
	errRate := t.StreamErrorRate()
	capLimit := t.maxStreams
	if capLimit < 1 {
		capLimit = DefaultPerTunnelMaxConns
	}
	loadRatio := float64(t.activeStreams.Load()) / float64(capLimit)
	if loadRatio < 0 {
		loadRatio = 0
	} else if loadRatio > 1.0 {
		loadRatio = 1.0
	}
	score := rho + 0.35*jitterNorm + 8.0*errRate + 0.15*loadRatio
	if t.IsSlowLaneDegraded() || t.State() == TunnelDegraded {
		score += 4.0
	}
	return score
}

// RoutingScore computes the Power-of-Two-Choices weighted cost: (active + 1) * (ewmaRTT + 50ms) * penalty.
func (t *TunnelInstance) RoutingScore() float64 {
	active := float64(t.activeStreams.Load())
	if active < 0 {
		active = 0
	}
	rtt := t.EWMARTTMS()
	if rtt < 1.0 {
		rtt = 1.0
	}
	errPenalty := 1.0 + 2.0*t.StreamErrorRate()
	penalty := errPenalty
	if t.State() == TunnelDegraded || t.IsSlowLaneDegraded() {
		penalty *= 4.0
	}
	return (active + 1.0) * (rtt + 50.0) * penalty
}

// NormalizedRoutingScore computes the v6.3 baseline-normalized load-aware routing cost.
func (t *TunnelInstance) NormalizedRoutingScore(baselineMS float64) float64 {
	active := float64(t.activeStreams.Load())
	if active < 0 {
		active = 0
	}
	return (active + 1.0) * t.QualityScore(baselineMS)
}

// LastStderrTail returns the trailing stderr captured from this worker's gh/ssh child.
func (t *TunnelInstance) LastStderrTail(maxBytes int) string {
	t.childMu.Lock()
	ring := t.ring
	t.childMu.Unlock()
	if ring == nil {
		return ""
	}
	return ring.Tail(maxBytes)
}

// Snapshot returns a point-in-time telemetry view of this worker.
func (t *TunnelInstance) Snapshot() TunnelSnapshot {
	return t.SnapshotWithBaseline(t.cfg.UnderlayBaselineMS)
}

// SnapshotWithBaseline returns a point-in-time telemetry view including baseline-normalized rho.
func (t *TunnelInstance) SnapshotWithBaseline(baselineMS float64) TunnelSnapshot {
	t.stateMu.RLock()
	st := t.state
	lb := t.lastBootMS
	br := t.bootRetries
	wan := t.wanRemote
	t.stateMu.RUnlock()
	pmtu576 := t.pmtu576Active.Load()
	return TunnelSnapshot{
		ID:               t.id,
		Port:             t.port,
		Addr:             t.addr,
		State:            st,
		SlowLaneDegraded: t.slowLaneDegraded.Load(),
		PID:              t.pid.Load(),
		WANRemote:        wan,
		PMTU576Active:    pmtu576,
		ActiveStreams:    t.activeStreams.Load(),
		MaxStreams:       t.maxStreams,
		EWMARTTMS:        round2(t.EWMARTTMS()),
		EWMAJitterMS:     round2(t.EWMAJitterMS()),
		RelativeRho:      round2(t.Rho(baselineMS)),
		StreamErrorRate:  round2(t.StreamErrorRate()),
		TotalRouted:      t.totalRouted.Load(),
		DialFailures:     t.dialFailures.Load(),
		BootRetries:      br,
		Restarts:         t.restarts.Load(),
		LastBootMS:       lb,
	}
}

// BootAndQualify boots this worker's gh codespace ssh child (respecting GitHubGuard),
// tunes EcoQoS/priority across its full process tree, and passes it through the Two-Stage
// 5-Tuple Fast-Lane Boot Gate before marking it TunnelHealthy.
// BootAndQualify launches the upstream ssh -D child process, waits for readiness, and qualifies the lane.
func (t *TunnelInstance) BootAndQualify(
	ctx context.Context,
	peerMedianFn func(excludeID string) float64,
	underlayBaselineFn func() float64,
) (<-chan ChildExitResult, BootQualityReport, BootProbeMetrics, error) {
	return t.BootAndQualifyWithReservation(ctx, nil, peerMedianFn, underlayBaselineFn)
}

// BootAndQualifyWithReservation executes BootAndQualify using a pre-held atomic GuardReservation
// (or acquires GuardClassRecovery on demand), committing ONLY once cmd.Start() succeeds and
// refunding strictly pre-network if NewJob/StartChild fails or ctx cancels before spawn.
func (t *TunnelInstance) BootAndQualifyWithReservation(
	ctx context.Context,
	initialRes *GuardReservation,
	peerMedianFn func(excludeID string) float64,
	underlayBaselineFn func() float64,
) (<-chan ChildExitResult, BootQualityReport, BootProbeMetrics, error) {
	t.setState(TunnelStarting)
	t.drainEvictSignal()
	workerCfg := t.cfg
	workerCfg.GHPort = t.port

	res := initialRes
	defer func() {
		if res != nil && !res.IsCommitted() {
			res.RefundPreNetwork("boot_aborted_pre_spawn")
		}
	}()

	qualityRetries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, BootQualityReport{}, BootProbeMetrics{}, err
		}
		if res == nil && t.guard != nil {
			var err error
			res, err = t.guard.ReserveBlocking(ctx, "tunnel_boot:"+t.id, GuardClassRecovery)
			if err != nil {
				return nil, BootQualityReport{}, BootProbeMetrics{}, err
			}
		}
		opID := ""
		if res != nil {
			opID = res.OperationID
		}

		bootStart := time.Now()
		exitCh, err := t.spawnChild(ctx, workerCfg, res)
		if err != nil {
			if res != nil && !res.IsCommitted() {
				res.RefundPreNetwork("spawn_failed_pre_network")
			}
			res = nil
			if t.guard != nil {
				t.guard.RecordFailureWithOp(err.Error(), opID)
			}
			return nil, BootQualityReport{}, BootProbeMetrics{}, err
		}
		// cmd.Start() succeeded and res is now permanently committed; clear local handle before retries.
		res = nil

		bootMetrics, earlyExit, probeErr := WaitForTunnelReadyDetailed(
			ctx,
			exitCh,
			t.addr,
			workerCfg.ProbeTarget,
			workerCfg.BootTimeout,
			workerCfg.ProbeTimeout,
			t.deps.BootPollDelay,
			t.deps.ProbeFunc,
		)
		if probeErr != nil {
			tail := t.LastStderrTail(2048)
			if earlyExit != nil && earlyExit.StderrTail != "" {
				tail = earlyExit.StderrTail
			}
			t.TeardownChild()
			if t.guard != nil && ctx.Err() == nil {
				t.guard.RecordFailureWithOp(tail, opID)
			}
			if earlyExit != nil && t.logger != nil {
				t.logger.Log("WORKER_BOOT_EXIT", map[string]any{
					"tunnel_id":    t.id,
					"port":         t.port,
					"operation_id": opID,
					"exit_code":    earlyExit.ExitCode,
					"stderr_tail":  tail,
				})
			}
			if fatalErr := ClassifyPermanentBootError(tail); fatalErr != nil && ctx.Err() == nil {
				if t.logger != nil {
					t.logger.Log("FATAL_BOOT_ERROR", map[string]any{
						"tunnel_id":    t.id,
						"port":         t.port,
						"operation_id": opID,
						"code":         fatalErr.Code,
						"message":      fatalErr.Message,
						"stderr_tail":  tail,
					})
				}
				return nil, BootQualityReport{}, BootProbeMetrics{}, fatalErr
			}
			return nil, BootQualityReport{}, BootProbeMetrics{}, probeErr
		}

		t.vmReached.Store(true)
		t.stateMu.RLock()
		vmCB := t.onVMReached
		t.stateMu.RUnlock()
		if vmCB != nil {
			vmCB()
		}

		ghPID := uint32(t.pid.Load())
		if t.deps.TuneProcessTree != nil {
			_ = t.deps.TuneProcessTree(int(ghPID))
		}

		// Stage 1 + Stage 2 Fast-Lane Qualification (Stage 2 WP-3: multi-sample quorum).
		rtts := []time.Duration{bootMetrics.InitialRTT}
		maxObsRTT := bootMetrics.InitialRTT
		failures := 0
		minSuccess := workerCfg.BootQualitySamples
		if minSuccess > 1 {
			maxAttempts := DefaultBootProbeMaxAttempts
			if maxAttempts < minSuccess {
				maxAttempts = minSuccess
			}
			for attemptIdx := 1; attemptIdx < maxAttempts && len(rtts) < minSuccess; attemptIdx++ {
				if d := t.deps.BootQualitySampleDelay; d > 0 {
					tm := time.NewTimer(d)
					select {
					case <-ctx.Done():
						tm.Stop()
						t.TeardownChild()
						return nil, BootQualityReport{}, BootProbeMetrics{}, ctx.Err()
					case res := <-exitCh:
						tm.Stop()
						t.TeardownChild()
						if t.guard != nil {
							t.guard.RecordFailure(res.StderrTail)
						}
						if fatalErr := ClassifyPermanentBootError(res.StderrTail); fatalErr != nil && ctx.Err() == nil {
							if t.logger != nil {
								t.logger.Log("FATAL_BOOT_ERROR", map[string]any{
									"tunnel_id":   t.id,
									"port":        t.port,
									"code":        fatalErr.Code,
									"message":     fatalErr.Message,
									"stderr_tail": res.StderrTail,
								})
							}
							return nil, BootQualityReport{}, BootProbeMetrics{}, fatalErr
						}
						return nil, BootQualityReport{}, BootProbeMetrics{}, ErrChildExitedDuringBoot
					case <-tm.C:
					}
				}
				rtt, qErr := t.deps.ProbeFunc(ctx, t.addr, workerCfg.ProbeTarget, workerCfg.ProbeTimeout)
				if qErr != nil {
					failures++
					remaining := maxAttempts - 1 - attemptIdx
					if len(rtts)+remaining < minSuccess {
						break
					}
					continue
				}
				if rtt > maxObsRTT {
					maxObsRTT = rtt
				}
				rtts = append(rtts, rtt)
			}
		}
		gateFailures := failures
		if minSuccess > 1 && len(rtts) >= minSuccess {
			gateFailures = 0
		}

		// Compute Stage 1 median RTT for Stage 2 micro-payload fast-lane shortcut.
		var stage1P50 time.Duration
		if len(rtts) > 0 {
			sortedRTTs := make([]time.Duration, len(rtts))
			copy(sortedRTTs, rtts)
			sort.Slice(sortedRTTs, func(i, j int) bool { return sortedRTTs[i] < sortedRTTs[j] })
			stage1P50 = sortedRTTs[(len(sortedRTTs)-1)/2]
		}

		// Stage 2: Micro-payload bidirectional probe (when enabled and Stage 1 achieved probe quorum).
		// Scale timeout proportionally on bufferbloated slow links (500 KB/s & 500 kbps) without
		// inflating short timeouts used by fast loopback mock tests.
		microTimeout := workerCfg.ProbeTimeout
		if microTimeout <= 0 {
			microTimeout = DefaultProbeTimeout
		}
		if maxObsRTT >= 800*time.Millisecond {
			need := 2*maxObsRTT + 4*time.Second
			if need > 25*time.Second {
				need = 25 * time.Second
			}
			if need > microTimeout {
				microTimeout = need
			}
		}
		fastLaneMax := workerCfg.BootFastLaneMaxRTT
		if fastLaneMax <= 0 {
			fastLaneMax = DefaultBootFastLaneMaxRTT
		}
		microOK := true
		var microRTT time.Duration
		if workerCfg.BootMicroPayloadCheck && gateFailures == 0 && workerCfg.BootQualitySamples > 1 {
			mpFn := t.deps.MicroPayloadProbeFunc
			if mpFn == nil {
				mpFn = ProbeSOCKS5MicroPayload
			}
			rtt1, err1 := mpFn(ctx, t.addr, workerCfg.ProbeTarget, microTimeout)
			if err1 == nil && stage1P50 <= fastLaneMax {
				microOK = true
				microRTT = rtt1
			} else {
				microSuccesses := 0
				microRTTs := make([]time.Duration, 0, DefaultBootMicroMaxAttempts)
				if err1 == nil {
					microSuccesses = 1
					microRTTs = append(microRTTs, rtt1)
				}
				for mpAttempt := 1; mpAttempt < DefaultBootMicroMaxAttempts && microSuccesses < DefaultBootMicroMinSuccess; mpAttempt++ {
					if ctx.Err() != nil {
						break
					}
					remaining := DefaultBootMicroMaxAttempts - mpAttempt
					if microSuccesses+remaining < DefaultBootMicroMinSuccess {
						break
					}
					mRTT, mErr := mpFn(ctx, t.addr, workerCfg.ProbeTarget, microTimeout)
					if mErr == nil {
						microSuccesses++
						microRTTs = append(microRTTs, mRTT)
					}
				}
				if microSuccesses >= DefaultBootMicroMinSuccess {
					microOK = true
					sort.Slice(microRTTs, func(i, j int) bool { return microRTTs[i] < microRTTs[j] })
					microRTT = microRTTs[(len(microRTTs)-1)/2]
				} else {
					microOK = false
				}
			}
		}

		// Compute bootDuration AFTER Stage 1+2 qualification probes (fixes v5 pid14300 timing bug).
		bootDuration := time.Since(bootStart)

		var peerMedian float64
		if peerMedianFn != nil {
			peerMedian = peerMedianFn(t.id)
		}
		var underlayRaw float64
		if underlayBaselineFn != nil {
			underlayRaw = underlayBaselineFn()
		}
		qRep := EvaluateFastLaneGateNormalized(workerCfg, bootDuration, rtts, gateFailures, peerMedian, underlayRaw, microOK, microRTT)
		wan := ""
		if t.deps.LookupWANRemote != nil {
			wan = t.deps.LookupWANRemote(ghPID)
		}
		pmtu576 := workerCfg.PMTU576SafeMode && IsPMTU576RelayIPWithExtra(wan, workerCfg.PMTU576ExtraRelays)

		canRetry := true
		deferReason := ""
		if !qRep.Accepted && t.guard != nil {
			if ok, why := t.guard.CanAllowNonConsuming(); !ok && why != "min_call_spacing" {
				canRetry = false
				deferReason = why
			}
		}

		soleMaxRTTMS := float64(workerCfg.SoleWorkingMaxRTT.Milliseconds())
		if soleMaxRTTMS <= 0 {
			soleMaxRTTMS = float64(DefaultSoleWorkingMaxRTT.Milliseconds())
		}
		attempt1MaxMS := float64(workerCfg.SoleAttempt1MaxRTT.Milliseconds())
		if attempt1MaxMS <= 0 {
			attempt1MaxMS = float64(DefaultSoleAttempt1MaxRTT.Milliseconds())
		}
		workingSlowLink := qRep.Failures == 0 && qRep.MicroPayloadOK && len(rtts) > 0 && IsSlowLinkLatencyReason(qRep.Reason)
		underlayCeilingMS := float64(workerCfg.SlowLaneUnderlayCeiling.Milliseconds())
		if underlayCeilingMS <= 0 {
			underlayCeilingMS = float64(DefaultSlowLaneUnderlayCeiling.Milliseconds())
		}
		underlayCongested := underlayRaw >= underlayCeilingMS
		// Attempt-1 sole-tunnel admission on bufferbloated low-speed links (500 KB/s, 500 kbps,
		// and emergency 128-256 kbps when direct underlay itself is already congested >= 800ms).
		soleWorkingTunnelAccept := !qRep.Accepted && canRetry && workingSlowLink && peerMedian <= 0 &&
			(float64(qRep.P50MS) <= attempt1MaxMS || (underlayCongested && float64(qRep.P50MS) <= soleMaxRTTMS))

		provisionalAccept, provisionalReason := ShouldProvisionalAccept(workerCfg, qRep, peerMedian, underlayRaw, qualityRetries)

		// Never tear down a live working tunnel (Failures==0 && MicroPayloadOK) when GitHubGuard
		// has no remaining API budget or is in cooldown to boot a replacement.
		if !qRep.Accepted && !soleWorkingTunnelAccept && !provisionalAccept && qualityRetries < workerCfg.BootQualityMaxRetries && (canRetry || qRep.Failures > 0 || !qRep.MicroPayloadOK) {
			qualityRetries++
			if t.logger != nil {
				t.logger.Log("BOOT_QUALITY_REJECT", map[string]any{
					"tunnel_id":        t.id,
					"port":             t.port,
					"reason":           qRep.Reason,
					"boot_duration_ms": qRep.BootDurMS,
					"p50_ms":           qRep.P50MS,
					"jitter_ms":        qRep.JitterMS,
					"peer_median_ms":   qRep.PeerMedianMS,
					"underlay_raw_ms":  qRep.UnderlayRawMS,
					"relative_rho":     qRep.RelativeRho,
					"micro_payload_ok": qRep.MicroPayloadOK,
					"quality_retry":    qualityRetries,
					"max_retries":      workerCfg.BootQualityMaxRetries,
					"gh_wan_remote":    wan,
				})
			}
			t.TeardownChild()
			_, _ = CleanTargetPorts(t.deps.PortInspector, []uint16{t.port}, 0, DefaultCleanupAllowedImages, t.logger)
			wakeCh := t.currentWakeSignal()
			retryTimer := time.NewTimer(t.deps.BootQualityRetryDelay)
			select {
			case <-ctx.Done():
				retryTimer.Stop()
				return nil, BootQualityReport{}, BootProbeMetrics{}, ctx.Err()
			case <-wakeCh:
				retryTimer.Stop()
			case <-retryTimer.C:
			}
			continue
		}

		// Strict broken-tunnel rejection: never admit dead/blackholed/unusable (>6000ms) tunnels
		// even after exhausting quality retries.
		if !qRep.Accepted && !soleWorkingTunnelAccept && !provisionalAccept {
			if qRep.Failures > 0 || !qRep.MicroPayloadOK || (len(rtts) > 0 && float64(qRep.P50MS) > soleMaxRTTMS) {
				if t.logger != nil {
					t.logger.Log("BOOT_QUALITY_REJECT_FINAL", map[string]any{
						"tunnel_id":        t.id,
						"port":             t.port,
						"reason":           qRep.Reason,
						"p50_ms":           qRep.P50MS,
						"failures":         qRep.Failures,
						"micro_payload_ok": qRep.MicroPayloadOK,
						"quality_retries":  qualityRetries,
						"gh_wan_remote":    wan,
					})
				}
				t.TeardownChild()
				_, _ = CleanTargetPorts(t.deps.PortInspector, []uint16{t.port}, 0, DefaultCleanupAllowedImages, t.logger)
				return nil, qRep, bootMetrics, fmt.Errorf("tunnel %s failed boot qualification (%s: failures=%d microOK=%v p50=%dms)",
					t.id, qRep.Reason, qRep.Failures, qRep.MicroPayloadOK, qRep.P50MS)
			}
		}

		if provisionalAccept {
			qRep.Provisional = true
			if t.logger != nil {
				t.logger.Log("BOOT_QUALITY_PROVISIONAL_ACCEPT", map[string]any{
					"tunnel_id":        t.id,
					"port":             t.port,
					"reason":           provisionalReason,
					"p50_ms":           qRep.P50MS,
					"jitter_ms":        qRep.JitterMS,
					"peer_median_ms":   qRep.PeerMedianMS,
					"underlay_raw_ms":  qRep.UnderlayRawMS,
					"relative_rho":     qRep.RelativeRho,
					"micro_payload_ms": qRep.MicroPayloadMS,
					"quality_retries":  qualityRetries,
					"gh_wan_remote":    wan,
				})
			}
		}
		if soleWorkingTunnelAccept {
			if t.logger != nil {
				t.logger.Log("BOOT_QUALITY_SOLE_ACCEPT", map[string]any{
					"tunnel_id":        t.id,
					"port":             t.port,
					"reason":           qRep.Reason,
					"p50_ms":           qRep.P50MS,
					"jitter_ms":        qRep.JitterMS,
					"underlay_raw_ms":  qRep.UnderlayRawMS,
					"relative_rho":     qRep.RelativeRho,
					"micro_payload_ms": qRep.MicroPayloadMS,
					"quality_retries":  qualityRetries,
					"gh_wan_remote":    wan,
				})
			}
		} else if !provisionalAccept && !qRep.Accepted && t.logger != nil {
			fields := map[string]any{
				"tunnel_id":        t.id,
				"port":             t.port,
				"reason":           qRep.Reason,
				"p50_ms":           qRep.P50MS,
				"underlay_raw_ms":  qRep.UnderlayRawMS,
				"relative_rho":     qRep.RelativeRho,
				"quality_retries":  qualityRetries,
				"secondary_backup": peerMedian > 0,
				"gh_wan_remote":    wan,
			}
			if !canRetry {
				fields["budget_constrained"] = true
				fields["defer_reason"] = deferReason
			}
			t.logger.Log("BOOT_QUALITY_ACCEPTED_BEST_EFFORT", fields)
		}

		if t.guard != nil {
			t.guard.RecordSuccess()
		}
		if qRep.P50MS > 0 {
			t.SetEWMARTT(time.Duration(qRep.P50MS) * time.Millisecond)
		} else if bootMetrics.InitialRTT > 0 {
			t.SetEWMARTT(bootMetrics.InitialRTT)
		}
		t.streamErrRateBit.Store(math.Float64bits(0.0))
		t.ewmaJitterBits.Store(math.Float64bits(float64(qRep.JitterMS)))
		t.slowLaneDegraded.Store(false)
		t.pmtu576Active.Store(pmtu576)
		t.ResetAttributableOutcomes()

		t.stateMu.Lock()
		t.lastBootMS = bootDuration.Milliseconds()
		t.bootRetries = qualityRetries
		t.wanRemote = wan
		t.slowLaneSince = time.Time{}
		t.generation.Add(1)
		t.activeStreams.Store(0)
		t.stateMu.Unlock()
		t.provisional.Store(provisionalAccept)
		t.setState(TunnelHealthy)

		if t.metrics != nil {
			t.metrics.Emit("tunnel", map[string]any{
				"tunnel_id":        t.id,
				"port":             t.port,
				"operation_id":     opID,
				"event":            "boot_ready",
				"boot_ms":          bootDuration.Milliseconds(),
				"p50_ms":           qRep.P50MS,
				"jitter_ms":        qRep.JitterMS,
				"underlay_raw_ms":  qRep.UnderlayRawMS,
				"relative_rho":     qRep.RelativeRho,
				"micro_payload_ok": qRep.MicroPayloadOK,
				"quality_retries":  qualityRetries,
				"wan_remote":       wan,
				"pmtu576_active":   pmtu576,
			})
		}
		return exitCh, qRep, bootMetrics, nil
	}
}

func (t *TunnelInstance) spawnChild(ctx context.Context, workerCfg Config, res *GuardReservation) (<-chan ChildExitResult, error) {
	job, err := t.deps.NewJob()
	if err != nil {
		if res != nil {
			res.RefundPreNetwork("job_create_failed")
		}
		return nil, fmt.Errorf("tunnel %s create job: %w", t.id, err)
	}
	ring := NewStderrRingBuffer(DefaultStderrRingCap, t.deps.StderrEcho)
	startTime := time.Now()
	cmd, err := t.deps.StartChild(ctx, workerCfg, ring)
	if err != nil {
		_ = job.Close()
		if res != nil {
			res.RefundPreNetwork("cmd_start_failed")
		}
		return nil, err
	}
	// Exact commit point: subprocess launched via cmd.Start(); subsequent failures keep budget committed.
	if res != nil {
		res.Commit()
	}

	childPID := int64(0)
	if cmd.Process != nil {
		childPID = int64(cmd.Process.Pid)
		if assignErr := job.Assign(cmd.Process.Pid); assignErr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = job.Close()
			return nil, fmt.Errorf("tunnel %s assign pid %d to job: %w", t.id, cmd.Process.Pid, assignErr)
		}
		if t.deps.TuneChildProcess != nil {
			_ = t.deps.TuneChildProcess(cmd.Process.Pid)
		}
	}

	exitCh := make(chan ChildExitResult, 1)
	waitDone := make(chan struct{})

	t.childMu.Lock()
	t.job = job
	t.cmd = cmd
	t.ring = ring
	t.waitDoneCh = waitDone
	t.childMu.Unlock()
	t.pid.Store(childPID)

	go func() {
		defer close(waitDone)
		waitErr := cmd.Wait()
		code := 0
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		exitCh <- ChildExitResult{
			ExitCode:   code,
			Err:        waitErr,
			StderrTail: ring.Tail(2048),
			Uptime:     time.Since(startTime),
		}
	}()

	return exitCh, nil
}

// DrainAndClose transitions this worker out of rotation, waits briefly for active streams to drain
// (up to drainTimeout), and then atomically tears down its JobObject + child process tree.
func (t *TunnelInstance) DrainAndClose(drainTimeout time.Duration) {
	t.draining.Store(true)
	t.setState(TunnelDraining)
	if drainTimeout > 0 {
		deadline := time.Now().Add(drainTimeout)
		for t.activeStreams.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
	}
	t.TeardownChild()
	t.setState(TunnelDead)
}

// TeardownChild atomically closes the worker's JobObject and ensures child exit completes.
func (t *TunnelInstance) TeardownChild() {
	t.childMu.Lock()
	job := t.job
	cmd := t.cmd
	waitDone := t.waitDoneCh
	t.job = nil
	t.cmd = nil
	t.waitDoneCh = nil
	t.childMu.Unlock()
	t.pid.Store(0)

	if job != nil {
		_ = job.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if waitDone != nil {
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
	}
}
