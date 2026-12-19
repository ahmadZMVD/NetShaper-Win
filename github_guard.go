package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FailureClass distinguishes network-layer slow/dropped lanes from GitHub API throttling and auth errors.
type FailureClass string

const (
	FailureNetworkLane   FailureClass = "network_lane"
	FailureAPIRateLimit  FailureClass = "api_rate_limit"
	FailureVMTransition  FailureClass = "vm_transition"
	FailureAuthOrStopped FailureClass = "auth_or_stopped"
	FailureAuthOrPolicy  FailureClass = "auth_or_policy"
)

// GuardClass identifies the admission priority tier sharing the GitHub API sliding window.
type GuardClass string

const (
	GuardClassRecovery GuardClass = "recovery"
	GuardClassOptional GuardClass = "optional"
	GuardClassStop     GuardClass = "stop"
)

// FatalBootError represents a permanent, non-retriable gh CLI / Codespace error
// (e.g., HTTP 404 non-existent codespace or HTTP 401/unauthenticated CLI) that must
// abort immediately instead of retrying and exhausting the 5-minute GitHub API budget.
type FatalBootError struct {
	Code    string
	Message string
	Stderr  string
}

func (e *FatalBootError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

var reVMStatusCode4 = regexp.MustCompile(`(?i)(?:grpc\s+)?status(?:\s+code)?\s*[:=]?\s*4(?:\D|$)`)

func isDevTunnelRelay404(lower string) bool {
	// Never mask a genuine missing Codespace (e.g. a codespace literally named "my-tunnel").
	for _, csTok := range []string{
		"codespace not found",
		"no codespaces found",
		"no codespaces available",
		"no such codespace",
		"/user/codespaces/",
	} {
		if strings.Contains(lower, csTok) {
			return false
		}
	}
	hasRelayHint := strings.Contains(lower, "devtunnel") ||
		strings.Contains(lower, "tunnel_id") ||
		strings.Contains(lower, "tunnels.api") ||
		strings.Contains(lower, "tunnel not found") ||
		strings.Contains(lower, "relay")
	hasMissingHint := strings.Contains(lower, "404") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "expired") ||
		strings.Contains(lower, "gone")
	return hasRelayHint && hasMissingHint
}

func isVMTransitionStderr(lower string) bool {
	for _, tok := range []string{
		"too many codespaces starting",
		"http 400",
		"http 410",
		"410 gone",
		"startremoteserverasync",
		"grpc",
		"deadline exceeded",
		"shutting down",
		"shuttingdown",
		"codespace is currently",
		"codespace is stopping",
		"codespace is rebuilding",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if reVMStatusCode4.MatchString(lower) {
		return true
	}
	return isDevTunnelRelay404(lower)
}

// ClassifyPermanentBootError inspects gh/ssh stderr and returns a *FatalBootError ONLY for
// strictly permanent, non-retriable failures (non-existent codespace HTTP 404, spending limit /
// suspended codespace, or missing/expired GitHub CLI authentication/scope). Transient network
// timeouts, HTTP 429/WAF rate limits, HTTP 400/410 relay transitions, and HTTP 5xx relay errors
// ALWAYS return nil so normal retry/backoff applies.
func ClassifyPermanentBootError(stderrTail string) *FatalBootError {
	trimmed := strings.TrimSpace(stderrTail)
	if trimmed == "" {
		return nil
	}
	if IsQuotaRateLimitOrWAF(trimmed) {
		return nil
	}
	lower := strings.ToLower(trimmed)

	// Explicit codespace-not-found, billing/suspension, and auth failures MUST remain fatal even if
	// transient transport words (e.g. grpc) appear alongside them.
	for _, tok := range []string{
		"codespace not found",
		"no codespaces found",
		"no codespaces available",
		"no such codespace",
	} {
		if strings.Contains(lower, tok) {
			return &FatalBootError{
				Code:    "codespace_not_found",
				Message: "Codespace not found (404) — check Account tab",
				Stderr:  trimmed,
			}
		}
	}

	if strings.Contains(lower, "spending limit") {
		return &FatalBootError{
			Code:    "spending_limit",
			Message: "Codespaces spending limit reached — check GitHub billing",
			Stderr:  trimmed,
		}
	}

	if strings.Contains(lower, "codespace is suspended") {
		return &FatalBootError{
			Code:    "codespace_suspended",
			Message: "Codespace is suspended — check GitHub Codespaces",
			Stderr:  trimmed,
		}
	}

	for _, tok := range []string{
		"http 401",
		"unauthorized",
		"gh auth login",
		"gh auth refresh",
		"not logged into any github hosts",
		"authentication failed",
		"missing required scope",
		"permission denied (publickey)",
	} {
		if strings.Contains(lower, tok) {
			return &FatalBootError{
				Code:    "auth_required",
				Message: "GitHub auth required — Re-Auth in Account tab",
				Stderr:  trimmed,
			}
		}
	}

	// Allow transient VM transitions & stale dev-tunnel/relay 404/410s to retry safely before
	// falling through to generic Codespace HTTP 404 detection.
	if isVMTransitionStderr(lower) {
		return nil
	}

	for _, tok := range []string{
		"http 404",
		"404 not found",
	} {
		if strings.Contains(lower, tok) {
			return &FatalBootError{
				Code:    "codespace_not_found",
				Message: "Codespace not found (404) — check Account tab",
				Stderr:  trimmed,
			}
		}
	}
	return nil
}

// GitHubGuardSnapshot captures current sliding-window budget and anti-bot/WAF backoff telemetry.
type GitHubGuardSnapshot struct {
	CallsLast5Min       int    `json:"calls_last_5m"`
	MaxCallsPer5Min     int    `json:"max_calls_5m"`
	CallsLastHour       int    `json:"calls_last_hour"`
	MaxCallsPerHour     int    `json:"max_calls_hour"`
	Reserved5Min        int    `json:"reserved_5m"`
	RefundedPreNetwork  int64  `json:"refunded_pre_network"`
	MinCallSpacingMS    int64  `json:"min_call_spacing_ms"`
	TotalAllowed        int64  `json:"total_allowed"`
	TotalThrottled      int64  `json:"total_throttled"`
	RateLimitHits       int64  `json:"rate_limit_hits"`
	VMTransitionHits    int64  `json:"vm_transition_hits"`
	AuthOrStoppedHits   int64  `json:"auth_or_stopped_hits"`
	CooldownRemainingMS int64  `json:"cooldown_remaining_ms"`
	BudgetWaitMS        int64  `json:"budget_wait_ms"`
	ThrottleWaitMS      int64  `json:"throttle_wait_ms"`
	ThrottleReason      string `json:"throttle_reason,omitempty"`
	ThrottleWindow      string `json:"throttle_window,omitempty"`
	CodespaceWarm       bool   `json:"codespace_warm"`
}

// codespaceStateCacheEntry is the on-disk JSON schema for persistent warm Codespace VM state.
type codespaceStateCacheEntry struct {
	Codespace string    `json:"codespace"`
	State     string    `json:"state"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CodespaceStateCache persists the last observed Codespace VM state (e.g. "Available" vs "Shutdown")
// across NetShaper restarts using atomic temp+rename writes (0o700 dir / 0o600 file).
type CodespaceStateCache struct {
	mu        sync.Mutex
	persist   chan struct{}
	path      string
	codespace string
	state     string
	updatedAt time.Time
	nowFn     func() time.Time
}

// DefaultCodespaceStateCachePath returns the default per-user config cache location
// (<UserConfigDir>/NetShaper/codespace_state_cache.json).
func DefaultCodespaceStateCachePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "NetShaper", "codespace_state_cache.json")
}

// NewCodespaceStateCache initializes a persistent cache for codespaceName at path and loads any existing entry.
func NewCodespaceStateCache(codespaceName, path string) *CodespaceStateCache {
	c := &CodespaceStateCache{
		path:      strings.TrimSpace(path),
		codespace: strings.TrimSpace(codespaceName),
		nowFn:     time.Now,
		persist:   make(chan struct{}, 1),
	}
	_ = c.Load()
	return c
}

// Load reads the persisted JSON state if present and matching this cache's Codespace name.
func (c *CodespaceStateCache) Load() error {
	if c == nil || c.path == "" {
		return nil
	}
	if c.persist != nil {
		c.persist <- struct{}{}
		defer func() { <-c.persist }()
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	var entry codespaceStateCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return err
	}
	if entry.Codespace != "" && c.codespace != "" && entry.Codespace != c.codespace {
		return nil
	}
	c.mu.Lock()
	c.state = entry.State
	c.updatedAt = entry.UpdatedAt
	c.mu.Unlock()
	return nil
}

// Get returns the cached Codespace state if it is non-empty and within maxAge.
func (c *CodespaceStateCache) Get(maxAge time.Duration) (string, bool) {
	if c == nil || maxAge <= 0 {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == "" || c.updatedAt.IsZero() {
		return "", false
	}
	age := c.nowFn().Sub(c.updatedAt)
	if age < 0 || age > maxAge {
		return "", false
	}
	return c.state, true
}

// IsStopped returns true when a fresh cached state explicitly indicates the Codespace VM is Shutdown/Stopped.
func (c *CodespaceStateCache) IsStopped(maxAge time.Duration) bool {
	st, ok := c.Get(maxAge)
	if !ok {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(st))
	return low == "shutdown" || low == "stopped" || low == "unavailable"
}

// Set updates the cached Codespace state and atomically persists it to disk when path is configured.
// Disk writers are serialized separately so reads never wait for persistence.
func (c *CodespaceStateCache) Set(state string) error {
	if c == nil {
		return nil
	}
	if c.persist != nil {
		c.persist <- struct{}{}
		defer func() { <-c.persist }()
	}
	now := c.nowFn().UTC()
	c.mu.Lock()
	c.state = strings.TrimSpace(state)
	c.updatedAt = now
	entry := codespaceStateCacheEntry{
		Codespace: c.codespace,
		State:     c.state,
		UpdatedAt: now,
	}
	path := c.path
	c.mu.Unlock()
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".codespace_state_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)

	var renameErr error
	for attempt := 0; attempt < 4; attempt++ {
		renameErr = os.Rename(tmpPath, path)
		if renameErr == nil {
			renamed = true
			return nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return renameErr
}

var (
	reRetryAfterLine   = regexp.MustCompile(`(?im)retry-after\s*[:=]\s*([^\r\n;]+)`)
	reRetryAfterDigits = regexp.MustCompile(`^(\d+)\b`)
	reRetryAfterText   = regexp.MustCompile(`(?i)(?:retry\s+after|wait\s+at\s+least|try\s+again\s+in)\s+(\d+)\s*(?:s|sec|second)`)
)

// ParseRetryAfter extracts an explicit Retry-After delay (delta-seconds or RFC 9110 HTTP-date)
// from GitHub CLI/API stderr text relative to time.Now(). Returns 0 if absent or in the past.
func ParseRetryAfter(stderrTail string) time.Duration {
	return ParseRetryAfterAt(stderrTail, time.Now())
}

// ParseRetryAfterAt extracts an explicit Retry-After delay (delta-seconds or RFC 9110 HTTP-date:
// http.TimeFormat / RFC1123 / RFC1123Z / RFC850 / ANSIC) relative to now for deterministic clock testing.
func ParseRetryAfterAt(stderrTail string, now time.Time) time.Duration {
	if strings.TrimSpace(stderrTail) == "" {
		return 0
	}
	if m := reRetryAfterLine.FindStringSubmatch(stderrTail); len(m) == 2 {
		val := strings.TrimSpace(m[1])
		// 1. Delta-seconds (e.g. "45" or "120 seconds").
		if dm := reRetryAfterDigits.FindStringSubmatch(val); len(dm) == 2 {
			if secs, err := strconv.Atoi(dm[1]); err == nil && secs > 0 {
				return time.Duration(secs) * time.Second
			}
		}
		// 2. HTTP-date formats per RFC 9110 §5.6.7.
		dateLayouts := []string{
			http.TimeFormat,
			time.RFC1123,
			time.RFC1123Z,
			time.RFC850,
			time.ANSIC,
		}
		cleanVal := strings.Trim(val, `"' `)
		candidates := []string{cleanVal}
		if fields := strings.Fields(cleanVal); len(fields) > 4 {
			if len(fields) >= 6 {
				candidates = append(candidates, strings.Join(fields[:6], " "))
			}
			if len(fields) >= 5 {
				candidates = append(candidates, strings.Join(fields[:5], " "))
			}
			candidates = append(candidates, strings.Join(fields[:4], " "))
		}
		for _, cand := range candidates {
			for _, layout := range dateLayouts {
				if ts, err := time.Parse(layout, cand); err == nil {
					if d := ts.Sub(now); d > 0 {
						return d
					}
					return 0
				}
			}
		}
	}
	// 3. Natural-language fallback ("retry after 30 seconds", "try again in 60s").
	if m := reRetryAfterText.FindStringSubmatch(stderrTail); len(m) == 2 {
		if secs, err := strconv.Atoi(m[1]); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return 0
}

type guardSlot struct {
	id        uint64
	opID      string
	ts        time.Time
	class     GuardClass
	committed bool
}

// GuardReservation represents an atomic slot reservation in GitHubGuard's sliding window.
// Callers MUST call Commit() immediately once cmd.Start() succeeds, or RefundPreNetwork()
// if execution aborts before any subprocess/network socket is launched.
type GuardReservation struct {
	OperationID string
	Class       GuardClass
	Reason      string
	ReservedAt  time.Time
	guard       *GitHubGuard
	slotID      uint64
	committed   atomic.Bool
	finalized   atomic.Bool
}

// IsCommitted reports whether this reservation has been permanently committed.
func (r *GuardReservation) IsCommitted() bool {
	return r != nil && r.committed.Load()
}

// Commit permanently commits the reserved slot once cmd.Start() succeeds. Idempotent.
func (r *GuardReservation) Commit() {
	if r == nil || !r.finalized.CompareAndSwap(false, true) {
		return
	}
	r.committed.Store(true)
	if r.guard != nil {
		r.guard.commitSlot(r.slotID, r.OperationID, r.Class, r.Reason)
	}
}

// RefundPreNetwork refunds an uncommitted reservation when launch failed strictly pre-network. Idempotent.
func (r *GuardReservation) RefundPreNetwork(proofReason string) {
	if r == nil || !r.finalized.CompareAndSwap(false, true) {
		return
	}
	if r.guard != nil {
		r.guard.refundSlot(r.slotID, r.OperationID, r.Class, r.Reason, proofReason)
	}
}

// RefundIfUncommitted refunds the reservation only if Commit() has not been called.
func (r *GuardReservation) RefundIfUncommitted(proofReason string) {
	if r == nil || r.committed.Load() {
		return
	}
	r.RefundPreNetwork(proofReason)
}

func classForReason(reason string) GuardClass {
	if strings.HasPrefix(reason, "ui_quota_") {
		return GuardClassOptional
	}
	if strings.Contains(reason, "stop") {
		return GuardClassStop
	}
	return GuardClassRecovery
}

// GitHubGuard enforces sliding-window GitHub CLI invocation budgets, minimum inter-call spacing,
// HTTP 429/403/WAF secondary rate-limit detection with Retry-After parsing and full-jitter exponential
// backoff, and persistent warm Codespace state caching (Module 1).
type GitHubGuard struct {
	mu                sync.Mutex
	maxPer5Min        int
	maxPerHour        int
	recoveryReserve5m int
	recoveryReserve1h int
	minCallSpacing    time.Duration
	rateLimitBase     time.Duration
	rateLimitMax      time.Duration
	maxRetryAfterCap  time.Duration
	warmCacheTTL      time.Duration
	loggerPtr         atomic.Pointer[EventLogger]
	metricsPtr        atomic.Pointer[MetricsEmitter]
	stateCache        *CodespaceStateCache
	nowFn             func() time.Time
	rng               *rand.Rand

	slots                 []guardSlot
	lastCallAt            time.Time
	lastSpacingDenyUntil  time.Time
	cooldownUntil         time.Time
	serverRetryAfterUntil time.Time
	cooldownReason        string
	rateLimitStreak       int
	warmUntil             time.Time
	sessionStopped        bool
	sessionStoppedUntil   time.Time

	totalAllowed       int64
	totalThrottled     int64
	rateLimitHits      int64
	vmTransitionHits   int64
	authOrStoppedHits  int64
	refundedPreNetwork atomic.Int64
	opSeq              atomic.Uint64

	publishedSnap          atomic.Pointer[GitHubGuardSnapshot]
	publishedTimes         atomic.Pointer[[]time.Time]
	cooldownUntilNS        atomic.Int64
	cooldownReasonPtr      atomic.Pointer[string]
	sessionStoppedUntilNS  atomic.Int64
	lastSpacingDenyUntilNS atomic.Int64
}

// NewGitHubGuard constructs a thread-safe API budget & WAF guard from Config.
func NewGitHubGuard(cfg Config, logger *EventLogger, metrics *MetricsEmitter) *GitHubGuard {
	max5, max60 := cfg.EffectiveGitHubBudgets()
	res5 := cfg.GitHubRecoveryReserve5Min
	if res5 == 0 && cfg.GitHubMaxCallsPer5Min == 0 {
		res5 = DefaultGitHubRecoveryReserve5Min
	}
	if res5 < 0 {
		res5 = 0
	}
	res1h := cfg.GitHubRecoveryReserve1Hour
	if res1h == 0 && cfg.GitHubMaxCallsPerHour == 0 {
		res1h = DefaultGitHubRecoveryReserve1Hour
	}
	if res1h < 0 {
		res1h = 0
	}
	spacing := cfg.GitHubMinCallSpacing
	if spacing < 0 {
		spacing = 0
	}
	base := cfg.GitHubRateLimitBase
	if base <= 0 {
		base = DefaultGitHubRateLimitBaseBackoff
	}
	maxB := cfg.GitHubRateLimitMax
	if maxB < base {
		maxB = DefaultGitHubRateLimitMaxBackoff
		if maxB < base {
			maxB = base
		}
	}
	retryCap := cfg.GitHubMaxRetryAfterCap
	if retryCap <= 0 {
		retryCap = DefaultGitHubMaxRetryAfterCap
	}
	warmTTL := cfg.GitHubWarmCacheTTL
	if warmTTL <= 0 {
		warmTTL = DefaultGitHubWarmCacheTTL
	}
	g := &GitHubGuard{
		maxPer5Min:        max5,
		maxPerHour:        max60,
		recoveryReserve5m: res5,
		recoveryReserve1h: res1h,
		minCallSpacing:    spacing,
		rateLimitBase:     base,
		rateLimitMax:      maxB,
		maxRetryAfterCap:  retryCap,
		warmCacheTTL:      warmTTL,
		nowFn:             time.Now,
	}
	g.loggerPtr.Store(logger)
	g.metricsPtr.Store(metrics)
	if strings.TrimSpace(cfg.CodespaceCachePath) != "" {
		cache := NewCodespaceStateCache(cfg.CodespaceName, cfg.CodespaceCachePath)
		g.stateCache = cache
		if st, ok := cache.Get(warmTTL); ok && strings.EqualFold(st, "Available") {
			g.warmUntil = g.nowFn().Add(warmTTL)
		}
	}
	g.publishSnapshotLocked(g.nowFn())
	return g
}

// SetSinks atomically updates the EventLogger and MetricsEmitter used by this shared guard
// across GUI session lifecycles without replacing the process-lifetime GitHubGuard instance.
func (g *GitHubGuard) SetSinks(logger *EventLogger, metrics *MetricsEmitter) {
	if g == nil {
		return
	}
	g.loggerPtr.Store(logger)
	g.metricsPtr.Store(metrics)
}

// SetStateCache attaches an explicit persistent CodespaceStateCache (useful for deterministic testing).
func (g *GitHubGuard) SetStateCache(cache *CodespaceStateCache) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stateCache = cache
	if cache != nil {
		if st, ok := cache.Get(g.warmCacheTTL); ok && strings.EqualFold(st, "Available") {
			g.warmUntil = g.nowFn().Add(g.warmCacheTTL)
		}
	}
	g.publishSnapshotLocked(g.nowFn())
}

// MarkCodespaceState explicitly records an observed Codespace VM state ("Available", "Shutdown", etc.)
// in both the in-memory warm window and the optional persistent disk cache.
func (g *GitHubGuard) MarkCodespaceState(state string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	now := g.nowFn()
	low := strings.ToLower(strings.TrimSpace(state))
	if low == "available" {
		g.warmUntil = now.Add(g.warmCacheTTL)
		g.sessionStopped = false
		g.sessionStoppedUntil = time.Time{}
	} else if low == "shutdown" || low == "stopped" || low == "unavailable" {
		g.warmUntil = time.Time{}
		g.sessionStopped = true
		g.sessionStoppedUntil = now.Add(g.warmCacheTTL)
	}
	cache := g.stateCache
	g.publishSnapshotLocked(now)
	g.mu.Unlock()
	if cache != nil {
		_ = cache.Set(state)
	}
}

// MarkSessionStopped explicitly engages the intra-session churn brake when the current session
// observes a stopped/shutdown Codespace VM (and persists "Shutdown" to disk cache if configured).
func (g *GitHubGuard) MarkSessionStopped() {
	g.MarkCodespaceState("Shutdown")
}

// ClearSessionStopped lifts any active intra-session stopped brake so subsequent tunnel boots may proceed.
func (g *GitHubGuard) ClearSessionStopped() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.sessionStopped = false
	g.sessionStoppedUntil = time.Time{}
	g.publishSnapshotLocked(g.nowFn())
	g.mu.Unlock()
}

// NeedsColdWarmup reports cross-session cold-start awareness: true when the Codespace is not
// currently warm and the persistent disk cache explicitly recorded a recent Shutdown/Stopped state.
// Unlike the intra-session churn brake, NeedsColdWarmup NEVER blocks TryAllow on fresh startup.
func (g *GitHubGuard) NeedsColdWarmup() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	if now.Before(g.warmUntil) {
		return false
	}
	if g.stateCache != nil && g.stateCache.IsStopped(g.warmCacheTTL) {
		return true
	}
	return false
}

// ClassifyStderr inspects gh/ssh stderr output to separate GitHub WAF/bot/rate limits,
// transient Codespace VM transitions (HTTP 400 / concurrent start / shutting down),
// auth/stopped-codespace errors, policy 403s, and ordinary cellular network/relay failures.
func ClassifyStderr(stderrTail string) FailureClass {
	lower := strings.ToLower(stderrTail)
	if lower == "" {
		return FailureNetworkLane
	}
	// Permanent auth/scope/404/billing failures (including "HTTP 403: missing required scope")
	// MUST classify as FailureAuthOrStopped instead of triggering WAF rate-limit cooldowns.
	if ClassifyPermanentBootError(stderrTail) != nil {
		return FailureAuthOrStopped
	}
	rateLimitTokens := []string{
		"http 429",
		"429 too many requests",
		"too many requests",
		"secondary rate limit",
		"api rate limit exceeded",
		"rate limit exceeded",
		"rate limit",
		"abuse detection",
		"waf",
		"bot detection",
		"retry-after",
		"attention required! | cloudflare",
		"cf-ray",
		"access denied by waf",
		"request blocked by waf",
		"captcha challenge",
	}
	for _, tok := range rateLimitTokens {
		if strings.Contains(lower, tok) {
			return FailureAPIRateLimit
		}
	}
	if isVMTransitionStderr(lower) {
		return FailureVMTransition
	}
	authStoppedTokens := []string{
		"http 401",
		"unauthorized",
		"gh auth login",
		"authentication failed",
		"codespace is stopped",
		"codespace not found",
		"http 404",
	}
	for _, tok := range authStoppedTokens {
		if strings.Contains(lower, tok) {
			return FailureAuthOrStopped
		}
	}
	policy403Tokens := []string{
		"http 403",
		"access forbidden",
		"forbidden by policy",
		"resource not accessible by integration",
		"must have admin rights",
		"forbidden",
	}
	for _, tok := range policy403Tokens {
		if strings.Contains(lower, tok) {
			return FailureAuthOrPolicy
		}
	}
	return FailureNetworkLane
}

func (g *GitHubGuard) pruneLocked(now time.Time) []guardSlot {
	cutoff := now.Add(-time.Hour)
	reapCutoff := now.Add(-10 * time.Minute)
	var reaped []guardSlot
	kept := g.slots[:0]
	for _, s := range g.slots {
		if !s.committed {
			if !s.ts.After(reapCutoff) {
				reaped = append(reaped, s)
				continue
			}
			kept = append(kept, s)
			continue
		}
		if s.ts.After(cutoff) {
			kept = append(kept, s)
		}
	}
	g.slots = kept
	return reaped
}

func (g *GitHubGuard) countRecentLocked(now time.Time, window time.Duration) (int, time.Time, int) {
	cutoff := now.Add(-window)
	cnt := 0
	reserved := 0
	var earliest time.Time
	for _, s := range g.slots {
		if !s.committed || s.ts.After(cutoff) {
			if earliest.IsZero() || s.ts.Before(earliest) {
				earliest = s.ts
			}
			cnt++
			if !s.committed {
				reserved++
			}
		}
	}
	return cnt, earliest, reserved
}

func (g *GitHubGuard) optionalCapsLocked() (int, int) {
	eff5 := g.maxPer5Min
	if g.recoveryReserve5m > 0 && eff5 > 1 {
		eff5 = g.maxPer5Min - g.recoveryReserve5m
		if eff5 < 1 {
			eff5 = 1
		}
	}
	eff60 := g.maxPerHour
	if g.recoveryReserve1h > 0 && eff60 > 1 {
		eff60 = g.maxPerHour - g.recoveryReserve1h
		if eff60 < 1 {
			eff60 = 1
		}
	}
	return eff5, eff60
}

func (g *GitHubGuard) emitSafetyReaped(reaped []guardSlot) {
	if len(reaped) == 0 {
		return
	}
	if l := g.loggerPtr.Load(); l != nil {
		for _, s := range reaped {
			l.Log("GITHUB_API_RESERVATION_REAPED", map[string]any{
				"operation_id": s.opID,
				"class":        string(s.class),
				"reason":       s.reasonOrEmpty(),
			})
		}
	}
}

// Reserve atomically checks cooldown, spacing, and class-aware 5m/1h budget and reserves one slot
// WITHOUT permanently burning it until Commit() is called post-cmd.Start().
func (g *GitHubGuard) Reserve(reason string, class GuardClass) (*GuardReservation, time.Duration, string) {
	if class == "" {
		class = classForReason(reason)
	}
	if g == nil {
		opID := fmt.Sprintf("op-nil-%d", time.Now().UnixNano())
		return &GuardReservation{OperationID: opID, Class: class, Reason: reason, ReservedAt: time.Now()}, 0, ""
	}

	g.mu.Lock()
	now := g.nowFn()
	reaped := g.pruneLocked(now)

	isReadOnlyQuota := reason == "ui_quota_codespaces" || reason == "ui_quota_billing"
	if g.sessionStopped {
		if !g.sessionStoppedUntil.IsZero() && !now.Before(g.sessionStoppedUntil) {
			g.sessionStopped = false
			g.sessionStoppedUntil = time.Time{}
		} else if !isReadOnlyQuota && class != GuardClassOptional {
			g.totalThrottled++
			g.publishSnapshotLocked(now)
			g.mu.Unlock()
			g.emitSafetyReaped(reaped)
			return nil, g.rateLimitBase, "codespace_cached_stopped"
		}
	}

	if now.Before(g.cooldownUntil) {
		g.totalThrottled++
		why := g.cooldownReason
		if why == "" {
			why = "api_rate_limit_cooldown"
		}
		wait := g.cooldownUntil.Sub(now)
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, wait, why
	}

	if g.minCallSpacing > 0 && !g.lastCallAt.IsZero() {
		nextAllowed := g.lastCallAt.Add(g.minCallSpacing)
		if now.Before(nextAllowed) {
			g.totalThrottled++
			g.lastSpacingDenyUntil = nextAllowed
			wait := nextAllowed.Sub(now)
			g.publishSnapshotLocked(now)
			g.mu.Unlock()
			g.emitSafetyReaped(reaped)
			return nil, wait, "min_call_spacing"
		}
	}

	c5, earliest5, _ := g.countRecentLocked(now, 5*time.Minute)
	limit5 := g.maxPer5Min
	deny5Reason := "budget_5m_exhausted"
	if class == GuardClassOptional {
		limit5, _ = g.optionalCapsLocked()
		deny5Reason = "optional_reserve_5m"
	}
	if c5 >= limit5 {
		g.totalThrottled++
		w := g.minCallSpacing
		if !earliest5.IsZero() {
			w = earliest5.Add(5 * time.Minute).Sub(now)
		}
		if w < 50*time.Millisecond {
			w = 50 * time.Millisecond
		}
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, w, deny5Reason
	}

	c60, earliest60, _ := g.countRecentLocked(now, time.Hour)
	limit60 := g.maxPerHour
	deny60Reason := "budget_hour_exhausted"
	if class == GuardClassOptional {
		_, limit60 = g.optionalCapsLocked()
		deny60Reason = "optional_reserve_1h"
	}
	if c60 >= limit60 {
		g.totalThrottled++
		w := g.minCallSpacing
		if !earliest60.IsZero() {
			w = earliest60.Add(time.Hour).Sub(now)
		}
		if w < 50*time.Millisecond {
			w = 50 * time.Millisecond
		}
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, w, deny60Reason
	}

	slotID := g.opSeq.Add(1)
	opID := fmt.Sprintf("op-%d-%d", os.Getpid(), slotID)
	g.slots = append(g.slots, guardSlot{
		id:        slotID,
		opID:      opID,
		ts:        now,
		class:     class,
		committed: false,
	})
	g.lastCallAt = now
	g.lastSpacingDenyUntil = time.Time{}
	g.publishSnapshotLocked(now)
	snap := g.snapshotLocked(now)
	m := g.metricsPtr.Load()
	g.mu.Unlock()

	g.emitSafetyReaped(reaped)
	if m != nil {
		m.Emit("api_guard", map[string]any{
			"action":          "reserved",
			"operation_id":    opID,
			"class":           string(class),
			"reason":          reason,
			"calls_last_5m":   snap.CallsLast5Min,
			"calls_last_hour": snap.CallsLastHour,
			"reserved_5m":     snap.Reserved5Min,
			"codespace_warm":  snap.CodespaceWarm,
		})
	}
	return &GuardReservation{
		OperationID: opID,
		Class:       class,
		Reason:      reason,
		ReservedAt:  now,
		guard:       g,
		slotID:      slotID,
	}, 0, ""
}

func (g *GitHubGuard) commitSlot(slotID uint64, opID string, class GuardClass, reason string) {
	g.mu.Lock()
	now := g.nowFn()
	for i := range g.slots {
		if g.slots[i].id == slotID {
			g.slots[i].committed = true
			break
		}
	}
	g.totalAllowed++
	g.publishSnapshotLocked(now)
	snap := g.snapshotLocked(now)
	m := g.metricsPtr.Load()
	g.mu.Unlock()

	if m != nil {
		m.Emit("api_guard", map[string]any{
			"action":          "committed",
			"operation_id":    opID,
			"class":           string(class),
			"reason":          reason,
			"calls_last_5m":   snap.CallsLast5Min,
			"calls_last_hour": snap.CallsLastHour,
			"codespace_warm":  snap.CodespaceWarm,
		})
	}
}

func (g *GitHubGuard) refundSlot(slotID uint64, opID string, class GuardClass, reason, proofReason string) {
	g.mu.Lock()
	now := g.nowFn()
	removed := false
	kept := g.slots[:0]
	var maxTS time.Time
	for _, s := range g.slots {
		if s.id == slotID && !s.committed {
			removed = true
			continue
		}
		kept = append(kept, s)
		if s.ts.After(maxTS) {
			maxTS = s.ts
		}
	}
	g.slots = kept
	if removed {
		g.lastCallAt = maxTS
		g.refundedPreNetwork.Add(1)
	}
	g.publishSnapshotLocked(now)
	snap := g.snapshotLocked(now)
	m := g.metricsPtr.Load()
	l := g.loggerPtr.Load()
	g.mu.Unlock()

	if !removed {
		return
	}
	if l != nil {
		l.Log("GITHUB_API_REFUNDED_PRE_NETWORK", map[string]any{
			"operation_id":  opID,
			"class":         string(class),
			"reason":        reason,
			"proof_reason":  proofReason,
			"calls_last_5m": snap.CallsLast5Min,
		})
	}
	if m != nil {
		m.Emit("api_guard", map[string]any{
			"action":          "refunded_pre_network",
			"operation_id":    opID,
			"class":           string(class),
			"reason":          reason,
			"proof_reason":    proofReason,
			"calls_last_5m":   snap.CallsLast5Min,
			"calls_last_hour": snap.CallsLastHour,
		})
	}
}

// ReserveForOrderedShutdown reserves a GuardClassStop slot for ordered shutdown `gh codespace stop`.
// It strictly honors active server cooldowns (429/Retry-After/VM transition) and 5m/1h budgets
// without artificially blocking immediate user exits on min_call_spacing.
func (g *GitHubGuard) ReserveForOrderedShutdown(reason string) (*GuardReservation, time.Duration, string) {
	if g == nil {
		opID := fmt.Sprintf("op-nil-%d", time.Now().UnixNano())
		return &GuardReservation{OperationID: opID, Class: GuardClassStop, Reason: reason, ReservedAt: time.Now()}, 0, ""
	}
	g.mu.Lock()
	now := g.nowFn()
	reaped := g.pruneLocked(now)

	if now.Before(g.cooldownUntil) {
		g.totalThrottled++
		why := g.cooldownReason
		if why == "" {
			why = "api_rate_limit_cooldown"
		}
		wait := g.cooldownUntil.Sub(now)
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, wait, why
	}

	c5, earliest5, _ := g.countRecentLocked(now, 5*time.Minute)
	if c5 >= g.maxPer5Min {
		g.totalThrottled++
		w := time.Second
		if !earliest5.IsZero() {
			w = earliest5.Add(5 * time.Minute).Sub(now)
		}
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, w, "budget_5m_exhausted"
	}

	c60, earliest60, _ := g.countRecentLocked(now, time.Hour)
	if c60 >= g.maxPerHour {
		g.totalThrottled++
		w := time.Second
		if !earliest60.IsZero() {
			w = earliest60.Add(time.Hour).Sub(now)
		}
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		g.emitSafetyReaped(reaped)
		return nil, w, "budget_hour_exhausted"
	}

	slotID := g.opSeq.Add(1)
	opID := fmt.Sprintf("op-%d-%d", os.Getpid(), slotID)
	g.slots = append(g.slots, guardSlot{
		id:        slotID,
		opID:      opID,
		ts:        now,
		class:     GuardClassStop,
		committed: false,
	})
	g.lastCallAt = now
	g.lastSpacingDenyUntil = time.Time{}
	g.publishSnapshotLocked(now)
	snap := g.snapshotLocked(now)
	m := g.metricsPtr.Load()
	g.mu.Unlock()

	g.emitSafetyReaped(reaped)
	if m != nil {
		m.Emit("api_guard", map[string]any{
			"action":          "reserved",
			"operation_id":    opID,
			"class":           string(GuardClassStop),
			"reason":          reason,
			"calls_last_5m":   snap.CallsLast5Min,
			"calls_last_hour": snap.CallsLastHour,
		})
	}
	return &GuardReservation{
		OperationID: opID,
		Class:       GuardClassStop,
		Reason:      reason,
		ReservedAt:  now,
		guard:       g,
		slotID:      slotID,
	}, 0, ""
}

// TryAllow checks whether a gh invocation may proceed immediately without blocking.
// Enforces intra-session stopped brake, WAF/rate-limit cooldown, minimum inter-call spacing,
// and sliding 5-minute / 60-minute budgets. If allowed, reserves and immediately commits one slot.
func (g *GitHubGuard) TryAllow(reason string) (allowed bool, wait time.Duration, blockReason string) {
	res, wait, blockReason := g.Reserve(reason, classForReason(reason))
	if res == nil {
		return false, wait, blockReason
	}
	res.Commit()
	return true, 0, ""
}

// CanAllowNonConsuming performs a read-only check of whether a gh invocation would be permitted right now
// WITHOUT consuming a budget slot or incrementing throttle counters.
func (g *GitHubGuard) CanAllowNonConsuming() (allowed bool, blockReason string) {
	if g == nil {
		return true, ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.nowFn()
	_ = g.pruneLocked(now)

	if g.sessionStopped {
		if !g.sessionStoppedUntil.IsZero() && !now.Before(g.sessionStoppedUntil) {
			g.sessionStopped = false
			g.sessionStoppedUntil = time.Time{}
		} else {
			return false, "codespace_cached_stopped"
		}
	}
	if now.Before(g.cooldownUntil) {
		why := g.cooldownReason
		if why == "" {
			why = "api_rate_limit_cooldown"
		}
		return false, why
	}
	if g.minCallSpacing > 0 && !g.lastCallAt.IsZero() && now.Before(g.lastCallAt.Add(g.minCallSpacing)) {
		return false, "min_call_spacing"
	}
	if c5, _, _ := g.countRecentLocked(now, 5*time.Minute); c5 >= g.maxPer5Min {
		return false, "budget_5m_exhausted"
	}
	if c60, _, _ := g.countRecentLocked(now, time.Hour); c60 >= g.maxPerHour {
		return false, "budget_hour_exhausted"
	}
	return true, ""
}

func (g *GitHubGuard) logThrottle(reason string, class GuardClass, blockReason string, wait time.Duration, snap GitHubGuardSnapshot) {
	if l := g.loggerPtr.Load(); l != nil {
		l.Log("GITHUB_API_THROTTLED", map[string]any{
			"reason":          reason,
			"class":           string(class),
			"block_reason":    blockReason,
			"wait_ms":         wait.Milliseconds(),
			"calls_last_5m":   snap.CallsLast5Min,
			"calls_last_hour": snap.CallsLastHour,
			"rate_limit_hits": snap.RateLimitHits,
		})
	}
	if m := g.metricsPtr.Load(); m != nil {
		m.Emit("api_guard", map[string]any{
			"action":       "throttled",
			"class":        string(class),
			"reason":       reason,
			"block_reason": blockReason,
			"wait_ms":      wait.Milliseconds(),
		})
	}

}

// ReserveBlocking blocks until a class-aware GitHub API budget slot is reserved or ctx cancels.
func (g *GitHubGuard) ReserveBlocking(ctx context.Context, reason string, class GuardClass) (*GuardReservation, error) {
	if class == "" {
		class = classForReason(reason)
	}
	if g == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		opID := fmt.Sprintf("op-nil-%d", time.Now().UnixNano())
		return &GuardReservation{OperationID: opID, Class: class, Reason: reason, ReservedAt: time.Now()}, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, wait, blockReason := g.Reserve(reason, class)
		if res != nil {
			return res, nil
		}
		g.logThrottle(reason, class, blockReason, wait, g.Snapshot())

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// Allow blocks until the GitHub API budget, spacing, & cooldown permit one `gh` invocation or ctx cancels.
func (g *GitHubGuard) Allow(ctx context.Context, reason string) error {
	res, err := g.ReserveBlocking(ctx, reason, classForReason(reason))
	if err != nil {
		return err
	}
	res.Commit()
	return nil
}

// RecordFailure classifies a failed gh invocation and applies Retry-After + full-jitter exponential backoff
// on genuine HTTP 429 / secondary rate-limit / WAF signatures.
func (g *GitHubGuard) RecordFailure(stderrTail string) (FailureClass, time.Duration) {
	return g.RecordFailureWithOp(stderrTail, "")
}

// RecordFailureWithOp classifies a failed gh invocation and logs optional operation_id correlation.
func (g *GitHubGuard) RecordFailureWithOp(stderrTail, opID string) (FailureClass, time.Duration) {
	cls := ClassifyStderr(stderrTail)
	if g == nil {
		return cls, 0
	}
	g.mu.Lock()
	now := g.nowFn()
	var cooldown time.Duration
	retryAfter := ParseRetryAfterAt(stderrTail, now)
	var persistCache *CodespaceStateCache
	var persistState string

	switch cls {
	case FailureAPIRateLimit:
		g.rateLimitHits++
		g.rateLimitStreak++
		shift := g.rateLimitStreak - 1
		if shift > 6 {
			shift = 6
		}
		raw := float64(g.rateLimitBase) * math.Pow(2, float64(shift))
		if raw > float64(g.rateLimitMax) {
			raw = float64(g.rateLimitMax)
		}
		// Full jitter in [0.5 * raw, raw] to break synchronized retry storms;
		// for streak == 1 at production secondary floor (>= 60s), jitter in [60s, 75s] instead of
		// clamping [30s, 60s] to a deterministic 60.000s spike.
		u := g.randFloat64Locked()
		if g.rateLimitBase >= DefaultGitHubSecondaryFloor && g.rateLimitStreak == 1 {
			cooldown = DefaultGitHubSecondaryFloor + time.Duration(u*float64(15*time.Second))
		} else {
			cooldown = time.Duration(raw * (0.5 + 0.5*u))
			if g.rateLimitBase >= DefaultGitHubSecondaryFloor && cooldown < DefaultGitHubSecondaryFloor {
				cooldown = DefaultGitHubSecondaryFloor
			}
		}
		// Honor server-supplied Retry-After header verbatim up to maxRetryAfterCap (15m), never clipped to 5m!
		if retryAfter > 0 {
			cappedRA := retryAfter
			if g.maxRetryAfterCap > 0 && cappedRA > g.maxRetryAfterCap {
				cappedRA = g.maxRetryAfterCap
			}
			if cappedRA > cooldown {
				cooldown = cappedRA
			}
			if untilRA := now.Add(cappedRA); untilRA.After(g.serverRetryAfterUntil) {
				g.serverRetryAfterUntil = untilRA
			}
		}
		if until := now.Add(cooldown); until.After(g.cooldownUntil) {
			g.cooldownUntil = until
			g.cooldownReason = "api_rate_limit_cooldown"
		}
	case FailureVMTransition:
		g.vmTransitionHits++
		g.warmUntil = time.Time{} // VM is starting/shutting down; not yet confirmed Available
		minB := 10 * time.Second
		maxB := 20 * time.Second
		if g.rateLimitBase > 0 && g.rateLimitBase < minB {
			minB = g.rateLimitBase
			maxB = g.rateLimitBase * 2
		}
		if g.rateLimitMax > 0 && maxB > g.rateLimitMax {
			maxB = g.rateLimitMax
			if minB > maxB {
				minB = maxB
			}
		}
		u := g.randFloat64Locked()
		cooldown = minB + time.Duration(float64(maxB-minB)*u)
		if until := now.Add(cooldown); until.After(g.cooldownUntil) {
			g.cooldownUntil = until
			g.cooldownReason = "vm_transition_cooldown"
		}
	case FailureAuthOrStopped:
		g.authOrStoppedHits++
		g.warmUntil = time.Time{} // Codespace is stopped or auth invalid; invalidate warm cache
		lowTail := strings.ToLower(stderrTail)
		if strings.Contains(lowTail, "stopped") || strings.Contains(lowTail, "shutdown") {
			g.sessionStopped = true
			g.sessionStoppedUntil = now.Add(g.warmCacheTTL)
			if g.stateCache != nil {
				persistCache = g.stateCache
				persistState = "Shutdown"
			}
		}
		if ClassifyPermanentBootError(stderrTail) != nil {
			g.publishSnapshotLocked(now)
			g.mu.Unlock()
			if persistCache != nil {
				_ = persistCache.Set(persistState)
			}
			return cls, 0
		}
		cooldown = g.rateLimitBase
		if until := now.Add(cooldown); until.After(g.cooldownUntil) {
			g.cooldownUntil = until
			g.cooldownReason = "api_rate_limit_cooldown"
		}
	case FailureAuthOrPolicy:
		// Policy / integration / admin-rights HTTP 403 must NEVER trigger rate-limit exponential backoff.
		g.publishSnapshotLocked(now)
		g.mu.Unlock()
		return cls, 0
	default:
		g.mu.Unlock()
		return cls, 0
	}

	g.publishSnapshotLocked(now)
	rateStreak := g.rateLimitStreak
	rateHits := g.rateLimitHits
	vmHits := g.vmTransitionHits
	l := g.loggerPtr.Load()
	m := g.metricsPtr.Load()
	g.mu.Unlock()

	if persistCache != nil {
		_ = persistCache.Set(persistState)
	}
	if l != nil {
		fields := map[string]any{
			"failure_class":      string(cls),
			"cooldown_ms":        cooldown.Milliseconds(),
			"retry_after_ms":     retryAfter.Milliseconds(),
			"rate_limit_streak":  rateStreak,
			"rate_limit_hits":    rateHits,
			"vm_transition_hits": vmHits,
		}
		if opID != "" {
			fields["operation_id"] = opID
		}
		l.Log("GITHUB_API_BACKOFF", fields)
	}
	if m != nil {
		fields := map[string]any{
			"action":             "backoff",
			"failure_class":      string(cls),
			"cooldown_ms":        cooldown.Milliseconds(),
			"retry_after_ms":     retryAfter.Milliseconds(),
			"rate_limit_streak":  rateStreak,
			"vm_transition_hits": vmHits,
		}
		if opID != "" {
			fields["operation_id"] = opID
		}
		m.Emit("api_guard", fields)
	}
	return cls, cooldown
}

// RecordSuccess clears any active API rate-limit streak or intra-session stopped brake
// and marks the Codespace VM warm ("Available"), while preserving any active server Retry-After cooldown.
func (g *GitHubGuard) RecordSuccess() {
	if g == nil {
		return
	}
	g.mu.Lock()
	now := g.nowFn()
	g.rateLimitStreak = 0
	g.sessionStopped = false
	g.sessionStoppedUntil = time.Time{}
	g.warmUntil = now.Add(g.warmCacheTTL)
	if !g.serverRetryAfterUntil.IsZero() && !now.Before(g.serverRetryAfterUntil) {
		g.serverRetryAfterUntil = time.Time{}
	}
	cache := g.stateCache
	g.publishSnapshotLocked(now)
	g.mu.Unlock()
	if cache != nil {
		_ = cache.Set("Available")
	}
}

// IsCodespaceWarm reports whether a recent successful SSH boot (or fresh persistent cache)
// proved the Codespace VM is running.
func (g *GitHubGuard) IsCodespaceWarm() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.nowFn().Before(g.warmUntil) {
		return true
	}
	if g.stateCache != nil {
		if st, ok := g.stateCache.Get(g.warmCacheTTL); ok && strings.EqualFold(st, "Available") {
			return true
		}
	}
	return false
}

func (g *GitHubGuard) randFloat64Locked() float64 {
	if g.rng != nil {
		return g.rng.Float64()
	}
	return rand.Float64()
}

func throttleWindowForReason(reason string) string {
	switch reason {
	case "budget_5m_exhausted", "optional_reserve_5m":
		return "5m"
	case "budget_hour_exhausted", "optional_reserve_1h":
		return "1h"
	case "min_call_spacing":
		return "spacing"
	case "vm_transition_cooldown":
		return "vm_transition"
	case "api_rate_limit_cooldown", "codespace_cached_stopped":
		return "cooldown"
	default:
		return ""
	}
}

func (s guardSlot) reasonOrEmpty() string {
	return s.opID
}

func (g *GitHubGuard) snapshotLocked(now time.Time) GitHubGuardSnapshot {
	_ = g.pruneLocked(now)
	c5, earliest5, res5 := g.countRecentLocked(now, 5*time.Minute)
	c60, earliest60, _ := g.countRecentLocked(now, time.Hour)
	var remMS int64
	var throttleReason string
	if now.Before(g.cooldownUntil) {
		remMS = g.cooldownUntil.Sub(now).Milliseconds()
		throttleReason = g.cooldownReason
		if throttleReason == "" {
			throttleReason = "api_rate_limit_cooldown"
		}
	}
	var budgetWaitMS int64
	var budgetReason string
	if c5 >= g.maxPer5Min && !earliest5.IsZero() {
		if w := earliest5.Add(5 * time.Minute).Sub(now).Milliseconds(); w > budgetWaitMS {
			budgetWaitMS = w
			budgetReason = "budget_5m_exhausted"
		}
	}
	if c60 >= g.maxPerHour && !earliest60.IsZero() {
		if w := earliest60.Add(time.Hour).Sub(now).Milliseconds(); w > budgetWaitMS {
			budgetWaitMS = w
			budgetReason = "budget_hour_exhausted"
		}
	}
	throttleWaitMS := remMS
	if budgetWaitMS > throttleWaitMS {
		throttleWaitMS = budgetWaitMS
		throttleReason = budgetReason
	}
	if g.sessionStopped && !g.sessionStoppedUntil.IsZero() && now.Before(g.sessionStoppedUntil) {
		if w := g.sessionStoppedUntil.Sub(now).Milliseconds(); w > throttleWaitMS {
			throttleWaitMS = w
			throttleReason = "codespace_cached_stopped"
		}
	}
	if !g.lastSpacingDenyUntil.IsZero() && now.Before(g.lastSpacingDenyUntil) {
		if w := g.lastSpacingDenyUntil.Sub(now).Milliseconds(); w > throttleWaitMS {
			throttleWaitMS = w
			throttleReason = "min_call_spacing"
		}
	}
	return GitHubGuardSnapshot{
		CallsLast5Min:       c5,
		MaxCallsPer5Min:     g.maxPer5Min,
		CallsLastHour:       c60,
		MaxCallsPerHour:     g.maxPerHour,
		Reserved5Min:        res5,
		RefundedPreNetwork:  g.refundedPreNetwork.Load(),
		MinCallSpacingMS:    g.minCallSpacing.Milliseconds(),
		TotalAllowed:        g.totalAllowed,
		TotalThrottled:      g.totalThrottled,
		RateLimitHits:       g.rateLimitHits,
		VMTransitionHits:    g.vmTransitionHits,
		AuthOrStoppedHits:   g.authOrStoppedHits,
		CooldownRemainingMS: remMS,
		BudgetWaitMS:        budgetWaitMS,
		ThrottleWaitMS:      throttleWaitMS,
		ThrottleReason:      throttleReason,
		ThrottleWindow:      throttleWindowForReason(throttleReason),
		CodespaceWarm:       now.Before(g.warmUntil),
	}
}

// publishSnapshotLocked stores an immutable GitHubGuardSnapshot for wait-free UI observation.
// Caller must hold g.mu.
func (g *GitHubGuard) publishSnapshotLocked(now time.Time) {
	snap := g.snapshotLocked(now)
	g.publishedSnap.Store(&snap)

	timesCopy := make([]time.Time, 0, len(g.slots))
	for _, s := range g.slots {
		timesCopy = append(timesCopy, s.ts)
	}
	g.publishedTimes.Store(&timesCopy)

	if !g.cooldownUntil.IsZero() && g.cooldownUntil.After(now) {
		g.cooldownUntilNS.Store(g.cooldownUntil.UnixNano())
		r := g.cooldownReason
		if r == "" {
			r = "api_rate_limit_cooldown"
		}
		g.cooldownReasonPtr.Store(&r)
	} else {
		g.cooldownUntilNS.Store(0)
		g.cooldownReasonPtr.Store(nil)
	}
	if g.sessionStopped && !g.sessionStoppedUntil.IsZero() && g.sessionStoppedUntil.After(now) {
		g.sessionStoppedUntilNS.Store(g.sessionStoppedUntil.UnixNano())
	} else {
		g.sessionStoppedUntilNS.Store(0)
	}
	if !g.lastSpacingDenyUntil.IsZero() && g.lastSpacingDenyUntil.After(now) {
		g.lastSpacingDenyUntilNS.Store(g.lastSpacingDenyUntil.UnixNano())
	} else {
		g.lastSpacingDenyUntilNS.Store(0)
	}
}

// CachedSnapshot returns a wait-free copy of the latest published GitHubGuardSnapshot with 0 mutex acquisitions.
func (g *GitHubGuard) CachedSnapshot() GitHubGuardSnapshot {
	if g == nil {
		return GitHubGuardSnapshot{}
	}
	var snap GitHubGuardSnapshot
	if ptr := g.publishedSnap.Load(); ptr != nil {
		snap = *ptr
	}
	snap.RefundedPreNetwork = g.refundedPreNetwork.Load()
	now := time.Now()
	if g.nowFn != nil {
		now = g.nowFn()
	}

	// Wait-free sliding-window recalculation so 5m/1h call counts and budget unlock countdowns
	// stay live every second even while no mutating GitHubGuard calls occur.
	var budgetWaitMS int64
	var budgetReason string
	if timesPtr := g.publishedTimes.Load(); timesPtr != nil {
		times := *timesPtr
		cutoff5 := now.Add(-5 * time.Minute)
		cutoff60 := now.Add(-time.Hour)
		c5 := 0
		c60 := 0
		var earliest5, earliest60 time.Time
		for _, ts := range times {
			if ts.After(cutoff60) {
				if c60 == 0 {
					earliest60 = ts
				}
				c60++
				if ts.After(cutoff5) {
					if c5 == 0 {
						earliest5 = ts
					}
					c5++
				}
			}
		}
		snap.CallsLast5Min = c5
		snap.CallsLastHour = c60
		if snap.MaxCallsPer5Min > 0 && c5 >= snap.MaxCallsPer5Min && !earliest5.IsZero() {
			if w := earliest5.Add(5 * time.Minute).Sub(now).Milliseconds(); w > budgetWaitMS {
				budgetWaitMS = w
				budgetReason = "budget_5m_exhausted"
			}
		}
		if snap.MaxCallsPerHour > 0 && c60 >= snap.MaxCallsPerHour && !earliest60.IsZero() {
			if w := earliest60.Add(time.Hour).Sub(now).Milliseconds(); w > budgetWaitMS {
				budgetWaitMS = w
				budgetReason = "budget_hour_exhausted"
			}
		}
	}
	snap.BudgetWaitMS = budgetWaitMS

	var cooldownMS int64
	var throttleReason string
	if untilNS := g.cooldownUntilNS.Load(); untilNS > 0 {
		if rem := time.Unix(0, untilNS).Sub(now).Milliseconds(); rem > 0 {
			cooldownMS = rem
			if rPtr := g.cooldownReasonPtr.Load(); rPtr != nil && *rPtr != "" {
				throttleReason = *rPtr
			} else {
				throttleReason = "api_rate_limit_cooldown"
			}
		}
	}
	snap.CooldownRemainingMS = cooldownMS

	throttleWaitMS := cooldownMS
	if budgetWaitMS > throttleWaitMS {
		throttleWaitMS = budgetWaitMS
		throttleReason = budgetReason
	}
	if ssNS := g.sessionStoppedUntilNS.Load(); ssNS > 0 {
		if rem := time.Unix(0, ssNS).Sub(now).Milliseconds(); rem > throttleWaitMS {
			throttleWaitMS = rem
			throttleReason = "codespace_cached_stopped"
		}
	}
	if spNS := g.lastSpacingDenyUntilNS.Load(); spNS > 0 {
		if rem := time.Unix(0, spNS).Sub(now).Milliseconds(); rem > throttleWaitMS {
			throttleWaitMS = rem
			throttleReason = "min_call_spacing"
		}
	}
	snap.ThrottleWaitMS = throttleWaitMS
	snap.ThrottleReason = throttleReason
	snap.ThrottleWindow = throttleWindowForReason(throttleReason)
	return snap
}

// Snapshot returns a thread-safe copy of the guard's sliding-window and backoff metrics.
func (g *GitHubGuard) Snapshot() GitHubGuardSnapshot {
	if g == nil {
		return GitHubGuardSnapshot{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.snapshotLocked(g.nowFn())
}
