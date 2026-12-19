package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Dirty-flag bitmask coalescing background updates into the 250ms UI repaint timer.
// Background goroutines NEVER invoke PostMessageW per log line or telemetry tick.
const (
	DirtyNone      uint32 = 0
	DirtyTelemetry uint32 = 1 << 0
	DirtyLogs      uint32 = 1 << 1
	DirtyAuth      uint32 = 1 << 2
	DirtyQuota     uint32 = 1 << 3
	DirtyConfig    uint32 = 1 << 4
	DirtyAll       uint32 = DirtyTelemetry | DirtyLogs | DirtyAuth | DirtyQuota | DirtyConfig
)

const (
	TerminalRingCapacity     = 500
	TerminalSmartCapacity    = 2500
	TerminalMaxLineBytes     = 256
	uiConfigFileName         = "netshaper_ui.json"
	defaultQuotaTimeout      = 10 * time.Second
	defaultSnapInterval      = 1 * time.Second
	defaultTimerTickInterval = 1 * time.Second
)

// LogSeverity classifies terminal ring lines for crisp visual hierarchy.
type LogSeverity uint8

const (
	LogInfo LogSeverity = iota
	LogSuccess
	LogWarn
	LogError
)

// TerminalLine is one bounded, UTF-8-safe entry stored inside TerminalRingBuffer.
type TerminalLine struct {
	Seq       uint64
	Timestamp string
	Severity  LogSeverity
	Text      string
}

// TerminalRingBuffer provides O(1) bounded memory (max 500 lines x <=256B = ~152 KB)
// with a private leaf mutex and atomic dirty-flag coalescing (0 Win32 messages per log line).
type TerminalRingBuffer struct {
	mu      sync.Mutex
	lines   [TerminalRingCapacity]TerminalLine
	head    int
	count   int
	nextSeq uint64
	dirty   *atomic.Uint32
}

// NewTerminalRingBuffer constructs a fixed-capacity ring buffer wired to dirtyMask.
func NewTerminalRingBuffer(dirtyMask *atomic.Uint32) *TerminalRingBuffer {
	if dirtyMask == nil {
		dirtyMask = &atomic.Uint32{}
	}
	return &TerminalRingBuffer{dirty: dirtyMask}
}

// truncateUTF8 cleans newlines/control characters and truncates s to <= maxBytes on a UTF-8 rune boundary.
func truncateUTF8(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if maxBytes < 4 || len(s) <= maxBytes {
		return s
	}
	limit := maxBytes - 3
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "..."
}

// Append stores one formatted line in O(1) time/memory and sets DirtyLogs atomically.
func (rb *TerminalRingBuffer) Append(sev LogSeverity, text string) {
	rb.AppendAt(time.Now(), sev, text)
}

// AppendAt stores one formatted line with an explicit timestamp (deterministic for unit tests).
func (rb *TerminalRingBuffer) AppendAt(ts time.Time, sev LogSeverity, text string) {
	if rb == nil {
		return
	}
	clean := truncateUTF8(text, TerminalMaxLineBytes)
	if clean == "" {
		return
	}
	entry := TerminalLine{
		Timestamp: ts.Format("15:04:05"),
		Severity:  sev,
		Text:      clean,
	}
	rb.mu.Lock()
	rb.nextSeq++
	entry.Seq = rb.nextSeq
	if rb.count < TerminalRingCapacity {
		idx := (rb.head + rb.count) % TerminalRingCapacity
		rb.lines[idx] = entry
		rb.count++
	} else {
		rb.lines[rb.head] = entry
		rb.head = (rb.head + 1) % TerminalRingCapacity
	}
	rb.mu.Unlock()

	if rb.dirty != nil {
		rb.dirty.Or(DirtyLogs)
	}
}

// SnapshotInto copies buffered lines oldest-to-newest into dst (reusing capacity) with 0 core locks.
func (rb *TerminalRingBuffer) SnapshotInto(dst []TerminalLine) []TerminalLine {
	if rb == nil {
		return dst[:0]
	}
	rb.mu.Lock()
	n := rb.count
	if cap(dst) < n {
		dst = make([]TerminalLine, n)
	} else {
		dst = dst[:n]
	}
	for i := 0; i < n; i++ {
		dst[i] = rb.lines[(rb.head+i)%TerminalRingCapacity]
	}
	rb.mu.Unlock()
	return dst
}

// Len returns the current number of retained lines (always in 0..TerminalRingCapacity).
func (rb *TerminalRingBuffer) Len() int {
	if rb == nil {
		return 0
	}
	rb.mu.Lock()
	n := rb.count
	rb.mu.Unlock()
	return n
}

// TotalAppended returns the monotonic count of all lines ever appended (including evicted entries).
func (rb *TerminalRingBuffer) TotalAppended() uint64 {
	if rb == nil {
		return 0
	}
	rb.mu.Lock()
	seq := rb.nextSeq
	rb.mu.Unlock()
	return seq
}

// Clear empties the terminal ring buffer and marks the log viewport dirty.
func (rb *TerminalRingBuffer) Clear() {
	if rb == nil {
		return
	}
	rb.mu.Lock()
	rb.head = 0
	rb.count = 0
	rb.mu.Unlock()
	if rb.dirty != nil {
		rb.dirty.Or(DirtyLogs)
	}
}

// SmartTerminalBuffer provides O(1) bounded memory (max 2500 lines x <=256B)
// with a private leaf mutex, atomic dirty-flag coalescing, and zero-alloc SnapshotInto.
type SmartTerminalBuffer struct {
	mu      sync.Mutex
	lines   [TerminalSmartCapacity]TerminalLine
	head    int
	count   int
	nextSeq uint64
	dirty   *atomic.Uint32
}

// NewSmartTerminalBuffer constructs a 2500-line bounded smart ring buffer wired to dirtyMask.
func NewSmartTerminalBuffer(dirtyMask *atomic.Uint32) *SmartTerminalBuffer {
	if dirtyMask == nil {
		dirtyMask = &atomic.Uint32{}
	}
	return &SmartTerminalBuffer{dirty: dirtyMask}
}

// Append stores one formatted line in O(1) time/memory in local time and sets DirtyLogs atomically.
func (sb *SmartTerminalBuffer) Append(sev LogSeverity, text string) {
	sb.AppendAt(time.Now().In(time.Local), sev, text)
}

// AppendAt stores one formatted line with an explicit timestamp formatted in time.Local ("15:04:05").
func (sb *SmartTerminalBuffer) AppendAt(ts time.Time, sev LogSeverity, text string) {
	if sb == nil {
		return
	}
	clean := truncateUTF8(text, TerminalMaxLineBytes)
	if clean == "" {
		return
	}
	entry := TerminalLine{
		Timestamp: ts.In(time.Local).Format("15:04:05"),
		Severity:  sev,
		Text:      clean,
	}
	sb.mu.Lock()
	sb.nextSeq++
	entry.Seq = sb.nextSeq
	if sb.count < TerminalSmartCapacity {
		idx := (sb.head + sb.count) % TerminalSmartCapacity
		sb.lines[idx] = entry
		sb.count++
	} else {
		sb.lines[sb.head] = entry
		sb.head = (sb.head + 1) % TerminalSmartCapacity
	}
	sb.mu.Unlock()

	if sb.dirty != nil {
		sb.dirty.Or(DirtyLogs)
	}
}

// SnapshotInto copies buffered lines oldest-to-newest into dst (zero-alloc when cap(dst) >= Len()).
func (sb *SmartTerminalBuffer) SnapshotInto(dst []TerminalLine) []TerminalLine {
	if sb == nil {
		return dst[:0]
	}
	sb.mu.Lock()
	n := sb.count
	if cap(dst) < n {
		dst = make([]TerminalLine, n)
	} else {
		dst = dst[:n]
	}
	for i := 0; i < n; i++ {
		dst[i] = sb.lines[(sb.head+i)%TerminalSmartCapacity]
	}
	sb.mu.Unlock()
	return dst
}

// SnapshotSince copies buffered lines with Seq > afterSeq into dst.
// When afterSeq is 0, behind the oldest retained entry, or ahead of nextSeq,
// it performs a full reset copy of all retained lines and returns reset=true.
func (sb *SmartTerminalBuffer) SnapshotSince(afterSeq uint64, dst []TerminalLine) (lines []TerminalLine, reset bool, total uint64) {
	if sb == nil {
		return dst[:0], false, 0
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.count == 0 {
		return dst[:0], afterSeq > 0, sb.nextSeq
	}
	oldestSeq := sb.lines[sb.head].Seq
	if afterSeq == 0 || (oldestSeq > 0 && afterSeq < oldestSeq-1) || afterSeq > sb.nextSeq {
		n := sb.count
		if cap(dst) < n {
			dst = make([]TerminalLine, n)
		} else {
			dst = dst[:n]
		}
		for i := 0; i < n; i++ {
			dst[i] = sb.lines[(sb.head+i)%TerminalSmartCapacity]
		}
		return dst, true, sb.nextSeq
	}
	dst = dst[:0]
	for i := 0; i < sb.count; i++ {
		line := sb.lines[(sb.head+i)%TerminalSmartCapacity]
		if line.Seq > afterSeq {
			dst = append(dst, line)
		}
	}
	return dst, false, sb.nextSeq
}

// Len returns the current number of retained lines (always in 0..TerminalSmartCapacity).
func (sb *SmartTerminalBuffer) Len() int {
	if sb == nil {
		return 0
	}
	sb.mu.Lock()
	n := sb.count
	sb.mu.Unlock()
	return n
}

// TotalAppended returns the monotonic count of all lines ever appended (including evicted entries).
func (sb *SmartTerminalBuffer) TotalAppended() uint64 {
	if sb == nil {
		return 0
	}
	sb.mu.Lock()
	seq := sb.nextSeq
	sb.mu.Unlock()
	return seq
}

// Clear empties the smart terminal buffer and marks the log viewport dirty.
func (sb *SmartTerminalBuffer) Clear() {
	if sb == nil {
		return
	}
	sb.mu.Lock()
	sb.head = 0
	sb.count = 0
	sb.mu.Unlock()
	if sb.dirty != nil {
		sb.dirty.Or(DirtyLogs)
	}
}

func parseLogRecordLocalTime(ts string) time.Time {
	if ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			return parsed.In(time.Local)
		}
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			return parsed.In(time.Local)
		}
	}
	return time.Now().In(time.Local)
}

// FormatLogRecord converts an EventLogger record into a concise human-readable terminal line.
func FormatLogRecord(rec LogRecord) (LogSeverity, string) {
	sev := LogInfo
	ev := rec.Event
	f := rec.Fields

	strField := func(k string) string {
		if f == nil {
			return ""
		}
		if v, ok := f[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	bytesField := func(k string) string {
		if f == nil {
			return "0 B"
		}
		v, ok := f[k]
		if !ok || v == nil {
			return "0 B"
		}
		switch n := v.(type) {
		case int:
			if n >= 0 {
				return FormatBytesShort(uint64(n))
			}
		case int64:
			if n >= 0 {
				return FormatBytesShort(uint64(n))
			}
		case uint64:
			return FormatBytesShort(n)
		case float64:
			if n >= 0 {
				return FormatBytesShort(uint64(n))
			}
		case json.Number:
			if iv, err := n.Int64(); err == nil && iv >= 0 {
				return FormatBytesShort(uint64(iv))
			}
		}
		return fmt.Sprintf("%vB", v)
	}

	switch ev {
	case "STATE_TRANSITION":
		to := strField("to")
		if to == string(StateHealthy) {
			sev = LogSuccess
		} else if to == string(StateDegraded) || to == string(StateReconnecting) {
			sev = LogWarn
		}
		return sev, fmt.Sprintf("[Supervisor] %s -> %s", strField("from"), to)
	case "BOOT_READY":
		sev = LogSuccess
		if mode := strField("mode"); mode == "multi_tunnel_pool" {
			return sev, fmt.Sprintf("[Ready] %s | pool=%s/%s | route=%s | underlay=%sms",
				strField("local_addr"), strField("healthy_workers"), strField("pool_size"),
				strField("routing_mode"), strField("underlay_baseline_ms"))
		}
		return sev, fmt.Sprintf("[Ready] %s | p50=%sms | wan=%s",
			strField("local_addr"), strField("boot_quality_p50_ms"), strField("gh_wan_remote"))
	case "SESSION_START":
		return LogInfo, fmt.Sprintf("[Start] codespace=%s local=:%s pool=%s max_ch=%s",
			strField("codespace"), strField("local_port"), strField("pool_size"), strField("max_conns"))
	case "SHUTDOWN_COMPLETE":
		sev = LogInfo
		skip := strField("stop_skipped_reason")
		if skip != "" {
			return sev, fmt.Sprintf("[Stop] done (%s) | codespace stop skipped: %s", strField("reason"), skip)
		}
		if strField("stop_codespace_invoked") == "true" {
			if errStr := strField("stop_error"); errStr != "" {
				return LogWarn, fmt.Sprintf("[Stop] done (%s) | codespace stop err: %s", strField("reason"), errStr)
			}
			return LogSuccess, fmt.Sprintf("[Stop] done (%s) | codespace stopped (%sms)", strField("reason"), strField("stop_duration_ms"))
		}
		return sev, fmt.Sprintf("[Stop] shutdown complete (%s)", strField("reason"))
	case "POOL_WORKER_FAILOVER":
		return LogWarn, fmt.Sprintf("[Pool] failover %s (:%s) reason=%s healthy_peers=%s",
			strField("tunnel_id"), strField("port"), strField("reason"), strField("healthy_peers"))
	case "POOL_PRIMARY_SWITCH":
		return LogInfo, fmt.Sprintf("[Route] %s -> %s (%s)", strField("from"), strField("to"), strField("reason"))
	case "WORKER_DEGRADED", "DEGRADED_TRIP":
		return LogWarn, fmt.Sprintf("[Degraded] %s reason=%s", strField("tunnel_id"), strField("reason"))
	case "WORKER_RECOVERED", "RECOVERY_FROM_DEGRADED":
		return LogSuccess, fmt.Sprintf("[Recovered] %s rtt=%sms", strField("tunnel_id"), strField("recovery_probe_rtt_ms"))
	case "WORKER_SLOW_LANE_EVICT":
		return LogWarn, fmt.Sprintf("[Pool] slow-lane evict %s rtt=%sms rho=%s",
			strField("tunnel_id"), strField("ewma_rtt_ms"), strField("relative_rho"))
	case "WORKER_SLOW_LANE_EVICT_DEFERRED":
		return LogWarn, fmt.Sprintf("[Pool] slow-lane evict deferred (%s) for %s", strField("defer_reason"), strField("tunnel_id"))
	case "SYSTEM_SUSPEND_DETECTED":
		return LogInfo, fmt.Sprintf("[Power] system suspend detected (%s)", strField("mode"))
	case "SYSTEM_WAKE_DETECTED":
		return LogInfo, fmt.Sprintf("[Power] system wake detected (%s)", strField("reason"))
	case "NETWORK_HANDOVER_DETECTED":
		return LogWarn, fmt.Sprintf("[Network] handover %s -> %s", strField("prev_fp"), strField("new_fp"))
	case "NETWORK_OFFLINE_DETECTED":
		return LogWarn, "[Network] all active network interfaces offline"
	case "NETWORK_ONLINE_RESTORED":
		return LogSuccess, fmt.Sprintf("[Network] connectivity restored (%s)", strField("new_fp"))
	case "WORKER_WAKE_PROBE_OK":
		return LogSuccess, fmt.Sprintf("[Wake] %s survived (%sms, %s)", strField("tunnel_id"), strField("rtt_ms"), strField("trigger"))
	case "WORKER_ZOMBIE_WAKE_TRIP":
		return LogWarn, fmt.Sprintf("[Wake] zombie SSH on %s (%s): %s", strField("tunnel_id"), strField("reason"), strField("probe_err"))
	case "GITHUB_API_BACKOFF":
		return LogError, fmt.Sprintf("[WAF Guard] backoff class=%s cooldown=%sms", strField("failure_class"), strField("cooldown_ms"))
	case "GITHUB_API_THROTTLED":
		return LogWarn, fmt.Sprintf("[WAF Guard] throttled (%s) wait=%sms 5m=%s 1h=%s",
			strField("block_reason"), strField("wait_ms"), strField("calls_last_5m"), strField("calls_last_hour"))
	case "SEMAPHORE_SATURATED":
		return LogWarn, fmt.Sprintf("[Proxy] saturated (%s) active=%s/%s queued=%s",
			strField("reason"), strField("active_conns"), strField("max_conns"), strField("queued_conns"))
	case "CHILD_START_ERROR", "LISTEN_BIND_ERROR", "BOOT_TIMEOUT", "ZOMBIE_BREAKER_TRIP":
		return LogError, fmt.Sprintf("[%s] %s %s", ev, strField("reason"), strField("error"))
	case "FATAL_BOOT_ERROR":
		return LogError, fmt.Sprintf("[Fatal] %s", strField("message"))
	case "BOOT_QUALITY_REJECT":
		return LogWarn, fmt.Sprintf("[BootGate] rejected %s (%s) p50=%sms jitter=%sms rho=%s",
			strField("tunnel_id"), strField("reason"), strField("p50_ms"), strField("jitter_ms"), strField("relative_rho"))
	case "BOOT_QUALITY_ACCEPTED_BEST_EFFORT":
		return LogWarn, fmt.Sprintf("[BootGate] best-effort %s (%s) p50=%sms rho=%s",
			strField("tunnel_id"), strField("reason"), strField("p50_ms"), strField("relative_rho"))
	case "LOG_ARCHIVE_ROTATED":
		return LogInfo, fmt.Sprintf("[Archive] rotated %s (%s -> %s gz) | segs=%s total=%s",
			strField("segment"), bytesField("raw_bytes"), bytesField("gz_bytes"),
			strField("segments"), bytesField("total_bytes"))
	case "LOG_ARCHIVE_PRUNED":
		return LogWarn, fmt.Sprintf("[Archive] pruned %s (%s) | segs=%s total=%s/%s",
			strField("segment"), bytesField("pruned_bytes"),
			strField("segments"), bytesField("total_bytes"), bytesField("max_archive_bytes"))
	case "POOL_SUMMARY":
		var route string
		if strings.EqualFold(strField("routing_profile"), "sticky") {
			route = "sticky"
			anchor := strField("primary_tunnel_id")
			if anchor == "" {
				anchor = strField("sticky_anchor_id")
			}
			if anchor != "" {
				route = "sticky(" + anchor + ")"
			}
		} else {
			route = strField("routing_mode")
			if primary := strField("primary_tunnel_id"); primary != "" {
				route = route + "(" + primary + ")"
			}
			if route == "" {
				route = "balanced"
			}
		}
		line := fmt.Sprintf("[Stats] workers=%s/%s route=%s p50=%sms underlay=%sms active=%s up=%skbps down=%skbps",
			strField("healthy_workers"), strField("pool_size"), route,
			strField("aggregate_p50_ms"), strField("underlay_baseline_ms"),
			strField("active_conns"), strField("throughput_up_kbps"), strField("throughput_down_kbps"))
		if ev := strField("slow_lane_evictions"); ev != "" && ev != "0" {
			line += " evict=" + ev
		}
		if wk := strField("wake_events"); wk != "" && wk != "0" {
			line += " wake=" + wk
		}
		if ho := strField("handover_events"); ho != "" && ho != "0" {
			line += " ho=" + ho
		}
		if zmb := strField("zombie_wake_trips"); zmb != "" && zmb != "0" {
			line += " zmb=" + zmb
		}
		if drp := strField("dropped_log_events"); drp != "" && drp != "0" {
			line += " drop=" + drp
		}
		return LogInfo, line
	default:
		if errStr := strField("error"); errStr != "" {
			return LogWarn, fmt.Sprintf("[%s] %s", ev, errStr)
		}
		if reason := strField("reason"); reason != "" {
			return LogInfo, fmt.Sprintf("[%s] %s", ev, reason)
		}
		return LogInfo, fmt.Sprintf("[%s]", ev)
	}
}

// -----------------------------------------------------------------------------
// Portable UI Config & Strict Codespace Name Validation
// -----------------------------------------------------------------------------

var codespaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$`)

// ValidateCodespaceName enforces strict GitHub Codespace naming and blocks flag injection (leading '-').
func ValidateCodespaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("codespace name cannot be empty")
	}
	if trimmed != name {
		return errors.New("codespace name must not have leading or trailing whitespace")
	}
	if strings.HasPrefix(trimmed, "-") {
		return errors.New("codespace name must not start with '-'")
	}
	if !codespaceNameRe.MatchString(trimmed) {
		return errors.New("codespace name must be 2..128 alphanumeric/._- characters")
	}
	return nil
}

// Stop-policy options controlling what happens to the remote GitHub Codespace on Disconnect / Exit.
const (
	StopPolicyAsk  = "ask"
	StopPolicyStop = "stop"
	StopPolicyKeep = "keep"

	DisconnectIntentDisconnect = "disconnect"
	DisconnectIntentExit       = "exit"

	TimerActionStop = "stop"
	TimerActionKeep = "keep"
	TimerActionAsk  = "ask"

	MinAutoDisconnectSec = 60    // 1 minute
	MaxAutoDisconnectSec = 86400 // 24 hours
)

// NormalizeStopPolicy maps any stop policy string (case-insensitive) to StopPolicyAsk, StopPolicyStop, or StopPolicyKeep.
func NormalizeStopPolicy(policy string) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case StopPolicyStop:
		return StopPolicyStop
	case StopPolicyKeep:
		return StopPolicyKeep
	default:
		return StopPolicyAsk
	}
}

// NormalizeRoutingProfile maps any routing profile string to "sticky" or DefaultRoutingProfile ("balanced").
func NormalizeRoutingProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "sticky":
		return "sticky"
	default:
		return DefaultRoutingProfile
	}
}

// Theme constants for the WebView2 UI shell.
const (
	ThemeDark  = "dark"
	ThemeLight = "light"
)

// NormalizeTheme canonicalizes UI theme preference to ThemeLight or ThemeDark (default).
func NormalizeTheme(theme string) string {
	if strings.EqualFold(strings.TrimSpace(theme), ThemeLight) {
		return ThemeLight
	}
	return ThemeDark
}

// UITransportSettings carries the effective preferences for the next connection.
type UITransportSettings struct {
	ManagedTransport bool   `json:"managedTransport"`
	CompatTLS        bool   `json:"compatTls"`
	ResolverPool     bool   `json:"resolverPool"`
	DoHEndpoints     string `json:"dohEndpoints"`
	FlowAdapt        bool   `json:"flowAdapt"`
	HealthConfirm    bool   `json:"healthConfirm"`
	RegionScore      bool   `json:"regionScore"`
	PaceUpload       bool   `json:"paceUpload"`
	DiagnosticDetail bool   `json:"diagnosticDetail"`
}

func (cfg UIConfig) TransportSettings() UITransportSettings {
	return UITransportSettings{
		ManagedTransport: cfg.ManagedTransport,
		CompatTLS:        cfg.CompatTLS,
		ResolverPool:     cfg.ResolverPool,
		DoHEndpoints:     cfg.DoHEndpoints,
		FlowAdapt:        cfg.FlowAdapt,
		HealthConfirm:    cfg.HealthConfirm,
		RegionScore:      cfg.RegionScore,
		PaceUpload:       cfg.PaceUpload,
		DiagnosticDetail: cfg.DiagnosticDetail,
	}
}

func transportSettingsFromConfig(cfg Config) UITransportSettings {
	return UITransportSettings{
		ManagedTransport: cfg.ManagedTransport,
		CompatTLS:        cfg.CompatTLS,
		ResolverPool:     cfg.ResolverPool,
		DoHEndpoints:     cfg.DoHEndpoints,
		FlowAdapt:        cfg.FlowAdapt,
		HealthConfirm:    cfg.HealthConfirm,
		RegionScore:      cfg.RegionScore,
		PaceUpload:       cfg.PaceUpload,
		DiagnosticDetail: cfg.DiagnosticDetail,
	}
}

func (s UITransportSettings) apply(cfg *Config) {
	cfg.ManagedTransport = s.ManagedTransport
	cfg.CompatTLS = s.CompatTLS
	cfg.ResolverPool = s.ResolverPool
	cfg.DoHEndpoints = s.DoHEndpoints
	cfg.FlowAdapt = s.FlowAdapt
	cfg.HealthConfirm = s.HealthConfirm
	cfg.RegionScore = s.RegionScore
	cfg.PaceUpload = s.PaceUpload
	cfg.DiagnosticDetail = s.DiagnosticDetail
}

func (s UITransportSettings) store(cfg *UIConfig) {
	cfg.ManagedTransport = s.ManagedTransport
	cfg.CompatTLS = s.CompatTLS
	cfg.ResolverPool = s.ResolverPool
	cfg.DoHEndpoints = s.DoHEndpoints
	cfg.FlowAdapt = s.FlowAdapt
	cfg.HealthConfirm = s.HealthConfirm
	cfg.RegionScore = s.RegionScore
	cfg.PaceUpload = s.PaceUpload
	cfg.DiagnosticDetail = s.DiagnosticDetail
}

// Keep explicit launch choices out of unrelated preference saves.
func mergeTransportLaunch(cfg *Config, saved UITransportSettings) {
	mask := cfg.explicitTransportFlags
	if mask&overrideManagedTransport == 0 {
		cfg.ManagedTransport = saved.ManagedTransport
	}
	if mask&overrideCompatTLS == 0 {
		cfg.CompatTLS = saved.CompatTLS
	}
	if mask&overrideResolverPool == 0 {
		cfg.ResolverPool = saved.ResolverPool
	}
	if mask&overrideDoHEndpoints == 0 {
		cfg.DoHEndpoints = saved.DoHEndpoints
	}
	if mask&overrideFlowAdapt == 0 {
		cfg.FlowAdapt = saved.FlowAdapt
	}
	if mask&overrideHealthConfirm == 0 {
		cfg.HealthConfirm = saved.HealthConfirm
	}
	if mask&overrideRegionScore == 0 {
		cfg.RegionScore = saved.RegionScore
	}
	if mask&overridePaceUpload == 0 {
		cfg.PaceUpload = saved.PaceUpload
	}
	if mask&overrideDiagnosticDetail == 0 {
		cfg.DiagnosticDetail = saved.DiagnosticDetail
	}
}

// Managed transport provides the bridge, TLS, resolver, region and flow stack.
// The CLI permits independent selections, including health confirmation.
func NormalizeAndValidateTransportSettings(in UITransportSettings) (UITransportSettings, error) {
	if _, err := parseDoHEndpoints(in.DoHEndpoints); err != nil {
		return UITransportSettings{}, errors.New("Use up to eight public IP or IP=hostname entries, separated by commas (1024 bytes maximum).")
	}
	in.DoHEndpoints = strings.TrimSpace(in.DoHEndpoints)
	return in, nil
}

func SanitizeLoadedUIConfigTransport(cfg *UIConfig) {
	s, err := NormalizeAndValidateTransportSettings(cfg.TransportSettings())
	if err != nil {
		s = cfg.TransportSettings()
		s.DoHEndpoints = ""
		s, _ = NormalizeAndValidateTransportSettings(s)
	}
	s.store(cfg)
}

// UIConfig holds portable user UI preferences stored in netshaper_ui.json next to NetShaper.exe.
type UIConfig struct {
	CodespaceName    string `json:"codespace_name"`
	MinimizeToTray   bool   `json:"minimize_to_tray"`
	LastAccount      string `json:"last_account,omitempty"`
	StopPolicy       string `json:"stop_policy,omitempty"`
	RoutingProfile   string `json:"routing_profile,omitempty"`
	Theme            string `json:"theme,omitempty"`
	ManagedTransport bool   `json:"managed_transport"`
	CompatTLS        bool   `json:"compat_tls"`
	ResolverPool     bool   `json:"resolver_pool"`
	DoHEndpoints     string `json:"doh_endpoints,omitempty"`
	FlowAdapt        bool   `json:"flow_adapt,omitempty"`
	HealthConfirm    bool   `json:"health_confirm,omitempty"`
	RegionScore      bool   `json:"region_score,omitempty"`
	PaceUpload       bool   `json:"pace_upload,omitempty"`
	DiagnosticDetail bool   `json:"diagnostic_detail,omitempty"`
}

// DefaultUIConfig returns portable defaults seeded with defaultCodespace.
func DefaultUIConfig(defaultCodespace string) UIConfig {
	if strings.TrimSpace(defaultCodespace) == "" {
		defaultCodespace = DefaultCodespaceName
	}
	return UIConfig{
		ManagedTransport: true, CompatTLS: true, ResolverPool: true,
		CodespaceName:  strings.TrimSpace(defaultCodespace),
		MinimizeToTray: true,
		StopPolicy:     StopPolicyAsk,
		RoutingProfile: DefaultRoutingProfile,
		Theme:          ThemeDark,
	}
}

// ResolveUIConfigPaths returns the preferred portable exe-adjacent path and %AppData%/UserConfigDir fallback.
func ResolveUIConfigPaths() (primary string, fallback string) {
	primary = ResolveLogPath(uiConfigFileName)
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		dir = os.TempDir()
	}
	fallback = filepath.Join(dir, "NetShaper", uiConfigFileName)
	return primary, fallback
}

// LoadUIConfig loads netshaper_ui.json from explicitPath (if non-empty) or portable exe-adjacent / fallback path.
func LoadUIConfig(defaultCodespace string, explicitPath string) (UIConfig, string) {
	def := DefaultUIConfig(defaultCodespace)
	var candidates []string
	if strings.TrimSpace(explicitPath) != "" {
		candidates = []string{explicitPath}
	} else {
		p, fb := ResolveUIConfigPaths()
		candidates = []string{p, fb}
	}

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var parsed UIConfig
		if err := json.Unmarshal(data, &parsed); err != nil {
			continue
		}
		if parsed.DoHEndpoints == legacyDoH {
			var keys map[string]json.RawMessage
			if json.Unmarshal(data, &keys) == nil {
				parsed.DoHEndpoints = ""
				if keys["managed_transport"] == nil {
					parsed.ManagedTransport = true
				}
				if keys["compat_tls"] == nil {
					parsed.CompatTLS = true
				}
				if keys["resolver_pool"] == nil {
					parsed.ResolverPool = true
				}
			}
		}
		SanitizeLoadedUIConfigTransport(&parsed)
		if err := ValidateCodespaceName(strings.TrimSpace(parsed.CodespaceName)); err != nil {
			parsed.CodespaceName = def.CodespaceName
		} else {
			parsed.CodespaceName = strings.TrimSpace(parsed.CodespaceName)
		}
		parsed.StopPolicy = NormalizeStopPolicy(parsed.StopPolicy)
		parsed.RoutingProfile = NormalizeRoutingProfile(parsed.RoutingProfile)
		parsed.Theme = NormalizeTheme(parsed.Theme)
		return parsed, path
	}
	return def, candidates[0]
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SaveUIConfig atomically persists netshaper_ui.json to preferredPath (falling back to %AppData%\NetShaper if read-only).
func SaveUIConfig(cfg UIConfig, preferredPath string) (string, error) {
	if err := ValidateCodespaceName(cfg.CodespaceName); err != nil {
		return "", err
	}
	primary, fallback := ResolveUIConfigPaths()
	target := strings.TrimSpace(preferredPath)
	if target == "" {
		target = primary
	}
	if err := writeJSONAtomic(target, cfg); err == nil {
		return target, nil
	} else if target == fallback {
		return "", err
	}
	if err := writeJSONAtomic(fallback, cfg); err != nil {
		return "", err
	}
	return fallback, nil
}

// -----------------------------------------------------------------------------
// Controller FSM, Immutable UI Snapshot, Re-Auth & On-Demand Quota Checker
// -----------------------------------------------------------------------------

// ControllerState is the serialized lifecycle FSM owned solely by SessionController.
type ControllerState string

const (
	CtrlStopped   ControllerState = "STOPPED"
	CtrlStarting  ControllerState = "STARTING"
	CtrlRunning   ControllerState = "RUNNING"
	CtrlDegraded  ControllerState = "DEGRADED"
	CtrlStopping  ControllerState = "STOPPING"
	CtrlReauthing ControllerState = "REAUTHING"
)

// AuthInfo summarizes local GitHub CLI authentication status.
type AuthInfo struct {
	LoggedIn   bool
	Username   string
	Scopes     string
	CheckedAt  time.Time
	StatusText string
	Error      string
}

// QuotaInfo summarizes strictly on-demand Codespaces machine tier and optional billing usage.
type QuotaInfo struct {
	Checked           bool
	Loading           bool
	CheckedAt         time.Time
	CodespaceName     string
	CodespaceState    string
	MachineName       string
	MachineDisplay    string
	CPUs              int
	MemoryGB          int
	StorageGB         int
	BillingAvailable  bool
	CoreHoursUsed     float64
	CoreHoursIncluded float64
	BillingNote       string
	SessionDuration   time.Duration
	GuardBlocked      string
	Error             string
}

// UISnapshot is a 100% immutable value snapshot read wait-free by the Win32 UI thread T0.
type UISnapshot struct {
	TransportStatus          string
	TransportSettings        UITransportSettings `json:"transportSettings"`
	TransportRestartRequired bool                `json:"transportRestartRequired"`
	BuildVersion             string
	State                    ControllerState
	SupervisorState          SupervisorState
	CodespaceName            string
	LocalAddr                string
	PoolSize                 int
	HealthyWorkers           int
	DegradedWorkers          int
	RoutingMode              string
	PrimaryTunnelID          string
	LatencyP50MS             float64
	UnderlayMS               float64
	ActiveConns              int64
	PeakConns                int64
	MaxActiveConns           int
	QueuedConns              int64
	SemaphoreRejects         uint64
	BytesUp                  uint64
	BytesDown                uint64
	SessionStartedAt         time.Time
	Uptime                   time.Duration
	GuardCalls5Min           int
	GuardMax5Min             int
	GuardCallsHour           int
	GuardMaxHour             int
	GuardCooldownMS          int64
	GuardBudgetWaitMS        int64
	GuardThrottleWaitMS      int64
	GuardThrottleReason      string
	GuardThrottleWindow      string
	GuardRateLimits          int64
	Workers                  []TunnelSnapshot
	LastError                string
	Auth                     AuthInfo
	Quota                    QuotaInfo
	CanEditCodespace         bool
	ConfigPath               string
	StopPolicy               string
	RoutingProfile           string
	Theme                    string
	StickyAnchorID           string
	ActiveTunnelID           string
	ExportStatus             string
	SpeedUpBPS               int64
	SpeedDownBPS             int64
	StoppingCodespace        bool
	TimerActive              bool
	TimerRemainingSec        int64
	TimerAction              string
}

// ControllerDeps enables deterministic dependency injection for unit/chaos testing without network calls.
type ControllerDeps struct {
	SupervisorDepsFactory func(cfg Config, guard *GitHubGuard, metrics *MetricsEmitter) SupervisorDeps
	OpenLogger            func(cfg Config) (*EventLogger, error)
	OpenMetrics           func(cfg Config, sessionID string) (*MetricsEmitter, error)
	RunInteractiveGH      func(ctx context.Context, args ...string) (int, error)
	RunSilentGH           func(ctx context.Context, args ...string) (stdout string, stderr string, exitCode int, err error)
	ReadLocalHostsFn      func() string
	UIConfigPath          string
	CachePath             string
	SnapshotInterval      time.Duration
	TimerTickInterval     time.Duration
	QuotaTimeout          time.Duration
	NowFn                 func() time.Time
	OnStateTransition     func(ControllerState)
	OnTimerAsk            func(codespaceName string)
}

// SessionController strictly decouples the Win32 UI from Supervisor, TunnelPool, ProxyServer, and GitHubGuard.
// All Supervisor creation, Run(ctx), teardown joins (<-runDoneCh), and Re-Auth run on ONE serialized lifecycleWorker.
type SessionController struct {
	deps  ControllerDeps
	guard *GitHubGuard // Single process-lifetime GitHubGuard (immune to rapid Start/Stop spam)

	saveMu           sync.Mutex
	cfgMu            sync.RWMutex
	bootedTransport  UITransportSettings
	hasActiveSession bool
	baseCfg          Config
	uiCfg            UIConfig
	uiCfgPath        string
	lastErr          string
	authInfo         AuthInfo
	quotaInfo        QuotaInfo
	ctrlState        ControllerState
	sessionAt        time.Time

	// Private leaf lock solely for cancelling the active Supervisor run (never touched by ProxyServer/TunnelPool).
	runMu           sync.Mutex
	activeSupRef    *Supervisor
	activeRunCancel context.CancelFunc

	// Monotonic generation counter & leaf-locked cancel func isolating in-flight Quota checks from Re-Auth / Config edits.
	authGen                 atomic.Uint64
	billingForbiddenAuthGen atomic.Int64
	quotaCancelMu           sync.Mutex
	quotaCancel             context.CancelFunc
	quotaCancelGen          uint64

	// Wait-free atomic bridge read by snapshotPublisher and Win32 thread T0.
	activeSup    atomic.Pointer[Supervisor]
	latestSnap   atomic.Pointer[UISnapshot]
	dirtyMask    atomic.Uint32
	logs         *TerminalRingBuffer
	smartLogs    *SmartTerminalBuffer
	activeLogger atomic.Pointer[EventLogger]

	exportMu         sync.Mutex
	lastLogPath      string
	lastArchiveDir   string
	lastExportStatus string
	exportBusy       atomic.Bool

	desiredRunning         atomic.Bool
	desiredGen             atomic.Uint64
	authCode               atomic.Pointer[string]
	reauthRequested        atomic.Bool
	stopCodespaceRequested atomic.Bool
	stoppingCodespace      atomic.Bool
	pendingStopOverride    atomic.Int32 // 0=none, 1=keep(false), 2=stop(true)
	quotaBusy              atomic.Bool
	shuttingDown           atomic.Bool

	speedMu          sync.Mutex
	speedPrevAt      time.Time
	speedPrevBytesUp uint64
	speedPrevBytesDn uint64
	speedLastUpBPS   int64
	speedLastDnBPS   int64

	// In-memory auto-disconnect timer state (strictly session-scoped, never persisted to netshaper_ui.json).
	timerMu         sync.Mutex
	timerActive     bool
	timerAction     string        // "stop" | "keep" | "ask"
	timerDeadline   time.Time     // Pure wall-clock (.Round(0))
	timerGen        uint64        // Monotonic generation counter
	timerWakeCh     chan struct{} // Buffered(1)
	timerAskPending atomic.Bool   // Wait-free idempotent latch for action=="ask"

	wakeCh     chan struct{}
	snapWakeCh chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	startOnce  sync.Once
	closeOnce  sync.Once
}

// exitShutdownTimeout computes the bounded ShutdownAndWait budget for interactive exit
// (StopTimeout + 4s headroom for dead-WAN StopCodespace + JobObject + log flush) versus
// Windows OS logoff/shutdown (WM_ENDSESSION, capped at 3500ms below WaitToKillAppTimeout=5s).
func exitShutdownTimeout(stopTimeout time.Duration, endSession bool) time.Duration {
	if endSession {
		return 3500 * time.Millisecond
	}
	if stopTimeout <= 0 {
		stopTimeout = DefaultStopTimeout
	}
	return stopTimeout + 4*time.Second
}

func resolveArchiveLogConfig(cfg Config) (string, LogArchiveConfig) {
	logPath := ResolveLogPath(cfg.LogFile)
	archiveDir := strings.TrimSpace(cfg.LogArchiveDir)
	if archiveDir == "" {
		archiveDir = filepath.Join(filepath.Dir(logPath), "log_archive")
	} else if !filepath.IsAbs(archiveDir) {
		archiveDir = filepath.Join(filepath.Dir(logPath), archiveDir)
	}
	rotateBytes := cfg.LogRotateBytes
	if rotateBytes <= 0 {
		rotateBytes = DefaultLogRotateBytes
	}
	maxArchiveBytes := cfg.LogArchiveMaxBytes
	if maxArchiveBytes <= 0 {
		maxArchiveBytes = DefaultLogArchiveMaxBytes
	}
	return logPath, LogArchiveConfig{
		ArchiveDir:      archiveDir,
		RotateBytes:     rotateBytes,
		MaxArchiveBytes: maxArchiveBytes,
	}
}

// NewSessionController initializes the decoupled UI bridge with one shared process-lifetime GitHubGuard.
func NewSessionController(baseCfg Config, deps ControllerDeps) *SessionController {
	telemetryPrivacy.RegisterSecretLiteral(baseCfg.CodespaceName)
	if baseCfg.CodespaceCachePath == "" {
		if deps.CachePath != "" {
			baseCfg.CodespaceCachePath = deps.CachePath
		} else {
			baseCfg.CodespaceCachePath = DefaultCodespaceStateCachePath()
		}
	}
	uiCfg, cfgPath := LoadUIConfig(baseCfg.CodespaceName, deps.UIConfigPath)
	// With no preferences file preserve ParseConfig defaults, including
	// implicit TLS and resolver settings on a managed CLI launch.
	if _, err := os.Stat(cfgPath); err == nil {
		mergeTransportLaunch(&baseCfg, uiCfg.TransportSettings())
	}
	if baseCfg.CodespaceExplicit {
		if err := ValidateCodespaceName(strings.TrimSpace(baseCfg.CodespaceName)); err == nil {
			baseCfg.CodespaceName = strings.TrimSpace(baseCfg.CodespaceName)
			uiCfg.CodespaceName = baseCfg.CodespaceName
		}
	} else if err := ValidateCodespaceName(uiCfg.CodespaceName); err == nil {
		baseCfg.CodespaceName = uiCfg.CodespaceName
	}
	telemetryPrivacy.RegisterSecretLiteral(baseCfg.CodespaceName)
	if _, statErr := os.Stat(cfgPath); statErr == nil {
		baseCfg.RoutingProfile = NormalizeRoutingProfile(uiCfg.RoutingProfile)
	} else if strings.TrimSpace(baseCfg.RoutingProfile) != "" {
		baseCfg.RoutingProfile = NormalizeRoutingProfile(baseCfg.RoutingProfile)
		uiCfg.RoutingProfile = baseCfg.RoutingProfile
	} else {
		baseCfg.RoutingProfile = DefaultRoutingProfile
		uiCfg.RoutingProfile = DefaultRoutingProfile
	}
	if uiCfg.StopPolicy == StopPolicyStop {
		baseCfg.StopOnExit = true
	} else if uiCfg.StopPolicy == StopPolicyKeep {
		baseCfg.StopOnExit = false
	}

	if deps.SnapshotInterval <= 0 {
		deps.SnapshotInterval = defaultSnapInterval
	}
	if deps.TimerTickInterval <= 0 {
		deps.TimerTickInterval = defaultTimerTickInterval
	}
	if deps.QuotaTimeout <= 0 {
		deps.QuotaTimeout = defaultQuotaTimeout
	}
	if deps.NowFn == nil {
		deps.NowFn = time.Now
	}
	if deps.OpenLogger == nil {
		deps.OpenLogger = func(cfg Config) (*EventLogger, error) {
			logPath, archCfg := resolveArchiveLogConfig(cfg)
			return NewEventLoggerWithArchive(logPath, archCfg)
		}
	}
	if deps.OpenMetrics == nil {
		deps.OpenMetrics = func(cfg Config, sessionID string) (*MetricsEmitter, error) {
			if cfg.MetricsFile == "" {
				return nil, nil
			}
			return NewMetricsEmitter(ResolveLogPath(cfg.MetricsFile), sessionID)
		}
	}
	if deps.RunInteractiveGH == nil {
		deps.RunInteractiveGH = defaultRunInteractiveGH
	}
	if deps.RunSilentGH == nil {
		deps.RunSilentGH = defaultRunSilentGH
	}
	if deps.ReadLocalHostsFn == nil {
		deps.ReadLocalHostsFn = ReadLocalGHHostsUsername
	}

	// Single process-lifetime GitHubGuard shared across all Supervisor runs and manual Quota checks.
	guard := NewGitHubGuard(baseCfg, nil, nil)

	stopCtx, stopCancel := context.WithCancel(context.Background())
	c := &SessionController{
		deps:        deps,
		guard:       guard,
		baseCfg:     baseCfg,
		uiCfg:       uiCfg,
		uiCfgPath:   cfgPath,
		ctrlState:   CtrlStopped,
		timerWakeCh: make(chan struct{}, 1),
		wakeCh:      make(chan struct{}, 1),
		snapWakeCh:  make(chan struct{}, 1),
		stopCtx:     stopCtx,
		stopCancel:  stopCancel,
	}
	c.billingForbiddenAuthGen.Store(-1)
	c.logs = NewTerminalRingBuffer(&c.dirtyMask)
	c.smartLogs = NewSmartTerminalBuffer(&c.dirtyMask)
	initLogPath, initArchCfg := resolveArchiveLogConfig(baseCfg)
	c.lastLogPath = initLogPath
	c.lastArchiveDir = initArchCfg.ArchiveDir

	// Passive local disk read of GitHub CLI hosts.yml â€” 0 network calls, 0 gh subprocess spawns!
	if user := deps.ReadLocalHostsFn(); user != "" {
		c.authInfo = AuthInfo{
			LoggedIn:   true,
			Username:   user,
			StatusText: "Authenticated (local gh config)",
		}
	} else if uiCfg.LastAccount != "" {
		c.authInfo = AuthInfo{
			LoggedIn:   true,
			Username:   uiCfg.LastAccount,
			StatusText: "Last saved account",
		}
	} else {
		c.authInfo = AuthInfo{
			LoggedIn:   false,
			StatusText: "Not verified â€” click Switch Account / Re-Auth",
		}
	}

	c.appendTerminalLog(LogInfo, fmt.Sprintf("[UI] NetShaper %s ready | proxy=%s | pool=%d",
		BuildVersion, baseCfg.LocalAddr(), baseCfg.PoolSize))
	c.publishSnapshotNow()
	return c
}

func (c *SessionController) appendTerminalLog(sev LogSeverity, text string) {
	text, _ = telemetryPrivacy.ScrubString(text)
	now := time.Now().In(time.Local)
	c.logs.AppendAt(now, sev, text)
	c.smartLogs.AppendAt(now, sev, text)
}

// Start launches the serialized lifecycleWorker, 1Hz wait-free snapshotPublisher, and authoritative timerWorker.
func (c *SessionController) Start() {
	c.startOnce.Do(func() {
		c.wg.Add(3)
		go c.lifecycleWorker()
		go c.snapshotPublisher()
		go c.timerWorker()
	})
}

// Logs returns the bounded O(1) 500-line terminal ring buffer.
func (c *SessionController) Logs() *TerminalRingBuffer {
	return c.logs
}

// SmartLogs returns the bounded O(1) 2500-line smart terminal ring buffer.
func (c *SessionController) SmartLogs() *SmartTerminalBuffer {
	return c.smartLogs
}

func (c *SessionController) setLastExportStatus(msg string) {
	c.exportMu.Lock()
	c.lastExportStatus = msg
	c.exportMu.Unlock()
	c.dirtyMask.Or(DirtyLogs)
}

// LastExportStatus returns a concise status string for the most recent log export.
func (c *SessionController) LastExportStatus() string {
	if c == nil {
		return ""
	}
	c.exportMu.Lock()
	st := c.lastExportStatus
	c.exportMu.Unlock()
	return st
}

// ExportRecentLogs exports up to maxLines chronological sanitized records (active + archive) to dstPath.
// Works both while a session is actively running and offline after Stop.
func (c *SessionController) ExportRecentLogs(dstPath string, maxLines int) (LogExportStats, error) {
	if c == nil {
		return LogExportStats{}, errors.New("controller is nil")
	}
	if maxLines <= 0 {
		maxLines = DefaultExportRecentMaxLines
	}
	var stats LogExportStats
	var err error
	if logger := c.activeLogger.Load(); logger != nil {
		stats, err = logger.ExportRecentLogs(dstPath, maxLines)
	} else {
		c.exportMu.Lock()
		logPath := c.lastLogPath
		archiveDir := c.lastArchiveDir
		c.exportMu.Unlock()
		stats, err = ExportRecentLogsFromDisk(logPath, archiveDir, dstPath, maxLines)
	}
	if err != nil {
		c.setLastExportStatus("Export failed: " + truncateUTF8(err.Error(), 64))
		return stats, err
	}
	c.setLastExportStatus(fmt.Sprintf("Exported %d lines (%d redacted)", stats.LinesExported, stats.RedactedCount))
	return stats, nil
}

// ExportFullArchiveBundle exports a sanitized ZIP bundle (manifest.json, active, archive/*.jsonl.gz).
// Works both while a session is actively running and offline after Stop.
func (c *SessionController) ExportFullArchiveBundle(dstZipPath string) (LogExportStats, error) {
	if c == nil {
		return LogExportStats{}, errors.New("controller is nil")
	}
	var stats LogExportStats
	var err error
	if logger := c.activeLogger.Load(); logger != nil {
		stats, err = logger.ExportFullArchiveBundle(dstZipPath)
	} else {
		c.exportMu.Lock()
		logPath := c.lastLogPath
		archiveDir := c.lastArchiveDir
		c.exportMu.Unlock()
		stats, err = ExportFullArchiveBundleFromDisk(logPath, archiveDir, dstZipPath)
	}
	if err != nil {
		c.setLastExportStatus("Export failed: " + truncateUTF8(err.Error(), 64))
		return stats, err
	}
	c.setLastExportStatus(fmt.Sprintf("Exported %d lines in %d segs", stats.LinesExported, stats.SegmentsUsed))
	return stats, nil
}

// RequestExportRecent asynchronously exports recent sanitized logs to dstPath without blocking the UI thread.
func (c *SessionController) RequestExportRecent(dstPath string) bool {
	if c == nil || c.shuttingDown.Load() || strings.TrimSpace(dstPath) == "" {
		return false
	}
	if !c.exportBusy.CompareAndSwap(false, true) {
		return false
	}
	c.setLastExportStatus("Exporting recent logs...")
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer c.exportBusy.Store(false)
		stats, err := c.ExportRecentLogs(dstPath, DefaultExportRecentMaxLines)
		if err != nil {
			c.appendTerminalLog(LogError, fmt.Sprintf("[Export] Recent log export failed: %v", err))
			return
		}
		c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Export] Recent logs saved (%d lines, %d redacted) -> %s",
			stats.LinesExported, stats.RedactedCount, filepath.Base(dstPath)))
	}()
	return true
}

// RequestExportFullArchive asynchronously exports the full sanitized archive ZIP bundle without blocking the UI thread.
func (c *SessionController) RequestExportFullArchive(dstZipPath string) bool {
	if c == nil || c.shuttingDown.Load() || strings.TrimSpace(dstZipPath) == "" {
		return false
	}
	if !c.exportBusy.CompareAndSwap(false, true) {
		return false
	}
	c.setLastExportStatus("Exporting full archive...")
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer c.exportBusy.Store(false)
		stats, err := c.ExportFullArchiveBundle(dstZipPath)
		if err != nil {
			c.appendTerminalLog(LogError, fmt.Sprintf("[Export] Full archive export failed: %v", err))
			return
		}
		c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Export] Full archive saved (%d lines, %d segments, %d redacted) -> %s",
			stats.LinesExported, stats.SegmentsUsed, stats.RedactedCount, filepath.Base(dstZipPath)))
	}()
	return true
}

// Guard returns the single process-lifetime GitHubGuard instance.
func (c *SessionController) Guard() *GitHubGuard {
	return c.guard
}

// Snapshot returns the latest immutable UISnapshot with 0 mutex acquisitions.
func (c *SessionController) Snapshot() UISnapshot {
	if ptr := c.latestSnap.Load(); ptr != nil {
		return *ptr
	}
	return UISnapshot{
		State:            CtrlStopped,
		CanEditCodespace: true,
		StopPolicy:       StopPolicyAsk,
		RoutingProfile:   DefaultRoutingProfile,
	}
}

// ConsumeDirty atomically returns and clears all pending UI dirty flags.
func (c *SessionController) ConsumeDirty() uint32 {
	return c.dirtyMask.Swap(DirtyNone)
}

// DirtyMask returns the current pending UI dirty flags without clearing them.
func (c *SessionController) DirtyMask() uint32 {
	return c.dirtyMask.Load()
}

func (c *SessionController) signalWake() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

func (c *SessionController) signalSnapshot() {
	select {
	case c.snapWakeCh <- struct{}{}:
	default:
	}
}

func (c *SessionController) signalTimerWake() {
	select {
	case c.timerWakeCh <- struct{}{}:
	default:
	}
}

// SetAutoDisconnectTimer arms or replaces the session-scoped, in-memory auto-disconnect timer
// using pure wall-clock time (.Round(0)) so sleep/hibernate jumps are honored accurately.
func (c *SessionController) SetAutoDisconnectTimer(durationSec int, action string) error {
	if c == nil {
		return errors.New("controller is nil")
	}
	if c.shuttingDown.Load() {
		return errors.New("controller shutting down")
	}
	if durationSec < MinAutoDisconnectSec || durationSec > MaxAutoDisconnectSec {
		return fmt.Errorf("timer duration must be between %d and %d seconds", MinAutoDisconnectSec, MaxAutoDisconnectSec)
	}
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case TimerActionStop, TimerActionKeep, TimerActionAsk:
	default:
		return fmt.Errorf("invalid timer action %q (must be stop, keep, or ask)", action)
	}

	nowWall := c.deps.NowFn().Round(0)
	deadline := nowWall.Add(time.Duration(durationSec) * time.Second)

	c.timerMu.Lock()
	c.timerActive = true
	c.timerAction = act
	c.timerDeadline = deadline
	c.timerGen++
	c.timerMu.Unlock()

	c.timerAskPending.Store(false)
	c.signalTimerWake()
	c.appendTerminalLog(LogInfo, fmt.Sprintf("[Timer] Armed for %s (action=%s)", FormatDurationShort(time.Duration(durationSec)*time.Second), act))
	c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
	c.publishSnapshotNow()
	return nil
}

// CancelAutoDisconnectTimer disarms any active auto-disconnect timer and reports whether one was armed.
func (c *SessionController) CancelAutoDisconnectTimer() bool {
	if c == nil {
		return false
	}
	return c.clearAutoDisconnectTimer("[Timer] Cancelled")
}

func (c *SessionController) clearAutoDisconnectTimer(logMsg string) bool {
	if c == nil {
		return false
	}
	c.timerMu.Lock()
	was := c.timerActive
	c.timerActive = false
	c.timerAction = ""
	c.timerDeadline = time.Time{}
	c.timerGen++
	c.timerMu.Unlock()

	c.timerAskPending.Store(false)
	if was {
		c.signalTimerWake()
		if logMsg != "" {
			c.appendTerminalLog(LogInfo, logMsg)
		}
		c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
		c.publishSnapshotNow()
	}
	return was
}

// ConsumePendingTimerAsk atomically consumes the wait-free latch set when an "ask" timer expires.
func (c *SessionController) ConsumePendingTimerAsk() bool {
	if c == nil {
		return false
	}
	return c.timerAskPending.Swap(false)
}

func (c *SessionController) readTimerState(nowWall time.Time) (bool, int64, string) {
	c.timerMu.Lock()
	active := c.timerActive
	deadline := c.timerDeadline
	action := c.timerAction
	c.timerMu.Unlock()

	if !active {
		return false, 0, ""
	}
	rem := deadline.Sub(nowWall)
	if rem <= 0 {
		return true, 0, action
	}
	remSec := int64(math.Ceil(rem.Seconds()))
	if remSec < 0 {
		remSec = 0
	}
	if remSec > MaxAutoDisconnectSec {
		remSec = MaxAutoDisconnectSec
	}
	return true, remSec, action
}

func (c *SessionController) timerWorker() {
	defer c.wg.Done()

	tick := c.deps.TimerTickInterval
	if tick <= 0 {
		tick = defaultTimerTickInterval
	}

	for {
		c.timerMu.Lock()
		active := c.timerActive
		deadline := c.timerDeadline
		myGen := c.timerGen
		c.timerMu.Unlock()

		if !active {
			select {
			case <-c.timerWakeCh:
				continue
			case <-c.stopCtx.Done():
				return
			}
		}

		if c.shuttingDown.Load() || c.stopCtx.Err() != nil {
			return
		}

		nowWall := c.deps.NowFn().Round(0)
		rem := deadline.Sub(nowWall)
		if rem <= 0 {
			var fired bool
			var act string
			c.timerMu.Lock()
			if c.timerActive && c.timerGen == myGen {
				act = c.timerAction
				c.timerActive = false
				c.timerAction = ""
				c.timerDeadline = time.Time{}
				c.timerGen++
				fired = true
			}
			c.timerMu.Unlock()

			if fired && !c.shuttingDown.Load() && c.stopCtx.Err() == nil {
				c.fireAutoDisconnectTimer(act)
			}
			continue
		}

		c.publishSnapshotNow()

		wait := tick
		if rem < wait {
			wait = rem
		}
		if wait < 5*time.Millisecond {
			wait = 5 * time.Millisecond
		}

		tm := time.NewTimer(wait)
		select {
		case <-tm.C:
		case <-c.timerWakeCh:
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
		case <-c.stopCtx.Done():
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			return
		}
	}
}

func (c *SessionController) fireAutoDisconnectTimer(action string) {
	snap := c.Snapshot()
	if snap.State == CtrlStopped || snap.State == CtrlStopping {
		c.appendTerminalLog(LogInfo, "[Timer] Expired while already stopped â€” cleared")
		c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
		c.publishSnapshotNow()
		return
	}
	switch action {
	case TimerActionStop:
		c.appendTerminalLog(LogInfo, "[Timer] Expired â€” disconnecting & stopping Codespace")
		c.RequestStopWithPolicy(true)
		c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
		c.publishSnapshotNow()
	case TimerActionKeep:
		c.appendTerminalLog(LogInfo, "[Timer] Expired â€” disconnecting (keeping Codespace warm)")
		c.RequestStopWithPolicy(false)
		c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
		c.publishSnapshotNow()
	case TimerActionAsk:
		c.appendTerminalLog(LogInfo, "[Timer] Expired â€” awaiting disconnect confirmation")
		c.timerAskPending.Store(true)
		c.dirtyMask.Or(DirtyTelemetry | DirtyConfig)
		c.publishSnapshotNow()
		if c.deps.OnTimerAsk != nil {
			c.deps.OnTimerAsk(snap.CodespaceName)
		}
	}
}

func (c *SessionController) setCtrlState(st ControllerState) {
	c.cfgMu.Lock()
	changed := c.ctrlState != st
	c.ctrlState = st
	c.cfgMu.Unlock()
	c.publishSnapshotNow()
	if changed && c.deps.OnStateTransition != nil {
		c.deps.OnStateTransition(st)
	}
}

func (c *SessionController) setLastError(msg string) {
	msg, _ = telemetryPrivacy.ScrubString(msg)
	c.cfgMu.Lock()
	c.lastErr = msg
	c.cfgMu.Unlock()
	c.publishSnapshotNow()
}

// RequestStart queues a non-blocking start intent coalesced into desiredRunning.
func (c *SessionController) RequestStart() {
	if c.shuttingDown.Load() {
		return
	}
	if c.reauthRequested.Load() {
		c.appendTerminalLog(LogWarn, "[UI] Re-Auth is in progress; wait for authentication to finish")
		return
	}
	c.pendingStopOverride.Store(0)
	c.desiredRunning.Store(true)
	c.desiredGen.Add(1)
	c.signalWake()
}

// RequestStop immediately signals shutdown to any active Supervisor and clears desiredRunning.
func (c *SessionController) RequestStop() {
	c.clearAutoDisconnectTimer("[Timer] Cleared on disconnect")
	c.desiredRunning.Store(false)
	c.desiredGen.Add(1)
	c.cancelActiveRun("ui_stop")
	c.signalWake()
}

// RequestStopWithPolicy stops the active tunnel session and explicitly instructs the active
// Supervisor whether to run 'gh codespace stop' during teardown (never blocks UI thread T0).
func (c *SessionController) RequestStopWithPolicy(stopCodespace bool) {
	c.clearAutoDisconnectTimer("[Timer] Cleared on disconnect")
	if stopCodespace {
		c.pendingStopOverride.Store(2)
	} else {
		c.pendingStopOverride.Store(1)
	}
	c.desiredRunning.Store(false)
	c.desiredGen.Add(1)

	c.runMu.Lock()
	sup := c.activeSupRef
	cancel := c.activeRunCancel
	c.runMu.Unlock()

	if sup != nil {
		sup.SetStopOnExit(stopCodespace)
		sup.RequestShutdown("ui_stop")
	}
	if cancel != nil {
		cancel()
	}
	c.signalWake()
}

// RequestStopCodespaceNow queues an asynchronous 'gh codespace stop' on lifecycleWorker
// (gated by GitHubGuard, never blocking UI thread T0, and ignored while already stopping).
func (c *SessionController) RequestStopCodespaceNow() bool {
	if c.shuttingDown.Load() || c.reauthRequested.Load() {
		return false
	}
	c.cfgMu.RLock()
	csName := c.baseCfg.CodespaceName
	c.cfgMu.RUnlock()
	if err := ValidateCodespaceName(csName); err != nil {
		c.appendTerminalLog(LogError, "[Codespace] Cannot stop invalid codespace name: "+err.Error())
		return false
	}
	if !c.stopCodespaceRequested.CompareAndSwap(false, true) {
		return false
	}
	c.clearAutoDisconnectTimer("[Timer] Cleared on disconnect")
	c.stoppingCodespace.Store(true)
	c.pendingStopOverride.Store(1) // executeStopCodespaceSequence will invoke the single stop call cleanly
	c.desiredRunning.Store(false)
	c.desiredGen.Add(1)

	c.runMu.Lock()
	sup := c.activeSupRef
	cancel := c.activeRunCancel
	c.runMu.Unlock()
	if sup != nil {
		sup.SetStopOnExit(false)
		sup.RequestShutdown("ui_stop_codespace")
	}
	if cancel != nil {
		cancel()
	}

	c.dirtyMask.Or(DirtyConfig | DirtyTelemetry)
	c.publishSnapshotNow()
	c.signalWake()
	return true
}

// SetStopPolicy validates and atomically persists the disconnect/exit Codespace stop policy ("ask"|"stop"|"keep").
func (c *SessionController) SetStopPolicy(policy string) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	trimmed := strings.ToLower(strings.TrimSpace(policy))
	switch trimmed {
	case StopPolicyAsk, StopPolicyStop, StopPolicyKeep:
	default:
		return fmt.Errorf("invalid stop policy %q (must be ask, stop, or keep)", policy)
	}

	c.cfgMu.Lock()
	c.uiCfg.StopPolicy = trimmed
	if trimmed == StopPolicyStop {
		c.baseCfg.StopOnExit = true
	} else if trimmed == StopPolicyKeep {
		c.baseCfg.StopOnExit = false
	}
	uiCfgCopy := c.uiCfg
	prefPath := c.uiCfgPath
	c.cfgMu.Unlock()

	if sup := c.activeSup.Load(); sup != nil {
		if trimmed == StopPolicyStop {
			sup.SetStopOnExit(true)
		} else if trimmed == StopPolicyKeep {
			sup.SetStopOnExit(false)
		}
	}

	savedPath, saveErr := SaveUIConfig(uiCfgCopy, prefPath)
	if saveErr != nil {
		c.appendTerminalLog(LogWarn, fmt.Sprintf("[Config] Stop policy updated in memory (disk save failed: %v)", saveErr))
	} else {
		c.cfgMu.Lock()
		c.uiCfgPath = savedPath
		c.cfgMu.Unlock()
		c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Config] Disconnect policy set to %s", trimmed))
	}

	c.dirtyMask.Or(DirtyConfig)
	c.publishSnapshotNow()
	return nil
}

// ApplyDisconnectDecision applies a user's disconnect-sheet choice, optionally persisting
// the stop policy and requesting a non-blocking tunnel teardown with stopCodespace.
func (c *SessionController) ApplyDisconnectDecision(stopCodespace bool, remember bool, intent string) (shouldExit bool, err error) {
	if c == nil {
		return false, errors.New("controller is nil")
	}
	if remember {
		policy := StopPolicyKeep
		if stopCodespace {
			policy = StopPolicyStop
		}
		if err := c.SetStopPolicy(policy); err != nil {
			return false, err
		}
	}
	snap := c.Snapshot()
	if snap.State != CtrlStopped && snap.State != CtrlStopping {
		c.RequestStopWithPolicy(stopCodespace)
	}
	return strings.EqualFold(strings.TrimSpace(intent), DisconnectIntentExit), nil
}

func (c *SessionController) SetTransportSettings(req UITransportSettings) error {
	clean, err := NormalizeAndValidateTransportSettings(req)
	if err != nil {
		return err
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	return c.saveTransportLocked(clean)
}

// Serialize all preference writers, but keep cfgMu free during disk I/O.
func (c *SessionController) saveTransportLocked(clean UITransportSettings) error {
	c.cfgMu.RLock()
	next, path := c.uiCfg, c.uiCfgPath
	c.cfgMu.RUnlock()
	clean.store(&next)
	saved, err := SaveUIConfig(next, path)
	if err != nil {
		return errors.New("Could not save transport settings. Check folder permissions.")
	}
	c.cfgMu.Lock()
	c.uiCfg, c.uiCfgPath = next, saved
	clean.apply(&c.baseCfg)
	c.cfgMu.Unlock()
	c.dirtyMask.Or(DirtyConfig)
	c.publishSnapshotNow()
	return nil
}

func (c *SessionController) ApplyCellularPreset() error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.cfgMu.RLock()
	endpoints := c.baseCfg.DoHEndpoints
	c.cfgMu.RUnlock()
	preset := UITransportSettings{ManagedTransport: true, CompatTLS: true, ResolverPool: true, FlowAdapt: true, HealthConfirm: true, DoHEndpoints: endpoints}
	clean, err := NormalizeAndValidateTransportSettings(preset)
	if err != nil {
		preset.DoHEndpoints = ""
		clean = preset
	}
	return c.saveTransportLocked(clean)
}

func (c *SessionController) ResetTransportSettings() error {
	return c.SetTransportSettings(UITransportSettings{})
}

// SetRoutingProfile validates, persists, and live-applies the traffic routing profile ("balanced"|"sticky").
func (c *SessionController) SetRoutingProfile(profile string) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	trimmed := strings.ToLower(strings.TrimSpace(profile))
	switch trimmed {
	case "balanced", "sticky":
	default:
		return fmt.Errorf("invalid routing profile %q (must be balanced or sticky)", profile)
	}

	c.cfgMu.Lock()
	c.uiCfg.RoutingProfile = trimmed
	c.baseCfg.RoutingProfile = trimmed
	uiCfgCopy := c.uiCfg
	prefPath := c.uiCfgPath
	c.cfgMu.Unlock()

	if sup := c.activeSup.Load(); sup != nil {
		sup.SetRoutingProfile(trimmed)
	}

	savedPath, saveErr := SaveUIConfig(uiCfgCopy, prefPath)
	if saveErr != nil {
		c.appendTerminalLog(LogWarn, fmt.Sprintf("[Config] Routing profile updated in memory (disk save failed: %v)", saveErr))
	} else {
		c.cfgMu.Lock()
		c.uiCfgPath = savedPath
		c.cfgMu.Unlock()
		c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Config] Traffic mode set to %s", trimmed))
	}

	c.dirtyMask.Or(DirtyConfig)
	c.publishSnapshotNow()
	return nil
}

// SetTheme strictly validates ("dark"|"light") and persists the UI theme preference.
func (c *SessionController) SetTheme(theme string) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	trimmed := strings.ToLower(strings.TrimSpace(theme))
	switch trimmed {
	case ThemeDark, ThemeLight:
	default:
		return fmt.Errorf("invalid theme %q (must be dark or light)", theme)
	}

	c.cfgMu.Lock()
	c.uiCfg.Theme = trimmed
	uiCfgCopy := c.uiCfg
	prefPath := c.uiCfgPath
	c.cfgMu.Unlock()

	savedPath, saveErr := SaveUIConfig(uiCfgCopy, prefPath)
	if saveErr != nil {
		c.appendTerminalLog(LogWarn, fmt.Sprintf("[Config] Theme updated in memory (disk save failed: %v)", saveErr))
	} else {
		c.cfgMu.Lock()
		c.uiCfgPath = savedPath
		c.cfgMu.Unlock()
	}

	c.dirtyMask.Or(DirtyConfig)
	c.publishSnapshotNow()
	return nil
}

// ToggleStartStop toggles desired running state cleanly from UI button or tray menu.
func (c *SessionController) ToggleStartStop() {
	snap := c.Snapshot()
	if snap.State == CtrlStopped && !c.desiredRunning.Load() {
		c.RequestStart()
		return
	}
	c.RequestStop()
}

// NotifySystemSuspend forwards OS power-suspend notifications wait-free to the active Supervisor.
func (c *SessionController) NotifySystemSuspend() {
	if c == nil || c.shuttingDown.Load() {
		return
	}
	if sup := c.activeSup.Load(); sup != nil {
		sup.NotifySystemSuspend()
	}
}

// NotifySystemWake forwards OS power-resume notifications wait-free to the active Supervisor
// and wakes timerWorker so wall-clock auto-disconnect deadlines are evaluated immediately.
func (c *SessionController) NotifySystemWake(reason string) {
	if c == nil || c.shuttingDown.Load() {
		return
	}
	if sup := c.activeSup.Load(); sup != nil {
		sup.NotifySystemWake(reason)
	}
	c.signalTimerWake()
}

func (c *SessionController) cancelActiveRun(reason string) {
	c.runMu.Lock()
	sup := c.activeSupRef
	cancel := c.activeRunCancel
	c.runMu.Unlock()

	if sup != nil {
		sup.RequestShutdown(reason)
	}
	if cancel != nil {
		cancel()
	}
}

func (c *SessionController) setQuotaCancel(gen uint64, cancel context.CancelFunc) {
	c.quotaCancelMu.Lock()
	prev := c.quotaCancel
	c.quotaCancel = cancel
	c.quotaCancelGen = gen
	c.quotaCancelMu.Unlock()
	if prev != nil {
		prev()
	}
}

func (c *SessionController) clearQuotaCancel(gen uint64) {
	c.quotaCancelMu.Lock()
	if c.quotaCancelGen == gen {
		c.quotaCancel = nil
	}
	c.quotaCancelMu.Unlock()
}

func (c *SessionController) cancelInFlightQuota() {
	c.quotaCancelMu.Lock()
	cancel := c.quotaCancel
	c.quotaCancel = nil
	c.quotaCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// SetCodespaceName validates, persists to netshaper_ui.json, and updates active Config + GitHubGuard cache.
// Strictly rejected while a tunnel session is active so start/stop codespace names can never drift.
func (c *SessionController) SetCodespaceName(name string) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	trimmed := strings.TrimSpace(name)
	if err := ValidateCodespaceName(trimmed); err != nil {
		c.appendTerminalLog(LogError, "[Config] Invalid codespace name: "+err.Error())
		return err
	}

	c.cfgMu.Lock()
	if c.ctrlState != CtrlStopped || c.desiredRunning.Load() {
		c.cfgMu.Unlock()
		err := errors.New("stop the active tunnel before changing Codespace name")
		c.appendTerminalLog(LogWarn, "[Config] "+err.Error())
		return err
	}
	c.baseCfg.CodespaceName = trimmed
	c.uiCfg.CodespaceName = trimmed
	c.lastErr = ""
	c.quotaInfo = QuotaInfo{}
	c.authGen.Add(1)
	uiCfgCopy := c.uiCfg
	prefPath := c.uiCfgPath
	cachePath := c.baseCfg.CodespaceCachePath
	c.cfgMu.Unlock()

	telemetryPrivacy.RegisterSecretLiteral(trimmed)
	c.cancelInFlightQuota()
	savedPath, saveErr := SaveUIConfig(uiCfgCopy, prefPath)
	if saveErr != nil {
		c.appendTerminalLog(LogWarn, fmt.Sprintf("[Config] Updated in memory (disk save failed: %v)", saveErr))
	} else {
		c.cfgMu.Lock()
		c.uiCfgPath = savedPath
		c.cfgMu.Unlock()
		c.appendTerminalLog(LogSuccess, "[Config] Codespace selection updated")
	}

	// Re-bind persistent warm-state cache to the new codespace name immediately.
	if c.guard != nil && strings.TrimSpace(cachePath) != "" {
		c.guard.SetStateCache(NewCodespaceStateCache(trimmed, cachePath))
	}
	c.dirtyMask.Or(DirtyConfig | DirtyQuota)
	c.publishSnapshotNow()
	return nil
}

// RequestReAuth triggers asynchronous account switch / re-auth on lifecycleWorker (never blocks UI thread T0).
func (c *SessionController) RequestReAuth() error {
	if c.shuttingDown.Load() {
		return errors.New("controller shutting down")
	}
	if !c.reauthRequested.CompareAndSwap(false, true) {
		return errors.New("re-auth already in progress")
	}
	c.clearAutoDisconnectTimer("[Timer] Cleared on disconnect")
	c.authGen.Add(1)
	c.cancelInFlightQuota()
	c.desiredRunning.Store(false)
	c.desiredGen.Add(1)
	c.cancelActiveRun("ui_reauth")
	c.appendTerminalLog(LogInfo, "[Auth] Switch Account / Re-Auth requested â€” stopping active tunnel...")
	c.signalWake()
	return nil
}

// RequestQuotaCheck executes a strictly manual, GitHubGuard-gated Codespace quota/machine query.
// Zero background timers ever invoke this function.
func (c *SessionController) RequestQuotaCheck() bool {
	if c.shuttingDown.Load() {
		return false
	}
	if !c.quotaBusy.CompareAndSwap(false, true) {
		return false
	}

	gen := c.authGen.Load()
	qParentCtx, qParentCancel := context.WithCancel(c.stopCtx)
	c.setQuotaCancel(gen, qParentCancel)

	c.cfgMu.Lock()
	if c.authGen.Load() != gen {
		c.cfgMu.Unlock()
		c.clearQuotaCancel(gen)
		qParentCancel()
		c.quotaBusy.Store(false)
		return false
	}
	c.quotaInfo.Loading = true
	c.quotaInfo.Error = ""
	c.quotaInfo.GuardBlocked = ""
	c.cfgMu.Unlock()
	c.dirtyMask.Or(DirtyQuota)
	c.publishSnapshotNow()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() {
			c.clearQuotaCancel(gen)
			qParentCancel()
			c.quotaBusy.Store(false)
		}()
		c.runQuotaCheck(qParentCtx, gen)
	}()
	return true
}

// ShutdownAndWait performs a bounded ordered shutdown of any active Supervisor and exits background workers.
func (c *SessionController) ShutdownAndWait(timeout time.Duration) {
	c.closeOnce.Do(func() {
		c.shuttingDown.Store(true)
		c.desiredRunning.Store(false)
		c.desiredGen.Add(1)
		c.cancelInFlightQuota()
		c.cancelActiveRun("ui_exit")
		c.signalWake()
		c.stopCancel()

		done := make(chan struct{})
		go func() {
			c.wg.Wait()
			close(done)
		}()
		if timeout <= 0 {
			timeout = 14 * time.Second
		}
		select {
		case <-done:
		case <-time.After(timeout):
		}
	})
}

// -----------------------------------------------------------------------------
// Serialized Lifecycle Worker (ONLY goroutine allowed to run Supervisor / Re-Auth)
// -----------------------------------------------------------------------------

func (c *SessionController) lifecycleWorker() {
	defer c.wg.Done()

	for {
		if c.shuttingDown.Load() {
			c.setCtrlState(CtrlStopped)
			return
		}

		if c.reauthRequested.Load() {
			c.executeReAuthSequence()
			continue
		}

		if c.stopCodespaceRequested.Load() {
			c.executeStopCodespaceSequence()
			continue
		}

		if c.desiredRunning.Load() {
			c.runSingleSupervisorSession()
			continue
		}

		select {
		case <-c.wakeCh:
		case <-c.stopCtx.Done():
			c.setCtrlState(CtrlStopped)
			return
		}
	}
}

func (c *SessionController) runSingleSupervisorSession() {
	c.cfgMu.RLock()
	cfg := c.baseCfg
	c.cfgMu.RUnlock()

	if err := ValidateCodespaceName(cfg.CodespaceName); err != nil {
		c.desiredRunning.Store(false)
		c.setLastError(err.Error())
		c.appendTerminalLog(LogError, "[Start] Aborted: "+err.Error())
		c.setCtrlState(CtrlStopped)
		return
	}

	// In production GUI mode (no mock SupervisorDepsFactory), fail fast with 0 API calls
	// if the unconfigured placeholder "my-codespace" is still set.
	if c.deps.SupervisorDepsFactory == nil && strings.EqualFold(cfg.CodespaceName, DefaultCodespaceName) && !cfg.CodespaceExplicit {
		msg := "Set Codespace name in Account tab first"
		c.desiredRunning.Store(false)
		c.setLastError(msg)
		c.appendTerminalLog(LogError, "[Start] Aborted: placeholder 'my-codespace' is not configured â€” enter your Codespace name in Account tab and click Apply")
		c.setCtrlState(CtrlStopped)
		return
	}

	c.setLastError("")
	c.setCtrlState(CtrlStarting)

	// Starting a brand-new user session clears any previous session's Shutdown churn brake
	// while strictly preserving sliding 5m/1h API budgets and active WAF 429 cooldowns.
	if c.guard != nil {
		c.guard.ClearSessionStopped()
		if strings.TrimSpace(cfg.CodespaceCachePath) != "" {
			c.guard.SetStateCache(NewCodespaceStateCache(cfg.CodespaceName, cfg.CodespaceCachePath))
		}
	}

	eventLogger, err := c.deps.OpenLogger(cfg)
	if err != nil {
		c.desiredRunning.Store(false)
		c.setLastError("log open failed: " + err.Error())
		c.appendTerminalLog(LogError, "[Start] Unable to open log file: "+err.Error())
		c.setCtrlState(CtrlStopped)
		return
	}
	logPath, archCfg := resolveArchiveLogConfig(cfg)
	if eventLogger.logPath != "" {
		logPath = eventLogger.logPath
	}
	if eventLogger.archive.ArchiveDir != "" {
		archCfg.ArchiveDir = eventLogger.archive.ArchiveDir
	}
	c.exportMu.Lock()
	c.lastLogPath = logPath
	c.lastArchiveDir = archCfg.ArchiveDir
	c.exportMu.Unlock()
	c.activeLogger.Store(eventLogger)
	defer c.activeLogger.Store(nil)

	// Attach off-datapath observer invoked strictly on EventLogger.writerLoop().
	eventLogger.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		localTS := parseLogRecordLocalTime(rec.Timestamp)
		c.logs.AppendAt(localTS, sev, line)
		c.smartLogs.AppendAt(localTS, sev, line)
	})

	var metricsEmitter *MetricsEmitter
	if c.deps.OpenMetrics != nil {
		if m, mErr := c.deps.OpenMetrics(cfg, eventLogger.SessionID()); mErr == nil {
			metricsEmitter = m
		}
	}
	if c.guard != nil {
		c.guard.SetSinks(eventLogger, metricsEmitter)
		defer c.guard.SetSinks(nil, nil)
		if gs := c.guard.CachedSnapshot(); gs.ThrottleWaitMS > 0 {
			c.guard.logThrottle("ui_start", GuardClassRecovery, gs.ThrottleReason, time.Duration(gs.ThrottleWaitMS)*time.Millisecond, gs)
			c.appendTerminalLog(LogWarn, fmt.Sprintf("[WAF Guard] Waiting %s (%s) before spawning gh",
				FormatDurationShort(time.Duration(gs.ThrottleWaitMS)*time.Millisecond), gs.ThrottleReason))
		}
	}

	var supDeps SupervisorDeps
	if c.deps.SupervisorDepsFactory != nil {
		supDeps = c.deps.SupervisorDepsFactory(cfg, c.guard, metricsEmitter)
	} else {
		supDeps = SupervisorDeps{
			Metrics:     metricsEmitter,
			GitHubGuard: c.guard,
		}
	}
	// Enforce single shared process-lifetime GitHubGuard even if custom factory omitted it.
	if supDeps.GitHubGuard == nil {
		supDeps.GitHubGuard = c.guard
	}
	prevOnState := supDeps.OnStateChange
	supDeps.OnStateChange = func(from, to SupervisorState) {
		if prevOnState != nil {
			prevOnState(from, to)
		}
		var newState ControllerState
		var changed bool
		switch to {
		case StateHealthy:
			c.cfgMu.Lock()
			changed = c.ctrlState != CtrlRunning
			c.ctrlState = CtrlRunning
			newState = CtrlRunning
			if c.sessionAt.IsZero() {
				c.sessionAt = c.deps.NowFn()
			}
			c.cfgMu.Unlock()
		case StateDegraded:
			c.cfgMu.Lock()
			changed = c.ctrlState != CtrlDegraded
			c.ctrlState = CtrlDegraded
			newState = CtrlDegraded
			c.cfgMu.Unlock()
		case StateShutdown:
			c.cfgMu.Lock()
			changed = c.ctrlState != CtrlStopping
			c.ctrlState = CtrlStopping
			newState = CtrlStopping
			c.cfgMu.Unlock()
		default:
			c.cfgMu.Lock()
			if c.ctrlState != CtrlStopping {
				changed = c.ctrlState != CtrlStarting
				c.ctrlState = CtrlStarting
				newState = CtrlStarting
			}
			c.cfgMu.Unlock()
		}
		c.signalSnapshot()
		if changed && c.deps.OnStateTransition != nil {
			c.deps.OnStateTransition(newState)
		}
	}

	c.cfgMu.Lock()
	c.bootedTransport = transportSettingsFromConfig(cfg)
	c.hasActiveSession = true
	c.cfgMu.Unlock()
	sup := NewSupervisor(cfg, eventLogger, supDeps)
	runCtx, runCancel := context.WithCancel(context.Background())
	runDoneCh := make(chan error, 1)

	c.cfgMu.Lock()
	c.sessionAt = time.Time{}
	c.cfgMu.Unlock()

	c.runMu.Lock()
	c.activeSupRef = sup
	c.activeRunCancel = runCancel
	c.runMu.Unlock()
	c.activeSup.Store(sup)

	if ov := c.pendingStopOverride.Load(); ov != 0 {
		sup.SetStopOnExit(ov == 2)
	}

	// If Stop or Re-Auth raced right before we stored activeSupRef, cancel immediately before spawning Run().
	if !c.desiredRunning.Load() || c.shuttingDown.Load() || c.reauthRequested.Load() || c.stopCodespaceRequested.Load() {
		sup.RequestShutdown("ui_stop_before_run")
		runCancel()
	}

	go func() {
		runDoneCh <- sup.Run(runCtx)
	}()

	var runErr error
	running := true
	for running {
		select {
		case runErr = <-runDoneCh:
			running = false
		case <-c.wakeCh:
			if !c.desiredRunning.Load() || c.shuttingDown.Load() || c.reauthRequested.Load() || c.stopCodespaceRequested.Load() {
				c.setCtrlState(CtrlStopping)
				if ov := c.pendingStopOverride.Load(); ov != 0 {
					sup.SetStopOnExit(ov == 2)
				}
				sup.RequestShutdown("ui_stop")
				runCancel()
			}
		case <-c.stopCtx.Done():
			c.setCtrlState(CtrlStopping)
			sup.RequestShutdown("ui_exit")
			runCancel()
		}
	}

	// Strictly joined <-runDoneCh: executeOrderedShutdown() has 100% completed!
	runCancel()
	c.runMu.Lock()
	c.activeSupRef = nil
	c.activeRunCancel = nil
	c.runMu.Unlock()
	c.activeSup.Store(nil)
	c.cfgMu.Lock()
	c.hasActiveSession = false
	c.cfgMu.Unlock()

	if runErr != nil && c.desiredRunning.Load() && !c.shuttingDown.Load() {
		c.desiredRunning.Store(false)
		c.setLastError(runErr.Error())
		c.appendTerminalLog(LogError, "[Supervisor] Exited with error: "+runErr.Error())
	}

	c.clearAutoDisconnectTimer("[Timer] Cleared on disconnect")
	c.pendingStopOverride.Store(0)
	c.cfgMu.Lock()
	changed := c.ctrlState != CtrlStopped
	c.sessionAt = time.Time{}
	c.ctrlState = CtrlStopped
	c.cfgMu.Unlock()
	c.publishSnapshotNow()
	if changed && c.deps.OnStateTransition != nil {
		c.deps.OnStateTransition(CtrlStopped)
	}
}

func (c *SessionController) executeReAuthSequence() {
	defer c.reauthRequested.Store(false)
	c.authGen.Add(1)
	c.billingForbiddenAuthGen.Store(-1)
	c.cancelInFlightQuota()
	c.setCtrlState(CtrlReauthing)
	c.setLastError("")

	// Immediately clear any stale quota/VM metadata from the previous account.
	c.cfgMu.Lock()
	cachePath := c.baseCfg.CodespaceCachePath
	csName := c.baseCfg.CodespaceName
	c.quotaInfo = QuotaInfo{}
	c.cfgMu.Unlock()
	c.dirtyMask.Or(DirtyQuota)

	// Step 0: Wipe stale codespace_state_cache.json and clear cached stopped brake.
	if strings.TrimSpace(cachePath) != "" {
		if err := os.Remove(cachePath); err == nil {
			c.appendTerminalLog(LogInfo, "[Auth] Cleared stale codespace_state_cache.json")
		} else if !errors.Is(err, os.ErrNotExist) {
			c.appendTerminalLog(LogWarn, fmt.Sprintf("[Auth] Could not remove state cache: %v", err))
		}
		if c.guard != nil {
			c.guard.ClearSessionStopped()
			c.guard.SetStateCache(NewCodespaceStateCache(csName, cachePath))
		}
	}

	authCtx, cancel := context.WithTimeout(c.stopCtx, 5*time.Minute)
	defer cancel()

	authCtx = context.WithValue(authCtx, authPromptKey{}, func(code string) {
		if code == "" {
			c.authCode.Store(nil)
		} else {
			telemetryPrivacy.RegisterEphemeralSecret(code)
			c.authCode.Store(&code)
		}
		c.dirtyMask.Or(DirtyAuth)
		c.signalSnapshot()
	})
	defer c.authCode.Store(nil)
	c.appendTerminalLog(LogInfo, "[Auth] Sign in through the browser. Check Account for the device code.")
	code1, err1 := c.deps.RunInteractiveGH(authCtx, "auth", "login")
	if err1 != nil || code1 != 0 {
		msg := fmt.Sprintf("gh auth login exited with code %d", code1)
		if err1 != nil {
			msg = "GitHub browser login failed"
		}
		c.appendTerminalLog(LogError, "[Auth] "+msg)
		c.cfgMu.Lock()
		c.authInfo.Error = msg
		c.authInfo.StatusText = "Re-Auth aborted"
		c.authInfo.CheckedAt = c.deps.NowFn()
		c.cfgMu.Unlock()
		c.dirtyMask.Or(DirtyAuth)
		c.setCtrlState(CtrlStopped)
		return
	}
	c.appendTerminalLog(LogSuccess, "[Auth] Step 1/2 complete: gh auth login succeeded")

	// Step 2: Interactive `gh auth refresh -h github.com -s codespace`.
	c.appendTerminalLog(LogInfo, "[Auth] Step 2/2: Running 'gh auth refresh -h github.com -s codespace'...")
	code2, err2 := c.deps.RunInteractiveGH(authCtx, "auth", "refresh", "-h", "github.com", "-s", "codespace")
	if err2 != nil || code2 != 0 {
		msg := fmt.Sprintf("gh auth refresh exited with code %d", code2)
		if err2 != nil {
			msg = "GitHub scope refresh failed"
		}
		c.appendTerminalLog(LogError, "[Auth] "+msg)
		c.cfgMu.Lock()
		c.authInfo.Error = msg
		c.authInfo.StatusText = "Codespace scope refresh failed"
		c.authInfo.CheckedAt = c.deps.NowFn()
		c.cfgMu.Unlock()
		c.dirtyMask.Or(DirtyAuth)
		c.setCtrlState(CtrlStopped)
		return
	}
	c.appendTerminalLog(LogSuccess, "[Auth] Step 2/2 complete: codespace scope refreshed")

	// Step 3: Silent hidden `gh auth status` to refresh active username & scopes (multi-account aware).
	statusCtx, statusCancel := context.WithTimeout(c.stopCtx, c.deps.QuotaTimeout)
	stdout, stderr, _, stErr := c.deps.RunSilentGH(statusCtx, "auth", "status")
	statusCancel()

	combined := stdout + "\n" + stderr
	info := ParseGHAuthStatus(combined)
	info.CheckedAt = c.deps.NowFn()

	// Fallback A: query live hidden `gh api /user --jq .login` before falling back to local hosts.yml,
	// so live account switches never return a stale host username from disk.
	if info.Username == "" {
		uCtx, uCancel := context.WithTimeout(c.stopCtx, c.deps.QuotaTimeout)
		uOut, _, uCode, uErr := c.deps.RunSilentGH(uCtx, "api", "/user", "--jq", ".login")
		uCancel()
		if uErr == nil && uCode == 0 {
			login := strings.Trim(strings.TrimSpace(uOut), `"'`)
			if login != "" && !strings.ContainsAny(login, " \t\r\n") {
				info.LoggedIn = true
				info.Username = login
				info.StatusText = "Authenticated (GitHub API)"
			}
		}
	}

	// Fallback B: offline local GitHub CLI hosts.yml read if both `gh auth status` and live API failed.
	if info.Username == "" {
		if localUser := c.deps.ReadLocalHostsFn(); localUser != "" {
			info.LoggedIn = true
			info.Username = localUser
			info.StatusText = "Authenticated (local gh config)"
		}
	}

	if stErr != nil && !info.LoggedIn {
		info.Error = stErr.Error()
		info.StatusText = "Auth status check failed"
	}

	c.authGen.Add(1)
	c.billingForbiddenAuthGen.Store(-1)
	c.cancelInFlightQuota()
	c.saveMu.Lock()
	c.cfgMu.Lock()
	c.authInfo = info
	c.quotaInfo = QuotaInfo{}
	c.uiCfg.LastAccount = info.Username
	uiCfgCopy := c.uiCfg
	prefPath := c.uiCfgPath
	c.cfgMu.Unlock()

	if info.Username != "" {
		_, _ = SaveUIConfig(uiCfgCopy, prefPath)
		c.appendTerminalLog(LogSuccess, "[Auth] Active GitHub account verified")
	} else {
		c.appendTerminalLog(LogInfo, "[Auth] Re-Auth sequence completed")
	}

	c.saveMu.Unlock()
	c.dirtyMask.Or(DirtyAuth | DirtyQuota)
	c.setCtrlState(CtrlStopped)
}

func (c *SessionController) executeStopCodespaceSequence() {
	defer func() {
		c.stoppingCodespace.Store(false)
		c.stopCodespaceRequested.Store(false)
		c.dirtyMask.Or(DirtyConfig | DirtyTelemetry)
		c.publishSnapshotNow()
	}()

	c.cfgMu.RLock()
	csName := c.baseCfg.CodespaceName
	stopTimeout := c.baseCfg.StopTimeout
	c.cfgMu.RUnlock()

	if stopTimeout <= 0 {
		stopTimeout = DefaultStopTimeout
	}
	if err := ValidateCodespaceName(csName); err != nil {
		c.appendTerminalLog(LogError, "[Codespace] Stop aborted: "+err.Error())
		return
	}

	var stopRes *GuardReservation
	if c.guard != nil {
		var wait time.Duration
		var blockReason string
		stopRes, wait, blockReason = c.guard.Reserve("ui_stop_codespace", GuardClassStop)
		if stopRes == nil {
			msg := fmt.Sprintf("Stop deferred by GitHub API guard (%s, wait %s)", blockReason, wait.Round(time.Second))
			c.appendTerminalLog(LogWarn, "[Codespace] "+msg)
			c.setLastError(msg)
			return
		}
	}

	c.appendTerminalLog(LogInfo, fmt.Sprintf("[Codespace] Stopping Codespace %s...", csName))
	stopCtx, cancel := context.WithTimeout(c.stopCtx, stopTimeout)
	stdout, stderr, code, err := c.deps.RunSilentGH(stopCtx, "codespace", "stop", "-c", csName)
	holdDispatch(stopRes).finishLegacyCommand(err)
	cancel()

	if err != nil || code != 0 {
		combined := strings.TrimSpace(stderr)
		if combined == "" {
			combined = strings.TrimSpace(stdout)
		}
		if combined == "" && err != nil {
			combined = err.Error()
		}
		if c.guard != nil && IsQuotaRateLimitOrWAF(combined) {
			c.guard.RecordFailure(combined)
		}
		errMsg := truncateUTF8(combined, 140)
		c.setLastError("Stop server failed: " + errMsg)
		c.appendTerminalLog(LogError, "[Codespace] Stop failed: "+errMsg)
		return
	}

	if c.guard != nil {
		c.guard.MarkCodespaceState("Shutdown")
	}
	c.cfgMu.Lock()
	c.lastErr = ""
	if c.quotaInfo.Checked && strings.EqualFold(c.quotaInfo.CodespaceName, csName) {
		c.quotaInfo.CodespaceState = "Shutdown"
	}
	c.cfgMu.Unlock()
	c.dirtyMask.Or(DirtyQuota)
	c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Codespace] Stopped %s", csName))
}

// -----------------------------------------------------------------------------
// Strictly On-Demand Quota Checker (0 Background Calls, 403 Scope Safe)
// -----------------------------------------------------------------------------

func (c *SessionController) runQuotaCheck(qParentCtx context.Context, gen uint64) {
	if c.authGen.Load() != gen || qParentCtx.Err() != nil {
		return
	}

	c.cfgMu.RLock()
	csName := c.baseCfg.CodespaceName
	sessionAt := c.sessionAt
	c.cfgMu.RUnlock()

	var sessDur time.Duration
	if !sessionAt.IsZero() {
		sessDur = c.deps.NowFn().Sub(sessionAt)
		if sessDur < 0 {
			sessDur = 0
		}
	}

	// Gate 1: GitHubGuard budget + spacing + cooldown check (GuardClassOptional leaves 3/5m & 6/1h reserved for recovery).
	var qRes *GuardReservation
	if c.guard != nil {
		var wait time.Duration
		var blockReason string
		qRes, wait, blockReason = c.guard.Reserve("ui_quota_codespaces", GuardClassOptional)
		if qRes == nil {
			msg := fmt.Sprintf("Blocked by WAF guard (%s, wait %s)", blockReason, wait.Round(time.Second))
			c.cfgMu.Lock()
			if c.authGen.Load() != gen {
				c.cfgMu.Unlock()
				return
			}
			c.appendTerminalLog(LogWarn, "[Quota] "+msg)
			c.quotaInfo.Loading = false
			c.quotaInfo.CheckedAt = c.deps.NowFn()
			c.quotaInfo.GuardBlocked = msg
			c.quotaInfo.SessionDuration = sessDur
			c.cfgMu.Unlock()
			c.dirtyMask.Or(DirtyQuota)
			c.publishSnapshotNow()
			return
		}
		if c.authGen.Load() != gen || qParentCtx.Err() != nil {
			qRes.RefundPreNetwork("quota_cancelled_before_gh")
			return
		}
	}

	c.appendTerminalLog(LogInfo, "[Quota] Querying GitHub Codespaces API (on-demand)...")
	qCtx, cancel := context.WithTimeout(qParentCtx, c.deps.QuotaTimeout)
	stdout, stderr, code, err := c.deps.RunSilentGH(qCtx, "api", "/user/codespaces")
	holdDispatch(qRes).finishLegacyCommand(err)
	cancel()

	if c.authGen.Load() != gen {
		return
	}

	if err != nil || code != 0 {
		combined := strings.TrimSpace(stderr)
		if combined == "" && err != nil {
			combined = err.Error()
		}
		// Only penalize GitHubGuard on genuine rate-limit/WAF/429 signatures.
		if c.guard != nil && IsQuotaRateLimitOrWAF(combined) {
			c.guard.RecordFailure(combined)
		}
		errMsg := truncateUTF8(combined, 140)
		c.cfgMu.Lock()
		if c.authGen.Load() != gen {
			c.cfgMu.Unlock()
			return
		}
		c.appendTerminalLog(LogError, "[Quota] /user/codespaces failed: "+errMsg)
		c.quotaInfo.Loading = false
		c.quotaInfo.Checked = true
		c.quotaInfo.CheckedAt = c.deps.NowFn()
		c.quotaInfo.SessionDuration = sessDur
		c.quotaInfo.Error = errMsg
		c.cfgMu.Unlock()
		c.dirtyMask.Or(DirtyQuota)
		c.publishSnapshotNow()
		return
	}

	qInfo, ownerLogin, parseErr := ParseCodespacesAPIJSON([]byte(stdout), csName)
	qInfo.Checked = true
	qInfo.Loading = false
	qInfo.CheckedAt = c.deps.NowFn()
	qInfo.SessionDuration = sessDur
	if parseErr != nil {
		qInfo.Error = parseErr.Error()
		c.cfgMu.Lock()
		if c.authGen.Load() != gen {
			c.cfgMu.Unlock()
			return
		}
		c.appendTerminalLog(LogWarn, "[Quota] "+parseErr.Error())
		c.quotaInfo = qInfo
		c.cfgMu.Unlock()
		c.dirtyMask.Or(DirtyQuota)
		c.publishSnapshotNow()
		return
	}

	if ownerLogin != "" {
		c.cfgMu.Lock()
		if c.authGen.Load() != gen {
			c.cfgMu.Unlock()
			return
		}
		if !strings.EqualFold(c.authInfo.Username, ownerLogin) {
			c.authInfo.LoggedIn = true
			c.authInfo.Username = ownerLogin
			c.authInfo.StatusText = "Verified via Codespaces API"
			c.uiCfg.LastAccount = ownerLogin
		}
		c.cfgMu.Unlock()
	}

	if c.authGen.Load() != gen || qParentCtx.Err() != nil {
		return
	}

	// Optional Billing Usage query â€” strictly gated by GitHubGuard spacing (2s) and isolated from 403 scope penalties.
	if ownerLogin != "" && ValidateCodespaceName(ownerLogin) == nil {
		if c.billingForbiddenAuthGen.Load() == int64(gen) {
			qInfo.BillingAvailable = false
			qInfo.BillingNote = "Billing scope unavailable (HTTP 403) â€” cached for active account"
		} else {
			billingAllowed := true
			var bRes *GuardReservation
			if c.guard != nil {
				var wait time.Duration
				var why string
				bRes, wait, why = c.guard.Reserve("ui_quota_billing", GuardClassOptional)
				if bRes == nil && why == "min_call_spacing" && wait > 0 && wait <= 3*time.Second {
					tm := time.NewTimer(wait + 25*time.Millisecond)
					select {
					case <-tm.C:
						if c.authGen.Load() != gen {
							return
						}
						bRes, _, why = c.guard.Reserve("ui_quota_billing", GuardClassOptional)
					case <-qParentCtx.Done():
						tm.Stop()
						return
					case <-c.stopCtx.Done():
						tm.Stop()
						bRes = nil
					}
				}
				if bRes == nil {
					billingAllowed = false
					qInfo.BillingNote = fmt.Sprintf("Billing check skipped (%s) â€” showing machine tier", why)
				} else if c.authGen.Load() != gen || qParentCtx.Err() != nil {
					bRes.RefundPreNetwork("billing_cancelled_before_gh")
					return
				}
			}

			if billingAllowed {
				bCtx, bCancel := context.WithTimeout(qParentCtx, c.deps.QuotaTimeout)
				bOut, bErrOut, bCode, bErr := c.deps.RunSilentGH(bCtx, "api", fmt.Sprintf("/users/%s/settings/billing/usage", ownerLogin))
				holdDispatch(bRes).finishLegacyCommand(bErr)
				bCancel()

				if c.authGen.Load() != gen {
					return
				}

				if bErr == nil && bCode == 0 {
					if used, inc, ok := ParseBillingUsageJSON([]byte(bOut)); ok {
						qInfo.BillingAvailable = true
						qInfo.CoreHoursUsed = used
						qInfo.CoreHoursIncluded = inc
						qInfo.BillingNote = "Live GitHub billing usage"
					} else {
						qInfo.BillingAvailable = false
						qInfo.BillingNote = "No Codespaces billing items reported â€” showing machine tier"
					}
				} else {
					combinedB := strings.TrimSpace(bErrOut)
					if combinedB == "" && bErr != nil {
						combinedB = bErr.Error()
					}
					// CRITICAL: Separate missing billing-scope HTTP 403 from real WAF/rate-limit 429!
					// Billing-scope 403 MUST NEVER call guard.RecordFailure() or block tunnel boots.
					if IsQuotaRateLimitOrWAF(combinedB) {
						if c.guard != nil {
							c.guard.RecordFailure(combinedB)
						}
						qInfo.BillingNote = "Billing query rate-limited (WAF guard engaged)"
					} else if IsQuotaBillingScope403(combinedB) {
						c.billingForbiddenAuthGen.Store(int64(gen))
						qInfo.BillingAvailable = false
						qInfo.BillingNote = "Billing scope unavailable (HTTP 403) â€” using machine tier & local timer"
					} else {
						qInfo.BillingAvailable = false
						qInfo.BillingNote = "Billing endpoint unavailable â€” using machine tier & local timer"
					}
				}
			}
		}
	} else {
		qInfo.BillingNote = "Showing machine tier & local session timer"
	}

	c.cfgMu.Lock()
	if c.authGen.Load() != gen {
		c.cfgMu.Unlock()
		return
	}
	c.quotaInfo = qInfo
	c.cfgMu.Unlock()

	c.appendTerminalLog(LogSuccess, fmt.Sprintf("[Quota] %s | state=%s | %s (%d vCPU, %dGB RAM)",
		qInfo.CodespaceName, qInfo.CodespaceState, qInfo.MachineDisplay, qInfo.CPUs, qInfo.MemoryGB))
	c.dirtyMask.Or(DirtyQuota | DirtyAuth)
	c.publishSnapshotNow()
}

// -----------------------------------------------------------------------------
// Wait-Free 1Hz Snapshot Publisher (0 Locks on ProxyServer / TunnelPool / GitHubGuard)
// -----------------------------------------------------------------------------

func (c *SessionController) snapshotPublisher() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.deps.SnapshotInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopCtx.Done():
			return
		case <-ticker.C:
			c.publishSnapshotNow()
		case <-c.snapWakeCh:
			c.publishSnapshotNow()
		}
	}
}

func (c *SessionController) computeSpeedBPS(now time.Time, active bool, bytesUp, bytesDown uint64) (int64, int64) {
	c.speedMu.Lock()
	defer c.speedMu.Unlock()

	if !active {
		c.speedPrevAt = time.Time{}
		c.speedPrevBytesUp = 0
		c.speedPrevBytesDn = 0
		c.speedLastUpBPS = 0
		c.speedLastDnBPS = 0
		return 0, 0
	}

	if c.speedPrevAt.IsZero() {
		c.speedPrevAt = now
		c.speedPrevBytesUp = bytesUp
		c.speedPrevBytesDn = bytesDown
		c.speedLastUpBPS = 0
		c.speedLastDnBPS = 0
		return 0, 0
	}

	dt := now.Sub(c.speedPrevAt)
	if dt < 500*time.Millisecond {
		return c.speedLastUpBPS, c.speedLastDnBPS
	}
	if dt > 5*time.Second || bytesUp < c.speedPrevBytesUp || bytesDown < c.speedPrevBytesDn {
		c.speedPrevAt = now
		c.speedPrevBytesUp = bytesUp
		c.speedPrevBytesDn = bytesDown
		c.speedLastUpBPS = 0
		c.speedLastDnBPS = 0
		return 0, 0
	}

	secs := dt.Seconds()
	upBPS := int64(float64(bytesUp-c.speedPrevBytesUp) / secs)
	dnBPS := int64(float64(bytesDown-c.speedPrevBytesDn) / secs)
	c.speedPrevAt = now
	c.speedPrevBytesUp = bytesUp
	c.speedPrevBytesDn = bytesDown
	c.speedLastUpBPS = upBPS
	c.speedLastDnBPS = dnBPS
	return upBPS, dnBPS
}

func (c *SessionController) publishSnapshotNow() {
	c.cfgMu.RLock()
	cfg := c.baseCfg
	uiCfg := c.uiCfg
	transport := transportSettingsFromConfig(cfg)
	restart := c.hasActiveSession && transport != c.bootedTransport
	ctrlSt := c.ctrlState
	lastErr := c.lastErr
	auth := c.authInfo
	quota := c.quotaInfo
	sessAt := c.sessionAt
	cfgPath := c.uiCfgPath
	c.cfgMu.RUnlock()

	now := c.deps.NowFn()
	var uptime time.Duration
	if !sessAt.IsZero() && (ctrlSt == CtrlRunning || ctrlSt == CtrlDegraded) {
		uptime = now.Sub(sessAt)
		if uptime < 0 {
			uptime = 0
		}
	}
	if quota.Checked && !sessAt.IsZero() {
		quota.SessionDuration = uptime
	}

	stoppingCS := c.stoppingCodespace.Load()
	timerActive, timerRemSec, timerAction := c.readTimerState(now.Round(0))
	snap := UISnapshot{
		BuildVersion:             BuildVersion,
		TransportSettings:        transport,
		TransportRestartRequired: restart,
		State:                    ctrlSt,
		SupervisorState:          StateShutdown,
		CodespaceName:            cfg.CodespaceName,
		LocalAddr:                cfg.LocalAddr(),
		PoolSize:                 cfg.PoolSize,
		MaxActiveConns:           cfg.MaxActiveConns,
		SessionStartedAt:         sessAt,
		Uptime:                   uptime,
		LastError:                lastErr,
		Auth:                     auth,
		Quota:                    quota,
		CanEditCodespace:         ctrlSt == CtrlStopped && !c.desiredRunning.Load() && !stoppingCS,
		ConfigPath:               cfgPath,
		StopPolicy:               NormalizeStopPolicy(uiCfg.StopPolicy),
		RoutingProfile:           NormalizeRoutingProfile(uiCfg.RoutingProfile),
		Theme:                    NormalizeTheme(uiCfg.Theme),
		ExportStatus:             c.LastExportStatus(),
		StoppingCodespace:        stoppingCS,
		TimerActive:              timerActive,
		TimerRemainingSec:        timerRemSec,
		TimerAction:              timerAction,
	}

	// Wait-free GitHubGuard shadow snapshot (0 mutexes).
	if c.guard != nil {
		gs := c.guard.CachedSnapshot()
		snap.GuardCalls5Min = gs.CallsLast5Min
		snap.GuardMax5Min = gs.MaxCallsPer5Min
		snap.GuardCallsHour = gs.CallsLastHour
		snap.GuardMaxHour = gs.MaxCallsPerHour
		snap.GuardCooldownMS = gs.CooldownRemainingMS
		snap.GuardBudgetWaitMS = gs.BudgetWaitMS
		snap.GuardThrottleWaitMS = gs.ThrottleWaitMS
		snap.GuardThrottleReason = gs.ThrottleReason
		snap.GuardThrottleWindow = gs.ThrottleWindow
		snap.GuardRateLimits = gs.RateLimitHits
	} else {
		snap.GuardMax5Min, snap.GuardMaxHour = cfg.EffectiveGitHubBudgets()
	}

	// Wait-free Supervisor / ProxyServer / TunnelPool shadow reads (0 shared mutexes!).
	sup := c.activeSup.Load()
	if sup != nil {
		snap.SupervisorState = sup.AtomicState()
		if backend, ok := sup.deps.backend.(*bridgeChildBackend); ok && backend.bridge != nil {
			if status := backend.bridge.status.Load(); status != nil {
				snap.TransportStatus = *status
			}
		}
		if ba := sup.AtomicBoundLocalAddr(); ba != "" {
			snap.LocalAddr = ba
		}
		pt := sup.AtomicProxyTelemetry()
		snap.ActiveConns = pt.ActiveConns
		snap.PeakConns = pt.PeakConns
		snap.QueuedConns = pt.QueuedConns
		snap.SemaphoreRejects = pt.SemaphoreRejects
		snap.BytesUp = pt.TotalBytesUp
		snap.BytesDown = pt.TotalBytesDown

		ps := sup.AtomicPoolSnapshot()
		if ps.PoolSize > 0 {
			snap.PoolSize = ps.PoolSize
		}
		snap.HealthyWorkers = ps.HealthyWorkers
		snap.DegradedWorkers = ps.DegradedWorkers
		snap.RoutingMode = ps.RoutingMode
		snap.PrimaryTunnelID = ps.PrimaryTunnelID
		snap.StickyAnchorID = ps.StickyAnchorID
		if ctrlSt == CtrlStopped || ps.HealthyWorkers == 0 {
			snap.LatencyP50MS = 0
			snap.UnderlayMS = 0
		} else {
			snap.LatencyP50MS = ps.AggregateP50MS
			snap.UnderlayMS = ps.UnderlayBaselineMS
		}
		if len(ps.Workers) > 0 {
			snap.Workers = make([]TunnelSnapshot, len(ps.Workers))
			copy(snap.Workers, ps.Workers)
		}
	}
	snap.ActiveTunnelID = ResolveActiveTunnelID(snap)

	speedActive := sup != nil && ctrlSt != CtrlStopped
	snap.SpeedUpBPS, snap.SpeedDownBPS = c.computeSpeedBPS(now, speedActive, snap.BytesUp, snap.BytesDown)

	if prev := c.latestSnap.Load(); prev != nil && uiSnapshotsEqual(*prev, snap) {
		return
	}
	c.latestSnap.Store(&snap)
	c.dirtyMask.Or(DirtyTelemetry)
}

func uiSnapshotsEqual(a, b UISnapshot) bool {
	if a.State != b.State ||
		a.SupervisorState != b.SupervisorState ||
		a.CodespaceName != b.CodespaceName || a.TransportStatus != b.TransportStatus ||
		a.LocalAddr != b.LocalAddr ||
		a.PoolSize != b.PoolSize ||
		a.HealthyWorkers != b.HealthyWorkers ||
		a.DegradedWorkers != b.DegradedWorkers ||
		a.RoutingMode != b.RoutingMode ||
		a.PrimaryTunnelID != b.PrimaryTunnelID ||
		a.LatencyP50MS != b.LatencyP50MS ||
		a.UnderlayMS != b.UnderlayMS ||
		a.ActiveConns != b.ActiveConns ||
		a.PeakConns != b.PeakConns ||
		a.MaxActiveConns != b.MaxActiveConns ||
		a.QueuedConns != b.QueuedConns ||
		a.SemaphoreRejects != b.SemaphoreRejects ||
		a.BytesUp != b.BytesUp ||
		a.BytesDown != b.BytesDown ||
		a.Uptime.Truncate(time.Second) != b.Uptime.Truncate(time.Second) ||
		a.GuardCalls5Min != b.GuardCalls5Min ||
		a.GuardMax5Min != b.GuardMax5Min ||
		a.GuardCallsHour != b.GuardCallsHour ||
		a.GuardMaxHour != b.GuardMaxHour ||
		a.GuardCooldownMS/1000 != b.GuardCooldownMS/1000 ||
		a.GuardBudgetWaitMS/1000 != b.GuardBudgetWaitMS/1000 ||
		a.GuardThrottleWaitMS/1000 != b.GuardThrottleWaitMS/1000 ||
		a.GuardThrottleReason != b.GuardThrottleReason ||
		a.GuardThrottleWindow != b.GuardThrottleWindow ||
		a.GuardRateLimits != b.GuardRateLimits ||
		a.LastError != b.LastError ||
		a.Auth != b.Auth ||
		a.Quota != b.Quota ||
		a.CanEditCodespace != b.CanEditCodespace ||
		a.ConfigPath != b.ConfigPath ||
		a.StopPolicy != b.StopPolicy ||
		a.TransportSettings != b.TransportSettings || a.TransportRestartRequired != b.TransportRestartRequired ||
		a.RoutingProfile != b.RoutingProfile ||
		a.Theme != b.Theme ||
		a.StickyAnchorID != b.StickyAnchorID ||
		a.ActiveTunnelID != b.ActiveTunnelID ||
		a.ExportStatus != b.ExportStatus ||
		a.SpeedUpBPS != b.SpeedUpBPS ||
		a.SpeedDownBPS != b.SpeedDownBPS ||
		a.StoppingCodespace != b.StoppingCodespace ||
		a.TimerActive != b.TimerActive ||
		a.TimerRemainingSec != b.TimerRemainingSec ||
		a.TimerAction != b.TimerAction ||
		len(a.Workers) != len(b.Workers) {
		return false
	}
	for i := range a.Workers {
		if a.Workers[i] != b.Workers[i] {
			return false
		}
	}
	return true
}

// -----------------------------------------------------------------------------
// Default Subprocess Runners & Pure Parsers
// -----------------------------------------------------------------------------

// Only the bounded device-code parser receives browser authorization output.
type authPromptKey struct{}
type authPromptWriter struct {
	tail []byte
	show func(string)
}

var devicePattern = regexp.MustCompile(`(?i)one.time code[: ]+([A-Z0-9]{4}-[A-Z0-9]{4})\b`)

func (w *authPromptWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		k := min(len(p), 128)
		w.tail = append(w.tail, p[:k]...)
		p = p[k:]
		if m := devicePattern.FindSubmatch(w.tail); m != nil && w.show != nil {
			w.show(string(m[1]))
			w.show = nil
		}
		if len(w.tail) > 128 {
			w.tail = append(w.tail[:0], w.tail[len(w.tail)-128:]...)
		}
	}
	return n, nil
}
func defaultRunInteractiveGH(ctx context.Context, args ...string) (int, error) {
	if len(args) == 2 && args[0] == "auth" && args[1] == "login" {
		args = append(args, "--hostname", "github.com", "--web")
	}
	cmd := hiddenCommand(ctx, "gh", args...)
	show, _ := ctx.Value(authPromptKey{}).(func(string))
	if show != nil {
		defer show("")
	}
	output := &authPromptWriter{show: show}
	cmd.Stdout = output
	cmd.Stderr = output
	cmd.WaitDelay = time.Second
	cmd.Env = append(cmd.Environ(), "NO_COLOR=1", "GH_PROMPT_DISABLED=1")
	job, jobErr := NewProcessJob()
	if err := cmd.Start(); err != nil {
		if jobErr == nil && job != nil {
			_ = job.Close()
		}
		return -1, err
	}
	var closeOnce sync.Once
	closeJob := func() {
		if jobErr == nil && job != nil {
			closeOnce.Do(func() {
				_ = job.Close()
			})
		}
	}
	doneCh := make(chan struct{})
	if jobErr == nil && job != nil && cmd.Process != nil {
		_, _ = assignOwnedProcess(job, cmd.Process)
		defer closeJob()
		go func() {
			select {
			case <-ctx.Done():
				// Immediately close the JobObject on shutdown/cancel so conhost.exe + gh.exe terminate in <10ms.
				closeJob()
			case <-doneCh:
			}
		}()
	}

	err := cmd.Wait()
	close(doneCh)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), err
		}
		return -1, err
	}
	return 0, nil
}

// defaultRunSilentGH executes a bounded hidden gh CLI query (CREATE_NO_WINDOW + ProcessJob).
func defaultRunSilentGH(ctx context.Context, args ...string) (string, string, int, error) {
	cmd := hiddenCommand(ctx, "gh", args...)

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	job, jobErr := NewProcessJob()
	if err := cmd.Start(); err != nil {
		if jobErr == nil && job != nil {
			_ = job.Close()
		}
		return "", "", -1, &preNetworkLaunchError{cause: err}
	}
	var closeOnce sync.Once
	closeJob := func() {
		if jobErr == nil && job != nil {
			closeOnce.Do(func() {
				_ = job.Close()
			})
		}
	}
	doneCh := make(chan struct{})
	if jobErr == nil && job != nil && cmd.Process != nil {
		_, _ = assignOwnedProcess(job, cmd.Process)
		defer closeJob()
		go func() {
			select {
			case <-ctx.Done():
				closeJob()
			case <-doneCh:
			}
		}()
	}

	err := cmd.Wait()
	close(doneCh)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode(), err
		}
		return outBuf.String(), errBuf.String(), -1, err
	}
	return outBuf.String(), errBuf.String(), 0, nil
}

// ReadLocalGHHostsUsername passively reads the github.com user from local GitHub CLI hosts.yml (0 network calls).
func ReadLocalGHHostsUsername() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(dir, "GitHub CLI", "hosts.yml"),
		filepath.Join(dir, "gh", "hosts.yml"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		inGH := false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(line, "github.com:") {
				inGH = true
				continue
			}
			if inGH && len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				inGH = false
			}
			if inGH && strings.HasPrefix(trimmed, "user:") {
				u := strings.TrimSpace(strings.TrimPrefix(trimmed, "user:"))
				u = strings.Trim(u, `"'`)
				if u != "" {
					return u
				}
			}
		}
	}
	return ""
}

var (
	reAuthAccount = regexp.MustCompile(`(?i)logged in to\s+\S+\s+(?:account|as)\s+([A-Za-z0-9._-]+)`)
	reAuthScopes  = regexp.MustCompile(`(?i)token scopes:\s*(.+)`)
	reAuthActive  = regexp.MustCompile(`(?i)active account:\s*(true|false)`)
)

// ParseGHAuthStatus parses `gh auth status` text output into AuthInfo.
// Handles multi-account `gh` v2.40+ output by preferring the block marked `Active account: true`.
func ParseGHAuthStatus(out string) AuthInfo {
	var best AuthInfo
	var current AuthInfo
	hasCurrent := false
	currentActive := false

	flush := func() {
		if !hasCurrent || !current.LoggedIn {
			return
		}
		if currentActive || !best.LoggedIn {
			best = current
		}
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if m := reAuthAccount.FindStringSubmatch(line); len(m) == 2 {
			flush()
			current = AuthInfo{
				LoggedIn:   true,
				Username:   strings.Trim(m[1], `"'()`),
				StatusText: "Authenticated",
			}
			hasCurrent = true
			currentActive = false
			continue
		}
		if !hasCurrent {
			continue
		}
		if m := reAuthActive.FindStringSubmatch(line); len(m) == 2 {
			currentActive = strings.EqualFold(m[1], "true")
			continue
		}
		if m := reAuthScopes.FindStringSubmatch(line); len(m) == 2 {
			current.Scopes = strings.TrimSpace(strings.ReplaceAll(m[1], "'", ""))
		}
	}
	flush()

	if !best.LoggedIn {
		return AuthInfo{StatusText: "Not logged in"}
	}
	return best
}

// IsQuotaRateLimitOrWAF returns true ONLY for genuine rate-limit / WAF / 429 / Retry-After responses.
// Deliberately excludes plain HTTP 403 missing-scope billing errors so GitHubGuard is never poisoned.
func IsQuotaRateLimitOrWAF(stderr string) bool {
	low := strings.ToLower(stderr)
	tokens := []string{
		"http 429",
		"429 too many requests",
		"too many requests",
		"secondary rate limit",
		"api rate limit exceeded",
		"rate limit",
		"abuse detection",
		"retry-after",
		"waf",
		"bot detection",
	}
	for _, tok := range tokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// IsQuotaBillingScope403 reports whether stderr indicates a billing-permission HTTP 403/404 without WAF throttling.
func IsQuotaBillingScope403(stderr string) bool {
	if IsQuotaRateLimitOrWAF(stderr) {
		return false
	}
	low := strings.ToLower(stderr)
	for _, tok := range []string{"http 403", "403", "forbidden", "resource not accessible", "scope", "must have admin", "http 404"} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

type ghCodespacesResponse struct {
	Codespaces []struct {
		Name  string `json:"name"`
		State string `json:"state"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
		Machine struct {
			Name           string `json:"name"`
			DisplayName    string `json:"display_name"`
			CPUs           int    `json:"cpus"`
			MemoryInBytes  int64  `json:"memory_in_bytes"`
			StorageInBytes int64  `json:"storage_in_bytes"`
		} `json:"machine"`
	} `json:"codespaces"`
}

// ParseCodespacesAPIJSON parses `gh api /user/codespaces` JSON and matches targetName.
func ParseCodespacesAPIJSON(raw []byte, targetName string) (QuotaInfo, string, error) {
	var resp ghCodespacesResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return QuotaInfo{}, "", fmt.Errorf("invalid codespaces JSON: %w", err)
	}
	if len(resp.Codespaces) == 0 {
		return QuotaInfo{CodespaceName: targetName, CodespaceState: "Not Found"}, "", errors.New("no codespaces found on account")
	}

	idx := -1
	for i, cs := range resp.Codespaces {
		if strings.EqualFold(cs.Name, targetName) {
			idx = i
			break
		}
	}
	if idx < 0 {
		idx = 0
	}
	cs := resp.Codespaces[idx]
	disp := strings.TrimSpace(cs.Machine.DisplayName)
	if disp == "" {
		disp = cs.Machine.Name
	}
	if disp == "" {
		disp = fmt.Sprintf("%d-core machine", cs.Machine.CPUs)
	}
	info := QuotaInfo{
		CodespaceName:  cs.Name,
		CodespaceState: cs.State,
		MachineName:    cs.Machine.Name,
		MachineDisplay: disp,
		CPUs:           cs.Machine.CPUs,
		MemoryGB:       int(cs.Machine.MemoryInBytes / (1024 * 1024 * 1024)),
		StorageGB:      int(cs.Machine.StorageInBytes / (1024 * 1024 * 1024)),
	}
	if !strings.EqualFold(cs.Name, targetName) && targetName != "" {
		info.BillingNote = fmt.Sprintf("Configured '%s' not found; showing '%s'", targetName, cs.Name)
	}
	return info, strings.TrimSpace(cs.Owner.Login), nil
}

// ParseBillingUsageJSON extracts Codespaces core-hours usage from GitHub billing JSON responses.
func ParseBillingUsageJSON(raw []byte) (usedHours float64, includedHours float64, ok bool) {
	var doc struct {
		UsageItems []struct {
			Product  string  `json:"product"`
			SKU      string  `json:"sku"`
			Quantity float64 `json:"quantity"`
			UnitType string  `json:"unitType"`
		} `json:"usageItems"`
		TotalMinutesUsed   float64 `json:"total_minutes_used"`
		IncludedMinutes    float64 `json:"included_minutes"`
		TotalCoreHoursUsed float64 `json:"total_core_hours_used"`
		IncludedCoreHours  float64 `json:"included_core_hours"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, 0, false
	}
	if doc.TotalCoreHoursUsed > 0 || doc.IncludedCoreHours > 0 {
		return round2(doc.TotalCoreHoursUsed), round2(doc.IncludedCoreHours), true
	}
	if doc.TotalMinutesUsed > 0 || doc.IncludedMinutes > 0 {
		return round2(doc.TotalMinutesUsed / 60.0), round2(doc.IncludedMinutes / 60.0), true
	}
	var sum float64
	found := false
	for _, item := range doc.UsageItems {
		if strings.Contains(strings.ToLower(item.Product), "codespace") &&
			strings.Contains(strings.ToLower(item.UnitType), "hour") {
			sum += item.Quantity
			found = true
		}
	}
	if found {
		return round2(sum), 120.0, true
	}
	return 0, 0, false
}

// FormatBytesShort formats a byte count concisely for the compact transfer summary card.
func FormatBytesShort(b uint64) string {
	const (
		kb = 1024.0
		mb = kb * 1024.0
		gb = mb * 1024.0
	)
	fb := float64(b)
	switch {
	case fb >= gb:
		return fmt.Sprintf("%.2f GB", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.1f MB", fb/mb)
	case fb >= kb:
		return fmt.Sprintf("%.0f KB", fb/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// FormatDurationShort formats an elapsed uptime duration compactly (e.g. 04m 18s or 1h 12m).
func FormatDurationShort(d time.Duration) string {
	if d <= 0 {
		return "00s"
	}
	sec := int(d.Seconds())
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%02dm %02ds", m, s)
	}
	return fmt.Sprintf("%02ds", s)
}

// FormatSpeedShort formats a bytes-per-second throughput rate concisely (e.g. 0 B/s, 128 KB/s, 1.4 MB/s).
func FormatSpeedShort(bps int64) string {
	if bps <= 0 {
		return "0 B/s"
	}
	const (
		kb = 1024.0
		mb = kb * 1024.0
		gb = mb * 1024.0
	)
	fb := float64(bps)
	switch {
	case fb >= gb:
		return fmt.Sprintf("%.2f GB/s", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.1f MB/s", fb/mb)
	case fb >= kb:
		return fmt.Sprintf("%.0f KB/s", fb/kb)
	default:
		return fmt.Sprintf("%d B/s", bps)
	}
}

// ResolveActiveTunnelID deterministically resolves the primary active tunnel ID from a snapshot
// (honoring healthy non-slow StickyAnchorID first in sticky mode, then PrimaryTunnelID when alive,
// otherwise selecting the fastest healthy/working tunnel).
func ResolveActiveTunnelID(snap UISnapshot) string {
	if snap.State == CtrlStopped || len(snap.Workers) == 0 {
		return ""
	}
	if strings.EqualFold(snap.RoutingProfile, "sticky") && snap.StickyAnchorID != "" {
		for _, w := range snap.Workers {
			if w.ID == snap.StickyAnchorID && w.State == TunnelHealthy && !w.SlowLaneDegraded {
				return snap.StickyAnchorID
			}
		}
	}
	if snap.PrimaryTunnelID != "" {
		for _, w := range snap.Workers {
			if w.ID == snap.PrimaryTunnelID && w.State != TunnelDead && w.State != TunnelDraining {
				return snap.PrimaryTunnelID
			}
		}
	}
	bestID := ""
	bestRank := -1
	bestRTT := 1e18
	for _, w := range snap.Workers {
		rank := -1
		switch w.State {
		case TunnelHealthy:
			if !w.SlowLaneDegraded {
				rank = 3
			} else {
				rank = 2
			}
		case TunnelDegraded:
			rank = 1
		case TunnelStarting:
			if snap.State == CtrlStarting {
				rank = 0
			}
		}
		if rank < 0 {
			continue
		}
		rtt := w.EWMARTTMS
		if rtt <= 0 {
			rtt = 1e9
		}
		if rank > bestRank || (rank == bestRank && rtt < bestRTT) {
			bestRank = rank
			bestRTT = rtt
			bestID = w.ID
		}
	}
	return bestID
}

// Plain-language help keys matching the 6 UI help icons.
const (
	HelpKeyTunnels    = "tunnels"
	HelpKeySpeed      = "speed"
	HelpKeyLimits     = "limits"
	HelpKeyStopPolicy = "stop_policy"
	HelpKeyRouting    = "routing"
	HelpKeyExport     = "export"
)

// UIHelpEntry holds one concise, plain-language help popup entry (<= 320 chars, zero internal jargon).
type UIHelpEntry struct {
	Key   string
	Title string
	Body  string
}

var uiHelpCatalog = []UIHelpEntry{
	{
		Key:   HelpKeyTunnels,
		Title: "Dual Tunnels",
		Body:  "NetShaper runs two encrypted paths to your Codespace. Traffic automatically favors the faster, healthier path (glowing green) and can share load across both or fail over instantly if one slows down.",
	},
	{
		Key:   HelpKeySpeed,
		Title: "Live Speed & Totals",
		Body:  "Shows current upload and download speeds alongside total data transferred in this session. Readings update every second while your connection is active.",
	},
	{
		Key:   HelpKeyLimits,
		Title: "GitHub API Limits",
		Body:  "Limits how often NetShaper calls GitHub CLI in 5-minute and 1-hour windows so your account stays safe from temporary rate blocks. If a cooldown starts, it waits automatically.",
	},
	{
		Key:   HelpKeyStopPolicy,
		Title: "On Disconnect Behavior",
		Body:  "Choose what happens to your remote Codespace server when you disconnect or exit. Ask prompts each time, Stop shuts down the server to save billing hours, and Keep leaves it running for fast reconnects.",
	},
	{
		Key:   HelpKeyRouting,
		Title: "Traffic Mode",
		Body:  "Balanced uses both tunnels when both are healthy and fast, switching automatically on congestion. Sticky keeps traffic on your single fastest tunnel to avoid changing paths mid-download.",
	},
	{
		Key:   HelpKeyExport,
		Title: "Export Logs",
		Body:  "Save the latest 500 log lines as a compact file, or export a full diagnostic zip archive for troubleshooting. Clicking any log row copies that single line.",
	},
}

// AllUIHelpEntries returns a copy of all 6 plain-language help catalog entries.
func AllUIHelpEntries() []UIHelpEntry {
	out := make([]UIHelpEntry, len(uiHelpCatalog))
	copy(out, uiHelpCatalog)
	return out
}

// LookupUIHelp returns the plain-language help entry for key.
func LookupUIHelp(key string) (UIHelpEntry, bool) {
	for _, e := range uiHelpCatalog {
		if e.Key == key {
			return e, true
		}
	}
	return UIHelpEntry{}, false
}

// FormatTrayTooltip formats a concise Windows system-tray tooltip (<= 120 UTF-16 chars)
// including live upload/download speeds when connected.
func FormatTrayTooltip(snap UISnapshot) string {
	tip := fmt.Sprintf("NetShaper %s â€” %s", BuildVersion, snap.State)
	if snap.State == CtrlRunning || snap.State == CtrlDegraded {
		if snap.LatencyP50MS > 0 {
			tip = fmt.Sprintf("NetShaper â€” %s | â†‘%s â†“%s | %.0fms (%d/%d)",
				snap.State, FormatSpeedShort(snap.SpeedUpBPS), FormatSpeedShort(snap.SpeedDownBPS),
				snap.LatencyP50MS, snap.HealthyWorkers, snap.PoolSize)
		} else {
			tip = fmt.Sprintf("NetShaper â€” %s | â†‘%s â†“%s (%d/%d)",
				snap.State, FormatSpeedShort(snap.SpeedUpBPS), FormatSpeedShort(snap.SpeedDownBPS),
				snap.HealthyWorkers, snap.PoolSize)
		}
	}
	return truncateUTF8(tip, 120)
}

// TrayTooltipLimiter deduplicates identical tray tooltips and rate-limits NIM_MODIFY
// updates to at least MinInterval (default 1s) while always allowing state transitions immediately.
type TrayTooltipLimiter struct {
	MinInterval time.Duration
	lastState   ControllerState
	lastTip     string
	lastSentAt  time.Time
}

// ShouldUpdate reports whether Shell_NotifyIconW(NIM_MODIFY) should be invoked at now.
func (l *TrayTooltipLimiter) ShouldUpdate(now time.Time, state ControllerState, tip string, force bool) bool {
	minInt := l.MinInterval
	if minInt <= 0 {
		minInt = time.Second
	}
	if force || l.lastSentAt.IsZero() || state != l.lastState {
		l.lastState = state
		l.lastTip = tip
		l.lastSentAt = now
		return true
	}
	if tip == l.lastTip {
		return false
	}
	if now.Sub(l.lastSentAt) < minInt {
		return false
	}
	l.lastState = state
	l.lastTip = tip
	l.lastSentAt = now
	return true
}

// firstRankedHealthyPeerID returns the ID of the fastest healthy non-slow peer excluding excludeID,
// treating non-positive RTT as +Inf and breaking ties by ID ascending.
func firstRankedHealthyPeerID(workers []TunnelSnapshot, excludeID string) string {
	bestID := ""
	bestRTT := math.Inf(1)
	for _, p := range workers {
		if p.ID == excludeID || p.State != TunnelHealthy || p.SlowLaneDegraded {
			continue
		}
		rtt := p.EWMARTTMS
		if rtt <= 0 {
			rtt = math.Inf(1)
		}
		if bestID == "" || rtt < bestRTT || (rtt == bestRTT && p.ID < bestID) {
			bestID = p.ID
			bestRTT = rtt
		}
	}
	return bestID
}

// ResolveTunnelBadge returns the canonical UI badge label for a tunnel worker card.
func ResolveTunnelBadge(snap UISnapshot, w TunnelSnapshot, activeID string) string {
	if snap.State == CtrlStopped {
		return "OFFLINE"
	}
	if w.State == TunnelStarting {
		return "STARTING"
	}
	if w.State == TunnelDead || w.State == TunnelDraining {
		return "OFFLINE"
	}
	if w.SlowLaneDegraded || w.State == TunnelDegraded {
		return "SLOW"
	}
	if strings.EqualFold(snap.RoutingProfile, "sticky") {
		if activeID != "" && w.ID == activeID {
			return "ACTIVE"
		}
		if w.ActiveStreams > 0 || firstRankedHealthyPeerID(snap.Workers, activeID) == w.ID {
			return "BACKUP"
		}
		return "STANDBY"
	}
	if snap.RoutingMode == "primary_preferred" && snap.PrimaryTunnelID != "" {
		if w.ID == snap.PrimaryTunnelID {
			return "ACTIVE"
		}
		if firstRankedHealthyPeerID(snap.Workers, snap.PrimaryTunnelID) == w.ID {
			return "BACKUP"
		}
		return "STANDBY"
	}
	if snap.HealthyWorkers >= 2 {
		return "SHARED"
	}
	if activeID != "" && w.ID == activeID {
		return "ACTIVE"
	}
	return "STANDBY"
}

// -----------------------------------------------------------------------------
// Platform-Agnostic Typed JSON IPC Schema & Builders (WebView2 / Frontend)
// -----------------------------------------------------------------------------

// UIWorkerIPC is the JSON wire representation of a single tunnel worker.
type UIWorkerIPC struct {
	ID               string `json:"id"`
	State            string `json:"state"`
	Badge            string `json:"badge"`
	Active           bool   `json:"active"`
	EWMARTTMS        int64  `json:"ewmaRttMs"`
	ActiveStreams    int    `json:"activeStreams"`
	SlowLaneDegraded bool   `json:"slowLaneDegraded"`
}

// UISnapshotIPC is the JSON wire representation of a UISnapshot pushed to the UI frontend.
type UISnapshotIPC struct {
	TransportStatus          string              `json:"transportStatus,omitempty"`
	DeviceCode               string              `json:"deviceCode,omitempty"`
	TransportSettings        UITransportSettings `json:"transportSettings"`
	TransportRestartRequired bool                `json:"transportRestartRequired"`
	BuildVersion             string              `json:"buildVersion"`
	State                    string              `json:"state"`
	Theme                    string              `json:"theme"`
	ProxyAddr                string              `json:"proxyAddr"`
	UptimeSec                int64               `json:"uptimeSec"`
	RoutingProfile           string              `json:"routingProfile"`
	RoutingMode              string              `json:"routingMode"`
	PrimaryTunnelID          string              `json:"primaryTunnelId"`
	StickyAnchorID           string              `json:"stickyAnchorId"`
	ActiveTunnelID           string              `json:"activeTunnelId"`
	HealthyWorkers           int                 `json:"healthyWorkers"`
	TotalWorkers             int                 `json:"totalWorkers"`
	ActiveStreams            int                 `json:"activeStreams"`
	AvgRttMs                 int64               `json:"avgRttMs"`
	TxBytes                  uint64              `json:"txBytes"`
	RxBytes                  uint64              `json:"rxBytes"`
	TxBps                    float64             `json:"txBps"`
	RxBps                    float64             `json:"rxBps"`
	APIUsed5m                int                 `json:"apiUsed5m"`
	APILimit5m               int                 `json:"apiLimit5m"`
	APIUsed1h                int                 `json:"apiUsed1h"`
	APILimit1h               int                 `json:"apiLimit1h"`
	GitHubUser               string              `json:"githubUser"`
	CodespaceName            string              `json:"codespaceName"`
	HasCodespace             bool                `json:"hasCodespace"`
	CanEditCodespace         bool                `json:"canEditCodespace"`
	StopPolicy               string              `json:"stopPolicy"`
	QuotaStatus              string              `json:"quotaStatus"`
	QuotaChecking            bool                `json:"quotaChecking"`
	ExportStatus             string              `json:"exportStatus"`
	StatusDetail             string              `json:"statusDetail"`
	Workers                  []UIWorkerIPC       `json:"workers"`
	MaxActiveConns           int                 `json:"maxActiveConns"`
	UnderlayMs               int64               `json:"underlayMs"`
	GuardThrottleWaitMs      int64               `json:"guardThrottleWaitMs"`
	GuardThrottleReason      string              `json:"guardThrottleReason"`
	GuardThrottleWindow      string              `json:"guardThrottleWindow"`
	QuotaChecked             bool                `json:"quotaChecked"`
	QuotaCodespaceState      string              `json:"quotaCodespaceState"`
	QuotaMachine             string              `json:"quotaMachine"`
	QuotaHoursText           string              `json:"quotaHoursText"`
	QuotaError               string              `json:"quotaError"`
	TimerActive              bool                `json:"timerActive"`
	TimerRemainingSec        int64               `json:"timerRemainingSec"`
	TimerAction              string              `json:"timerAction"`
}

// UILogLineIPC is the JSON wire representation of one terminal log line.
type UILogLineIPC struct {
	Seq   uint64 `json:"seq"`
	Text  string `json:"text"`
	Level string `json:"level"`
	TS    string `json:"ts"`
}

// UILogDeltaIPC is the JSON wire envelope for incremental or full-reset log updates.
type UILogDeltaIPC struct {
	Type  string         `json:"type"`
	Reset bool           `json:"reset"`
	Total uint64         `json:"total"`
	Lines []UILogLineIPC `json:"lines"`
}

// UICommandEnvelope is the JSON wire envelope for commands sent from the UI frontend to Go.
type UICommandEnvelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

func logSeverityToLevel(sev LogSeverity) string {
	switch sev {
	case LogSuccess:
		return "success"
	case LogWarn:
		return "warn"
	case LogError:
		return "error"
	default:
		return "info"
	}
}

func formatQuotaMachineShort(q QuotaInfo) string {
	if !q.Checked {
		return ""
	}
	if q.CPUs > 0 && q.MemoryGB > 0 {
		return fmt.Sprintf("%d vCPU Â· %d GB RAM", q.CPUs, q.MemoryGB)
	}
	if q.CPUs > 0 {
		return fmt.Sprintf("%d vCPU", q.CPUs)
	}
	if disp := strings.TrimSpace(q.MachineDisplay); disp != "" {
		return disp
	}
	return strings.TrimSpace(q.MachineName)
}

func formatQuotaHoursIPC(q QuotaInfo) string {
	if !q.Checked {
		return ""
	}
	if q.BillingAvailable {
		if q.CoreHoursIncluded > 0 {
			return fmt.Sprintf("%.1f / %.0f core-hrs", q.CoreHoursUsed, q.CoreHoursIncluded)
		}
		return fmt.Sprintf("%.1f core-hrs", q.CoreHoursUsed)
	}
	if q.SessionDuration > 0 {
		return fmt.Sprintf("Session %s", FormatDurationShort(q.SessionDuration))
	}
	return ""
}

func formatQuotaErrorIPC(q QuotaInfo) string {
	if q.GuardBlocked != "" {
		return q.GuardBlocked
	}
	if q.Error != "" {
		return q.Error
	}
	return ""
}

func formatQuotaStatusIPC(q QuotaInfo) string {
	if q.Loading {
		return "Checking quota..."
	}
	if errText := formatQuotaErrorIPC(q); errText != "" {
		return errText
	}
	if !q.Checked {
		return ""
	}
	parts := make([]string, 0, 3)
	if st := strings.TrimSpace(q.CodespaceState); st != "" {
		parts = append(parts, st)
	}
	if m := formatQuotaMachineShort(q); m != "" {
		parts = append(parts, m)
	}
	if h := formatQuotaHoursIPC(q); h != "" {
		parts = append(parts, h)
	}
	return strings.Join(parts, " Â· ")
}

func formatStatusDetailIPC(snap UISnapshot) string {
	if snap.LastError != "" {
		return snap.LastError
	}
	if snap.StoppingCodespace {
		return "Stopping Codespace..."
	}
	if snap.GuardThrottleReason != "" {
		return snap.GuardThrottleReason
	}
	return ""
}

// BuildSnapshotIPC converts an immutable UISnapshot into its typed JSON IPC projection.
func BuildSnapshotIPC(snap UISnapshot) UISnapshotIPC {
	activeID := snap.ActiveTunnelID
	if activeID == "" {
		activeID = ResolveActiveTunnelID(snap)
	}
	totalWorkers := len(snap.Workers)
	if totalWorkers == 0 {
		totalWorkers = snap.PoolSize
	}
	workers := make([]UIWorkerIPC, 0, len(snap.Workers))
	for _, w := range snap.Workers {
		badge := ResolveTunnelBadge(snap, w, activeID)
		var ewmaRTT int64
		if snap.State != CtrlStopped && w.State != TunnelDead && w.State != TunnelDraining && w.State != TunnelStarting && w.EWMARTTMS > 0 {
			ewmaRTT = int64(math.Round(w.EWMARTTMS))
		}
		activeStreams := int(w.ActiveStreams)
		if snap.State == CtrlStopped {
			activeStreams = 0
		}
		workers = append(workers, UIWorkerIPC{
			ID:               w.ID,
			State:            string(w.State),
			Badge:            badge,
			Active:           snap.State != CtrlStopped && (badge == "ACTIVE" || badge == "SHARED"),
			EWMARTTMS:        ewmaRTT,
			ActiveStreams:    activeStreams,
			SlowLaneDegraded: w.SlowLaneDegraded,
		})
	}
	var avgRttMs int64
	if snap.State != CtrlStopped && snap.HealthyWorkers > 0 && snap.LatencyP50MS > 0 {
		avgRttMs = int64(math.Round(snap.LatencyP50MS))
	}
	var underlayMs int64
	if snap.State != CtrlStopped && snap.HealthyWorkers > 0 && snap.UnderlayMS > 0 {
		underlayMs = int64(math.Round(snap.UnderlayMS))
	}
	maxActiveConns := snap.MaxActiveConns
	if maxActiveConns <= 0 {
		maxActiveConns = DefaultMaxActiveConns
	}
	apiLimit5m := snap.GuardMax5Min
	if apiLimit5m <= 0 {
		if totalWorkers >= 3 {
			apiLimit5m = DefaultGitHubMaxCallsPer5MinPool3
		} else {
			apiLimit5m = DefaultGitHubMaxCallsPer5Min
		}
	}
	apiLimit1h := snap.GuardMaxHour
	if apiLimit1h <= 0 {
		if totalWorkers >= 3 {
			apiLimit1h = DefaultGitHubMaxCallsPerHourPool3
		} else {
			apiLimit1h = DefaultGitHubMaxCallsPerHour
		}
	}
	uptimeSec := int64(snap.Uptime / time.Second)
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	transport := snap.TransportSettings
	safeText := func(value string) string {
		if value == "" {
			return ""
		}
		clean, _ := telemetryPrivacy.ScrubString(value)
		return clean
	}
	transport.DoHEndpoints = safeText(transport.DoHEndpoints)
	return UISnapshotIPC{
		TransportSettings:        transport,
		TransportRestartRequired: snap.TransportRestartRequired,
		BuildVersion:             snap.BuildVersion,
		State:                    string(snap.State),
		Theme:                    NormalizeTheme(snap.Theme),
		ProxyAddr:                snap.LocalAddr,
		UptimeSec:                uptimeSec,
		RoutingProfile:           NormalizeRoutingProfile(snap.RoutingProfile),
		RoutingMode:              snap.RoutingMode,
		PrimaryTunnelID:          snap.PrimaryTunnelID,
		StickyAnchorID:           snap.StickyAnchorID,
		ActiveTunnelID:           activeID,
		HealthyWorkers:           snap.HealthyWorkers,
		TotalWorkers:             totalWorkers,
		ActiveStreams:            int(snap.ActiveConns),
		AvgRttMs:                 avgRttMs,
		TxBytes:                  snap.BytesUp,
		RxBytes:                  snap.BytesDown,
		TxBps:                    float64(snap.SpeedUpBPS),
		RxBps:                    float64(snap.SpeedDownBPS),
		APIUsed5m:                snap.GuardCalls5Min,
		APILimit5m:               apiLimit5m,
		APIUsed1h:                snap.GuardCallsHour,
		APILimit1h:               apiLimit1h,
		GitHubUser:               snap.Auth.Username,
		HasCodespace:             snap.CodespaceName != "" && snap.CodespaceName != DefaultCodespaceName,
		CanEditCodespace:         snap.CanEditCodespace,
		StopPolicy:               NormalizeStopPolicy(snap.StopPolicy),
		QuotaStatus:              safeText(formatQuotaStatusIPC(snap.Quota)),
		QuotaChecking:            snap.Quota.Loading,
		ExportStatus:             snap.ExportStatus,
		StatusDetail:             safeText(formatStatusDetailIPC(snap)),
		Workers:                  workers,
		MaxActiveConns:           maxActiveConns,
		UnderlayMs:               underlayMs,
		GuardThrottleWaitMs:      snap.GuardThrottleWaitMS,
		GuardThrottleReason:      snap.GuardThrottleReason,
		GuardThrottleWindow:      snap.GuardThrottleWindow,
		QuotaChecked:             snap.Quota.Checked,
		QuotaCodespaceState:      snap.Quota.CodespaceState,
		QuotaMachine:             formatQuotaMachineShort(snap.Quota),
		QuotaHoursText:           formatQuotaHoursIPC(snap.Quota),
		QuotaError:               safeText(formatQuotaErrorIPC(snap.Quota)),
		TimerActive:              snap.TimerActive,
		TimerRemainingSec:        snap.TimerRemainingSec,
		TimerAction:              snap.TimerAction,
	}
}

// MarshalTrustedSnapshot is restricted to the embedded local view.
func MarshalTrustedSnapshot(s UISnapshot, code *string) ([]byte, error) {
	data := BuildSnapshotIPC(s)
	if data.HasCodespace {
		data.CodespaceName = s.CodespaceName
	}
	if code != nil {
		data.DeviceCode = *code
	}
	data.TransportStatus = s.TransportStatus
	return json.Marshal(struct {
		Type string        `json:"type"`
		Data UISnapshotIPC `json:"data"`
	}{"snapshot", data})
}

// MarshalSnapshotIPC serializes snap as {"type":"snapshot","data":...}.
func MarshalSnapshotIPC(snap UISnapshot) ([]byte, error) {
	envelope := struct {
		Type string        `json:"type"`
		Data UISnapshotIPC `json:"data"`
	}{
		Type: "snapshot",
		Data: BuildSnapshotIPC(snap),
	}
	return json.Marshal(envelope)
}

// MarshalLogDeltaIPC serializes incremental or reset terminal log lines as a UILogDeltaIPC JSON envelope.
func MarshalLogDeltaIPC(lines []TerminalLine, reset bool, total uint64) ([]byte, error) {
	out := make([]UILogLineIPC, 0, len(lines))
	for _, l := range lines {
		out = append(out, UILogLineIPC{
			Seq:   l.Seq,
			Text:  scrubDiagnostic(l.Text),
			Level: logSeverityToLevel(l.Severity),
			TS:    l.Timestamp,
		})
	}
	return json.Marshal(UILogDeltaIPC{
		Type:  "logs",
		Reset: reset,
		Total: total,
		Lines: out,
	})
}
