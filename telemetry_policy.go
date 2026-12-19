package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"sync"
)

const privacyVersion = 2

const redactedValue = "[REDACTED]"

type Redactor interface {
	ScrubString(string) (string, int)
	ScrubMap(map[string]any) (map[string]any, int)
	RegisterSecretLiteral(string)
}

type telemetryRedactor struct {
	mu                   sync.RWMutex
	permanent, ephemeral []string
	key                  [32]byte
}

func newTelemetryRedactor() *telemetryRedactor {
	r := &telemetryRedactor{}
	// A missing entropy source must never produce a known alias key.
	_, _ = rand.Read(r.key[:])
	return r
}

var telemetryPrivacy = newTelemetryRedactor()

var (
	privateJSON    = regexp.MustCompile(`(?i)"(?:user_code|device_code|access_token|refresh_token|token|codespace(?:_?name)?|authorization|proxy-authorization|set-cookie|cookie|password|username)"\s*:\s*"(?:[^"\\]|\\.)*"`)
	privateCode    = regexp.MustCompile(`(?i)\b(?:one.time code|device code|user_code|device_code)[: =]+[a-z0-9_-]+`)
	privateHeader  = regexp.MustCompile("(?im)(?:^|[\\s{,])(?:proxy-authorization|authorization|set-cookie|cookie)\\s*[\\x22']?\\s*[:=][^\\r\\n]+")
	privateURL     = regexp.MustCompile("(?i)\\b[a-z][a-z0-9+.-]*://[^\\s\\x22'<>]+")
	privatePath    = regexp.MustCompile("(?i)(?:\\b[A-Z]:[\\\\/]|\\\\\\\\|/(?:home|users|tmp|var)/)[^\\r\\n\\x22<>]+")
	privateKV      = regexp.MustCompile("(?i)\\b(?:codespace(?:_name)?|session_id|sig|token|password)\\s*[:=]\\s*[^\\s,;\\x22'<>]+")
	safeEventName  = regexp.MustCompile("^[A-Z][A-Z0-9_]{0,79}$")
	safeWorkerID   = regexp.MustCompile("^tunnel-[0-9]{1,2}$")
	safeLocalAddr  = regexp.MustCompile("^(?:127\\.0\\.0\\.1|\\[::1\\]):[0-9]{1,5}$")
	safeSegment    = regexp.MustCompile("^netshaper_[0-9]{8}_[0-9]{6}_[0-9]{1,20}(?:_rec_[0-9]{1,20})?\\.jsonl\\.gz$")
	safeVersion    = regexp.MustCompile("^v?[0-9]+\\.[0-9]+(?:\\.[0-9]+)?$")
	safeBuildID    = regexp.MustCompile("^[a-f0-9]{7,64}$")
	timezoneOffset = regexp.MustCompile("^[+-][0-9]{2}:[0-9]{2}$")
	opaqueAlias    = regexp.MustCompile("^ns-[a-f0-9]{24}$")
)

func (r *telemetryRedactor) RegisterSecretLiteral(value string) {
	r.register(&r.permanent, value)
}
func (r *telemetryRedactor) RegisterEphemeralSecret(value string) {
	r.register(&r.ephemeral, value)
}
func (r *telemetryRedactor) register(bucket *[]string, value string) {
	if value == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, secret := range *bucket {
		if secret == value {
			return
		}
	}
	if len(*bucket) == 64 {
		copy(*bucket, (*bucket)[1:])
		*bucket = (*bucket)[:63]
	}
	*bucket = append(*bucket, value)
}

func (r *telemetryRedactor) ScrubString(s string) (string, int) {
	text, count := SanitizeLogSecrets(s)
	for _, pattern := range []*regexp.Regexp{privateJSON, privateCode, privateHeader, privateURL, privatePath, privateKV} {
		text = pattern.ReplaceAllStringFunc(text, func(match string) string {
			if match == redactedValue {
				return match
			}
			count++
			return redactedValue
		})
	}
	r.mu.RLock()
	for _, bucket := range [][]string{r.permanent, r.ephemeral} {
		for _, secret := range bucket {
			n := strings.Count(text, secret)
			if n > 0 {
				text = strings.ReplaceAll(text, secret, redactedValue)
				count += n
			}
		}
	}
	r.mu.RUnlock()
	return text, count
}

func (r *telemetryRedactor) alias(value string) string {
	if opaqueAlias.MatchString(value) {
		return value
	}
	if value == "" {
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		value = string(nonce[:])
	}
	mac := hmac.New(sha256.New, r.key[:])
	_, _ = mac.Write([]byte(value))
	return "ns-" + hex.EncodeToString(mac.Sum(nil)[:12])
}

func (r *telemetryRedactor) ScrubMap(fields map[string]any) (map[string]any, int) {
	return r.scrubMap(fields, 0)
}

func (r *telemetryRedactor) scrubMap(fields map[string]any, depth int) (map[string]any, int) {
	if fields == nil {
		return nil, 0
	}
	if depth >= 8 {
		return nil, len(fields)
	}
	out := make(map[string]any, min(len(fields), 256))
	count := 0
	for key, value := range fields {
		_, allowed := telemetryFields[key]
		if !allowed || len(out) >= 256 {
			count++
			continue
		}
		safe, changes := r.scrubValue(key, value, depth)
		out[key] = safe
		count += changes
	}
	return out, count
}

func (r *telemetryRedactor) scrubValue(key string, value any, depth int) (any, int) {
	if depth >= 8 {
		return redactedValue, 1
	}
	if isSensitiveFieldKey(key) || key == "url" || key == "stderr_tail" || key == "cookie" || key == "set_cookie" {
		if value == nil || value == redactedValue {
			return value, 0
		}
		return redactedValue, 1
	}
	switch v := value.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, json.Number:
		return v, 0
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v, 0
		}
		return nil, 1
	case float32:
		return r.scrubValue(key, float64(v), depth)
	case string:
		if v == "" || v == redactedValue {
			return v, 0
		}
		if key == "codespace" || key == "codespace_name" || key == "session_id" || key == "operation_id" || key == "gh_wan_remote" || key == "wan_remote" {
			if opaqueAlias.MatchString(v) {
				return v, 0
			}
			return r.alias(v), 1
		}
		if _, n := r.ScrubString(v); n != 0 {
			return redactedValue, n
		}
		if allowedTelemetryString(key, v) {
			return v, 0
		}
	case map[string]any:
		return r.scrubMap(v, depth+1)
	case map[string]string:
		fields := make(map[string]any, min(len(v), 256))
		for k, item := range v {
			if len(fields) == 256 {
				break
			}
			fields[k] = item
		}
		out, count := r.scrubMap(fields, depth+1)
		return out, count + len(v) - len(fields)
	case []TunnelSnapshot:
		out := make([]TunnelSnapshot, min(len(v), 4))
		count := len(v) - len(out)
		for i, snap := range v[:len(out)] {
			id, nID := r.scrubValue("id", snap.ID, depth+1)
			addr, nAddr := r.scrubValue("addr", snap.Addr, depth+1)
			snap.ID, _ = id.(string)
			snap.Addr, _ = addr.(string)
			count += nID + nAddr
			if snap.WANRemote != "" {
				if !opaqueAlias.MatchString(snap.WANRemote) {
					snap.WANRemote = r.alias(snap.WANRemote)
					count++
				}
			}
			if snap.PID != 0 {
				snap.PID = 0
				count++
			}
			out[i] = snap
		}
		return out, count
	case SupervisorState:
		return r.scrubValue(key, string(v), depth)
	case TunnelState:
		return r.scrubValue(key, string(v), depth)
	case FailureClass:
		return r.scrubValue(key, string(v), depth)
	case GuardClass:
		return r.scrubValue(key, string(v), depth)
	case []any:
		out := make([]any, min(len(v), 128))
		count := len(v) - len(out)
		for i := range out {
			item, changes := r.scrubValue(key, v[i], depth+1)
			out[i] = item
			count += changes
		}
		return out, count
	case []string:
		out := make([]string, min(len(v), 128))
		count := len(v) - len(out)
		for i := range out {
			item, changes := r.scrubValue(key, v[i], depth+1)
			out[i], _ = item.(string)
			count += changes
		}
		return out, count
	}
	return redactedValue, 1
}

func allowedTelemetryString(key, value string) bool {
	switch key {
	case "id", "sticky_anchor_id", "tunnel_id", "old_id", "primary_tunnel", "primary_tunnel_id", "anchor_tunnel_id", "from_tunnel", "to_tunnel", "fast_peer":
		return safeWorkerID.MatchString(value)
	case "addr", "local_addr", "target_addr", "upstream_addr":
		return safeLocalAddr.MatchString(value)
	case "governor_state":
		return value == flowSteady || value == "PROBE_GROW" || value == flowPolicerHold || value == flowCliff || value == flowRecovery
	case "stop_output", "stop_error":
		return value == "context deadline exceeded" || value == "context canceled" || value == "codespace stopped cleanly"
	case "tz_offset":
		return timezoneOffset.MatchString(value)
	case "segment":
		return safeSegment.MatchString(value)
	case "version", "build_version", "gh_version":
		return safeVersion.MatchString(value) || value == "unknown"
	case "build_commit":
		return safeBuildID.MatchString(value) || value == "unknown"
	case "session_alias", "epoch_id", "prev_fp", "new_fp":
		return opaqueAlias.MatchString(value)
	}
	_, allowed := telemetryEnums[value]
	return allowed
}

func wordSet(list string) map[string]struct{} {
	words := strings.Fields(list)
	set := make(map[string]struct{}, len(words))
	for _, word := range words {
		set[word] = struct{}{}
	}
	return set
}

var telemetryFields = wordSet(`
dns_tier dns_provider framing_strategy dial_ms first_byte_ms
abrupt_errors abrupt_errors_total abs_gain_ms access_token action active_conns active_ms active_managed_flows
managed_cap governor_state resolver_tier reject_reason rejection_count strategy_selected strategy_tried
worker_idx queued_bytes pacing_wait_ms region_slot region_score_ms eviction_reason guard_state suppressed_count
redacted_count dropped_count epoch_id
aggregate_p50_ms api_key attempt auth_token authorization backoff_ms blackhole_override block_reason
boot_duration_ms boot_fast_lane_max_rtt_ms boot_ms boot_phase_port_open_ms boot_phase_socks5_ms
boot_probe_attempts boot_quality_jitter_ms boot_quality_max_jitter_ms boot_quality_max_retries
boot_quality_max_rtt_ms boot_quality_p50_ms boot_quality_reason boot_quality_retries
boot_quality_samples boot_slow_max_jitter_ms boot_slow_max_rtt_ms boot_slow_threshold_ms
breaker_min_window_ms breaker_threshold budget_constrained build_commit build_version bytes_down
bytes_down_window bytes_up bytes_up_window calls_last_5m calls_last_hour cancel_timer check_quota
checks child_ecoqos_tuned clamped_sample_ms class clear_logs client_secret close_reason code
codespace codespace_cached_stopped codespace_name codespace_warm consecutive_failures
consecutive_skips cookie cooldown_ms copy_buffer_bytes copy_logs copy_proxy copy_text coverage data
defer_reason degraded_duration_ms degraded_probe_interval_ms degraded_rtt_threshold_ms
degraded_workers details dial_fail dial_ok dial_pace_interval_ms dial_pace_ms dial_paced dial_rtt_ms
dial_rtt_p50_ms dial_rtt_p95_ms disconnect_cancel disconnect_confirm drain_timeouts
drain_timeouts_total dropped_log_events dropped_logs dual_slow_dwell_s ecoqos_disabled elapsed_ms
enabled error event ever_healthy evict_deferred_count evict_ratio ewma_jitter_ms ewma_rtt_ms
exit_code export_logs failure_class failure_window_ms failures family fast_lane_max_ratio from
gc_count generation gh_api_calls_allowed gh_api_calls_last_5m gh_api_calls_last_hr
gh_api_rate_limit_hits gh_api_rate_limits gh_api_refunded_pre_network gh_api_reserved_5m
gh_api_throttled gh_max_calls_5m gh_max_calls_hour gh_min_call_spacing_ms gh_pid gh_port gh_version
gh_wan_remote go_version goroutines gz_bytes half_close_clean half_close_drain_ms handover_events
healthy_fast_peers healthy_peers healthy_peers_excluding_self healthy_workers heap_alloc_mb
hysteresis_abs_margin_ms hysteresis_dwell_ms hysteresis_rel_margin idle_reaps idle_timeout_ms idx
image in_flight jitter_ms last_dial_err last_probe_err lines_exported local local_addr local_port
loopback_refused_threshold max_archive_bytes max_conns max_lines max_ms max_queued_conns max_retries
message micro_payload_ms micro_payload_ok min_call_spacing min_ms mode n nested new_fp old_id
old_port online_count operation_id optional_reserve_1h optional_reserve_5m p50_ms payload
peak_conns_window peer_median_ms per_tunnel_max_conns phase pid platform pmtu576_active
pmtu576_safe_active pool_size port pressure_idle_reap pressure_idle_timeout_ms pressure_reaped
pressure_reaps pressure_threshold_pct prev_fp primary_switches primary_tunnel_id privacy_version
probe_err probe_fail_window probe_forced_window probe_interval_ms probe_ok_window probe_rtt_max_ms
probe_rtt_min_ms probe_rtt_ms probe_rtt_p50_ms probe_rtt_p95_ms probe_skipped_active_traffic
probe_timeout_ms proof_reason pruned_bytes quality_retries quality_retry queue_wait_ms
queue_wait_p50_ms queue_wait_p95_ms queued_conns rate_limit_hits rate_limit_streak raw_bytes
read_only reason recent_attr_errors recovery_probe_rtt_ms redacted_count rel_gain relative_rho
reserved_5m retry_after_ms routing_mode routing_profile rtt_ms sample_ms samples secondary_backup
seconds_since_last_bytes secret segment segments segments_used selected_policy self_ecoqos_disabled
semaphore_rejects semaphore_rejects_total semaphore_wait_ms seq session_alias session_id
session_uptime_ms set_codespace set_cookie set_routing_profile set_stop_policy set_theme set_timer
shadow_ms shadow_overlap_active shadow_port slow_boot slow_duration_ms slow_lane_degraded
slow_lane_evict_ratio slow_lane_evict_window_ms slow_lane_evictions slow_lane_underlay_ceiling_ms
slow_lane_vs_underlay_baseline slow_lane_workers socks5_probe_rtt_ms ssh_alive_count_max
ssh_alive_interval_s ssh_connect_timeout_s stalled_handshake_max_down_bytes state stderr_tail sticky
sticky_anchor_id sticky_protected stop_codespace_invoked stop_duration_ms stop_error stop_exit_code
stop_on_exit stop_operation_id stop_output stop_server stop_skipped_reason stream_error_rate
streaming_idle_timeout_ms streaming_pressure_idle_timeout_ms switch_account target tcp_keepalive_ms
thinking_pause threshold_ms throughput_down_kbps throughput_up_kbps to toggle_power total_bytes
total_bytes_down total_bytes_up total_conns_window total_failovers total_outage_ms total_reconnects
trigger tunnel_id type tz_offset ui_ready underlay_baseline_ms underlay_probe_interval_ms
underlay_probe_targets underlay_raw_ms underlay_target upstream_addr uptime_ms url utc version
vetoed_by_wan_traffic vm_transition_cooldown vm_transition_hits vm_woken wait_ms wake_events
wan_remote warning warning_count window_close window_drag window_minimize worker_restarts
worker_state workers worst_ms zombie_wake_trips
`)

var telemetryEnums = wordSet(`
primary_ip_doh secondary_ip_doh direct_dns system cache literal doh_1 doh_2 doh_3 doh_4 doh_5 doh_6 doh_7 doh_8 dns_1 dns_2 dns_3 dns_4
plain split_2b split_1b split_5b split_2b_delay25ms tls_rec_1b_sni_25ms tls_rec_sni_25ms multi_chunk_8b ok reset failed timeout cancelled identity IRAN_SINKHOLE
STEADY_SAFE POLICER_SATURATED_HOLD CLIFF_DETECTED_STEPDOWN RECOVERY_RAMP

ACTIVE Application Ask Authenticated Available BACKUP BITMAPINFO BOOT_QUALITY_ACCEPTED_BEST_EFFORT
BOOT_QUALITY_PROVISIONAL_ACCEPT BOOT_QUALITY_REJECT BOOT_QUALITY_REJECT_FINAL
BOOT_QUALITY_SOLE_ACCEPT BOOT_READY BOOT_TIMEOUT BeginPaint CHILD_EXIT CHILD_START_ERROR
CODESPACE_STOP_DEFERRED_COOLDOWN CREATESTRUCTW CloseClipboard CoInitializeEx CoTaskMemFree
CoUninitialize CreateBitmap CreateCoreWebView2EnvironmentWithOptions CreateDIBSection
CreateIconIndirect CreatePopupMenu CreateWebViewEnvironmentWithOptionsInternal CreateWindowExW DEAD
DEGRADED DEGRADED_TRIP DRAINING DefWindowProcW DeleteObject DestroyIcon DestroyMenu DestroyWindow
DispatchMessageW DwmExtendFrameIntoClientArea DwmSetWindowAttribute EBWebView ENUM_FAILED
EXPORT_HEADER EdgeWebView EmptyClipboard EndPaint FATAL_BOOT_ERROR FOREIGN_OWNER FindWindowW
Forbidden GITHUB_API_BACKOFF GITHUB_API_REFUNDED_PRE_NETWORK GITHUB_API_RESERVATION_REAPED
GITHUB_API_THROTTLED GetClientRect GetCursorPos GetDC GetDpiForWindow GetExtendedTcpTable
GetGuiResources GetMessageW GetModuleHandleW GetSaveFileNameW GetSystemMetrics
GetSystemMetricsForDpi GetWindowLongPtrW GlobalAlloc GlobalFree GlobalLock GlobalUnlock HEALTHY
ICONINFO INIT InsertMenuItemW InvalidateRect KillTimer LISTEN_BIND_ERROR LOCALAPPDATA
MANAGED_FLOW_WINDOW LOG_ARCHIVE_PRUNED LOG_ARCHIVE_ROTATED LoadCursorW LoadImageW MARGINS MENUITEMINFOW MSG MessageBoxW
Microsoft MulDiv NETSHAPER_ACTIVE_STREAM_SHIELD NETSHAPER_BOOT_FAST_LANE_MAX_RTT
NETSHAPER_BOOT_MICRO_PAYLOAD_CHECK NETSHAPER_BOOT_QUALITY_MAX_JITTER
NETSHAPER_BOOT_QUALITY_MAX_RETRIES NETSHAPER_BOOT_QUALITY_MAX_RTT NETSHAPER_BOOT_QUALITY_SAMPLES
NETSHAPER_BOOT_SLOW_MAX_JITTER NETSHAPER_BOOT_SLOW_MAX_RTT NETSHAPER_BOOT_SLOW_THRESHOLD
NETSHAPER_BOOT_TIMEOUT NETSHAPER_BREAKER_MIN_WINDOW NETSHAPER_BREAKER_THRESHOLD NETSHAPER_CODESPACE
NETSHAPER_CODESPACE_CACHE_FILE NETSHAPER_COPY_BUFFER_BYTES NETSHAPER_DEGRADED_PROBE_INTERVAL
NETSHAPER_DEGRADED_RTT NETSHAPER_DIAL_PACE_INTERVAL NETSHAPER_DIAL_TIMEOUT
NETSHAPER_FAST_LANE_MAX_RATIO NETSHAPER_GH_MAX_CALLS_5M NETSHAPER_GH_MAX_CALLS_HOUR
NETSHAPER_GH_MIN_CALL_SPACING NETSHAPER_GH_PORT NETSHAPER_HALF_CLOSE_TIMEOUT
NETSHAPER_HANDOVER_MONITOR NETSHAPER_HEADLESS NETSHAPER_HYSTERESIS_ABS_MARGIN
NETSHAPER_HYSTERESIS_DWELL_WINDOW NETSHAPER_HYSTERESIS_REL_MARGIN NETSHAPER_IDLE_TIMEOUT
NETSHAPER_LOCAL_PORT NETSHAPER_LOG_FILE NETSHAPER_LOOPBACK_REFUSED_THRESHOLD NETSHAPER_MAX_CONNS
NETSHAPER_MAX_QUEUED_CONNS NETSHAPER_METRICS_FILE NETSHAPER_PER_TUNNEL_MAX_CONNS
NETSHAPER_PMTU576_COPY_BUFFER_BYTES NETSHAPER_PMTU576_SAFE_MODE NETSHAPER_POOL_SIZE
NETSHAPER_PREFLIGHT_NET_HYGIENE NETSHAPER_PRESSURE_IDLE_TIMEOUT NETSHAPER_PRESSURE_THRESHOLD_PCT
NETSHAPER_PROBE_INTERVAL NETSHAPER_PROBE_TARGET NETSHAPER_PROBE_TIMEOUT NETSHAPER_ROUTING_PROFILE
NETSHAPER_SEMAPHORE_WAIT NETSHAPER_SLOW_LANE_EVICT_RATIO NETSHAPER_SLOW_LANE_EVICT_WINDOW
NETSHAPER_SLOW_LANE_UNDERLAY_CEILING NETSHAPER_SSH_ALIVE_COUNT_MAX NETSHAPER_SSH_ALIVE_INTERVAL
NETSHAPER_SSH_CONNECT_TIMEOUT NETSHAPER_STALLED_HANDSHAKE_MAX_DOWN_BYTES NETSHAPER_STOP_ON_EXIT
NETSHAPER_STOP_TIMEOUT NETSHAPER_STREAMING_IDLE_TIMEOUT NETSHAPER_STREAMING_PRESSURE_IDLE_TIMEOUT
NETSHAPER_TCP_KEEPALIVE NETSHAPER_UNDERLAY_PROBE_INTERVAL NETSHAPER_UNDERLAY_PROBE_TARGETS
NETSHAPER_UNDERLAY_PROBE_TIMEOUT NETSHAPER_WARMUP_CODESPACE_ON_BOOT NETSHAPER_WORKER_BOOT_STAGGER
NETWORK_HANDOVER_DETECTED NETWORK_OFFLINE_DETECTED NETWORK_ONLINE_RESTORED NET_HYGIENE_PREFLIGHT
NOTIFYICONDATAW NetShaper NetShaper.exe NetShaperV7MainWnd OFFLINE OPENFILENAMEW OpenClipboard
PAINTSTRUCT POINT POOL_PRIMARY_SWITCH POOL_SUMMARY POOL_WORKER_FAILOVER PORT_CLEANUP
PORT_CLEANUP_AUDIT PORT_CONFLICT_FOREIGN_OWNER POWER_HYGIENE PROBE_FORCED PROBE_SUMMARY
PROBING_SOCKS5_E2E PeekMessageW PostMessageW PostQuitMessage ProgramFiles REAUTHING RECONNECTING
RECONNECT_COMPLETE RECONNECT_SCHEDULED RECOVERY_FROM_DEGRADED RECT RUNNING RegisterClassExW
RegisterWindowMessageW ReleaseCapture ReleaseDC RtlMoveMemory SEMAPHORE_SATURATED SESSION_START
SHADOW_REPLACEMENT_DISCARDED SHADOW_REPLACEMENT_PROMOTED SHARED SHCreateMemStream SHUTDOWN
SHUTDOWN_COMPLETE SKIPPED_SELF SLOW STANDBY STARTING STARTING_GH STATE_TRANSITION STOPPED STOPPING
SYSTEM_SUSPEND_DETECTED SYSTEM_WAKE_DETECTED SendMessageW SetClipboardData
SetCurrentProcessExplicitAppUserModelID SetForegroundWindow SetProcessDpiAwarenessContext
SetProcessInformation SetTimer SetWindowPos Shell_NotifyIconW ShowWindow Shutdown TPMPARAMS
TaskbarCreated TrackPopupMenuEx TranslateMessage UNCLASSIFIED_EVENT UnregisterClassW UpdateWindow
UseIPv6 WEBVIEW2_BROWSER_EXECUTABLE_FOLDER WNDCLASSEXW WORKER_BOOT_EXIT WORKER_CHILD_EXIT
WORKER_DEGRADED WORKER_PMTU576_DYNAMIC_ENABLED WORKER_RECOVERED WORKER_SLOW_LANE_EVICT
WORKER_SLOW_LANE_EVICT_DEFERRED WORKER_SLOW_LANE_SOFT_DRAIN WORKER_WAKE_PROBE_OK
WORKER_ZOMBIE_WAKE_TRIP WTSRegisterSessionNotification WTSUnRegisterSessionNotification WebView2
ZOMBIE_BREAKER_TRIP abrupt_error abrupt_errors abrupt_errors_total abs_gain_ms access_token
account_auth action active active-stream-shield activeStreams activeTunnelId active_conns active_ms
active_streams addr address advfirewall aggregate_p50_ms allowTransparent allprofiles anchor
anchor_dead_or_blackholed api apiLimit1h apiLimit5m apiUsed1h apiUsed5m api_guard api_key
api_rate_limit api_rate_limit_cooldown archive ask attempt auth auth_or_policy auth_or_stopped
auth_or_stopped_hits auth_required auth_token authorization available avgRttMs backoff backoff_ms
badge balanced billing_cancelled_before_gh blackhole_override block block_reason boot boot-fast-
lane-max-rtt boot-micro-payload-check boot-quality-max-jitter boot-quality-max-retries boot-quality-
max-rtt boot-quality-samples boot-slow-max-jitter boot-slow-max-rtt boot-slow-threshold boot-timeout
boot_aborted_pre_spawn boot_duration_ms boot_failed boot_fast_lane_max_rtt_ms boot_ms
boot_phase_port_open_ms boot_phase_socks5_ms boot_probe_attempts boot_qualify boot_quality_jitter_ms
boot_quality_max_jitter_ms boot_quality_max_retries boot_quality_max_rtt_ms boot_quality_p50_ms
boot_quality_reason boot_quality_retries boot_quality_samples boot_ready boot_retries
boot_slow_max_jitter_ms boot_slow_max_rtt_ms boot_slow_threshold_ms breaker-min-window breaker-
threshold breaker_min_window_ms breaker_threshold bridge_managed budget_5m_exhausted
budget_constrained budget_hour_exhausted budget_wait_ms bufio buildVersion build_commit
build_version bytes bytes_down bytes_down_window bytes_up bytes_up_window bytes_written
calls_last_5m calls_last_hour canEditCodespace cancel_timer capacity_spill cf-ray check_quota checks
child_ecoqos_tuned child_exit chronic_slow_lane clamped_sample_ms class clear_logs client_cancel
client_secret close_disconnect_sheet close_reason cmd_start_failed code codespace codespace-cache-
file codespaceName codespace_cached_stopped codespace_name codespace_not_found codespace_suspended
codespace_warm codespaces committed common_mode_not_faster concurrency
concurrent_replacement_in_flight conn consecutive_failures consecutive_skips context
context_canceled cooldown cooldown_ms cooldown_remaining_ms copy-buffer-bytes copy_buffer_bytes
copy_logs copy_proxy copy_text cpus dark data defer_reason degraded degraded-probe-interval
degraded-rtt degraded_duration_ms degraded_fallback degraded_probe_interval_ms
degraded_rtt_threshold_ms degraded_workers destOverride dev devtunnel dial-pace-interval dial-
timeout dial_fail dial_failures dial_ok dial_pace_interval_ms dial_pace_ms dial_paced dial_rtt_ms
dial_rtt_p50_ms dial_rtt_p95_ms disabled disconnect disconnect_cancel disconnect_confirm
display_name dns domain domainStrategy drain_or_abrupt_spike drain_timeout drain_timeouts
drain_timeouts_total dropped_log_events dropped_logs dual_slow_dwell_s durationSec e2e_probe_failed
ecoqos_disabled elapsed_ms embed empty_output enabled enabled_outbound_block_rule error errors event
ever_healthy evict_deferred_count evict_ratio eviction_already_triggered ewmaRttMs ewma_jitter_ms
ewma_rtt_ms exit exit_code expired export exportStatus export_logs exported_at_utc exported_local
external failure_class failure_window_ms failures false family fast fast-lane-max-ratio
fast_lane_max_ratio fast_peers_converged fatal_boot_error files firewall firewall_block_ flag fmt
forbidden format_version from full full_archive gate_disabled gc_count generation gh-max-calls-5m
gh-max-calls-hour gh-min-call-spacing gh-port gh.exe gh_api_calls_allowed gh_api_calls_last_5m
gh_api_calls_last_hr gh_api_rate_limit_hits gh_api_rate_limits gh_api_refunded_pre_network
gh_api_reserved_5m gh_api_throttled gh_max_calls_5m gh_max_calls_hour gh_min_call_spacing_ms gh_pid
gh_port gh_version gh_wan_remote githubUser global go_version gone goroutines grpc
guardThrottleReason guardThrottleWaitMs guardThrottleWindow gz_bytes half-close-timeout
half_close_clean half_close_drain_ms half_close_timeout handover handover-monitor handover_events
handover_network_change handover_zombie_ssh headless healthyWorkers healthy_fast_peers healthy_peers
healthy_peers_excluding_self healthy_workers heap_alloc_mb high_rtt_bufferbloat hosts hour hystart
hysteresis-abs-margin hysteresis-dwell-window hysteresis-rel-margin hysteresis_abs_margin_ms
hysteresis_dwell_ms hysteresis_rel_margin idle-timeout idle_jitter_exceeded idle_reap idle_reaps
idle_rtt_exceeded idle_timeout_ms image in_flight inboundTag inbounds included_core_hours
included_minutes info initial_anchor int intent invalid_tls ipv4 ipv4_interface_mtu jitter_ms
job_create_failed jsonl keep kind last_boot_ms last_dial_err last_probe_err level lifecycle light
limits lines lines_exported listen local local-port local_addr local_port location log log-file
log_archive login loglevel logs loopback-refused-threshold loopback_conn_refused loopback_refused
loopback_refused_threshold lossy_peer_avoided lossy_primary_demoted lstrlenW machine math max-conns
max-queued-conns maxActiveConns max_archive_bytes max_calls_5m max_calls_hour max_conns
max_consecutive_skips max_lines max_ms max_queued_conns max_retries max_streams
mci_slow_lane_detected mediocre memory_in_bytes message metrics-file micro_payload_failed
micro_payload_ms micro_payload_ok mime min_call_spacing min_call_spacing_ms min_ms minimize_to_tray
mode multi_tunnel_pool my-codespace my-tunnel name net net_hygiene netsh network network_lane
never_became_healthy new_fp no_gh_calls_issued no_healthy_tunnel none normal observed old_id
old_port online_count open_disconnect_sheet operation_id optional optional_reserve_1h
optional_reserve_5m ordered ordered_shutdown_stop outboundTag outbounds output_path owner p2c p50_ms
path payload payload_timeout peak_conns_window peer_median_ms per-tunnel-max-conns
per_tunnel_max_conns phase pid plain platform pmtu576-copy-buffer-bytes pmtu576-safe-mode
pmtu576_active pmtu576_change pmtu576_dynamic_enabled pmtu576_safe_active policy pool pool-size
pool_closed pool_size port preflight-net-hygiene pressure-idle-timeout pressure-threshold-pct
pressure_idle_reap pressure_idle_timeout_ms pressure_reaped pressure_reaps pressure_threshold_pct
prev_fp primary primaryTunnelId primary_preferred primary_switch primary_switches primary_tunnel_id
privacy_version probe-interval probe-target probe-timeout probe_err probe_fail_window
probe_forced_window probe_interval_ms probe_ok_window probe_rtt_max_ms probe_rtt_min_ms probe_rtt_ms
probe_rtt_p50_ms probe_rtt_p95_ms probe_skipped_active_traffic probe_timeout_ms product profile
proof_reason protocol proxy proxyAddr proxy_queueing proxy_saturated pruned_bytes
qualification_probe_failed quality_retries quality_retry quantity queryStrategy queue_disabled
queue_full queue_timeout queue_wait_ms queue_wait_p50_ms queue_wait_p95_ms queued_conns quotaChecked
quotaChecking quotaCodespaceState quotaError quotaHoursText quotaMachine quotaStatus
quota_cancelled_before_gh rate_limit_hits rate_limit_streak raw_bytes read_only reason recent
recent_attr_errors recovery recovery_probe_rtt_ms redacted_count refresh refunded_pre_network regexp
rel_gain relative_rho relay remember replaced_pending_reservation reserved reserved_5m reset
restarts retry-after retry_after_ms routeOnly routing routing-profile routingMode routingProfile
routing_mode routing_profile rtt_ms rule rules runtime rxBps rxBytes same_anchor sample_ms samples
schema schmitt_challenger_dwell_met schmitt_primary_promoted scope secondary_backup
seconds_since_last_bytes secret segment segments segments_used selected_policy self_ecoqos_disabled
semaphore-wait semaphore_rejects semaphore_rejects_increased semaphore_rejects_total
semaphore_wait_ms seq servers session_id session_uptime_ms set_codespace set_routing_profile
set_stop_policy set_theme set_timer settings sha256 shadow_aborted_pre_spawn shadow_ms
shadow_overlap_active shadow_port shadow_promoted shadow_replacement_discarded
shadow_replacement_promoted show shutdown shutdown_before_replacement shuttingdown single
single_primary single_spawn_failed_pre_network single_tunnel single_tunnel_boot
skipped_non_windows_host sku slow-lane-evict-ratio slow-lane-evict-window slow-lane-underlay-ceiling
slowLaneDegraded slow_boot slow_boot_elevated_jitter slow_boot_elevated_rtt slow_duration_ms
slow_lane slow_lane_degraded slow_lane_evict slow_lane_evict_deferred slow_lane_evict_ratio
slow_lane_evict_window_ms slow_lane_evictions slow_lane_flag_change slow_lane_soft_divert
slow_lane_soft_drain slow_lane_underlay_ceiling_ms slow_lane_vs_peer slow_lane_vs_underlay_baseline
slow_lane_workers snapshot sniffing socks5_probe_rtt_ms socks_connect_fail sort spacing
spawn_failed_pre_network speed spending_limit spill ssh ssh-alive-count-max ssh-alive-interval ssh-
connect-timeout ssh.exe ssh_alive_count_max ssh_alive_interval_s ssh_connect_timeout_s stalled-
handshake-max-down-bytes stalled_handshake_max_down_bytes starting startremoteserverasync startup
state state_change status statusDetail stderr_tail stdin_q sticky stickyAnchorId sticky_anchor_id
sticky_protected stop stop-on-exit stop-timeout stopCodespace stopPolicy stop_codespace_invoked
stop_duration_ms stop_error stop_exit_code stop_on_exit stop_operation_id stop_output stop_policy
stop_server stop_skipped_reason stopped storage_in_bytes strconv stream stream_error_rate streaming-
idle-timeout streaming-pressure-idle-timeout streaming_idle_timeout_ms
streaming_pressure_idle_timeout_ms strings subinterfaces success supervise_worker_exit
sustained_e2e_blackhole sustained_sticky_challenger switch_account sync syscall system_wake tag
target tcp tcp-keepalive tcp4 tcp6 tcp_autotuning tcp_ecn tcp_global_query tcp_hystart
tcp_keepalive_ms tcp_rss text theme thinking_pause threshold_ms throttle_wait_ms throttled
throughput_down_kbps throughput_up_kbps time timerAction timerActive timerRemainingSec tls_alert
tls_server_hello toast toggle_power total totalWorkers total_active total_allowed total_bytes
total_bytes_down total_bytes_up total_conns_window total_core_hours_used total_failovers
total_minutes_used total_outage_ms total_reconnects total_routed total_throttled trigger true tunnel
tunnel-1 tunnel_id tunnels txBps txBytes type tz_offset udp ui_exit ui_quota_ ui_quota_billing
ui_quota_codespaces ui_ready ui_reauth ui_stop ui_stop_before_run ui_stop_codespace unauthorized
unavailable underlay-probe-interval underlay-probe-targets underlay-probe-timeout underlayMs
underlay_baseline underlay_baseline_ms underlay_probe_interval_ms underlay_probe_targets
underlay_raw_ms underlay_target unitType unix unknown unsafe updated_at upstream_addr upstream_reset
uptimeSec uptime_ms usageItems utc verified_sustained_loss version vetoed_by_wan_traffic
vm_transition vm_transition_cooldown vm_transition_hits vm_woken waf wait_ms wake_events
wake_zombie_ssh wan_remote warmup-codespace-on-boot warn warning warning_count window_close
window_drag window_minimize windows windows_firewall_profiles windows_net_hygiene
wm_powerbroadcast_resume_automatic wm_powerbroadcast_resume_suspend worker-boot-stagger
worker_restarts worker_state workers worst_ms x64 zip zombie_wake_trips
`)

func scrubDiagnostic(s string) string { v, _ := telemetryPrivacy.ScrubString(s); return v }
