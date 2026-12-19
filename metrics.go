package main

const metricsSchemaVersion = "netshaper.metrics.v6"

var metricStreams = map[string]bool{
	"tunnel": true, "conn": true, "api_guard": true, "net_hygiene": true, "pool": true,
}

// MetricRecord is a single structured NDJSON telemetry frame emitted on the orthogonal metrics stream.
// Kept strictly separate from human-facing console output and supervisor EventLogger history.
type MetricRecord struct {
	Schema         string         `json:"schema"`
	Timestamp      string         `json:"ts"`
	SessionID      string         `json:"session_id"`
	Stream         string         `json:"stream"` // "tunnel" | "conn" | "api_guard" | "net_hygiene" | "pool"
	PrivacyVersion int            `json:"privacy_version"`
	BuildVersion   string         `json:"build_version"`
	RedactedCount  int            `json:"redacted_count,omitempty"`
	Data           map[string]any `json:"data"`
}

// ConnMetric captures per-connection lifecycle telemetry emitted on stream="conn".
type ConnMetric struct {
	RoutingProfile  string  `json:"routing_profile"`
	RoutingMode     string  `json:"routing_mode"`
	SelectedPolicy  string  `json:"selected_policy"`
	TunnelID        string  `json:"tunnel_id"`
	UpstreamAddr    string  `json:"upstream_addr"`
	QueueWaitMS     float64 `json:"queue_wait_ms"`
	DialPaceMS      float64 `json:"dial_pace_ms"`
	DialRTTMS       float64 `json:"dial_rtt_ms"`
	ActiveMS        float64 `json:"active_ms"`
	BytesUp         uint64  `json:"bytes_up"`
	BytesDown       uint64  `json:"bytes_down"`
	CloseReason     string  `json:"close_reason"` // half_close_clean | pressure_idle_reap | idle_reap | drain_timeout | dial_fail | queue_timeout | queue_full | abrupt_error | shutdown
	PressureReaped  bool    `json:"pressure_reaped"`
	CopyBufferBytes int     `json:"copy_buffer_bytes"`
}

// MetricsEmitter uses the telemetry writer with the existing metrics envelope.
type MetricsEmitter struct {
	sink *EventLogger
}

func NewMetricsEmitter(path, sessionID string) (*MetricsEmitter, error) {
	if path == "" {
		return nil, nil
	}
	sink, err := newEventLogger(path, LogArchiveConfig{
		ArchiveDir: path + ".archive", RotateBytes: DefaultLogRotateBytes,
		MaxArchiveBytes: DefaultLogArchiveMaxBytes,
	}, sessionID, true, nil)
	if err != nil {
		return nil, err
	}
	return &MetricsEmitter{sink: sink}, nil
}

func (m *MetricsEmitter) Emit(stream string, data map[string]any) {
	if m != nil && m.sink != nil {
		m.sink.Log(stream, data)
	}
}

// EmitConn records one completed client connection lifecycle frame on stream="conn".
func (m *MetricsEmitter) EmitConn(cm ConnMetric) {
	if m == nil {
		return
	}
	m.Emit("conn", map[string]any{
		"tunnel_id":         cm.TunnelID,
		"routing_profile":   cm.RoutingProfile,
		"routing_mode":      cm.RoutingMode,
		"selected_policy":   cm.SelectedPolicy,
		"upstream_addr":     cm.UpstreamAddr,
		"queue_wait_ms":     round2(cm.QueueWaitMS),
		"dial_pace_ms":      round2(cm.DialPaceMS),
		"dial_rtt_ms":       round2(cm.DialRTTMS),
		"active_ms":         round2(cm.ActiveMS),
		"bytes_up":          cm.BytesUp,
		"bytes_down":        cm.BytesDown,
		"close_reason":      cm.CloseReason,
		"pressure_reaped":   cm.PressureReaped,
		"copy_buffer_bytes": cm.CopyBufferBytes,
	})
}

// Stats reports persisted and dropped records. WriteStats includes accepted and failed records.
func (m *MetricsEmitter) Stats() (emitted uint64, dropped uint64) {
	stats := m.WriteStats()
	return stats.Persisted, stats.Dropped
}

func (m *MetricsEmitter) WriteStats() TelemetryStats {
	if m == nil {
		return TelemetryStats{}
	}
	return m.sink.WriteStats()
}

func (m *MetricsEmitter) Close() error {
	if m == nil {
		return nil
	}
	return m.sink.Close()
}
