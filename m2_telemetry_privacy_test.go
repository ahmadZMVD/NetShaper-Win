package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM2Golden(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "events.jsonl")
	metricsPath := filepath.Join(dir, "metrics.ndjson")
	logger, err := NewEventLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	metrics, err := NewMetricsEmitter(metricsPath, "private-session-canary")
	if err != nil {
		t.Fatal(err)
	}
	defer metrics.Close()
	type wrapped struct{ Value string }
	canaries := []string{
		"cookie-value-canary", "scope-name-canary", "sas-signature-canary",
		"struct-value-canary", "wrapped-error-canary", "bearer-value-canary",
	}
	fields := map[string]any{
		"cookie":        "sessionid=" + canaries[0],
		"codespace":     canaries[1],
		"url":           "https://relay.invalid/?sig=" + canaries[2],
		"nested":        []any{map[string]any{"details": wrapped{canaries[3]}}},
		"error":         fmt.Errorf("wrapped: %w", fmt.Errorf("failed %s", canaries[4])),
		"authorization": "Bearer " + canaries[5],
	}
	var observed []byte
	logger.SetObserver(func(rec LogRecord) { observed, _ = json.Marshal(rec) })
	logger.Log("SESSION_START", fields)
	metrics.Emit("tunnel", fields)
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	if err := metrics.Close(); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"events": logPath, "metrics": metricsPath, "observer": ""} {
		data := observed
		if path != "" {
			data, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, canary := range append(canaries, "private-session-canary") {
			if bytes.Contains(data, []byte(canary)) {
				t.Errorf("%s retained a private fixture value", name)
			}
		}
		if !bytes.Contains(data, []byte(`"privacy_version":2`)) || !bytes.Contains(data, []byte(`"redacted_count":`)) {
			t.Errorf("%s did not publish privacy accounting", name)
		}
	}
}

func TestM2HeadlessCanary(t *testing.T) {
	for _, line := range []string{
		"Authorization: Bearer a-secret-canary\n",
		"Set-Cookie: session=a-secret-canary\n",
		"codespace=a-secret-canary\n",
	} {
		for at := 0; at < len(line); at++ {
			var echo bytes.Buffer
			ring := NewStderrRingBuffer(256, &echo)
			_, _ = ring.Write([]byte(line[:at]))
			_, _ = ring.Write([]byte(line[at:]))
			if strings.Contains(echo.String(), "a-secret-canary") {
				t.Fatalf("child stderr leaked at chunk boundary %d", at)
			}
		}
	}
}

func TestM2DiskFull(t *testing.T) {
	t.Run("rotation", testM2MetricsRotation)
	t.Run("short_write", func(t *testing.T) {
		testM2MetricWriteFailure(t, m2FaultFile{short: true}, io.ErrShortWrite)
	})
	t.Run("sync", func(t *testing.T) {
		failure := errors.New("injected sync failure")
		testM2MetricWriteFailure(t, m2FaultFile{syncErr: failure}, failure)
	})
}

func testM2MetricsRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.ndjson")
	line := []byte("{\"ts\":\"2026-01-01T00:00:00Z\",\"stream\":\"pool\",\"session_id\":\"legacy-private-canary\",\"data\":{\"n\":42}}\n")
	if err := os.WriteFile(path, bytes.Repeat(line, int(DefaultLogRotateBytes)/len(line)+2), 0o600); err != nil {
		t.Fatal(err)
	}
	metrics, err := NewMetricsEmitter(path, "")
	if err != nil {
		t.Fatal(err)
	}
	metrics.Emit("pool", map[string]any{"event": "snapshot", "n": 1})
	if err := metrics.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > DefaultLogRotateBytes {
		t.Fatalf("metrics active segment has %d bytes, want at most %d", info.Size(), DefaultLogRotateBytes)
	}
	segments, err := filepath.Glob(filepath.Join(path+".archive", "*.jsonl.gz"))
	if err != nil || len(segments) != 1 {
		t.Fatalf("metrics archive has %d segments, error %v", len(segments), err)
	}
	f, err := os.Open(segments[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	body, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	raw, err := io.ReadAll(body)
	if err != nil || bytes.Contains(raw, []byte("legacy-private-canary")) {
		t.Fatal("archive retained legacy session identifier or could not be read")
	}
}

type m2FaultFile struct {
	short   bool
	syncErr error
}

func (f m2FaultFile) Write(p []byte) (int, error) {
	if f.short {
		return len(p) - 1, nil
	}
	return len(p), nil
}
func (f m2FaultFile) Stat() (os.FileInfo, error) { return nil, os.ErrNotExist }
func (f m2FaultFile) Sync() error                { return f.syncErr }
func (f m2FaultFile) Close() error               { return nil }

func testM2MetricWriteFailure(t *testing.T, target telemetryFile, want error) {
	t.Helper()
	sink, err := newEventLogger(filepath.Join(t.TempDir(), "metrics.ndjson"), LogArchiveConfig{}, "", true,
		func(string) (telemetryFile, error) { return target, nil })
	if err != nil {
		t.Fatal(err)
	}
	emitter := &MetricsEmitter{sink: sink}
	emitter.Emit("pool", map[string]any{"event": "snapshot"})
	if err := emitter.Close(); !errors.Is(err, want) {
		t.Fatalf("metrics close = %v, want %v", err, want)
	}
	stats := emitter.WriteStats()
	if stats.Accepted != 1 || stats.Persisted != 0 || stats.Failed != 1 || stats.WriteErrors == 0 {
		t.Fatalf("incorrect accounting after failed close: %+v", stats)
	}
}

func TestM2Mode(t *testing.T) {
	if BuildVersion != "v7.3.0" {
		t.Fatalf("version %q, want v7.3.0", BuildVersion)
	}
	cfg := DefaultConfig()
	cfg.PoolSize = 3
	cfg.RoutingProfile = "sticky"
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	for _, w := range pool.snapshotWorkers() {
		w.setState(TunnelHealthy)
	}
	if peers := pool.healthyPeersExcluding("tunnel-1"); peers != 2 {
		t.Fatalf("healthy peers excluding tunnel-1 = %d, want 2", peers)
	}
	lease, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if lease.RoutingProfile != "sticky" || lease.RoutingMode == "" || lease.SelectedPolicy != "anchor" {
		t.Fatalf("lease has incorrect routing telemetry: profile %s mode %s policy %s", lease.RoutingProfile, lease.RoutingMode, lease.SelectedPolicy)
	}
}
