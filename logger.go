package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	loggerChannelCap   = 512
	loggerBufSize      = 8192
	loggerFlushCadence = 2 * time.Second
	loggerArchiveCap   = 128
)

// LogArchiveConfig configures bounded rotation and gzip archival for EventLogger.
// Leaving ArchiveDir empty disables rotation (100% backward-compatible with v6.4/Stage-2).
type LogArchiveConfig struct {
	ArchiveDir      string
	RotateBytes     int64
	MaxArchiveBytes int64
}

// LogExportStats summarizes a recent-logs JSONL export or full-archive ZIP bundle export.
type LogExportStats struct {
	OutputPath    string `json:"output_path"`
	Mode          string `json:"mode"`
	SegmentsUsed  int    `json:"segments_used"`
	LinesExported int    `json:"lines_exported"`
	RedactedCount int    `json:"redacted_count"`
	BytesWritten  int64  `json:"bytes_written"`
	ExportedAtUTC string `json:"exported_at_utc"`
	ExportedLocal string `json:"exported_local"`
	TZOffset      string `json:"tz_offset"`
}

// LogRecord represents a single append-only JSONL telemetry record.
type LogRecord struct {
	Timestamp      string         `json:"ts"`
	SessionID      string         `json:"session_id"`
	Event          string         `json:"event"`
	PrivacyVersion int            `json:"privacy_version"`
	BuildVersion   string         `json:"build_version"`
	RedactedCount  int            `json:"redacted_count,omitempty"`
	Fields         map[string]any `json:"fields,omitempty"`
}

type flushReq struct {
	waitArchive bool
	resp        chan flushResp
}

type flushResp struct {
	archiveBarrier chan struct{}
	err            error
}

type rotateReq struct {
	resp chan rotateResp
}

type rotateResp struct {
	done chan error
	err  error
}

type archiveJob struct {
	stagingPath string
	gzTmpPath   string
	gzPath      string
	rawBytes    int64
	done        chan error
	barrier     chan struct{}
}

type archiveSegment struct {
	name    string
	path    string
	size    int64
	modTime time.Time
	tsKey   string
	seq     uint64
	hasSeq  bool
}

type logBundleFileEntry struct {
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	Bytes         int64  `json:"bytes"`
	Lines         int    `json:"lines"`
	RedactedCount int    `json:"redacted_count"`
}

type logBundleManifest struct {
	FormatVersion string               `json:"format_version"`
	Mode          string               `json:"mode"`
	UTC           string               `json:"utc"`
	Local         string               `json:"local"`
	TZOffset      string               `json:"tz_offset"`
	LinesExported int                  `json:"lines_exported"`
	RedactedCount int                  `json:"redacted_count"`
	SegmentsUsed  int                  `json:"segments_used"`
	Files         []logBundleFileEntry `json:"files"`
}

// EventLogger provides panic-proof, non-blocking, append-only persistent JSONL telemetry
// with optional bounded file rotation, gzip archival, FIFO pruning, and secret redaction.
// l.ch is intentionally never closed; shutdown is coordinated via quitCh so concurrent
// Log() + Close() calls can never panic with "send on closed channel".
type telemetryFile interface {
	io.Writer
	Stat() (os.FileInfo, error)
	Sync() error
	Close() error
}

type EventLogger struct {
	sessionID string
	logPath   string
	archive   LogArchiveConfig

	file          telemetryFile
	activeBytes   int64
	metricStream  bool
	producerMu    sync.RWMutex
	accepted      atomic.Uint64
	persisted     atomic.Uint64
	failed        atomic.Uint64
	writeErrors   atomic.Uint64
	firstWriteErr atomic.Pointer[error]

	ch       chan LogRecord
	flushCh  chan flushReq
	rotateCh chan rotateReq
	quitCh   chan struct{}
	done     chan struct{}

	archiveCh   chan archiveJob
	archiveDone chan struct{}

	closed         atomic.Bool
	dropped        atomic.Uint64
	rotationErrors atomic.Uint64
	seq            atomic.Uint64
	observer       atomic.Pointer[func(LogRecord)]
	closeOnce      sync.Once

	archiveMu sync.Mutex

	openFileFn atomic.Pointer[func(string, int, os.FileMode) (*os.File, error)]
	renameFn   func(oldpath, newpath string) error
	compressFn atomic.Pointer[func(string, string) (int64, error)]
}

// NewEventLogger opens path with O_CREATE|O_WRONLY|O_APPEND (never truncating history or rotating).
func NewEventLogger(path string) (*EventLogger, error) {
	return NewEventLoggerWithArchive(path, LogArchiveConfig{})
}

// NewEventLoggerWithArchive opens path with O_CREATE|O_WRONLY|O_APPEND and optional bounded rotation/archival.
func NewEventLoggerWithArchive(path string, cfg LogArchiveConfig) (*EventLogger, error) {
	return newEventLogger(path, cfg, "", false, nil)
}

func newEventLogger(path string, cfg LogArchiveConfig, session string, metricStream bool, open func(string) (telemetryFile, error)) (*EventLogger, error) {
	cleanPath := filepath.Clean(path)
	cfg.ArchiveDir = strings.TrimSpace(cfg.ArchiveDir)
	if cfg.ArchiveDir != "" {
		cfg.ArchiveDir = filepath.Clean(cfg.ArchiveDir)
		if err := os.MkdirAll(cfg.ArchiveDir, 0o755); err != nil {
			return nil, fmt.Errorf("create log archive dir %q: %w", cfg.ArchiveDir, err)
		}
		if cfg.RotateBytes <= 0 {
			cfg.RotateBytes = DefaultLogRotateBytes
		}
		if cfg.MaxArchiveBytes <= 0 {
			cfg.MaxArchiveBytes = DefaultLogArchiveMaxBytes
		}
	}

	if open == nil {
		open = func(name string) (telemetryFile, error) {
			return os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		}
	}
	f, err := open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("open append-only log %q: %w", cleanPath, err)
	}

	var initialBytes int64
	if info, statErr := f.Stat(); statErr == nil {
		initialBytes = info.Size()
	}

	l := &EventLogger{
		sessionID:    telemetryPrivacy.alias(session),
		metricStream: metricStream,
		logPath:      cleanPath,
		archive:      cfg,
		file:         f,
		activeBytes:  initialBytes,
		ch:           make(chan LogRecord, loggerChannelCap),
		flushCh:      make(chan flushReq),
		rotateCh:     make(chan rotateReq),
		quitCh:       make(chan struct{}),
		done:         make(chan struct{}),
		renameFn:     os.Rename,
	}
	if cfg.ArchiveDir != "" {
		l.archiveCh = make(chan archiveJob, loggerArchiveCap)
		l.archiveDone = make(chan struct{})
		go l.archiveLoop()
	}
	go l.writerLoop()
	return l, nil
}

// SessionID returns the unique identifier for the current NetShaper run.
func (l *EventLogger) SessionID() string {
	if l == nil {
		return ""
	}
	return l.sessionID
}

// DroppedCount returns the number of events dropped due to channel backpressure.
func (l *EventLogger) DroppedCount() uint64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}

// RotationErrors returns the number of non-fatal log rotation or archive errors observed.
func (l *EventLogger) RotationErrors() uint64 {
	if l == nil {
		return 0
	}
	return l.rotationErrors.Load()
}

// SetObserver installs or clears an optional read-only log observer invoked strictly on writerLoop().
// The datapath Log() call never invokes the observer directly.
func (l *EventLogger) SetObserver(fn func(LogRecord)) {
	if l == nil {
		return
	}
	if fn == nil {
		l.observer.Store(nil)
		return
	}
	l.observer.Store(&fn)
}

// Log enqueues a telemetry event without ever blocking the datapath or panicking during Close().
func (l *EventLogger) Log(event string, fields map[string]any) {
	if l == nil || l.closed.Load() {
		return
	}
	l.enqueueRecord(LogRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		SessionID: l.sessionID,
		Event:     event,
		Fields:    fields,
	})
}

func (l *EventLogger) enqueueRecord(rec LogRecord) {
	rec.Fields, rec.RedactedCount = telemetryPrivacy.ScrubMap(rec.Fields)
	if !safeEventName.MatchString(rec.Event) && !metricStreams[rec.Event] {
		rec.Event = "UNCLASSIFIED_EVENT"
		rec.RedactedCount++
	} else if _, changes := telemetryPrivacy.ScrubString(rec.Event); changes != 0 {
		rec.Event = "UNCLASSIFIED_EVENT"
		rec.RedactedCount += changes
	}
	rec.PrivacyVersion = privacyVersion
	rec.BuildVersion = BuildVersion
	l.producerMu.RLock()
	defer l.producerMu.RUnlock()
	if l.closed.Load() {
		return
	}
	select {
	case l.ch <- rec:
		l.accepted.Add(1)
	default:
		l.dropped.Add(1)
	}
}

func isArchiveLifecycleEvent(ev string) bool {
	return ev == "LOG_ARCHIVE_ROTATED" || ev == "LOG_ARCHIVE_PRUNED"
}

func (l *EventLogger) writerLoop() {
	defer close(l.done)
	bw := bufio.NewWriterSize(l.file, loggerBufSize)
	ticker := time.NewTicker(loggerFlushCadence)
	defer ticker.Stop()

	var pending uint64
	flushAndSync := func() error {
		if l.file == nil {
			return nil
		}
		err := bw.Flush()
		if err == nil {
			err = l.file.Sync()
		}
		if err != nil {
			l.recordWriteError(err, pending)
		} else {
			l.persisted.Add(pending)
		}
		pending = 0
		return err
	}

	renameFile := l.renameFn
	if renameFile == nil {
		renameFile = os.Rename
	}

	ensureOpenActive := func() error {
		if l.file != nil {
			return nil
		}
		openFn := os.OpenFile
		if hook := l.openFileFn.Load(); hook != nil {
			openFn = *hook
		}
		f, err := openFn(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		l.file = f
		bw.Reset(l.file)
		if info, statErr := l.file.Stat(); statErr == nil {
			l.activeBytes = info.Size()
		}
		return nil
	}

	rotateActive := func(waitDone bool) (chan error, error) {
		if l.archive.ArchiveDir == "" || l.archiveCh == nil {
			return nil, errors.New("log archive directory not configured")
		}
		if l.file == nil {
			if err := ensureOpenActive(); err != nil {
				return nil, errors.New("active log file is closed")
			}
		}
		if l.activeBytes == 0 {
			return nil, nil
		}
		if err := os.MkdirAll(l.archive.ArchiveDir, 0o755); err != nil {
			return nil, fmt.Errorf("ensure archive dir: %w", err)
		}

		seq := l.seq.Add(1)
		ts := time.Now().UTC().Format("20060102_150405")
		base := fmt.Sprintf("netshaper_%s_%06d", ts, seq)
		stagingPath := filepath.Join(l.archive.ArchiveDir, base+".stage")
		gzPath := filepath.Join(l.archive.ArchiveDir, base+".jsonl.gz")
		gzTmpPath := gzPath + ".tmp"
		rawBytes := l.activeBytes

		if err := flushAndSync(); err != nil {
			return nil, err
		}
		if err := l.file.Close(); err != nil {
			l.recordWriteError(err, 0)
			l.file = nil
			return nil, err
		}
		l.file = nil

		l.archiveMu.Lock()
		renameErr := renameFile(l.logPath, stagingPath)
		openFn := os.OpenFile
		if hook := l.openFileFn.Load(); hook != nil {
			openFn = *hook
		}
		f, openErr := openFn(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if openErr == nil {
			l.file = f
			bw.Reset(l.file)
			if renameErr == nil {
				l.activeBytes = 0
			} else if info, statErr := l.file.Stat(); statErr == nil {
				l.activeBytes = info.Size()
			}
		} else if renameErr == nil {
			// Crash-safe non-destructive rollback: NEVER delete stagingPath on reopen failure.
			l.rotationErrors.Add(1)
			if rbErr := renameFile(stagingPath, l.logPath); rbErr == nil {
				if f2, openErr2 := openFn(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); openErr2 == nil {
					l.file = f2
					bw.Reset(l.file)
					if info, statErr := l.file.Stat(); statErr == nil {
						l.activeBytes = info.Size()
					}
				}
			}
		}
		l.archiveMu.Unlock()

		if renameErr != nil {
			l.rotationErrors.Add(1)
			return nil, fmt.Errorf("stage active log %q -> %q: %w", l.logPath, stagingPath, renameErr)
		}
		if openErr != nil {
			return nil, fmt.Errorf("reopen active log %q (staging preserved): %w", l.logPath, openErr)
		}

		var doneCh chan error
		if waitDone {
			doneCh = make(chan error, 1)
		}
		l.archiveCh <- archiveJob{
			stagingPath: stagingPath,
			gzTmpPath:   gzTmpPath,
			gzPath:      gzPath,
			rawBytes:    rawBytes,
			done:        doneCh,
		}
		return doneCh, nil
	}

	writeRecord := func(rec LogRecord, allowRotate bool) {
		var data []byte
		var err error
		if l.metricStream {
			data, err = json.Marshal(MetricRecord{
				Schema: metricsSchemaVersion, Timestamp: rec.Timestamp, SessionID: rec.SessionID,
				Stream: rec.Event, Data: rec.Fields, PrivacyVersion: rec.PrivacyVersion,
				BuildVersion: rec.BuildVersion, RedactedCount: rec.RedactedCount,
			})
		} else {
			data, err = json.Marshal(rec)
		}
		if err != nil {
			l.recordWriteError(err, 1)
			return
		}
		if obs := l.observer.Load(); obs != nil && *obs != nil {
			(*obs)(rec)
		}
		if openErr := ensureOpenActive(); openErr != nil {
			l.recordWriteError(openErr, 1)
			return
		}
		line := append(data, '\n')
		bounded := l.archive.ArchiveDir != "" && l.archive.RotateBytes > 0
		if bounded && l.activeBytes+int64(len(line)) > l.archive.RotateBytes && !isArchiveLifecycleEvent(rec.Event) {
			if int64(len(line)) > l.archive.RotateBytes {
				l.recordWriteError(errors.New("telemetry record exceeds segment capacity"), 1)
				return
			}
			if allowRotate && l.activeBytes > 0 {
				if _, err := rotateActive(false); err != nil {
					l.recordWriteError(err, 1)
					return
				}
			}
		}
		if bounded && l.activeBytes+int64(len(line)) > l.archive.RotateBytes {
			if isArchiveLifecycleEvent(rec.Event) {
				// The archive observer still receives this diagnostic.
				l.failed.Add(1)
			} else {
				l.recordWriteError(errors.New("telemetry segment is full"), 1)
			}
			return
		}

		n, err := bw.Write(line)
		l.activeBytes += int64(n)
		if n != len(line) && err == nil {
			err = io.ErrShortWrite
		}
		if err != nil {
			l.recordWriteError(err, pending+1)
			pending = 0
			return
		}
		pending++
	}

	drainBounded := func(limit int, allowRotate bool) {
		for i := 0; i < limit; i++ {
			select {
			case rec := <-l.ch:
				writeRecord(rec, allowRotate)
			default:
				return
			}
		}
	}

	for {
		select {
		case rec := <-l.ch:
			writeRecord(rec, true)
		case req := <-l.flushCh:
			drainBounded(len(l.ch), true)
			err := flushAndSync()
			var barrier chan struct{}
			if req.waitArchive && l.archiveCh != nil {
				barrier = make(chan struct{})
				l.archiveCh <- archiveJob{barrier: barrier}
			}
			req.resp <- flushResp{archiveBarrier: barrier, err: err}
		case req := <-l.rotateCh:
			drainBounded(len(l.ch), true)
			doneCh, err := rotateActive(true)
			req.resp <- rotateResp{done: doneCh, err: err}
		case <-ticker.C:
			if pending > 0 {
				_ = flushAndSync()
			}
		case <-l.quitCh:
		drainBeforeArchive:
			for {
				select {
				case rec := <-l.ch:
					writeRecord(rec, true)
				default:
					break drainBeforeArchive
				}
			}
			if l.archiveCh != nil {
				barrier := make(chan struct{})
				l.archiveCh <- archiveJob{barrier: barrier}
				<-barrier
			}
		drainFinal:
			for {
				select {
				case rec := <-l.ch:
					writeRecord(rec, false)
				default:
					break drainFinal
				}
			}
			if l.file != nil {
				_ = flushAndSync()
				l.recordWriteError(l.file.Close(), 0)
				l.file = nil
			}
			if l.archiveCh != nil {
				close(l.archiveCh)
				<-l.archiveDone
			}
			return
		}
	}
}

func (l *EventLogger) archiveLoop() {
	defer close(l.archiveDone)
	l.recoverOrphanStagingFiles()
	for job := range l.archiveCh {
		if job.barrier != nil {
			close(job.barrier)
			continue
		}
		err := l.processArchiveJob(job)
		l.recordWriteError(err, 0)
		if job.done != nil {
			job.done <- err
		}
	}
}

func (l *EventLogger) recoverOrphanStagingFiles() {
	if l == nil || l.archive.ArchiveDir == "" {
		return
	}
	stages, err := filepath.Glob(filepath.Join(l.archive.ArchiveDir, "*.stage"))
	if err != nil || len(stages) == 0 {
		return
	}
	for _, stPath := range stages {
		base := strings.TrimSuffix(stPath, ".stage")
		gzPath := base + ".jsonl.gz"
		if _, statErr := os.Stat(gzPath); statErr == nil {
			gzPath = fmt.Sprintf("%s_rec_%d.jsonl.gz", base, l.seq.Add(1))
		}
		info, statErr := os.Stat(stPath)
		var rawBytes int64
		if statErr == nil {
			rawBytes = info.Size()
		}
		_ = l.processArchiveJob(archiveJob{
			stagingPath: stPath,
			gzTmpPath:   gzPath + ".tmp",
			gzPath:      gzPath,
			rawBytes:    rawBytes,
		})
	}
}

func (l *EventLogger) processArchiveJob(job archiveJob) error {
	comp := compressStagingFile
	if hook := l.compressFn.Load(); hook != nil {
		comp = *hook
	}
	gzBytes, err := comp(job.stagingPath, job.gzTmpPath)
	if err != nil {
		_ = os.Remove(job.gzTmpPath)
		l.rotationErrors.Add(1)
		return err
	}

	renameFn := l.renameFn
	if renameFn == nil {
		renameFn = os.Rename
	}
	l.archiveMu.Lock()
	if err := renameFn(job.gzTmpPath, job.gzPath); err != nil {
		l.archiveMu.Unlock()
		_ = os.Remove(job.gzTmpPath)
		l.rotationErrors.Add(1)
		return fmt.Errorf("finalize archive segment %q: %w", job.gzPath, err)
	}
	if info, statErr := os.Stat(job.gzPath); statErr == nil && info.Size() > 0 {
		_ = os.Remove(job.stagingPath)
	}
	pruned, segCount, totalBytes := pruneArchiveDirLocked(l.archive.ArchiveDir, l.archive.MaxArchiveBytes)
	l.archiveMu.Unlock()
	if l.metricStream {
		return nil
	}

	l.enqueueRecord(LogRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		SessionID: l.sessionID,
		Event:     "LOG_ARCHIVE_ROTATED",
		Fields: map[string]any{
			"segment":     filepath.Base(job.gzPath),
			"raw_bytes":   job.rawBytes,
			"gz_bytes":    gzBytes,
			"segments":    segCount,
			"total_bytes": totalBytes,
		},
	})
	for _, p := range pruned {
		l.enqueueRecord(LogRecord{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			SessionID: l.sessionID,
			Event:     "LOG_ARCHIVE_PRUNED",
			Fields: map[string]any{
				"segment":           p.name,
				"pruned_bytes":      p.size,
				"segments":          segCount,
				"total_bytes":       totalBytes,
				"max_archive_bytes": l.archive.MaxArchiveBytes,
			},
		})
	}
	return nil
}

func compressStagingFile(stagingPath, gzTmpPath string) (int64, error) {
	src, err := os.Open(stagingPath)
	if err != nil {
		return 0, fmt.Errorf("open staging %q: %w", stagingPath, err)
	}
	defer src.Close()

	dst, err := os.OpenFile(gzTmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, fmt.Errorf("create temp archive %q: %w", gzTmpPath, err)
	}
	dstClosed := false
	defer func() {
		if !dstClosed {
			_ = dst.Close()
		}
	}()

	gzw := gzip.NewWriter(dst)
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64<<10), int(DefaultLogRotateBytes))
	for scanner.Scan() {
		line := sanitizeArchiveLine(scanner.Text())
		if _, err := io.WriteString(gzw, line+"\n"); err != nil {
			_ = gzw.Close()
			return 0, fmt.Errorf("gzip staging %q: %w", stagingPath, err)
		}
	}
	if err := scanner.Err(); err != nil {
		_ = gzw.Close()
		return 0, fmt.Errorf("read staging %q: %w", stagingPath, err)
	}
	if err := gzw.Close(); err != nil {
		return 0, fmt.Errorf("finalize gzip %q: %w", gzTmpPath, err)
	}
	if err := dst.Sync(); err != nil {
		return 0, fmt.Errorf("sync temp archive %q: %w", gzTmpPath, err)
	}
	info, statErr := dst.Stat()
	if err := dst.Close(); err != nil {
		dstClosed = true
		return 0, fmt.Errorf("close temp archive %q: %w", gzTmpPath, err)
	}
	dstClosed = true
	if statErr != nil {
		return 0, nil
	}
	return info.Size(), nil
}

func sanitizeArchiveLine(line string) string {
	var metric MetricRecord
	decoder := json.NewDecoder(strings.NewReader(line))
	decoder.UseNumber()
	if decoder.Decode(&metric) == nil && metricStreams[metric.Stream] {
		metric.Schema = metricsSchemaVersion
		metric.Timestamp = safeTelemetryTimestamp(metric.Timestamp)
		if !opaqueAlias.MatchString(metric.SessionID) {
			metric.SessionID = telemetryPrivacy.alias(metric.SessionID)
			metric.RedactedCount++
		}
		fields, changes := telemetryPrivacy.ScrubMap(metric.Data)
		metric.Data = fields
		metric.RedactedCount += changes
		metric.PrivacyVersion = privacyVersion
		metric.BuildVersion = BuildVersion
		if raw, err := json.Marshal(metric); err == nil {
			return string(raw)
		}
	}
	safe, _ := sanitizeExportLine(line)
	return safe
}

func safeTelemetryTimestamp(value string) string {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t.Format(time.RFC3339Nano)
	}
	return ""
}

var reArchiveSegName = regexp.MustCompile(`^netshaper_(\d{8}_\d{6})_(\d+)\.jsonl\.gz$`)

func listArchiveSegments(archiveDir string) ([]archiveSegment, int64, error) {
	if strings.TrimSpace(archiveDir) == "" {
		return nil, 0, nil
	}
	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, err
	}

	var segs []archiveSegment
	var total int64
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".stage") || !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		seg := archiveSegment{
			name:    name,
			path:    filepath.Join(archiveDir, name),
			size:    info.Size(),
			modTime: info.ModTime(),
		}
		if m := reArchiveSegName.FindStringSubmatch(name); len(m) == 3 {
			if seqNum, pErr := strconv.ParseUint(m[2], 10, 64); pErr == nil {
				seg.tsKey = m[1]
				seg.seq = seqNum
				seg.hasSeq = true
			}
		}
		segs = append(segs, seg)
		total += seg.size
	}

	sort.Slice(segs, func(i, j int) bool {
		a, b := segs[i], segs[j]
		if a.hasSeq && b.hasSeq {
			if a.tsKey != b.tsKey {
				return a.tsKey < b.tsKey
			}
			if a.seq != b.seq {
				return a.seq < b.seq
			}
		}
		if !a.modTime.Equal(b.modTime) {
			return a.modTime.Before(b.modTime)
		}
		return a.name < b.name
	})

	return segs, total, nil
}

func pruneArchiveDirLocked(archiveDir string, maxArchiveBytes int64) (pruned []archiveSegment, remainingCount int, totalBytes int64) {
	segs, total, err := listArchiveSegments(archiveDir)
	if err != nil {
		return nil, 0, 0
	}
	if maxArchiveBytes <= 0 {
		return nil, len(segs), total
	}
	idx := 0
	for idx < len(segs) && total > maxArchiveBytes {
		seg := segs[idx]
		if rmErr := os.Remove(seg.path); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
			total -= seg.size
			pruned = append(pruned, seg)
		}
		idx++
	}
	if total < 0 {
		total = 0
	}
	return pruned, len(segs) - idx, total
}

// FlushSync flushes buffered writer data, Sync()s the active log file to disk,
// and waits for any pending archive compression/pruning job to finalize.
func (l *EventLogger) FlushSync() error {
	return l.flushAndWaitArchive()
}

func (l *EventLogger) flushAndWaitArchive() error {
	if l == nil {
		return nil
	}
	resp := make(chan flushResp, 1)
	select {
	case l.flushCh <- flushReq{waitArchive: true, resp: resp}:
	case <-l.done:
		return nil
	}
	var fr flushResp
	select {
	case fr = <-resp:
	case <-l.done:
		return nil
	}
	if fr.archiveBarrier != nil {
		select {
		case <-fr.archiveBarrier:
		case <-l.done:
		}
	}
	return fr.err
}

// RotateNow forces immediate rotation of the active log file into ArchiveDir and waits for gzip/pruning completion.
func (l *EventLogger) RotateNow() error {
	if l == nil {
		return errors.New("logger is nil")
	}
	if l.archive.ArchiveDir == "" {
		return errors.New("log archive directory not configured")
	}
	resp := make(chan rotateResp, 1)
	select {
	case l.rotateCh <- rotateReq{resp: resp}:
	case <-l.done:
		return errors.New("logger closed")
	}
	var rr rotateResp
	select {
	case rr = <-resp:
	case <-l.done:
		return errors.New("logger closed")
	}
	if rr.err != nil {
		return rr.err
	}
	if rr.done != nil {
		select {
		case err := <-rr.done:
			return err
		case <-l.done:
		}
	}
	return nil
}

// ArchiveStats returns the current number of finalized .jsonl.gz archive segments and their total byte size.
func (l *EventLogger) ArchiveStats() (segments int, totalBytes int64) {
	if l == nil || l.archive.ArchiveDir == "" {
		return 0, 0
	}
	l.archiveMu.Lock()
	segs, total, err := listArchiveSegments(l.archive.ArchiveDir)
	l.archiveMu.Unlock()
	if err != nil {
		return 0, 0
	}
	return len(segs), total
}

// Close signals shutdown via quitCh, drains all queued events, completes pending archival, flushes + Sync()s to disk, and closes the file.
func (l *EventLogger) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.producerMu.Lock()
		l.closed.Store(true)
		close(l.quitCh)
		l.producerMu.Unlock()
		<-l.done
	})
	if err := l.firstWriteErr.Load(); err != nil {
		return *err
	}
	return nil
}

func (l *EventLogger) recordWriteError(err error, failed uint64) {
	if err == nil {
		return
	}
	l.firstWriteErr.CompareAndSwap(nil, &err)
	l.writeErrors.Add(1)
	l.failed.Add(failed)
}

type TelemetryStats struct {
	Accepted, Persisted, Failed, Dropped, WriteErrors uint64
}

func (l *EventLogger) WriteStats() TelemetryStats {
	if l == nil {
		return TelemetryStats{}
	}
	return TelemetryStats{
		Accepted: l.accepted.Load(), Persisted: l.persisted.Load(), Failed: l.failed.Load(),
		Dropped: l.dropped.Load(), WriteErrors: l.writeErrors.Load(),
	}
}

// -----------------------------------------------------------------------------
// Secret Redaction (GitHub tokens, Bearer headers, and KV secret fields)
// -----------------------------------------------------------------------------

var (
	reBearerSecret = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?bearer\s+)([^\s"',;}\]]+)`)
	reGitHubToken  = regexp.MustCompile(`\b(?:gh[opusr]_[A-Za-z0-9_]{4,}|github\x5fpat_[A-Za-z0-9_]{4,})\b`)
	reKVSecret     = regexp.MustCompile(`(?i)\b(access_token|auth_token|api_key|client_secret|secret)\b(["']?\s*[:=]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"',;}\]]+))`)
)

// SanitizeLogSecrets strips GitHub OAuth/PAT tokens, Authorization: Bearer values,
// and access_token/auth_token/api_key/secret KV values, returning the sanitized text and redaction count.
func SanitizeLogSecrets(s string) (string, int) {
	if s == "" {
		return "", 0
	}
	count := 0

	out := reBearerSecret.ReplaceAllStringFunc(s, func(m string) string {
		sub := reBearerSecret.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if sub[2] == "[REDACTED]" {
			return m
		}
		count++
		return sub[1] + "[REDACTED]"
	})

	out = reGitHubToken.ReplaceAllStringFunc(out, func(m string) string {
		count++
		return "[REDACTED]"
	})

	out = reKVSecret.ReplaceAllStringFunc(out, func(m string) string {
		sub := reKVSecret.FindStringSubmatch(m)
		if len(sub) != 6 {
			return m
		}
		key, sep := sub[1], sub[2]
		switch {
		case sub[3] != "" || (strings.Contains(m, `"`) && sub[4] == "" && sub[5] == ""):
			if sub[3] == "" || sub[3] == "[REDACTED]" {
				return m
			}
			count++
			return key + sep + `"[REDACTED]"`
		case sub[4] != "" || (strings.Contains(m, `'`) && sub[3] == "" && sub[5] == ""):
			if sub[4] == "" || sub[4] == "[REDACTED]" {
				return m
			}
			count++
			return key + sep + `'[REDACTED]'`
		default:
			if sub[5] == "" || sub[5] == "[REDACTED]" {
				return m
			}
			count++
			return key + sep + "[REDACTED]"
		}
	})

	return out, count
}

func isSensitiveFieldKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "access_token", "auth_token", "api_key", "secret", "client_secret", "authorization":
		return true
	default:
		return false
	}
}

func sanitizeFieldValue(v any) (any, int) {
	switch val := v.(type) {
	case string:
		return SanitizeLogSecrets(val)
	case []string:
		if val == nil {
			return nil, 0
		}
		out := make([]string, len(val))
		total := 0
		for i, item := range val {
			s, n := SanitizeLogSecrets(item)
			out[i] = s
			total += n
		}
		return out, total
	case []any:
		if val == nil {
			return nil, 0
		}
		out := make([]any, len(val))
		total := 0
		for i, item := range val {
			sv, n := sanitizeFieldValue(item)
			out[i] = sv
			total += n
		}
		return out, total
	case map[string]any:
		return SanitizeRecordFields(val)
	case map[string]string:
		if val == nil {
			return nil, 0
		}
		out := make(map[string]string, len(val))
		total := 0
		for k, s := range val {
			if isSensitiveFieldKey(k) {
				if s != "" && s != "[REDACTED]" {
					out[k] = "[REDACTED]"
					total++
				} else {
					out[k] = s
				}
				continue
			}
			san, n := SanitizeLogSecrets(s)
			out[k] = san
			total += n
		}
		return out, total
	default:
		return v, 0
	}
}

// SanitizeRecordFields returns a sanitized copy of fields with secrets stripped from values and sensitive keys.
func SanitizeRecordFields(fields map[string]any) (map[string]any, int) {
	if fields == nil {
		return nil, 0
	}
	out := make(map[string]any, len(fields))
	total := 0
	for k, v := range fields {
		if isSensitiveFieldKey(k) {
			if s, ok := v.(string); ok {
				if s != "" && s != "[REDACTED]" {
					out[k] = "[REDACTED]"
					total++
				} else {
					out[k] = s
				}
			} else if v != nil {
				out[k] = "[REDACTED]"
				total++
			} else {
				out[k] = nil
			}
			continue
		}
		sanVal, n := sanitizeFieldValue(v)
		out[k] = sanVal
		total += n
	}
	return out, total
}

func sanitizeExportLine(rawLine string) (string, int) {
	line := strings.TrimRight(rawLine, "\r\n")
	if strings.TrimSpace(line) == "" {
		return "", 0
	}
	var rec LogRecord
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&rec); err == nil && rec.Timestamp != "" && rec.Event != "" {
		var extra any
		if dec.Decode(&extra) == io.EOF {
			redactions := 0
			if rec.Fields != nil {
				sanFields, n := telemetryPrivacy.ScrubMap(rec.Fields)
				rec.Fields = sanFields
				redactions += n
			}
			sanEvent, nEv := telemetryPrivacy.ScrubString(rec.Event)
			if !safeEventName.MatchString(sanEvent) {
				sanEvent = "UNCLASSIFIED_EVENT"
				nEv++
			}
			rec.Event = sanEvent
			rec.Timestamp = safeTelemetryTimestamp(rec.Timestamp)
			redactions += nEv
			if rec.SessionID != "" && !opaqueAlias.MatchString(rec.SessionID) {
				rec.SessionID = telemetryPrivacy.alias(rec.SessionID)
				redactions++
			}
			rec.PrivacyVersion = privacyVersion
			rec.BuildVersion = BuildVersion
			rec.RedactedCount += redactions
			marshaled, mErr := json.Marshal(rec)
			if mErr == nil {
				return string(marshaled), redactions
			}
		}
	}
	return telemetryPrivacy.ScrubString(line)
}

// -----------------------------------------------------------------------------
// Bounded Recent Log Export & Full Archive ZIP Bundle Export
// -----------------------------------------------------------------------------

func readReaderLines(r io.Reader, fn func(line string) error) error {
	br := bufio.NewReaderSize(r, 32*1024)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			trimmed := strings.TrimRight(line, "\r\n")
			if strings.TrimSpace(trimmed) != "" {
				if cbErr := fn(trimmed); cbErr != nil {
					return cbErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func readGzipLines(path string, fn func(line string) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	return readReaderLines(gzr, fn)
}

func readPlainLines(path string, fn func(line string) error) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	return readReaderLines(f, fn)
}

type tailLineRing struct {
	buf   []string
	cap   int
	head  int
	count int
}

func newTailLineRing(capacity int) *tailLineRing {
	return &tailLineRing{
		buf: make([]string, capacity),
		cap: capacity,
	}
}

func (r *tailLineRing) push(line string) {
	if r.cap <= 0 {
		return
	}
	if r.count < r.cap {
		idx := (r.head + r.count) % r.cap
		r.buf[idx] = line
		r.count++
		return
	}
	r.buf[r.head] = line
	r.head = (r.head + 1) % r.cap
}

func (r *tailLineRing) lines() []string {
	out := make([]string, 0, r.count)
	for i := 0; i < r.count; i++ {
		out = append(out, r.buf[(r.head+i)%r.cap])
	}
	return out
}

func exportTimestampMeta() (nowUTC time.Time, nowLocal time.Time, tzOffset string) {
	nowLocal = time.Now()
	nowUTC = nowLocal.UTC()
	tzOffset = nowLocal.Format("-07:00")
	return nowUTC, nowLocal, tzOffset
}

func atomicRenameTempFile(tmpFile *os.File, tmpPath, dstPath string) (int64, error) {
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	info, statErr := tmpFile.Stat()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if statErr != nil {
		return 0, nil
	}
	return info.Size(), nil
}

// ExportRecentLogs flushes active telemetry, waits for pending rotations, and exports a stitched
// chronological tail of up to maxLines across rotated .jsonl.gz segments and the active log file.
func (l *EventLogger) ExportRecentLogs(dstPath string, maxLines int) (LogExportStats, error) {
	if l == nil {
		return LogExportStats{}, errors.New("logger is nil")
	}
	if err := l.flushAndWaitArchive(); err != nil {
		return LogExportStats{}, err
	}
	l.archiveMu.Lock()
	defer l.archiveMu.Unlock()
	return exportRecentLogsLocked(l.logPath, l.archive.ArchiveDir, dstPath, maxLines, l.sessionID)
}

// ExportRecentLogsFromDisk exports a stitched chronological tail from logPath and archiveDir without an active EventLogger.
func ExportRecentLogsFromDisk(logPath, archiveDir, dstPath string, maxLines int) (LogExportStats, error) {
	return exportRecentLogsLocked(logPath, archiveDir, dstPath, maxLines, "")
}

func exportRecentLogsLocked(logPath, archiveDir, dstPath string, maxLines int, sessionID string) (LogExportStats, error) {
	if strings.TrimSpace(dstPath) == "" {
		return LogExportStats{}, errors.New("destination export path must not be empty")
	}
	if maxLines <= 0 {
		maxLines = DefaultExportRecentMaxLines
	}

	segs, _, err := listArchiveSegments(archiveDir)
	if err != nil {
		return LogExportStats{}, fmt.Errorf("list archive segments: %w", err)
	}

	ring := newTailLineRing(maxLines)
	segmentsUsed := 0
	for _, seg := range segs {
		segHasLines := false
		if err := readGzipLines(seg.path, func(line string) error {
			segHasLines = true
			ring.push(line)
			return nil
		}); err != nil {
			return LogExportStats{}, fmt.Errorf("read archive segment %q: %w", seg.path, err)
		}
		if segHasLines {
			segmentsUsed++
		}
	}

	if strings.TrimSpace(logPath) != "" {
		if err := readPlainLines(logPath, func(line string) error {
			ring.push(line)
			return nil
		}); err != nil {
			return LogExportStats{}, fmt.Errorf("read active log %q: %w", logPath, err)
		}
	}

	rawLines := ring.lines()
	sanitizedLines := make([]string, 0, len(rawLines))
	totalRedacted := 0
	for _, raw := range rawLines {
		san, n := sanitizeExportLine(raw)
		if san == "" {
			continue
		}
		sanitizedLines = append(sanitizedLines, san)
		totalRedacted += n
	}

	nowUTC, nowLocal, tzOffset := exportTimestampMeta()
	header := LogRecord{
		Timestamp: nowUTC.Format(time.RFC3339Nano),
		SessionID: sessionID,
		Event:     "EXPORT_HEADER",
		Fields: map[string]any{
			"mode":           "recent",
			"utc":            nowUTC.Format(time.RFC3339),
			"local":          nowLocal.Format(time.RFC3339),
			"tz_offset":      tzOffset,
			"max_lines":      maxLines,
			"lines_exported": len(sanitizedLines),
			"segments_used":  segmentsUsed,
			"redacted_count": totalRedacted,
		},
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return LogExportStats{}, fmt.Errorf("marshal export header: %w", err)
	}

	dstDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return LogExportStats{}, fmt.Errorf("create export dir %q: %w", dstDir, err)
	}
	tmpFile, err := os.CreateTemp(dstDir, filepath.Base(dstPath)+".*.tmp")
	if err != nil {
		return LogExportStats{}, fmt.Errorf("create temp export %q: %w", dstPath, err)
	}
	tmpPath := tmpFile.Name()

	bw := bufio.NewWriterSize(tmpFile, 32*1024)
	if _, err := bw.Write(headerBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return LogExportStats{}, err
	}
	if err := bw.WriteByte('\n'); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return LogExportStats{}, err
	}
	for _, line := range sanitizedLines {
		if _, err := bw.WriteString(line); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return LogExportStats{}, err
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return LogExportStats{}, err
		}
	}
	if err := bw.Flush(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return LogExportStats{}, err
	}

	bytesWritten, err := atomicRenameTempFile(tmpFile, tmpPath, dstPath)
	if err != nil {
		return LogExportStats{}, fmt.Errorf("commit recent log export %q: %w", dstPath, err)
	}

	return LogExportStats{
		OutputPath:    dstPath,
		Mode:          "recent",
		SegmentsUsed:  segmentsUsed,
		LinesExported: len(sanitizedLines),
		RedactedCount: totalRedacted,
		BytesWritten:  bytesWritten,
		ExportedAtUTC: nowUTC.Format(time.RFC3339),
		ExportedLocal: nowLocal.Format(time.RFC3339),
		TZOffset:      tzOffset,
	}, nil
}

// ExportFullArchiveBundle flushes active telemetry, waits for pending rotations, and atomically writes
// a sanitized ZIP bundle containing manifest.json, active/netshaper_active.jsonl, and archive/*.jsonl.gz.
func (l *EventLogger) ExportFullArchiveBundle(dstZipPath string) (LogExportStats, error) {
	if l == nil {
		return LogExportStats{}, errors.New("logger is nil")
	}
	if err := l.flushAndWaitArchive(); err != nil {
		return LogExportStats{}, err
	}
	l.archiveMu.Lock()
	defer l.archiveMu.Unlock()
	return exportFullArchiveBundleLocked(l.logPath, l.archive.ArchiveDir, dstZipPath)
}

// ExportFullArchiveBundleFromDisk exports a sanitized full-archive ZIP bundle from disk without an active EventLogger.
func ExportFullArchiveBundleFromDisk(logPath, archiveDir, dstZipPath string) (LogExportStats, error) {
	return exportFullArchiveBundleLocked(logPath, archiveDir, dstZipPath)
}

type countingWriter struct {
	n int64
	w io.Writer
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

func exportFullArchiveBundleLocked(logPath, archiveDir, dstZipPath string) (LogExportStats, error) {
	if strings.TrimSpace(dstZipPath) == "" {
		return LogExportStats{}, errors.New("destination zip path must not be empty")
	}

	segs, _, err := listArchiveSegments(archiveDir)
	if err != nil {
		return LogExportStats{}, fmt.Errorf("list archive segments: %w", err)
	}

	dstDir := filepath.Dir(dstZipPath)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return LogExportStats{}, fmt.Errorf("create export dir %q: %w", dstDir, err)
	}
	tmpFile, err := os.CreateTemp(dstDir, filepath.Base(dstZipPath)+".*.tmp")
	if err != nil {
		return LogExportStats{}, fmt.Errorf("create temp zip %q: %w", dstZipPath, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	zw := zip.NewWriter(tmpFile)
	manifestFiles := make([]logBundleFileEntry, 0, 1+len(segs))
	totalLines := 0
	totalRedacted := 0

	// 1. Write sanitized active/netshaper_active.jsonl
	activeZipPath := "active/netshaper_active.jsonl"
	activeEntry, err := zw.Create(activeZipPath)
	if err != nil {
		_ = zw.Close()
		cleanupTmp()
		return LogExportStats{}, err
	}
	activeHash := sha256.New()
	activeCounter := &countingWriter{w: io.MultiWriter(activeEntry, activeHash)}
	activeBW := bufio.NewWriterSize(activeCounter, 32*1024)
	activeLines := 0
	activeRedacted := 0
	if strings.TrimSpace(logPath) != "" {
		if err := readPlainLines(logPath, func(line string) error {
			san, n := sanitizeExportLine(line)
			if san == "" {
				return nil
			}
			activeLines++
			activeRedacted += n
			if _, wErr := activeBW.WriteString(san); wErr != nil {
				return wErr
			}
			return activeBW.WriteByte('\n')
		}); err != nil {
			_ = zw.Close()
			cleanupTmp()
			return LogExportStats{}, fmt.Errorf("export active log %q: %w", logPath, err)
		}
	}
	if err := activeBW.Flush(); err != nil {
		_ = zw.Close()
		cleanupTmp()
		return LogExportStats{}, err
	}
	totalLines += activeLines
	totalRedacted += activeRedacted
	manifestFiles = append(manifestFiles, logBundleFileEntry{
		Path:          activeZipPath,
		SHA256:        hex.EncodeToString(activeHash.Sum(nil)),
		Bytes:         activeCounter.n,
		Lines:         activeLines,
		RedactedCount: activeRedacted,
	})

	// 2. Write sanitized archive/*.jsonl.gz
	for _, seg := range segs {
		arcZipPath := "archive/" + seg.name
		arcEntry, err := zw.Create(arcZipPath)
		if err != nil {
			_ = zw.Close()
			cleanupTmp()
			return LogExportStats{}, err
		}
		segHash := sha256.New()
		segCounter := &countingWriter{w: io.MultiWriter(arcEntry, segHash)}
		gzw := gzip.NewWriter(segCounter)
		segLines := 0
		segRedacted := 0
		if err := readGzipLines(seg.path, func(line string) error {
			san, n := sanitizeExportLine(line)
			if san == "" {
				return nil
			}
			segLines++
			segRedacted += n
			if _, wErr := gzw.Write([]byte(san)); wErr != nil {
				return wErr
			}
			_, wErr := gzw.Write([]byte{'\n'})
			return wErr
		}); err != nil {
			_ = gzw.Close()
			_ = zw.Close()
			cleanupTmp()
			return LogExportStats{}, fmt.Errorf("export archive segment %q: %w", seg.path, err)
		}
		if err := gzw.Close(); err != nil {
			_ = zw.Close()
			cleanupTmp()
			return LogExportStats{}, err
		}
		totalLines += segLines
		totalRedacted += segRedacted
		manifestFiles = append(manifestFiles, logBundleFileEntry{
			Path:          arcZipPath,
			SHA256:        hex.EncodeToString(segHash.Sum(nil)),
			Bytes:         segCounter.n,
			Lines:         segLines,
			RedactedCount: segRedacted,
		})
	}

	// 3. Write manifest.json
	nowUTC, nowLocal, tzOffset := exportTimestampMeta()
	manifest := logBundleManifest{
		FormatVersion: "1",
		Mode:          "full_archive",
		UTC:           nowUTC.Format(time.RFC3339),
		Local:         nowLocal.Format(time.RFC3339),
		TZOffset:      tzOffset,
		LinesExported: totalLines,
		RedactedCount: totalRedacted,
		SegmentsUsed:  len(segs),
		Files:         manifestFiles,
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zw.Close()
		cleanupTmp()
		return LogExportStats{}, err
	}
	manifestRaw = append(manifestRaw, '\n')
	manifestSan, _ := SanitizeLogSecrets(string(manifestRaw))
	manifestEntry, err := zw.Create("manifest.json")
	if err != nil {
		_ = zw.Close()
		cleanupTmp()
		return LogExportStats{}, err
	}
	if _, err := bytes.NewBufferString(manifestSan).WriteTo(manifestEntry); err != nil {
		_ = zw.Close()
		cleanupTmp()
		return LogExportStats{}, err
	}

	if err := zw.Close(); err != nil {
		cleanupTmp()
		return LogExportStats{}, fmt.Errorf("finalize zip %q: %w", tmpPath, err)
	}

	bytesWritten, err := atomicRenameTempFile(tmpFile, tmpPath, dstZipPath)
	if err != nil {
		return LogExportStats{}, fmt.Errorf("commit archive bundle %q: %w", dstZipPath, err)
	}

	return LogExportStats{
		OutputPath:    dstZipPath,
		Mode:          "full_archive",
		SegmentsUsed:  len(segs),
		LinesExported: totalLines,
		RedactedCount: totalRedacted,
		BytesWritten:  bytesWritten,
		ExportedAtUTC: nowUTC.Format(time.RFC3339),
		ExportedLocal: nowLocal.Format(time.RFC3339),
		TZOffset:      tzOffset,
	}, nil
}
