package main

import (
	"errors"
	"fmt"
	"strings"
)

// DefaultCleanupAllowedImages remains available to callers of the old cleanup signature.
// Listener inspection does not derive ownership from image names.
var DefaultCleanupAllowedImages = []string{
	"NetShaper.exe",
	"gh.exe",
	"ssh.exe",
}

// TCPListenerEntry describes a single OS TCP listening socket.
type TCPListenerEntry struct {
	Port   uint16
	PID    uint32
	Family string // "tcp4" or "tcp6"
}

// PortInspector abstracts Win32 IP Helper + process inspection for production & unit tests.
type PortInspector interface {
	ListListeners() ([]TCPListenerEntry, error)
	ProcessImageName(pid uint32) (string, error)
}

// CleanupAuditRecord records every port-cleanup decision for forensic logging and testing.
type CleanupAuditRecord struct {
	Port      uint16
	PID       uint32
	Family    string
	ImageName string
	Action    string // FOREIGN_OWNER or SKIPPED_SELF
	Err       string
}

func baseImageName(imagePath string) string {
	s := strings.TrimSpace(imagePath)
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	return s
}

var ErrPortConflictForeignOwner = errors.New("PORT_CONFLICT_FOREIGN_OWNER")

type PortConflictError struct {
	Port       int
	ForeignPID uint32
	ImageName  string
}

func (e *PortConflictError) Error() string {
	return fmt.Sprintf("%s: port=%d", ErrPortConflictForeignOwner, e.Port)
}

func (e *PortConflictError) Unwrap() error { return ErrPortConflictForeignOwner }

// CleanTargetPorts inventories exactly the requested listening ports.
func CleanTargetPorts(
	inspector PortInspector,
	targetPorts []uint16,
	selfPID uint32,
	_ []string,
	logger *EventLogger,
) ([]CleanupAuditRecord, error) {
	if inspector == nil || len(targetPorts) == 0 {
		return nil, nil
	}

	targetSet := make(map[uint16]struct{}, len(targetPorts))
	for _, p := range targetPorts {
		if p == 0 {
			continue
		}
		targetSet[p] = struct{}{}
	}
	if len(targetSet) == 0 {
		return nil, nil
	}

	entries, err := inspector.ListListeners()
	if err != nil {
		if logger != nil {
			logger.Log("PORT_CLEANUP_AUDIT", map[string]any{
				"action": "ENUM_FAILED",
				"error":  err.Error(),
			})
		}
		return nil, err
	}

	seenPIDPort := make(map[uint64]struct{})
	var firstConflict *PortConflictError
	var records []CleanupAuditRecord

	for _, entry := range entries {
		if _, match := targetSet[entry.Port]; !match {
			continue
		}
		if entry.PID == 0 {
			continue
		}
		key := (uint64(entry.PID) << 16) | uint64(entry.Port)
		if _, dup := seenPIDPort[key]; dup {
			continue
		}
		seenPIDPort[key] = struct{}{}

		rec := CleanupAuditRecord{
			Port:   entry.Port,
			PID:    entry.PID,
			Family: entry.Family,
		}

		if entry.PID == selfPID {
			rec.Action = "SKIPPED_SELF"
			records = append(records, rec)
			logCleanupRecord(logger, rec)
			continue
		}

		rec.Action = "FOREIGN_OWNER"
		if image, err := inspector.ProcessImageName(entry.PID); err == nil {
			switch strings.ToLower(baseImageName(image)) {
			case "ssh.exe":
				rec.ImageName = "ssh.exe"
			case "gh.exe":
				rec.ImageName = "gh.exe"
			case "netshaper.exe":
				rec.ImageName = "NetShaper.exe"
			}
		}
		if firstConflict == nil {
			firstConflict = &PortConflictError{Port: int(entry.Port), ForeignPID: entry.PID, ImageName: rec.ImageName}
		}
		records = append(records, rec)
		logCleanupRecord(logger, rec)
	}

	if firstConflict != nil {
		return records, firstConflict
	}
	return records, nil
}

func logCleanupRecord(logger *EventLogger, rec CleanupAuditRecord) {
	if logger == nil {
		return
	}
	fields := map[string]any{
		"port":   rec.Port,
		"pid":    rec.PID,
		"family": rec.Family,
		"image":  rec.ImageName,
		"action": rec.Action,
	}
	if rec.Err != "" {
		fields["error"] = rec.Err
	}
	logger.Log("PORT_CLEANUP_AUDIT", fields)
}
