//go:build !windows

package main

import (
	"errors"
)

// RunPlatformUI falls back cleanly to headless CLI supervision on non-Windows hosts.
func RunPlatformUI(cfg Config) error {
	runHeadlessCLI(cfg)
	return nil
}

// copyTextToClipboard is a non-Windows stub matching ui_windows.go parity.
func copyTextToClipboard(_ uintptr, _ string) error {
	return errors.New("clipboard not supported on non-windows build")
}

// verifyExitReLaunchAndClipboardInvariants is a non-Windows stub matching ui_windows.go parity.
func verifyExitReLaunchAndClipboardInvariants() error {
	return nil
}
