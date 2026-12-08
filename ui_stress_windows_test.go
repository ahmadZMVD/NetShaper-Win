//go:build windows

package main

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// UT-40 (v7.0 Stage 1): Real Windows 11 Frameless Win32 Host handle-leak, DPI, tray,
// Dark/Light DWM theme toggle, TaskbarCreated, SC_MINIMIZE, and dual-cycle [X] full-exit soak test.
func TestUT40_Win32WebViewHostHandleLeakAndThemeSoak(t *testing.T) {
	if err := verifyWin32ABISizes(); err != nil {
		t.Fatalf("UT-40 verifyWin32ABISizes failed: %v", err)
	}

	// Pin goroutine strictly to one OS thread for Win32 HWND + COM STA thread affinity.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hrCo, _, _ := procCoInitializeEx.Call(0, 2) // COINIT_APARTMENTTHREADED
	if hrCo == 0 || hrCo == 1 {
		defer func() {
			_, _, _ = procCoUninitialize.Call()
		}()
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	drainThreadMsgs := func() {
		var msg winMsg
		for i := 0; i < 2048; i++ {
			r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, pmRemove)
			if r == 0 {
				break
			}
		}
	}

	createTestWindow := func(className string, dir string) (*winUI, uintptr, *uint16) {
		cfg := DefaultConfig()
		cfg.LocalPort = 0
		cfg.StopTimeout = 1 * time.Second

		ctrl := NewSessionController(cfg, ControllerDeps{
			UIConfigPath:     filepath.Join(dir, "netshaper_ui.json"),
			CachePath:        filepath.Join(dir, "codespace_state_cache.json"),
			SnapshotInterval: 250 * time.Millisecond,
			ReadLocalHostsFn: func() string { return "" },
		})
		ctrl.Start()

		ui := &winUI{
			cfg:              cfg,
			ctrl:             ctrl,
			hInstance:        hInst,
			headlessTestMode: true,
			visible:          true,
			currentTheme:     ThemeDark,
			logScratch:       make([]TerminalLine, 0, TerminalSmartCapacity),
			wmTaskbarCreated: registerWindowMessageW("TaskbarCreated"),
		}
		activeWinUI = ui

		clsPtr, err := windows.UTF16PtrFromString(className)
		if err != nil {
			ctrl.ShutdownAndWait(2 * time.Second)
			t.Fatalf("UT-40 UTF16PtrFromString(%q): %v", className, err)
		}
		titlePtr, err := windows.UTF16PtrFromString("NetShaper v7.0 Stage 1 Stress Test")
		if err != nil {
			ctrl.ShutdownAndWait(2 * time.Second)
			t.Fatalf("UT-40 UTF16PtrFromString(title): %v", err)
		}

		wc := wndClassExW{
			CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			Style:         csHRedraw | csVRedraw,
			LpfnWndProc:   globalWndProcCB,
			HInstance:     hInst,
			HCursor:       cursor,
			LpszClassName: clsPtr,
		}
		atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		runtime.KeepAlive(&wc)
		if atom == 0 {
			ctrl.ShutdownAndWait(2 * time.Second)
			t.Fatalf("UT-40 RegisterClassExW(%q) failed: %v", className, regErr)
		}

		style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren)
		// Position far off-screen so tray/DPI cycles never flash on the interactive desktop.
		hwnd, _, createErr := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(clsPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			uintptr(style),
			20000,
			20000,
			uiBaseWidth,
			uiBaseHeight,
			0,
			0,
			hInst,
			0,
		)
		runtime.KeepAlive(titlePtr)
		if hwnd == 0 {
			_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(clsPtr)), hInst)
			runtime.KeepAlive(clsPtr)
			ctrl.ShutdownAndWait(2 * time.Second)
			t.Fatalf("UT-40 CreateWindowExW failed: %v", createErr)
		}
		return ui, hwnd, clsPtr
	}

	prevUI := activeWinUI
	defer func() {
		activeWinUI = prevUI
	}()

	// 1. Complete warm-up cycle covering all test DPIs (96/120/144/192), Dark/Light DWM toggles,
	//    tray hide/restore, and TaskbarCreated so one-time process-wide Win32 handles stabilize.
	dpis := []uint32{144, 192, 120, 96}
	warmDir := t.TempDir()
	warmUI, warmHwnd, warmCls := createTestWindow("NetShaperV7UT40WarmWnd", warmDir)
	for _, dpi := range dpis {
		wParam := uintptr(dpi) | (uintptr(dpi) << 16)
		warmUI.handleMessage(warmHwnd, wmDpiChanged, wParam, 0)
	}
	warmUI.setThemeForHost(ThemeLight)
	warmUI.setThemeForHost(ThemeDark)
	warmUI.hideToTray()
	warmUI.restoreFromTray()
	if warmUI.wmTaskbarCreated != 0 {
		warmUI.handleMessage(warmHwnd, warmUI.wmTaskbarCreated, 0, 0)
	}
	warmUI.handleMessage(warmHwnd, wmClose, 0, 0)
	drainThreadMsgs()
	_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(warmCls)), hInst)
	runtime.KeepAlive(warmCls)

	// Record exact kernel GDI & USER object counts before the full soak.
	gdiBefore, userBefore := queryProcessGuiResources()

	// 2. Main soak window (Cycle 1).
	soakDir := t.TempDir()
	ui, hwnd, soakCls := createTestWindow("NetShaperV7UT40SoakWnd", soakDir)
	defer func() {
		if ui.hwnd != 0 {
			ui.handleMessage(ui.hwnd, wmClose, 0, 0)
			drainThreadMsgs()
		}
		if soakCls != nil {
			_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(soakCls)), hInst)
			runtime.KeepAlive(soakCls)
		}
	}()

	// 3. Execute 200 WM_DPICHANGED cycles (96 -> 144 -> 192 -> 120 -> 96) with tray icon cache rebuilds.
	for i := 0; i < 200; i++ {
		dpi := dpis[i%len(dpis)]
		wParam := uintptr(dpi) | (uintptr(dpi) << 16)
		ui.handleMessage(hwnd, wmDpiChanged, wParam, 0)
		if ui.dpi != dpi {
			t.Fatalf("UT-40 WM_DPICHANGED #%d did not update ui.dpi: got %d want %d", i, ui.dpi, dpi)
		}
	}

	// 4. Execute 40 hideToTray / restoreFromTray cycles verifying timer disarm/re-arm & visibility.
	for i := 0; i < 40; i++ {
		ui.hideToTray()
		if ui.timerArmed || ui.visible {
			t.Fatalf("UT-40 hideToTray #%d did not disarm timer/hide (timer=%v vis=%v)", i, ui.timerArmed, ui.visible)
		}
		ui.restoreFromTray()
		if !ui.timerArmed || !ui.visible {
			t.Fatalf("UT-40 restoreFromTray #%d did not re-arm timer/visibility (timer=%v vis=%v)", i, ui.timerArmed, ui.visible)
		}
	}

	// 5. Execute 20 Dark / Light DWM theme toggles verifying DWM attribute updates without handle leaks.
	for i := 0; i < 20; i++ {
		nextTheme := ThemeLight
		if i%2 == 1 {
			nextTheme = ThemeDark
		}
		ui.setThemeForHost(nextTheme)
		if ui.currentTheme != nextTheme {
			t.Fatalf("UT-40 setThemeForHost #%d got %q want %q", i, ui.currentTheme, nextTheme)
		}
	}

	// 6. Verify native [_] minimize (WM_SYSCOMMAND -> SC_MINIMIZE) hides cleanly to tray without exiting.
	ui.handleMessage(hwnd, wmSysCommand, scMinimize, 0)
	if ui.exiting || ui.visible || ui.timerArmed {
		t.Fatalf("UT-40 wmSysCommand(scMinimize) did not hide cleanly to tray: exiting=%v vis=%v timer=%v",
			ui.exiting, ui.visible, ui.timerArmed)
	}
	ui.restoreFromTray()

	// 7. Execute 10 Explorer TaskbarCreated broadcasts verifying tray icon recovery without handle leaks.
	if ui.wmTaskbarCreated != 0 {
		for i := 0; i < 10; i++ {
			ui.handleMessage(hwnd, ui.wmTaskbarCreated, 0, 0)
			if !ui.trayAdded {
				t.Fatalf("UT-40 TaskbarCreated #%d failed to re-add tray icon", i)
			}
		}
	}

	// 8. Verify clicking [X] (wmClose) executes full exit + DestroyWindow + 100% resource cleanup.
	ui.handleMessage(hwnd, wmClose, 0, 0)
	drainThreadMsgs()
	if !ui.exiting || ui.hwnd != 0 || ui.trayAdded || ui.hIconBig != 0 || ui.hIconSmall != 0 {
		t.Fatalf("UT-40 wmClose did not perform complete teardown: exiting=%v hwnd=%d tray=%v iconBig=%d iconSmall=%d",
			ui.exiting, ui.hwnd, ui.trayAdded, ui.hIconBig, ui.hIconSmall)
	}
	_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(soakCls)), hInst)
	runtime.KeepAlive(soakCls)
	soakCls = nil // avoid duplicate unregister in defer

	gdiAfterCycle1, userAfterCycle1 := queryProcessGuiResources()
	if gdiAfterCycle1 != gdiBefore {
		t.Fatalf("UT-40 Cycle 1 GDI handle leak after 200 DPI / 40 tray / 20 DWM theme / 10 TaskbarCreated cycles: before=%d after=%d (delta=%+d)",
			gdiBefore, gdiAfterCycle1, int64(gdiAfterCycle1)-int64(gdiBefore))
	}
	if userAfterCycle1 != userBefore {
		t.Fatalf("UT-40 Cycle 1 USER handle leak after 200 DPI / 40 tray / 20 DWM theme / 10 TaskbarCreated cycles: before=%d after=%d (delta=%+d)",
			userBefore, userAfterCycle1, int64(userAfterCycle1)-int64(userBefore))
	}

	// 9. Second full create/DPI/tray/theme/TaskbarCreated/close soak cycle proving exact zero drift.
	cycle2Dir := t.TempDir()
	ui2, hwnd2, cls2 := createTestWindow("NetShaperV7UT40Cycle2Wnd", cycle2Dir)
	for i := 0; i < 40; i++ {
		dpi := dpis[i%len(dpis)]
		ui2.handleMessage(hwnd2, wmDpiChanged, uintptr(dpi)|(uintptr(dpi)<<16), 0)
	}
	for i := 0; i < 10; i++ {
		ui2.hideToTray()
		ui2.restoreFromTray()
	}
	for i := 0; i < 6; i++ {
		if i%2 == 0 {
			ui2.setThemeForHost(ThemeLight)
		} else {
			ui2.setThemeForHost(ThemeDark)
		}
	}
	if ui2.wmTaskbarCreated != 0 {
		for i := 0; i < 5; i++ {
			ui2.handleMessage(hwnd2, ui2.wmTaskbarCreated, 0, 0)
		}
	}
	ui2.handleMessage(hwnd2, wmClose, 0, 0)
	drainThreadMsgs()
	_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(cls2)), hInst)
	runtime.KeepAlive(cls2)

	// 10. Exact kernel handle count audit: 0 GDI handle leaks and 0 USER handle leaks across both cycles.
	gdiAfterCycle2, userAfterCycle2 := queryProcessGuiResources()
	if gdiAfterCycle2 != gdiAfterCycle1 || gdiAfterCycle2 != gdiBefore {
		t.Fatalf("UT-40 Cycle 2 GDI handle drift detected: before=%d afterCycle1=%d afterCycle2=%d (delta=%+d)",
			gdiBefore, gdiAfterCycle1, gdiAfterCycle2, int64(gdiAfterCycle2)-int64(gdiBefore))
	}
	if userAfterCycle2 != userAfterCycle1 || userAfterCycle2 != userBefore {
		t.Fatalf("UT-40 Cycle 2 USER handle drift detected: before=%d afterCycle1=%d afterCycle2=%d (delta=%+d)",
			userBefore, userAfterCycle1, userAfterCycle2, int64(userAfterCycle2)-int64(userBefore))
	}

	t.Logf("UT-40 PASS: 240 DPI + 50 tray + 26 DWM Dark/Light + 15 TaskbarCreated + scMinimize + 2x [X] exit -> GDI delta=0 (%d), USER delta=0 (%d)",
		gdiAfterCycle2, userAfterCycle2)
}
