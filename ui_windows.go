//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"runtime"
	"strings"
	"sync/atomic"

	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	uiBaseWidth  = 416
	uiBaseHeight = 616

	uiWindowClassName = "NetShaperV7MainWnd"
	uiWindowTitle     = "NetShaper"
	uiAppUserModelID  = "NetShaper.Desktop.v7"
	uiMutexName       = "Local\\NetShaperV7_SingleInstance"

	timerIDUI            = 1
	timerIDShowFallback  = 2
	timerIDTrimSuspend   = 3
	timerIDRecoverWV     = 4
	timerIDDeferredSheet = 5

	uiTimerCadence         = 250  // ms coalesced IPC tick (<= 4 Hz, never PostMessage per log line)
	uiShowFallbackMS       = 400  // ms safety reveal if ui_ready does not arrive first
	uiTraySuspendDelayMS   = 2000 // ms grace period before calling WebView2 TrySuspend while hidden in tray
	uiRecoverWVDelayMS     = 500  // ms backoff before recreating WebView2 after renderer crash
	uiDeferredSheetDelayMS = 40   // ms one-shot settle delay after Resume() before posting deferred sheet IPC
	uiMaxWVRecoveries      = 3

	wmNull             = 0x0000
	wmCreate           = 0x0001
	wmDestroy          = 0x0002
	wmMove             = 0x0003
	wmSize             = 0x0005
	wmActivate         = 0x0006
	wmPaint            = 0x000F
	wmClose            = 0x0010
	wmQueryEndSession  = 0x0011
	wmEraseBkgnd       = 0x0014
	wmEndSession       = 0x0016
	wmSetIcon          = 0x0080
	wmNCCalcSize       = 0x0083
	wmNCLButtonDown    = 0x00A1
	wmNCLButtonDblClk  = 0x00A3
	wmCommand          = 0x0111
	wmSysCommand       = 0x0112
	wmTimer            = 0x0113
	wmLButtonUp        = 0x0202
	wmLButtonDblClk    = 0x0203
	wmRButtonUp        = 0x0205
	wmPowerBroadcast   = 0x0218
	wmWTSSessionChange = 0x02B1
	wmDpiChanged       = 0x02E0
	wmAppTrayCallback  = 0x8001
	wmAppShowExisting  = 0x8002
	wmAppTraySyncState = 0x8003
	wmAppTimerAsk      = 0x8004

	htCaption = 2

	pbtApmSuspend         = 0x0004
	pbtApmResumeSuspend   = 0x0007
	pbtApmResumeAutomatic = 0x0012

	wtsSessionLock       = 0x7
	wtsSessionUnlock     = 0x8
	notifyForThisSession = 0

	sizeMinimized = 1
	scMinimize    = 0xF020
	scMaximize    = 0xF030

	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsClipChildren = 0x02000000
	wsVisible      = 0x10000000

	csHRedraw = 0x0002
	csVRedraw = 0x0001

	swHide    = 0
	swShow    = 5
	swRestore = 9

	pmRemove      = 0x0001
	gwlStyle      = ^uintptr(15) // GWL_STYLE (-16)
	grGdiObjects  = 0
	grUserObjects = 1

	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	swpNoMove     = 0x0002

	smCxScreen = 0
	smCyScreen = 1
	smCxIcon   = 11
	smCxSmIcon = 49

	imageIcon      = 1
	lrDefaultColor = 0x00000000

	idcArrow = 32512

	dpiAwarenessPerMonitorV2 = ^uintptr(3) // (DPI_AWARENESS_CONTEXT)-4

	dwmwaUseImmersiveDarkMode   = 20
	dwmwaWindowCornerPreference = 33
	dwmwaBorderColor            = 34
	dwmwaSystemBackdropType     = 38
	dwmWindowCornerRound        = 2
	dwmsbtMainWindow            = 2 // Mica
	dwmsbtTransientWindow       = 3 // Acrylic frosted glass

	// Win32 COLORREF (0x00BBGGRR) for DWMWA_BORDER_COLOR
	dwmBorderColorDark  = 0x0040332E // #2E3340
	dwmBorderColorLight = 0x00DED3CD // #CDD3DE

	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nimSetVersion = 0x00000004

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	notifyIconVersion4 = 4
	ninSelect          = 0x0400
	ninKeySelect       = 0x0401
	wmContextMenu      = 0x007B

	miimState  = 0x00000001
	miimID     = 0x00000002
	miimFType  = 0x00000100
	miimString = 0x00000040
	mftString  = 0x00000000
	mftSep     = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmBottomAlign = 0x0020
	tpmRightButton = 0x0002

	biRGB        = 0
	dibRGBColors = 0

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	ofnOverwritePrompt = 0x00000002
	ofnNoChangeDir     = 0x00000008
	ofnPathMustExist   = 0x00000800
	ofnExplorer        = 0x00080000

	idTrayShow        = 201
	idTrayToggle      = 202
	idTrayCopy        = 203
	idTrayExit        = 204
	idTraySystemProxy = 205
	idTrayRepairProxy = 206

	mbOK            = 0x00000000
	mbIconError     = 0x00000010
	mbSetForeground = 0x00010000

	trayStateConnected    = 0
	trayStateTransition   = 1
	trayStateDisconnected = 2
)

// Exact 64-bit Windows AMD64 Win32 & DWM ABI structures (verified in verifyWin32ABISizes).
type winPoint struct {
	X int32
	Y int32
}

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type paintStruct struct {
	Hdc         uintptr
	FErase      int32
	RcPaint     winRect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type createStructW struct {
	LpCreateParams uintptr
	HInstance      uintptr
	HMenu          uintptr
	HwndParent     uintptr
	Cy             int32
	Cx             int32
	Y              int32
	X              int32
	Style          int32
	LpszName       *uint16
	LpszClass      *uint16
	DwExStyle      uint32
}

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	CbSize           uint32
	Hwnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         winGUID
	HBalloonIcon     uintptr
}

type menuItemInfoW struct {
	CbSize        uint32
	FMask         uint32
	FType         uint32
	FState        uint32
	WID           uint32
	HSubMenu      uintptr
	HbmpChecked   uintptr
	HbmpUnchecked uintptr
	DwItemData    uintptr
	DwTypeData    *uint16
	Cch           uint32
	HbmpItem      uintptr
}

type tpmParams struct {
	CbSize    uint32
	RcExclude winRect
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type dwmMargins struct {
	CxLeftWidth    int32
	CxRightWidth   int32
	CyTopHeight    int32
	CyBottomHeight int32
}

type winOpenFileNameW struct {
	LStructSize       uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modDwmAPI   = windows.NewLazySystemDLL("dwmapi.dll")
	modComdlg32 = windows.NewLazySystemDLL("comdlg32.dll")
	modWtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	modKernelUI = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW              = modUser32.NewProc("RegisterClassExW")
	procUnregisterClassW              = modUser32.NewProc("UnregisterClassW")
	procCreateWindowExW               = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow                 = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW                = modUser32.NewProc("DefWindowProcW")
	procGetMessageW                   = modUser32.NewProc("GetMessageW")
	procPeekMessageW                  = modUser32.NewProc("PeekMessageW")
	procTranslateMessage              = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW              = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage               = modUser32.NewProc("PostQuitMessage")
	procPostMessageW                  = modUser32.NewProc("PostMessageW")
	procSendMessageW                  = modUser32.NewProc("SendMessageW")
	procShowWindow                    = modUser32.NewProc("ShowWindow")
	procUpdateWindow                  = modUser32.NewProc("UpdateWindow")
	procSetForegroundWindow           = modUser32.NewProc("SetForegroundWindow")
	procReleaseCapture                = modUser32.NewProc("ReleaseCapture")
	procFindWindowW                   = modUser32.NewProc("FindWindowW")
	procSetTimer                      = modUser32.NewProc("SetTimer")
	procKillTimer                     = modUser32.NewProc("KillTimer")
	procInvalidateRect                = modUser32.NewProc("InvalidateRect")
	procBeginPaint                    = modUser32.NewProc("BeginPaint")
	procEndPaint                      = modUser32.NewProc("EndPaint")
	procGetDC                         = modUser32.NewProc("GetDC")
	procReleaseDC                     = modUser32.NewProc("ReleaseDC")
	procGetClientRect                 = modUser32.NewProc("GetClientRect")
	procSetWindowPos                  = modUser32.NewProc("SetWindowPos")
	procGetCursorPos                  = modUser32.NewProc("GetCursorPos")
	procTrackPopupMenuEx              = modUser32.NewProc("TrackPopupMenuEx")
	procCreatePopupMenu               = modUser32.NewProc("CreatePopupMenu")
	procInsertMenuItemW               = modUser32.NewProc("InsertMenuItemW")
	procDestroyMenu                   = modUser32.NewProc("DestroyMenu")
	procLoadCursorW                   = modUser32.NewProc("LoadCursorW")
	procLoadImageW                    = modUser32.NewProc("LoadImageW")
	procDestroyIcon                   = modUser32.NewProc("DestroyIcon")
	procCreateIconIndirect            = modUser32.NewProc("CreateIconIndirect")
	procRegisterWindowMessageW        = modUser32.NewProc("RegisterWindowMessageW")
	procSetProcessDpiAwarenessContext = modUser32.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForWindow               = modUser32.NewProc("GetDpiForWindow")
	procGetSystemMetrics              = modUser32.NewProc("GetSystemMetrics")
	procGetSystemMetricsForDpi        = modUser32.NewProc("GetSystemMetricsForDpi")
	procOpenClipboard                 = modUser32.NewProc("OpenClipboard")
	procEmptyClipboard                = modUser32.NewProc("EmptyClipboard")
	procSetClipboardData              = modUser32.NewProc("SetClipboardData")
	procCloseClipboard                = modUser32.NewProc("CloseClipboard")
	procGetGuiResources               = modUser32.NewProc("GetGuiResources")
	procGetWindowLongPtrW             = modUser32.NewProc("GetWindowLongPtrW")
	procMessageBoxW                   = modUser32.NewProc("MessageBoxW")

	procCreateDIBSection = modGdi32.NewProc("CreateDIBSection")
	procCreateBitmap     = modGdi32.NewProc("CreateBitmap")
	procDeleteObject     = modGdi32.NewProc("DeleteObject")

	procShellNotifyIconW                        = modShell32.NewProc("Shell_NotifyIconW")
	procSetCurrentProcessExplicitAppUserModelID = modShell32.NewProc("SetCurrentProcessExplicitAppUserModelID")
	procDwmSetWindowAttribute                   = modDwmAPI.NewProc("DwmSetWindowAttribute")
	procDwmExtendFrameIntoClientArea            = modDwmAPI.NewProc("DwmExtendFrameIntoClientArea")
	procGetSaveFileNameW                        = modComdlg32.NewProc("GetSaveFileNameW")
	procWTSRegisterSessionNotification          = modWtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotification        = modWtsapi32.NewProc("WTSUnRegisterSessionNotification")

	procGetModuleHandleW = modKernelUI.NewProc("GetModuleHandleW")
	procMulDiv           = modKernelUI.NewProc("MulDiv")
	procGlobalAlloc      = modKernelUI.NewProc("GlobalAlloc")
	procGlobalLock       = modKernelUI.NewProc("GlobalLock")
	procGlobalUnlock     = modKernelUI.NewProc("GlobalUnlock")
	procGlobalFree       = modKernelUI.NewProc("GlobalFree")
	procRtlMoveMemory    = modKernelUI.NewProc("RtlMoveMemory")

	// Single package-level WndProc callback allocated once per process (never leaked inside loops).
	globalWndProcCB = windows.NewCallback(winMainWndProc)

	// Owned strictly by the pinned Win32 UI thread T0 (avoids unsafe.Pointer <-> GWLP_USERDATA casts).
	activeWinUI *winUI
)

// verifyWin32ABISizes validates exact 64-bit Windows ABI struct sizes before any Win32/DWM call.
func verifyWin32ABISizes() error {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return nil
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"POINT", unsafe.Sizeof(winPoint{}), 8},
		{"RECT", unsafe.Sizeof(winRect{}), 16},
		{"MSG", unsafe.Sizeof(winMsg{}), 48},
		{"WNDCLASSEXW", unsafe.Sizeof(wndClassExW{}), 80},
		{"PAINTSTRUCT", unsafe.Sizeof(paintStruct{}), 72},
		{"CREATESTRUCTW", unsafe.Sizeof(createStructW{}), 80},
		{"NOTIFYICONDATAW", unsafe.Sizeof(notifyIconDataW{}), 976},
		{"MENUITEMINFOW", unsafe.Sizeof(menuItemInfoW{}), 80},
		{"TPMPARAMS", unsafe.Sizeof(tpmParams{}), 20},
		{"BITMAPINFO", unsafe.Sizeof(bitmapInfo{}), 44},
		{"ICONINFO", unsafe.Sizeof(iconInfo{}), 32},
		{"MARGINS", unsafe.Sizeof(dwmMargins{}), 16},
		{"OPENFILENAMEW", unsafe.Sizeof(winOpenFileNameW{}), 152},
	}
	for _, c := range checks {
		if c.got != c.want {
			return fmt.Errorf("win32 ABI mismatch for %s: got %d bytes, want %d", c.name, c.got, c.want)
		}
	}
	return nil
}

type clipboardOps struct {
	open   func(hwnd uintptr) (uintptr, error)
	empty  func() (uintptr, error)
	alloc  func(flags, bytes uintptr) (uintptr, error)
	lock   func(hMem uintptr) (uintptr, error)
	copy   func(dst uintptr, src *uint16, bytes uintptr)
	unlock func(hMem uintptr)
	set    func(format, hMem uintptr) (uintptr, error)
	free   func(hMem uintptr)
	close  func()
}

func win32ClipboardOps() clipboardOps {
	return clipboardOps{
		open:  func(hwnd uintptr) (uintptr, error) { r, _, e := procOpenClipboard.Call(hwnd); return r, e },
		empty: func() (uintptr, error) { r, _, e := procEmptyClipboard.Call(); return r, e },
		alloc: func(flags, bytes uintptr) (uintptr, error) {
			r, _, e := procGlobalAlloc.Call(flags, bytes)
			return r, e
		},
		lock: func(hMem uintptr) (uintptr, error) { r, _, e := procGlobalLock.Call(hMem); return r, e },
		copy: func(dst uintptr, src *uint16, bytes uintptr) {
			_, _, _ = procRtlMoveMemory.Call(dst, uintptr(unsafe.Pointer(src)), bytes)
		},
		unlock: func(hMem uintptr) { _, _, _ = procGlobalUnlock.Call(hMem) },
		set: func(format, hMem uintptr) (uintptr, error) {
			r, _, e := procSetClipboardData.Call(format, hMem)
			return r, e
		},
		free:  func(hMem uintptr) { _, _, _ = procGlobalFree.Call(hMem) },
		close: func() { _, _, _ = procCloseClipboard.Call() },
	}
}

// copyTextToClipboard copies UTF-16 text to the Windows clipboard using an owned HWND
// (falling back to 0 only when called without a window) with 0 unsafe.Pointer(uintptr) casts.
func copyTextToClipboard(hwnd uintptr, text string) error {
	return copyTextToClipboardWithOps(hwnd, text, win32ClipboardOps())
}

func copyTextToClipboardWithOps(hwnd uintptr, text string, ops clipboardOps) error {
	u16, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(u16) * 2)

	var opened bool
	var openErr error
	for attempt := 0; attempt < 3; attempt++ {
		var rOpen uintptr
		rOpen, openErr = ops.open(hwnd)
		if rOpen != 0 {
			opened = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !opened {
		return fmt.Errorf("OpenClipboard: %w", openErr)
	}
	defer ops.close()

	if rEmpty, emptyErr := ops.empty(); rEmpty == 0 {
		return fmt.Errorf("EmptyClipboard: %w", emptyErr)
	}
	hMem, allocErr := ops.alloc(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc: %w", allocErr)
	}
	dstPtr, lockErr := ops.lock(hMem)
	if dstPtr == 0 {
		ops.free(hMem)
		return fmt.Errorf("GlobalLock: %w", lockErr)
	}
	ops.copy(dstPtr, &u16[0], byteLen)
	runtime.KeepAlive(u16)
	ops.unlock(hMem)

	rSet, setErr := ops.set(cfUnicodeText, hMem)
	if rSet == 0 {
		ops.free(hMem)
		return fmt.Errorf("SetClipboardData: %w", setErr)
	}
	// Ownership of hMem transferred to the OS clipboard on success; MUST NOT call GlobalFree.
	return nil
}

// -----------------------------------------------------------------------------
// 4x-Supersampled Dual-Contrast Squircle Tray Icons & Zero-Leak Cache
// -----------------------------------------------------------------------------

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func trayStateBucket(st ControllerState) int {
	switch st {
	case CtrlRunning:
		return trayStateConnected
	case CtrlStarting, CtrlDegraded, CtrlStopping, CtrlReauthing:
		return trayStateTransition
	default:
		return trayStateDisconnected
	}
}

// renderTrayIconPixels renders a 4x-supersampled dual-contrast squircle tray icon as top-down 32-bit BGRA.
// stateBucket: 0 = Connected (#30D158 Emerald), 1 = Transition (#FF9F0A Amber), 2 = Disconnected (#8E8E93 Slate).
func renderTrayIconPixels(stateBucket int, size int) []byte {
	if size < 8 {
		size = 16
	}
	if size > 128 {
		size = 128
	}

	var fillR, fillG, fillB float64
	switch stateBucket {
	case trayStateConnected:
		fillR, fillG, fillB = 48.0, 209.0, 88.0 // #30D158 Emerald
	case trayStateTransition:
		fillR, fillG, fillB = 255.0, 159.0, 10.0 // #FF9F0A Amber
	default:
		fillR, fillG, fillB = 142.0, 142.0, 147.0 // #8E8E93 Slate
	}

	// #141820 outer rim for guaranteed contrast on both Light and Dark Windows taskbars.
	const rimR, rimG, rimB = 20.0, 24.0, 32.0
	const rExtent = 0.44
	const pExp = 4.6
	const invP = 1.0 / pExp

	out := make([]byte, size*size*4)
	invSize := 1.0 / float64(size)

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var accR, accG, accB, accA float64
			for sy := 0; sy < 4; sy++ {
				y := (float64(py) + (float64(sy)+0.5)*0.25) * invSize
				dy := math.Abs((y - 0.5) / rExtent)
				dyP := math.Pow(dy, pExp)
				for sx := 0; sx < 4; sx++ {
					x := (float64(px) + (float64(sx)+0.5)*0.25) * invSize
					dx := math.Abs((x - 0.5) / rExtent)
					d := math.Pow(math.Pow(dx, pExp)+dyP, invP)

					if d > 1.08 {
						continue
					}
					// Outer anti-aliased squircle edge at d == 1.0
					edgeAlpha := clamp01((1.0-d)*float64(size)*0.9 + 0.5)
					if edgeAlpha <= 0 {
						continue
					}

					var sr, sg, sb float64
					if d >= 0.84 {
						// Crisp dark outer rim (#141820) for dual-contrast visibility on light & dark taskbars
						sr, sg, sb = rimR, rimG, rimB
					} else {
						// Core status fill with subtle top-to-bottom depth
						shade := 1.04 - 0.14*clamp01(y)
						sr = clamp01((fillR*shade)/255.0) * 255.0
						sg = clamp01((fillG*shade)/255.0) * 255.0
						sb = clamp01((fillB*shade)/255.0) * 255.0

						// Subtle white inner hairline (0.76 <= d < 0.84)
						if d >= 0.76 {
							hairA := 0.28 - 0.14*clamp01(y)
							sr = sr*(1-hairA) + 255.0*hairA
							sg = sg*(1-hairA) + 255.0*hairA
							sb = sb*(1-hairA) + 255.0*hairA
						}
					}
					accR += sr * edgeAlpha
					accG += sg * edgeAlpha
					accB += sb * edgeAlpha
					accA += edgeAlpha
				}
			}

			off := (py*size + px) * 4
			a := accA / 16.0
			if a <= 0.001 {
				continue
			}
			// Straight (un-premultiplied) BGRA for Win32 32bpp alpha HICON
			r := clamp01((accR / accA) / 255.0)
			g := clamp01((accG / accA) / 255.0)
			b := clamp01((accB / accA) / 255.0)
			out[off+0] = byte(math.Round(b * 255.0))
			out[off+1] = byte(math.Round(g * 255.0))
			out[off+2] = byte(math.Round(r * 255.0))
			out[off+3] = byte(math.Round(clamp01(a) * 255.0))
		}
	}
	return out
}

func createTrayHICON(stateBucket int, size int) uintptr {
	pixels := renderTrayIconPixels(stateBucket, size)
	bi := bitmapInfo{
		BmiHeader: bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       int32(size),
			BiHeight:      -int32(size), // top-down DIB matching renderTrayIconPixels
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: biRGB,
		},
	}
	var bitsPtr uintptr
	hdc, _, _ := procGetDC.Call(0)
	hbmColor, _, _ := procCreateDIBSection.Call(
		hdc,
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
		uintptr(unsafe.Pointer(&bitsPtr)),
		0,
		0,
	)
	runtime.KeepAlive(&bi)
	if hdc != 0 {
		_, _, _ = procReleaseDC.Call(0, hdc)
	}
	if hbmColor == 0 || bitsPtr == 0 {
		if hbmColor != 0 {
			_, _, _ = procDeleteObject.Call(hbmColor)
		}
		return 0
	}

	_, _, _ = procRtlMoveMemory.Call(bitsPtr, uintptr(unsafe.Pointer(&pixels[0])), uintptr(len(pixels)))
	runtime.KeepAlive(pixels)

	hbmMask, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, 0)
	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hbmMask,
		HbmColor: hbmColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	runtime.KeepAlive(&ii)

	if hbmMask != 0 {
		_, _, _ = procDeleteObject.Call(hbmMask)
	}
	_, _, _ = procDeleteObject.Call(hbmColor)
	return hIcon
}

// trayIconCache caches the 3 status HICONs for the current DPI (0 allocations on state flips, 1:1 DestroyIcon).
type trayIconCache struct {
	dpi   uint32
	size  int
	icons [3]uintptr
}

func queryTrayIconSizeForDPI(dpi uint32) int {
	if dpi == 0 {
		dpi = 96
	}
	if procGetSystemMetricsForDpi.Find() == nil {
		if sz, _, _ := procGetSystemMetricsForDpi.Call(smCxSmIcon, uintptr(dpi)); sz >= 12 && sz <= 128 {
			return int(sz)
		}
	}
	return int(scaleDPI(16, dpi))
}

func (c *trayIconCache) ensureDPI(dpi uint32) {
	if dpi == 0 {
		dpi = 96
	}
	if c.dpi == dpi && c.icons[0] != 0 {
		return
	}
	c.destroy()
	c.dpi = dpi
	c.size = queryTrayIconSizeForDPI(dpi)
	for i := 0; i < 3; i++ {
		c.icons[i] = createTrayHICON(i, c.size)
	}
}

func (c *trayIconCache) iconForState(st ControllerState) uintptr {
	b := trayStateBucket(st)
	return c.icons[b]
}

func (c *trayIconCache) destroy() {
	for i := range c.icons {
		if c.icons[i] != 0 {
			_, _, _ = procDestroyIcon.Call(c.icons[i])
			c.icons[i] = 0
		}
	}
	c.dpi = 0
	c.size = 0
}

func scaleDPI(px int32, dpi uint32) int32 {
	if dpi == 0 {
		dpi = 96
	}
	r, _, _ := procMulDiv.Call(uintptr(px), uintptr(dpi), 96)
	return int32(r)
}

func loadEmbeddedWindowIcon(hInst uintptr, metric int, dpi uint32) uintptr {
	sz := int(scaleDPI(16, dpi))
	if metric == smCxIcon {
		sz = int(scaleDPI(32, dpi))
	}
	if procGetSystemMetricsForDpi.Find() == nil {
		if m, _, _ := procGetSystemMetricsForDpi.Call(uintptr(metric), uintptr(dpi)); m >= 16 && m <= 256 {
			sz = int(m)
		}
	}
	// Resource ID 1 = RT_GROUP_ICON embedded by resource_windows_amd64.syso
	h, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, uintptr(sz), uintptr(sz), lrDefaultColor)
	return h
}

// -----------------------------------------------------------------------------
// Main Win32 Frameless Host & WebView2 Lifecycle Controller
// -----------------------------------------------------------------------------

type winUI struct {
	cfg              Config
	ctrl             *SessionController
	hInstance        uintptr
	hMutex           windows.Handle
	hwnd             uintptr
	hwndAtomic       atomic.Uintptr
	wmTaskbarCreated uint32
	dpi              uint32

	headlessTestMode bool
	visible          bool
	revealed         bool
	exiting          bool
	sessionLocked    bool
	dwmGlassActive   bool
	currentTheme     string

	timerArmed         bool
	showFallbackArmed  bool
	trimSuspendArmed   bool
	recoverWVArmed     bool
	deferredSheetArmed bool
	wvSuspended        bool
	wvRecoveryAttempts int
	wtsRegistered      bool
	uiReady            bool
	pendingSheetJSON   string

	trayAdded     bool
	lastTrayState ControllerState
	trayLimiter   TrayTooltipLimiter
	trayIcons     trayIconCache

	hIconBig   uintptr
	hIconSmall uintptr

	wv                      *webViewHost
	lastLogSeq              uint64
	logScratch              []TerminalLine
	lastSnapKey             string
	disconnectSheetOpen     bool
	pendingDisconnectIntent string
}

// RunPlatformUI launches the single-instance frameless Win32 + WebView2 UI on a locked OS thread.
func RunPlatformUI(cfg Config) error {
	if err := verifyWin32ABISizes(); err != nil {
		return err
	}

	// Single-instance guard via named Win32 Mutex (6x100ms retry for fast re-launch after [X]).
	mutexPtr, err := windows.UTF16PtrFromString(uiMutexName)
	if err != nil {
		return err
	}
	var hMutex windows.Handle
	for attempt := 0; attempt < 6; attempt++ {
		var mErr error
		hMutex, mErr = windows.CreateMutex(nil, false, mutexPtr)
		if !errors.Is(mErr, windows.ERROR_ALREADY_EXISTS) {
			break
		}
		if existing := findWindowW(uiWindowClassName); existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmAppShowExisting, 0, 0)
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			return nil
		}
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
			hMutex = 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	if hMutex == 0 {
		return nil
	}
	defer func() {
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
		}
	}()

	// Pin T0 strictly before COM / Win32 / WebView2 calls so STA and HWND thread affinity hold.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Initialize COM STA (COINIT_APARTMENTTHREADED = 2) for WebView2.
	hrCo, _, _ := procCoInitializeEx.Call(0, 2)
	if int32(hrCo) >= 0 {
		defer procCoUninitialize.Call()
	}

	// Enable Per-Monitor v2 DPI awareness on Windows 10/11.
	_, _, _ = procSetProcessDpiAwarenessContext.Call(dpiAwarenessPerMonitorV2)

	// Set explicit AppUserModelID BEFORE CreateWindowExW for crisp taskbar grouping & icon identity.
	if procSetCurrentProcessExplicitAppUserModelID.Find() == nil {
		if appIDPtr, appErr := windows.UTF16PtrFromString(uiAppUserModelID); appErr == nil {
			_, _, _ = procSetCurrentProcessExplicitAppUserModelID.Call(uintptr(unsafe.Pointer(appIDPtr)))
			runtime.KeepAlive(appIDPtr)
		}
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	ui := &winUI{
		cfg:          cfg,
		hInstance:    hInst,
		hMutex:       hMutex,
		visible:      true,
		dpi:          96,
		currentTheme: ThemeDark,
		logScratch:   make([]TerminalLine, 0, TerminalSmartCapacity),
	}
	hMutex = 0 // ownership transferred to ui.hMutex
	defer ui.releaseMutex()

	ctrl := NewSessionController(cfg, ControllerDeps{
		NativeRouting: true,
		CopyDeviceCode: func(code string) error {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			return copyTextToClipboard(ui.hwndAtomic.Load(), code)
		},
		OpenDevicePage: openDevicePage,
		OnStateTransition: func(_ ControllerState) {
			// At most 1 message per FSM state transition so hidden tray icon updates immediately (0 per-log PostMessage).
			if hwnd := ui.hwndAtomic.Load(); hwnd != 0 {
				_, _, _ = procPostMessageW.Call(hwnd, wmAppTraySyncState, 0, 0)
			}
		},
		OnTimerAsk: func(_ string) {
			// Wake Win32 thread T0 even when hidden in Tray with timerIDUI disarmed.
			if hwnd := ui.hwndAtomic.Load(); hwnd != 0 {
				_, _, _ = procPostMessageW.Call(hwnd, wmAppTimerAsk, 0, 0)
			}
		},
	})
	ui.ctrl = ctrl
	ctrl.Start()
	defer ctrl.ShutdownAndWait(exitShutdownTimeout(cfg.StopTimeout, false))

	ui.currentTheme = NormalizeTheme(ctrl.Snapshot().Theme)
	ui.wmTaskbarCreated = registerWindowMessageW("TaskbarCreated")
	activeWinUI = ui
	defer func() {
		activeWinUI = nil
	}()

	classNamePtr, err := windows.UTF16PtrFromString(uiWindowClassName)
	if err != nil {
		return err
	}
	titlePtr, err := windows.UTF16PtrFromString(uiWindowTitle)
	if err != nil {
		return err
	}

	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		Style:         csHRedraw | csVRedraw,
		LpfnWndProc:   globalWndProcCB,
		HInstance:     hInst,
		HCursor:       cursor,
		LpszClassName: classNamePtr,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	runtime.KeepAlive(&wc)
	runtime.KeepAlive(classNamePtr)
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW failed: %w", regErr)
	}
	defer func() {
		_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
		runtime.KeepAlive(classNamePtr)
	}()

	// Hidden until ui_ready (or 400ms safety timer) — zero WS_VISIBLE flash before first frame.
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren)
	winW := int32(uiBaseWidth)
	winH := int32(uiBaseHeight)

	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int32(scrW) - winW) / 2
	posY := (int32(scrH) - winH) / 2
	if posX < 20 {
		posX = 20
	}
	if posY < 20 {
		posY = 20
	}

	hwnd, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(style),
		uintptr(posX),
		uintptr(posY),
		uintptr(winW),
		uintptr(winH),
		0,
		0,
		hInst,
		0,
	)
	runtime.KeepAlive(classNamePtr)
	runtime.KeepAlive(titlePtr)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", createErr)
	}

	// Re-adjust outer size for the monitor's actual DPI if != 96 and re-center cleanly.
	if dpi := queryWindowDPI(hwnd); dpi != 96 {
		ui.dpi = dpi
		ui.trayIcons.ensureDPI(dpi)
		ui.syncTrayVisuals(true)
		scaledW := scaleDPI(uiBaseWidth, dpi)
		scaledH := scaleDPI(uiBaseHeight, dpi)
		cx := (int32(scrW) - scaledW) / 2
		cy := (int32(scrH) - scaledH) / 2
		if cx < 20 {
			cx = 20
		}
		if cy < 20 {
			cy = 20
		}
		_, _, _ = procSetWindowPos.Call(hwnd, 0, uintptr(cx), uintptr(cy), uintptr(scaledW), uintptr(scaledH), swpNoZOrder|swpNoActivate)
	}

	// Start WebView2 runtime; if missing, present a clean MessageBoxW and exit gracefully.
	if err := ui.startWebView2(); err != nil {
		if errors.Is(err, ErrWebView2Missing) {
			showErrorDialog(hwnd, "NetShaper — WebView2 Runtime Required",
				"Microsoft Edge WebView2 Runtime is not installed on this machine.\n\nInstall the Evergreen WebView2 Runtime from Microsoft and relaunch NetShaper, or run with --headless.")
		}
		ui.requestFullExit()
		return err
	}

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func showErrorDialog(hwnd uintptr, title, message string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(
		hwnd,
		uintptr(unsafe.Pointer(mPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(mbOK|mbIconError|mbSetForeground),
	)
	runtime.KeepAlive(tPtr)
	runtime.KeepAlive(mPtr)
}

func winMainWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	ui := activeWinUI
	if ui == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}
	return ui.handleMessage(hwnd, msg, wParam, lParam)
}

func (u *winUI) handleMessage(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if u.wmTaskbarCreated != 0 && msg == u.wmTaskbarCreated {
		u.trayAdded = false
		u.addTrayIcon()
		return 0
	}

	switch msg {
	case wmCreate:
		u.hwnd = hwnd
		u.hwndAtomic.Store(hwnd)
		u.dpi = queryWindowDPI(hwnd)
		if u.currentTheme == "" {
			u.currentTheme = ThemeDark
		}
		u.trayIcons.ensureDPI(u.dpi)
		u.hIconBig = loadEmbeddedWindowIcon(u.hInstance, smCxIcon, u.dpi)
		u.hIconSmall = loadEmbeddedWindowIcon(u.hInstance, smCxSmIcon, u.dpi)
		if u.hIconSmall != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 0, u.hIconSmall)
		}
		if u.hIconBig != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 1, u.hIconBig)
		}
		u.dwmGlassActive = applyDWMThemeBackdrop(hwnd, u.currentTheme)
		if procWTSRegisterSessionNotification.Find() == nil {
			if r, _, _ := procWTSRegisterSessionNotification.Call(hwnd, notifyForThisSession); r != 0 {
				u.wtsRegistered = true
			}
		}
		u.addTrayIcon()
		u.armTimer()
		if !u.headlessTestMode {
			u.armShowFallbackTimer()
		}
		return 0

	case wmNCCalcSize:
		if wParam != 0 {
			// Frameless borderless client area while preserving Win11 DWM rounded corners & shadow.
			return 0
		}

	case wmNCLButtonDblClk:
		// Prevent double-clicking titlebar region from maximizing fixed-size window.
		return 0

	case wmEraseBkgnd:
		return 1

	case wmPaint:
		var ps paintStruct
		_, _, _ = procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0

	case wmMove:
		if u.wv != nil {
			u.wv.NotifyParentWindowPositionChanged()
		}
		return 0

	case wmSize:
		if wParam == sizeMinimized {
			u.hideToTray()
			return 0
		}
		if u.wv != nil {
			var rc winRect
			_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			u.wv.PutBounds(rc)
		}
		return 0

	case wmActivate:
		focused := (wParam & 0xFFFF) != 0
		if u.visible && !u.wvSuspended {
			u.pushLifecycle(nil, &focused, nil)
		}
		return 0

	case wmWTSSessionChange:
		switch wParam {
		case wtsSessionLock:
			u.sessionLocked = true
			if u.visible && !u.wvSuspended {
				paused := true
				u.pushLifecycle(&paused, nil, nil)
			}
		case wtsSessionUnlock:
			u.sessionLocked = false
			if u.visible && !u.wvSuspended {
				paused := false
				u.pushLifecycle(&paused, nil, nil)
				u.pushSnapshot(true)
			}
		}
		return 0

	case wmTimer:
		switch wParam {
		case timerIDUI:
			u.onUITimerTick()
		case timerIDShowFallback:
			u.disarmShowFallbackTimer()
			u.revealWindowOnce()
		case timerIDTrimSuspend:
			u.disarmTrimSuspendTimer()
			if !u.visible && !u.exiting && u.wv != nil && !u.wvSuspended {
				u.wv.TrySuspend()
				u.wvSuspended = true
			}
		case timerIDRecoverWV:
			u.disarmRecoverWVTimer()
			if !u.exiting && !u.headlessTestMode && u.hwnd != 0 {
				_ = u.startWebView2()
			}
		case timerIDDeferredSheet:
			u.disarmDeferredSheetTimer()
			if u.pendingSheetJSON != "" && u.visible && !u.wvSuspended {
				raw := u.pendingSheetJSON
				u.pendingSheetJSON = ""
				u.postJSONToWebView(raw)
			}
		}
		return 0

	case wmSysCommand:
		cmd := wParam & 0xFFF0
		if cmd == scMinimize {
			u.hideToTray()
			return 0
		}
		if cmd == scMaximize {
			return 0
		}

	case wmDpiChanged:
		newDPI := uint32(wParam & 0xFFFF)
		if newDPI >= 72 && newDPI <= 480 {
			u.dpi = newDPI
			u.trayIcons.ensureDPI(newDPI)
			u.syncTrayVisuals(true)
			if lParam != 0 {
				// Copy suggested RECT via RtlMoveMemory (ZERO unsafe.Pointer(lParam) cast).
				var suggested winRect
				_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggested)), lParam, unsafe.Sizeof(suggested))
				_, _, _ = procSetWindowPos.Call(
					hwnd,
					0,
					uintptr(suggested.Left),
					uintptr(suggested.Top),
					uintptr(suggested.Right-suggested.Left),
					uintptr(suggested.Bottom-suggested.Top),
					swpNoZOrder|swpNoActivate,
				)
			} else {
				w := scaleDPI(uiBaseWidth, newDPI)
				h := scaleDPI(uiBaseHeight, newDPI)
				_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, uintptr(w), uintptr(h), swpNoMove|swpNoZOrder|swpNoActivate)
			}
			if u.wv != nil {
				var rc winRect
				_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
				u.wv.PutBounds(rc)
			}
		}
		return 0

	case wmCommand:
		cmdID := uint16(wParam & 0xFFFF)
		switch cmdID {
		case idTrayShow:
			if u.visible {
				u.hideToTray()
			} else {
				u.restoreFromTray()
			}
		case idTrayToggle:
			u.handleInteractiveStartStop()
			u.syncTrayVisuals(true)
			u.pushSnapshot(true)
		case idTrayCopy:
			snap := u.ctrl.Snapshot()
			if err := copyTextToClipboard(u.hwnd, snap.LocalAddr); err == nil {
				u.pushToast("Copied "+snap.LocalAddr, "success")
			} else {
				u.ctrl.Logs().Append(LogWarn, "[UI] Clipboard copy failed: "+err.Error())
				u.pushToast("Clipboard busy — retry copy", "warn")
			}
		case idTraySystemProxy:
			enabled := u.ctrl.routes.snapshot().DesiredMode != ProxyModeSystemProxy
			u.updateRouting(routeEdit{Enabled: &enabled})
		case idTrayRepairProxy:
			u.repairRouting(false)
		case idTrayExit:
			if u.confirmStopPolicyBeforeInteractiveExit() {
				u.requestFullExit()
			}
		}
		return 0

	case wmAppTrayCallback:
		ev := uint32(lParam & 0xFFFF)
		switch ev {
		case wmLButtonUp, wmLButtonDblClk, ninSelect, ninKeySelect:
			u.restoreFromTray()
		case wmRButtonUp, wmContextMenu:
			u.showTrayMenu()
		}
		return 0

	case wmAppShowExisting:
		if !u.exiting {
			u.restoreFromTray()
		}
		return 0

	case wmAppTraySyncState:
		u.syncTrayVisuals(false)
		return 0

	case wmAppTimerAsk:
		if u.ctrl != nil && !u.exiting && u.ctrl.ConsumePendingTimerAsk() {
			snap := u.ctrl.Snapshot()
			if snap.State != CtrlStopped && snap.State != CtrlStopping {
				u.openDisconnectSheet(DisconnectIntentDisconnect, snap.CodespaceName)
			}
		}
		return 0

	case wmPowerBroadcast:
		if u.ctrl != nil && !u.exiting {
			switch wParam {
			case pbtApmSuspend:
				u.ctrl.NotifySystemSuspend()
			case pbtApmResumeAutomatic:
				u.ctrl.NotifySystemWake("wm_powerbroadcast_resume_automatic")
			case pbtApmResumeSuspend:
				u.ctrl.NotifySystemWake("wm_powerbroadcast_resume_suspend")
			}
		}
		return 1

	case wmClose:
		if !u.confirmStopPolicyBeforeInteractiveExit() {
			return 0
		}
		u.requestFullExit()
		return 0

	case wmQueryEndSession:
		if u.ctrl != nil {
			u.ctrl.routes.detach(nil)
		}
		return 1

	case wmEndSession:
		if wParam == 0 && u.ctrl != nil {
			if sup := u.ctrl.activeSup.Load(); sup != nil {
				u.ctrl.routes.resume(sup)
			}
		}
		if wParam != 0 {
			u.requestFullExitWithTimeout(exitShutdownTimeout(u.cfg.StopTimeout, true))
		}
		return 0

	case wmDestroy:
		u.hwndAtomic.Store(0)
		u.disarmTimer()
		u.disarmShowFallbackTimer()
		u.disarmTrimSuspendTimer()
		u.disarmRecoverWVTimer()
		u.disarmDeferredSheetTimer()
		u.pendingSheetJSON = ""
		if u.wtsRegistered && procWTSUnRegisterSessionNotification.Find() == nil {
			_, _, _ = procWTSUnRegisterSessionNotification.Call(hwnd)
			u.wtsRegistered = false
		}
		if u.wv != nil {
			u.wv.Close()
			u.wv = nil
		}
		u.removeTrayIcon()
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 0, 0)
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 1, 0)
		if u.hIconBig != 0 {
			_, _, _ = procDestroyIcon.Call(u.hIconBig)
			u.hIconBig = 0
		}
		if u.hIconSmall != 0 {
			_, _, _ = procDestroyIcon.Call(u.hIconSmall)
			u.hIconSmall = 0
		}
		u.trayIcons.destroy()
		u.hwnd = 0
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (u *winUI) webViewBgColorForTheme(theme string) uint32 {
	if u.dwmGlassActive {
		return packWebView2Color(0, 0, 0, 0) // Fully transparent over Win11 Acrylic/Mica
	}
	if NormalizeTheme(theme) == ThemeLight {
		return packWebView2Color(255, 245, 247, 250) // #F5F7FA solid light fallback
	}
	return packWebView2Color(255, 17, 21, 30) // #11151E solid dark fallback
}

func (u *winUI) startWebView2() error {
	if u.headlessTestMode || u.hwnd == 0 {
		return nil
	}
	u.uiReady = false
	if u.wv != nil {
		u.wv.Close()
		u.wv = nil
	}
	glassBit := 0
	if u.dwmGlassActive {
		glassBit = 1
	}
	navURL := fmt.Sprintf("%s?theme=%s&glass=%d", webViewHomeURL, NormalizeTheme(u.currentTheme), glassBit)
	bg := u.webViewBgColorForTheme(u.currentTheme)
	wv := newWebViewHost(
		u.hwnd,
		navURL,
		bg,
		func() {
			u.wvRecoveryAttempts = 0
			u.wvSuspended = false
			if !u.visible {
				if u.wv != nil {
					u.wv.SetVisible(false)
				}
			}
		},
		func(raw string) {
			u.handleWebMessage(raw)
		},
		func(kind uint32) {
			u.onWebViewProcessFailed(kind)
		},
	)
	u.wv = wv
	if err := wv.Start(); err != nil {
		u.wv = nil
		return err
	}
	return nil
}

func (u *winUI) onWebViewProcessFailed(_ uint32) {
	u.uiReady = false
	const msg = "[UI] Renderer process interrupted — recovering UI without affecting tunnels"
	if u.ctrl != nil {
		u.ctrl.SmartLogs().Append(LogWarn, msg)
		u.ctrl.Logs().Append(LogWarn, msg)
	}
	if u.wv != nil {
		u.wv.Close()
		u.wv = nil
	}
	u.wvSuspended = false
	if u.exiting || u.headlessTestMode || u.hwnd == 0 {
		return
	}
	if u.wvRecoveryAttempts < uiMaxWVRecoveries {
		u.wvRecoveryAttempts++
		u.armRecoverWVTimer()
	}
}

func (u *winUI) revealWindowOnce() {
	if u.revealed || u.exiting || u.hwnd == 0 || !u.visible || u.headlessTestMode {
		return
	}
	u.revealed = true
	_, _, _ = procShowWindow.Call(u.hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(u.hwnd)
	_, _, _ = procSetForegroundWindow.Call(u.hwnd)
}

// setThemeForHost updates DWM dark/light frame, border color, and WebView2 background color.
func (u *winUI) setThemeForHost(theme string) {
	norm := NormalizeTheme(theme)
	u.currentTheme = norm
	if u.hwnd != 0 {
		u.dwmGlassActive = applyDWMThemeBackdrop(u.hwnd, norm)
	}
	if u.wv != nil {
		u.wv.SetBackgroundColor(u.webViewBgColorForTheme(norm))
	}
}

// -----------------------------------------------------------------------------
// Timers & Tray-Suspend Guard
// -----------------------------------------------------------------------------

func (u *winUI) armTimer() {
	if u.hwnd != 0 && !u.timerArmed {
		_, _, _ = procSetTimer.Call(u.hwnd, timerIDUI, uiTimerCadence, 0)
		u.timerArmed = true
	}
}

func (u *winUI) disarmTimer() {
	if u.hwnd != 0 && u.timerArmed {
		_, _, _ = procKillTimer.Call(u.hwnd, timerIDUI)
		u.timerArmed = false
	}
}

func (u *winUI) armShowFallbackTimer() {
	if u.hwnd != 0 && !u.showFallbackArmed {
		_, _, _ = procSetTimer.Call(u.hwnd, timerIDShowFallback, uiShowFallbackMS, 0)
		u.showFallbackArmed = true
	}
}

func (u *winUI) disarmShowFallbackTimer() {
	if u.hwnd != 0 && u.showFallbackArmed {
		_, _, _ = procKillTimer.Call(u.hwnd, timerIDShowFallback)
		u.showFallbackArmed = false
	}
}

func (u *winUI) armTrimSuspendTimer() {
	if u.hwnd != 0 && !u.trimSuspendArmed {
		_, _, _ = procSetTimer.Call(u.hwnd, timerIDTrimSuspend, uiTraySuspendDelayMS, 0)
		u.trimSuspendArmed = true
	}
}

func (u *winUI) disarmTrimSuspendTimer() {
	if u.hwnd != 0 && u.trimSuspendArmed {
		_, _, _ = procKillTimer.Call(u.hwnd, timerIDTrimSuspend)
		u.trimSuspendArmed = false
	}
}

func (u *winUI) armRecoverWVTimer() {
	if u.hwnd != 0 && !u.recoverWVArmed {
		_, _, _ = procSetTimer.Call(u.hwnd, timerIDRecoverWV, uiRecoverWVDelayMS, 0)
		u.recoverWVArmed = true
	}
}

func (u *winUI) disarmRecoverWVTimer() {
	if u.hwnd != 0 && u.recoverWVArmed {
		_, _, _ = procKillTimer.Call(u.hwnd, timerIDRecoverWV)
		u.recoverWVArmed = false
	}
}

func (u *winUI) armDeferredSheetTimer() {
	if u.hwnd != 0 {
		_, _, _ = procSetTimer.Call(u.hwnd, timerIDDeferredSheet, uiDeferredSheetDelayMS, 0)
		u.deferredSheetArmed = true
	}
}

func (u *winUI) disarmDeferredSheetTimer() {
	if u.hwnd != 0 && u.deferredSheetArmed {
		_, _, _ = procKillTimer.Call(u.hwnd, timerIDDeferredSheet)
		u.deferredSheetArmed = false
	}
}

func (u *winUI) hideToTray() {
	if u.hwnd == 0 {
		return
	}
	if u.visible && !u.wvSuspended {
		paused := true
		u.pushLifecycle(&paused, nil, nil)
	}
	u.visible = false
	_, _, _ = procShowWindow.Call(u.hwnd, swHide)
	u.disarmTimer()
	if u.wv != nil {
		u.wv.SetVisible(false)
		u.armTrimSuspendTimer()
	}
	u.syncTrayVisuals(false)
}

func (u *winUI) restoreFromTray() {
	if u.exiting || u.hwnd == 0 {
		return
	}
	u.disarmTrimSuspendTimer()
	if u.wvSuspended {
		if u.wv != nil {
			u.wv.Resume()
		}
		u.wvSuspended = false
	}
	if u.wv != nil {
		u.wv.SetVisible(true)
	}
	u.visible = true
	u.revealed = true
	if !u.headlessTestMode {
		_, _, _ = procShowWindow.Call(u.hwnd, swRestore)
		_, _, _ = procSetForegroundWindow.Call(u.hwnd)
	}
	u.armTimer()
	u.syncTrayVisuals(true)
	paused := false
	focused := true
	u.pushLifecycle(&paused, &focused, nil)
	u.pushSnapshot(true)
	u.pushLogDelta()
}

func (u *winUI) releaseMutex() {
	if u.hMutex != 0 {
		_ = windows.CloseHandle(u.hMutex)
		u.hMutex = 0
	}
}

func (u *winUI) requestFullExit() {
	u.requestFullExitWithTimeout(exitShutdownTimeout(u.cfg.StopTimeout, false))
}

func (u *winUI) requestFullExitWithTimeout(timeout time.Duration) {
	if u.exiting {
		return
	}
	u.exiting = true
	u.visible = false
	if u.hwnd != 0 {
		_, _, _ = procShowWindow.Call(u.hwnd, swHide)
	}
	u.disarmTimer()
	u.disarmShowFallbackTimer()
	u.disarmTrimSuspendTimer()
	u.disarmRecoverWVTimer()
	u.disarmDeferredSheetTimer()
	u.pendingSheetJSON = ""
	u.removeTrayIcon()
	u.hwndAtomic.Store(0)
	if u.ctrl != nil {
		u.ctrl.routes.detach(nil)
		u.ctrl.ShutdownAndWait(timeout)
	}
	u.releaseMutex()
	if u.hwnd != 0 {
		_, _, _ = procDestroyWindow.Call(u.hwnd)
	}
}

// -----------------------------------------------------------------------------
// JSON IPC Push & Command Dispatch
// -----------------------------------------------------------------------------

// postJSONToWebView enforces the critical tray-suspend guard so suspended/hidden renderers never receive messages.
func (u *winUI) postJSONToWebView(jsonStr string) {
	if !u.visible || u.wvSuspended || u.wv == nil || jsonStr == "" {
		return
	}
	_ = u.wv.PostWebMessageAsJson(jsonStr)
}

func (u *winUI) pushLifecycle(paused *bool, focused *bool, glass *bool) {
	payload := struct {
		Type    string `json:"type"`
		Paused  *bool  `json:"paused,omitempty"`
		Focused *bool  `json:"focused,omitempty"`
		Glass   *bool  `json:"glass,omitempty"`
	}{
		Type:    "lifecycle",
		Paused:  paused,
		Focused: focused,
		Glass:   glass,
	}
	if raw, err := json.Marshal(payload); err == nil {
		u.postJSONToWebView(string(raw))
	}
}

func (u *winUI) pushToast(text string, kind string) {
	if kind == "" {
		kind = "info"
	}
	payload := struct {
		Type string `json:"type"`
		Text string `json:"text"`
		Kind string `json:"kind"`
	}{
		Type: "toast",
		Text: text,
		Kind: kind,
	}
	if raw, err := json.Marshal(payload); err == nil {
		u.postJSONToWebView(string(raw))
	}
}

func (u *winUI) pushSnapshot(force bool) {
	if u.ctrl == nil {
		return
	}
	snap := u.ctrl.Snapshot()
	raw, err := MarshalTrustedSnapshot(snap, u.ctrl.authCode.Load())
	if err != nil {
		return
	}
	s := string(raw)
	if !force && s == u.lastSnapKey {
		return
	}
	u.lastSnapKey = s
	u.postJSONToWebView(s)
}

func (u *winUI) pushLogDelta() {
	if u.ctrl == nil {
		return
	}
	lines, reset, total := u.ctrl.SmartLogs().SnapshotSince(u.lastLogSeq, u.logScratch)
	u.logScratch = lines
	if !reset && len(lines) == 0 {
		return
	}
	if len(lines) > 0 {
		u.lastLogSeq = lines[len(lines)-1].Seq
	} else if reset {
		u.lastLogSeq = total
	}
	raw, err := MarshalLogDeltaIPC(lines, reset, total)
	if err != nil {
		return
	}
	u.postJSONToWebView(string(raw))
}

func (u *winUI) onUITimerTick() {
	if u.ctrl == nil || u.exiting {
		return
	}
	if u.disconnectSheetOpen {
		if snap := u.ctrl.Snapshot(); snap.State == CtrlStopped || snap.State == CtrlStopping {
			u.disconnectSheetOpen = false
			u.pendingDisconnectIntent = ""
			u.pendingSheetJSON = ""
			u.disarmDeferredSheetTimer()
			u.postJSONToWebView(`{"type":"close_disconnect_sheet"}`)
		}
	}
	dirty := u.ctrl.ConsumeDirty()
	u.syncTrayVisuals(false)
	if !u.visible || u.wvSuspended {
		return
	}
	if dirty != DirtyNone {
		if dirty&(DirtyTelemetry|DirtyAuth|DirtyQuota|DirtyConfig) != 0 {
			u.pushSnapshot(false)
		}
		if dirty&DirtyLogs != 0 {
			u.pushLogDelta()
		}
	}
}

// Require one complete object. Missing or null settings must never reset other switches.
func decodeTransportSettings(raw json.RawMessage) (UITransportSettings, error) {
	var s UITransportSettings
	invalid := errors.New("Invalid transport settings. Refresh the Account tab and try again.")
	if len(raw) > 8192 || !json.Valid(raw) {
		return s, invalid
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return s, invalid
	}
	fields := map[string]any{
		"managedTransport": &s.ManagedTransport,
		"compatTls":        &s.CompatTLS,
		"resolverPool":     &s.ResolverPool,
		"dohEndpoints":     &s.DoHEndpoints,
		"flowAdapt":        &s.FlowAdapt,
		"healthConfirm":    &s.HealthConfirm,
		"regionScore":      &s.RegionScore,
		"paceUpload":       &s.PaceUpload,
		"diagnosticDetail": &s.DiagnosticDetail,
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil {
			return s, invalid
		}
		value, err := d.Token()
		if err != nil {
			return s, invalid
		}
		switch ptr := dst.(type) {
		case *string:
			*ptr, ok = value.(string)
		case *bool:
			*ptr, ok = value.(bool)
		}
		if !ok {
			return s, invalid
		}
		delete(fields, name)
	}
	if len(fields) != 0 {
		return s, invalid
	}
	return s, nil
}

func (u *winUI) transportResult(err error) {
	message := ""
	if err != nil {
		message = err.Error()
		u.pushToast(message, "error")
	} else {
		u.pushSnapshot(true)
	}
	raw, _ := json.Marshal(map[string]string{"type": "transport_settings_result", "error": message})
	u.postJSONToWebView(string(raw))
}

func emptyTransportPayload(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil && fields != nil && len(fields) == 0
}

func (u *winUI) handleWebMessage(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	// WebView2 get_WebMessageAsJson returns a JSON string literal when JS calls postMessage(JSON.stringify(...)).
	if strings.HasPrefix(trimmed, "\"") {
		var unwrapped string
		if err := json.Unmarshal([]byte(trimmed), &unwrapped); err == nil {
			trimmed = unwrapped
		}
	}
	var env UICommandEnvelope
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return
	}

	switch env.Type {
	case "ui_ready":
		u.uiReady = true
		u.disarmShowFallbackTimer()
		u.revealWindowOnce()
		paused := u.sessionLocked
		focused := true
		glass := u.dwmGlassActive
		u.pushLifecycle(&paused, &focused, &glass)
		u.lastLogSeq = 0
		u.pushSnapshot(true)
		u.pushLogDelta()
		if u.pendingSheetJSON != "" {
			raw := u.pendingSheetJSON
			u.pendingSheetJSON = ""
			u.disarmDeferredSheetTimer()
			u.postJSONToWebView(raw)
		}

	case "window_drag":
		if u.hwnd != 0 {
			_, _, _ = procReleaseCapture.Call()
			_, _, _ = procPostMessageW.Call(u.hwnd, wmNCLButtonDown, htCaption, 0)
		}

	case "window_minimize":
		u.hideToTray()

	case "window_close":
		if u.confirmStopPolicyBeforeInteractiveExit() {
			u.requestFullExit()
		}

	case "set_theme":
		var p struct {
			Theme string `json:"theme"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if u.ctrl != nil {
			if err := u.ctrl.SetTheme(p.Theme); err == nil {
				u.setThemeForHost(p.Theme)
			}
		}
		u.pushSnapshot(true)

	case "toggle_power":
		u.handleInteractiveStartStop()
		u.syncTrayVisuals(true)
		u.pushSnapshot(true)

	case "disconnect_confirm":
		if u.ctrl == nil {
			return
		}
		var p struct {
			StopCodespace bool   `json:"stopCodespace"`
			Remember      bool   `json:"remember"`
			Intent        string `json:"intent"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		intent := strings.TrimSpace(p.Intent)
		if intent == "" {
			intent = u.pendingDisconnectIntent
		}
		u.disconnectSheetOpen = false
		u.pendingDisconnectIntent = ""
		u.pendingSheetJSON = ""
		u.disarmDeferredSheetTimer()
		shouldExit, err := u.ctrl.ApplyDisconnectDecision(p.StopCodespace, p.Remember, intent)
		if err != nil {
			u.pushToast(err.Error(), "error")
			return
		}
		u.syncTrayVisuals(true)
		u.pushSnapshot(true)
		if shouldExit {
			u.requestFullExit()
		}

	case "disconnect_cancel":
		u.disconnectSheetOpen = false
		u.pendingDisconnectIntent = ""
		u.pendingSheetJSON = ""
		u.disarmDeferredSheetTimer()

	case "copy_proxy":
		if u.ctrl == nil {
			return
		}
		snap := u.ctrl.Snapshot()
		if err := copyTextToClipboard(u.hwnd, snap.LocalAddr); err == nil {
			u.pushToast("Copied "+snap.LocalAddr, "success")
		} else {
			u.ctrl.Logs().Append(LogWarn, "[UI] Clipboard copy failed: "+err.Error())
			u.pushToast("Clipboard busy — retry copy", "warn")
		}

	case "clear_logs":
		if u.ctrl == nil {
			return
		}
		u.ctrl.SmartLogs().Clear()
		u.ctrl.Logs().Clear()
		u.lastLogSeq = 0
		if rawDelta, err := MarshalLogDeltaIPC(nil, true, u.ctrl.SmartLogs().TotalAppended()); err == nil {
			u.postJSONToWebView(string(rawDelta))
		}
		u.pushToast("Logs cleared", "info")

	case "copy_logs":
		if u.ctrl == nil {
			return
		}
		lines := u.ctrl.SmartLogs().SnapshotInto(u.logScratch)
		u.logScratch = lines
		var sb strings.Builder
		for _, l := range lines {
			sb.WriteByte('[')
			sb.WriteString(l.Timestamp)
			sb.WriteString("] ")
			sb.WriteString(l.Text)
			sb.WriteByte('\n')
		}
		if err := copyTextToClipboard(u.hwnd, sb.String()); err == nil {
			u.pushToast(fmt.Sprintf("Copied %d log lines", len(lines)), "success")
		} else {
			u.pushToast("Clipboard busy — retry copy", "warn")
		}

	case "copy_text":
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if p.Text == "" {
			return
		}
		if err := copyTextToClipboard(u.hwnd, p.Text); err == nil {
			u.pushToast("Copied to clipboard", "success")
		} else {
			u.pushToast("Clipboard busy — retry copy", "warn")
		}

	case "export_logs":
		if u.ctrl == nil {
			return
		}
		var p struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if p.Mode == "archive" || p.Mode == "full" {
			defName := fmt.Sprintf("netshaper_archive_%s.zip", time.Now().Format("20060102_150405"))
			if dst, ok := u.promptSavePath(
				"Export Full Log Archive",
				"ZIP Archive (*.zip)\x00*.zip\x00All Files (*.*)\x00*.*\x00\x00",
				"zip",
				defName,
			); ok && dst != "" {
				if u.ctrl.RequestExportFullArchive(dst) {
					u.pushToast("Exporting full archive...", "info")
				} else {
					u.pushToast("Export already in progress", "warn")
				}
			}
		} else {
			defName := fmt.Sprintf("netshaper_recent_%s.jsonl", time.Now().Format("20060102_150405"))
			if dst, ok := u.promptSavePath(
				"Export Recent Logs",
				"JSON Lines (*.jsonl)\x00*.jsonl\x00All Files (*.*)\x00*.*\x00\x00",
				"jsonl",
				defName,
			); ok && dst != "" {
				if u.ctrl.RequestExportRecent(dst) {
					u.pushToast("Exporting recent logs...", "info")
				} else {
					u.pushToast("Export already in progress", "warn")
				}
			}
		}

	case "set_routing":
		var p routeEdit
		if json.Unmarshal(env.Payload, &p) == nil {
			u.updateRouting(p)
		}
	case "repair_system_proxy", "repair_and_restart_proxy":
		u.repairRouting(env.Type == "repair_and_restart_proxy")
	case "copy_auth_code":
		if code := u.ctrl.authCode.Load(); code != nil {
			if copyTextToClipboard(u.hwnd, *code) == nil {
				u.pushToast("Code copied", "success")
			} else {
				u.pushToast("Clipboard busy. Select the code to copy it.", "warn")
			}
		}
	case "cancel_switch_account":
		if u.ctrl != nil {
			u.ctrl.CancelSwitchAccount()
		}
	case "open_auth_browser":
		if u.ctrl != nil && u.ctrl.authCode.Load() != nil && openDevicePage() != nil {
			u.pushToast("Open github.com/login/device in your browser", "warn")
		}
	case "switch_account":
		if u.ctrl == nil {
			return
		}
		if err := u.ctrl.RequestReAuth(); err != nil {
			u.pushToast(err.Error(), "warn")
		} else {
			u.pushToast("Opening GitHub login...", "info")
		}

	case "set_codespace":
		if u.ctrl == nil {
			return
		}
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if err := u.ctrl.SetCodespaceName(p.Name); err != nil {
			u.pushToast(err.Error(), "error")
		} else {
			u.pushToast("Codespace saved", "success")
			u.pushSnapshot(true)
		}

	case "set_transport_settings":
		if u.ctrl == nil {
			return
		}
		req, err := decodeTransportSettings(env.Payload)
		if err == nil {
			err = u.ctrl.SetTransportSettings(req)
		}
		u.transportResult(err)

	case "apply_cellular_preset":
		if u.ctrl == nil {
			return
		}
		if !emptyTransportPayload(env.Payload) {
			u.transportResult(errors.New("Invalid preset request."))
			return
		}
		u.transportResult(u.ctrl.ApplyCellularPreset())

	case "reset_transport_settings":
		if u.ctrl == nil {
			return
		}
		if !emptyTransportPayload(env.Payload) {
			u.transportResult(errors.New("Invalid reset request."))
			return
		}
		u.transportResult(u.ctrl.ResetTransportSettings())

	case "set_stop_policy":
		if u.ctrl == nil {
			return
		}
		var p struct {
			Policy string `json:"policy"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if err := u.ctrl.SetStopPolicy(p.Policy); err != nil {
			u.pushToast(err.Error(), "error")
		} else {
			u.pushSnapshot(true)
		}

	case "set_routing_profile":
		if u.ctrl == nil {
			return
		}
		var p struct {
			Profile string `json:"profile"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if err := u.ctrl.SetRoutingProfile(p.Profile); err != nil {
			u.pushToast(err.Error(), "error")
		} else {
			u.pushSnapshot(true)
		}

	case "stop_server":
		if u.ctrl == nil {
			return
		}
		if u.ctrl.RequestStopCodespaceNow() {
			u.pushToast("Stopping Codespace...", "info")
		} else {
			u.pushToast("Stop already in progress", "warn")
		}

	case "check_quota":
		if u.ctrl == nil {
			return
		}
		if u.ctrl.RequestQuotaCheck() {
			u.pushToast("Checking quota...", "info")
		} else {
			u.pushToast("Quota check already in progress", "warn")
		}

	case "set_timer":
		if u.ctrl == nil {
			return
		}
		var p struct {
			DurationSec int    `json:"durationSec"`
			Action      string `json:"action"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		if err := u.ctrl.SetAutoDisconnectTimer(p.DurationSec, p.Action); err != nil {
			u.pushToast(err.Error(), "error")
			return
		}
		u.pushToast(fmt.Sprintf("Timer set · %s · %s", formatTimerToastDuration(p.DurationSec), formatTimerActionLabel(p.Action)), "success")
		u.pushSnapshot(true)

	case "cancel_timer":
		if u.ctrl == nil {
			return
		}
		if u.ctrl.CancelAutoDisconnectTimer() {
			u.pushToast("Timer cancelled", "info")
			u.pushSnapshot(true)
		}
	}
}

func formatTimerToastDuration(sec int) string {
	if sec <= 0 {
		return "0m"
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh", h)
	case m > 0 && s > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func formatTimerActionLabel(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case TimerActionStop:
		return "Stop Server"
	case TimerActionKeep:
		return "Keep Running"
	default:
		return "Ask"
	}
}

// -----------------------------------------------------------------------------
// System Tray & Native Dialogs
// -----------------------------------------------------------------------------

func (u *winUI) trayIconForState(st ControllerState) uintptr {
	return u.trayIcons.iconForState(st)
}

func (u *winUI) addTrayIcon() {
	if u.hwnd == 0 {
		return
	}
	var snap UISnapshot
	if u.ctrl != nil {
		snap = u.ctrl.Snapshot()
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(notifyIconDataW{}))
	nid.Hwnd = u.hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmAppTrayCallback
	nid.HIcon = u.trayIconForState(snap.State)
	tip := FormatTrayTooltip(snap)
	copyUTF16Fixed(nid.SzTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	nid.UVersion = notifyIconVersion4
	_, _, _ = procShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	u.trayAdded = true
	u.lastTrayState = snap.State
	u.trayLimiter.ShouldUpdate(time.Now(), snap.State, tip, true)
}

func (u *winUI) syncTrayVisuals(force bool) {
	if !u.trayAdded || u.hwnd == 0 || u.ctrl == nil {
		return
	}
	snap := u.ctrl.Snapshot()
	tip := FormatTrayTooltip(snap)
	if !u.trayLimiter.ShouldUpdate(time.Now(), snap.State, tip, force) {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(notifyIconDataW{}))
	nid.Hwnd = u.hwnd
	nid.UID = 1
	nid.UFlags = nifIcon | nifTip
	nid.HIcon = u.trayIconForState(snap.State)
	copyUTF16Fixed(nid.SzTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	u.lastTrayState = snap.State
}

func (u *winUI) removeTrayIcon() {
	if !u.trayAdded || u.hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(notifyIconDataW{}))
	nid.Hwnd = u.hwnd
	nid.UID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	u.trayAdded = false
}

func insertMenuString(hMenu uintptr, pos uint32, id uint32, text string) {
	ptr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	mii := menuItemInfoW{
		CbSize:     uint32(unsafe.Sizeof(menuItemInfoW{})),
		FMask:      miimID | miimString | miimState,
		FType:      mftString,
		WID:        id,
		DwTypeData: ptr,
	}
	_, _, _ = procInsertMenuItemW.Call(hMenu, uintptr(pos), 1, uintptr(unsafe.Pointer(&mii)))
	runtime.KeepAlive(&mii)
	runtime.KeepAlive(ptr)
}

func insertMenuSeparator(hMenu uintptr, pos uint32) {
	mii := menuItemInfoW{
		CbSize: uint32(unsafe.Sizeof(menuItemInfoW{})),
		FMask:  miimFType,
		FType:  mftSep,
	}
	_, _, _ = procInsertMenuItemW.Call(hMenu, uintptr(pos), 1, uintptr(unsafe.Pointer(&mii)))
	runtime.KeepAlive(&mii)
}

func (u *winUI) showTrayMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	snap := u.ctrl.Snapshot()
	showLabel := "Show NetShaper"
	if u.visible {
		showLabel = "Hide to Tray"
	}
	toggleLabel := "Start Tunnel"
	if snap.State != CtrlStopped {
		toggleLabel = "Stop Tunnel"
	}

	insertMenuString(hMenu, 0, idTrayShow, showLabel)
	insertMenuString(hMenu, 1, idTrayToggle, toggleLabel)
	insertMenuString(hMenu, 2, idTrayCopy, fmt.Sprintf("Copy Proxy (%s)", snap.LocalAddr))
	label := "System Proxy (Off)"
	if snap.ProxyHealth.DesiredMode == ProxyModeSystemProxy {
		label = "System Proxy (On)"
	}
	insertMenuString(hMenu, 3, idTraySystemProxy, label)
	insertMenuString(hMenu, 4, idTrayRepairProxy, "Repair Windows Proxy")
	insertMenuSeparator(hMenu, 5)
	insertMenuString(hMenu, 6, idTrayExit, "Exit NetShaper")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(u.hwnd)

	tpm := tpmParams{CbSize: uint32(unsafe.Sizeof(tpmParams{}))}
	_, _, _ = procTrackPopupMenuEx.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign|tpmLeftAlign,
		uintptr(pt.X),
		uintptr(pt.Y),
		u.hwnd,
		uintptr(unsafe.Pointer(&tpm)),
	)
	runtime.KeepAlive(&tpm)
	_, _, _ = procPostMessageW.Call(u.hwnd, wmNull, 0, 0)
}

func (u *winUI) promptSavePath(title, filterSpec, defExt, defaultFile string) (string, bool) {
	fileBuf := make([]uint16, 4096)
	copyUTF16Fixed(fileBuf, defaultFile)

	var filterU16 []uint16
	if filterSpec != "" {
		filterU16 = utf16.Encode([]rune(filterSpec))
		if len(filterU16) == 0 || filterU16[len(filterU16)-1] != 0 {
			filterU16 = append(filterU16, 0)
		}
		if len(filterU16) < 2 || filterU16[len(filterU16)-2] != 0 {
			filterU16 = append(filterU16, 0)
		}
	}

	var titleU16 []uint16
	if title != "" {
		if t, err := windows.UTF16FromString(title); err == nil {
			titleU16 = t
		}
	}

	var defExtU16 []uint16
	if defExt != "" {
		if d, err := windows.UTF16FromString(defExt); err == nil {
			defExtU16 = d
		}
	}

	ofn := winOpenFileNameW{
		LStructSize:  uint32(unsafe.Sizeof(winOpenFileNameW{})),
		HwndOwner:    u.hwnd,
		LpstrFile:    &fileBuf[0],
		NMaxFile:     uint32(len(fileBuf)),
		NFilterIndex: 1,
		Flags:        ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
	}
	if len(filterU16) > 0 {
		ofn.LpstrFilter = &filterU16[0]
	}
	if len(titleU16) > 0 {
		ofn.LpstrTitle = &titleU16[0]
	}
	if len(defExtU16) > 0 {
		ofn.LpstrDefExt = &defExtU16[0]
	}

	r, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(&ofn)
	runtime.KeepAlive(fileBuf)
	runtime.KeepAlive(filterU16)
	runtime.KeepAlive(titleU16)
	runtime.KeepAlive(defExtU16)
	if r == 0 {
		return "", false
	}
	return windows.UTF16ToString(fileBuf), true
}

func (u *winUI) canUseWebViewSheet() bool {
	return !u.headlessTestMode && !u.exiting && u.wv != nil && (u.uiReady || !u.revealed)
}

func (u *winUI) openDisconnectSheet(intent string, codespaceName string) {
	wasHiddenOrSuspended := !u.visible || u.wvSuspended
	if wasHiddenOrSuspended {
		u.restoreFromTray()
	}
	u.disconnectSheetOpen = true
	u.pendingDisconnectIntent = intent
	payload := struct {
		Type          string `json:"type"`
		Intent        string `json:"intent"`
		CodespaceName string `json:"codespaceName"`
	}{
		Type:          "open_disconnect_sheet",
		Intent:        intent,
		CodespaceName: codespaceName,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	if !u.uiReady {
		u.pendingSheetJSON = string(raw)
		return
	}
	if wasHiddenOrSuspended {
		u.pendingSheetJSON = string(raw)
		u.armDeferredSheetTimer()
		return
	}
	u.postJSONToWebView(string(raw))
}

func (u *winUI) handleInteractiveStartStop() {
	if u.ctrl == nil {
		return
	}
	snap := u.ctrl.Snapshot()
	if snap.State == CtrlStopped {
		u.ctrl.RequestStart()
		return
	}
	if snap.State == CtrlStopping {
		u.pushToast("Disconnecting...", "info")
		return
	}
	switch snap.StopPolicy {
	case StopPolicyAsk:
		if u.canUseWebViewSheet() {
			u.openDisconnectSheet(DisconnectIntentDisconnect, snap.CodespaceName)
			return
		}
		u.ctrl.RequestStopWithPolicy(true)
	case StopPolicyStop:
		u.ctrl.RequestStopWithPolicy(true)
	default:
		u.ctrl.RequestStopWithPolicy(false)
	}
}

// confirmStopPolicyBeforeInteractiveExit applies StopPolicy on interactive close/tray exit
// (NEVER called during WM_ENDSESSION; returns immediately without prompting when already stopped).
func (u *winUI) confirmStopPolicyBeforeInteractiveExit() bool {
	if u.ctrl == nil || u.exiting {
		return true
	}
	snap := u.ctrl.Snapshot()
	if snap.State == CtrlStopped || snap.State == CtrlStopping {
		return true
	}
	switch snap.StopPolicy {
	case StopPolicyAsk:
		if u.canUseWebViewSheet() {
			u.openDisconnectSheet(DisconnectIntentExit, snap.CodespaceName)
			return false
		}
		u.ctrl.RequestStopWithPolicy(true)
	case StopPolicyStop:
		u.ctrl.RequestStopWithPolicy(true)
	default:
		u.ctrl.RequestStopWithPolicy(false)
	}
	return true
}

// -----------------------------------------------------------------------------
// DWM Glass Backdrop, Theme Border Color & Win32 Utilities
// -----------------------------------------------------------------------------

// applyDWMThemeBackdrop configures Win11 immersive dark/light mode, rounded corners,
// theme-matched DWMWA_BORDER_COLOR, and Acrylic -> Mica -> solid backdrop fallback.
func applyDWMThemeBackdrop(hwnd uintptr, theme string) bool {
	if procDwmSetWindowAttribute.Find() != nil || hwnd == 0 {
		return false
	}
	isDark := NormalizeTheme(theme) != ThemeLight
	var dark int32
	var borderColor uint32
	if isDark {
		dark = 1
		borderColor = dwmBorderColorDark
	} else {
		dark = 0
		borderColor = dwmBorderColorLight
	}

	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	runtime.KeepAlive(&dark)

	corner := int32(dwmWindowCornerRound)
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaWindowCornerPreference, uintptr(unsafe.Pointer(&corner)), unsafe.Sizeof(corner))
	runtime.KeepAlive(&corner)

	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaBorderColor, uintptr(unsafe.Pointer(&borderColor)), unsafe.Sizeof(borderColor))
	runtime.KeepAlive(&borderColor)

	// Prefer Acrylic (DWMSBT_TRANSIENTWINDOW=3); fall back to Mica (2); else solid fallback.
	backdrop := int32(dwmsbtTransientWindow)
	hr, _, _ := procDwmSetWindowAttribute.Call(hwnd, dwmwaSystemBackdropType, uintptr(unsafe.Pointer(&backdrop)), unsafe.Sizeof(backdrop))
	runtime.KeepAlive(&backdrop)
	if hr != 0 {
		backdrop = int32(dwmsbtMainWindow)
		hr, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaSystemBackdropType, uintptr(unsafe.Pointer(&backdrop)), unsafe.Sizeof(backdrop))
		runtime.KeepAlive(&backdrop)
	}
	if hr == 0 && procDwmExtendFrameIntoClientArea.Find() == nil {
		margins := dwmMargins{CxLeftWidth: -1, CxRightWidth: -1, CyTopHeight: -1, CyBottomHeight: -1}
		hrExt, _, _ := procDwmExtendFrameIntoClientArea.Call(hwnd, uintptr(unsafe.Pointer(&margins)))
		runtime.KeepAlive(&margins)
		return hrExt == 0
	}
	return false
}

func queryWindowDPI(hwnd uintptr) uint32 {
	if procGetDpiForWindow.Find() == nil && hwnd != 0 {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 72 && d <= 480 {
			return uint32(d)
		}
	}
	return 96
}

func registerWindowMessageW(name string) uint32 {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(ptr)))
	runtime.KeepAlive(ptr)
	return uint32(r)
}

func findWindowW(className string) uintptr {
	ptr, err := windows.UTF16PtrFromString(className)
	if err != nil {
		return 0
	}
	h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(ptr)), 0)
	runtime.KeepAlive(ptr)
	return h
}

func copyUTF16Fixed(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		dst[0] = 0
		return
	}
	n := copy(dst[:len(dst)-1], u16)
	dst[n] = 0
}

// queryProcessGuiResources returns the current process's kernel GDI and USER handle counts via GetGuiResources.
func queryProcessGuiResources() (gdiCount uint32, userCount uint32) {
	hProc := uintptr(windows.CurrentProcess())
	g, _, _ := procGetGuiResources.Call(hProc, grGdiObjects)
	u, _, _ := procGetGuiResources.Call(hProc, grUserObjects)
	return uint32(g), uint32(u)
}

// isWindowStyleVisible reports whether hwnd currently has WS_VISIBLE set on its Win32 window style.
func isWindowStyleVisible(hwnd uintptr) bool {
	if hwnd == 0 {
		return false
	}
	style, _, _ := procGetWindowLongPtrW.Call(hwnd, gwlStyle)
	return (style & wsVisible) != 0
}

// verifyExitReLaunchAndClipboardInvariants exercises BUG-08 & BUG-09 Win32 paths deterministically
// (used by UT-49 without allocating visible windows or touching the interactive desktop clipboard).
func verifyExitReLaunchAndClipboardInvariants() error {
	// 1. Exiting winUI must ignore restoreFromTray() and wmAppShowExisting, and releaseMutex() must free hMutex.
	mName := fmt.Sprintf("Local\\NetShaperV7_UT49_%d", time.Now().UnixNano())
	mPtr, err := windows.UTF16PtrFromString(mName)
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString: %w", err)
	}
	h1, mErr := windows.CreateMutex(nil, false, mPtr)
	if mErr != nil || h1 == 0 {
		return fmt.Errorf("CreateMutex #1 failed: h=%v err=%v", h1, mErr)
	}
	u := &winUI{
		exiting: true,
		hwnd:    0x1000,
		hMutex:  h1,
	}
	u.restoreFromTray()
	if u.visible || u.timerArmed {
		u.releaseMutex()
		return fmt.Errorf("restoreFromTray mutated exiting winUI (visible=%v timer=%v)", u.visible, u.timerArmed)
	}
	u.handleMessage(0x1000, wmAppShowExisting, 0, 0)
	if u.visible || u.timerArmed {
		u.releaseMutex()
		return fmt.Errorf("wmAppShowExisting mutated exiting winUI (visible=%v timer=%v)", u.visible, u.timerArmed)
	}
	u.releaseMutex()
	if u.hMutex != 0 {
		return fmt.Errorf("releaseMutex did not clear hMutex")
	}
	h2, mErr2 := windows.CreateMutex(nil, false, mPtr)
	if h2 != 0 {
		_ = windows.CloseHandle(h2)
	}
	if errors.Is(mErr2, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("mutex still held after releaseMutex(): %v", mErr2)
	}

	// 2. Clipboard success path: passes real hwnd, closes clipboard, does NOT GlobalFree transferred hMem.
	var gotHwnd uintptr
	var freedCount, closedCount int
	const wantHwnd uintptr = 0x2468
	const fakeMem uintptr = 0x9001
	okOps := clipboardOps{
		open:   func(hw uintptr) (uintptr, error) { gotHwnd = hw; return 1, nil },
		empty:  func() (uintptr, error) { return 1, nil },
		alloc:  func(flags, bytes uintptr) (uintptr, error) { return fakeMem, nil },
		lock:   func(hm uintptr) (uintptr, error) { return 0x7000, nil },
		copy:   func(dst uintptr, src *uint16, bytes uintptr) {},
		unlock: func(hm uintptr) {},
		set:    func(format, hm uintptr) (uintptr, error) { return hm, nil },
		free:   func(hm uintptr) { freedCount++ },
		close:  func() { closedCount++ },
	}
	if err := copyTextToClipboardWithOps(wantHwnd, "127.0.0.1:1080", okOps); err != nil {
		return fmt.Errorf("clipboard success path errored: %w", err)
	}
	if gotHwnd != wantHwnd || closedCount != 1 || freedCount != 0 {
		return fmt.Errorf("clipboard success invariants violated: hwnd=0x%x closed=%d freed=%d", gotHwnd, closedCount, freedCount)
	}

	// 3. Clipboard SetClipboardData failure path: MUST call GlobalFree(hMem) (0 leak) and CloseClipboard().
	gotHwnd = 0
	freedCount = 0
	closedCount = 0
	var freedHandle uintptr
	failOps := okOps
	failOps.open = func(hw uintptr) (uintptr, error) { gotHwnd = hw; return 1, nil }
	failOps.set = func(format, hm uintptr) (uintptr, error) { return 0, errors.New("clipboard ownership denied") }
	failOps.free = func(hm uintptr) { freedCount++; freedHandle = hm }
	failOps.close = func() { closedCount++ }
	if err := copyTextToClipboardWithOps(wantHwnd, "127.0.0.1:1080", failOps); err == nil {
		return fmt.Errorf("clipboard failure path unexpectedly returned nil error")
	}
	if gotHwnd != wantHwnd || closedCount != 1 || freedCount != 1 || freedHandle != fakeMem {
		return fmt.Errorf("clipboard failure invariants violated: hwnd=0x%x closed=%d freed=%d handle=0x%x",
			gotHwnd, closedCount, freedCount, freedHandle)
	}
	return nil
}
