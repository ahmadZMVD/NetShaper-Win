//go:build windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ErrWebView2Missing is returned when neither Microsoft Edge WebView2 Runtime nor WebView2Loader.dll is available.
var ErrWebView2Missing = errors.New("Microsoft Edge WebView2 Runtime not found")

const (
	webViewVirtualOrigin = "https://netshaper.local/"
	webViewHomeURL       = "https://netshaper.local/index.html"

	wv2EdgeClientGUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

	sOK          uintptr = 0x00000000
	eNoInterface uintptr = 0x80004002
	ePointer     uintptr = 0x80004003
	eNotImpl     uintptr = 0x80004001
)

// Exact verified COM IIDs from Microsoft WebView2 SDK (WebView2.h).
var (
	iidIUnknown        = winGUID{0x00000000, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidController2     = winGUID{0xC979903E, 0xD4CA, 0x4228, [8]byte{0x92, 0xEB, 0x47, 0xEE, 0x3F, 0xA9, 0x6E, 0xAB}}
	iidWebView2_3      = winGUID{0xA0D6DF20, 0x3B92, 0x416D, [8]byte{0xAA, 0x0C, 0x43, 0x7A, 0x9C, 0x72, 0x78, 0x57}}
	iidSettings3       = winGUID{0xFDB5AB74, 0xAF33, 0x4854, [8]byte{0x84, 0xF0, 0x0A, 0x63, 0x1D, 0xEB, 0x5E, 0xBA}}
	iidSettings5       = winGUID{0x183E7052, 0x1D03, 0x43A0, [8]byte{0xAB, 0x99, 0x98, 0xE0, 0x43, 0xB6, 0x6B, 0x39}}
	iidSettings6       = winGUID{0x11CB3ACD, 0x9BC8, 0x43B8, [8]byte{0x83, 0xBF, 0xF4, 0x07, 0x53, 0x71, 0x4F, 0x87}}
	iidEnvCompleted    = winGUID{0x4E8A3389, 0xC9D8, 0x4BD2, [8]byte{0xB6, 0xB5, 0x12, 0x4F, 0xEE, 0x6C, 0xC1, 0x4D}}
	iidCtrlCompleted   = winGUID{0x6C4819F3, 0xC9B7, 0x4260, [8]byte{0x81, 0x27, 0xC9, 0xF5, 0xBD, 0xE7, 0xF6, 0x8C}}
	iidWebMsgHandler   = winGUID{0x57213F19, 0x00E6, 0x49FA, [8]byte{0x8E, 0x07, 0x89, 0x8E, 0xA0, 0x1E, 0xCB, 0xD2}}
	iidWebResHandler   = winGUID{0xAB00B74C, 0x15F1, 0x4646, [8]byte{0x80, 0xE8, 0xE7, 0x63, 0x41, 0xD2, 0x5D, 0x71}}
	iidProcFailHandler = winGUID{0x79E0AEA4, 0x990B, 0x42D9, [8]byte{0xAA, 0x1D, 0x0F, 0xCC, 0x2E, 0x5B, 0xC7, 0xF1}}
	iidNewWinHandler   = winGUID{0xD4C185FE, 0xC81C, 0x4989, [8]byte{0x97, 0xAF, 0x2D, 0x3F, 0xA7, 0xAB, 0x56, 0x51}}
	iidSuspendHandler  = winGUID{0x00F206A7, 0x9D17, 0x4605, [8]byte{0x91, 0xF6, 0x4E, 0x8E, 0x4D, 0xE1, 0x92, 0xE3}}
)

var (
	modOle32   = windows.NewLazySystemDLL("ole32.dll")
	modShlwapi = windows.NewLazySystemDLL("shlwapi.dll")

	procCoInitializeEx    = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize    = modOle32.NewProc("CoUninitialize")
	procCoTaskMemFree     = modOle32.NewProc("CoTaskMemFree")
	procSHCreateMemStream = modShlwapi.NewProc("SHCreateMemStream")
	procLstrlenW          = modKernelUI.NewProc("lstrlenW")
)

// readPtrAt reads a pointer-sized word from addr using RtlMoveMemory (zero unsafe.Pointer(uintptr) casts).
func readPtrAt(addr uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	var out uintptr
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&out)), addr, unsafe.Sizeof(out))
	return out
}

// writePtrAt writes a pointer-sized word to addr using RtlMoveMemory (zero unsafe.Pointer(uintptr) casts).
func writePtrAt(addr uintptr, val uintptr) {
	if addr == 0 {
		return
	}
	_, _, _ = procRtlMoveMemory.Call(addr, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
}

// readGUIDAt copies a 16-byte GUID from addr into a Go value using RtlMoveMemory.
func readGUIDAt(addr uintptr) winGUID {
	var g winGUID
	if addr == 0 {
		return g
	}
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&g)), addr, unsafe.Sizeof(g))
	return g
}

// readUTF16FromPtr copies a NUL-terminated UTF-16 string from ptr without unsafe.Pointer(uintptr).
func readUTF16FromPtr(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	n, _, _ := procLstrlenW.Call(ptr)
	if n == 0 || n > 1<<20 {
		return ""
	}
	buf := make([]uint16, n)
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, n*2)
	s := windows.UTF16ToString(buf)
	runtime.KeepAlive(buf)
	return s
}

func coTaskMemFree(ptr uintptr) {
	if ptr != 0 {
		_, _, _ = procCoTaskMemFree.Call(ptr)
	}
}

// comCall invokes COM vtable[slot] on obj with up to 9 arguments using a stack-allocated [10]uintptr array.
func comCall(obj uintptr, slot int, args ...uintptr) uintptr {
	if obj == 0 {
		return ePointer
	}
	vtbl := readPtrAt(obj)
	if vtbl == 0 {
		return ePointer
	}
	fn := readPtrAt(vtbl + uintptr(slot)*unsafe.Sizeof(uintptr(0)))
	if fn == 0 {
		return eNotImpl
	}
	var callArgs [10]uintptr
	callArgs[0] = obj
	n := len(args)
	if n > 9 {
		n = 9
	}
	for i := 0; i < n; i++ {
		callArgs[i+1] = args[i]
	}
	hr, _, _ := syscall.SyscallN(fn, callArgs[:1+n]...)
	return hr
}

func comQueryInterface(obj uintptr, iid *winGUID) uintptr {
	if obj == 0 || iid == nil {
		return 0
	}
	var out uintptr
	hr := comCall(obj, 0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(iid)
	if int32(hr) < 0 {
		return 0
	}
	return out
}

func comRelease(obj uintptr) {
	if obj != 0 {
		_ = comCall(obj, 2)
	}
}

// comVtable matches the 4-slot layout of all WebView2 completion/event handler COM interfaces.
type comVtable struct {
	QueryInterface uintptr
	AddRef         uintptr
	Release        uintptr
	Invoke         uintptr
}

// comCallbackObj is a GC-pinned COM callback object stored as a value field on webViewHost.
type comCallbackObj struct {
	vtable   *comVtable
	iid      winGUID
	refCount atomic.Int32
	invoke   func(arg1, arg2 uintptr) uintptr
	selfAddr uintptr
}

var (
	// Package-level callback thunks allocated once per process (never leaked per window/recovery).
	globalComCallbackVtable = comVtable{
		QueryInterface: windows.NewCallback(comCallbackQI),
		AddRef:         windows.NewCallback(comCallbackAddRef),
		Release:        windows.NewCallback(comCallbackRelease),
		Invoke:         windows.NewCallback(comCallbackInvoke),
	}

	comObjMu  sync.RWMutex
	comObjMap = make(map[uintptr]*comCallbackObj, 16)
)

func lookupComObj(this uintptr) *comCallbackObj {
	comObjMu.RLock()
	obj := comObjMap[this]
	comObjMu.RUnlock()
	return obj
}

func comCallbackQI(this, riid, ppvObject uintptr) uintptr {
	if ppvObject == 0 {
		return ePointer
	}
	obj := lookupComObj(this)
	if obj == nil || riid == 0 {
		writePtrAt(ppvObject, 0)
		return eNoInterface
	}
	got := readGUIDAt(riid)
	if got == iidIUnknown || got == obj.iid {
		obj.refCount.Add(1)
		writePtrAt(ppvObject, this)
		return sOK
	}
	writePtrAt(ppvObject, 0)
	return eNoInterface
}

func comCallbackAddRef(this uintptr) uintptr {
	if obj := lookupComObj(this); obj != nil {
		return uintptr(obj.refCount.Add(1))
	}
	return 1
}

func comCallbackRelease(this uintptr) uintptr {
	if obj := lookupComObj(this); obj != nil {
		n := obj.refCount.Add(-1)
		if n < 0 {
			return 0
		}
		return uintptr(n)
	}
	return 0
}

func comCallbackInvoke(this, arg1, arg2 uintptr) uintptr {
	if obj := lookupComObj(this); obj != nil && obj.invoke != nil {
		return obj.invoke(arg1, arg2)
	}
	return sOK
}

func (c *comCallbackObj) init(iid winGUID, fn func(arg1, arg2 uintptr) uintptr) uintptr {
	c.vtable = &globalComCallbackVtable
	c.iid = iid
	c.refCount.Store(1)
	c.invoke = fn
	addr := uintptr(unsafe.Pointer(c))
	c.selfAddr = addr
	comObjMu.Lock()
	comObjMap[addr] = c
	comObjMu.Unlock()
	return addr
}

func (c *comCallbackObj) unregister() {
	if c.selfAddr != 0 {
		comObjMu.Lock()
		delete(comObjMap, c.selfAddr)
		comObjMu.Unlock()
		c.selfAddr = 0
	}
	c.invoke = nil
}

// resolveWebView2UserDataDir returns a per-user writable WebView2 profile path under %LOCALAPPDATA%
// (falling back to os.UserCacheDir -> os.TempDir; NEVER beside the executable).
func resolveWebView2UserDataDir() string {
	if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
		return filepath.Join(base, "NetShaper", "WebView2")
	}
	if base, err := os.UserCacheDir(); err == nil && strings.TrimSpace(base) != "" {
		return filepath.Join(base, "NetShaper", "WebView2")
	}
	return filepath.Join(os.TempDir(), "NetShaper", "WebView2")
}

// discoverEmbeddedWebViewDLL locates EmbeddedBrowserWebView.dll via env override or read-only registry lookup.
func discoverEmbeddedWebViewDLL() string {
	checkCandidate := func(p string) string {
		if p == "" {
			return ""
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
		return ""
	}

	if envDir := strings.TrimSpace(os.Getenv("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER")); envDir != "" {
		for _, cand := range []string{
			filepath.Join(envDir, "EBWebView", "x64", "EmbeddedBrowserWebView.dll"),
			filepath.Join(envDir, "EmbeddedBrowserWebView.dll"),
		} {
			if found := checkCandidate(cand); found != "" {
				return found
			}
		}
	}

	type regTarget struct {
		root registry.Key
		path string
	}
	targets := []regTarget{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + wv2EdgeClientGUID},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + wv2EdgeClientGUID},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + wv2EdgeClientGUID},
	}

	var installBases []string
	for _, envVar := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
			installBases = append(installBases, filepath.Join(v, "Microsoft", "EdgeWebView", "Application"))
		}
	}

	for _, t := range targets {
		k, err := registry.OpenKey(t.root, t.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		pv, _, _ := k.GetStringValue("pv")
		loc, _, _ := k.GetStringValue("location")
		_ = k.Close()

		pv = strings.TrimSpace(pv)
		loc = strings.TrimSpace(loc)
		if loc != "" {
			for _, cand := range []string{
				filepath.Join(loc, "EBWebView", "x64", "EmbeddedBrowserWebView.dll"),
				filepath.Join(loc, pv, "EBWebView", "x64", "EmbeddedBrowserWebView.dll"),
			} {
				if found := checkCandidate(cand); found != "" {
					return found
				}
			}
		}
		if pv != "" && pv != "0.0.0.0" {
			for _, base := range installBases {
				cand := filepath.Join(base, pv, "EBWebView", "x64", "EmbeddedBrowserWebView.dll")
				if found := checkCandidate(cand); found != "" {
					return found
				}
			}
		}
	}
	return ""
}

// resolveVirtualHostAsset enforces the strict https://netshaper.local/ virtual-host firewall
// and serves embedded ui_assets/* files with zero network egress.
func resolveVirtualHostAsset(uri string) (statusCode int32, statusPhrase string, contentType string, body []byte) {
	if !strings.HasPrefix(uri, webViewVirtualOrigin) {
		return 403, "Forbidden", "text/plain; charset=utf-8", []byte("Forbidden")
	}
	rel := strings.TrimPrefix(uri, webViewVirtualOrigin)
	if idx := strings.IndexAny(rel, "?#"); idx >= 0 {
		rel = rel[:idx]
	}
	if strings.Contains(rel, "\\") || strings.Contains(rel, "..") {
		return 403, "Forbidden", "text/plain; charset=utf-8", []byte("Forbidden")
	}
	cleaned := path.Clean("/" + rel)
	if strings.Contains(cleaned, "..") {
		return 403, "Forbidden", "text/plain; charset=utf-8", []byte("Forbidden")
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" || trimmed == "." {
		trimmed = "index.html"
	}
	assetPath := "ui_assets/" + trimmed
	data, err := fs.ReadFile(uiAssetsFS, assetPath)
	if err != nil {
		return 404, "Not Found", "text/plain; charset=utf-8", []byte("Not Found")
	}
	ct := contentTypeForAsset(trimmed)
	return 200, "OK", ct, data
}

func contentTypeForAsset(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

// packWebView2Color packs (a, r, g, b) into the Windows x64 COREWEBVIEW2_COLOR 4-byte register value.
func packWebView2Color(a, r, g, b byte) uint32 {
	return uint32(a) | (uint32(r) << 8) | (uint32(g) << 16) | (uint32(b) << 24)
}

// webViewHost owns all COM interfaces and the 7 GC-pinned comCallbackObj structs for one WebView2 instance.
type webViewHost struct {
	hwnd        uintptr
	env         uintptr
	controller  uintptr
	controller2 uintptr
	webview     uintptr
	webview3    uintptr
	initialURL  string
	bgColor     uint32
	closed      bool
	ready       bool
	suspended   bool

	onReady         func()
	onMessage       func(jsonStr string)
	onProcessFailed func(kind uint32)

	// 7 GC-pinned COM callback objects stored directly on webViewHost (owned by activeWinUI).
	cbEnvCompleted  comCallbackObj
	cbCtrlCompleted comCallbackObj
	cbWebMsg        comCallbackObj
	cbWebRes        comCallbackObj
	cbProcFail      comCallbackObj
	cbNewWin        comCallbackObj
	cbSuspend       comCallbackObj
}

func newWebViewHost(hwnd uintptr, initialURL string, bgColor uint32, onReady func(), onMessage func(string), onProcessFailed func(uint32)) *webViewHost {
	if initialURL == "" {
		initialURL = webViewHomeURL
	}
	return &webViewHost{
		hwnd:            hwnd,
		initialURL:      initialURL,
		bgColor:         bgColor,
		onReady:         onReady,
		onMessage:       onMessage,
		onProcessFailed: onProcessFailed,
	}
}

// Start discovers the WebView2 runtime and initiates async environment -> controller -> navigation startup.
func (w *webViewHost) Start() error {
	userDataDir := resolveWebView2UserDataDir()
	_ = os.MkdirAll(userDataDir, 0o700)
	userDataPtr, err := windows.UTF16PtrFromString(userDataDir)
	if err != nil {
		return err
	}

	envHandlerPtr := w.cbEnvCompleted.init(iidEnvCompleted, w.handleEnvCompleted)

	if dllPath := discoverEmbeddedWebViewDLL(); dllPath != "" {
		dll := windows.NewLazyDLL(dllPath)
		proc := dll.NewProc("CreateWebViewEnvironmentWithOptionsInternal")
		if proc.Find() == nil {
			hr, _, _ := proc.Call(
				1, // checkRunningInstance
				0, // runtimeType (0 = installed)
				uintptr(unsafe.Pointer(userDataPtr)),
				0, // environmentOptions
				envHandlerPtr,
			)
			runtime.KeepAlive(userDataPtr)
			if int32(hr) >= 0 {
				return nil
			}
			return fmt.Errorf("CreateWebViewEnvironmentWithOptionsInternal failed: 0x%08x", uint32(hr))
		}
	}

	loader := windows.NewLazyDLL("WebView2Loader.dll")
	procLoader := loader.NewProc("CreateCoreWebView2EnvironmentWithOptions")
	if procLoader.Find() == nil {
		hr, _, _ := procLoader.Call(
			0,
			uintptr(unsafe.Pointer(userDataPtr)),
			0,
			envHandlerPtr,
		)
		runtime.KeepAlive(userDataPtr)
		if int32(hr) >= 0 {
			return nil
		}
		return fmt.Errorf("CreateCoreWebView2EnvironmentWithOptions failed: 0x%08x", uint32(hr))
	}

	runtime.KeepAlive(userDataPtr)
	w.cbEnvCompleted.unregister()
	return ErrWebView2Missing
}

func (w *webViewHost) handleEnvCompleted(hrCode, envPtr uintptr) uintptr {
	if w.closed || int32(hrCode) < 0 || envPtr == 0 {
		return sOK
	}
	// AddRef environment so we can call CreateWebResourceResponse on every intercepted request.
	_ = comCall(envPtr, 1)
	w.env = envPtr

	ctrlHandlerPtr := w.cbCtrlCompleted.init(iidCtrlCompleted, w.handleCtrlCompleted)
	// Environment [3] CreateCoreWebView2Controller(HWND, handler)
	_ = comCall(w.env, 3, w.hwnd, ctrlHandlerPtr)
	return sOK
}

func (w *webViewHost) handleCtrlCompleted(hrCode, ctrlPtr uintptr) uintptr {
	if w.closed || int32(hrCode) < 0 || ctrlPtr == 0 {
		return sOK
	}
	// AddRef controller for our lifetime.
	_ = comCall(ctrlPtr, 1)
	w.controller = ctrlPtr
	w.controller2 = comQueryInterface(ctrlPtr, &iidController2)

	// Apply transparent or solid fallback background color BEFORE first paint.
	if w.controller2 != 0 {
		// Controller2 [27] put_DefaultBackgroundColor(COREWEBVIEW2_COLOR)
		_ = comCall(w.controller2, 27, uintptr(w.bgColor))
	}

	// Controller [25] get_CoreWebView2(&webview)
	var wvPtr uintptr
	if hr := comCall(w.controller, 25, uintptr(unsafe.Pointer(&wvPtr))); int32(hr) < 0 || wvPtr == 0 {
		return sOK
	}
	w.webview = wvPtr
	w.webview3 = comQueryInterface(wvPtr, &iidWebView2_3)

	w.configureSettings()
	w.wireEventHandlers()

	// Size WebView2 to full client rect and mark visible.
	var rc winRect
	_, _, _ = procGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&rc)))
	w.PutBounds(rc)
	w.SetVisible(true)

	// Navigate to virtual host root with initial theme & glass parameters.
	navURL := w.initialURL
	if navURL == "" {
		navURL = webViewHomeURL
	}
	if urlPtr, err := windows.UTF16PtrFromString(navURL); err == nil {
		// WebView2 [5] Navigate(uri)
		_ = comCall(w.webview, 5, uintptr(unsafe.Pointer(urlPtr)))
		runtime.KeepAlive(urlPtr)
	}

	w.ready = true
	if w.onReady != nil {
		w.onReady()
	}
	return sOK
}

func (w *webViewHost) configureSettings() {
	if w.webview == 0 {
		return
	}
	// WebView2 [3] get_Settings(&settings)
	var settings uintptr
	if hr := comCall(w.webview, 3, uintptr(unsafe.Pointer(&settings))); int32(hr) < 0 || settings == 0 {
		return
	}
	defer comRelease(settings)

	// Hardened desktop surface settings:
	// Settings [10] put_IsStatusBarEnabled(0)
	// Settings [12] put_AreDevToolsEnabled(0)
	// Settings [14] put_AreDefaultContextMenusEnabled(0)
	// Settings [18] put_IsZoomControlEnabled(0)
	// Settings [20] put_IsBuiltInErrorPageEnabled(0)
	_ = comCall(settings, 10, 0)
	_ = comCall(settings, 12, 0)
	_ = comCall(settings, 14, 0)
	_ = comCall(settings, 18, 0)
	_ = comCall(settings, 20, 0)

	if s3 := comQueryInterface(settings, &iidSettings3); s3 != 0 {
		// Settings3 [24] put_AreBrowserAcceleratorKeysEnabled(0)
		_ = comCall(s3, 24, 0)
		comRelease(s3)
	}
	if s5 := comQueryInterface(settings, &iidSettings5); s5 != 0 {
		// Settings5 [30] put_IsPinchZoomEnabled(0)
		_ = comCall(s5, 30, 0)
		comRelease(s5)
	}
	if s6 := comQueryInterface(settings, &iidSettings6); s6 != 0 {
		// Settings6 [32] put_IsSwipeNavigationEnabled(0)
		_ = comCall(s6, 32, 0)
		comRelease(s6)
	}
}

func (w *webViewHost) wireEventHandlers() {
	if w.webview == 0 {
		return
	}
	var token int64

	// CRITICAL FIREWALL: Wildcard "*" filter intercepts 100% of resource requests.
	if starPtr, err := windows.UTF16PtrFromString("*"); err == nil {
		// WebView2 [57] AddWebResourceRequestedFilter("*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL=0)
		_ = comCall(w.webview, 57, uintptr(unsafe.Pointer(starPtr)), 0)
		runtime.KeepAlive(starPtr)
	}

	resPtr := w.cbWebRes.init(iidWebResHandler, w.handleWebResourceRequested)
	// WebView2 [55] add_WebResourceRequested
	_ = comCall(w.webview, 55, resPtr, uintptr(unsafe.Pointer(&token)))

	msgPtr := w.cbWebMsg.init(iidWebMsgHandler, w.handleWebMessageReceived)
	// WebView2 [34] add_WebMessageReceived
	_ = comCall(w.webview, 34, msgPtr, uintptr(unsafe.Pointer(&token)))

	pfPtr := w.cbProcFail.init(iidProcFailHandler, w.handleProcessFailed)
	// WebView2 [25] add_ProcessFailed
	_ = comCall(w.webview, 25, pfPtr, uintptr(unsafe.Pointer(&token)))

	nwPtr := w.cbNewWin.init(iidNewWinHandler, w.handleNewWindowRequested)
	// WebView2 [44] add_NewWindowRequested
	_ = comCall(w.webview, 44, nwPtr, uintptr(unsafe.Pointer(&token)))

	// Pre-initialize TrySuspend completion handler so zero allocations happen during tray hide.
	w.cbSuspend.init(iidSuspendHandler, w.handleTrySuspendCompleted)
}

func (w *webViewHost) handleWebResourceRequested(_, args uintptr) uintptr {
	if w.closed || args == 0 || w.env == 0 {
		return sOK
	}
	var req uintptr
	if hr := comCall(args, 3, uintptr(unsafe.Pointer(&req))); int32(hr) < 0 || req == 0 {
		return sOK
	}
	defer comRelease(req)

	var uriPtr uintptr
	if hr := comCall(req, 3, uintptr(unsafe.Pointer(&uriPtr))); int32(hr) < 0 || uriPtr == 0 {
		return sOK
	}
	uri := readUTF16FromPtr(uriPtr)
	coTaskMemFree(uriPtr)

	statusCode, statusPhrase, contentType, body := resolveVirtualHostAsset(uri)

	var stream uintptr
	if len(body) > 0 {
		stream, _, _ = procSHCreateMemStream.Call(uintptr(unsafe.Pointer(&body[0])), uintptr(len(body)))
		runtime.KeepAlive(body)
	} else {
		stream, _, _ = procSHCreateMemStream.Call(0, 0)
	}

	headers := "Content-Type: " + contentType + "\r\nAccess-Control-Allow-Origin: https://netshaper.local\r\nCache-Control: no-store"
	phrasePtr, _ := windows.UTF16PtrFromString(statusPhrase)
	headersPtr, _ := windows.UTF16PtrFromString(headers)

	var resp uintptr
	// Environment [4] CreateWebResourceResponse(IStream*, int statusCode, LPCWSTR reasonPhrase, LPCWSTR headers, ICoreWebView2WebResourceResponse**)
	hr := comCall(
		w.env,
		4,
		stream,
		uintptr(statusCode),
		uintptr(unsafe.Pointer(phrasePtr)),
		uintptr(unsafe.Pointer(headersPtr)),
		uintptr(unsafe.Pointer(&resp)),
	)
	runtime.KeepAlive(phrasePtr)
	runtime.KeepAlive(headersPtr)

	if int32(hr) >= 0 && resp != 0 {
		// WebResourceRequestedEventArgs [5] put_Response(resp)
		_ = comCall(args, 5, resp)
	}
	comRelease(resp)
	comRelease(stream)
	return sOK
}

func (w *webViewHost) handleWebMessageReceived(_, args uintptr) uintptr {
	if w.closed || args == 0 {
		return sOK
	}
	var jsonPtr uintptr
	// WebMessageReceivedEventArgs [4] get_WebMessageAsJson(&jsonPtr)
	if hr := comCall(args, 4, uintptr(unsafe.Pointer(&jsonPtr))); int32(hr) < 0 || jsonPtr == 0 {
		return sOK
	}
	msg := readUTF16FromPtr(jsonPtr)
	coTaskMemFree(jsonPtr)
	if w.onMessage != nil && msg != "" {
		w.onMessage(msg)
	}
	return sOK
}

func (w *webViewHost) handleProcessFailed(_, args uintptr) uintptr {
	if w.closed {
		return sOK
	}
	var kind uint32
	if args != 0 {
		_ = comCall(args, 3, uintptr(unsafe.Pointer(&kind)))
	}
	if w.onProcessFailed != nil {
		w.onProcessFailed(kind)
	}
	return sOK
}

func (w *webViewHost) handleNewWindowRequested(_, args uintptr) uintptr {
	if args != 0 {
		// Block all popups / target=_blank navigations unconditionally.
		_ = comCall(args, 6, 1) // put_Handled(TRUE)
	}
	return sOK
}

func (w *webViewHost) handleTrySuspendCompleted(hrCode, isSuccessful uintptr) uintptr {
	if !w.closed && int32(hrCode) >= 0 && isSuccessful != 0 {
		w.suspended = true
	}
	return sOK
}

// PutBounds resizes the WebView2 controller to rc (16-byte RECT passed by hidden pointer on Win64).
func (w *webViewHost) PutBounds(rc winRect) {
	if w == nil || w.closed || w.controller == 0 {
		return
	}
	// Controller [6] put_Bounds(&winRect)
	_ = comCall(w.controller, 6, uintptr(unsafe.Pointer(&rc)))
	runtime.KeepAlive(&rc)
}

// SetVisible shows or hides the WebView2 controller surface.
func (w *webViewHost) SetVisible(visible bool) {
	if w == nil || w.closed || w.controller == 0 {
		return
	}
	var v uintptr
	if visible {
		v = 1
	}
	// Controller [4] put_IsVisible(BOOL)
	_ = comCall(w.controller, 4, v)
}

// SetBackgroundColor updates Controller2 default background color (used when switching glass/fallback theme).
func (w *webViewHost) SetBackgroundColor(packedARGB uint32) {
	if w == nil || w.closed {
		return
	}
	w.bgColor = packedARGB
	if w.controller2 != 0 {
		_ = comCall(w.controller2, 27, uintptr(packedARGB))
	}
}

// NotifyParentWindowPositionChanged keeps WebView2 popups/hit-testing aligned on WM_MOVE.
func (w *webViewHost) NotifyParentWindowPositionChanged() {
	if w == nil || w.closed || w.controller == 0 {
		return
	}
	// Controller [23] NotifyParentWindowPositionChanged()
	_ = comCall(w.controller, 23)
}

// PostWebMessageAsJson sends a JSON payload to window.chrome.webview listeners.
func (w *webViewHost) PostWebMessageAsJson(jsonStr string) error {
	if w == nil || w.closed || w.webview == 0 || jsonStr == "" {
		return nil
	}
	ptr, err := windows.UTF16PtrFromString(jsonStr)
	if err != nil {
		return err
	}
	// WebView2 [32] PostWebMessageAsJson(LPCWSTR)
	hr := comCall(w.webview, 32, uintptr(unsafe.Pointer(ptr)))
	runtime.KeepAlive(ptr)
	if int32(hr) < 0 {
		return fmt.Errorf("PostWebMessageAsJson failed: 0x%08x", uint32(hr))
	}
	return nil
}

// TrySuspend asks Chromium to freeze renderer JS timers and trim working set while hidden in tray.
func (w *webViewHost) TrySuspend() {
	if w == nil || w.closed || w.webview3 == 0 {
		return
	}
	if w.cbSuspend.selfAddr == 0 {
		w.cbSuspend.init(iidSuspendHandler, w.handleTrySuspendCompleted)
	}
	// WebView2_3 [68] TrySuspend(handler)
	_ = comCall(w.webview3, 68, w.cbSuspend.selfAddr)
	w.suspended = true
}

// Resume wakes a suspended WebView2 renderer before restoring the window.
func (w *webViewHost) Resume() {
	if w == nil || w.closed || w.webview3 == 0 {
		return
	}
	// WebView2_3 [69] Resume()
	_ = comCall(w.webview3, 69)
	w.suspended = false
}

// Close deterministically tears down the WebView2 controller and releases all COM references.
func (w *webViewHost) Close() {
	if w == nil || w.closed {
		return
	}
	w.closed = true
	w.ready = false
	w.suspended = false

	if w.controller != 0 {
		// Controller [24] Close()
		_ = comCall(w.controller, 24)
	}

	comRelease(w.webview3)
	w.webview3 = 0
	comRelease(w.webview)
	w.webview = 0
	comRelease(w.controller2)
	w.controller2 = 0
	comRelease(w.controller)
	w.controller = 0
	comRelease(w.env)
	w.env = 0

	w.cbEnvCompleted.unregister()
	w.cbCtrlCompleted.unregister()
	w.cbWebMsg.unregister()
	w.cbWebRes.unregister()
	w.cbProcFail.unregister()
	w.cbNewWin.unregister()
	w.cbSuspend.unregister()
}
