package main

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

func (u *winUI) updateRouting(p routeEdit) {
	if u.ctrl == nil || u.ctrl.routes == nil {
		return
	}
	if err := u.ctrl.editRoutes(p); err != nil {
		u.pushToast(err.Error(), "warn")
		return
	}
	if p.Custom != nil {
		u.postJSONToWebView(`{"type":"routing_saved"}`)
	}
	u.pushSnapshot(true)
	h := u.ctrl.routes.snapshot()
	if h.ForeignProxyFound && p.Enabled != nil && *p.Enabled {
		u.repairRouting(true)
		return
	}
	if h.IsFault {
		u.pushToast(h.HealthLabel, "warn")
	} else if p.Enabled != nil {
		u.pushToast(h.HealthLabel, "info")
	} else {
		u.pushToast("Routing settings saved", "success")
	}
}
func (u *winUI) repairRouting(restart bool) {
	if u.ctrl == nil || u.ctrl.routes == nil {
		return
	}
	consent := false
	if restart && u.ctrl.routes.snapshot().ForeignProxyFound {
		title, _ := windows.UTF16PtrFromString("Use NetShaper as the Windows proxy?")
		body, _ := windows.UTF16PtrFromString("Another proxy or setup script is active. Temporarily replace it until disconnect? NetShaper will restore it if the settings stay unchanged.")
		result, _, _ := procMessageBoxW.Call(u.hwnd, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), 0x124)
		if result != 6 {
			return
		}
		consent = true
	}
	if !restart {
		off := false
		if e := u.ctrl.editRoutes(routeEdit{Enabled: &off}); e != nil {
			u.pushToast(e.Error(), "warn")
			return
		}
	}
	err := u.ctrl.routes.repair(restart, consent)
	u.ctrl.publishSnapshotNow()
	u.pushSnapshot(true)
	if err != nil {
		u.pushToast("Proxy needs attention. Check Settings.", "warn")
		return
	}
	if restart {
		u.pushToast(u.ctrl.routes.snapshot().HealthLabel, "info")
	} else {
		u.pushToast("Windows proxy checked. Auto mode off.", "success")
	}
}
