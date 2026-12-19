//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"
)

type fakeWinINet struct {
	v                          ProxyVector
	notices, applies, restores int
	failNotify                 bool
}

func (f *fakeWinINet) ReadVector() (ProxyVector, error) { return f.v, nil }
func (f *fakeWinINet) ApplyProxy(s, b string) error {
	f.applies++
	f.v = appliedVector(s, b)
	return nil
}
func (f *fakeWinINet) RestoreVector(v ProxyVector) error { f.restores++; f.v = v; return nil }
func (f *fakeWinINet) NotifyChanged() error {
	f.notices++
	if f.failNotify {
		f.failNotify = false
		return errors.New("notification fault")
	}
	return nil
}
func journal730(t *testing.T) (*proxyJournal, *fakeWinINet) {
	t.Helper()
	store := &fakeWinINet{v: ProxyVector{CapturedValid: true, WinINetFlags: 9, ProxyOverride: SettingValue{true, 1, "<local>"}}}
	return &proxyJournal{store: store, pid: 42, birth: 200, path: filepath.Join(t.TempDir(), "proxy_restore_state.json"), alive: func(pid uint32, b uint64) bool { return pid == 42 && b == 200 }}, store
}
func TestV730_SysProxy_ABI(t *testing.T) {
	var l internetOptionList
	a, b, off := unsafe.Sizeof(internetOption{}), unsafe.Sizeof(l), unsafe.Offsetof(l.options)
	if a != 16 || b != 32 || off != 24 {
		t.Fatal("invalid native layout")
	}
	t.Logf("option=%d list=%d pOptions=%d", a, b, off)
	pid := uint32(os.Getpid())
	birth, e := processBirth(pid)
	if e != nil || birth == 0 || !ownerAlive(pid, birth) || ownerAlive(pid, birth+1) {
		t.Fatal("process creation time")
	}
}
func TestV730_SysProxy_ReadOnly(t *testing.T) {
	v, e := ReadProxyVector()
	if e != nil || !v.CapturedValid {
		t.Fatal("read-only Windows LAN settings unavailable", e)
	}
	t.Log("WinINet option 75 and registry read succeeded (values withheld)")
}
func TestV730_SysProxy_Journal(t *testing.T) {
	for _, phase := range []string{"clean", "active", "prepared", "external", "live", "pid-reused", "rollback"} {
		t.Run(phase, func(t *testing.T) {
			j, f := journal730(t)
			original := f.v
			f.failNotify = phase == "rollback"
			applied, err := j.apply("127.0.0.1:1084", proxyBypass(true), nil)
			if phase == "rollback" {
				if err == nil || f.v != original || f.restores != 1 {
					t.Fatal("failed rollback")
				}
				return
			}
			if err != nil || f.v != applied || f.notices != 1 {
				t.Fatal("apply failed")
			}
			snap, e := j.load()
			if e != nil || snap == nil || snap.Phase != "active" || snap.Original != original {
				t.Fatal("missing journal")
			}
			switch phase {
			case "prepared":
				snap.Phase = "prepared"
				if e = j.write(*snap); e != nil {
					t.Fatal(e)
				}
			case "external":
				f.v.ProxyOverride.Value = "edited"
				original = f.v
			case "live":
				if ok, e := j.restore(false, ""); ok || e != nil || f.v != applied {
					t.Fatal("live owner disturbed")
				}
			case "pid-reused":
				snap.OwnerBirth--
				if e = j.write(*snap); e != nil {
					t.Fatal(e)
				}
			}
			if phase != "pid-reused" && phase != "clean" {
				j.alive = func(uint32, uint64) bool { return false }
			}
			ok, e := j.restore(phase == "clean", "")
			if e != nil || ok != (phase != "external") || f.v != original {
				t.Fatal("incorrect replay", e)
			}
			if ok, e = j.restore(false, ""); ok || e != nil || f.v != original {
				t.Fatal("double replay")
			}
			paths, _ := os.ReadDir(filepath.Dir(j.path))
			if len(paths) != 0 {
				t.Fatal("dirty files")
			}
		})
	}
}
func TestV730_SysProxy_ForeignAndRepair(t *testing.T) {
	j, f := journal730(t)
	const addr = "127.0.0.1:1084"
	f.v.WinINetFlags = 7
	f.v.ProxyEnable = SettingValue{true, 4, "1"}
	f.v.ProxyServer = SettingValue{true, 1, "127.0.0.1:10809"}
	f.v.AutoConfigURL = SettingValue{true, 2, "https://config.invalid/proxy.pac"}
	f.v.EffectivePAC = f.v.AutoConfigURL.Value
	original := f.v
	if _, e := j.apply(addr, proxyBypass(false), nil); !errors.Is(e, errForeign) || f.applies != 0 {
		t.Fatal("unapproved takeover")
	}
	stale := original
	stale.WinINetFlags = 3
	if _, e := j.apply(addr, proxyBypass(false), &stale); !errors.Is(e, errForeign) {
		t.Fatal("stale consent")
	}
	if _, e := j.apply(addr, proxyBypass(false), &original); e != nil {
		t.Fatal(e)
	}
	if ok, e := j.restore(true, addr); !ok || e != nil || f.v != original {
		t.Fatal("foreign state lost")
	}
	if ok, _ := j.restore(true, addr); ok || f.v != original {
		t.Fatal("blind repair")
	}
	f.v = appliedVector(proxyServer(addr), proxyBypass(false))
	if ok, e := j.restore(true, addr); !ok || e != nil || f.v.ProxyEnable.Value != "0" {
		t.Fatal("stuck proxy")
	}
	if e := os.WriteFile(j.path, []byte("{bad"), 0600); e != nil {
		t.Fatal(e)
	}
	unchanged := f.v
	if _, e := j.restore(true, addr); !errors.Is(e, errInvalidJournal) || f.v != unchanged {
		t.Fatal("corrupt journal")
	}
}
func TestV730_SysProxy_HealthTransitions(t *testing.T) {
	j, f := journal730(t)
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.HTTPPortExplicit = true
	occupied, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	cfg.HTTPPort = uint16(occupied.Addr().(*net.TCPAddr).Port)
	r := newRoutingController(cfg, UIConfig{}, j, nil)
	s := &Supervisor{cfg: cfg}
	addr := cfg.LocalAddr()
	s.boundAddrPtr.Store(&addr)
	state := StateHealthy
	s.stateShadow.Store(&state)
	check := func(want ProxyHealthCode) {
		t.Helper()
		if v := r.snapshot(); v.HealthCode != want {
			t.Fatalf("got %s want %s", v.HealthCode, want)
		}
	}
	r.attach(s)
	defer r.detach(s)
	check(ProxyHealthFaultPortBusy)
	occupied.Close()
	if e = r.repair(true, false); e != nil {
		t.Fatal(e)
	}
	check(ProxyHealthReadyManual)
	settings, _ := (UIConfig{}).routes(cfg)
	settings.DesiredMode = ProxyModeSystemProxy
	p, _ := compilePolicy(settings)
	r.update(settings, p, true)
	check(ProxyHealthActiveSysProxy)
	offline := StateDegraded
	s.stateShadow.Store(&offline)
	waitUntil(t, time.Second, "offline", func() bool { return r.snapshot().HealthCode == ProxyHealthDegradedUp })
	s.stateShadow.Store(&state)
	r.mu.Lock()
	r.listener.ln.Close()
	r.mu.Unlock()
	waitUntil(t, time.Second, "listener fault", func() bool { return r.snapshot().HealthCode == ProxyHealthFaultListener })
	if e = r.repair(true, false); e != nil {
		t.Fatal(e)
	}
	check(ProxyHealthActiveSysProxy)
	r.mu.Lock()
	f.v.ProxyOverride.Value = "changed"
	external := f.v
	r.mu.Unlock()
	waitUntil(t, time.Second, "drift", func() bool { return r.snapshot().HealthCode == ProxyHealthFaultWinINet })
	r.detach(s)
	if f.v != external {
		t.Fatal("external edit overwritten")
	}
}
func TestV730_SysProxy_RapidToggles(t *testing.T) {
	j, f := journal730(t)
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	r := newRoutingController(cfg, UIConfig{}, j, nil)
	s := &Supervisor{cfg: cfg}
	state := StateHealthy
	s.stateShadow.Store(&state)
	addr := cfg.LocalAddr()
	s.boundAddrPtr.Store(&addr)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	settings := DefaultRoutingSettings()
	settings.HTTPPort = uint16(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	r.settings = settings
	p, _ := compilePolicy(settings)
	initial := f.v
	r.attach(s)
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			next := settings
			if i%2 == 0 {
				next.DesiredMode = ProxyModeSystemProxy
			}
			r.update(next, p, true)
		}()
	}
	r.detach(s)
	wg.Wait()
	if f.v != initial || r.snapshot().WinINetOwned || r.snapshot().ListenerAlive {
		t.Fatal("late rearm")
	}
}
