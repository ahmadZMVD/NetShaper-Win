package main

import (
	"errors"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	wininetDLL               = windows.NewLazySystemDLL("wininet.dll")
	procInternetQueryOptionW = wininetDLL.NewProc("InternetQueryOptionW")
	procInternetSetOptionW   = wininetDLL.NewProc("InternetSetOptionW")
	freeInternetString       = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	internetOptionPerConnection = 75
	internetSettings            = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

// The DWORD and string pointer share the same native union. The list has two
// adjacent DWORDs after the connection pointer (offsets 16 and 20 on x64).
type internetOption struct {
	id    uint32
	value uint64
}
type internetOptionList struct {
	size          uint32
	connection    *uint16
	count, failed uint32
	options       *internetOption
}
type nativeProxyStore struct{}

func optionList(opt *[4]internetOption) internetOptionList {
	for i := range opt {
		opt[i].id = uint32(i + 1)
	}
	return internetOptionList{size: uint32(unsafe.Sizeof(internetOptionList{})), count: 4, options: &opt[0]}
}
func rawProxyValues(v *ProxyVector, write bool) error {
	access := uint32(registry.QUERY_VALUE)
	if write {
		access |= registry.SET_VALUE
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettings, access)
	if err != nil {
		return err
	}
	defer k.Close()
	for i, item := range []*SettingValue{&v.ProxyEnable, &v.ProxyServer, &v.ProxyOverride, &v.AutoConfigURL} {
		name := []string{"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"}[i]
		if write {
			switch {
			case !item.Present:
				err = k.DeleteValue(name)
				if errors.Is(err, registry.ErrNotExist) {
					err = nil
				}
			case i == 0 && item.Kind == registry.DWORD:
				var n uint64
				n, err = strconv.ParseUint(item.Value, 10, 32)
				if err == nil {
					err = k.SetDWordValue(name, uint32(n))
				}
			case i != 0 && item.Kind == registry.SZ:
				err = k.SetStringValue(name, item.Value)
			case i != 0 && item.Kind == registry.EXPAND_SZ:
				err = k.SetExpandStringValue(name, item.Value)
			default:
				return errors.New("unsupported proxy value")
			}
			if err != nil {
				return err
			}
			continue
		}
		_, kind, e := k.GetValue(name, nil)
		if errors.Is(e, registry.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		item.Present = true
		item.Kind = kind
		switch {
		case i == 0 && kind == registry.DWORD:
			var n uint64
			n, _, err = k.GetIntegerValue(name)
			item.Value = strconv.FormatUint(n, 10)
		case i != 0 && (kind == registry.SZ || kind == registry.EXPAND_SZ):
			item.Value, _, err = k.GetStringValue(name)
		default:
			return errors.New("unsupported proxy value")
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func ReadProxyVector() (ProxyVector, error) {
	var v ProxyVector
	var opt [4]internetOption
	list := optionList(&opt)
	size := list.size
	ok, _, err := procInternetQueryOptionW.Call(0, internetOptionPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return v, err
	}
	v.WinINetFlags = uint32(opt[0].value)
	for i, target := range []*string{&v.EffectiveServer, &v.EffectiveBypass, &v.EffectivePAC} {
		ptr := *(**uint16)(unsafe.Pointer(&opt[i+1].value))
		if ptr != nil {
			*target = windows.UTF16PtrToString(ptr)
			freeInternetString.Call(uintptr(unsafe.Pointer(ptr)))
		}
	}
	if e := rawProxyValues(&v, false); e != nil {
		return ProxyVector{}, e
	}
	v.CapturedValid = true
	return v, nil
}
func (nativeProxyStore) ReadVector() (ProxyVector, error) { return ReadProxyVector() }
func setLAN(flags uint32, server, bypass, pac string) error {
	var opt [4]internetOption
	list := optionList(&opt)
	opt[0].value = uint64(flags)
	var keep [3]*uint16
	for i, s := range []string{server, bypass, pac} {
		ptr, e := windows.UTF16PtrFromString(s)
		if e != nil {
			return e
		}
		keep[i] = ptr
		opt[i+1].value = uint64(uintptr(unsafe.Pointer(ptr)))
	}
	ok, _, err := procInternetSetOptionW.Call(0, internetOptionPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(list.size))
	runtime.KeepAlive(keep)
	if ok == 0 {
		return err
	}
	return nil
}
func (nativeProxyStore) ApplyProxy(server, bypass string) error { return setLAN(3, server, bypass, "") }
func (nativeProxyStore) RestoreVector(v ProxyVector) error {
	if !v.CapturedValid {
		return errInvalidJournal
	}
	if e := setLAN(v.WinINetFlags, v.EffectiveServer, v.EffectiveBypass, v.EffectivePAC); e != nil {
		return e
	}
	return rawProxyValues(&v, true)
}
func (nativeProxyStore) NotifyChanged() error {
	var result error
	for _, n := range []uintptr{39, 95, 37} {
		ok, _, err := procInternetSetOptionW.Call(0, n, 0, 0)
		if ok == 0 {
			result = errors.Join(result, err)
		}
	}
	return result
}
func processBirth(pid uint32) (uint64, error) {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return 0, e
	}
	defer windows.CloseHandle(h)
	var birth, exit, k, u windows.Filetime
	if e = windows.GetProcessTimes(h, &birth, &exit, &k, &u); e != nil {
		return 0, e
	}
	if exit.LowDateTime|exit.HighDateTime != 0 {
		return 0, nil
	}
	return uint64(birth.HighDateTime)<<32 | uint64(birth.LowDateTime), nil
}
func ownerAlive(pid uint32, birth uint64) bool {
	b, e := processBirth(pid)
	if e != nil {
		return !errors.Is(e, windows.ERROR_INVALID_PARAMETER)
	}
	return b == birth
}
