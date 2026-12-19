package main

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"sync"
)

var localJournal = sync.OnceValue(func() *proxyJournal {
	dir, e := os.UserConfigDir()
	if e != nil {
		return nil
	}
	pid := uint32(os.Getpid())
	birth, e := processBirth(pid)
	if e != nil || birth == 0 {
		return nil
	}
	// Serialize recovery across processes, including startup before the UI mutex.
	lock := func() (func(), error) {
		folder := filepath.Join(dir, "NetShaper")
		if e := os.MkdirAll(folder, 0700); e != nil {
			return nil, e
		}
		p, e := windows.UTF16PtrFromString(filepath.Join(folder, "proxy_restore.lock"))
		if e != nil {
			return nil, e
		}
		h, e := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if e != nil {
			return nil, e
		}
		return func() { windows.CloseHandle(h) }, nil
	}
	return &proxyJournal{exclusive: lock, store: nativeProxyStore{}, path: filepath.Join(dir, "NetShaper", "proxy_restore_state.json"), pid: pid, birth: birth, alive: ownerAlive}
})

func platformJournal() *proxyJournal { return localJournal() }
func RestoreDirtyNetworkStateIfPresent() (bool, error) {
	j := platformJournal()
	if j == nil {
		return false, errInvalidJournal
	}
	return j.restore(false, "")
}
