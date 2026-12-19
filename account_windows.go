package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"unsafe"
)

func openDevicePage() error {
	verb, _ := windows.UTF16PtrFromString("open")
	page, _ := windows.UTF16PtrFromString("https://github.com/login/device")
	ret, _, _ := modShell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(page)), 0, 0, 1)
	if ret <= 32 {
		return errors.New("could not open the sign-in page")
	}
	return nil
}
