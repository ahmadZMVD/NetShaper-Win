package main

import (
	"context"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	readConsoleInput = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")
	peekStdinPipe    = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")
)

type stdinKeyEvent struct {
	eventType  uint16
	_          uint16
	down       uint32
	repeat     uint16
	virtualKey uint16
	scan       uint16
	character  uint16
	state      uint32
}

func watchHeadlessInput(ctx context.Context, input *os.File, quit func()) {
	if input == nil {
		return
	}
	handle := windows.Handle(input.Fd())
	kind, err := windows.GetFileType(handle)
	if err != nil {
		return
	}
	var consoleMode uint32
	console := windows.GetConsoleMode(handle, &consoleMode) == nil
	if !console && kind != windows.FILE_TYPE_PIPE && kind != windows.FILE_TYPE_DISK {
		return
	}
	var line []byte
	var bytes [256]byte
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		switch {
		case console:
			status, err := windows.WaitForSingleObject(handle, 0)
			if err != nil {
				return
			}
			if status == windows.WAIT_OBJECT_0 {
				var event stdinKeyEvent
				var count uint32
				ok, _, _ := readConsoleInput.Call(uintptr(handle), uintptr(unsafe.Pointer(&event)), 1, uintptr(unsafe.Pointer(&count)))
				if ok == 0 {
					return
				}
				if count == 1 && event.eventType == 1 && event.down != 0 && (event.character == 'q' || event.character == 'Q') {
					quit()
					return
				}
				continue
			}
		default:
			available := uint32(len(bytes))
			if kind == windows.FILE_TYPE_PIPE {
				ok, _, _ := peekStdinPipe.Call(uintptr(handle), 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
				if ok == 0 {
					return
				}
			}
			if available > 0 {
				n, err := input.Read(bytes[:min(len(bytes), int(available))])
				for _, b := range bytes[:n] {
					switch {
					case b == '\n':
						if strings.EqualFold(strings.TrimSpace(string(line)), "q") {
							quit()
							return
						}
						line = line[:0]
					case len(line) < 64:
						line = append(line, b)
					}
				}
				if err != nil {
					if strings.EqualFold(strings.TrimSpace(string(line)), "q") {
						quit()
					}
					return
				}
				continue
			}
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}
