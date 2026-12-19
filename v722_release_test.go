//go:build windows

package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV722PEBinaryHygiene(t *testing.T) {
	path := filepath.Join("..", "release", "NetShaper.exe")
	if _, e := os.Stat(path); os.IsNotExist(e) && os.Getenv("NETSHAPER_RELEASE_GATE") == "" {
		t.Skip("build release before binary audit")
	}
	f, e := pe.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	h, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || f.Machine != 0x8664 || h.Magic != 0x20b || h.Subsystem != 2 {
		t.Fatal("expected AMD64 PE32+ GUI")
	}
	section := func(rva uint32) []byte {
		for _, s := range f.Sections {
			if rva >= s.VirtualAddress && rva-s.VirtualAddress < s.Size {
				data, e := s.Data()
				if e != nil {
					t.Fatal(e)
				}
				return data[rva-s.VirtualAddress:]
			}
		}
		t.Fatalf("import RVA %x outside file", rva)
		return nil
	}
	dir := h.DataDirectory[1]
	if dir.VirtualAddress == 0 || dir.Size < 40 {
		t.Fatal("empty import table")
	}
	table := section(dir.VirtualAddress)
	if uint64(dir.Size) > uint64(len(table)) {
		t.Fatal("oversized import table")
	}
	table = table[:dir.Size]
	count := 0
	for len(table) >= 20 {
		d := table[:20]
		table = table[20:]
		if bytes.Equal(d, make([]byte, 20)) {
			if count == 0 {
				t.Fatal("no DLLs")
			}
			t.Logf("AMD64 PE32+ GUI, %d descriptors", count)
			return
		}
		name := section(binary.LittleEndian.Uint32(d[12:]))
		end := bytes.IndexByte(name, 0)
		if end <= 0 || end > 255 {
			t.Fatal("invalid DLL name")
		}
		dll := strings.ToLower(string(name[:end]))
		t.Log(dll)
		switch dll {
		case "kernel32.dll", "user32.dll", "advapi32.dll", "ws2_32.dll", "ntdll.dll", "shell32.dll", "gdi32.dll":
		default:
			t.Fatalf("unexpected runtime %q", dll)
		}
		count++
	}
	t.Fatal("unterminated descriptors")
}
