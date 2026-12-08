//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf16"
)

type vec2 struct {
	x, y float64
}

type rgb struct {
	r, g, b float64
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}

func lerpRGB(a, b rgb, t float64) rgb {
	return rgb{
		r: lerp(a.r, b.r, t),
		g: lerp(a.g, b.g, t),
		b: lerp(a.b, b.b, t),
	}
}

func blendOver(dst, src rgb, alpha float64) rgb {
	if alpha <= 0 {
		return dst
	}
	if alpha >= 1 {
		return src
	}
	return rgb{
		r: dst.r*(1-alpha) + src.r*alpha,
		g: dst.g*(1-alpha) + src.g*alpha,
		b: dst.b*(1-alpha) + src.b*alpha,
	}
}

func evalCubicBezier(p0, p1, p2, p3 vec2, t float64) vec2 {
	u := 1.0 - t
	u2 := u * u
	u3 := u2 * u
	t2 := t * t
	t3 := t2 * t
	return vec2{
		x: u3*p0.x + 3*u2*t*p1.x + 3*u*t2*p2.x + t3*p3.x,
		y: u3*p0.y + 3*u2*t*p1.y + 3*u*t2*p2.y + t3*p3.y,
	}
}

func sampleCubicBezier(p0, p1, p2, p3 vec2, segments int) []vec2 {
	pts := make([]vec2, segments+1)
	for i := 0; i <= segments; i++ {
		t := float64(i) / float64(segments)
		pts[i] = evalCubicBezier(p0, p1, p2, p3, t)
	}
	return pts
}

func polylineDistAndT(pts []vec2, x, y float64) (float64, float64) {
	n := len(pts) - 1
	minDistSq := math.MaxFloat64
	bestT := 0.0
	for i := 0; i < n; i++ {
		a := pts[i]
		b := pts[i+1]
		abx := b.x - a.x
		aby := b.y - a.y
		lenSq := abx*abx + aby*aby
		s := 0.0
		if lenSq > 1e-18 {
			s = clamp(((x-a.x)*abx+(y-a.y)*aby)/lenSq, 0.0, 1.0)
		}
		cx := a.x + s*abx
		cy := a.y + s*aby
		dx := x - cx
		dy := y - cy
		dSq := dx*dx + dy*dy
		if dSq < minDistSq {
			minDistSq = dSq
			bestT = (float64(i) + s) / float64(n)
		}
	}
	return math.Sqrt(minDistSq), bestT
}

func renderAppIcon(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	const (
		squircleR = 0.44
		squircleP = 4.6
		invP      = 1.0 / squircleP
		segments  = 48
	)

	// Precompute 48 piecewise linear segments for both cubic Beziers.
	primaryPts := sampleCubicBezier(
		vec2{0.23, 0.61},
		vec2{0.42, 0.61},
		vec2{0.48, 0.35},
		vec2{0.76, 0.35},
		segments,
	)
	secondaryPts := sampleCubicBezier(
		vec2{0.26, 0.74},
		vec2{0.46, 0.74},
		vec2{0.54, 0.52},
		vec2{0.74, 0.52},
		segments,
	)

	primaryStrokeR := 0.072
	secondaryStrokeR := 0.048
	nodeR := 0.062
	if size <= 24 {
		primaryStrokeR = 0.082
		secondaryStrokeR = 0.056
		nodeR = 0.072
	}

	colTop := rgb{30.0 / 255.0, 36.0 / 255.0, 51.0 / 255.0}        // #1E2433
	colBot := rgb{13.0 / 255.0, 16.0 / 255.0, 23.0 / 255.0}        // #0D1017
	colWhite := rgb{1.0, 1.0, 1.0}                                 // #FFFFFF
	colEmerald := rgb{48.0 / 255.0, 209.0 / 255.0, 88.0 / 255.0}   // #30D158
	colEmeraldHi := rgb{92.0 / 255.0, 230.0 / 255.0, 156.0 / 255.0} // #5CE69C
	colBlue := rgb{77.0 / 255.0, 163.0 / 255.0, 255.0 / 255.0}     // #4DA3FF
	colNode := rgb{248.0 / 255.0, 250.0 / 255.0, 252.0 / 255.0}    // #F8FAFC

	fSize := float64(size)
	// 1 subpixel AA width in squircle d-space.
	subpixelAA := 1.0 / (fSize * 4.0 * squircleR)
	const emRadSq = 0.32 * 0.32

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var sumR, sumG, sumB, sumA float64

			for sy := 0; sy < 4; sy++ {
				y := (float64(py) + (float64(sy)+0.5)/4.0) / fSize
				dyNorm := math.Abs(y-0.5) / squircleR
				dyPow := math.Pow(dyNorm, squircleP)
				ty := clamp((y-0.06)/0.88, 0.0, 1.0)
				baseGrad := lerpRGB(colTop, colBot, ty)

				sheenAlpha := 0.0
				if y < 0.24 {
					u := 1.0 - (y-0.06)/0.18
					if u > 0 {
						sheenAlpha = clamp(0.18*u*u, 0.0, 0.18)
					}
				}
				rimBaseAlpha := lerp(0.20, 0.06, ty)

				for sx := 0; sx < 4; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/4.0) / fSize
					dxNorm := math.Abs(x-0.5) / squircleR
					d := math.Pow(math.Pow(dxNorm, squircleP)+dyPow, invP)

					maskAlpha := clamp((1.0-d)/subpixelAA+0.5, 0.0, 1.0)
					if maskAlpha <= 0.0 {
						continue
					}

					// Smoked Obsidian Glass Fill.
					c := baseGrad
					if sheenAlpha > 0 {
						c = blendOver(c, colWhite, sheenAlpha)
					}

					// Radial emerald ambient reflection at (0.62, 0.42).
					ex := x - 0.62
					ey := y - 0.42
					emAlpha := 0.10 * math.Exp(-(ex*ex+ey*ey)/emRadSq)
					c = blendOver(c, colEmerald, emAlpha)

					// Crisp inner hairline rim (0.945 <= d <= 1.0).
					if d >= 0.945-subpixelAA {
						rimMask := clamp((d-0.945)/subpixelAA+0.5, 0.0, 1.0)
						c = blendOver(c, colWhite, rimBaseAlpha*rimMask)
					}

					// Secondary Parallel Wave (#4DA3FF @ 0.82 alpha).
					dist2, _ := polylineDistAndT(secondaryPts, x, y)
					a2 := clamp((secondaryStrokeR-dist2)*fSize*1.4+0.5, 0.0, 1.0) * 0.82
					if a2 > 0 {
						c = blendOver(c, colBlue, a2)
					}

					// Primary Tunnel Wave (#30D158 -> #5CE69C).
					dist1, t1 := polylineDistAndT(primaryPts, x, y)
					a1 := clamp((primaryStrokeR-dist1)*fSize*1.4+0.5, 0.0, 1.0)
					if a1 > 0 {
						waveCol := lerpRGB(colEmerald, colEmeraldHi, t1)
						c = blendOver(c, waveCol, a1)
					}

					// Egress Node Highlight at (0.76, 0.35).
					distNode := math.Hypot(x-0.76, y-0.35)
					aNode := clamp((nodeR-distNode)*fSize*1.4+0.5, 0.0, 1.0)
					if aNode > 0 {
						c = blendOver(c, colNode, aNode)
					}

					sumR += c.r * maskAlpha
					sumG += c.g * maskAlpha
					sumB += c.b * maskAlpha
					sumA += maskAlpha
				}
			}

			outA := sumA / 16.0
			if outA <= 1e-6 {
				img.SetNRGBA(px, py, color.NRGBA{0, 0, 0, 0})
			} else {
				outR := clamp(sumR/sumA, 0.0, 1.0)
				outG := clamp(sumG/sumA, 0.0, 1.0)
				outB := clamp(sumB/sumA, 0.0, 1.0)
				img.SetNRGBA(px, py, color.NRGBA{
					R: uint8(math.Round(outR * 255.0)),
					G: uint8(math.Round(outG * 255.0)),
					B: uint8(math.Round(outB * 255.0)),
					A: uint8(math.Round(clamp(outA, 0.0, 1.0) * 255.0)),
				})
			}
		}
	}

	return img
}

func encodeIconFrame(size int, img *image.NRGBA) ([]byte, error) {
	if size == 256 {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}

	maskRowStride := ((size + 31) / 32) * 4
	xorSize := size * size * 4
	andSize := maskRowStride * size
	var buf bytes.Buffer
	buf.Grow(40 + xorSize + andSize)

	// BITMAPINFOHEADER (40 bytes)
	binary.Write(&buf, binary.LittleEndian, uint32(40))                 // biSize
	binary.Write(&buf, binary.LittleEndian, int32(size))                // biWidth
	binary.Write(&buf, binary.LittleEndian, int32(size*2))              // biHeight (XOR + AND)
	binary.Write(&buf, binary.LittleEndian, uint16(1))                  // biPlanes
	binary.Write(&buf, binary.LittleEndian, uint16(32))                 // biBitCount
	binary.Write(&buf, binary.LittleEndian, uint32(0))                  // biCompression (BI_RGB)
	binary.Write(&buf, binary.LittleEndian, uint32(xorSize+andSize))    // biSizeImage
	binary.Write(&buf, binary.LittleEndian, int32(0))                   // biXPelsPerMeter
	binary.Write(&buf, binary.LittleEndian, int32(0))                   // biYPelsPerMeter
	binary.Write(&buf, binary.LittleEndian, uint32(0))                  // biClrUsed
	binary.Write(&buf, binary.LittleEndian, uint32(0))                  // biClrImportant

	// XOR pixels: 32-bit BGRA, bottom-up.
	for y := size - 1; y >= 0; y-- {
		for x := 0; x < size; x++ {
			c := img.NRGBAAt(x, y)
			buf.WriteByte(c.B)
			buf.WriteByte(c.G)
			buf.WriteByte(c.R)
			buf.WriteByte(c.A)
		}
	}

	// 1-bit monochrome AND mask, bottom-up.
	row := make([]byte, maskRowStride)
	for y := size - 1; y >= 0; y-- {
		for i := range row {
			row[i] = 0
		}
		for x := 0; x < size; x++ {
			if img.NRGBAAt(x, y).A < 128 {
				row[x/8] |= 1 << uint(7-(x%8))
			}
		}
		buf.Write(row)
	}

	return buf.Bytes(), nil
}

type iconFrame struct {
	size    int
	payload []byte
	entry12 [12]byte // first 12 bytes of ICONDIRENTRY
}

func buildICO(sizes []int) ([]byte, []iconFrame, error) {
	frames := make([]iconFrame, len(sizes))
	for i, sz := range sizes {
		img := renderAppIcon(sz)
		payload, err := encodeIconFrame(sz, img)
		if err != nil {
			return nil, nil, fmt.Errorf("encode frame %d: %w", sz, err)
		}
		var e12 [12]byte
		if sz < 256 {
			e12[0] = uint8(sz)
			e12[1] = uint8(sz)
		} else {
			e12[0] = 0
			e12[1] = 0
		}
		e12[2] = 0 // bColorCount
		e12[3] = 0 // bReserved
		binary.LittleEndian.PutUint16(e12[4:6], 1)                     // wPlanes
		binary.LittleEndian.PutUint16(e12[6:8], 32)                    // wBitCount
		binary.LittleEndian.PutUint32(e12[8:12], uint32(len(payload))) // dwBytesInRes
		frames[i] = iconFrame{
			size:    sz,
			payload: payload,
			entry12: e12,
		}
	}

	var ico bytes.Buffer
	// ICONDIR (6 bytes)
	binary.Write(&ico, binary.LittleEndian, uint16(0))
	binary.Write(&ico, binary.LittleEndian, uint16(1))
	binary.Write(&ico, binary.LittleEndian, uint16(len(frames)))

	offset := uint32(6 + len(frames)*16)
	for _, f := range frames {
		ico.Write(f.entry12[:])
		binary.Write(&ico, binary.LittleEndian, offset)
		offset += uint32(len(f.payload))
	}
	for _, f := range frames {
		ico.Write(f.payload)
	}

	return ico.Bytes(), frames, nil
}

func buildGroupIcon(frames []iconFrame) []byte {
	var buf bytes.Buffer
	// GRPICONDIR (6 bytes)
	binary.Write(&buf, binary.LittleEndian, uint16(0))
	binary.Write(&buf, binary.LittleEndian, uint16(1))
	binary.Write(&buf, binary.LittleEndian, uint16(len(frames)))

	// GRPICONDIRENTRY (14 bytes each)
	for i, f := range frames {
		buf.Write(f.entry12[:])
		binary.Write(&buf, binary.LittleEndian, uint16(i+1))
	}
	return buf.Bytes()
}

func encodeUTF16Z(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	u16 = append(u16, 0)
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildVersionBlock(key string, wType uint16, wValueLength uint16, value []byte, children [][]byte) []byte {
	var buf bytes.Buffer
	// Placeholder for wLength
	binary.Write(&buf, binary.LittleEndian, uint16(0))
	binary.Write(&buf, binary.LittleEndian, wValueLength)
	binary.Write(&buf, binary.LittleEndian, wType)
	buf.Write(encodeUTF16Z(key))
	if len(value) > 0 || len(children) > 0 {
		pad4(&buf)
	}
	if len(value) > 0 {
		buf.Write(value)
	}
	for _, child := range children {
		pad4(&buf)
		buf.Write(child)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func buildVersionInfo() []byte {
	// VS_FIXEDFILEINFO (52 bytes)
	var ffi bytes.Buffer
	binary.Write(&ffi, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00070000)) // dwFileVersionMS (7.0)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwFileVersionLS (0.0)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00070000)) // dwProductVersionMS (7.0)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwProductVersionLS (0.0)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x0000003F)) // dwFileFlagsMask
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwFileFlags
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00040004)) // dwFileOS (VOS_NT_WINDOWS32)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000001)) // dwFileType (VFT_APP)
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwFileSubtype
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwFileDateMS
	binary.Write(&ffi, binary.LittleEndian, uint32(0x00000000)) // dwFileDateLS

	kvPairs := [][2]string{
		{"CompanyName", "NetShaper"},
		{"FileDescription", "NetShaper"},
		{"FileVersion", "7.0.0.0"},
		{"InternalName", "NetShaper"},
		{"OriginalFilename", "NetShaper.exe"},
		{"ProductName", "NetShaper"},
		{"ProductVersion", "7.0.0.0"},
	}

	stringBlocks := make([][]byte, 0, len(kvPairs))
	for _, kv := range kvPairs {
		valBytes := encodeUTF16Z(kv[1])
		// For String structures, wValueLength is in UTF-16 words (including null terminator).
		valWords := uint16(len(valBytes) / 2)
		stringBlocks = append(stringBlocks, buildVersionBlock(kv[0], 1, valWords, valBytes, nil))
	}

	stringTable := buildVersionBlock("040904B0", 1, 0, nil, stringBlocks)
	stringFileInfo := buildVersionBlock("StringFileInfo", 1, 0, nil, [][]byte{stringTable})

	var transVal bytes.Buffer
	binary.Write(&transVal, binary.LittleEndian, uint16(0x0409))
	binary.Write(&transVal, binary.LittleEndian, uint16(0x04B0))
	varBlock := buildVersionBlock("Translation", 0, uint16(transVal.Len()), transVal.Bytes(), nil)
	varFileInfo := buildVersionBlock("VarFileInfo", 0, 0, nil, [][]byte{varBlock})

	return buildVersionBlock("VS_VERSION_INFO", 0, uint16(ffi.Len()), ffi.Bytes(), [][]byte{
		stringFileInfo,
		varFileInfo,
	})
}

func buildManifest() []byte {
	const xmlManifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="7.0.0.0" processorArchitecture="amd64" name="NetShaper.Desktop.v7" type="win32"/>
  <description>NetShaper</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
`
	return []byte(xmlManifest)
}

type rsrcItem struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func buildCOFFSyso(items []rsrcItem) []byte {
	// Sort strictly ascending by (resType, resID, langID).
	sorted := make([]rsrcItem, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].resType != sorted[j].resType {
			return sorted[i].resType < sorted[j].resType
		}
		if sorted[i].resID != sorted[j].resID {
			return sorted[i].resID < sorted[j].resID
		}
		return sorted[i].langID < sorted[j].langID
	})

	// Build 3-level tree: Type -> ID -> Lang.
	type langNode struct {
		langID          uint32
		data            []byte
		dataEntryOffset uint32
		payloadOffset   uint32
	}
	type idNode struct {
		resID     uint32
		langs     []*langNode
		dirOffset uint32
	}
	type typeNode struct {
		resType   uint32
		ids       []*idNode
		dirOffset uint32
	}

	var types []*typeNode
	for _, it := range sorted {
		var tn *typeNode
		if len(types) > 0 && types[len(types)-1].resType == it.resType {
			tn = types[len(types)-1]
		} else {
			tn = &typeNode{resType: it.resType}
			types = append(types, tn)
		}

		var in *idNode
		if len(tn.ids) > 0 && tn.ids[len(tn.ids)-1].resID == it.resID {
			in = tn.ids[len(tn.ids)-1]
		} else {
			in = &idNode{resID: it.resID}
			tn.ids = append(tn.ids, in)
		}

		in.langs = append(in.langs, &langNode{
			langID: it.langID,
			data:   it.data,
		})
	}

	// Calculate offsets within .rsrc section.
	// Level 1: root Type directory.
	cursor := uint32(16 + len(types)*8)

	// Level 2: ID directories.
	for _, tn := range types {
		tn.dirOffset = cursor
		cursor += uint32(16 + len(tn.ids)*8)
	}

	// Level 3: Language directories.
	for _, tn := range types {
		for _, in := range tn.ids {
			in.dirOffset = cursor
			cursor += uint32(16 + len(in.langs)*8)
		}
	}

	// IMAGE_RESOURCE_DATA_ENTRY table.
	var leaves []*langNode
	for _, tn := range types {
		for _, in := range tn.ids {
			for _, ln := range in.langs {
				ln.dataEntryOffset = cursor
				cursor += 16
				leaves = append(leaves, ln)
			}
		}
	}

	// Raw payloads (4-byte aligned).
	for _, ln := range leaves {
		if cursor%4 != 0 {
			cursor += 4 - (cursor % 4)
		}
		ln.payloadOffset = cursor
		cursor += uint32(len(ln.data))
	}
	if cursor%4 != 0 {
		cursor += 4 - (cursor % 4)
	}

	// Emit .rsrc section bytes.
	var rsrc bytes.Buffer
	rsrc.Grow(int(cursor))

	writeDirHeader := func(numIDs int) {
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))      // Characteristics
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))      // TimeDateStamp
		binary.Write(&rsrc, binary.LittleEndian, uint16(0))      // MajorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0))      // MinorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0))      // NumberOfNamedEntries
		binary.Write(&rsrc, binary.LittleEndian, uint16(numIDs)) // NumberOfIdEntries
	}

	// Level 1 directory.
	writeDirHeader(len(types))
	for _, tn := range types {
		binary.Write(&rsrc, binary.LittleEndian, tn.resType)
		binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|tn.dirOffset)
	}

	// Level 2 directories.
	for _, tn := range types {
		writeDirHeader(len(tn.ids))
		for _, in := range tn.ids {
			binary.Write(&rsrc, binary.LittleEndian, in.resID)
			binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000)|in.dirOffset)
		}
	}

	// Level 3 directories.
	for _, tn := range types {
		for _, in := range tn.ids {
			writeDirHeader(len(in.langs))
			for _, ln := range in.langs {
				binary.Write(&rsrc, binary.LittleEndian, ln.langID)
				binary.Write(&rsrc, binary.LittleEndian, ln.dataEntryOffset)
			}
		}
	}

	// IMAGE_RESOURCE_DATA_ENTRY records.
	for _, ln := range leaves {
		binary.Write(&rsrc, binary.LittleEndian, ln.payloadOffset)    // OffsetToData (relocated via ADDR32NB)
		binary.Write(&rsrc, binary.LittleEndian, uint32(len(ln.data))) // Size
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))           // CodePage
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))           // Reserved
	}

	// Raw payloads.
	for _, ln := range leaves {
		pad4(&rsrc)
		rsrc.Write(ln.data)
	}
	pad4(&rsrc)

	rsrcBytes := rsrc.Bytes()
	numRelocs := len(leaves)

	const (
		coffHeaderSize    = 20
		sectionHeaderSize = 40
		relocSize         = 10
	)
	rawDataPtr := uint32(coffHeaderSize + sectionHeaderSize)
	relocPtr := rawDataPtr + uint32(len(rsrcBytes))
	symTablePtr := relocPtr + uint32(numRelocs*relocSize)

	var coff bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	binary.Write(&coff, binary.LittleEndian, uint16(0x8664)) // Machine: AMD64
	binary.Write(&coff, binary.LittleEndian, uint16(1))      // NumberOfSections
	binary.Write(&coff, binary.LittleEndian, uint32(0))      // TimeDateStamp
	binary.Write(&coff, binary.LittleEndian, symTablePtr)    // PointerToSymbolTable
	binary.Write(&coff, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	binary.Write(&coff, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	binary.Write(&coff, binary.LittleEndian, uint16(0))      // Characteristics

	// IMAGE_SECTION_HEADER (40 bytes)
	secName := [8]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0}
	coff.Write(secName[:])
	binary.Write(&coff, binary.LittleEndian, uint32(0))          // VirtualSize
	binary.Write(&coff, binary.LittleEndian, uint32(0))          // VirtualAddress
	binary.Write(&coff, binary.LittleEndian, uint32(len(rsrcBytes))) // SizeOfRawData
	binary.Write(&coff, binary.LittleEndian, rawDataPtr)         // PointerToRawData
	binary.Write(&coff, binary.LittleEndian, relocPtr)           // PointerToRelocations
	binary.Write(&coff, binary.LittleEndian, uint32(0))          // PointerToLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint16(numRelocs))  // NumberOfRelocations
	binary.Write(&coff, binary.LittleEndian, uint16(0))          // NumberOfLinenumbers
	binary.Write(&coff, binary.LittleEndian, uint32(0x40000040)) // Characteristics: INITIALIZED_DATA | MEM_READ

	// Section raw data (.rsrc)
	coff.Write(rsrcBytes)

	// IMAGE_RELOCATION entries (10 bytes each)
	for _, ln := range leaves {
		binary.Write(&coff, binary.LittleEndian, ln.dataEntryOffset) // VirtualAddress
		binary.Write(&coff, binary.LittleEndian, uint32(0))          // SymbolTableIndex
		binary.Write(&coff, binary.LittleEndian, uint16(0x0003))     // Type: IMAGE_REL_AMD64_ADDR32NB
	}

	// IMAGE_SYMBOL (18 bytes)
	coff.Write(secName[:])
	binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                   // StorageClass: IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                   // NumberOfAuxSymbols

	// String table (4 bytes: length 4, empty)
	binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes()
}

func main() {
	sizes := []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

	icoBytes, frames, err := buildICO(sizes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error building .ico: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll("assets", 0755); err != nil {
		fmt.Fprintf(os.Stderr, "error creating assets dir: %v\n", err)
		os.Exit(1)
	}

	icoPath := filepath.Join("assets", "netshaper.ico")
	if err := os.WriteFile(icoPath, icoBytes, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", icoPath, err)
		os.Exit(1)
	}

	const langENUS = 0x0409
	items := make([]rsrcItem, 0, len(frames)+3)
	// Type 3 (RT_ICON): IDs 1..9
	for i, f := range frames {
		items = append(items, rsrcItem{
			resType: 3,
			resID:   uint32(i + 1),
			langID:  langENUS,
			data:    f.payload,
		})
	}
	// Type 14 (RT_GROUP_ICON): ID 1
	items = append(items, rsrcItem{
		resType: 14,
		resID:   1,
		langID:  langENUS,
		data:    buildGroupIcon(frames),
	})
	// Type 16 (RT_VERSION): ID 1
	items = append(items, rsrcItem{
		resType: 16,
		resID:   1,
		langID:  langENUS,
		data:    buildVersionInfo(),
	})
	// Type 24 (RT_MANIFEST): ID 1
	items = append(items, rsrcItem{
		resType: 24,
		resID:   1,
		langID:  langENUS,
		data:    buildManifest(),
	})

	sysoBytes := buildCOFFSyso(items)
	sysoPath := "resource_windows_amd64.syso"
	if err := os.WriteFile(sysoPath, sysoBytes, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", sysoPath, err)
		os.Exit(1)
	}

	fmt.Printf("Generated %s (%d bytes, %d frames) and %s (%d bytes, %d resources)\n",
		icoPath, len(icoBytes), len(frames), sysoPath, len(sysoBytes), len(items))
}
