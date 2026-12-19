package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func hello722() []byte {
	name := []byte("relay.example")
	h := append([]byte{22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3}, make([]byte, 32)...)
	h = append(h, 0, 0, 2, 19, 1, 1, 0, 0, 22, 0, 0, 0, 18, 0, 16, 0, 0, 13)
	h = append(h, name...)
	h[8] = byte(len(h) - 9)
	h[4] = byte(len(h) - 5)
	return h
}
func TestV722PartialClientHello(t *testing.T) {
	h := hello722()
	w := &m6WireRecorder{}
	c := newRecordFramingConn(t.Context(), w, FramingSplit2)
	for i, b := range h {
		n, e := c.Write([]byte{b})
		if e != nil || n != 1 || i < len(h)-1 && w.wire.Len() != 0 {
			t.Fatal(i, n, e)
		}
	}
	if !bytes.Equal(w.wire.Bytes(), h) {
		t.Fatal("lost bytes")
	}
}
func TestV722NonTLSPassthrough(t *testing.T) {
	w := &m6WireRecorder{}
	c := newRecordFramingConn(t.Context(), w, FramingSplit2)
	c.Write([]byte("X"))
	if w.wire.String() != "X" {
		t.Fatal("held non TLS")
	}
}
func TestV722DelayCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &m6WireRecorder{}
	c := newRecordFramingConn(ctx, w, FramingDelay2)
	c.onFirstWrite = func(int) { cancel() }
	n, e := c.Write(hello722())
	if n != 2 || e == nil {
		t.Fatal(n, e)
	}
}
func TestV722MultiRecordTranscript(t *testing.T) {
	for strategy, count := range map[FramingStrategy]int{"tls_rec_sni_25ms": 2, "tls_rec_1b_sni_25ms": 3} {
		w := &m6WireRecorder{}
		c := newRecordFramingConn(t.Context(), w, strategy)
		h := hello722()
		start := time.Now()
		n, e := c.Write(append(h, 42))
		if e != nil || n != len(h)+1 {
			t.Fatal(n, e)
		}
		wire := w.wire.Bytes()
		var transcript []byte
		for i := 0; i < count; i++ {
			if len(wire) < 6 || wire[0] != 22 {
				t.Fatal("missing record", i)
			}
			l := int(binary.BigEndian.Uint16(wire[3:]))
			if i == 0 && count == 3 && l != 1 {
				t.Fatal(l)
			}
			transcript = append(transcript, wire[5:5+l]...)
			wire = wire[5+l:]
		}
		if !bytes.Equal(transcript, h[5:]) || !bytes.Equal(wire, []byte{42}) || time.Since(start) < time.Duration(count-1)*24*time.Millisecond {
			t.Fatal("transcript or delay")
		}
	}
}

func TestV722SNIBounds(t *testing.T) {
	h := hello722()
	a, b, ok := LocateSNIRange(h)
	if !ok || string(h[a:b]) != "relay.example" {
		t.Fatal(a, b, ok)
	}
	for i := range h {
		if _, _, ok := LocateSNIRange(h[:i]); ok {
			t.Fatal(i)
		}
	}
	h[a-1]++
	if _, _, ok := LocateSNIRange(h); ok {
		t.Fatal("invalid length")
	}
}
func (c *m6WireRecorder) Close() error { return nil }
