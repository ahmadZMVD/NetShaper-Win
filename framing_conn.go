package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"time"
)

type FramingStrategy string

const (
	FramingS15    FramingStrategy = "tls_rec_sni_25ms"
	FramingS16    FramingStrategy = "tls_rec_1b_sni_25ms"
	FramingPlain  FramingStrategy = "plain"
	FramingSplit2 FramingStrategy = "split_2b"
	FramingSplit5 FramingStrategy = "split_5b"
	FramingSplit1 FramingStrategy = "split_1b"
	FramingMulti8 FramingStrategy = "multi_chunk_8b"
	FramingDelay2 FramingStrategy = "split_2b_delay25ms"
)

// RecordFramingConn changes writes to the first TLS record without changing the byte stream.
type RecordFramingConn struct {
	net.Conn
	ctx           context.Context
	strategy      FramingStrategy
	turn          chan struct{}
	sent          atomic.Bool
	firstTLS      atomic.Bool
	initial       []byte
	recordSize    int
	written       int
	writeFailure  error
	onFirstWrite  func(int)
	onFirstRecord func()
}

func newRecordFramingConn(ctx context.Context, conn net.Conn, strategy FramingStrategy) *RecordFramingConn {
	if tcp, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = tcp.SetNoDelay(true)
	}
	return &RecordFramingConn{Conn: conn, ctx: ctx, strategy: strategy, turn: make(chan struct{}, 1)}
}

func (c *RecordFramingConn) Write(p []byte) (int, error) {
	if c.sent.Load() || len(p) == 0 {
		return c.Conn.Write(p)
	}
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	}
	if c.sent.Load() {
		return c.Conn.Write(p)
	}
	if c.writeFailure != nil {
		return 0, c.writeFailure
	}
	stop := context.AfterFunc(c.ctx, func() { _ = c.Conn.Close() })
	defer stop()
	n, err := c.writeInitial(p)
	if err != nil {
		c.writeFailure = err
	}
	return n, err
}

func (c *RecordFramingConn) writeInitial(p []byte) (int, error) {
	old := len(c.initial)
	if old < 5 {
		n := min(len(p), 5-old)
		c.initial = append(c.initial, p[:n]...)
		p = p[n:]
		h := c.initial
		if h[0] != 22 || len(h) > 1 && h[1] != 3 || len(h) > 2 && h[2] > 4 {
			return c.passthrough(old, p)
		}
		if len(h) < 5 {
			return n, nil
		}
		c.recordSize = 5 + int(binary.BigEndian.Uint16(h[3:]))
		if c.recordSize <= 5 || c.recordSize > 16389 {
			return c.passthrough(old, p)
		}
	}
	take := min(len(p), c.recordSize-len(c.initial))
	c.initial = append(c.initial, p[:take]...)
	if len(c.initial) < c.recordSize {
		return len(c.initial) - old, nil
	}
	record := c.initial
	c.initial = nil
	var n int
	var err error
	if start, end, ok := LocateSNIRange(record); ok && (c.strategy == FramingS15 || c.strategy == FramingS16) {
		cuts := []int{(start + end) / 2, len(record)}
		if c.strategy == FramingS16 {
			cuts = append([]int{6}, cuts...)
		}
		n, err = c.emitRecords(record, cuts)
	} else {
		n, err = c.writeRecord(record)
	}
	if err != nil {
		return max(0, n-old), err
	}
	c.firstTLS.Store(true)
	c.sent.Store(true)
	if c.onFirstRecord != nil {
		c.onFirstRecord()
	}
	tail, err := writeFramingBytes(c.Conn, p[take:])
	return n - old + tail, err
}

func (c *RecordFramingConn) passthrough(old int, p []byte) (int, error) {
	n, e := writeFramingBytes(c.Conn, c.initial)
	c.initial = nil
	if e != nil {
		return max(0, n-old), e
	}
	c.sent.Store(true)
	m, e := writeFramingBytes(c.Conn, p)
	return n - old + m, e
}

func (c *RecordFramingConn) pause() error {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
}

func (c *RecordFramingConn) emitRecords(record []byte, cuts []int) (int, error) {
	start := 5
	for i, end := range cuts {
		if i > 0 {
			if err := c.pause(); err != nil {
				return start, err
			}
		}
		frame := make([]byte, 5+end-start)
		copy(frame, record[:3])
		binary.BigEndian.PutUint16(frame[3:], uint16(end-start))
		copy(frame[5:], record[start:end])
		n, e := writeFramingBytes(c.Conn, frame)
		if i == 0 && n > 0 && c.onFirstWrite != nil {
			c.onFirstWrite(n)
		}
		if e != nil {
			if i == 0 {
				return n, e
			}
			return start + max(0, n-5), e
		}
		start = end
	}
	return start, nil
}

func (c *RecordFramingConn) writeRecord(p []byte) (int, error) {
	total := 0
	for len(p) > 0 && c.written < c.recordSize {
		remaining := c.recordSize - c.written
		cut := remaining
		switch c.strategy {
		case FramingSplit2, FramingDelay2:
			if c.written < 2 {
				cut = 2 - c.written
			}
		case FramingSplit5:
			if c.written < 5 {
				cut = 5 - c.written
			}
		case FramingSplit1:
			if c.written == 0 {
				cut = 1
			}
		case FramingMulti8:
			cut = 8 - c.written%8
		}
		size := min(len(p), remaining, cut)
		n, err := writeFramingBytes(c.Conn, p[:size])
		total += n
		p = p[n:]
		c.written += n
		if n > 0 && c.onFirstWrite != nil {
			c.onFirstWrite(n)
			c.onFirstWrite = nil
		}
		if err != nil {
			return total, err
		}
		if c.strategy == FramingDelay2 && c.written == 2 {
			if err := c.pause(); err != nil {
				return total, err
			}

		}
	}
	if len(p) > 0 {
		n, err := c.Conn.Write(p)
		return total + n, err
	}
	return total, nil
}

func writeFramingBytes(w io.Writer, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return total, io.ErrShortWrite
		}
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *RecordFramingConn) CloseWrite() error {
	if !c.sent.Load() && len(c.initial) > 0 && c.writeFailure == nil {
		if _, err := writeFramingBytes(c.Conn, c.initial); err != nil {
			return err
		}
		c.initial = nil
		c.sent.Store(true)
	}
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

type helloCursor struct {
	b   []byte
	bad bool
}

func (c *helloCursor) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		c.b = nil
		return nil
	}
	p := c.b[:n]
	c.b = c.b[n:]
	return p
}
func (c *helloCursor) number(n int) int {
	v := 0
	for _, b := range c.take(n) {
		v = v*256 + int(b)
	}
	return v
}
func (c *helloCursor) vector(n int) []byte { return c.take(c.number(n)) }
func (c *helloCursor) done() bool          { return !c.bad && len(c.b) == 0 }

// LocateSNIRange returns half-open offsets in one complete ClientHello record.
func LocateSNIRange(raw []byte) (int, int, bool) {
	if len(raw) < 48 || len(raw) > 16389 || raw[0] != 22 || raw[1] != 3 || raw[2] > 4 || raw[5] != 1 || int(binary.BigEndian.Uint16(raw[3:]))+5 != len(raw) {
		return 0, 0, false
	}
	c := helloCursor{b: raw[6:]}
	if c.number(3) != len(c.b) {
		return 0, 0, false
	}
	c.take(34)
	if len(c.vector(1)) > 32 {
		return 0, 0, false
	}
	if n := len(c.vector(2)); n == 0 || n%2 != 0 || len(c.vector(1)) == 0 {
		return 0, 0, false
	}
	ex := helloCursor{b: c.vector(2)}
	if !c.done() {
		return 0, 0, false
	}
	var lo, hi int
	for len(ex.b) > 0 {
		typ := ex.number(2)
		body := helloCursor{b: ex.vector(2)}
		if ex.bad {
			return 0, 0, false
		}
		if typ != 0 {
			continue
		}
		list := helloCursor{b: body.vector(2)}
		if !body.done() || lo != 0 || list.number(1) != 0 {
			return 0, 0, false
		}
		name := list.vector(2)
		if !list.done() || len(name) < 2 || len(name) > 253 {
			return 0, 0, false
		}
		hi = len(raw) - len(ex.b)
		lo = hi - len(name)
	}
	return lo, hi, lo > 0
}
