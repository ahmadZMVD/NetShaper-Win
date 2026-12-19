package main

import (
	"container/list"
	"context"
	"io"
	"sync"
	"time"
)

const (
	maxUploadChunk              = 1420
	interactiveUploadChunk      = 256
	fallbackUplinkBitsPerSecond = 1_000_000
)

type uploadPacer struct {
	mu                     sync.Mutex
	queue                  [2]list.List
	changed                chan struct{}
	last                   time.Time
	credit                 float64
	consecutiveInteractive int
}

func (p *uploadPacer) signal() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// grant uses a shared byte budget, with a bounded run of interactive grants
// whenever a bulk writer is waiting.
func (p *uploadPacer) grant(ctx context.Context, bytes, bitsPerSecond int) error {
	const bulk, interactive = 0, 1
	class := bulk
	if bytes <= interactiveUploadChunk {
		class = interactive
	}
	rate := 0.9 * float64(bitsPerSecond) / 8
	capacity := float64(min(16384, bitsPerSecond/100))
	p.mu.Lock()
	if p.changed == nil {
		p.changed = make(chan struct{})
		p.last = time.Now()
		p.credit = capacity
	}
	element := p.queue[class].PushBack(bytes)
	defer func() {
		p.queue[class].Remove(element)
		p.signal()
		p.mu.Unlock()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		p.credit = min(capacity, p.credit+rate*now.Sub(p.last).Seconds())
		p.last = now
		next := bulk
		if p.queue[interactive].Len() > 0 && (p.queue[bulk].Len() == 0 || p.consecutiveInteractive < 8) {
			next = interactive
		}
		var timer *time.Timer
		var ready <-chan time.Time
		if class == next && p.queue[class].Front() == element {
			if p.credit >= float64(bytes) {
				p.credit -= float64(bytes)
				if class == bulk {
					p.consecutiveInteractive = 0
				} else {
					p.consecutiveInteractive = min(8, p.consecutiveInteractive+1)
				}
				return nil
			}
			wait := time.Duration((float64(bytes) - p.credit) / rate * float64(time.Second))
			timer = time.NewTimer(max(wait, time.Microsecond))
			ready = timer.C
		}
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		case <-ready:
		}
		if timer != nil {
			timer.Stop()
		}
		p.mu.Lock()
	}
}

// Measure successful unpaced deliveries across the proxy. Feeding paced
// traffic back into this estimate would ratchet the rate down each window.
type uplinkEstimator struct {
	mu    sync.Mutex
	start time.Time
	bytes int64
	bps   int
}

func (u *uplinkEstimator) observe(now time.Time, n int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	elapsed := now.Sub(u.start)
	if u.start.IsZero() || elapsed > 2*time.Second {
		u.start = now
		u.bytes = 0
		return
	}
	u.bytes += int64(n)
	if elapsed < 250*time.Millisecond {
		return
	}
	sample := min(50_000_000, max(fallbackUplinkBitsPerSecond, int(float64(u.bytes)*8/elapsed.Seconds())))
	if u.bps == 0 {
		u.bps = sample
	} else {
		u.bps = (3*u.bps + sample) / 4
	}
	u.start = now
	u.bytes = 0
}
func (u *uplinkEstimator) rateBitsPerSecond() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return max(fallbackUplinkBitsPerSecond, u.bps)
}

type uploadWriter struct {
	ctx      context.Context
	dst      io.Writer
	pressure func() bool
	pacer    *uploadPacer
	uplink   *uplinkEstimator
}

func (w uploadWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		pressured := w.pressure()
		if pressured {
			chunk = p[:min(maxUploadChunk, len(p))]
			rate := fallbackUplinkBitsPerSecond
			if w.uplink != nil {
				rate = w.uplink.rateBitsPerSecond()
			}
			if err := w.pacer.grant(w.ctx, len(chunk), rate); err != nil {
				return total, err
			}
		}
		n, err := w.dst.Write(chunk)
		if !pressured && err == nil && n > 0 && w.uplink != nil {
			w.uplink.observe(time.Now(), n)
		}
		total += n
		if err == nil && n != len(chunk) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return total, err
		}
		p = p[n:]
	}
	return total, nil
}
