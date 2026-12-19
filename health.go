package main

import (
	"sync"
	"time"
)

func freshSample(now, last time.Time, window time.Duration) bool {
	age := now.Sub(last)
	return !last.IsZero() && age >= 0 && age < window
}

type deadPeerHold struct {
	mu    sync.Mutex
	until time.Time
	next  time.Duration
}

func (h *deadPeerHold) reset() {
	h.mu.Lock()
	h.until = time.Time{}
	h.next = 0
	h.mu.Unlock()
}

func (h *deadPeerHold) confirm(now, servingSince time.Time, misses int, progress, independentWitness bool) bool {
	if misses < 3 || progress || !independentWitness || now.Sub(servingSince) < 30*time.Second {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Before(h.until) {
		return false
	}
	if h.next == 0 {
		h.next = 15 * time.Second
	}
	h.until = now.Add(h.next)
	h.next = min(120*time.Second, 2*h.next)
	return true
}

func (p *TunnelPool) hasHealthyUnderlay(now time.Time) bool {
	interval := p.cfg.UnderlayProbeInterval
	if interval <= 0 {
		interval = DefaultUnderlayProbeInterval
	}
	return p.underlayConsecFails.Load() == 0 && p.UnderlayBaselineMS() <= 800 &&
		freshSample(now, p.underlayLastOK.Time(), 2*interval)
}
