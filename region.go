package main

import (
	"net/netip"
	"sync"
	"time"
)

type regionScope struct {
	epoch              uint64
	origin, port, role string
}

type regionSample struct {
	tcp, tls, firstByte, cold time.Duration
	failed                    bool
}

type regionObservation struct {
	score, errorRate             float64
	samples, consecutiveFailures int
	lastSuccess                  time.Time
}

type regionChoice struct {
	entries                                  map[netip.Addr]*regionObservation
	current, challenger                      netip.Addr
	since, windowStart, holdUntil, lastProbe time.Time
	windows                                  int
}

type regionSelector struct {
	mu     sync.Mutex
	scopes map[regionScope]*regionChoice
}

func newRegionSelector() *regionSelector {
	return &regionSelector{scopes: make(map[regionScope]*regionChoice)}
}

func (s *regionSelector) Reset() {
	s.mu.Lock()
	clear(s.scopes)
	s.mu.Unlock()
}

func (s *regionSelector) Observe(scope regionScope, address netip.Addr, sample regionSample, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	choice := s.scopes[scope]
	if choice == nil {
		return
	}
	entry := choice.entries[address.Unmap()]
	if entry == nil {
		return
	}
	if sample.failed {
		entry.consecutiveFailures++
		entry.errorRate = 0.75*entry.errorRate + 0.25
		return
	}
	ms := float64(time.Millisecond)
	score := (0.25*float64(sample.tcp) + 0.25*float64(sample.tls) + 0.40*float64(sample.firstByte) + 0.10*float64(sample.cold)) / ms
	if entry.samples == 0 {
		entry.score = score
	} else {
		entry.score = 0.75*entry.score + 0.25*score
	}
	entry.samples++
	entry.lastSuccess = now
	entry.consecutiveFailures = 0
	entry.errorRate *= 0.75
}

func regionScore(entry *regionObservation) float64 {
	return entry.score + 2000*entry.errorRate
}

// Choose accepts only the currently authenticated DNS answer for this origin and role.
// Stable resolver order breaks ties, and the equivalent addresses share the same TLS identity.
func (s *regionSelector) Choose(scope regionScope, authorized []netip.Addr, now time.Time) []netip.Addr {
	if len(authorized) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	choice := s.scopes[scope]
	if choice == nil {
		if len(s.scopes) >= 128 {
			clear(s.scopes)
		}
		choice = &regionChoice{entries: make(map[netip.Addr]*regionObservation)}
		s.scopes[scope] = choice
	}
	current := make(map[netip.Addr]*regionObservation)
	order := make([]netip.Addr, 0, min(32, len(authorized)))
	for _, address := range authorized {
		address = address.Unmap()
		if _, duplicate := current[address]; duplicate || len(order) >= 32 {
			continue
		}
		entry := choice.entries[address]
		if entry == nil {
			entry = &regionObservation{}
		}
		current[address] = entry
		order = append(order, address)
	}
	choice.entries = current
	if current[choice.current] == nil {
		choice.current, choice.since = order[0], now
		choice.challenger, choice.windows = netip.Addr{}, 0
	}
	best := netip.Addr{}
	for _, address := range order {
		if address != choice.current && current[address].samples > 0 && current[address].consecutiveFailures == 0 &&
			(!best.IsValid() || regionScore(current[address]) < regionScore(current[best])) {
			best = address
		}
	}
	incumbent, alternate := current[choice.current], current[best]
	switch {
	case alternate == nil:
		choice.challenger, choice.windows = netip.Addr{}, 0
	case incumbent.consecutiveFailures >= 3:
		choice.current, choice.since, choice.holdUntil = best, now, now.Add(time.Minute)
		choice.challenger, choice.windows = netip.Addr{}, 0
	case now.Before(choice.holdUntil) || incumbent.samples < 3 || alternate.samples < 3 ||
		regionScore(alternate) > 0.80*regionScore(incumbent):
		choice.challenger, choice.windows = netip.Addr{}, 0
	case choice.challenger != best || now.Sub(choice.windowStart) > 20*time.Second:
		choice.challenger, choice.windowStart, choice.windows = best, now, 0
	case now.Sub(choice.windowStart) >= 10*time.Second &&
		!alternate.lastSuccess.Before(choice.windowStart) && !incumbent.lastSuccess.Before(choice.windowStart):
		choice.windows++
		choice.windowStart = now
		if choice.windows >= 3 && now.Sub(choice.since) >= time.Minute {
			choice.current, choice.since = best, now
			choice.challenger, choice.windows = netip.Addr{}, 0
		}
	}
	return preferRegion(order, choice.current)
}

func preferRegion(order []netip.Addr, first netip.Addr) []netip.Addr {
	for i, address := range order {
		if address == first {
			copy(order[1:i+1], order[:i])
			order[0] = first
			break
		}
	}
	return order
}

// A real new session supplies a recovery sample and uses the same permits and
// retry budget as all other bridge dials.
func (s *regionSelector) probeOrder(scope regionScope, order []netip.Addr, now time.Time) []netip.Addr {
	if len(order) < 2 {
		return order
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	choice := s.scopes[scope]
	if choice == nil || now.Before(choice.holdUntil) || now.Sub(choice.lastProbe) < 10*time.Second {
		return order
	}
	oldest := order[1]
	for _, address := range order[2:] {
		if choice.entries[address] != nil && choice.entries[oldest] != nil &&
			choice.entries[address].lastSuccess.Before(choice.entries[oldest].lastSuccess) {
			oldest = address
		}
	}
	choice.lastProbe = now
	return preferRegion(order, oldest)
}
