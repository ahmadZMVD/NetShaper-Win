package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestM9Region(t *testing.T) {
	now := time.Now()
	scope := regionScope{origin: "app.example", port: "443", role: "relay"}
	a := netip.MustParseAddr("8.8.8.8")
	b := netip.MustParseAddr("9.9.9.9")
	selector := newRegionSelector()
	if got := selector.Choose(scope, []netip.Addr{a, b, a}, now); len(got) != 2 || got[0] != a {
		t.Fatalf("initial candidates = %v", got)
	}
	wrong := regionScope{origin: scope.origin, port: scope.port, role: "api"}
	for range 3 {
		selector.Observe(scope, a, regionSample{firstByte: 250 * time.Millisecond}, now)
		selector.Observe(scope, b, regionSample{firstByte: 202500 * time.Microsecond}, now)
		selector.Observe(wrong, b, regionSample{firstByte: time.Millisecond}, now)
	}
	for window := 1; window <= 6; window++ {
		if got := selector.Choose(scope, []netip.Addr{a, b}, now.Add(time.Duration(window)*10*time.Second)); got[0] != a {
			t.Fatalf("19%% jitter switched at window %d", window)
		}
	}
	now = now.Add(time.Minute)
	for range 8 {
		selector.Observe(scope, b, regionSample{firstByte: 100 * time.Millisecond}, now)
	}
	for window := 0; window <= 3; window++ {
		at := now.Add(time.Duration(window) * 10 * time.Second)
		selector.Observe(scope, a, regionSample{firstByte: 250 * time.Millisecond}, at)
		selector.Observe(scope, b, regionSample{firstByte: 100 * time.Millisecond}, at)
		got := selector.Choose(scope, []netip.Addr{a, b}, at)
		want := a
		if window == 3 {
			want = b
		}
		if got[0] != want {
			t.Fatalf("window %d picked %v, want %v", window, got, want)
		}
	}
}

func TestM9Brownout(t *testing.T) {
	scope := regionScope{origin: "app.example", port: "443", role: "relay"}
	a := netip.MustParseAddr("8.8.8.8")
	b := netip.MustParseAddr("9.9.9.9")
	s := newRegionSelector()
	now := time.Now()
	s.Choose(scope, []netip.Addr{a, b}, now)
	s.Observe(scope, b, regionSample{tcp: 25 * time.Millisecond}, now)
	for range 2 {
		s.Observe(scope, a, regionSample{failed: true}, now)
	}
	if s.Choose(scope, []netip.Addr{a, b}, now)[0] != a {
		t.Fatal("early failover")
	}
	s.Observe(scope, a, regionSample{failed: true}, now)
	if s.Choose(scope, []netip.Addr{a, b}, now)[0] != b {
		t.Fatal("no failover after 3 hard failures")
	}
	if s.Choose(scope, []netip.Addr{a}, now)[0] != a {
		t.Fatal("removed address remained eligible")
	}
	s.Reset()
	if s.Choose(scope, []netip.Addr{a, b}, now)[0] != a {
		t.Fatal("epoch reset retained prior sorting")
	}
}
