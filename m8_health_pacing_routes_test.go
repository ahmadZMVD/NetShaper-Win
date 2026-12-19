package main

import (
	"bytes"
	"context"
	"math"
	"testing"
	"time"
)

func TestM8Health(t *testing.T) {
	for _, state := range []TunnelState{TunnelHealthy, TunnelDegraded} {
		t.Run(string(state), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.RoutingProfile, cfg.PoolSize = "sticky", 3
			p := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
			defer p.baseCancel()
			p.SetUnderlayBaselineMS(150)
			for _, w := range p.workers {
				w.setState(TunnelHealthy)
				w.SetEWMARTT(180 * time.Millisecond)
			}
			target := p.workers[0]
			target.activeStreams.Store(1)
			target.setState(state)
			target.SetEWMARTT(5181 * time.Millisecond)
			base := time.Now()
			for second := range 32 {
				now := base.Add(time.Duration(second) * time.Second)
				target.RecordWANForGen(target.Generation(), 1400, now)
				target.RecordProbeSuccess(now)
				if got := p.CheckSlowLaneEviction(now); got != 0 {
					t.Fatalf("live worker evicted at %ds", second)
				}
			}
			if !target.IsSlowLaneDegraded() {
				t.Fatal("underlay was healthy and congested worker was not soft-diverted")
			}
		})
	}
}

func TestM8HealthConfirmation(t *testing.T) {
	var hold deadPeerHold
	start := time.Now()
	now := start.Add(30 * time.Second)
	if hold.confirm(now, start, 2, false, true) ||
		hold.confirm(now, start, 3, true, true) ||
		hold.confirm(now, start, 3, false, false) ||
		hold.confirm(now.Add(-time.Second), start, 3, false, true) {
		t.Fatal("accepted an uncorroborated or premature recovery")
	}
	if !hold.confirm(now, start, 3, false, true) ||
		hold.confirm(now.Add(14*time.Second), start, 3, false, true) ||
		!hold.confirm(now.Add(15*time.Second), start, 3, false, true) ||
		hold.confirm(now.Add(44*time.Second), start, 3, false, true) {
		t.Fatal("cooldown did not hold at 15s then 30s")
	}
}

type m8Recorder struct {
	bytes.Buffer
	largest int
}

func (r *m8Recorder) Write(p []byte) (int, error) {
	r.largest = max(r.largest, len(p))
	return r.Buffer.Write(p)
}

func TestM8Pacing(t *testing.T) {
	payload := bytes.Repeat([]byte("exact payload"), 2048)
	for _, pressure := range []bool{false, true} {
		var dst m8Recorder
		pacer := new(uploadPacer)
		start := time.Now()
		writer := uploadWriter{ctx: t.Context(), dst: &dst, pressure: func() bool { return pressure }, pacer: pacer}
		n, err := writer.Write(payload)
		if n != len(payload) || err != nil || !bytes.Equal(payload, dst.Bytes()) {
			t.Fatalf("pressure=%t wrote %d with %v", pressure, n, err)
		}
		if pressure && (dst.largest > maxUploadChunk || time.Since(start) < 100*time.Millisecond) {
			t.Fatalf("pressured upload chunk=%d took %s", dst.largest, time.Since(start))
		}
		if !pressure && dst.largest != len(payload) {
			t.Fatal("clean upload was split")
		}
	}
}

func TestM8Routes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize, cfg.RoutingProfile = 3, "balanced"
	p := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer p.baseCancel()
	p.SetUnderlayBaselineMS(120)
	for i, w := range p.workers {
		w.setState(TunnelHealthy)
		w.SetEWMARTT(time.Duration(200+120*i) * time.Millisecond)
	}
	const draws = 60_000
	counts := make(map[string]int)
	for range draws {
		lease, err := p.AcquireEndpoint(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		counts[lease.TunnelID]++
		lease.Release()
	}
	for index, want := range []float64{2.0 / 3, 1.0 / 3, 0} {
		actual := float64(counts[p.workers[index].ID()]) / draws
		if math.Abs(actual-want) > 0.02 {
			t.Fatalf("rank %d got %.3f want %.3f", index+1, actual, want)
		}
	}
}
