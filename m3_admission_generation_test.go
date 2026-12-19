package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestM3Pressure(t *testing.T) {
	p := &ProxyServer{
		cfg: Config{MaxQueuedConns: 0, SemaphoreWaitTimeout: 25 * time.Second},
		sem: make(chan struct{}, 1),
	}
	p.sem <- struct{}{}
	queued, reason := p.reserveClientSlot()
	if queued || reason != "queue_full" || p.queuedConns.Load() != 0 {
		t.Fatalf("saturated zero-queue admission: queued=%v reason=%s", queued, reason)
	}
	p.cfg.MaxQueuedConns = 128
	p.sem = make(chan struct{}, 64)
	var admitted, rejected atomic.Int32
	var callers sync.WaitGroup
	for range 10000 {
		callers.Add(1)
		go func() {
			defer callers.Done()
			_, reason := p.reserveClientSlot()
			if reason == "" {
				admitted.Add(1)
			} else {
				rejected.Add(1)
			}
		}()
	}
	callers.Wait()
	if admitted.Load() != 192 || rejected.Load() != 9808 || p.queuedConns.Load() != 128 || len(p.sem) != 64 {
		t.Fatalf("incorrect admission: admitted=%d rejected=%d active=%d queued=%d",
			admitted.Load(), rejected.Load(), len(p.sem), p.queuedConns.Load())
	}
}

func TestM3Generation(t *testing.T) {
	cfg := DefaultConfig()
	w := NewTunnelInstance("tunnel-1", cfg.GHPort, cfg, SupervisorDeps{}, nil, nil, nil)
	type generationWAN interface {
		RecordWANForGen(uint64, uint64, time.Time) bool
	}
	progress, ok := any(w).(generationWAN)
	if !ok {
		t.Fatal("worker has no generation-gated progress entry point")
	}
	now := time.Now()
	gen := w.Generation()
	if !progress.RecordWANForGen(gen, 64, now) || !w.LastWANBytesAt().Equal(now) {
		t.Fatal("current progress did not preserve the monotonic timestamp")
	}
	if progress.RecordWANForGen(gen+1, 64, now.Add(time.Second)) || !w.LastWANBytesAt().Equal(now) {
		t.Fatal("other-generation progress changed worker liveness")
	}
	if !progress.RecordWANForGen(gen, 64, now.Add(-time.Hour)) || !w.LastWANBytesAt().Equal(now) {
		t.Fatal("regressed time rewound current-generation progress")
	}
	pool := NewTunnelPool(cfg, SupervisorDeps{}, nil, nil, nil)
	defer pool.Close()
	replacement := pool.workers[0]
	replacement.generation.Store(gen + 1)
	if pool.NotifyWANBytesForGen(replacement.ID(), gen, 1024) ||
		pool.NotifyDialFailureForGen(replacement.ID(), gen, errors.New("retired dial")) ||
		!replacement.LastWANBytesAt().IsZero() || replacement.AttributableOutcomeCount(now) != 0 {
		t.Fatal("retired callbacks contaminated the replacement worker")
	}
}

func TestM3OutcomeRing(t *testing.T) {
	cfg := DefaultConfig()
	w := NewTunnelInstance("tunnel-1", cfg.GHPort, cfg, SupervisorDeps{}, nil, nil, nil)
	now := time.Now()
	w.RecordAttributableOutcome(now, false, StreamErrNone)
	if w.AttributableOutcomeCount(now) != 1 || w.AttributableErrorsInWindow(now) != 1 {
		t.Fatal("initial failure was not recorded")
	}
	const attempts = 100000
	for i := 1; i < attempts; i++ {
		w.RecordAttributableOutcome(now, true, StreamErrNone)
	}
	if len(w.outcomes.buckets) != 61 || w.AttributableOutcomeCount(now) != attempts {
		t.Fatal("fixed-size outcome buckets did not account for every sample")
	}
	if got := w.AttributableOutcomeCount(now.Add(61 * time.Second)); got != 0 {
		t.Fatalf("%d outcomes remained after expiry", got)
	}
}

type m3ObservedContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *m3ObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestM3Cancel(t *testing.T) {
	p := &ProxyServer{cfg: Config{DialPaceInterval: time.Millisecond, DialTimeout: time.Second}}
	started := make(chan struct{}, 2)
	firstDone := make(chan struct{})
	p.dialUpstream = func(ctx context.Context, _, _ string) (net.Conn, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	first, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	go func() {
		defer close(firstDone)
		_, _, _, _ = p.pacedDialUpstream(first, "127.0.0.1:1")
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first dial never entered the injected dialer")
	}
	second, cancelSecond := context.WithCancel(context.Background())
	defer cancelSecond()
	ctx := &m3ObservedContext{Context: second, waiting: make(chan struct{})}
	secondDone := make(chan error, 1)
	go func() {
		_, _, _, err := p.pacedDialUpstream(ctx, "127.0.0.1:1")
		secondDone <- err
	}()
	select {
	case <-ctx.waiting:
	case <-time.After(time.Second):
		t.Fatal("second dial did not register a cancellable wait")
	}
	cancelSecond()
	select {
	case err := <-secondDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("second dial returned %v", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("canceled caller waited for a blocked dial")
	}
	cancelFirst()
	<-firstDone
}
