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

type m7PhysicalConn struct {
	net.Conn
	closeOnce sync.Once
	active    *atomic.Int64
}

func (c *m7PhysicalConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { c.active.Add(-1) })
	return err
}

func TestM7Flow(t *testing.T) {
	cfg, err := ParseConfig([]string{"--flow-adapt"})
	if err != nil || !cfg.FlowAdapt {
		t.Fatalf("flow flag did not propagate: %v", err)
	}
	g := newConcurrencyGovernor(4, true)
	defer g.Close()
	var physical, high atomic.Int64
	raw := func(context.Context, string, string) (net.Conn, error) {
		n := physical.Add(1)
		for high.Load() < n {
			current := high.Load()
			if current >= n || high.CompareAndSwap(current, n) {
				break
			}
		}
		a, b := net.Pipe()
		_ = b.Close()
		return &m7PhysicalConn{Conn: a, active: &physical}, nil
	}
	var clients sync.WaitGroup
	for i := range 100 {
		clients.Add(1)
		go func() {
			defer clients.Done()
			class := flowData
			if i%4 == 0 {
				class = flowControl
			}
			conn, err := g.dialer(class, raw)(context.Background(), "tcp", "offline")
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond)
			_ = conn.Close()
			_ = conn.Close()
		}()
	}
	clients.Wait()
	if physical.Load() != 0 || high.Load() > 4 {
		t.Fatalf("physical flows leaked or exceeded cap: live=%d peak=%d", physical.Load(), high.Load())
	}
	if active, cap, _ := g.stats(); active != 0 || cap != 4 {
		t.Fatalf("permit state active=%d cap=%d", active, cap)
	}
}

func TestM7Storm(t *testing.T) {
	g := newConcurrencyGovernor(4, true)
	now := time.Now()
	g.observe(flowWindow{at: now, active: 4, rate: 100, p95: time.Millisecond})
	g.observe(flowWindow{at: now.Add(10 * time.Second), active: 4, rate: 30, p95: 3 * time.Millisecond})
	g.observe(flowWindow{at: now.Add(20 * time.Second), active: 4, rate: 30, p95: 3 * time.Millisecond})
	if _, cap, state := g.stats(); cap != 3 || state != flowCliff {
		t.Fatalf("cliff result %d %s", cap, state)
	}

	var permits []*FlowPermit
	for _, class := range []flowClass{flowData, flowData, flowControl} {
		permit, err := g.Acquire(context.Background(), class)
		if err != nil {
			t.Fatal(err)
		}
		permits = append(permits, permit)
	}
	var waiters sync.WaitGroup
	errs := make(chan error, 12)
	for range 12 {
		waiters.Add(1)
		go func() {
			defer waiters.Done()
			_, err := g.Acquire(context.Background(), flowData)
			errs <- err
		}()
	}
	deadline := time.Now().Add(time.Second)
	for {
		g.mu.Lock()
		queued := g.queued
		g.mu.Unlock()
		if queued == 12 {
			break
		}
		if time.Now().After(deadline) {
			g.Close()
			t.Fatalf("queued=%d want 12", queued)
		}
		time.Sleep(time.Millisecond)
	}
	g.Close()
	waiters.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, errFlowClosed) {
			t.Errorf("shutdown waiter: %v", err)
		}
	}
	for _, p := range permits {
		p.Release()
	}
	if active, _, _ := g.stats(); active != 0 || g.queued != 0 {
		t.Fatalf("shutdown leaked %d permits, %d waiters", active, g.queued)
	}
}
