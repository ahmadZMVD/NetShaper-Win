package main

import (
	"context"
	"time"
)

func shutdownTask(closeResource func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		closeResource()
	}()
	return done
}

func waitShutdown(ctx context.Context, resources ...<-chan struct{}) bool {
	for _, done := range resources {
		select {
		case <-done:
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func (s *Supervisor) runShutdownStop(ctx context.Context) (int, string, error) {
	if err := ctx.Err(); err != nil {
		return -1, "", err
	}
	type result struct {
		code int
		out  string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, out, err := s.deps.StopCodespace(ctx, s.cfg)
		done <- result{code, out, err}
	}()
	select {
	case r := <-done:
		return r.code, r.out, r.err
	case <-ctx.Done():
		// The native runner tears down its owned process on cancellation.
		// Give its waiter time to collect the exit while local sinks drain.
		timer := time.NewTimer(50 * time.Millisecond)
		defer timer.Stop()
		select {
		case r := <-done:
			return r.code, r.out, ctx.Err()
		case <-timer.C:
			return -1, "", ctx.Err()
		}
	}
}

func (p *TunnelPool) closeOwnedWorkers(ctx context.Context) {
	p.mu.RLock()
	workers := append([]*TunnelInstance(nil), p.workers...)
	if p.retiring != nil {
		workers = append(workers, p.retiring)
	}
	for _, shadow := range p.pendingShadow {
		workers = append(workers, shadow)
	}
	p.mu.RUnlock()
	done := make([]<-chan struct{}, 0, len(workers))
	for _, worker := range workers {
		if worker != nil {
			done = append(done, shutdownTask(func() { worker.teardownChildContext(ctx) }))
		}
	}
	waitShutdown(ctx, done...)
}
