package main

import (
	"sync/atomic"
	"time"
)

var processMonotonicOrigin = time.Now()

// monotonicStamp stores elapsed nanoseconds from a process-local clock, with zero for no sample.
type monotonicStamp struct{ atomic.Int64 }

func (s *monotonicStamp) Set(at time.Time) {
	if at.IsZero() {
		s.Store(0)
		return
	}
	s.Store(int64(at.Sub(processMonotonicOrigin)) + 1)
}

func (s *monotonicStamp) Time() time.Time {
	if ns := s.Load(); ns != 0 {
		return processMonotonicOrigin.Add(time.Duration(ns - 1))
	}
	return time.Time{}
}

const outcomeBucketCount = 61

type outcomeBucket struct {
	count, failures int
}

type outcomeWindow struct {
	start           time.Time
	tick            int64
	buckets         [outcomeBucketCount]outcomeBucket
	count, failures int
}

func (w *outcomeWindow) advance(now time.Time) {
	if w.start.IsZero() {
		w.start = now
		return
	}
	next := int64(now.Sub(w.start) / time.Second)
	if next <= w.tick {
		return
	}
	if next-w.tick >= outcomeBucketCount {
		w.buckets = [outcomeBucketCount]outcomeBucket{}
		w.count, w.failures = 0, 0
	} else {
		for tick := w.tick + 1; tick <= next; tick++ {
			bucket := &w.buckets[tick%outcomeBucketCount]
			w.count -= bucket.count
			w.failures -= bucket.failures
			*bucket = outcomeBucket{}
		}
	}
	w.tick = next
}

func (w *outcomeWindow) record(now time.Time, success bool) {
	w.advance(now)
	bucket := &w.buckets[w.tick%outcomeBucketCount]
	bucket.count++
	w.count++
	if !success {
		bucket.failures++
		w.failures++
	}
}
