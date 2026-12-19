package main

import (
	"container/list"
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type flowClass uint8

const (
	flowData flowClass = iota
	flowControl
	flowAPI
)

const (
	flowSteady      = "STEADY_SAFE"
	flowPolicerHold = "POLICER_SATURATED_HOLD"
	flowCliff       = "CLIFF_DETECTED_STEPDOWN"
	flowRecovery    = "RECOVERY_RAMP"
)

var (
	errFlowClosed    = errors.New("flow governor closed")
	errFlowQueueFull = errors.New("managed flow queue full")
	errFlowTimeout   = errors.New("managed flow permit timeout")
)

type flowWaiter struct {
	class   flowClass
	element *list.Element
	ready   chan struct{}
	permit  *FlowPermit
}

type ConcurrencyGovernor struct {
	mu                                 sync.Mutex
	hardCap, cap, minCap               int
	persistentSlots, api               int
	active, data, queued, controlBurst int
	queue                              [3]list.List
	closed                             bool
	adapt                              bool
	onPressure                         func()
	reconnectAt                        time.Time
	state                              string
	hold, timeLastWindow               time.Time
	stable, collapse                   int
	baseline, preGrow                  flowWindow
	bytes                              atomic.Uint64
	grants                             atomic.Int64
	maxActive                          atomic.Int32
	rtt                                [64]time.Duration
	rttAt                              int
}

type FlowPermit struct {
	governor *ConcurrencyGovernor
	class    flowClass
	once     sync.Once
}

type flowWindow struct {
	at               time.Time
	active, requests int
	rate             float64
	p95              time.Duration
}

func newConcurrencyGovernor(capacity int, adapt bool) *ConcurrencyGovernor {
	capacity = min(5, max(3, capacity))
	return &ConcurrencyGovernor{hardCap: capacity, cap: capacity, minCap: 3, adapt: adapt, state: flowSteady}
}

// Relay and child API connections may stay open for the worker lifetime.
// Reserve one of each per worker plus a shadow. Only the transient
// DoH/underlay budget can shrink during adaptive congestion control.
func newManagedGovernor(poolSize int, adapt bool) *ConcurrencyGovernor {
	g := newConcurrencyGovernor(4, adapt)
	g.persistentSlots = max(4, poolSize+1)
	reserved := 2 * g.persistentSlots
	g.cap += reserved
	g.hardCap += reserved
	g.minCap += reserved
	return g
}

func (g *ConcurrencyGovernor) fits(class flowClass) bool {
	if slots := g.persistentSlots; slots > 0 {
		switch class {
		case flowData:
			return g.data < slots
		case flowAPI:
			return g.api < slots
		default:
			return g.active-g.data-g.api < g.cap-2*slots
		}
	}
	return g.active < g.cap && (class == flowControl || g.data < g.cap-1)
}

func (g *ConcurrencyGovernor) grant(class flowClass) *FlowPermit {
	g.active++
	if class == flowData {
		g.data++
	} else if class == flowAPI {
		g.api++
	}
	g.grants.Add(1)
	if g.active > int(g.maxActive.Load()) {
		g.maxActive.Store(int32(g.active))
	}
	return &FlowPermit{governor: g, class: class}
}

func (g *ConcurrencyGovernor) schedule() {
	for !g.closed {
		data := g.queue[flowData].Front()
		control := g.queue[flowControl].Front()
		if !g.fits(flowControl) {
			control = nil
		}
		if control == nil && g.fits(flowAPI) {
			control = g.queue[flowAPI].Front()
		}
		if !g.fits(flowData) {
			data = nil
		}
		selected := control
		if data != nil && (control == nil || g.controlBurst >= 3) {
			selected = data
		}
		if selected == nil {
			return
		}
		w := selected.Value.(*flowWaiter)
		g.queue[w.class].Remove(selected)
		g.queued--
		w.element = nil
		w.permit = g.grant(w.class)
		if w.class == flowControl {
			g.controlBurst = min(3, g.controlBurst+1)
		} else {
			g.controlBurst = 0
		}
		close(w.ready)
	}
}

func (g *ConcurrencyGovernor) Acquire(ctx context.Context, class flowClass) (*FlowPermit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, errFlowClosed
	}
	if g.queue[class].Len() == 0 && g.fits(class) {
		permit := g.grant(class)
		g.mu.Unlock()
		return permit, nil
	}
	if g.queued == 128 {
		g.mu.Unlock()
		return nil, errFlowQueueFull
	}
	waiter := &flowWaiter{class: class, ready: make(chan struct{})}
	waiter.element = g.queue[class].PushBack(waiter)
	g.queued++
	pressure := g.onPressure
	g.mu.Unlock()
	if pressure != nil {
		pressure()
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var err error
	select {
	case <-waiter.ready:
		if waiter.permit == nil {
			return nil, errFlowClosed
		}
		if err := ctx.Err(); err != nil {
			waiter.permit.Release()
			return nil, err
		}
		return waiter.permit, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = errFlowTimeout
	}

	g.mu.Lock()
	if waiter.element != nil {
		g.queue[class].Remove(waiter.element)
		g.queued--
		waiter.element = nil
	}
	permit := waiter.permit
	g.mu.Unlock()
	if permit != nil {
		permit.Release()
	}
	return nil, err
}

func (p *FlowPermit) Release() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		g := p.governor
		g.mu.Lock()
		g.active--
		if p.class == flowData {
			g.data--
		} else if p.class == flowAPI {
			g.api--
		}
		g.schedule()
		g.mu.Unlock()
	})
}

type leasedConn struct {
	net.Conn
	permit    *FlowPermit
	closeOnce sync.Once
	closeErr  error
}

func (c *leasedConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close(); c.permit.Release() })
	return c.closeErr
}
func (c *leasedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
func (c *leasedConn) SetNoDelay(value bool) error {
	if tcp, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tcp.SetNoDelay(value)
	}
	return nil
}
func (c *leasedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.permit.governor.adapt && c.permit.class == flowData {
		c.permit.governor.bytes.Add(uint64(n))
	}
	return n, err
}
func (c *leasedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.permit.governor.adapt && c.permit.class == flowData {
		c.permit.governor.bytes.Add(uint64(n))
	}
	return n, err
}

func (g *ConcurrencyGovernor) dialer(class flowClass, raw publicDialFunc) publicDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		permit, err := g.Acquire(ctx, class)
		if err != nil {
			return nil, err
		}
		start := time.Now()
		conn, err := raw(ctx, network, addr)
		if err != nil {
			permit.Release()
			return nil, err
		}
		if g.adapt {
			g.mu.Lock()
			g.rtt[g.rttAt%len(g.rtt)] = time.Since(start)
			g.rttAt++
			g.mu.Unlock()
		}
		return &leasedConn{Conn: conn, permit: permit}, nil
	}
}

func (g *ConcurrencyGovernor) waitReconnect(ctx context.Context) error {
	now := time.Now()
	g.mu.Lock()
	slot := g.reconnectAt
	if slot.Before(now) {
		slot = now
	}
	g.reconnectAt = slot.Add(2 * time.Second)
	g.mu.Unlock()
	if wait := time.Until(slot); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func (g *ConcurrencyGovernor) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for class := range g.queue {
		for entry := g.queue[class].Front(); entry != nil; entry = g.queue[class].Front() {
			w := entry.Value.(*flowWaiter)
			g.queue[class].Remove(entry)
			w.element = nil
			g.queued--
			close(w.ready)
		}
	}
}

func (g *ConcurrencyGovernor) stats() (active, capacity int, state string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active, g.cap, g.state
}

func (g *ConcurrencyGovernor) observe(sample flowWindow) {
	if !g.adapt {
		return
	}
	g.mu.Lock()
	if !g.timeLastWindow.IsZero() && sample.at.Before(g.timeLastWindow) {
		g.mu.Unlock()
		return
	}
	g.timeLastWindow = sample.at
	baseline := g.baseline
	collapse := baseline.active > 0 && sample.active > 0 && baseline.rate > 0 && baseline.p95 > 0 && sample.p95 > 0 &&
		sample.rate/float64(sample.active) < 0.5*baseline.rate/float64(baseline.active) && sample.p95 >= 2*baseline.p95
	if collapse {
		g.collapse++
		g.stable = 0
	} else {
		g.collapse = 0
		g.stable++
	}
	var closeIdle func()
	switch {
	case g.collapse >= 2:
		g.cap = g.minCap
		g.hold = sample.at.Add(15 * time.Second)
		g.state = flowCliff
		closeIdle = g.onPressure
	case g.state == flowRecovery && sample.requests >= 20 && g.preGrow.rate > 0:
		prior := float64(max(1, g.preGrow.active))
		if sample.rate/g.preGrow.rate < 1+0.30/prior {
			g.cap = max(g.minCap, g.cap-1)
			g.hold = sample.at.Add(30 * time.Second)
			g.state = flowPolicerHold
		} else {
			g.state = flowSteady
		}
	case g.cap < g.hardCap && !sample.at.Before(g.hold) && g.stable >= 2 && g.queued > 0:
		g.preGrow = baseline
		g.cap++
		g.state = flowRecovery
	}
	if !collapse && sample.rate > 0 && g.state != flowRecovery {
		g.baseline = sample
	}
	g.schedule()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

func (g *ConcurrencyGovernor) monitor(ctx context.Context, log *EventLogger, metrics *MetricsEmitter) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			g.mu.Lock()
			values := append([]time.Duration(nil), g.rtt[:min(g.rttAt, len(g.rtt))]...)
			g.rttAt = 0
			active := int(g.maxActive.Swap(int32(g.active)))
			g.mu.Unlock()
			sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
			var p95 time.Duration
			if len(values) > 0 {
				p95 = values[(len(values)*95-1)/100]
			}
			g.observe(flowWindow{at: now, active: active, requests: int(g.grants.Swap(0)), rate: float64(g.bytes.Swap(0)) / 10, p95: p95})
			inUse, cap, state := g.stats()
			fields := map[string]any{"active_managed_flows": inUse, "managed_cap": cap, "governor_state": state}
			if log != nil {
				log.Log("MANAGED_FLOW_WINDOW", fields)
			}
			if metrics != nil {
				metrics.Emit("pool", fields)
			}
		}
	}
}
