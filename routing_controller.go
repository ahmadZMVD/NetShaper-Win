package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type RoutingController struct {
	mu                   sync.Mutex
	cfg                  Config
	settings             RoutingSettings
	policy               *routePolicy
	journal              *proxyJournal
	session              *Supervisor
	listener             *HTTPProxy
	end                  chan struct{}
	owned, foreignVector *ProxyVector
	fault                ProxyHealthCode
	lastFault            int64
	healthy, wasHealthy  bool
	notify               func()
	current              atomic.Pointer[ProxyHealthSnapshot]
	custom               atomic.Pointer[string]
}

func newRoutingController(cfg Config, ui UIConfig, j *proxyJournal, notify func()) *RoutingController {
	s, e := ui.routes(cfg)
	r := &RoutingController{cfg: cfg, settings: s, journal: j, notify: notify}
	if e != nil {
		r.settings = DefaultRoutingSettings()
		r.settings.HTTPPort = cfg.HTTPPort
		r.fault = ProxyHealthFaultListener
	}
	r.policy, _ = compilePolicy(r.settings)
	if j != nil {
		if _, err := j.load(); err != nil {
			r.fault = ProxyHealthFaultWinINet
		}
	}
	r.publish()
	return r
}
func (r *RoutingController) addr() string         { return fmt.Sprintf("127.0.0.1:%d", r.settings.HTTPPort) }
func (r *RoutingController) attach(s *Supervisor) { r.start(s, false) }
func (r *RoutingController) resume(s *Supervisor) { r.start(s, true) }
func (r *RoutingController) start(s *Supervisor, resuming bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session != nil || resuming && s.AtomicState() == StateShutdown {
		return
	}
	r.session = s
	r.end = make(chan struct{})
	r.tick()
	go func(end <-chan struct{}) {
		timer := time.NewTicker(250 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-end:
				return
			case <-timer.C:
				r.mu.Lock()
				if r.end != end {
					r.mu.Unlock()
					return
				}
				r.tick()
				r.mu.Unlock()
			}
		}
	}(r.end)
}
func (r *RoutingController) detach(s *Supervisor) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session == nil || s != nil && s != r.session {
		return
	}
	close(r.end)
	r.end = nil
	r.session = nil
	r.healthy = false
	r.wasHealthy = false
	r.withdraw()
	r.stopHTTP()
	if r.fault == ProxyHealthFaultPortBusy || r.fault == ProxyHealthFaultListener {
		r.fault = ""
	}
	r.publish()
}
func (r *RoutingController) withdraw() {
	if r.owned == nil {
		return
	}
	ok, err := r.journal.restore(true, "")
	if err != nil || !ok {
		r.fault = ProxyHealthFaultWinINet
	}
	if err == nil {
		r.owned = nil
	}
}
func (r *RoutingController) stopHTTP() {
	if r.listener != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = r.listener.Stop(ctx)
		r.listener = nil
	}
}
func (r *RoutingController) tick() {
	if s := r.session; s != nil {
		ready := s.AtomicState() == StateHealthy
		if r.cfg.PoolSize > 1 {
			ready = s.AtomicPoolSnapshot().HealthyWorkers > 0
		}
		r.healthy = ready && s.AtomicBoundLocalAddr() != ""
		r.wasHealthy = r.wasHealthy || r.healthy
	}
	if r.listener != nil && (!r.listener.listenerAlive.Load() || r.listener.failed.Load()) {
		r.withdraw()
		if r.fault != ProxyHealthFaultWinINet {
			r.fault = ProxyHealthFaultListener
		}
	}
	if r.owned != nil && r.fault == "" {
		if v, e := r.journal.store.ReadVector(); e != nil || v != *r.owned {
			r.fault = ProxyHealthFaultWinINet
			if e == nil {
				r.withdraw()
			}
		}
	}
	if r.session != nil && r.listener == nil && (r.fault == "" || r.fault == ProxyHealthFaultWinINet || r.fault == ProxyHealthForeignProxy) {
		if !validHTTPPort(r.cfg, r.settings.HTTPPort) {
			r.fault = ProxyHealthFaultListener
		} else {
			p, e := startHTTPProxy(r.settings.HTTPPort, r.cfg.LocalAddr(), append(r.cfg.PoolPorts(), r.cfg.LocalPort), r.policy, nil)
			if e != nil {
				r.fault = ProxyHealthFaultListener
				var op *net.OpError
				if errors.As(e, &op) {
					r.fault = ProxyHealthFaultPortBusy
				}
			} else {
				r.listener = p
			}
		}
	}
	if r.settings.DesiredMode == ProxyModeSystemProxy && r.healthy && r.listener != nil && r.owned == nil && r.fault == "" {
		r.enable(nil)
	}
	r.publish()
}
func (r *RoutingController) enable(consent *ProxyVector) {
	if r.journal == nil {
		r.fault = ProxyHealthFaultWinINet
		return
	}
	got, e := r.journal.apply(r.addr(), proxyBypass(r.settings.BypassIranLAN), consent)
	switch {
	case errors.Is(e, errForeign):
		r.foreignVector = &got
		r.fault = ProxyHealthForeignProxy
	case e != nil:
		r.fault = ProxyHealthFaultWinINet
	default:
		r.owned = &got
		r.foreignVector = nil
		r.fault = ""
	}
}
func (r *RoutingController) update(s RoutingSettings, p *routePolicy, modeChanged bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if modeChanged && (r.fault == ProxyHealthForeignProxy || r.fault == ProxyHealthFaultWinINet) {
		r.foreignVector = nil
		r.fault = ""
	}
	if s.DesiredMode == ProxyModeManual || s.BypassIranLAN != r.settings.BypassIranLAN {
		r.withdraw()
	}
	r.policy = p
	r.settings = s
	text := strings.Join(s.CustomBypass, ", ")
	r.custom.Store(&text)
	if r.listener != nil {
		r.listener.policy.Store(p)
	}
	r.tick()
}
func (r *RoutingController) repair(restart, consent bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fault == ProxyHealthForeignProxy && restart {
		if !consent || r.foreignVector == nil || !r.healthy || r.listener == nil {
			return errForeign
		}
		r.enable(r.foreignVector)
		r.publish()
		if r.fault != "" {
			return errDrift
		}
		return nil
	}
	drift := r.fault == ProxyHealthFaultWinINet
	if r.journal != nil {
		orphan := ""
		if !restart && !drift {
			orphan = r.addr()
		}
		if _, e := r.journal.restore(true, orphan); e != nil {
			r.fault = ProxyHealthFaultWinINet
			r.publish()
			return e
		}
		r.owned = nil
	}
	if restart {
		r.stopHTTP()
	}
	r.fault = ""
	r.tick()
	if r.fault != "" {
		return errDrift
	}
	return nil
}
func (r *RoutingController) publish() {
	h := ProxyHealthSnapshot{DesiredMode: r.settings.DesiredMode, EffectiveMode: ProxyModeManual, HTTPAddr: r.addr(), SOCKSAddr: r.cfg.LocalAddr(), BypassIranLAN: r.settings.BypassIranLAN, WinINetOwned: r.owned != nil, HealthCode: ProxyHealthIdle, HealthLabel: "Proxy · Idle"}
	if r.owned != nil {
		h.EffectiveMode = ProxyModeSystemProxy
	}
	if p := r.listener; p != nil {
		h.ListenerAlive = p.listenerAlive.Load()
		h.ActiveHTTPConns = p.activeConns.Load()
		h.DirectFlows = p.directFlows.Load()
		h.TunneledFlows = p.tunneledFlows.Load()
		h.LastFaultAtUnix = p.lastFaultAt.Load()
	}
	switch {
	case r.fault != "":
		h.HealthCode = r.fault
		h.IsFault = true
		h.CanQuickReset = true
		h.HealthLabel = "Proxy Fault · Tap to Reset"
		switch r.fault {
		case ProxyHealthFaultPortBusy:
			h.HealthLabel = fmt.Sprintf("Port %d Busy · Reset", r.settings.HTTPPort)
		case ProxyHealthFaultWinINet:
			h.HealthLabel = "Proxy Changed · Repair"
		case ProxyHealthForeignProxy:
			h.HealthLabel = "Other Proxy · Review"
			h.ForeignProxyFound = true
		}
	case r.wasHealthy && !r.healthy || r.listener != nil && r.listener.consecutiveUpstreamErrors.Load() >= 3:
		h.HealthCode = ProxyHealthDegradedUp
		h.HealthLabel = "Proxy Paused · Tunnel Down"
		h.CanQuickReset = true
	case r.owned != nil:
		h.HealthCode = ProxyHealthActiveSysProxy
		h.HealthLabel = "System Proxy · Live"
	case h.DesiredMode == ProxyModeSystemProxy:
		h.HealthCode = ProxyHealthPendingUpstream
		h.HealthLabel = "System Proxy · Waiting"
	case r.healthy && h.ListenerAlive:
		h.HealthCode = ProxyHealthReadyManual
		h.HealthLabel = "Proxy · Ready"
	}
	old := r.current.Load()
	if h.IsFault && (old == nil || old.HealthCode != h.HealthCode) {
		r.lastFault = time.Now().Unix()
	}
	h.LastFaultAtUnix = max(h.LastFaultAtUnix, r.lastFault)
	if r.custom.Load() == nil {
		s := strings.Join(r.settings.CustomBypass, ", ")
		r.custom.Store(&s)
	}
	if old == nil || *old != h {
		r.current.Store(&h)
		if r.notify != nil {
			r.notify()
		}
	}
}
func (r *RoutingController) customText() string {
	if r != nil {
		if v := r.custom.Load(); v != nil {
			return *v
		}
	}
	return ""
}
func (r *RoutingController) snapshot() ProxyHealthSnapshot {
	if r != nil {
		if v := r.current.Load(); v != nil {
			return *v
		}
	}
	return ProxyHealthSnapshot{}
}
