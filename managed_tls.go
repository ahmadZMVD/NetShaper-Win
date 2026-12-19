package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var framingLadder = [...]FramingStrategy{FramingSplit2, FramingSplit1, FramingSplit5, FramingDelay2, FramingS16, FramingMulti8, FramingPlain}

type tlsStrategyKey struct {
	epoch                            uint64
	origin, port, role, alpn, policy string
}

type tlsStrategy struct {
	index   int
	expires time.Time
}

type AdaptiveTLSDialer struct {
	doh        bool
	compat     bool
	dial       publicDialFunc
	mu         sync.Mutex
	epoch      atomic.Uint64
	strategies map[tlsStrategyKey]tlsStrategy
}

func newAdaptiveTLSDialer(compat bool, dial publicDialFunc) *AdaptiveTLSDialer {
	a := &AdaptiveTLSDialer{compat: compat, dial: dial, strategies: make(map[tlsStrategyKey]tlsStrategy)}
	a.epoch.Store(1)
	return a
}

func (a *AdaptiveTLSDialer) reset() {
	a.mu.Lock()
	a.epoch.Add(1)
	clear(a.strategies)
	a.mu.Unlock()
}

func (a *AdaptiveTLSDialer) ladder() []FramingStrategy {
	if a.doh {
		return []FramingStrategy{FramingSplit2, FramingS15}
	}
	return framingLadder[:]
}
func (a *AdaptiveTLSDialer) strategy(key tlsStrategyKey) FramingStrategy {
	if !a.compat {
		return FramingPlain
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.strategies[key]
	if !ok || !time.Now().Before(entry.expires) {
		delete(a.strategies, key)
		return a.ladder()[0]
	}
	return a.ladder()[entry.index]
}

func (a *AdaptiveTLSDialer) storeLocked(key tlsStrategyKey, entry tlsStrategy) {
	if a.epoch.Load() != key.epoch {
		return
	}
	if _, ok := a.strategies[key]; !ok && len(a.strategies) == 128 {
		var least tlsStrategyKey
		var expires time.Time
		for candidate, state := range a.strategies {
			if expires.IsZero() || state.expires.Before(expires) {
				least, expires = candidate, state.expires
			}
		}
		delete(a.strategies, least)
	}
	a.strategies[key] = entry
}

func (a *AdaptiveTLSDialer) bridgeOutcome(key tlsStrategyKey, strategy FramingStrategy, timeout bool) {
	if !a.compat {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.strategies[key]
	if a.ladder()[state.index] != strategy {
		return
	}
	state.expires = time.Now().Add(10 * time.Minute)
	if timeout {
		state.expires = time.Now().Add(30 * time.Second)
		state.index = (state.index + 1) % len(a.ladder())
	}
	a.storeLocked(key, state)
}

func (a *AdaptiveTLSDialer) dialTLS(ctx context.Context, network, target string, config *tls.Config) (net.Conn, error) {
	if config == nil || config.InsecureSkipVerify {
		return nil, errors.New("TLS_IDENTITY_FAILURE")
	}
	host, port, err := publicDestination(target)
	if err != nil {
		return nil, err
	}
	config = config.Clone()
	if config.ServerName == "" {
		config.ServerName = host
	}
	key := tlsStrategyKey{epoch: a.epoch.Load(), origin: host, port: port, role: "http", alpn: strings.Join(config.NextProtos, ","), policy: config.ServerName}
	if a.doh {
		class, _ := ctx.Value(targetKey{}).(string)
		key.role = "doh-" + class
		if epoch, ok := ctx.Value(dialEpochKey{}).(uint64); ok {
			key.epoch = epoch
		}
	}
	group, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		strategy := a.strategy(key)
		attempt, stop := context.WithCancel(group)
		if i == 0 && a.compat {
			stop()
			budget := 3500 * time.Millisecond
			if a.doh {
				budget = 1800 * time.Millisecond
			}
			attempt, stop = context.WithTimeout(group, budget)
		}
		conn, eligible, e := a.handshake(attempt, network, target, config, strategy)
		stop()
		if e == nil {
			a.bridgeOutcome(key, strategy, false)
			return conn, nil
		}
		err = e
		var hdr tls.RecordHeaderError
		plainHTTPDoH := a.doh && strategy == FramingSplit2 && errors.As(e, &hdr) && string(hdr.RecordHeader[:]) == "HTTP/"
		retry := plainHTTPDoH || (eligible && retryable(e))
		if !a.compat || !retry || group.Err() != nil {
			break
		}
		a.bridgeOutcome(key, strategy, true)
	}
	return nil, err
}

type dialEpochKey struct{}
type firstResponseConn struct {
	net.Conn
	received atomic.Bool
}

func (c *firstResponseConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if n > 0 {
		c.received.Store(true)
	}
	return n, e
}
func (a *AdaptiveTLSDialer) handshake(ctx context.Context, network, target string, configuration *tls.Config, strategy FramingStrategy) (net.Conn, bool, error) {
	attempt, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	raw, err := a.dial(attempt, network, target)
	cancel()
	if err != nil {
		return nil, false, err
	}
	framed := newRecordFramingConn(ctx, raw, strategy)
	observed := &firstResponseConn{Conn: framed}
	secured := tls.Client(observed, configuration)
	if err := secured.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, !observed.received.Load(), err
	}
	return secured, true, nil
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
