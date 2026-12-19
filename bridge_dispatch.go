package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync/atomic"
)

// A launch keeps its quota reservation across CONNECT retries. The credential
// and request state share the bridge lock so retirement excludes new requests.
type bridgeDispatch struct {
	ticket            *dispatchTicket
	active            int
	preNetworkFailure atomic.Bool
	dialAttempt       atomic.Bool
}

func (b *LocalTransportBridge) reserveDispatch(ticket *dispatchTicket) ([]string, func(), error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, nil, err
	}
	token := hex.EncodeToString(secret[:])
	proof := base64.StdEncoding.EncodeToString([]byte("ns:" + token))
	telemetryPrivacy.RegisterEphemeralSecret(token)
	telemetryPrivacy.RegisterEphemeralSecret(proof)
	auth := "Basic " + proof
	launch := &bridgeDispatch{ticket: ticket}
	b.mu.Lock()
	if b.closed || b.address == "" || len(b.dispatches) >= 16 {
		b.mu.Unlock()
		return nil, nil, errors.New("managed launch credentials unavailable")
	}
	if b.dispatches == nil {
		b.dispatches = make(map[string]*bridgeDispatch)
	}
	b.dispatches[auth] = launch
	env := childBridgeProxyEnv(b.address, token)
	b.mu.Unlock()
	return env, func() {
		b.mu.Lock()
		delete(b.dispatches, auth)
		proven := launch.active == 0 && launch.preNetworkFailure.Load() && !launch.dialAttempt.Load()
		b.mu.Unlock()
		ticket.Finish(0, proven)
	}, nil
}

func (l *bridgeDispatch) markPreNetworkFailure() {
	if l != nil {
		l.preNetworkFailure.Store(true)
	}
}

func (l *bridgeDispatch) attemptedDial() {
	if l != nil {
		l.dialAttempt.Store(true)
	}
}

func (l *bridgeDispatch) wrote(n int) {
	l.ticket.Finish(int64(n), false)
}
