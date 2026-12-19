package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// net/http detaches background dials from request cancellation. Keep the
// owning DoH attempt available until TLS succeeds or the attempt ends.
type dohAttemptKey struct{}

func newManagedHTTPTransport(dial publicDialFunc, tlsDial *AdaptiveTLSDialer, config *tls.Config, http2 bool) *http.Transport {
	config = config.Clone()
	if http2 {
		config.NextProtos = []string{"h2", "http/1.1"}
	} else {
		config.NextProtos = []string{"http/1.1"}
	}
	tr := &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     http2,
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   7 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       config,
	}
	if tlsDial != nil {
		tr.DialTLSContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			if attempt, ok := ctx.Value(dohAttemptKey{}).(context.Context); ok {
				if err := attempt.Err(); err != nil {
					return nil, err
				}
				linked, cancel := context.WithCancel(ctx)
				defer cancel()
				stop := context.AfterFunc(attempt, cancel)
				defer stop()
				ctx = linked
			}
			return tlsDial.dialTLS(ctx, network, target, config)
		}
	}
	return tr
}
