package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV722ConcurrentLadder(t *testing.T) {
	a := newAdaptiveTLSDialer(true, nil)
	key := tlsStrategyKey{epoch: 1}
	var wg sync.WaitGroup
	for _, s := range []FramingStrategy{FramingSplit2, FramingSplit1, FramingSplit5, FramingDelay2, "tls_rec_1b_sni_25ms", FramingMulti8, FramingPlain} {
		if a.strategy(key) != s {
			t.Fatal(s, a.strategy(key))
		}
		for range 8 {
			wg.Add(1)
			go func() { defer wg.Done(); a.bridgeOutcome(key, s, true) }()
		}
		wg.Wait()
	}
}
func TestV722PacingAndKeepalive(t *testing.T) {
	c := DefaultConfig()
	if c.TCPKeepAlivePeriod != 14*time.Second || c.SSHServerAliveInterval != 14 || maxUploadChunk != 1420 || c.PMTU576CopyBufSize != 8192 {
		t.Error("transport defaults")
	}
}
func TestV722CurveSafety(t *testing.T) {
	a := newAdaptiveTLSDialer(true, nil)
	if _, e := a.dialTLS(t.Context(), "tcp", "1.1.1.1:443", &tls.Config{InsecureSkipVerify: true}); e == nil {
		t.Fatal("verification disabled")
	}
	TestM6TLSIdentity(t)
}
func TestV722SlowFirstByte(t *testing.T) {
	b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			h := make([]byte, len(hello722()))
			if _, e := io.ReadFull(b, h); e == nil {
				time.Sleep(2800 * time.Millisecond)
				b.Write(h)
			}
		}()
		return a, nil
	}, nil)
	c, r := fixConnect(t, b, "slow.example")
	c.Write(hello722())
	if v, e := r.ReadByte(); e != nil || v != 22 {
		t.Fatal(v, e)
	}
}
func TestV722ConnectReplayBoundary(t *testing.T) {
	for _, mode := range []string{"retry", "extra", "responded", "twice"} {
		t.Run(mode, func(t *testing.T) {
			var dials atomic.Int32
			b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) {
				i := dials.Add(1)
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					h := make([]byte, len(hello722()))
					if _, e := io.ReadFull(b, h); e != nil {
						return
					}
					if mode == "extra" {
						io.ReadFull(b, make([]byte, 1))
					}
					if mode == "responded" || i > 1 && mode == "retry" {
						b.Write(h)
					}
				}()
				return a, nil
			}, nil)
			c, r := fixConnect(t, b, "retry.example")
			h := hello722()
			if mode == "extra" {
				h = append(h, 9)
			}
			c.Write(h)
			got, _ := io.ReadAll(r)
			want := int32(1)
			if mode == "retry" || mode == "twice" {
				want = 2
			}
			if dials.Load() != want || ((mode == "retry" || mode == "responded") && string(got) != string(h)) {
				t.Error(dials.Load(), len(got))
			}
		})
	}
}

func TestV722SameSubnetEpoch(t *testing.T) {
	fp := func(s string) string {
		return networkEpochID([]string{epochPrefix(netip.MustParsePrefix(s)).String()}, nil)
	}
	if fp("192.168.1.2/24") == fp("192.168.1.3/24") {
		t.Fatal("masked change")
	}
}

type drain722 struct {
	net.Conn
	armed   chan struct{}
	cleared atomic.Bool
}

func (d *drain722) SetReadDeadline(ts time.Time) error {
	if ts.IsZero() {
		d.cleared.Store(true)
	}
	if time.Until(ts) > 10*time.Second {
		close(d.armed)
	}
	return d.Conn.SetReadDeadline(ts)
}
func TestV722DrainAfterFIN(t *testing.T) {
	a, p := net.Pipe()
	defer p.Close()
	d := &drain722{Conn: a, armed: make(chan struct{})}
	b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) { return d, nil }, nil)
	c, r := fixConnect(t, b, "fin.example")
	c.(*net.TCPConn).CloseWrite()
	select {
	case <-d.armed:
	case <-time.After(time.Second):
		t.Fatal("no drain")
	}
	p.Write([]byte{1})
	if _, e := r.ReadByte(); e != nil || d.cleared.Load() {
		t.Fatal("lost drain deadline", e)
	}
}

type earlyReset722 struct {
	net.Conn
	complete chan struct{}
	writes   int
}

func (c *earlyReset722) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == 2 {
		close(c.complete)
		time.Sleep(80 * time.Millisecond)
	}
	return len(p), nil
}
func (c *earlyReset722) Read([]byte) (int, error) { <-c.complete; return 0, io.EOF }
func TestV722FastReset(t *testing.T) {
	a, p := net.Pipe()
	defer p.Close()
	var count atomic.Int32
	sizes := make(chan int, 2)
	b := fixBridge(t, fixResolver(0), func(context.Context, string, string) (net.Conn, error) {
		if count.Add(1) == 1 {
			return &earlyReset722{Conn: a, complete: make(chan struct{})}, nil
		}
		c, d := net.Pipe()
		go func() { defer d.Close(); io.ReadFull(d, make([]byte, len(hello722()))) }()
		return &observer722{Conn: c, first: sizes}, nil
	}, nil)
	c, r := fixConnect(t, b, "reset.example")
	c.Write(hello722())
	io.ReadAll(r)
	if len(sizes) != 1 || <-sizes != 1 {
		t.Fatal("reset retried without advancing")
	}
}

func TestV722CooldownAndEpoch(t *testing.T) {
	d := newAdaptiveTLSDialer(true, nil)
	key := tlsStrategyKey{epoch: d.epoch.Load()}
	d.bridgeOutcome(key, FramingSplit2, true)
	if ttl := time.Until(d.strategies[key].expires); ttl <= 0 || ttl > time.Minute {
		t.Error("unproven strategy retained as winner", ttl)
	}
	d.bridgeOutcome(key, FramingSplit1, false)
	if time.Until(d.strategies[key].expires) < 9*time.Minute {
		t.Error("short winner TTL")
	}
	d.reset()
	d.bridgeOutcome(key, FramingSplit2, true)
	if len(d.strategies) > 0 {
		t.Error("stale observation")
	}
}
