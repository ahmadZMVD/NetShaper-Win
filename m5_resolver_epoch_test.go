package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestM5Address(t *testing.T) {
	for _, address := range []string{
		"127.242.2.15", "127.153.0.7", "10.10.34.35",
		"::ffff:127.0.0.1", "::ffff:10.10.34.35", "::1",
		"fe80::1%eth0", "100.64.0.1", "0.0.0.0", "224.0.0.1", "216.239.38.120",
	} {
		if _, err := validatePublicAddress("api.github.com", netip.MustParseAddr(address)); !errors.Is(err, ErrPreNetworkLocalBlock) {
			t.Errorf("%s accepted or misclassified: %v", address, err)
		}
	}
	for _, address := range []string{"93.184.216.34", "2606:4700::1111", "::ffff:93.184.216.34"} {
		if _, err := validatePublicAddress("api.github.com", netip.MustParseAddr(address)); err != nil {
			t.Errorf("%s denied: %v", address, err)
		}
	}
	for _, name := range []string{"api.github.com:443", "user@api.github.com", "api..github.com", "api.github.com..", "tést.invalid", "localhost"} {
		if _, err := canonicalPublicHost(name); err == nil {
			t.Errorf("unsafe host was accepted: %q", name)
		}
	}
	cfg := DefaultConfig()
	cfg.UnderlayProbeTargets = "127.242.2.15:443"
	if err := cfg.Validate(); !errors.Is(err, ErrPreNetworkLocalBlock) {
		t.Fatalf("underlay target was not rejected: %v", err)
	}
}

func m5DNSReply(query []byte, ips ...[4]byte) []byte {
	body := append([]byte(nil), query...)
	body[2], body[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(body[6:8], uint16(len(ips)))
	for _, ip := range ips {
		body = append(body, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		body = append(body, ip[:]...)
	}
	return body
}

func TestM5Resolver(t *testing.T) {
	started := make(chan struct{})
	resume := make(chan struct{})
	var calls atomic.Int64
	exchange := func(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-resume:
			return m5DNSReply(query, [4]byte{127, 242, 2, 15}, [4]byte{93, 184, 216, 34}), 0, nil
		}
	}
	resolver := newHardenedResolver([]dohProvider{{name: "fixture", exchange: exchange}, {name: "clean", exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
		return m5DNSReply(q, [4]byte{93, 184, 216, 34}), 0, nil
	}}}, time.Now)
	t.Cleanup(resolver.Close)
	var clients sync.WaitGroup
	errs := make(chan error, 64)
	initCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients.Add(1)
	go func() {
		defer clients.Done()
		_, err := resolver.Resolve(initCtx, "api.github.com")
		errs <- err
	}()
	<-started
	for range 63 {
		clients.Add(1)
		go func() {
			defer clients.Done()
			result, err := resolver.Resolve(context.Background(), "API.GITHUB.COM.")
			if err == nil && (len(result.Addrs) != 1 || result.Addrs[0].String() != "93.184.216.34") {
				err = errors.New("resolver forwarded an invalid answer")
			}
			errs <- err
		}()
	}
	deadline := time.Now().Add(time.Second)
	for {
		resolver.mu.Lock()
		waiters := 0
		for _, flight := range resolver.flights {
			waiters += flight.waiters
		}
		resolver.mu.Unlock()
		if waiters == 64 {
			break
		}
		if time.Now().After(deadline) {
			close(resume)
			t.Fatalf("joined waiters=%d, want 64", waiters)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	close(resume)
	clients.Wait()
	close(errs)
	countCanceled := 0
	for err := range errs {
		if errors.Is(err, context.Canceled) {
			countCanceled++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 || countCanceled != 1 {
		t.Fatalf("lookups=%d canceled=%d", calls.Load(), countCanceled)
	}
	resolver.FlushOnNetworkChange(2)
	if _, err := resolver.Resolve(context.Background(), "api.github.com"); err != nil || calls.Load() != 2 {
		t.Fatalf("epoch reset retained stale resolver data: lookups=%d err=%v", calls.Load(), err)
	}
}

func TestM5Epoch(t *testing.T) {
	now := time.Now()
	base := networkEpochID([]string{"4:192.168.0.0/24"}, []string{"4:192.168.0.1"})
	other := networkEpochID([]string{"4:192.168.0.0/24"}, []string{"4:192.168.0.254"})
	if base == other || len(base) != 27 || len(other) != 27 {
		t.Fatalf("gateway change did not produce a new opaque epoch")
	}
	tracker := networkEpochTracker{}
	if tracker.Observe(base, now) || tracker.Observe(other, now.Add(time.Second)) ||
		tracker.Observe(other, now.Add(2*time.Second)) || !tracker.Observe(other, now.Add(2500*time.Millisecond)) ||
		tracker.Observe(other, now.Add(3*time.Second)) {
		t.Fatal("gateway-only mobility was not debounced once")
	}
}

func TestM5ResolverMalformed(t *testing.T) {
	query := dnsQuery("api.github.com", dnsA)
	valid := m5DNSReply(query, [4]byte{93, 184, 216, 34})
	for i, mutate := range []func([]byte) []byte{
		func(p []byte) []byte { return p[:11] },
		func(p []byte) []byte { p[0]++; return p },
		func(p []byte) []byte { p[2] &= 0x7f; return p },
		func(p []byte) []byte { p[2] |= 2; return p },
		func(p []byte) []byte { p[5] = 0; return p },
		func(p []byte) []byte { p[7] = 255; return p },
		func(p []byte) []byte { p[12] = 0xc0; p[13] = 12; return p },
		func(p []byte) []byte { p[12] = 0xc0; p[13] = 250; return p },
		func(p []byte) []byte { p[12] = 0x40; return p },
		func(p []byte) []byte { p[13] = '!'; return p },
		func(p []byte) []byte { p[len(query)-1] = 3; return p },
		func(p []byte) []byte { p[len(query)-3] = 28; return p },
		func(p []byte) []byte { return p[:len(p)-1] },
		func(p []byte) []byte { return append(p, 0) },
		func(p []byte) []byte { return append(p, make([]byte, 65536)...) },
	} {
		if _, err := decodeDNSAnswer(mutate(append([]byte(nil), valid...)), query, "api.github.com", dnsA); err == nil {
			t.Errorf("corrupt packet %d accepted", i)
		}
	}
}

func TestM5ResolverFailover(t *testing.T) {
	var failed, healthy atomic.Int64
	providers := []dohProvider{
		{name: "first", exchange: func(context.Context, []byte) ([]byte, time.Duration, error) {
			failed.Add(1)
			return nil, 0, &dohStatusError{code: 429, retry: time.Minute}
		}},
		{name: "second", exchange: func(_ context.Context, q []byte) ([]byte, time.Duration, error) {
			healthy.Add(1)
			return m5DNSReply(q, [4]byte{93, 184, 216, 34}), time.Millisecond, nil
		}},
	}
	r := newHardenedResolver(providers, time.Now)
	defer r.Close()
	result, err := r.Resolve(context.Background(), "api.github.com")
	if err != nil || result.Tier != "secondary_ip_doh" || failed.Load() != 1 || healthy.Load() != 1 {
		t.Fatalf("failover result=%+v err=%v failed=%d healthy=%d", result, err, failed.Load(), healthy.Load())
	}
}
