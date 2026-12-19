package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Allow a cold compat attempt and a fallback before starting the TCP dial clock.
const bridgeResolveTimeout = resolverTotalTimeout

type LocalTransportBridge struct {
	logger      *EventLogger
	status      atomic.Pointer[string]
	governor    *ConcurrencyGovernor
	regions     *regionSelector
	resolver    *HardenedResolver
	tls         *AdaptiveTLSDialer
	dial        publicDialFunc
	mu          sync.Mutex
	server      *http.Server
	address     string
	token, auth string
	closed      bool
	active      map[net.Conn]struct{}
	dispatches  map[string]*bridgeDispatch
	wg          sync.WaitGroup
	closeOnce   sync.Once
	drained     chan struct{}
	slots       chan struct{}
}

func newLocalTransportBridge(resolver *HardenedResolver, compat bool, dial publicDialFunc) *LocalTransportBridge {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return &LocalTransportBridge{
		resolver: resolver, tls: newAdaptiveTLSDialer(compat, dial), dial: dial,
		active: make(map[net.Conn]struct{}), drained: make(chan struct{}), slots: make(chan struct{}, 128),
	}
}

func (b *LocalTransportBridge) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		_ = listener.Close()
		return err
	}
	token := hex.EncodeToString(secret[:])
	telemetryPrivacy.RegisterSecretLiteral(token)
	telemetryPrivacy.RegisterSecretLiteral(base64.StdEncoding.EncodeToString([]byte("ns:" + token)))
	server := &http.Server{Handler: b, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192, IdleTimeout: 5 * time.Second}
	b.mu.Lock()
	if b.closed || b.server != nil {
		b.mu.Unlock()
		_ = listener.Close()
		return errors.New("bridge is already started or closed")
	}
	b.server = server
	b.address = listener.Addr().String()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	bridgePorts.Store(port, true)
	b.token = token
	b.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("ns:"+token))
	b.wg.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.wg.Done()
		defer bridgePorts.Delete(port)
		_ = server.Serve(listener)
	}()
	return nil
}

func (b *LocalTransportBridge) ChildProxyEnv() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.address == "" {
		return nil
	}
	return childBridgeProxyEnv(b.address, b.token)
}

func childBridgeProxyEnv(address, token string) []string {
	proxy := url.URL{Scheme: "http", User: url.UserPassword("ns", token), Host: address}
	return []string{"HTTPS_PROXY=" + proxy.String(), "HTTP_PROXY=" + proxy.String(), "NO_PROXY=127.0.0.1,localhost,::1"}
}

func mergeProxyEnvironment(inherited, overrides []string) []string {
	result := make([]string, 0, len(inherited)+len(overrides))
	for _, entry := range inherited {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY":
		default:
			result = append(result, entry)
		}
	}
	return append(result, overrides...)
}

func (b *LocalTransportBridge) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodConnect || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	proof := req.Header.Values("Proxy-Authorization")
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var dispatch *bridgeDispatch
	matched := false
	if len(proof) == 1 {
		matched = b.auth != "" && subtle.ConstantTimeCompare([]byte(proof[0]), []byte(b.auth)) == 1
		for secret, launch := range b.dispatches {
			if subtle.ConstantTimeCompare([]byte(proof[0]), []byte(secret)) == 1 {
				dispatch = launch
				matched = true
			}
		}
	}
	if !matched {
		b.mu.Unlock()
		w.Header().Set("Proxy-Authenticate", "Basic realm=\"NetShaper\"")
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if dispatch != nil {
		dispatch.active++
	}
	b.wg.Add(1)
	b.mu.Unlock()
	defer func() {
		if dispatch != nil {
			b.mu.Lock()
			dispatch.active--
			b.mu.Unlock()
		}
		b.wg.Done()
	}()
	host, port, err := publicDestination(req.RequestURI)
	if err != nil || port != "443" {
		if errors.Is(err, ErrPreNetworkLocalBlock) {
			dispatch.markPreNetworkFailure()
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	epoch := b.tls.epoch.Load()
	resolveCtx, cancelResolve := context.WithTimeout(req.Context(), bridgeResolveTimeout)
	result, err := b.resolver.Resolve(resolveCtx, host)
	cancelResolve()
	if err != nil {
		if result.PreNetworkAbort && (errors.Is(err, ErrPreNetworkLocalBlock) || errors.Is(err, ErrDNSFailure)) {
			dispatch.markPreNetworkFailure()
		}
		if errors.Is(err, ErrPreNetworkLocalBlock) {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
		return
	}
	dial := b.dial
	if b.governor != nil {
		class := flowData
		if host == "api.github.com" || host == "github.com" {
			class = flowAPI
		}
		dial = b.governor.dialer(class, dial)
	}
	scope := regionScope{epoch: epoch, origin: host, port: port, role: "relay"}
	addrs := result.Addrs
	actualDial := dial
	var connectedAddress netip.Addr
	var tcpLatency time.Duration
	if b.regions != nil && result.Tier != "system" {
		addrs = b.regions.Choose(scope, addrs, time.Now())
		addrs = b.regions.probeOrder(scope, addrs, time.Now())
		actualDial = func(ctx context.Context, network, address string) (net.Conn, error) {
			started := time.Now()
			conn, err := dial(ctx, network, address)
			addr, parseErr := netip.ParseAddrPort(address)
			if parseErr == nil {
				if err == nil {
					connectedAddress, tcpLatency = addr.Addr(), time.Since(started)
				} else if ctx.Err() == nil {
					b.regions.Observe(scope, addr.Addr(), regionSample{failed: true}, time.Now())
				}
			}
			return conn, err
		}
	}
	ctx, cancel := context.WithTimeout(req.Context(), 4*time.Second)
	dispatch.attemptedDial()
	dialStart := time.Now()
	upstream, err := dialValidatedAddresses(ctx, "tcp", host, port, addrs, actualDial)
	tcpLatency = time.Since(dialStart)
	cancel()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, buf, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if !b.track(client, upstream) {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	defer func() { b.untrack(client, upstream); upstream.Close() }()
	defer client.Close()

	if tcp, ok := client.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	key := tlsStrategyKey{epoch: epoch, origin: host, port: port, role: "bridge"}
	if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buf.Flush() != nil {
		return
	}
	// The read side owns replacement. Closing a stalled socket before acquiring
	// the upload lock also releases the old governor permit before redial.
	var upload bridgeUpload
	strategy := b.tls.strategy(key)
	started := time.Now()
	var deadlineMu sync.Mutex
	awaiting := true
	arm := func(retry bool) {
		f := newRecordFramingConn(req.Context(), upstream, strategy)
		if !retry && dispatch != nil {
			f.onFirstWrite = dispatch.wrote
		}
		socket := upstream
		_ = socket.SetReadDeadline(time.Now().Add(8 * time.Second))
		f.onFirstRecord = func() {
			deadlineMu.Lock()
			defer deadlineMu.Unlock()
			if awaiting {
				started = time.Now()
				_ = socket.SetReadDeadline(started.Add(7 * time.Second))
			}
		}
		upload.dst = f
	}
	arm(false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.CopyBuffer(&upload, buf.Reader, make([]byte, 16<<10))
		upload.mu.Lock()
		defer upload.mu.Unlock()
		upload.closed = true
		_ = upload.dst.CloseWrite()
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		awaiting = false
		_ = upload.dst.SetReadDeadline(time.Now().Add(DefaultHalfCloseDrainTimeout))
	}()
	defer func() { client.Close(); upstream.Close(); <-done }()
	buffer := make([]byte, 16<<10)
	for attempt := 0; ; attempt++ {
		n, readErr := upstream.Read(buffer)
		deadlineMu.Lock()
		if awaiting {
			_ = upstream.SetReadDeadline(time.Time{})
		}
		awaiting = false
		elapsed := time.Since(started)
		deadlineMu.Unlock()
		if n == 0 {
			upstream.Close()
			// A read reset may race a successful final ClientHello write. Synchronize
			// after closing the socket so blocked writers have a chance to finish.
			upload.mu.Lock()
			upload.mu.Unlock()
		}
		failed := n == 0 && retryable(readErr)
		if b.tls.epoch.Load() == epoch {
			status := "DNS " + result.Tier + "  /  TLS " + string(strategy)
			b.status.Store(&status)
			if b.logger != nil {
				b.logger.Log("TRANSPORT_RESULT", map[string]any{"dns_tier": result.Tier, "dns_provider": result.Provider, "framing_strategy": string(strategy), "failure_class": failureClass(readErr), "dial_ms": tcpLatency.Milliseconds(), "first_byte_ms": elapsed.Milliseconds()})
			}
		}
		if upload.dst.firstTLS.Load() && (failed || n > 0 && buffer[0] == 22) {
			b.tls.bridgeOutcome(key, strategy, failed)
			if connectedAddress.IsValid() && req.Context().Err() == nil {
				b.regions.Observe(scope, connectedAddress, regionSample{tcp: tcpLatency, firstByte: elapsed, failed: failed}, time.Now())
			}
		}
		if n > 0 {
			if _, err := writeFramingBytes(client, buffer[:n]); err == nil && readErr == nil {
				_, _ = io.CopyBuffer(client, upstream, buffer)
			}
			return
		}
		if !failed || attempt > 0 || !b.tls.compat || key.epoch != b.tls.epoch.Load() {
			return
		}
		upload.mu.Lock()
		_, _, valid := LocateSNIRange(upload.hello)
		if !valid || upload.closed || !upload.dst.firstTLS.Load() {
			upload.mu.Unlock()
			return
		}
		retryCtx, stop := context.WithTimeout(req.Context(), 3500*time.Millisecond)
		dispatch.attemptedDial()
		replacement, e := dialValidatedAddresses(retryCtx, "tcp", host, port, addrs, actualDial)
		stop()
		if e != nil {
			upload.mu.Unlock()
			return
		}
		if key.epoch != b.tls.epoch.Load() || !b.track(client, replacement) {
			replacement.Close()
			upload.mu.Unlock()
			return
		}
		b.mu.Lock()
		delete(b.active, upstream)
		b.mu.Unlock()
		upstream = replacement
		strategy = b.tls.strategy(key)
		awaiting = true
		arm(true)
		_ = replacement.SetWriteDeadline(time.Now().Add(8 * time.Second))
		_, e = upload.dst.Write(upload.hello)
		_ = replacement.SetWriteDeadline(time.Time{})
		upload.hello = nil
		upload.mu.Unlock()
		if e != nil {
			return
		}
	}
}

type bridgeUpload struct {
	mu     sync.Mutex
	dst    *RecordFramingConn
	hello  []byte
	closed bool
}

func (u *bridgeUpload) Write(p []byte) (int, error) {
	u.mu.Lock()
	if u.dst.sent.Load() {
		u.hello = nil
		dst := u.dst
		u.mu.Unlock()
		return dst.Write(p)
	}
	defer u.mu.Unlock()
	if len(u.hello)+len(p) <= 16389 {
		u.hello = append(u.hello, p...)
	} else {
		u.hello = nil
	}
	n, e := u.dst.Write(p)
	if e != nil || u.dst.sent.Load() && len(u.hello) != u.dst.recordSize {
		u.hello = nil
	}
	return n, e
}

func (b *LocalTransportBridge) track(client, upstream net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.active[client] = struct{}{}
	b.active[upstream] = struct{}{}
	return true
}

func (b *LocalTransportBridge) untrack(client, upstream net.Conn) {
	b.mu.Lock()
	delete(b.active, client)
	delete(b.active, upstream)
	b.mu.Unlock()
}

func (b *LocalTransportBridge) Close(ctx context.Context) error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		server := b.server
		conns := make([]net.Conn, 0, len(b.active))
		for conn := range b.active {
			conns = append(conns, conn)
		}
		b.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		if server != nil {
			_ = server.Close()
		}
		go func() { b.wg.Wait(); close(b.drained) }()
	})
	select {
	case <-b.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
