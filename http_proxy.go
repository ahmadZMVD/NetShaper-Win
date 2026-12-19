package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxHeaderBytes    = 32 * 1024
	headerReadTimeout = 5 * time.Second
	maxHTTPConns      = 256
)

type ProxyHealthState struct {
	directFlows, tunneledFlows                          atomic.Uint64
	activeConns, consecutiveUpstreamErrors, lastFaultAt atomic.Int64
	listenerAlive, failed                               atomic.Bool
	lastFaultCode                                       atomic.Pointer[ProxyHealthCode]
	lastFaultReason                                     atomic.Pointer[string]
}

func (h *ProxyHealthState) fault(code ProxyHealthCode, reason string) {
	h.lastFaultAt.Store(time.Now().Unix())
	h.lastFaultCode.Store(&code)
	h.lastFaultReason.Store(&reason)
	if code == ProxyHealthFaultListener {
		h.failed.Store(true)
	}
}

type HTTPProxy struct {
	ProxyHealthState
	ln       net.Listener
	socks    string
	blocked  []uint16
	policy   atomic.Pointer[routePolicy]
	dial     publicDialFunc
	ctx      context.Context
	cancel   context.CancelFunc
	slots    chan struct{}
	tunneled chan struct{}
	mu       sync.Mutex
	sockets  map[net.Conn]bool
	wg       sync.WaitGroup
	done     chan struct{}
}

func startHTTPProxy(port uint16, socks string, blocked []uint16, policy *routePolicy, dial publicDialFunc) (*HTTPProxy, error) {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &HTTPProxy{dial: dial, ln: l, socks: socks, blocked: append(append([]uint16(nil), blocked...), uint16(l.Addr().(*net.TCPAddr).Port)), ctx: ctx, cancel: cancel, slots: make(chan struct{}, maxHTTPConns), tunneled: make(chan struct{}, maxHTTPConns-64), sockets: make(map[net.Conn]bool), done: make(chan struct{})}
	p.policy.Store(policy)
	p.listenerAlive.Store(true)
	go p.accept()
	return p, nil
}

func (p *HTTPProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		c.Close()
		return false
	}
	p.sockets[c] = true
	return true
}
func (p *HTTPProxy) drop(c net.Conn) {
	c.Close()
	p.mu.Lock()
	delete(p.sockets, c)
	p.mu.Unlock()
}
func (p *HTTPProxy) Stop(ctx context.Context) error {
	p.cancel()
	p.ln.Close()
	p.mu.Lock()
	for c := range p.sockets {
		c.Close()
	}
	p.mu.Unlock()
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *HTTPProxy) accept() {
	defer func() {
		if recover() != nil || p.ctx.Err() == nil {
			p.fault(ProxyHealthFaultListener, "listener_fault")
		}
		p.listenerAlive.Store(false)
		p.ln.Close()
		p.wg.Wait()
		close(p.done)
	}()
	for {
		c, e := p.ln.Accept()
		if e != nil {
			return
		}
		select {
		case p.slots <- struct{}{}:
			if !p.track(c) {
				<-p.slots
				return
			}
			p.wg.Add(1)
			go p.handle(c)
		default:
			proxyError(c, 503)
			c.Close()
		}
	}
}
func proxyError(c net.Conn, code int) {
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _ = io.CopyN(io.Discard, c, 64*1024)
}

// Reject ambiguous framing before net/http normalizes Transfer-Encoding.
func readProxyRequest(c net.Conn) (*http.Request, *bufio.Reader, int) {
	_ = c.SetReadDeadline(time.Now().Add(headerReadTimeout))
	b := bufio.NewReaderSize(c, maxHeaderBytes)
	var header bytes.Buffer
	cl, te := false, false
	for {
		line, e := b.ReadSlice('\n')
		if errors.Is(e, bufio.ErrBufferFull) || header.Len()+len(line) > maxHeaderBytes {
			return nil, nil, 431
		}
		if e != nil || len(line) < 2 || line[len(line)-2] != '\r' {
			return nil, nil, 400
		}
		if header.Len() > 0 && len(line) > 2 {
			k, _, ok := bytes.Cut(line, []byte(":"))
			if !ok || len(k) == 0 || bytes.ContainsAny(k, " \t") {
				return nil, nil, 400
			}
			switch {
			case bytes.EqualFold(k, []byte("Content-Length")):
				if cl || te {
					return nil, nil, 400
				}
				cl = true
			case bytes.EqualFold(k, []byte("Transfer-Encoding")):
				if te || cl {
					return nil, nil, 400
				}
				te = true
			}
		}
		header.Write(line)
		if len(line) == 2 {
			break
		}
	}
	reader := bufio.NewReader(io.MultiReader(&header, b))
	req, e := http.ReadRequest(reader)
	if e != nil || req.ProtoMajor != 1 || req.ProtoMinor > 1 || req.Host == "" || req.URL.User != nil || req.URL.Fragment != "" {
		return nil, nil, 400
	}
	if req.Method == "CONNECT" {
		if req.ContentLength != 0 || te || req.RequestURI != req.URL.Host {
			return nil, nil, 400
		}
		// MultiReader consumes the header alone on its first read. The tail is still in b.
		return req, b, 0
	}
	if req.URL.Scheme != "http" || req.URL.Host == "" || req.URL.Opaque != "" {
		return nil, nil, 400
	}
	return req, reader, 0
}

func (p *HTTPProxy) handle(c net.Conn) {
	defer p.wg.Done()
	defer func() { <-p.slots }()
	defer p.drop(c)
	defer func() {
		if recover() != nil {
			p.fault(ProxyHealthFaultListener, "listener_fault")
		}
	}()
	p.activeConns.Add(1)
	defer p.activeConns.Add(-1)
	r, br, code := readProxyRequest(c)
	if code != 0 {
		proxyError(c, code)
		return
	}
	_ = c.SetDeadline(time.Time{})
	connect := r.Method == "CONNECT"
	host := r.URL.Hostname()
	port := r.URL.Port()
	if !connect && port == "" && !strings.HasSuffix(r.URL.Host, ":") {
		port = "80"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	name := strings.TrimSuffix(host, ".")
	ip, ipErr := netip.ParseAddr(name)
	if err != nil || n == 0 || ipErr != nil && !validRouteName(name) || ip.Zone() != "" || strings.Contains(host, ":") != strings.HasPrefix(r.URL.Host, "[") {
		proxyError(c, 400)
		return
	}
	decision := p.policy.Load().Decide(host, uint16(n), p.blocked)
	if decision.Action == RouteActionDenyLoop {
		proxyError(c, 403)
		return
	}
	if decision.Action == RouteActionTunnel {
		select {
		case p.tunneled <- struct{}{}:
			defer func() { <-p.tunneled }()
		default:
			proxyError(c, 503)
			return
		}
	}
	dst := net.JoinHostPort(host, port)
	up, err := p.open(dst, decision.Action)
	if err != nil {
		if decision.Action == RouteActionDirect {
			p.fault(ProxyHealthIdle, "bypass_direct_err")
		}
		switch {
		case errors.Is(err, errLocalLoop):
			proxyError(c, 403)
		case isTimeout(err):
			proxyError(c, 504)
		default:
			proxyError(c, 502)
		}
		return
	}
	defer p.drop(up)
	touchHTTP(c, up)
	if connect {
		if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if count := br.Buffered(); count > 0 {
			if _, err = io.CopyN(up, br, int64(count)); err != nil {
				return
			}
		}
		p.tunnel(c, up, c, up)
		return
	}
	p.forward(c, up, r, br)
}

var errLocalLoop = errors.New("local destination denied")

func (p *HTTPProxy) open(dst string, action RouteAction) (net.Conn, error) {
	timeout := 8 * time.Second
	addr := dst
	if action == RouteActionTunnel {
		timeout = 2 * time.Second
		addr = p.socks
	}
	ctx, cancel := context.WithTimeout(p.ctx, timeout)
	defer cancel()
	dial := p.dial
	if dial == nil {
		d := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
		if action == RouteActionDirect {
			host, port, _ := net.SplitHostPort(dst)
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errLocalLoop
			}
			for _, ip := range ips {
				ip = ip.Unmap()
				if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
					return nil, errLocalLoop
				}
			}
			// Pin the checked addresses. Never resolve a direct target a second time.
			dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				for _, ip := range ips {
					var conn net.Conn
					conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
				}
				return nil, err
			}
		}
		if dial == nil {
			dial = d.DialContext
		}
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		if action == RouteActionTunnel {
			p.consecutiveUpstreamErrors.Add(1)
			p.fault(ProxyHealthDegradedUp, "upstream_offline")
		}
		return nil, err
	}
	if !p.track(conn) {
		return nil, context.Canceled
	}
	if action == RouteActionDirect {
		p.directFlows.Add(1)
		return conn, nil
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err = socksHandshake(conn, dst); err != nil {
		p.drop(conn)
		if !errors.Is(err, errSOCKSTarget) {
			p.consecutiveUpstreamErrors.Add(1)
			p.fault(ProxyHealthDegradedUp, "upstream_offline")
		}
		return nil, err
	}
	p.consecutiveUpstreamErrors.Store(0)
	p.tunneledFlows.Add(1)
	return conn, nil
}

var errSOCKSTarget = errors.New("destination unavailable")

func socksHandshake(conn net.Conn, dst string) error {
	var reply [258]byte
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return errors.New("invalid SOCKS greeting")
	}
	request, err := buildSOCKS5ConnectRequest(dst)
	if err != nil {
		return err
	}
	if _, err = conn.Write(request); err != nil {
		return err
	}
	if _, err = io.ReadFull(conn, reply[:4]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return errors.New("invalid SOCKS reply")
	}
	if reply[1] != 0 {
		return errSOCKSTarget
	}
	var count int
	switch reply[3] {
	case 1:
		count = 4
	case 4:
		count = 16
	case 3:
		if _, err = io.ReadFull(conn, reply[:1]); err != nil {
			return err
		}
		count = int(reply[0])
		if count == 0 {
			return errors.New("empty bound name")
		}
	default:
		return errors.New("invalid address type")
	}
	_, err = io.ReadFull(conn, reply[:count+2])
	return err
}
