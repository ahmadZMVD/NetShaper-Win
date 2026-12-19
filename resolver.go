package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"

	"strconv"
	"strings"
	"sync"
	"time"
)

type IPRejectReason string

const (
	IPRejectReserved IPRejectReason = "reserved"
	IPRejectZone     IPRejectReason = "zone"
	IPRejectSinkhole IPRejectReason = "sinkhole"
	IPRejectInvalid  IPRejectReason = "invalid"
)

var (
	ErrPreNetworkLocalBlock = errors.New("PRE_NETWORK_LOCAL_BLOCK")
	ErrDNSFailure           = errors.New("DNS_TIMEOUT_OR_FAIL")
	globalIPv6              = netip.MustParsePrefix("2000::/3")
	blockedPublic           = publicDenyPrefixes()
)

type IPRejectError struct{ Reason IPRejectReason }

func (e *IPRejectError) Error() string {
	return fmt.Sprintf("%s (%s)", ErrPreNetworkLocalBlock, e.Reason)
}
func (e *IPRejectError) Unwrap() error { return ErrPreNetworkLocalBlock }

func publicDenyPrefixes() []netip.Prefix {
	ranges := strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001::/23 2001:db8::/32 2002::/16 3fff::/20")
	out := make([]netip.Prefix, 0, len(ranges))
	for _, prefix := range ranges {
		out = append(out, netip.MustParsePrefix(prefix))
	}
	return out
}

func validPublicLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func canonicalPublicHost(name string) (string, error) {
	if ip, err := netip.ParseAddr(name); err == nil {
		if ip.Zone() != "" {
			return "", &IPRejectError{IPRejectZone}
		}
		return ip.Unmap().String(), nil
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > 253 || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "", &IPRejectError{IPRejectInvalid}
	}
	for _, label := range strings.Split(name, ".") {
		if !validPublicLabel(label) {
			return "", &IPRejectError{IPRejectInvalid}
		}
	}
	return name, nil
}

func validatePublicAddress(host string, addr netip.Addr) (netip.Addr, error) {
	if !addr.IsValid() {
		return netip.Addr{}, &IPRejectError{IPRejectInvalid}
	}
	if addr.Zone() != "" {
		return netip.Addr{}, &IPRejectError{IPRejectZone}
	}
	addr = addr.Unmap()
	if netip.MustParsePrefix("10.10.34.0/24").Contains(addr) {
		return netip.Addr{}, &IPRejectError{"IRAN_SINKHOLE"}
	}
	if addr.Is6() && !globalIPv6.Contains(addr) {
		return netip.Addr{}, &IPRejectError{IPRejectReserved}
	}
	for _, network := range blockedPublic {
		if network.Contains(addr) {
			return netip.Addr{}, &IPRejectError{IPRejectReserved}
		}
	}
	if addr == netip.MustParseAddr("216.239.38.120") && host != "google.com" && !strings.HasSuffix(host, ".google.com") {
		return netip.Addr{}, &IPRejectError{IPRejectSinkhole}
	}
	return addr, nil
}

func publicDestination(target string) (string, string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", "", &IPRejectError{IPRejectInvalid}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", "", &IPRejectError{IPRejectInvalid}
	}
	host, err = canonicalPublicHost(host)
	if err != nil {
		return "", "", err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, err := validatePublicAddress(host, addr); err != nil {
			return "", "", err
		}
	}
	return host, port, nil
}

type publicDialFunc func(context.Context, string, string) (net.Conn, error)

func guardedSystemDial(ctx context.Context, network, target string) (net.Conn, error) {
	host, port, err := publicDestination(target)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{literal}
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, errors.Join(ErrDNSFailure, err)
		}
	}
	return dialValidatedAddresses(ctx, network, host, port, addresses, (&net.Dialer{}).DialContext)
}

func dialValidatedAddresses(ctx context.Context, network, host, port string, addresses []netip.Addr, dial publicDialFunc) (net.Conn, error) {
	if err := validateSet(host, addresses); err != nil {
		return nil, err
	}
	var last error = ErrDNSFailure
	for _, ipv4 := range []bool{true, false} {
		for _, addr := range addresses {
			if addr.Unmap().Is4() != ipv4 {
				continue
			}
			accepted, err := validatePublicAddress(host, addr)
			if err != nil {
				last = err
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			conn, err := dial(ctx, network, net.JoinHostPort(accepted.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
	}
	return nil, last
}

type ResolveResult struct {
	Addrs           []netip.Addr
	Tier            string
	Provider        string
	Rejected        int
	PreNetworkAbort bool
}

type dohProvider struct {
	name         string
	exchange     func(context.Context, []byte) ([]byte, time.Duration, error)
	transport    *http.Transport
	tlsDial      *AdaptiveTLSDialer
	score        float64
	ewma         time.Duration
	failures     int
	circuitUntil time.Time
}

type dohStatusError struct {
	code  int
	retry time.Duration
}

func (e *dohStatusError) Error() string { return fmt.Sprintf("DoH HTTP status %d", e.code) }

func newDoHProvider(address netip.Addr, serverName string, dial publicDialFunc, compatTLS bool) (dohProvider, error) {
	if _, err := validatePublicAddress(serverName, address); err != nil {
		return dohProvider{}, err
	}
	if serverName == "" {
		serverName = address.String()
	}
	name, err := canonicalPublicHost(serverName)
	if err != nil {
		return dohProvider{}, err
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(address.String(), "443"), Path: "/dns-query"}
	tlsDial := newAdaptiveTLSDialer(compatTLS, dial)
	tlsDial.doh = true
	transport := newManagedHTTPTransport(dial, tlsDial, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}, true)
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return dohProvider{
		name: name, transport: transport, tlsDial: tlsDial,
		exchange: func(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
			start := time.Now()
			ctx = context.WithValue(ctx, dialEpochKey{}, tlsDial.epoch.Load())
			ctx = context.WithValue(ctx, dohAttemptKey{}, ctx)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(query))
			if err != nil {
				return nil, 0, err
			}
			req.Host = name
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, err := client.Do(req)
			if err != nil {
				return nil, time.Since(start), err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, time.Since(start), &dohStatusError{resp.StatusCode, ParseRetryAfterAt("Retry-After: "+resp.Header.Get("Retry-After"), time.Now())}
			}
			packet, err := io.ReadAll(io.LimitReader(resp.Body, dnsMaxMessage+1))
			if len(packet) > dnsMaxMessage {
				return nil, time.Since(start), errMalformedDNS
			}
			return packet, time.Since(start), err
		},
	}, nil
}

type resolverCacheEntry struct {
	host    string
	result  ResolveResult
	err     error
	expires time.Time
}

type resolverFlight struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	epoch   uint64
	result  ResolveResult
	err     error
}

type HardenedResolver struct {
	health     map[healthKey]providerHealth
	udpUntil   map[healthKey]time.Time
	fixedOrder bool
	direct     publicDialFunc
	system     func(context.Context, string, string) ([]netip.Addr, error)
	mu         sync.Mutex
	clock      func() time.Time
	epoch      uint64
	closed     bool
	providers  []dohProvider
	flights    map[string]*resolverFlight
	cache      map[string]*list.Element
	lru        list.List
	wg         sync.WaitGroup
}

func newHardenedResolver(providers []dohProvider, clock func() time.Time) *HardenedResolver {
	if clock == nil {
		clock = time.Now
	}
	providers = slices.Clone(providers)
	for i := range providers {
		providers[i].score = 0.8
	}
	return &HardenedResolver{clock: clock, health: make(map[healthKey]providerHealth), udpUntil: make(map[healthKey]time.Time), epoch: 1, providers: providers,
		flights: make(map[string]*resolverFlight), cache: make(map[string]*list.Element)}
}

func (r *HardenedResolver) Resolve(ctx context.Context, input string) (ResolveResult, error) {
	rejected := ResolveResult{PreNetworkAbort: true}
	if err := ctx.Err(); err != nil {
		return rejected, err
	}
	host, err := canonicalPublicHost(input)
	if err != nil {
		return rejected, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip, err = validatePublicAddress(host, ip)
		if err != nil {
			rejected.Rejected = 1
			return rejected, err
		}
		return ResolveResult{Addrs: []netip.Addr{ip}, Tier: "literal"}, nil
	}
	now := r.clock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return rejected, context.Canceled
	}
	if elem := r.cache[host]; elem != nil {
		entry := elem.Value.(resolverCacheEntry)
		if now.Before(entry.expires) {
			r.lru.MoveToFront(elem)
			r.mu.Unlock()
			result := entry.result
			result.Addrs = slices.Clone(result.Addrs)
			result.Tier = "cache"
			return result, entry.err
		}
		delete(r.cache, host)
		r.lru.Remove(elem)
	}
	flight := r.flights[host]
	if flight == nil {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 2*time.Second {
			r.mu.Unlock()
			return rejected, errors.Join(ErrDNSFailure, context.DeadlineExceeded)
		}
		if len(r.flights) >= 32 {
			r.mu.Unlock()
			return rejected, ErrDNSFailure
		}
		work, cancel := context.WithTimeout(context.Background(), resolverTotalTimeout)
		flight = &resolverFlight{cancel: cancel, done: make(chan struct{}), epoch: r.epoch}
		r.flights[host] = flight
		r.wg.Add(1)
		go r.resolveOwner(work, host, flight)
	}
	if flight.waiters >= 64 {
		r.mu.Unlock()
		return rejected, ErrDNSFailure
	}
	flight.waiters++
	r.mu.Unlock()

	select {
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return rejected, err
		}
		result := flight.result
		result.Addrs = slices.Clone(result.Addrs)
		return result, flight.err
	case <-ctx.Done():
		r.mu.Lock()
		flight.waiters--
		last := flight.waiters == 0 && r.flights[host] == flight
		if last {
			delete(r.flights, host)
		}
		r.mu.Unlock()
		if last {
			flight.cancel()
		}
		return rejected, ctx.Err()
	}
}

func (r *HardenedResolver) resolveOwner(ctx context.Context, host string, flight *resolverFlight) {
	defer r.wg.Done()
	defer flight.cancel()
	result, ttl, err := r.resolveProviders(ctx, host, flight.epoch)
	r.mu.Lock()
	if r.flights[host] == flight {
		delete(r.flights, host)
		if ttl > 0 && ctx.Err() == nil && r.epoch == flight.epoch {
			r.cache[host] = r.lru.PushFront(resolverCacheEntry{host: host, result: result, err: err, expires: r.clock().Add(ttl)})
			if r.lru.Len() > 512 {
				elem := r.lru.Back()
				delete(r.cache, elem.Value.(resolverCacheEntry).host)
				r.lru.Remove(elem)
			}
		}
	}
	if r.closed || r.epoch != flight.epoch || ctx.Err() != nil {
		result = ResolveResult{PreNetworkAbort: true}
		err = context.Canceled
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}
	flight.result, flight.err = result, err
	close(flight.done)
	r.mu.Unlock()
}

const (
	normalDoHAttemptBudget = 2500 * time.Millisecond
	compatDoHAttemptBudget = 5500 * time.Millisecond
	resolverWorkTimeout    = 8 * time.Second
)

func (r *HardenedResolver) scoreResult(index int, epoch uint64, rtt time.Duration, err error) {
	r.observe(healthKey{"other", index}, epoch, rtt, err)
}
func (r *HardenedResolver) updateScore(p *dohProvider, rtt time.Duration, err error) {
	if err == nil {
		p.score = min(1, p.score+0.1)
		p.failures = 0
		if p.ewma == 0 {
			p.ewma = rtt
		} else {
			p.ewma = (3*p.ewma + rtt) / 4
		}
		return
	}
	if errors.Is(err, errDNSNoData) {
		return
	}
	p.failures++
	decay, hold := 0.3, 30*time.Second
	var status *dohStatusError
	if errors.As(err, &status) && status.code == http.StatusTooManyRequests {
		decay, hold = 0.5, max(hold, status.retry)
	} else if errors.Is(err, context.DeadlineExceeded) {
		decay = 0.4
	}
	if errors.Is(err, ErrPreNetworkLocalBlock) {
		decay = 1
	}
	p.score = max(0, p.score-decay)
	if p.score < 0.3 || p.failures >= 2 || (status != nil && status.code == http.StatusTooManyRequests) {
		p.circuitUntil = r.clock().Add(hold)
	}
}

func (r *HardenedResolver) FlushOnNetworkChange(epoch uint64) {
	r.reset(epoch, false)
}

func (r *HardenedResolver) reset(epoch uint64, closed bool) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = closed
	if epoch == 0 && !closed {
		epoch = r.epoch + 1
	}
	r.epoch = epoch
	flights := r.flights
	r.flights = make(map[string]*resolverFlight)
	clear(r.cache)
	clear(r.health)
	clear(r.udpUntil)
	r.lru.Init()
	for i := range r.providers {
		if d := r.providers[i].tlsDial; d != nil {
			d.reset()
		}
		r.providers[i].score = 0.8
		r.providers[i].failures = 0
		r.providers[i].ewma = 0
		r.providers[i].circuitUntil = time.Time{}
	}
	r.mu.Unlock()
	for _, f := range flights {
		f.cancel()
	}
	r.closeIdleConnections()
}

func (r *HardenedResolver) Close() {
	r.reset(0, true)
	r.wg.Wait()
}

type dohEndpoint struct {
	address netip.Addr
	server  string
}

func parseDoHEndpoints(raw string) ([]dohEndpoint, error) {
	if len(raw) > 1024 || strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '"' || r == 39 }) >= 0 {
		return nil, errors.New("invalid DoH endpoint text")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultDoH
	}
	list := strings.Split(raw, ",")
	if len(list) > 8 {
		return nil, errors.New("too many DoH endpoints")
	}
	out := make([]dohEndpoint, 0, len(list))
	for _, entry := range list {
		ip, name, _ := strings.Cut(strings.TrimSpace(entry), "=")
		address, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, errors.New("DoH endpoint requires a public IP literal")
		}
		if name == "" {
			name = address.String()
		}
		name, err = canonicalPublicHost(name)
		if err != nil {
			return nil, err
		}
		address, err = validatePublicAddress(name, address)
		if err != nil {
			return nil, err
		}
		out = append(out, dohEndpoint{address, name})
	}
	return out, nil
}

func newConfiguredResolver(raw string, dial publicDialFunc, pool, compatTLS bool) (*HardenedResolver, error) {
	settings, err := parseDoHEndpoints(raw)
	if err != nil {
		return nil, err
	}

	providers := make([]dohProvider, 0, len(settings))
	for _, provider := range settings {
		endpoint, err := newDoHProvider(provider.address, provider.server, dial, compatTLS)
		if err != nil {
			return nil, err
		}
		providers = append(providers, endpoint)
	}
	r := newHardenedResolver(providers, time.Now)
	r.fixedOrder = !pool
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	r.direct = dial
	r.system = net.DefaultResolver.LookupNetIP
	return r, nil
}

func (r *HardenedResolver) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	return r.dialWith(ctx, network, target, (&net.Dialer{}).DialContext)
}

func (r *HardenedResolver) dialWith(ctx context.Context, network, target string, dial publicDialFunc) (net.Conn, error) {
	host, port, err := publicDestination(target)
	if err != nil {
		return nil, err
	}
	result, err := r.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return dialValidatedAddresses(ctx, network, host, port, result.Addrs, dial)
}

func (r *HardenedResolver) closeIdleConnections() {
	for index := range r.providers {
		if tr := r.providers[index].transport; tr != nil {
			tr.CloseIdleConnections()
		}
	}
}
