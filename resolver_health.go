package main

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const legacyDoH = "208.67.222.222=doh.opendns.com,1.1.1.1=cloudflare-dns.com,208.67.220.220=doh.opendns.com"
const defaultDoH = "1.1.1.1=cloudflare-dns.com,1.0.0.1=cloudflare-dns.com,9.9.9.9=dns.quad9.net,149.112.112.112=dns.quad9.net,8.8.8.8=dns.google,8.8.4.4=dns.google,146.112.41.2=doh.opendns.com"
const resolverTotalTimeout = resolverWorkTimeout + 4500*time.Millisecond + 3*time.Second

type targetKey struct{}

func targetClass(host string) string {
	switch {
	case strings.HasSuffix(host, ".rel.tunnels.api.visualstudio.com"):
		return "relay"
	case host == "api.github.com" || host == "github.com":
		return "github"
	default:
		return "other"
	}
}

type healthKey struct {
	class string
	index int
}
type providerHealth struct {
	stats   dohProvider
	expires time.Time
}

func (r *HardenedResolver) order(class string) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	ids := make([]int, 0, len(r.providers))
	scores := make([]dohProvider, len(r.providers))
	for i := range r.providers {
		h := r.health[healthKey{class, i}]
		if !now.Before(h.expires) || r.fixedOrder {
			h.stats = dohProvider{score: 0.8}
		}
		scores[i] = h.stats
		if !now.Before(h.stats.circuitUntil) {
			ids = append(ids, i)
		}
	}
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := scores[ids[i]], scores[ids[j]]
		if a.score != b.score {
			return a.score > b.score
		}
		return a.ewma < b.ewma
	})
	return ids
}
func (r *HardenedResolver) observe(k healthKey, epoch uint64, rtt time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.epoch != epoch || r.closed || errors.Is(err, context.Canceled) {
		return
	}
	h := r.health[k]
	now := r.clock()
	if !now.Before(h.expires) {
		h.stats = dohProvider{score: 0.8}
	}
	r.updateScore(&h.stats, rtt, err)
	h.expires = now.Add(10 * time.Minute)
	r.health[k] = h
	if k.class == "other" {
		p := &r.providers[k.index]
		p.score, p.failures, p.circuitUntil, p.ewma = h.stats.score, h.stats.failures, h.stats.circuitUntil, h.stats.ewma
	}
}

type dnsOutcome struct {
	reply dnsAnswer
	index int
	err   error
}

func (r *HardenedResolver) queryFamily(ctx context.Context, host string, family uint16, epoch uint64) (ResolveResult, time.Duration, error) {
	class := targetClass(host)
	ids := r.order(class)
	ctx, cancel := context.WithCancel(context.WithValue(ctx, targetKey{}, class))
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	out := make(chan dnsOutcome, len(ids))
	// Preserve ordered failover for short lists. Larger lists overlap at most four dials.
	lanes := 1
	if len(ids) > 2 {
		lanes = min(4, len(ids))
	}
	for lane := 0; lane < lanes; lane++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if lane > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(lane) * 75 * time.Millisecond):
				}
			}
			for i := lane; i < len(ids) && ctx.Err() == nil; i += lanes {
				id := ids[i]
				p := &r.providers[id]
				budget := normalDoHAttemptBudget
				if p.tlsDial != nil && p.tlsDial.compat {
					budget = compatDoHAttemptBudget
				}
				if i+lanes < len(ids) && lanes > 1 {
					budget = min(budget, 3700*time.Millisecond)
				}
				attempt, stop := context.WithTimeout(ctx, budget)
				q := dnsQuery(host, family)
				body, rtt, e := p.exchange(attempt, q)
				if attempt.Err() != nil {
					e = attempt.Err()
				}
				stop()
				var ans dnsAnswer
				if e == nil {
					ans, e = decodeDNSAnswer(body, q, host, family)
				}
				if e == nil && !ans.nxdomain {
					e = validateSet(host, ans.addresses)
				}
				if ctx.Err() != nil {
					return
				}
				if class == "other" {
					r.scoreResult(id, epoch, rtt, e)
				} else {
					r.observe(healthKey{class, id}, epoch, rtt, e)
				}
				out <- dnsOutcome{ans, i, e}
				if e == nil {
					return
				}
			}
		}()
	}
	result := ResolveResult{PreNetworkAbort: true}
	last := ErrDNSFailure
	noData := false
	for range ids {
		select {
		case <-ctx.Done():
			return result, 0, ctx.Err()
		case v := <-out:
			if v.err != nil {
				last = v.err
				noData = noData || errors.Is(last, errDNSNoData)
				if errors.Is(last, ErrPreNetworkLocalBlock) {
					result.Rejected++
				}
				continue
			}
			if v.reply.nxdomain {
				return result, v.reply.ttl, errDNSNameNotFound
			}
			result.PreNetworkAbort = false
			result.Addrs = v.reply.addresses
			result.Tier = "primary_ip_doh"
			if v.index > 0 {
				result.Tier = "secondary_ip_doh"
			}
			result.Provider = providerID(ids[v.index])
			return result, v.reply.ttl, nil
		}
	}
	if noData {
		return result, 0, errDNSNoData
	}
	return result, 0, last
}
func validateSet(host string, ips []netip.Addr) error {
	if len(ips) == 0 {
		return errDNSNoData
	}
	for _, ip := range ips {
		if _, e := validatePublicAddress(host, ip); e != nil {
			return e
		}
	}
	return nil
}
func (r *HardenedResolver) resolveProviders(ctx context.Context, host string, epoch uint64) (ResolveResult, time.Duration, error) {
	doh, stop := context.WithTimeout(ctx, resolverWorkTimeout)
	defer stop()
	result, ttl, e := r.queryFamily(doh, host, dnsA, epoch)
	if errors.Is(e, errDNSNoData) {
		result, ttl, e = r.queryFamily(doh, host, dnsAAAA, epoch)
	}
	if e == nil || errors.Is(e, errDNSNameNotFound) {
		return result, ttl, e
	}
	if r.direct != nil && ctx.Err() == nil {
		return r.resolveFallback(ctx, host, epoch)
	}
	return result, 0, errors.Join(ErrDNSFailure, e)
}
