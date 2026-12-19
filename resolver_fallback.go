package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

var directIPs = []string{"78.157.42.100", "78.157.42.101", "178.22.122.100", "185.51.200.2"}

func (r *HardenedResolver) directQuery(ctx context.Context, network, server, host string) (dnsAnswer, error) {
	budget := 2 * time.Second
	if network == "tcp" {
		budget = 2500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	c, e := r.direct(ctx, network, net.JoinHostPort(server, "53"))
	if e != nil {
		return dnsAnswer{}, e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	q := dnsQuery(host, dnsA)
	msg := q
	if network == "tcp" {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, e = writeFramingBytes(c, msg); e != nil {
		return dnsAnswer{}, e
	}
	var pkt []byte
	if network == "tcp" {
		var size [2]byte
		if _, e = io.ReadFull(c, size[:]); e != nil {
			return dnsAnswer{}, e
		}
		pkt = make([]byte, binary.BigEndian.Uint16(size[:]))
		_, e = io.ReadFull(c, pkt)
	} else {
		pkt = make([]byte, dnsMaxMessage)
		var n int
		n, e = c.Read(pkt)
		pkt = pkt[:n]
	}
	if ctx.Err() != nil {
		return dnsAnswer{}, ctx.Err()
	}
	if e != nil {
		return dnsAnswer{}, e
	}
	ans, e := decodeDNSAnswer(pkt, q, host, dnsA)
	if e == nil {
		e = validateSet(host, ans.addresses)
	}
	return ans, e
}
func (r *HardenedResolver) resolveFallback(ctx context.Context, host string, epoch uint64) (ResolveResult, time.Duration, error) {
	direct, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	out := make(chan dnsOutcome, len(directIPs))
	var wg sync.WaitGroup
	class := targetClass(host)
	for i, server := range directIPs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i > 0 {
				select {
				case <-direct.Done():
					return
				case <-time.After(time.Duration(i) * 60 * time.Millisecond):
				}
			}
			k := healthKey{class, i}
			r.mu.Lock()
			tcp := r.clock().Before(r.udpUntil[k])
			r.mu.Unlock()
			var a dnsAnswer
			var e error
			if !tcp {
				a, e = r.directQuery(direct, "udp", server, host)
				tcp = retryable(e) || errors.Is(e, errTruncatedDNS)
				if tcp && direct.Err() == nil {
					r.mu.Lock()
					if epoch == r.epoch && !r.closed {
						r.udpUntil[k] = r.clock().Add(5 * time.Minute)
					}
					r.mu.Unlock()
				}
			}
			if tcp && direct.Err() == nil {
				a, e = r.directQuery(direct, "tcp", server, host)
			}
			if direct.Err() != nil {
				return
			}
			out <- dnsOutcome{a, i, e}
		}()
	}
	defer func() { cancel(); wg.Wait() }()
wait:
	for range directIPs {
		select {
		case <-direct.Done():
			break wait
		case v := <-out:
			if v.err == nil {
				return ResolveResult{Addrs: v.reply.addresses, Tier: "direct_dns", Provider: "dns_" + strconv.Itoa(v.index+1)}, v.reply.ttl, nil
			}
		}
	}
	cancel()
	sys, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	ips, e := r.system(sys, "ip4", host)
	if e == nil {
		e = validateSet(host, ips)
	}
	if e != nil {
		return ResolveResult{PreNetworkAbort: true}, 0, errors.Join(ErrDNSFailure, e)
	}
	return ResolveResult{Addrs: ips, Tier: "system", Provider: "system"}, 30 * time.Second, nil
}
