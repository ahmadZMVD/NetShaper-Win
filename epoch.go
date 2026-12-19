package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func networkEpochID(subnets, gateways []string) string {
	if len(subnets) == 0 {
		return ""
	}
	subnets, gateways = slices.Clone(subnets), slices.Clone(gateways)
	slices.Sort(subnets)
	slices.Sort(gateways)
	mac := hmac.New(sha256.New, telemetryPrivacy.key[:])
	_, _ = mac.Write([]byte("resolver-policy-2\x00" + strings.Join(subnets, "\x00") + "\x01" + strings.Join(gateways, "\x00")))
	return "ns-" + hex.EncodeToString(mac.Sum(nil)[:12])
}

func telemetryEpoch(fp string) string {
	if fp == "" || opaqueAlias.MatchString(fp) {
		return fp
	}
	return networkEpochID([]string{fp}, nil)
}

type networkEpochTracker struct {
	initialized      bool
	current, pending string
	pendingSince     time.Time
	debounce         time.Duration
}

func (t *networkEpochTracker) Observe(next string, now time.Time) bool {
	if !t.initialized {
		t.initialized = true
		t.current = next
		t.debounce = DefaultNetworkHandoverDebounce
		return false
	}
	if next == t.current {
		t.pendingSince = time.Time{}
		return false
	}
	if t.pendingSince.IsZero() || next != t.pending {
		t.pending = next
		t.pendingSince = now
	}
	if now.Sub(t.pendingSince) < t.debounce {
		return false
	}
	t.current = next
	t.pendingSince = time.Time{}
	return true
}

func DefaultNetworkFingerprint() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var subnets []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr()
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			subnets = append(subnets, fmt.Sprintf("%d:%s", iface.Index, epochPrefix(prefix)))
		}
	}
	slices.Sort(subnets)
	return networkEpochID(slices.Compact(subnets), defaultGateways()), nil
}

type transportEpochReset interface {
	NetworkChanged()
}

func (d SupervisorDeps) resetNetworkTransport() {
	if backend, ok := d.backend.(transportEpochReset); ok {
		backend.NetworkChanged()
	} else if d.resolver != nil {
		d.resolver.reset(0, false)
	}
}

func epochPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4() {
		return p
	}
	return p.Masked()
}
