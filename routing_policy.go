package main

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Bridges are short-lived and never advertised to clients.
var bridgePorts sync.Map

type routePolicy struct {
	iran     bool
	domains  map[string]bool
	prefixes []netip.Prefix
}

var domestic = func() map[string]bool {
	d := map[string]bool{}
	for _, name := range strings.Fields("ir digikala.com aparat.com filimo.com bale.ai eitaa.com arvancloud.com varzesh3.com telewebion.com torob.com basalam.com sheypoor.com samanpr.com blu.bank") {
		d[name] = true
	}
	return d
}()

func validRouteName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	numeric := true
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c >= '0' && c <= '9' {
				continue
			}
			numeric = false
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
	}
	return !numeric
}
func compilePolicy(s RoutingSettings) (*routePolicy, error) {
	p := &routePolicy{iran: s.BypassIranLAN, domains: make(map[string]bool)}
	invalid := errors.New("Use up to 1024 ASCII domains or CIDRs without wildcards or /0.")
	if len(s.CustomBypass) > 1024 {
		return nil, invalid
	}
	for _, raw := range s.CustomBypass {
		host := strings.ToLower(strings.TrimSpace(raw))
		if strings.Contains(host, "/") {
			cidr, err := netip.ParsePrefix(host)
			if err != nil || cidr.Bits() == 0 || cidr.Addr().Is4In6() {
				return nil, invalid
			}
			p.prefixes = append(p.prefixes, cidr.Masked())
		} else {
			host = strings.TrimSuffix(host, ".")
			if !validRouteName(host) {
				return nil, invalid
			}
			p.domains[host] = true
		}
	}
	return p, nil
}
func (p *routePolicy) Decide(host string, port uint16, blocked []uint16) RouteDecision {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	deny := RouteDecision{RouteActionDenyLoop, "loopback_deny"}
	lan := RouteDecision{RouteActionDirect, "lan_direct"}
	custom := RouteDecision{RouteActionDirect, "custom_direct"}
	if _, bridge := bridgePorts.Load(port); bridge || port == 0 || port >= 1080 && port <= 1084 || slices.Contains(blocked, port) {
		return deny
	}
	var ip netip.Addr
	// Avoid building netip.ParseAddr errors for ordinary DNS names.
	if strings.Contains(h, ":") || len(h) > 0 && h[0] >= '0' && h[0] <= '9' && strings.Trim(h, "0123456789.") == "" {
		ip, _ = netip.ParseAddr(h)
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		if ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return deny
		}
		if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return lan
		}
		for _, cidr := range p.prefixes {
			if cidr.Contains(ip) {
				return custom
			}
		}
	} else {
		if h == "localhost" || strings.HasSuffix(h, ".localhost") || !validRouteName(h) {
			return deny
		}
		if !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home.arpa") || h == "home.arpa" {
			return lan
		}
		for suffix := h; suffix != ""; {
			if p.domains[suffix] {
				return custom
			}
			if p.iran && domestic[suffix] {
				return RouteDecision{RouteActionDirect, "iran_direct"}
			}
			_, suffix, _ = strings.Cut(suffix, ".")
		}
	}
	return RouteDecision{RouteActionTunnel, "default_tunnel"}
}
func proxyBypass(iran bool) string {
	b := "<local>;localhost;127.0.0.1;10.*;192.168.*"
	for i := 16; i <= 31; i++ {
		b += ";172." + strconv.Itoa(i) + ".*"
	}
	b += ";*.local"
	if iran {
		b += ";*.ir"
	}
	return b
}
func validHTTPPort(c Config, port uint16) bool {
	return port != 0 && port != 10808 && port != 1080 && port != c.LocalPort && !slices.Contains(c.PoolPorts(), port)
}
