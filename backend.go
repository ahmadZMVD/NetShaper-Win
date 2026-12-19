package main

import (
	"context"
	"io"
	"os/exec"
	"strings"
)

type capabilities struct {
	OwnsDNS, OwnsTLS, OwnsFlows, SeesWrites bool
	AuthorizedRegions                       []string
}

type workerBackend interface {
	Start(context.Context, Config, io.Writer) (*exec.Cmd, error)
	Capabilities() capabilities
	Coverage() string
}

type legacyChildBackend struct {
	start func(context.Context, Config, io.Writer) (*exec.Cmd, error)
}

func (b legacyChildBackend) Start(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
	return b.start(ctx, cfg, stderr)
}

func (legacyChildBackend) Capabilities() capabilities { return capabilities{} }
func (legacyChildBackend) Coverage() string           { return "external" }

func (d SupervisorDeps) workerBackend() workerBackend {
	if d.backend != nil {
		return d.backend
	}
	return legacyChildBackend{start: d.StartChild}
}

type bridgeChildBackend struct {
	legacy workerBackend
	bridge *LocalTransportBridge
	native bool
}

func (b *bridgeChildBackend) Start(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
	cfg.childProxyEnv = b.bridge.ChildProxyEnv()
	return b.startWithProxy(ctx, cfg, stderr)
}

func (b *bridgeChildBackend) startWithProxy(ctx context.Context, cfg Config, stderr io.Writer) (*exec.Cmd, error) {
	if b.bridge.governor != nil {
		if err := b.bridge.governor.waitReconnect(ctx); err != nil {
			return nil, &preNetworkLaunchError{cause: err}
		}
	}
	if cfg.childProxyEnv == nil {
		return nil, &preNetworkLaunchError{cause: context.Canceled}
	}
	return b.legacy.Start(ctx, cfg, stderr)
}
func (b *bridgeChildBackend) Capabilities() capabilities {
	return capabilities{OwnsDNS: true, OwnsFlows: b.bridge.governor != nil, SeesWrites: b.native}
}

func ghVersionAtLeast(banner string, minMajor, minMinor, minPatch int) bool {
	version, ok := strings.CutPrefix(banner, "gh version ")
	if !ok {
		return false
	}
	version, _, _ = strings.Cut(strings.TrimPrefix(version, "v"), " ")
	core, suffix, hasSuffix := strings.Cut(version, "-")
	if hasSuffix {
		if suffix == "" || suffix[0] == '.' || strings.HasSuffix(suffix, ".") || strings.Contains(suffix, "..") {
			return false
		}
		for i := range len(suffix) {
			c := suffix[i]
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '.' || c == '-') {
				return false
			}
		}
	}
	order := 0
	for i, minimum := range [...]int{minMajor, minMinor, minPatch} {
		field, rest, more := strings.Cut(core, ".")
		if more != (i < 2) || field == "" || len(field) > 1 && field[0] == '0' {
			return false
		}
		n := 0
		for j := range len(field) {
			d := int(field[j] - '0')
			if d > 9 || n > (int(^uint(0)>>1)-d)/10 {
				return false
			}
			n = n*10 + d
		}
		if order == 0 {
			order = n - minimum
		}
		core = rest
	}
	return order >= 0
}

func startWorkerProcess(ctx context.Context, backend workerBackend, cfg Config, stderr io.Writer, ticket *dispatchTicket) (*exec.Cmd, func(), error) {
	if b, ok := backend.(*bridgeChildBackend); ok && b.Capabilities().SeesWrites && ghVersionAtLeast(detectGHVersion(), 2, 62, 0) {
		env, retire, err := b.bridge.reserveDispatch(ticket)
		if err != nil {
			return nil, nil, err
		}
		cfg.childProxyEnv = env
		cmd, err := b.startWithProxy(ctx, cfg, stderr)
		if err != nil {
			ticket.finish(0, true, "cmd_start_failed")
			retire()
			return nil, nil, err
		}
		return cmd, retire, nil
	}
	cmd, err := backend.Start(ctx, cfg, stderr)
	if err == nil {
		ticket.Finish(0, false)
	}
	return cmd, nil, err
}

func (b *bridgeChildBackend) Coverage() string { return "bridge_managed" }
func (b *bridgeChildBackend) NetworkChanged() {
	b.bridge.tls.reset()
	b.bridge.status.Store(nil)
	if b.bridge.regions != nil {
		b.bridge.regions.Reset()
	}
	b.bridge.resolver.reset(0, false)
}
