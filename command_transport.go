package main

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Control commands outlive the worker bridge during ordered shutdown.
type ControlLease interface {
	BridgeEnv([]string) []string
	Close() error
}
type commandLease struct {
	bridge *LocalTransportBridge
	once   sync.Once
	err    error
}
type controlConfigKey struct{}

func (c *SessionController) controlContext(ctx context.Context) context.Context {
	c.cfgMu.RLock()
	cfg := c.baseCfg
	c.cfgMu.RUnlock()
	return context.WithValue(ctx, controlConfigKey{}, cfg)
}

func acquireControlLease(ctx context.Context, cfg Config) (ControlLease, error) {
	governor := newManagedGovernor(max(cfg.PoolSize, 1), cfg.FlowAdapt)
	r, err := newConfiguredResolver(cfg.DoHEndpoints, governor.dialer(flowControl, (&net.Dialer{}).DialContext), cfg.ResolverPool, cfg.CompatTLS)
	if err != nil {
		governor.Close()
		governor.Close()
		return nil, err
	}
	governor.onPressure = r.closeIdleConnections
	bridge := newLocalTransportBridge(r, cfg.CompatTLS, nil)
	bridge.governor = governor
	if cfg.RegionScore {
		bridge.regions = newRegionSelector()
	}
	if err = bridge.Start(ctx); err != nil {
		r.Close()
		governor.Close()
		return nil, err
	}
	return &commandLease{bridge: bridge}, nil
}
func (l *commandLease) BridgeEnv(base []string) []string {
	return mergeProxyEnvironment(base, l.bridge.ChildProxyEnv())
}
func (l *commandLease) Close() error {
	l.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		l.err = l.bridge.Close(ctx)
		l.bridge.resolver.Close()
		l.bridge.governor.Close()
	})
	return l.err
}
func prepareControl(ctx context.Context, cmd *exec.Cmd) (ControlLease, error) {
	cfg, ok := ctx.Value(controlConfigKey{}).(Config)
	if !ok {
		cfg = DefaultConfig()
	}
	lease, err := acquireControlLease(ctx, cfg)
	if err != nil {
		return nil, &preNetworkLaunchError{cause: err}
	}
	env := lease.BridgeEnv(cmd.Environ())
	cmd.Env = env[:0]
	for _, e := range env {
		key, _, _ := strings.Cut(e, "=")
		switch strings.ToUpper(key) {
		case "GH_DEBUG", "GH_BROWSER", "BROWSER", "GH_FORCE_TTY", "GH_PROMPT_DISABLED", "NO_COLOR", "GH_HOST", "GH_NO_UPDATE_NOTIFIER":
		default:
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GH_HOST=github.com", "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1", "NO_COLOR=1", "GH_BROWSER=gh --version")
	cmd.WaitDelay = 100 * time.Millisecond
	return lease, nil
}
