package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(BuildVersion)
		return
	}
	if restored, e := RestoreDirtyNetworkStateIfPresent(); e != nil {
		log.Print("PROXY_RECOVERY_PENDING")
	} else if restored {
		log.Print("ORPHAN_PROXY_STATE_RECOVERED")
	}
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	cfg, err := ParseConfig(os.Args[1:])
	if err != nil {
		log.Fatal("[Fatal] Invalid configuration")
	}
	telemetryPrivacy.RegisterSecretLiteral(cfg.CodespaceName)
	if cfg.CodespaceCachePath == "" {
		cfg.CodespaceCachePath = DefaultCodespaceStateCachePath()
	}

	// Default to native Windows 11 UI unless --headless is explicitly requested.
	// WatchStdinForQuit is NEVER started in GUI mode where os.Stdin is NUL/EOF under -H=windowsgui.
	if !cfg.Headless {
		if err := RunPlatformUI(cfg); err != nil {
			log.Fatal("[Fatal] UI startup or shutdown failed")
		}
		// Guaranteed full OS process termination after Win32 message loop, GDI+ shutdown,
		// JobObject child teardown, and single-instance mutex release have all completed.
		os.Exit(0)
	}

	runHeadlessCLI(cfg)
}

func runHeadlessCLI(cfg Config) {
	max5, maxHour := cfg.EffectiveGitHubBudgets()
	if cfg.PoolSize > DefaultRecommendedMaxPoolSize {
		log.Printf("[Warn] PoolSize=%d exceeds recommended WAN/GitHub WAF sweet spot (2..%d); ensure GitHub API budget (%d/5m, %d/hr) is respected.",
			cfg.PoolSize, DefaultRecommendedMaxPoolSize, max5, maxHour)
	}

	logPath, archive := resolveArchiveLogConfig(cfg)
	eventLogger, err := NewEventLoggerWithArchive(logPath, archive)
	if err != nil {
		log.Fatal("[Fatal] Unable to open persistent log")
	}

	var metricsEmitter *MetricsEmitter
	if cfg.MetricsFile != "" {
		metricsPath := ResolveLogPath(cfg.MetricsFile)
		metricsEmitter, err = NewMetricsEmitter(metricsPath, eventLogger.SessionID())
		if err != nil {
			log.Print("[Warn] Unable to open metrics stream")
		}
	}

	sup := NewSupervisor(cfg, eventLogger, SupervisorDeps{
		StderrEcho: os.Stderr,
		Metrics:    metricsEmitter,
		OnStateChange: func(from, to SupervisorState) {
			log.Printf("[Supervisor] %s -> %s", from, to)
			if to == StateHealthy && from != StateDegraded {
				log.Printf("[System] NetShaper %s HEALTHY on %s | Pool=%d workers (ports %v, <=%d/worker, <=%d global SSH channels, queue=%d/%s, pace=%s) | Idle=%s (Stalled=%s, Stream=%s/%s) | KeepAlive=%s | Hysteresis=%s | APIGuard=%d/5m,%d/hr (spacing=%s)",
					BuildVersion, cfg.LocalAddr(), cfg.PoolSize, cfg.PoolPorts(), cfg.PerTunnelMaxConns, cfg.MaxActiveConns,
					cfg.MaxQueuedConns, cfg.SemaphoreWaitTimeout, cfg.DialPaceInterval,
					cfg.IdleTimeout, cfg.PressureIdleTimeout, cfg.StreamingIdleTimeout, cfg.StreamingPressureIdleTimeout,
					cfg.TCPKeepAlivePeriod, cfg.HysteresisDwellWindow,
					max5, maxHour, cfg.GitHubMinCallSpacing)
				log.Println("==================================================")
				log.Println("  PRESS 'q' OR 'Ctrl+C' FOR SAFE BOUNDED SHUTDOWN")
				log.Println("==================================================")
			}
		},
	})

	headlessUI := DefaultUIConfig(cfg.CodespaceName)
	sup.routes = newRoutingController(cfg, headlessUI, nil, nil)
	sup.routes.attach(sup)
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithCancel(signalCtx)
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		watchHeadlessInput(ctx, os.Stdin, func() {
			sup.RequestShutdown("stdin_q")
			cancel()
		})
	}()

	log.Printf("[System] NetShaper %s headless mode starting | Local=%s | Pool=%d (%v) | GlobalCap=%d | PerTunnelCap=%d | DialPace=%s | Queue=%d/%s | Idle=%s/%s Stream=%s/%s | KA=%s | SSHAlive=%dsx%d | Buf=%dB (PMTU576Safe=%v:%dB) | Underlay=%s | Hysteresis=%s | SlowEvict=%.1fx/%s | APIGuard=%d/5m,%d/hr (%s)",
		BuildVersion, cfg.LocalAddr(), cfg.PoolSize, cfg.PoolPorts(),
		cfg.MaxActiveConns, cfg.PerTunnelMaxConns, cfg.DialPaceInterval, cfg.MaxQueuedConns, cfg.SemaphoreWaitTimeout,
		cfg.IdleTimeout, cfg.PressureIdleTimeout, cfg.StreamingIdleTimeout, cfg.StreamingPressureIdleTimeout,
		cfg.TCPKeepAlivePeriod, cfg.SSHServerAliveInterval, cfg.SSHServerAliveCountMax,
		cfg.CopyBufferSize, cfg.PMTU576SafeMode, cfg.PMTU576CopyBufSize,
		cfg.UnderlayProbeInterval, cfg.HysteresisDwellWindow, cfg.SlowLaneEvictRatio, cfg.SlowLaneEvictWindow,
		max5, maxHour, cfg.GitHubMinCallSpacing)

	runErr := sup.Run(ctx)
	cancel()
	<-inputDone
	if err := runErr; err != nil {
		safe, _ := telemetryPrivacy.ScrubString(err.Error())
		log.Printf("[Error] Supervisor exited: %s", safe)
		os.Exit(1)
	}
	log.Printf("[System] NetShaper %s shutdown complete.", BuildVersion)
}
