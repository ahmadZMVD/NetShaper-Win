package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestM4Quorum(t *testing.T) {
	expected := ChildExitResult{ExitCode: 255, StderrTail: "fixture exit"}
	for i := 0; i < 1000; i++ {
		for _, exiting := range []bool{true, false} {
			exits := make(chan ChildExitResult, 1)
			probe := func(ctx context.Context, _, _ string, _ time.Duration) (time.Duration, error) {
				if exiting {
					exits <- expected
					<-ctx.Done()
				}
				return time.Millisecond, nil
			}
			_, captured, err := WaitForTunnelReadyDetailed(context.Background(), exits, "", "",
				time.Second, time.Second, time.Millisecond, probe)
			if exiting {
				if !errors.Is(err, ErrChildExitedDuringBoot) || captured == nil || captured.ExitCode != expected.ExitCode || captured.StderrTail != expected.StderrTail {
					t.Fatalf("iteration %d lost child exit: captured=%+v err=%v", i, captured, err)
				}
			} else {
				if err != nil || captured != nil {
					t.Fatalf("iteration %d readiness failed: captured=%+v err=%v", i, captured, err)
				}
				exits <- expected
				if got := <-exits; got.ExitCode != expected.ExitCode {
					t.Fatalf("exit after handoff changed: %+v", got)
				}
			}
		}
	}
	probe := func(context.Context, string, string, time.Duration) (time.Duration, error) {
		return time.Millisecond, nil
	}
	if _, _, err := WaitForTunnelReadyDetailed(context.Background(), nil, "", "", time.Second, time.Second, time.Millisecond, probe); err != nil {
		t.Fatalf("nil exit source prevented readiness: %v", err)
	}
}

func TestM4Boundary(t *testing.T) {
	expected := errors.New("injected start")
	deps := SupervisorDeps{StartChild: func(context.Context, Config, io.Writer) (*exec.Cmd, error) {
		return nil, expected
	}}
	backend := deps.workerBackend()
	caps := backend.Capabilities()
	if backend.Coverage() != "external" || caps.OwnsDNS || caps.OwnsTLS || caps.OwnsFlows || caps.SeesWrites {
		t.Fatalf("legacy coverage overstated: %+v", caps)
	}
	if _, err := backend.Start(context.Background(), DefaultConfig(), io.Discard); !errors.Is(err, expected) {
		t.Fatalf("legacy injectable launcher returned %v", err)
	}
}

func TestM4Guard(t *testing.T) {
	for i := 0; i < 10000; i++ {
		ticket := holdDispatch(nil)
		var terminal atomic.Int32
		var attempts sync.WaitGroup
		attempts.Add(3)
		for _, attempt := range []struct {
			bytes int64
			pre   bool
		}{{0, true}, {5, false}, {0, false}} {
			go func() {
				defer attempts.Done()
				if ticket.Finish(attempt.bytes, attempt.pre) {
					terminal.Add(1)
				}
			}()
		}
		attempts.Wait()
		if terminal.Load() != 1 {
			t.Fatalf("ticket %d settled %d times", i, terminal.Load())
		}
	}
	cfg := DefaultConfig()
	cfg.GitHubMinCallSpacing = 0
	guard := NewGitHubGuard(cfg, nil, nil)
	res, _, reason := guard.Reserve("boot_worker", GuardClassRecovery)
	if res == nil {
		t.Fatalf("reservation rejected: %s", reason)
	}
	holdDispatch(res).finishLegacyCommand(&preNetworkLaunchError{cause: exec.ErrNotFound})
	if snap := guard.CachedSnapshot(); snap.CallsLast5Min != 0 || snap.RefundedPreNetwork != 1 || res.IsCommitted() {
		t.Fatalf("pre-network failure burned quota: %+v", snap)
	}
	res, _, reason = guard.Reserve("boot_worker", GuardClassRecovery)
	if res == nil {
		t.Fatalf("second reservation rejected: %s", reason)
	}
	holdDispatch(res).Finish(0, false)
	if snap := guard.CachedSnapshot(); snap.CallsLast5Min != 1 || !res.IsCommitted() {
		t.Fatalf("opaque launch did not retain its reservation: %+v", snap)
	}
}

func TestM4QuorumHeaderOnly(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	go func() {
		defer writer.Close()
		_, _ = writer.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x40})
	}()
	sample, err := readTLSProbeEvidence(reader)
	if err != nil || !sample.HeaderObserved || sample.TLSAuthenticated || sample.ServiceReady {
		t.Fatalf("header-only probe evidence = %+v, err = %v", sample, err)
	}
}
