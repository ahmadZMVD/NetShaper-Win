package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestM1Config(t *testing.T) {
	for _, tc := range []struct {
		name     string
		env5     string
		envHour  string
		args     []string
		want5    int
		wantHour int
	}{
		{"implicit", "", "", nil, 25, 100},
		{"explicit flags", "", "", []string{"--gh-max-calls-5m=18", "--gh-max-calls-hour=80"}, 18, 80},
		{"explicit env", "18", "80", nil, 18, 80},
		{"one env", "18", "", nil, 18, 100},
		{"flag overrides env", "22", "91", []string{"--gh-max-calls-5m=18", "--gh-max-calls-hour=80"}, 18, 80},
		{"invalid env", "bad", "-1", nil, 25, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NETSHAPER_GH_MAX_CALLS_5M", tc.env5)
			t.Setenv("NETSHAPER_GH_MAX_CALLS_HOUR", tc.envHour)
			cfg, err := ParseConfig(append([]string{"--pool-size=3"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			a, b := cfg.EffectiveGitHubBudgets()
			if a != tc.want5 || b != tc.wantHour {
				t.Fatalf("effective budgets %d/%d, want %d/%d", a, b, tc.want5, tc.wantHour)
			}
		})
	}
}

func TestM1Ownership(t *testing.T) {
	const port = 31081
	const recycled = 42424
	inspector := &mockPortInspector{
		listeners: []TCPListenerEntry{
			{Port: port, PID: recycled, Family: "tcp4"},
			{Port: port, PID: recycled, Family: "tcp6"},
		},
		images: map[uint32]string{recycled: "ssh.exe"},
	}
	rows, err := CleanTargetPorts(inspector, []uint16{port}, uint32(os.Getpid()), DefaultCleanupAllowedImages, nil)
	if got := inspector.TerminatedCopy(); len(got) != 0 {
		t.Fatalf("port inspection terminated foreign process: %v", got)
	}
	if err == nil || len(rows) != 1 || rows[0].Action != "FOREIGN_OWNER" {
		t.Fatalf("want a deduplicated foreign-owner conflict, got %+v, %v", rows, err)
	}
}

func TestM1Startup(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.PreflightNetHygiene = false
	inspector := &mockPortInspector{
		listeners: []TCPListenerEntry{{Port: cfg.GHPort, PID: 42424, Family: "tcp4"}},
		images:    map[uint32]string{42424: "ssh.exe"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		PortInspector: inspector,
		StartChild: func(context.Context, Config, io.Writer) (*exec.Cmd, error) {
			t.Error("child launched on a foreign port")
			return nil, errors.New("unexpected child launch")
		},
	})
	if err := sup.Run(ctx); err == nil || err.Error() != "PORT_CONFLICT_FOREIGN_OWNER: port="+strconv.Itoa(int(cfg.GHPort)) {
		t.Fatalf("startup should report the port conflict, got %v", err)
	}
}

type m1CountingJob struct {
	ProcessJob
	active, peak *atomic.Int32
	assigned     bool
	closed       sync.Once
}

func (j *m1CountingJob) Assign(pid int) error {
	if err := j.ProcessJob.Assign(pid); err != nil {
		return err
	}
	j.assigned = true
	active := j.active.Add(1)
	for previous := j.peak.Load(); active > previous; previous = j.peak.Load() {
		if j.peak.CompareAndSwap(previous, active) {
			break
		}
	}
	return nil
}

func (j *m1CountingJob) Close() (err error) {
	j.closed.Do(func() {
		err = j.ProcessJob.Close()
		if j.assigned {
			j.active.Add(-1)
		}
	})
	return err
}

func TestM1Stagger(t *testing.T) {
	TestStage3_IT01_Pool3StaggeredBootAnd3WayP2C(t)
}

func TestM1OwnedCloseUsesCapturedJob(t *testing.T) {
	var live, peak atomic.Int32
	live.Store(1)
	job := &m1CountingJob{ProcessJob: failingJob{}, active: &live, peak: &peak, assigned: true}
	done := make(chan struct{})
	close(done)
	child := &processChild{
		job:      job,
		waitDone: done,
		identity: childIdentity{PID: 42424, CreateTime: 12345, Generation: 3},
	}
	var callers sync.WaitGroup
	for i := 0; i < 8; i++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			_ = child.CloseOwned(context.Background())
		}()
	}
	callers.Wait()
	if live.Load() != 0 || child.Identity() != (childIdentity{PID: 42424, CreateTime: 12345, Generation: 3}) {
		t.Fatalf("ownership changed or job remained live: %+v live=%d", child.Identity(), live.Load())
	}
}
