package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

type childIdentity struct {
	PID        uint32
	CreateTime uint64
	Generation uint64
}

type ownedChild interface {
	Identity() childIdentity
	CloseOwned(context.Context) error
}

type processChild struct {
	identity childIdentity
	job      ProcessJob
	process  *os.Process
	waitDone <-chan struct{}
	once     sync.Once
	closeErr error
}

func bindOwnedChild(job ProcessJob, process *os.Process, generation uint64, waitDone <-chan struct{}) (*processChild, error) {
	child := &processChild{
		identity: childIdentity{Generation: generation},
		job:      job,
		process:  process,
		waitDone: waitDone,
	}
	if process == nil {
		return child, nil
	}
	child.identity.PID = uint32(process.Pid)
	created, err := assignOwnedProcess(job, process)
	if err != nil {
		return nil, err
	}
	child.identity.CreateTime = created
	return child, nil
}

func (c *processChild) Identity() childIdentity { return c.identity }

func (c *processChild) CloseOwned(ctx context.Context) error {
	c.once.Do(func() {
		c.closeErr = c.job.Close()
		if c.process != nil {
			if err := c.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) && c.closeErr == nil {
				c.closeErr = err
			}
		}
	})
	if c.waitDone != nil {
		select {
		case <-c.waitDone:
		case <-ctx.Done():
			return errors.Join(c.closeErr, ctx.Err())
		}
	}
	return c.closeErr
}

func closeOwnedChild(child ownedChild) {
	if child != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = child.CloseOwned(ctx)
	}
}
