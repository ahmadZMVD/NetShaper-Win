package main

import (
	"errors"
	"os/exec"
	"sync/atomic"
)

const (
	dispatchNew uint32 = iota
	dispatchHeld
	dispatchAborted
	dispatchSent
	dispatchUnknown
)

type dispatchTicket struct {
	reservation *GuardReservation
	state       atomic.Uint32
}

func holdDispatch(res *GuardReservation) *dispatchTicket {
	ticket := &dispatchTicket{reservation: res}
	ticket.state.Store(dispatchHeld)
	return ticket
}

func (d *dispatchTicket) Finish(bytesWritten int64, preNetworkProven bool) bool {
	return d.finish(bytesWritten, preNetworkProven, "dispatch_proven_pre_network")
}

func (d *dispatchTicket) finish(bytesWritten int64, preNetworkProven bool, reason string) bool {
	dst := uint32(dispatchUnknown)
	if bytesWritten > 0 {
		dst = dispatchSent
	} else if bytesWritten == 0 && preNetworkProven {
		dst = dispatchAborted
	}
	if !d.state.CompareAndSwap(dispatchHeld, dst) {
		return false
	}
	if d.reservation != nil {
		if dst == dispatchAborted {
			d.reservation.RefundPreNetwork(reason)
		} else {
			d.reservation.Commit()
		}
	}
	return true
}

type preNetworkLaunchError struct{ cause error }

func (e *preNetworkLaunchError) Error() string { return e.cause.Error() }
func (e *preNetworkLaunchError) Unwrap() error { return e.cause }

func (d *dispatchTicket) finishLegacyCommand(err error) {
	var pre *preNetworkLaunchError
	d.Finish(0, errors.As(err, &pre) || errors.Is(err, exec.ErrNotFound))
}
