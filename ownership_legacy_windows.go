//go:build windows && !go1.26

package main

import (
	"errors"
	"os"
)

func assignOwnedProcess(job ProcessJob, process *os.Process) (uint64, error) {
	if _, native := job.(*WindowsJobObject); native {
		return 0, errors.New("Windows child ownership requires Go 1.26 or newer")
	}
	return 0, job.Assign(process.Pid)
}
