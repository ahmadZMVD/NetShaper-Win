//go:build windows && go1.26

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func assignOwnedProcess(job ProcessJob, process *os.Process) (uint64, error) {
	native, ok := job.(*WindowsJobObject)
	if !ok {
		return 0, job.Assign(process.Pid)
	}

	var create, exit, kernel, user windows.Filetime
	var assignmentErr error
	handleErr := process.WithHandle(func(handle uintptr) {
		h := windows.Handle(handle)
		assignmentErr = windows.GetProcessTimes(h, &create, &exit, &kernel, &user)
		if assignmentErr == nil {
			assignmentErr = native.assignHandle(h)
		}
	})
	if handleErr != nil {
		return 0, handleErr
	}
	return uint64(create.HighDateTime)<<32 | uint64(create.LowDateTime), assignmentErr
}
