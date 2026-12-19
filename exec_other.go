//go:build !windows

package main

import (
	"context"
	"os/exec"
)

func hiddenCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	ConfigureChildCmd(cmd)
	return cmd
}
