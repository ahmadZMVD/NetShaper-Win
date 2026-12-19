//go:build !windows

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
	"time"
)

func watchHeadlessInput(ctx context.Context, input *os.File, quit func()) {
	reader := bufio.NewReaderSize(input, 256)
	for ctx.Err() == nil {
		if err := input.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			return
		}
		line, err := reader.ReadSlice('\n')
		if strings.EqualFold(strings.TrimSpace(string(line)), "q") {
			quit()
			return
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}
