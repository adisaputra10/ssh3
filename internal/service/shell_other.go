//go:build !linux && !darwin

package service

import (
	"context"
	"io"
)

// OSShell menjalankan shell tanpa PTY (ConPTY di luar lingkup v1.0).
func OSShell(ctx context.Context, _ string, stdin io.Reader, stdout io.Writer) (uint32, error) {
	return pipeShell(ctx, stdin, stdout)
}
