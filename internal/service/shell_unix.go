//go:build linux || darwin

package service

import (
	"context"
	"io"
	"os"
	"syscall"

	"github.com/creack/pty"
)

// OSShell menjalankan shell; dengan term tidak kosong, di dalam PTY.
func OSShell(ctx context.Context, term string, stdin io.Reader, stdout io.Writer) (uint32, error) {
	if term == "" {
		return pipeShell(ctx, stdin, stdout)
	}
	name, cols, rows := parseTerm(term)
	c := shellCommand(ctx)
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = append(c.Env, "TERM="+name)
	f, tty, err := pty.Open()
	if err != nil {
		return 127, err
	}
	defer f.Close()
	defer tty.Close()
	if a := accountFrom(ctx); a != nil { // tty milik user agar bisa dibuka ulang lewat namanya
		if err := tty.Chown(int(a.UID), -1); err != nil && os.Geteuid() == 0 {
			return 127, err
		}
	}
	if err := pty.Setsize(f, &pty.Winsize{Cols: cols, Rows: rows}); err != nil {
		return 127, err
	}
	c.Stdin, c.Stdout, c.Stderr = tty, tty, tty
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Setsid, c.SysProcAttr.Setctty = true, true
	if err := c.Start(); err != nil {
		return 127, err
	}
	_ = tty.Close()
	go func() {
		_, _ = io.Copy(f, stdin)
		_, _ = f.Write([]byte{4}) // EOF input → ^D
	}()
	_, _ = io.Copy(stdout, f) // berakhir saat shell keluar
	return waitExit(c.Wait())
}
