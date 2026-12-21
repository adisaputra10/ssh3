package service

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func shellPath() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

// parseTerm mengurai "TERM,kolom,baris".
func parseTerm(s string) (name string, cols, rows uint16) {
	f := strings.Split(s, ",")
	name, cols, rows = "xterm", 80, 24
	if len(f) > 0 && f[0] != "" {
		name = f[0]
	}
	if len(f) == 3 {
		if c, err := strconv.ParseUint(f[1], 10, 16); err == nil && c > 0 {
			cols = uint16(c)
		}
		if r, err := strconv.ParseUint(f[2], 10, 16); err == nil && r > 0 {
			rows = uint16(r)
		}
	}
	return
}

// pipeShell menjalankan shell tanpa PTY (stdin/stdout lewat pipa).
func pipeShell(ctx context.Context, stdin io.Reader, stdout io.Writer) (uint32, error) {
	c := shellCommand(ctx)
	c.Stdout, c.Stderr = stdout, stdout
	in, err := c.StdinPipe()
	if err != nil {
		return 127, err
	}
	if err := c.Start(); err != nil {
		return 127, err
	}
	go func() {
		_, _ = io.Copy(in, stdin)
		_ = in.Close()
	}()
	return waitExit(c.Wait())
}

// sessionAccount: akun yang diminta klien, atau akun proses server sendiri. Tanpa yang kedua,
// layanan systemd (tanpa SHELL/HOME) memberi /bin/sh di "/" alih-alih login shell user (beda dari sshd).
func sessionAccount(ctx context.Context) *Account {
	if a := accountFrom(ctx); a != nil {
		return a
	}
	return selfAccount()
}

// shellCommand: login shell akun sesi; di Windows shell proses server.
func shellCommand(ctx context.Context) *exec.Cmd {
	a := sessionAccount(ctx)
	if a == nil {
		return exec.CommandContext(ctx, shellPath())
	}
	c := exec.CommandContext(ctx, a.Shell)
	runAs(c, a)
	loginShellCmd(c)
	return c
}

func waitExit(err error) (uint32, error) {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return uint32(ee.ExitCode()), nil
	}
	if err != nil {
		return 127, err
	}
	return 0, nil
}
