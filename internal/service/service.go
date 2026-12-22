// Package service adalah Service Engine: satu implementasi shell/exec, SFTP, dan
// forward TCP yang dipakai SSH2 Listener maupun SSH3.5 Listener.
//
// Requirement: FR-604 (shell, exec, SFTP, -L), FR-405 (capability), FR-107.
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"

	"github.com/pkg/sftp"

	"github.com/adisaputra10/ssh3/internal/core"
)

// Principal adalah identitas yang sudah terautentikasi.
type Principal struct {
	Name   string
	Source string // "publickey", "cert", "ssh35-id", ...
	Cap    core.Capability
	// Account: user OS yang diminta klien; nil = user proses server.
	Account *Account
}

// Request adalah permintaan layanan pada sebuah channel.
type Request struct {
	Kind    core.ChannelKind
	Type    string // "exec", "shell", "subsystem"
	Command string // perintah exec, atau nama subsystem
	Dest    string // "host:port" untuk direct-tcpip
}

// Stream adalah byte stream dua arah sebuah channel.
type Stream interface {
	io.ReadWriteCloser
	Stderr() io.Writer
}

// ExecFunc menjalankan perintah; dipisahkan agar bisa diganti di uji.
type ExecFunc func(ctx context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer) (exit uint32, err error)

// Engine menjalankan layanan.
type Engine struct {
	// Exec menjalankan perintah; nil berarti exec ditolak.
	Exec ExecFunc
	// Shell menjalankan shell interaktif; nil berarti shell ditolak. term berbentuk
	// "TERM,kolom,baris" bila klien meminta PTY, kosong bila tidak.
	Shell func(ctx context.Context, term string, stdin io.Reader, stdout io.Writer) (exit uint32, err error)
	// Audit dipanggil saat permintaan mulai ("start") dan selesai ("end").
	Audit func(event string, p Principal, req Request, exit uint32, err error)
	// Trace mencatat satu permintaan: screen (boleh nil) menerima isi shell interaktif, done
	// dipanggil saat selesai. nil = tidak dicatat.
	Trace func(p Principal, req Request) (screen io.Writer, done func(exit uint32, err error))
	// AllowSFTP mengaktifkan subsystem sftp.
	AllowSFTP bool
	// Dial dipakai direct-tcpip; nil berarti direct-tcpip ditolak.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ErrDenied dikembalikan bila kebijakan atau capability menolak permintaan.
var ErrDenied = errors.New("service: refused")

// Serve menjalankan satu permintaan sampai selesai dan mengembalikan exit status.
func (e *Engine) Serve(ctx context.Context, p Principal, req Request, s Stream) (exit uint32, err error) {
	if e.Trace != nil {
		screen, done := e.Trace(p, req)
		if screen != nil && req.Type == "shell" {
			// Dengan PTY yang dicatat adalah layar (password tidak tampil); tanpa PTY, inputnya.
			s = &tap{Stream: s, w: screen, input: req.Command == ""}
		}
		defer func() { done(exit, err) }()
	}
	if e.Audit == nil {
		return e.serve(ctx, p, req, s)
	}
	e.Audit("start", p, req, 0, nil)
	exit, err = e.serve(ctx, p, req, s)
	e.Audit("end", p, req, exit, err)
	return exit, err
}

func (e *Engine) serve(ctx context.Context, p Principal, req Request, s Stream) (uint32, error) {
	if !p.Cap.Allows(req.Kind, req.Dest) {
		return 1, fmt.Errorf("%w: capability %s %s", ErrDenied, req.Kind, req.Dest)
	}
	ctx = withAccount(ctx, p.Account)
	switch req.Kind {
	case core.KindSession:
		switch req.Type {
		case "exec":
			if e.Exec == nil {
				return 1, fmt.Errorf("%w: exec is disabled", ErrDenied)
			}
			return e.Exec(ctx, req.Command, s, s, s.Stderr())
		case "shell":
			if e.Shell == nil {
				return 1, fmt.Errorf("%w: shell is disabled", ErrDenied)
			}
			return e.Shell(ctx, req.Command, s, s)
		case "subsystem":
			// SFTP berjalan di dalam proses server, jadi ditolak untuk user lain.
			if req.Command == "sftp" && e.AllowSFTP && (p.Account == nil || int(p.Account.UID) == os.Geteuid()) {
				srv, err := sftp.NewServer(s)
				if err != nil {
					return 1, err
				}
				err = srv.Serve()
				if err != nil && !errors.Is(err, io.EOF) {
					return 1, err
				}
				return 0, nil
			}
			return 1, fmt.Errorf("%w: subsystem %q", ErrDenied, req.Command)
		}
		return 1, fmt.Errorf("%w: tipe %q", ErrDenied, req.Type)
	case core.KindDirectTCPIP:
		if e.Dial == nil {
			return 1, fmt.Errorf("%w: forwarding is disabled", ErrDenied)
		}
		c, err := e.Dial(ctx, "tcp", req.Dest)
		if err != nil {
			return 1, err
		}
		defer c.Close()
		pipe(c, s)
		return 0, nil
	}
	return 1, fmt.Errorf("%w: kind %q", ErrDenied, req.Kind)
}

func pipe(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst io.WriteCloser, src io.Reader) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

type tap struct {
	Stream
	w     io.Writer
	input bool
}

func (t *tap) Read(p []byte) (int, error) {
	n, err := t.Stream.Read(p)
	if t.input && n > 0 {
		_, _ = t.w.Write(p[:n])
	}
	return n, err
}

func (t *tap) Write(p []byte) (int, error) {
	if !t.input {
		_, _ = t.w.Write(p)
	}
	return t.Stream.Write(p)
}

// OSExec menjalankan perintah lewat shell sistem (sh -c / cmd /C).
func OSExec(ctx context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer) (uint32, error) {
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", "/C", cmd)
	} else {
		c = exec.CommandContext(ctx, "sh", "-c", cmd)
	}
	if a := sessionAccount(ctx); a != nil {
		c = exec.CommandContext(ctx, a.Shell, "-c", cmd) // seperti sshd: shell milik user
		runAs(c, a)
	}
	c.Stdout, c.Stderr = stdout, stderr
	// stdin disalin lewat pipa sendiri agar Wait tidak menunggu EOF dari klien.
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
	err = c.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return uint32(ee.ExitCode()), nil
	}
	if err != nil {
		return 127, err
	}
	return 0, nil
}
