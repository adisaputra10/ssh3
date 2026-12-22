// Package negotiate memilih protokol (SSH3.5 atau SSH2) secara adaptif.
//
// Requirement: FR-601 (race QUIC dulu, TCP menyusul setelah jeda; hanya sampai tahap transport,
// sebelum autentikasi), FR-602 (peer yang pernah SSH3.5 tidak diturunkan diam-diam).
package negotiate

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/adisaputra10/ssh3/internal/pinstore"
)

// Proto adalah hasil pilihan.
type Proto string

const (
	SSH35 Proto = "ssh35"
	SSH2  Proto = "ssh2"
)

// ErrDowngradeRefused berarti peer pernah SSH3.5 dan jalur QUIC kini gagal.
var ErrDowngradeRefused = errors.New("negotiate: the peer was SSH3.5 before; a downgrade to SSH2 is refused (remove the pin explicitly if that is intended)")

// Probe memeriksa satu transport sampai tahap sebelum autentikasi.
type Probe func(ctx context.Context) error

// Options mengatur negosiasi.
type Options struct {
	QUIC, TCP Probe
	// RaceDelay adalah jeda sebelum TCP ikut berlomba; default 250 ms.
	RaceDelay time.Duration
	// ForceSSH2 / ForceSSH35 melewati lomba (flag --ssh2 / --ssh35).
	Force Proto
	// Pins dan Host untuk FR-602; nil = tanpa pin.
	Pins *pinstore.Store
	Host string
	// AllowDowngrade mengizinkan SSH2 walau ada pin ssh35 (hanya bila pengguna memintanya).
	AllowDowngrade bool
}

// Result adalah pilihan beserta alasan, untuk log/metrik.
type Result struct {
	Proto  Proto
	Reason string
	Waited time.Duration
}

// Choose memilih protokol.
func Choose(ctx context.Context, o Options) (Result, error) {
	t0 := time.Now()
	done := func(p Proto, why string) (Result, error) {
		return Result{Proto: p, Reason: why, Waited: time.Since(t0)}, nil
	}
	switch o.Force {
	case SSH2:
		return done(SSH2, "forced by the user")
	case SSH35:
		if err := o.QUIC(ctx); err != nil {
			return Result{}, fmt.Errorf("negotiate: ssh35 was forced but failed: %w", err)
		}
		return done(SSH35, "forced by the user")
	}
	pinned := false
	if o.Pins != nil {
		if e, ok := o.Pins.Get(o.Host); ok && e.Proto == string(SSH35) {
			pinned = true
		}
	}
	if pinned && !o.AllowDowngrade {
		// Tidak ada lomba ke SSH2: hanya SSH3.5, atau gagal dengan pesan jelas.
		if err := o.QUIC(ctx); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrDowngradeRefused, err)
		}
		return done(SSH35, "pin ssh35")
	}
	delay := o.RaceDelay
	if delay == 0 {
		delay = 250 * time.Millisecond
	}
	rc, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		p   Proto
		err error
	}
	ch := make(chan res, 2)
	go func() { ch <- res{SSH35, o.QUIC(rc)} }()
	go func() {
		select {
		case <-time.After(delay):
		case <-rc.Done():
			return
		}
		ch <- res{SSH2, o.TCP(rc)}
	}()
	var errs []error
	pending := 2
	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				why := "QUIC won the race"
				if r.p == SSH2 {
					why = "TCP won the race (QUIC slow or blocked)"
				}
				return done(r.p, why)
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.p, r.err))
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	return Result{}, errors.Join(errs...)
}

// QUICProbe menyelesaikan handshake QUIC+TLS 1.3 ke addr (ALPN h3) lalu menutupnya.
func QUICProbe(addr string, timeout time.Duration) Probe {
	return func(ctx context.Context) error {
		cx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		qc, err := quic.DialAddr(cx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, &quic.Config{HandshakeIdleTimeout: timeout})
		if err != nil {
			return err
		}
		return qc.CloseWithError(0, "probe")
	}
}

// TCPProbe membuka sambungan TCP ke addr lalu menutupnya.
func TCPProbe(addr string, timeout time.Duration) Probe {
	return func(ctx context.Context) error {
		var d net.Dialer
		cx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		c, err := d.DialContext(cx, "tcp", addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
}
