// Package ssh2 adalah SSH2 Engine (klien): x/crypto/ssh dengan KEX ML-KEM hybrid,
// fallback klasik eksplisit, dan kebijakan algoritma/RSA dari registry.
//
// Requirement: FR-101, FR-201 (SSH2), FR-204, FR-208, FR-209 (ECDSA verifikasi).
package ssh2

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/resource"
	"github.com/adisaputra10/ssh3/internal/telemetry"
)

// Config mengatur satu koneksi klien.
type Config struct {
	Profile agility.Profile
	User    string
	Auth    []ssh.AuthMethod
	// HostKey memverifikasi kunci host (known_hosts atau pin); wajib.
	HostKey ssh.HostKeyCallback
	Timeout time.Duration
	Metrics *telemetry.Metrics
	// HostKeyAlgorithms mengganti daftar bawaan (mis. sesuai jenis kunci di known_hosts).
	HostKeyAlgorithms []string
	// Dial opsional (ProxyJump/relay); nil = TCP langsung.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
}

// Conn adalah koneksi SSH2 beserta suite yang dipakai.
type Conn struct {
	*ssh.Client
	Suite agility.Suite
}

// ErrNoPQKEX menandai bahwa peer tidak punya KEX post-quantum.
var ErrNoPQKEX = errors.New("ssh2: peer has no post-quantum KEX")

// Dial terhubung ke server SSH2. Percobaan pertama hanya menawarkan KEX PQ; bila peer tidak
// punya dan profil mengizinkan, ulangi dengan KEX klasik dan catat peringatan + metrik (FR-208).
func Dial(ctx context.Context, addr string, cfg Config) (*Conn, error) {
	if cfg.HostKey == nil {
		return nil, errors.New("ssh2: HostKey is required (no silent host-key verification)")
	}
	first, fallback := agility.SSH2KEXOffer(cfg.Profile)
	c, err := dialOnce(ctx, addr, cfg, first)
	if err == nil {
		s, _ := agility.Registry{}.Resolve(cfg.Profile, agility.PeerCaps{Protocol: agility.SSH2, KEX: first})
		return &Conn{Client: c, Suite: s}, nil
	}
	if !isKEXMismatch(err) {
		return nil, err
	}
	if len(fallback) == 0 {
		return nil, fmt.Errorf("%w: profile %s refuses a classical fallback: %v", ErrNoPQKEX, cfg.Profile, err)
	}
	s, rerr := agility.Registry{}.Resolve(cfg.Profile, agility.PeerCaps{Protocol: agility.SSH2, KEX: fallback})
	if rerr != nil {
		return nil, rerr
	}
	c, err = dialOnce(ctx, addr, cfg, fallback)
	if err != nil {
		return nil, err
	}
	if cfg.Metrics != nil {
		cfg.Metrics.Fallback.WithLabelValues(agility.FallbackNoPQ).Inc()
	}
	return &Conn{Client: c, Suite: s}, nil
}

func isKEXMismatch(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no common algorithm for key exchange")
}

// OfferedAlgorithms mengembalikan semua algoritma yang akan ditawarkan klien (untuk uji kebijakan).
func OfferedAlgorithms(p agility.Profile) []string {
	cc := clientConfig(Config{Profile: p, HostKey: ssh.InsecureIgnoreHostKey()}, nil)
	var all []string
	all = append(all, cc.Ciphers...)
	all = append(all, cc.MACs...)
	all = append(all, cc.KeyExchanges...)
	all = append(all, cc.HostKeyAlgorithms...)
	return all
}

func clientConfig(cfg Config, kex []string) *ssh.ClientConfig {
	algs := ssh.SupportedAlgorithms()
	var hk []string
	for _, a := range algs.HostKeys {
		if agility.CheckAlgName(a) == nil {
			hk = append(hk, a)
		}
	}
	// FR-502: urutan cipher mengikuti akselerasi perangkat (preferensi klien menentukan).
	var ciphers, macs []string
	for _, a := range resource.SSH2Ciphers(resource.Probe().HasAES) {
		if slices.Contains(algs.Ciphers, a) && agility.CheckAlgName(a) == nil {
			ciphers = append(ciphers, a)
		}
	}
	for _, a := range algs.MACs {
		if agility.CheckAlgName(a) == nil {
			macs = append(macs, a)
		}
	}
	if len(cfg.HostKeyAlgorithms) > 0 {
		hk = cfg.HostKeyAlgorithms
	}
	return &ssh.ClientConfig{
		User: cfg.User, Auth: cfg.Auth,
		Config:            ssh.Config{KeyExchanges: kex, Ciphers: ciphers, MACs: macs},
		HostKeyCallback:   policyHostKey(cfg.Profile, cfg.HostKey),
		HostKeyAlgorithms: hk,
		Timeout:           cfg.Timeout,
	}
}

// policyHostKey menegakkan FR-204 pada kunci host RSA sebelum callback pengguna.
func policyHostKey(p agility.Profile, inner ssh.HostKeyCallback) ssh.HostKeyCallback {
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		// Tipe kunci RSA selalu "ssh-rsa"; yang dilarang adalah tanda tangan SHA-1, yang sudah
		// disingkirkan dari HostKeyAlgorithms. Di sini cukup periksa DSA dan ukuran RSA.
		if key.Type() == "ssh-dss" {
			return agility.CheckAlgName(key.Type())
		}
		if strings.Contains(key.Type(), "rsa") {
			if ck, ok := key.(ssh.CryptoPublicKey); ok {
				if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
					if _, err := agility.CheckRSA(p, pk.N.BitLen()); err != nil {
						return err
					}
				}
			}
		}
		return inner(host, remote, key)
	}
}

func dialOnce(ctx context.Context, addr string, cfg Config, kex []string) (*ssh.Client, error) {
	var nc net.Conn
	var err error
	if cfg.Dial != nil {
		nc, err = cfg.Dial(ctx, addr)
	} else {
		var d net.Dialer
		nc, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	cc := clientConfig(cfg, kex)
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	sc, chans, reqs, err := ssh.NewClientConn(nc, addr, cc)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}
