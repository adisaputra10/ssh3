// Package ssh2 adalah SSH2 Listener native (server x/crypto/ssh) yang memakai
// Service Engine dan kebijakan yang sama dengan SSH3.5 Listener.
//
// Requirement: FR-103, FR-107, FR-201, FR-405, FR-604.
package ssh2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/service"
	"github.com/adisaputra10/ssh3/internal/telemetry"
)

// Config mengatur SSH2 Listener.
type Config struct {
	HostKeys []ssh.Signer
	Profile  agility.Profile
	// Authorize memutuskan apakah kunci polos (bukan sertifikat) boleh masuk.
	Authorize func(user string, key ssh.PublicKey) (service.Principal, error)
	// TrustedCAs: kunci CA yang dipercaya untuk sertifikat pengguna (FR-402).
	TrustedCAs []ssh.PublicKey
	Engine     *service.Engine
	Metrics    *telemetry.Metrics
	// KEXOverride hanya untuk uji (mensimulasikan server lama).
	KEXOverride []string
	// Account memilih user OS setelah autentikasi; nil = semua sesi memakai user proses server.
	Account func(user string) (*service.Account, error)
	// Password menyalakan login password; default mati (kebijakan PRD).
	Password func(user string, pw []byte) (service.Principal, error)
}

// Server adalah SSH2 Listener.
type Server struct {
	cfg  Config
	sc   *ssh.ServerConfig
	mu   sync.Mutex
	ln   net.Listener
	wg   sync.WaitGroup
	done chan struct{}
}

// New membuat server.
func New(cfg Config) (*Server, error) {
	if len(cfg.HostKeys) == 0 || cfg.Engine == nil {
		return nil, errors.New("ssh2: host key dan engine wajib")
	}
	s := &Server{cfg: cfg, done: make(chan struct{})}
	sc := &ssh.ServerConfig{}
	for _, k := range cfg.HostKeys {
		sc.AddHostKey(k)
	}
	algs := ssh.SupportedAlgorithms()
	kex := []string{agility.KEXMLKEMSSH2}
	switch cfg.Profile {
	case agility.Compat, agility.CompatRSA, agility.PQHybrid:
		kex = append(kex, agility.KEXCurveSSH2) // klien lama tetap bisa masuk; klien yang memutuskan
	}
	if len(cfg.KEXOverride) > 0 {
		kex = cfg.KEXOverride
	}
	sc.KeyExchanges = kex
	for _, a := range append(append([]string{}, algs.Ciphers...), algs.MACs...) {
		if err := agility.CheckAlgName(a); err != nil {
			return nil, err
		}
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			for _, ca := range cfg.TrustedCAs {
				if string(ca.Marshal()) == string(auth.Marshal()) {
					return true
				}
			}
			return false
		},
	}
	sc.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if cert, ok := key.(*ssh.Certificate); ok {
			if err := checker.CheckCert(c.User(), cert); err != nil {
				s.auth("cert", "denied")
				return nil, err
			}
			capab := core.CapabilityFromExtensions(cert.Extensions)
			s.auth("cert", "ok")
			return &ssh.Permissions{Extensions: core.CapabilityExtensions(capab), CriticalOptions: map[string]string{"source": "cert"}}, nil
		}
		if cfg.Authorize == nil {
			return nil, errors.New("ssh2: kunci tidak dikenal")
		}
		p, err := cfg.Authorize(c.User(), key)
		if err != nil {
			s.auth("publickey", "denied")
			return nil, err
		}
		s.auth("publickey", "ok")
		return &ssh.Permissions{Extensions: core.CapabilityExtensions(p.Cap), CriticalOptions: map[string]string{"source": "publickey"}}, nil
	}
	if cfg.Password != nil {
		sc.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			p, err := cfg.Password(c.User(), pw)
			if err != nil {
				s.auth("password", "denied")
				return nil, err
			}
			s.auth("password", "ok")
			return &ssh.Permissions{Extensions: core.CapabilityExtensions(p.Cap), CriticalOptions: map[string]string{"source": "password"}}, nil
		}
	}
	s.sc = sc
	return s, nil
}

func (s *Server) auth(method, result string) {
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.Auth.WithLabelValues(method, result).Inc()
	}
}

// Serve menerima koneksi sampai Close.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
				return err
			}
		}
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.handle(c) }()
	}
}

// Close menutup listener dan menunggu koneksi.
func (s *Server) Close() error {
	close(s.done)
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
	return nil
}

func (s *Server) handle(nc net.Conn) {
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second)) // batas handshake
	sconn, chans, reqs, err := ssh.NewServerConn(nc, s.sc)
	if err != nil {
		_ = nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	if sconn.Permissions == nil {
		return
	}
	p := service.Principal{
		Name:   sconn.User(),
		Source: sconn.Permissions.CriticalOptions["source"],
		Cap:    core.CapabilityFromExtensions(sconn.Permissions.Extensions),
	}
	if s.cfg.Account != nil {
		if p.Account, err = s.cfg.Account(sconn.User()); err != nil {
			s.denied("user")
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for nch := range chans {
		switch nch.ChannelType() {
		case "session":
			ch, creqs, err := nch.Accept()
			if err != nil {
				continue
			}
			go s.session(ctx, p, ch, creqs)
		case "direct-tcpip":
			var d struct {
				Host     string
				Port     uint32
				OrigHost string
				OrigPort uint32
			}
			if err := ssh.Unmarshal(nch.ExtraData(), &d); err != nil {
				_ = nch.Reject(ssh.ConnectionFailed, "payload")
				continue
			}
			dest := net.JoinHostPort(d.Host, fmt.Sprint(d.Port))
			if !p.Cap.Allows(core.KindDirectTCPIP, dest) {
				_ = nch.Reject(ssh.Prohibited, "capability")
				continue
			}
			ch, creqs, err := nch.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(creqs)
			go func() {
				defer ch.Close()
				_, _ = s.cfg.Engine.Serve(ctx, p, service.Request{Kind: core.KindDirectTCPIP, Dest: dest}, adapter{ch})
			}()
		default:
			_ = nch.Reject(ssh.UnknownChannelType, "tidak didukung")
		}
	}
}

type adapter struct{ ssh.Channel }

func (a adapter) Stderr() io.Writer { return a.Channel.Stderr() }

func (s *Server) session(ctx context.Context, p service.Principal, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	term := "" // diisi oleh pty-req
	for r := range reqs {
		var req service.Request
		req.Kind = core.KindSession
		switch r.Type {
		case "exec":
			var e struct{ Cmd string }
			if ssh.Unmarshal(r.Payload, &e) != nil {
				_ = r.Reply(false, nil)
				continue
			}
			req.Type, req.Command = "exec", e.Cmd
		case "shell":
			req.Type, req.Command = "shell", term
		case "subsystem":
			var e struct{ Name string }
			if ssh.Unmarshal(r.Payload, &e) != nil {
				_ = r.Reply(false, nil)
				continue
			}
			req.Type, req.Command = "subsystem", e.Name
		case "pty-req":
			var pr struct {
				Term                      string
				Cols, Rows, Width, Height uint32
				Modes                     string
			}
			if ssh.Unmarshal(r.Payload, &pr) == nil {
				term = fmt.Sprintf("%s,%d,%d", pr.Term, pr.Cols, pr.Rows)
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			continue
		case "env", "window-change", "signal":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			continue
		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
			continue
		}
		if !p.Cap.Allows(req.Kind, "") {
			_ = r.Reply(false, nil)
			s.denied("capability")
			return
		}
		_ = r.Reply(true, nil)
		exit, err := s.cfg.Engine.Serve(ctx, p, req, adapter{ch})
		if err != nil {
			if errors.Is(err, service.ErrDenied) {
				s.denied("service")
			}
			fmt.Fprintf(ch.Stderr(), "ssh35: %v\n", err)
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
		return
	}
}

func (s *Server) denied(reason string) {
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.Policy.WithLabelValues(reason).Inc()
	}
}
