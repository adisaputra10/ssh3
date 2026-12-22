// Package ssh35 adalah SSH3.5 Engine (klien).
//
// Requirement: FR-301, FR-302, FR-305 (migrasi), FR-306 (resume), FR-401 (PoP terikat exporter),
// FR-203 (profil).
package ssh35

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	lis "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/session"
	"github.com/adisaputra10/ssh3/internal/wire"
)

// Config mengatur klien.
type Config struct {
	Profile agility.Profile
	Key     *identity.Key
	// User: user OS di server; kosong = user bawaan server.
	User string
	// HostCheck memverifikasi identitas server (Pin Store / known hosts). Wajib.
	HostCheck func(*identity.PublicKey) error
	// PacketConn opsional (UDP biasa, atau net.PacketConn dari relay CONNECT-UDP).
	PacketConn net.PacketConn
	// RemoteAddr dipakai bersama PacketConn; kosong → addr yang diberikan ke Dial.
	RemoteAddr net.Addr
	// TLSCurves mengganti kurva TLS (uji: simulasi peer tanpa PQ).
	TLSCurves []tls.CurveID
	// Cert adalah sertifikat CA (hasil SSO) untuk Key; opsional.
	Cert []byte
	// Nested: QUIC ini berjalan di dalam tunnel CONNECT-UDP (relay); paket dibatasi 1200 B.
	Nested bool
	// ReplayBuf byte input yang disimpan untuk resume; default 1 MiB.
	ReplayBuf int
	// AutoResume menyambung ulang otomatis saat koneksi putus; Redial dipakai untuk tiap percobaan.
	AutoResume bool
	Redial     func(ctx context.Context) (net.PacketConn, net.Addr, error)
	// OnDisconnect dipanggil saat koneksi putus dan resume otomatis dimulai.
	OnDisconnect func()
	// OnResume dipanggil setelah resume otomatis berhasil.
	OnResume func()
}

// Session adalah sesi klien.
type Session struct {
	serverUser string
	cfg        Config
	addr       string

	mu      sync.Mutex
	conn    *quic.Conn
	tr      *quic.Transport
	ownPC   net.PacketConn
	hc      *http3.ClientConn
	ctl     *http3.RequestStream
	id      string
	ticket  string
	ttl     time.Duration
	hostPub *identity.PublicKey
	chans   map[uint64]*Chan
	nextID  uint64
	closed  bool
	gen     int
	suite   agility.Suite
	curve   tls.CurveID
	ready   chan struct{} // ticket diterima
	connTag []byte
}

// ID mengembalikan id sesi dari server.
func (s *Session) ID() string { s.mu.Lock(); defer s.mu.Unlock(); return s.id }

// HostKey mengembalikan kunci publik server yang terverifikasi.
func (s *Session) HostKey() *identity.PublicKey { return s.hostPub }

// ResumeTTL mengembalikan TTL resume dari server.
func (s *Session) ResumeTTL() time.Duration { return s.ttl }

// Curve mengembalikan kurva KEX TLS yang dipakai.
func (s *Session) Curve() tls.CurveID { s.mu.Lock(); defer s.mu.Unlock(); return s.curve }

// RemoteAddr mengembalikan alamat remote saat ini.
func (s *Session) RemoteAddr() net.Addr { s.mu.Lock(); defer s.mu.Unlock(); return s.conn.RemoteAddr() }

// Ticket mengembalikan tiket resume (setelah diterima).
func (s *Session) Ticket() string {
	select {
	case <-s.ready:
	case <-time.After(2 * time.Second):
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ticket
}

// ServerUser adalah user bawaan server; kosong bila user diminta atau server lama.
func (s *Session) ServerUser() string { s.mu.Lock(); defer s.mu.Unlock(); return s.serverUser }

// Dial membuat sesi baru.
func Dial(ctx context.Context, addr string, cfg Config) (*Session, error) {
	if cfg.HostCheck == nil || cfg.Key == nil {
		return nil, errors.New("ssh35: Key and HostCheck are required")
	}
	if cfg.ReplayBuf == 0 {
		cfg.ReplayBuf = 1 << 20
	}
	s := &Session{cfg: cfg, addr: addr, chans: map[uint64]*Chan{}, ready: make(chan struct{})}
	if err := s.connect(ctx, ""); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) connect(ctx context.Context, ticket string) error {
	pc, raddr := s.cfg.PacketConn, s.cfg.RemoteAddr
	ownPC := false
	if s.cfg.Redial != nil && ticket != "" {
		var err error
		if pc, raddr, err = s.cfg.Redial(ctx); err != nil {
			return err
		}
		ownPC = true
	}
	if pc == nil {
		var err error
		pc, err = net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			return err
		}
		ownPC = true
	}
	closePC := func() {
		if ownPC {
			_ = pc.Close()
		}
	}
	if raddr == nil {
		var err error
		raddr, err = net.ResolveUDPAddr("udp", s.addr)
		if err != nil {
			closePC()
			return err
		}
	}
	host, _, _ := net.SplitHostPort(s.addr)
	// Sertifikat TLS server tidak diverifikasi: identitas sebenarnya dibuktikan di lapisan
	// aplikasi (komposit ML-DSA), terikat ke exporter koneksi ini. Lihat FR-401.
	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}, ServerName: host, MinVersion: tls.VersionTLS13, CurvePreferences: s.cfg.TLSCurves}
	tr := &quic.Transport{Conn: pc}
	qcfg := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second}
	if s.cfg.Nested {
		qcfg.InitialPacketSize, qcfg.DisablePathMTUDiscovery = 1200, true
	}
	qc, err := tr.Dial(ctx, raddr, tlsConf, qcfg)
	if err != nil {
		_ = tr.Close()
		closePC()
		return err
	}
	abort := func() {
		_ = qc.CloseWithError(0, "")
		_ = tr.Close()
		closePC()
	}
	st := qc.ConnectionState().TLS
	h3 := &http3.Transport{EnableDatagrams: true}
	hc := h3.NewClientConn(qc)
	select {
	case <-hc.ReceivedSettings():
	case <-ctx.Done():
		abort()
		return ctx.Err()
	}
	if !hc.Settings().EnableExtendedConnect {
		_ = qc.CloseWithError(0, "no extended connect")
		_ = tr.Close()
		closePC()
		return errors.New("ssh35: server without Extended CONNECT (not an SSH3.5 server)")
	}
	exp, err := st.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	if err != nil {
		abort()
		return err
	}
	pubRaw := s.cfg.Key.Public().Marshal()
	sig, err := s.cfg.Key.Sign(identity.RoleClient, exp, []byte("ssh35|"+wire.Version+"|"+string(s.cfg.Profile)))
	if err != nil {
		abort()
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+s.addr+"/.ssh35", nil)
	req.Proto = wire.Protocol
	req.Header.Set(wire.HVersion, wire.Version)
	req.Header.Set(wire.HProfile, string(s.cfg.Profile))
	req.Header.Set(wire.HID, base64.RawStdEncoding.EncodeToString(pubRaw))
	req.Header.Set(wire.HPop, base64.RawStdEncoding.EncodeToString(sig))
	if len(s.cfg.Cert) > 0 {
		req.Header.Set(wire.HCert, base64.RawStdEncoding.EncodeToString(s.cfg.Cert))
	}
	if s.cfg.User != "" {
		req.Header.Set(wire.HUser, s.cfg.User)
	}
	if ticket != "" {
		req.Header.Set(wire.HResume, ticket)
	}
	rs, err := hc.OpenRequestStream(ctx)
	if err != nil {
		abort()
		return err
	}
	if err := rs.SendRequestHeader(req); err != nil {
		abort()
		return err
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		abort()
		return err
	}
	if resp.StatusCode != 200 {
		abort()
		return parseErr(resp)
	}
	// Verifikasi server (FR-401, dua arah).
	hidRaw, err1 := base64.RawStdEncoding.DecodeString(resp.Header.Get(wire.HHostID))
	hsig, err2 := base64.RawStdEncoding.DecodeString(resp.Header.Get(wire.HHostSig))
	if err1 != nil || err2 != nil {
		abort()
		return core.Errorf(core.CodeAuthFailed, "the server reply carries no identity")
	}
	hpub, err := identity.ParsePublic(hidRaw)
	if err != nil {
		abort()
		return err
	}
	sid := resp.Header.Get(wire.HSessionID)
	if err := hpub.Verify(identity.RoleServer, exp, lis.HostExtra(pubRaw, sid), hsig); err != nil {
		abort()
		return core.Errorf(core.CodeAuthFailed, "invalid server identity proof: %v", err)
	}
	if err := s.cfg.HostCheck(hpub); err != nil {
		abort()
		return err
	}
	// Server lama mengabaikan header user dan akan memakai usernya sendiri (bisa root).
	if s.cfg.User != "" && resp.Header.Get(wire.HUser) != s.cfg.User {
		abort()
		return core.Errorf(core.CodeAuthFailed, "the server does not support user selection; update the server")
	}
	kex := []string{agility.KEXX25519TLS}
	if st.CurveID == tls.X25519MLKEM768 {
		kex = []string{agility.KEXMLKEMTLS}
	}
	suite, err := agility.Registry{}.Resolve(s.cfg.Profile, agility.PeerCaps{Protocol: agility.SSH35, KEX: kex,
		Identity: []agility.IdentityAlg{hpub.Alg()}, RSABits: hpub.RSABits()})
	if err != nil {
		abort()
		return core.Errorf(core.CodeProfileRejected, "%v", err)
	}
	ttl, _ := strconv.Atoi(resp.Header.Get(wire.HResumeTTL))
	connTag, _ := st.ExportKeyingMaterial(wire.ExporterConn, nil, 16)

	s.mu.Lock()
	oldTr, oldPC := s.tr, s.ownPC
	s.serverUser = resp.Header.Get(wire.HServerUser)
	s.conn, s.tr, s.hc, s.ctl, s.id, s.hostPub = qc, tr, hc, rs, sid, hpub
	if ownPC {
		s.ownPC = pc
	} else {
		s.ownPC = nil
	}
	s.ttl = time.Duration(ttl) * time.Second
	s.suite, s.curve = suite, st.CurveID
	s.gen++
	gen := s.gen
	s.connTag = connTag
	s.mu.Unlock()
	if oldTr != nil {
		_ = oldTr.Close()
	}
	if oldPC != nil {
		_ = oldPC.Close()
	}

	go s.readControl(rs, gen)
	go s.watch(qc, gen)
	return nil
}

func parseErr(resp *http.Response) error {
	code, msg := core.CodeAuthFailed, resp.Status
	if v := resp.Header.Get(wire.HError); v != "" {
		head, m, _ := strings.Cut(v, ": ")
		n, _, _ := strings.Cut(head, " ")
		if c, err := strconv.Atoi(n); err == nil {
			code = core.WireCode(c)
		}
		msg = m
	}
	return core.Errorf(code, "%s", msg)
}

func (s *Session) readControl(rs *http3.RequestStream, gen int) {
	for {
		ft, p, err := wire.Read(rs)
		if err != nil {
			return
		}
		if ft == wire.ResumeTicket {
			s.mu.Lock()
			if s.ticket == "" {
				s.ticket = string(p)
				close(s.ready)
			}
			s.mu.Unlock()
		}
	}
}

// watch memantau koneksi; saat putus, tandai channel terlepas dan (opsional) resume otomatis.
func (s *Session) watch(qc *quic.Conn, gen int) {
	<-qc.Context().Done()
	s.mu.Lock()
	if s.closed || s.gen != gen {
		s.mu.Unlock()
		return
	}
	auto := s.cfg.AutoResume
	chans := make([]*Chan, 0, len(s.chans))
	for _, c := range s.chans {
		chans = append(chans, c)
	}
	s.mu.Unlock()
	for _, c := range chans {
		c.detach()
	}
	if !auto {
		return
	}
	if s.cfg.OnDisconnect != nil {
		s.cfg.OnDisconnect()
	}
	var lastErr error
	for i := 0; i < 50; i++ {
		s.mu.Lock()
		closed, g := s.closed, s.gen
		s.mu.Unlock()
		if closed || g != gen {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.Resume(ctx)
		cancel()
		if err == nil {
			if s.cfg.OnResume != nil {
				s.cfg.OnResume()
			}
			return
		}
		lastErr = err
		if c, ok := core.CodeOf(err); ok && c == core.CodeResumeExpired {
			s.failAll(err)
			return
		}
		time.Sleep(time.Duration(100*(i+1)) * time.Millisecond)
	}
	s.failAll(fmt.Errorf("ssh35: failed to reconnect after 50 attempts: %w", lastErr))
}

func (s *Session) failAll(err error) {
	s.mu.Lock()
	cs := make([]*Chan, 0, len(s.chans))
	for _, c := range s.chans {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.fail(err)
	}
}

// Resume menyambung ulang ke sesi yang sama dengan koneksi QUIC baru (FR-306).
func (s *Session) Resume(ctx context.Context) error {
	s.mu.Lock()
	ticket := s.ticket
	old := s.conn
	s.mu.Unlock()
	if ticket == "" {
		return errors.New("ssh35: no resume ticket yet")
	}
	if old != nil {
		_ = old.CloseWithError(0, "resume")
	}
	if err := s.connect(ctx, ticket); err != nil {
		return err
	}
	s.mu.Lock()
	cs := make([]*Chan, 0, len(s.chans))
	for _, c := range s.chans {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.mu.Lock()
		fin := c.exited
		c.mu.Unlock()
		if fin {
			continue
		}
		if err := c.attach(ctx); err != nil {
			c.fail(err)
		}
	}
	return nil
}

// LocalAddr mengembalikan alamat lokal koneksi saat ini (berubah setelah Migrate).
func (s *Session) LocalAddr() net.Addr { s.mu.Lock(); defer s.mu.Unlock(); return s.conn.LocalAddr() }

// Migrate memindahkan koneksi ke socket lain tanpa memutus sesi (FR-305).
func (s *Session) Migrate(ctx context.Context, pc net.PacketConn) error {
	s.mu.Lock()
	qc := s.conn
	s.mu.Unlock()
	tr := &quic.Transport{Conn: pc}
	p, err := qc.AddPath(tr)
	if err != nil {
		return err
	}
	if err := p.Probe(ctx); err != nil {
		return err
	}
	return p.Switch()
}

// Close menutup sesi dengan GOAWAY (server membuang sesi).
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ctl, qc, tr, ownPC := s.ctl, s.conn, s.tr, s.ownPC
	s.tr, s.ownPC = nil, nil
	s.mu.Unlock()
	if ctl != nil {
		_, _ = ctl.Write(wire.Encode(wire.Goaway, nil))
		time.Sleep(20 * time.Millisecond)
	}
	var err error
	if qc != nil {
		err = qc.CloseWithError(0, "bye")
	}
	if tr != nil {
		_ = tr.Close()
	}
	if ownPC != nil {
		_ = ownPC.Close()
	}
	return err
}

// Abort menggagalkan semua channel lalu menutup sesi (pengguna berhenti menunggu resume).
func (s *Session) Abort(err error) {
	s.failAll(err)
	_ = s.Close()
}

// Drop memutus koneksi secara paksa tanpa menutup sesi (untuk uji putus jaringan).
func (s *Session) Drop() {
	s.mu.Lock()
	qc := s.conn
	s.mu.Unlock()
	_ = qc.CloseWithError(0xdead, "drop")
}

// ---------------------------------------------------------------------------------------

// Chan adalah satu channel.
type Chan struct {
	s    *Session
	id   uint64
	kind core.ChannelKind
	dest string
	req  []byte // frame REQUEST awal

	in *session.Ring // frame masuk-ke-server yang pernah dikirim

	mu       sync.Mutex
	cond     *sync.Cond
	stdout   [][]byte // payload frame apa adanya, tanpa disalin ke satu buffer besar
	stderr   []byte
	recvOff  uint64 // byte frame keluaran yang diterima utuh
	gapBytes uint64
	exited   bool
	exit     uint32
	failed   error
	st       *http3.RequestStream
	gen      int
	eof      bool // stdout selesai (EXIT diterima)
}

// Open membuka channel baru. typ/arg membentuk CHANNEL_REQUEST ("exec", "ls").
func (s *Session) Open(ctx context.Context, kind core.ChannelKind, dest, typ, arg string) (*Chan, error) {
	s.mu.Lock()
	s.nextID++
	c := &Chan{s: s, id: s.nextID, kind: kind, dest: dest, in: session.NewRing(s.cfg.ReplayBuf)}
	c.cond = sync.NewCond(&c.mu)
	c.req = wire.Encode(wire.Request, []byte(typ+"\x00"+arg))
	s.chans[c.id] = c
	s.mu.Unlock()
	c.in.Append(c.req, nil)
	if err := c.attach(ctx); err != nil {
		s.mu.Lock()
		delete(s.chans, c.id)
		s.mu.Unlock()
		return nil, err
	}
	return c, nil
}

func (c *Chan) attach(ctx context.Context) error {
	s := c.s
	s.mu.Lock()
	hc, tag, sid, gen := s.hc, s.connTag, s.id, s.gen
	s.mu.Unlock()
	rs, err := hc.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+s.addr+"/.ssh35-chan", nil)
	req.Proto = wire.ProtoChan
	req.Header.Set(wire.HSessionID, sid)
	_ = tag
	req.Header.Set(wire.HChanID, strconv.FormatUint(c.id, 10))
	req.Header.Set(wire.HKind, string(c.kind))
	req.Header.Set(wire.HDest, c.dest)
	c.mu.Lock()
	recv := c.recvOff
	c.mu.Unlock()
	req.Header.Set(wire.HRecv, strconv.FormatUint(recv, 10))
	if err := rs.SendRequestHeader(req); err != nil {
		rs.CancelRead(0)
		rs.CancelWrite(0)
		return err
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		rs.CancelRead(0)
		rs.CancelWrite(0)
		return err
	}
	if resp.StatusCode != 200 {
		rs.CancelRead(0)
		rs.CancelWrite(0)
		return parseErr(resp)
	}
	inRecv, _ := strconv.ParseUint(resp.Header.Get(wire.HInRecv), 10, 64)
	// Kirim ulang input yang belum diterima server.
	frames, _, gap := c.in.From(inRecv)
	if gap > 0 {
		rs.CancelRead(0)
		rs.CancelWrite(0)
		return fmt.Errorf("ssh35: %d bytes of input lost, the resume cannot continue", gap)
	}
	for _, f := range frames {
		if _, err := rs.Write(f); err != nil {
			rs.CancelRead(0)
			rs.CancelWrite(0)
			return err
		}
	}
	c.mu.Lock()
	c.st, c.gen = rs, gen
	c.mu.Unlock()
	go c.readLoop(rs)
	return nil
}

func (c *Chan) readLoop(rs *http3.RequestStream) {
	for {
		ft, p, err := wire.Read(rs)
		if err != nil {
			c.mu.Lock()
			if c.st == rs {
				c.st = nil
			}
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		switch ft {
		case wire.Data:
			if len(p) > 0 {
				c.stdout = append(c.stdout, p)
			}
			c.recvOff += uint64(wire.HeaderLen + len(p))
		case wire.ExtData:
			c.stderr = append(c.stderr, p...)
			c.recvOff += uint64(wire.HeaderLen + len(p))
		case wire.Gap:
			if len(p) == 8 {
				g := uint64(p[0])<<56 | uint64(p[1])<<48 | uint64(p[2])<<40 | uint64(p[3])<<32 | uint64(p[4])<<24 | uint64(p[5])<<16 | uint64(p[6])<<8 | uint64(p[7])
				c.recvOff += g
				c.gapBytes += g
			}
		case wire.Exit:
			c.recvOff += uint64(wire.HeaderLen + len(p))
			if len(p) == 4 {
				c.exit = uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])
			}
			c.exited, c.eof = true, true
		}
		c.cond.Broadcast()
		exited := c.exited && ft == wire.Exit
		c.mu.Unlock()
		if exited {
			// beri tahu server bahwa semua sudah diterima
			_, _ = rs.Write(wire.Encode(wire.Ack, nil))
			_ = rs.Close()
			return
		}
	}
}

func (c *Chan) detach() {
	c.mu.Lock()
	st := c.st
	c.st = nil
	c.mu.Unlock()
	if st != nil {
		st.CancelRead(0)
		st.CancelWrite(0)
	}
}

func (c *Chan) fail(err error) {
	c.mu.Lock()
	c.failed = err
	c.cond.Broadcast()
	c.mu.Unlock()
}

// Write mengirim data ke server. Saat terputus, data disimpan dan dikirim ulang setelah resume.
func (c *Chan) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), 16*1024)
		f := wire.Encode(wire.Data, p[:k])
		c.in.Append(f, nil)
		c.mu.Lock()
		st, err := c.st, c.failed
		c.mu.Unlock()
		if err != nil {
			return n, err
		}
		if st != nil {
			if _, werr := st.Write(f); werr != nil {
				c.mu.Lock()
				if c.st == st {
					c.st = nil
				}
				c.mu.Unlock()
			}
		}
		p = p[k:]
		n += k
	}
	return n, nil
}

// CloseWrite menandai akhir input (EOF untuk layanan).
func (c *Chan) CloseWrite() error {
	f := wire.Encode(wire.Close, nil)
	c.in.Append(f, nil)
	c.mu.Lock()
	st := c.st
	c.mu.Unlock()
	if st != nil {
		_, _ = st.Write(f)
	}
	return nil
}

// Read membaca stdout; EOF setelah layanan selesai dan semua data terbaca.
func (c *Chan) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.stdout) == 0 {
		if c.failed != nil {
			return 0, c.failed
		}
		if c.eof {
			return 0, io.EOF
		}
		c.cond.Wait()
	}
	n := 0
	for n < len(p) && len(c.stdout) > 0 {
		k := copy(p[n:], c.stdout[0])
		n += k
		if k < len(c.stdout[0]) {
			c.stdout[0] = c.stdout[0][k:]
			break
		}
		c.stdout[0] = nil // lepaskan frame yang sudah terbaca
		c.stdout = c.stdout[1:]
	}
	return n, nil
}

// Wait menunggu EXIT dan mengembalikan exit status, stdout sisa, dan stderr.
func (c *Chan) Wait(ctx context.Context) (exit uint32, stdout, stderr []byte, err error) {
	stop := context.AfterFunc(ctx, func() { c.mu.Lock(); c.cond.Broadcast(); c.mu.Unlock() })
	defer stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.exited {
		if c.failed != nil {
			return 0, nil, nil, c.failed
		}
		if ctx.Err() != nil {
			return 0, nil, nil, ctx.Err()
		}
		c.cond.Wait()
	}
	return c.exit, bytes.Join(c.stdout, nil), append([]byte(nil), c.stderr...), nil
}

// Gap mengembalikan jumlah byte keluaran yang hilang karena buffer replay penuh.
func (c *Chan) Gap() uint64 { c.mu.Lock(); defer c.mu.Unlock(); return c.gapBytes }

// Exec menjalankan perintah sampai selesai.
func (s *Session) Exec(ctx context.Context, cmd string) (exit uint32, stdout, stderr []byte, err error) {
	c, err := s.Open(ctx, core.KindSession, "", "exec", cmd)
	if err != nil {
		return 0, nil, nil, err
	}
	_ = c.CloseWrite()
	return c.Wait(ctx)
}
