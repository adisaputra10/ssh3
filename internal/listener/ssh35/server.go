// Package ssh35 adalah SSH3.5 Listener: HTTP/3 Extended CONNECT (:protocol=ssh35) di atas QUIC,
// autentikasi komposit dua arah yang terikat TLS exporter, satu request stream per channel,
// dan Native Session Recovery.
//
// Requirement: FR-301, FR-302, FR-305, FR-306, FR-401, FR-405, FR-501, FR-604.
//
// Penyimpangan dari PRD v1.1 (dicatat di docs/COVERAGE.md): channel dibawa sebagai request
// stream HTTP/3 terpisah (:protocol=ssh35-chan), bukan stream QUIC mentah, karena quic-go
// tidak membuka hook publik untuk stream bidi non-HTTP.
package ssh35

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/service"
	"github.com/adisaputra10/ssh3/internal/session"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	"github.com/adisaputra10/ssh3/internal/wire"
)

// Config mengatur listener.
type Config struct {
	TLS       *tls.Config // sertifikat TLS klasik (identitas sebenarnya ada di lapisan aplikasi)
	HostKey   *identity.Key
	Profile   agility.Profile
	Authorize func(*identity.PublicKey) (service.Principal, error)
	// TrustedCAs: kunci CA yang dipercaya untuk sertifikat pengguna (SSO). Sertifikat yang
	// dikirim tetapi tidak valid ditolak, tanpa jatuh ke Authorize.
	TrustedCAs []*identity.PublicKey
	Now        func() time.Time
	Engine     *service.Engine
	Metrics    *telemetry.Metrics
	// Account memilih user OS yang diminta klien. base = hasil Authorize/sertifikat, ok=false
	// bila kunci tidak diizinkan secara umum. nil = permintaan user ditolak.
	Account func(user string, pub *identity.PublicKey, base service.Principal, ok bool) (service.Principal, error)

	ResumeTTL     time.Duration // default 8 jam
	ReplayBuf     int           // byte per arah per channel; default 1 MiB
	MaxChannels   int           // per sesi; default 64 (FR-501)
	MaxSessions   int           // default 1024
	HandshakeWait time.Duration
	// StreamWindow/ConnWindow: jendela penerimaan maksimum (FR-501/503); 0 = bawaan quic-go.
	StreamWindow, ConnWindow uint64
	// DefaultUser diberitahukan ke klien yang tidak meminta user tertentu.
	DefaultUser string
	// Nested: server melayani lewat relay (PacketConn virtual); paket dibatasi 1200 B.
	Nested bool
}

// Server adalah listener.
type Server struct {
	cfg Config
	h3  *http3.Server

	mu       sync.Mutex
	sessions map[string]*sess // by session id
	byConn   map[string]*sess // by hex(conn tag)
	closed   bool
}

// New membuat server.
func New(cfg Config) (*Server, error) {
	if cfg.TLS == nil || cfg.HostKey == nil || (cfg.Authorize == nil && len(cfg.TrustedCAs) == 0) || cfg.Engine == nil {
		return nil, errors.New("ssh35: TLS, HostKey, Authorize, Engine are required")
	}
	if cfg.ResumeTTL == 0 {
		cfg.ResumeTTL = 8 * time.Hour
	}
	if cfg.ReplayBuf == 0 {
		cfg.ReplayBuf = 1 << 20
	}
	if cfg.MaxChannels == 0 {
		cfg.MaxChannels = 64
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 1024
	}
	if cfg.HandshakeWait == 0 {
		cfg.HandshakeWait = 10 * time.Second
	}
	s := &Server{cfg: cfg, sessions: map[string]*sess{}, byConn: map[string]*sess{}}
	tlsConf := http3.ConfigureTLSConfig(cfg.TLS.Clone())
	tlsConf.MinVersion = tls.VersionTLS13
	qcfg := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second, MaxIncomingStreams: int64(cfg.MaxChannels*2 + 8)}
	qcfg.MaxStreamReceiveWindow, qcfg.MaxConnectionReceiveWindow = cfg.StreamWindow, cfg.ConnWindow
	if cfg.Nested {
		qcfg.InitialPacketSize, qcfg.DisablePathMTUDiscovery = 1200, true
	}
	s.h3 = &http3.Server{
		TLSConfig:       tlsConf,
		QUICConfig:      qcfg,
		EnableDatagrams: true,
		Handler:         http.HandlerFunc(s.serveHTTP),
	}
	return s, nil
}

// Serve melayani di pc sampai Close.
func (s *Server) Serve(pc net.PacketConn) error { return s.h3.Serve(pc) }

// Close menutup server dan semua sesi.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	all := make([]*sess, 0, len(s.sessions))
	for _, x := range s.sessions {
		all = append(all, x)
	}
	s.mu.Unlock()
	for _, x := range all {
		x.destroy()
	}
	return s.h3.Close()
}

// SessionRemote mengembalikan alamat remote terakhir yang terlihat untuk sebuah sesi.
func (s *Server) SessionRemote(id string) string {
	s.mu.Lock()
	x := s.sessions[id]
	s.mu.Unlock()
	if x == nil {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.remote
}

// SessionCount mengembalikan jumlah sesi hidup (termasuk yang terputus menunggu resume).
func (s *Server) SessionCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sessions) }

func (s *Server) fail(w http.ResponseWriter, status int, code core.WireCode, msg string, reason string) {
	clean := strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
	w.Header().Set(wire.HError, strconv.Itoa(int(code))+" "+code.String()+": "+clean)
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.Policy.WithLabelValues(reason).Inc()
	}
	http.Error(w, msg, status)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	switch r.Proto {
	case wire.Protocol:
		s.handleSession(w, r)
	case wire.ProtoChan:
		s.handleChannel(w, r)
	default:
		http.Error(w, "protocol", http.StatusNotImplemented)
	}
}

func exporter(st *tls.ConnectionState, label string, n int) ([]byte, error) {
	return st.ExportKeyingMaterial(label, nil, n)
}

func b64(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func popExtra(profile, version string) []byte { return []byte("ssh35|" + version + "|" + profile) }

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	if r.Header.Get(wire.HVersion) != wire.Version {
		s.fail(w, 400, core.CodeVersionUnsupported, "version", "version")
		return
	}
	st := r.TLS
	if st == nil {
		s.fail(w, 500, core.CodeAuthFailed, "tls", "tls")
		return
	}
	// FR-203/208: profil server vs KEX TLS yang benar-benar dipakai + identitas klien.
	idRaw, err := base64.RawStdEncoding.DecodeString(r.Header.Get(wire.HID))
	if err != nil {
		s.fail(w, 400, core.CodeAuthFailed, "id", "auth")
		return
	}
	pub, err := identity.ParsePublic(idRaw)
	if err != nil {
		s.fail(w, 400, core.CodeAuthFailed, "id", "auth")
		return
	}
	var kex []string
	switch st.CurveID {
	case tls.X25519MLKEM768:
		kex = []string{agility.KEXMLKEMTLS}
	case tls.X25519:
		kex = []string{agility.KEXX25519TLS}
	default:
		kex = []string{st.CurveID.String()}
	}
	caps := agility.PeerCaps{Protocol: agility.SSH35, KEX: kex, Identity: []agility.IdentityAlg{pub.Alg()}, RSABits: pub.RSABits()}
	if _, err := (agility.Registry{}).Resolve(s.cfg.Profile, caps); err != nil {
		s.fail(w, 403, core.CodeProfileRejected, err.Error(), "profile")
		return
	}
	exp, err := exporter(st, wire.ExporterAuth, 32)
	if err != nil {
		s.fail(w, 500, core.CodeAuthFailed, "exporter", "auth")
		return
	}
	popRaw, err := base64.RawStdEncoding.DecodeString(r.Header.Get(wire.HPop))
	extra := popExtra(r.Header.Get(wire.HProfile), wire.Version)
	if err != nil || pub.Verify(identity.RoleClient, exp, extra, popRaw) != nil {
		s.auth("pop", "denied")
		s.fail(w, 401, core.CodeAuthFailed, "invalid proof of possession", "auth")
		return
	}
	var pr service.Principal
	user := r.Header.Get(wire.HUser)
	allowed := false
	if cb := r.Header.Get(wire.HCert); cb != "" {
		raw, err := base64.RawStdEncoding.DecodeString(cb)
		var cert *ca.Cert
		if err == nil {
			cert, err = ca.Parse(raw)
		}
		now := time.Now()
		if s.cfg.Now != nil {
			now = s.cfg.Now()
		}
		if err == nil {
			err = cert.Verify(s.cfg.TrustedCAs, now, pub)
		}
		if err != nil {
			s.auth("cert", "denied")
			s.fail(w, 403, core.CodeAuthFailed, "certificate refused: "+err.Error(), "auth")
			return
		}
		pr = service.Principal{Name: cert.Subject, Source: "cert", Cap: cert.Capability()}
		allowed = true
		s.auth("cert", "ok")
	} else {
		if s.cfg.Authorize == nil {
			s.auth("ssh35-id", "denied")
			s.fail(w, 403, core.CodeAuthFailed, "certificate required", "auth")
			return
		}
		pr, err = s.cfg.Authorize(pub)
		allowed = err == nil
		if !allowed && (user == "" || s.cfg.Account == nil) {
			s.auth("ssh35-id", "denied")
			s.fail(w, 403, core.CodeAuthFailed, "not allowed", "auth")
			return
		}
	}
	if user != "" {
		if s.cfg.Account == nil {
			s.fail(w, 403, core.CodeAuthFailed, "the server does not support user selection", "auth")
			return
		}
		pr, err = s.cfg.Account(user, pub, pr, allowed)
		if err != nil {
			s.auth("user", "denied")
			s.fail(w, 403, core.CodeAuthFailed, "not allowed as this user", "auth")
			return
		}
	}
	if len(r.Header.Get(wire.HCert)) == 0 {
		s.auth("ssh35-id", "ok")
	}
	tag, _ := exporter(st, wire.ExporterConn, 16)
	connKey := hex.EncodeToString(tag)

	var x *sess
	resumed := false
	if ticket := r.Header.Get(wire.HResume); ticket != "" {
		x = s.lookupTicket(ticket)
		if x == nil || x.owner != pub.DeviceID() || x.user != user {
			s.count("resume", "expired")
			s.fail(w, 403, core.CodeResumeExpired, "session does not exist or has expired", "resume")
			return
		}
		resumed = true
		x.attach(connKey)
		s.mu.Lock()
		s.byConn[connKey] = x
		s.mu.Unlock()
		s.count("resume", "ok")
	} else {
		s.mu.Lock()
		if len(s.sessions) >= s.cfg.MaxSessions {
			s.mu.Unlock()
			s.fail(w, 503, core.CodeResourceLimit, "too many sessions", "resource")
			return
		}
		x = newSess(s, pub.DeviceID(), pr)
		x.user = user
		s.sessions[x.id] = x
		s.byConn[connKey] = x
		s.mu.Unlock()
		x.attach(connKey)
	}
	// Balasan: bukti identitas server terikat exporter + identitas klien + id sesi.
	hostSig, err := s.cfg.HostKey.Sign(identity.RoleServer, exp, hostExtra(idRaw, x.id))
	if err != nil {
		if !resumed {
			x.destroy()
		}
		s.fail(w, 500, core.CodeAuthFailed, "sign", "auth")
		return
	}
	h := w.Header()
	h.Set(wire.HSessionID, x.id)
	if x.user != "" {
		h.Set(wire.HUser, x.user)
	} else if s.cfg.DefaultUser != "" {
		h.Set(wire.HServerUser, s.cfg.DefaultUser)
	}
	h.Set(wire.HResumeTTL, strconv.Itoa(int(s.cfg.ResumeTTL.Seconds())))
	h.Set(wire.HHostID, b64(s.cfg.HostKey.Public().Marshal()))
	h.Set(wire.HHostSig, b64(hostSig))
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.Handshake.WithLabelValues("ssh35", "direct", string(s.cfg.Profile)).Observe(time.Since(t0).Seconds())
		s.cfg.Metrics.Connections.WithLabelValues("ssh35", "direct", "ok").Inc()
	}
	ctl := w.(http3.HTTPStreamer).HTTPStream()
	if !resumed {
		_, _ = ctl.Write(wire.Encode(wire.ResumeTicket, []byte(x.ticket)))
	}
	// Loop kontrol: sampai klien menutup.
	graceful := false
	for {
		ft, _, err := wire.Read(ctl)
		if err != nil {
			break
		}
		if ft == wire.Goaway || ft == wire.Close {
			graceful = true
			break
		}
	}
	_ = ctl.Close()
	if graceful {
		x.destroy()
	} else {
		x.detach(connKey)
	}
}

func hostExtra(clientID []byte, sessionID string) []byte {
	h := sha256.Sum256(clientID)
	return append(h[:], sessionID...)
}

// HostExtra dipakai klien untuk memverifikasi bukti server.
func HostExtra(clientID []byte, sessionID string) []byte { return hostExtra(clientID, sessionID) }

func (s *Server) auth(m, r string) {
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.Auth.WithLabelValues(m, r).Inc()
	}
}
func (s *Server) count(m, r string) {
	if s.cfg.Metrics != nil && m == "resume" {
		s.cfg.Metrics.Resume.WithLabelValues(r).Inc()
	}
}

func (s *Server) lookupTicket(ticket string) *sess {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.sessions {
		if subtle.ConstantTimeCompare([]byte(x.ticket), []byte(ticket)) == 1 {
			return x
		}
	}
	return nil
}

func (s *Server) remove(x *sess) {
	s.mu.Lock()
	delete(s.sessions, x.id)
	for k, v := range s.byConn {
		if v == x {
			delete(s.byConn, k)
		}
	}
	s.mu.Unlock()
}

// ---------------------------------------------------------------------------------------

type sess struct {
	user   string // user OS yang diminta
	srv    *Server
	id     string
	ticket string
	owner  string
	pr     service.Principal

	mu       sync.Mutex
	chans    map[uint64]*channel
	conn     string
	timer    *time.Timer
	ctx      context.Context
	cancel   context.CancelFunc
	destroyd bool
	remote   string
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newSess(s *Server, owner string, pr service.Principal) *sess {
	ctx, cancel := context.WithCancel(context.Background())
	return &sess{srv: s, id: randHex(16), ticket: randHex(32), owner: owner, pr: pr, chans: map[uint64]*channel{}, ctx: ctx, cancel: cancel}
}

func (x *sess) attach(conn string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.timer != nil {
		x.timer.Stop()
		x.timer = nil
	}
	x.conn = conn
}

func (x *sess) detach(conn string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.conn != conn || x.destroyd {
		return // sudah diganti koneksi lebih baru
	}
	x.conn = ""
	for _, c := range x.chans {
		c.detachAll()
	}
	x.timer = time.AfterFunc(x.srv.cfg.ResumeTTL, x.destroy)
}

func (x *sess) destroy() {
	x.mu.Lock()
	if x.destroyd {
		x.mu.Unlock()
		return
	}
	x.destroyd = true
	if x.timer != nil {
		x.timer.Stop()
	}
	chans := x.chans
	x.chans = nil
	x.mu.Unlock()
	x.cancel()
	for _, c := range chans {
		c.shutdown()
	}
	x.srv.remove(x)
}

func (s *Server) lookupConn(r *http.Request) *sess {
	tag, err := exporter(r.TLS, wire.ExporterConn, 16)
	if err != nil {
		return nil
	}
	key := hex.EncodeToString(tag)
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.byConn[key]
	if x == nil || x.id != r.Header.Get(wire.HSessionID) {
		return nil
	}
	return x
}

func (s *Server) handleChannel(w http.ResponseWriter, r *http.Request) {
	x := s.lookupConn(r)
	if x == nil {
		s.fail(w, 403, core.CodeAuthFailed, "channel without a session", "auth")
		return
	}
	id, err := strconv.ParseUint(r.Header.Get(wire.HChanID), 10, 64)
	if err != nil {
		http.Error(w, "chan id", 400)
		return
	}
	recv, _ := strconv.ParseUint(r.Header.Get(wire.HRecv), 10, 64)
	kind := core.ChannelKind(r.Header.Get(wire.HKind))
	dest := r.Header.Get(wire.HDest)

	x.mu.Lock()
	if x.destroyd {
		x.mu.Unlock()
		http.Error(w, "closed", 410)
		return
	}
	if x.remote != "" && x.remote != r.RemoteAddr && s.cfg.Metrics != nil {
		s.cfg.Metrics.Migrations.WithLabelValues("ok").Inc() // FR-305: alamat peer berubah, sesi tetap
	}
	x.remote = r.RemoteAddr
	c := x.chans[id]
	if c == nil {
		if !x.pr.Cap.Allows(kind, dest) { // FR-405: ditegakkan server, tidak bergantung klien
			x.mu.Unlock()
			s.fail(w, 403, core.CodeCapabilityDenied, "capability", "capability")
			return
		}
		if len(x.chans) >= s.cfg.MaxChannels { // FR-501
			x.mu.Unlock()
			s.fail(w, 503, core.CodeResourceLimit, "too many channels", "resource")
			return
		}
		c = newChannel(x, id, kind, dest)
		x.chans[id] = c
	}
	x.mu.Unlock()

	w.Header().Set(wire.HInRecv, strconv.FormatUint(c.inRecv(), 10))
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	st := w.(http3.HTTPStreamer).HTTPStream()
	c.run(st, recv)
}

// ---------------------------------------------------------------------------------------

// maxInBuf caps unread stdin buffered per channel to prevent unbounded memory growth.
const maxInBuf = 4 << 20

type channel struct {
	x    *sess
	id   uint64
	kind core.ChannelKind
	dest string

	out *session.Ring // frame keluar (server → klien)

	mu       sync.Mutex
	cond     *sync.Cond
	inBuf    []byte // data masuk yang belum dibaca layanan
	inOff    uint64 // byte frame masuk yang sudah diproses
	inClosed bool
	started  bool
	attached *http3.Stream
	sent     uint64
	done     bool // layanan selesai (EXIT sudah di ring)
	dead     bool
}

func newChannel(x *sess, id uint64, kind core.ChannelKind, dest string) *channel {
	c := &channel{x: x, id: id, kind: kind, dest: dest, out: session.NewRing(x.srv.cfg.ReplayBuf)}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *channel) inRecv() uint64 { c.mu.Lock(); defer c.mu.Unlock(); return c.inOff }

func (c *channel) attachedState() (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent, c.attached != nil
}

func (c *channel) detachAll() {
	c.mu.Lock()
	st := c.attached
	c.attached = nil
	c.cond.Broadcast()
	c.mu.Unlock()
	if st != nil {
		st.CancelRead(0)
		st.CancelWrite(0)
	}
	c.out.Wake()
}

func (c *channel) shutdown() {
	c.mu.Lock()
	c.dead = true
	c.inClosed = true
	st := c.attached
	c.attached = nil
	c.cond.Broadcast()
	c.mu.Unlock()
	if st != nil {
		st.CancelRead(0)
		st.CancelWrite(0)
	}
	c.out.Close()
}

// run melekatkan stream ke channel: kirim ulang output dari offset recv, lalu pompa dua arah.
func (c *channel) run(st *http3.Stream, recv uint64) {
	c.mu.Lock()
	old := c.attached
	c.attached = st
	c.sent = recv
	c.cond.Broadcast() // pembaca lampiran lama yang menunggu buffer harus berhenti
	c.mu.Unlock()
	if old != nil { // lampiran lama dianggap mati
		old.CancelRead(0)
		old.CancelWrite(0)
	}

	frames, start, gap := c.out.From(recv)
	if gap > 0 {
		if _, err := st.Write(wire.Encode(wire.Gap, wire.U64(gap))); err != nil {
			c.dropAttach(st)
			return
		}
		recv = start
	}
	for _, f := range frames {
		if _, err := st.Write(f); err != nil {
			c.dropAttach(st)
			return
		}
		recv += uint64(len(f))
	}
	c.mu.Lock()
	c.sent = recv
	c.mu.Unlock()
	c.out.Wake()

	// Pengirim: ambil frame baru dari ring sampai habis.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		off := recv
		for {
			select {
			case <-stop:
				return
			default:
			}
			updated := c.out.Updated() // sebelum From, agar Append di antaranya tidak terlewat
			fs, _, _ := c.out.From(off)
			if len(fs) == 0 {
				total := c.out.Total() // sebelum c.mu: Append mengunci ring lalu c.mu
				c.mu.Lock()
				fin := c.done && off >= total
				c.mu.Unlock()
				if fin {
					return
				}
				select {
				case <-updated:
				case <-stop:
					return
				}
				continue
			}
			for _, f := range fs {
				if _, err := st.Write(f); err != nil {
					return
				}
				off += uint64(len(f))
				c.mu.Lock()
				c.sent = off
				c.mu.Unlock()
				c.out.Wake()
			}
		}
	}()

	// Penerima: frame dari klien.
	for {
		ft, p, err := wire.Read(st)
		if err != nil {
			break
		}
		if !c.onFrame(st, ft, p) {
			break
		}
	}
	close(stop)
	c.dropAttach(st)
	wg.Wait()
}

func (c *channel) dropAttach(st *http3.Stream) {
	total := c.out.Total()
	c.mu.Lock()
	if c.attached == st {
		c.attached = nil
		c.cond.Broadcast()
	}
	fin := c.done && total == c.sent
	c.mu.Unlock()
	c.out.Wake()
	if fin {
		_ = st.Close()
	} else {
		st.CancelRead(0)
		st.CancelWrite(0)
	}
}

// onFrame memproses satu frame dari klien pada lampiran st.
//
// Frame data baru dihitung (inOff) setelah benar-benar masuk buffer, dalam satu kunci yang sama.
// Bila buffer penuh, pembaca menunggu (tekanan balik); kalau lampiran ini keburu digantikan atau
// diputus selagi menunggu, frame dibuang tanpa dihitung, sehingga klien mengirimnya lagi dari
// Ssh35-In-Recv setelah resume: tidak ada byte yang hilang, ganda, atau tertukar urutannya.
func (c *channel) onFrame(st *http3.Stream, ft wire.FrameType, p []byte) bool {
	c.mu.Lock()
	n := uint64(wire.HeaderLen + len(p))
	if ft == wire.Data {
		for len(c.inBuf) >= maxInBuf && !c.dead && !c.inClosed && c.attached == st {
			c.cond.Wait()
		}
		if c.dead || c.attached != st {
			c.mu.Unlock()
			return false
		}
		c.inOff += n
		if !c.inClosed { // layanan sudah selesai atau input ditutup: data dibuang, tetap dihitung
			c.inBuf = append(c.inBuf, p...)
		}
		c.cond.Broadcast()
		c.mu.Unlock()
		return true
	}
	c.inOff += n
	switch ft {
	case wire.Request:
		first := !c.started
		c.started = true
		c.mu.Unlock()
		if first {
			typ, arg, _ := strings.Cut(string(p), "\x00")
			go c.serve(typ, arg)
		}
	case wire.Close: // EOF input; stream tetap terbuka untuk output
		c.inClosed = true
		c.cond.Broadcast()
		c.mu.Unlock()
	case wire.Ack:
		done := c.done
		c.inClosed = true // bebaskan pembaca stdin yang masih menunggu
		c.cond.Broadcast()
		c.mu.Unlock()
		if done {
			c.x.mu.Lock()
			delete(c.x.chans, c.id)
			c.x.mu.Unlock()
		}
		return false
	default:
		c.mu.Unlock()
	}
	return true
}

func (c *channel) serve(typ, arg string) {
	req := service.Request{Kind: c.kind, Type: typ, Command: arg, Dest: c.dest}
	if c.kind == core.KindDirectTCPIP {
		req.Type = "forward"
	}
	exit, err := c.x.srv.cfg.Engine.Serve(c.x.ctx, c.x.pr, req, &svcStream{c: c})
	if err != nil {
		(&svcStream{c: c}).Stderr().Write([]byte("ssh35: " + err.Error() + "\n"))
	}
	c.out.Append(wire.Encode(wire.Exit, wire.U32(exit)), c.attachedState)
	c.mu.Lock()
	c.done = true
	c.inClosed = true // tidak ada lagi yang membaca input: bebaskan pembaca frame yang menunggu buffer
	c.cond.Broadcast()
	c.mu.Unlock()
	c.out.Signal() // pengirim boleh selesai
}

type svcStream struct{ c *channel }

func (s *svcStream) Read(p []byte) (int, error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.inBuf) == 0 {
		if c.inClosed {
			return 0, io.EOF
		}
		c.cond.Wait()
	}
	n := copy(p, c.inBuf)
	c.inBuf = c.inBuf[n:]
	if len(c.inBuf) == 0 {
		c.inBuf = nil
	}
	c.cond.Broadcast()
	return n, nil
}

func (s *svcStream) write(t wire.FrameType, p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), 16*1024)
		s.c.out.Append(wire.Encode(t, p[:k]), s.c.attachedState)
		p = p[k:]
		n += k
	}
	s.c.mu.Lock()
	dead := s.c.dead
	s.c.mu.Unlock()
	if dead {
		return n, io.ErrClosedPipe
	}
	return n, nil
}

func (s *svcStream) Write(p []byte) (int, error) { return s.write(wire.Data, p) }
func (s *svcStream) Close() error                { return nil }
func (s *svcStream) Stderr() io.Writer           { return extWriter{s} }

type extWriter struct{ s *svcStream }

func (e extWriter) Write(p []byte) (int, error) { return e.s.write(wire.ExtData, p) }

var _ = binary.BigEndian
