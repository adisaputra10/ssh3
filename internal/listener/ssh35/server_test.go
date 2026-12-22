package ssh35_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	eng "github.com/adisaputra10/ssh3/internal/engine/ssh35"
	lis "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/service"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
	"github.com/adisaputra10/ssh3/internal/wire"
)

var ctx = context.Background()

type fixture struct {
	srv     *lis.Server
	addr    string
	host    *identity.Key
	client  *identity.Key
	m       *telemetry.Metrics
	gate    chan struct{}
	started chan struct{}
	addrUDP net.Addr
}

func mustKey(t testing.TB, k identity.Kind) *identity.Key {
	t.Helper()
	key, err := identity.Generate(k)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func engine(f *fixture) *service.Engine {
	return &service.Engine{
		Exec: func(c context.Context, cmd string, in io.Reader, out, errw io.Writer) (uint32, error) {
			switch {
			case cmd == "cat":
				_, _ = io.Copy(out, in)
				return 0, nil
			case cmd == "slowcat": // tidak membaca input sampai gate dibuka
				f.started <- struct{}{}
				<-f.gate
				_, _ = io.Copy(out, in)
				return 0, nil
			case cmd == "noread": // selesai tanpa pernah membaca input
				return 0, nil
			case cmd == "fail":
				fmt.Fprint(errw, "oops")
				return 3, nil
			case cmd == "flood":
				f.started <- struct{}{}
				<-f.gate
				chunk := bytes.Repeat([]byte("x"), 8192)
				for i := 0; i < 400; i++ { // 3,2 MB
					_, _ = out.Write(chunk)
				}
				_, _ = out.Write([]byte("END"))
				return 0, nil
			case strings.HasPrefix(cmd, "echo "):
				_, _ = io.WriteString(out, strings.TrimPrefix(cmd, "echo "))
				return 0, nil
			}
			return 127, nil
		},
	}
}

func start(t *testing.T, profile agility.Profile, mut func(*lis.Config)) *fixture {
	t.Helper()
	f := &fixture{host: mustKey(t, identity.KindMLDSA65Ed25519), client: mustKey(t, identity.KindMLDSA65Ed25519), m: telemetry.New(), gate: make(chan struct{}), started: make(chan struct{}, 4)}
	cfg := lis.Config{
		TLS: tu.SelfSignedTLS(t), HostKey: f.host, Profile: profile, Metrics: f.m, Engine: engine(f),
		Authorize: func(p *identity.PublicKey) (service.Principal, error) {
			if p.DeviceID() == f.client.Public().DeviceID() {
				return service.Principal{Name: "adi"}, nil
			}
			return service.Principal{}, errors.New("unknown")
		},
	}
	if mut != nil {
		mut(&cfg)
	}
	srv, err := lis.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pc := tu.UDP(t)
	go srv.Serve(pc)
	t.Cleanup(func() { srv.Close() })
	f.srv, f.addr, f.addrUDP = srv, pc.LocalAddr().String(), pc.LocalAddr()
	return f
}

func (f *fixture) cfg(p agility.Profile) eng.Config {
	return eng.Config{Profile: p, Key: f.client, HostCheck: func(h *identity.PublicKey) error {
		if h.DeviceID() != f.host.Public().DeviceID() {
			return core.Errorf(core.CodeAuthFailed, "kunci host tidak cocok pin")
		}
		return nil
	}}
}

func dial(t *testing.T, f *fixture, c eng.Config) *eng.Session {
	t.Helper()
	cx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, err := eng.Dial(cx, f.addr, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestFR604_ExecOverHTTP3ExtendedConnect(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	s := dial(t, f, f.cfg(agility.PQHybrid))
	exit, out, _, err := s.Exec(ctx, "echo halo")
	if err != nil || exit != 0 || string(out) != "halo" {
		t.Fatalf("%d %q %v", exit, out, err)
	}
	exit, _, errb, err := s.Exec(ctx, "fail")
	if err != nil || exit != 3 || string(errb) != "oops" {
		t.Fatalf("exit/stderr: %d %q %v", exit, errb, err)
	}
}

func TestFR201_TLS13UsesX25519MLKEM768(t *testing.T) {
	f := start(t, agility.PQStrict, nil)
	s := dial(t, f, f.cfg(agility.PQStrict))
	if s.Curve() != tls.X25519MLKEM768 {
		t.Fatalf("curve = %v", s.Curve())
	}
}

func TestFR203_PQStrictServerRejectsClassicTLS(t *testing.T) {
	f := start(t, agility.PQStrict, nil)
	c := f.cfg(agility.PQStrict)
	c.TLSCurves = []tls.CurveID{tls.X25519}
	_, err := eng.Dial(ctx, f.addr, c)
	if code, ok := core.CodeOf(err); !ok || code != core.CodeProfileRejected {
		t.Fatalf("harus PROFILE_REJECTED: %v", err)
	}
}

func TestFR203_CompatAcceptsClassicTLSWithWarningSuite(t *testing.T) {
	f := start(t, agility.Compat, nil)
	c := f.cfg(agility.Compat)
	c.TLSCurves = []tls.CurveID{tls.X25519}
	s := dial(t, f, c)
	if s.Curve() != tls.X25519 {
		t.Fatal("harus klasik")
	}
	if _, out, _, err := s.Exec(ctx, "echo ok"); err != nil || string(out) != "ok" {
		t.Fatal(err)
	}
}

func TestFR302_ClientRejectsWrongServerIdentity(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	c := f.cfg(agility.PQHybrid)
	other := mustKey(t, identity.KindMLDSA65Ed25519).Public().DeviceID()
	c.HostCheck = func(h *identity.PublicKey) error {
		if h.DeviceID() != other {
			return core.Errorf(core.CodeAuthFailed, "pin tidak cocok")
		}
		return nil
	}
	if _, err := eng.Dial(ctx, f.addr, c); err == nil {
		t.Fatal("kunci host yang tidak cocok pin harus ditolak (anti-MITM)")
	}
}

func TestFR403_ServerRejectsUnauthorizedIdentity(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	c := f.cfg(agility.PQHybrid)
	c.Key = mustKey(t, identity.KindMLDSA65Ed25519)
	_, err := eng.Dial(ctx, f.addr, c)
	if code, _ := core.CodeOf(err); code != core.CodeAuthFailed {
		t.Fatalf("harus AUTH_FAILED: %v", err)
	}
	if testutil.ToFloat64(f.m.Auth.WithLabelValues("ssh35-id", "denied")) < 1 {
		t.Fatal("metrik auth denied harus naik")
	}
}

// rawConnect membuka koneksi QUIC dan mengirim CONNECT dengan header yang ditentukan penguji.
func rawConnect(t *testing.T, addr string, hdr http.Header) (*http.Response, error) {
	t.Helper()
	pc := tu.UDP(t)
	ua, _ := net.ResolveUDPAddr("udp", addr)
	tr := &quic.Transport{Conn: pc}
	qc, err := tr.Dial(ctx, ua, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { qc.CloseWithError(0, "") })
	hc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	<-hc.ReceivedSettings()
	rs, _ := hc.OpenRequestStream(ctx)
	req, _ := http.NewRequestWithContext(ctx, "CONNECT", "https://"+addr+"/x", nil)
	req.Proto = wire.Protocol
	req.Header = hdr
	if err := rs.SendRequestHeader(req); err != nil {
		return nil, err
	}
	return rs.ReadResponse()
}

func TestFR403_ReplayedProofOnAnotherConnectionIsRejected(t *testing.T) {
	// Tangkap ID + PoP milik koneksi A, putar ulang di koneksi B (exporter berbeda).
	f := start(t, agility.PQHybrid, nil)
	pc := tu.UDP(t)
	ua, _ := net.ResolveUDPAddr("udp", f.addr)
	tlsc := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
	qa, err := (&quic.Transport{Conn: pc}).Dial(ctx, ua, tlsc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer qa.CloseWithError(0, "")
	stA := qa.ConnectionState().TLS
	expA, _ := stA.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	sig, _ := f.client.Sign(identity.RoleClient, expA, []byte("ssh35|0|"+string(agility.PQHybrid)))
	hdr := http.Header{}
	hdr.Set(wire.HVersion, "0")
	hdr.Set(wire.HProfile, string(agility.PQHybrid))
	hdr.Set(wire.HID, base64.RawStdEncoding.EncodeToString(f.client.Public().Marshal()))
	hdr.Set(wire.HPop, base64.RawStdEncoding.EncodeToString(sig))
	resp, err := rawConnect(t, f.addr, hdr) // koneksi B
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 200 {
		t.Fatal("bukti dari koneksi lain tidak boleh diterima (replay)")
	}
	if !strings.Contains(resp.Header.Get(wire.HError), "AUTH_FAILED") {
		t.Fatalf("error = %q", resp.Header.Get(wire.HError))
	}
}

func TestFR302_ServerIdentityProofVerifiedByClient(t *testing.T) {
	// Sudah dibuktikan di paket identity (refleksi peran); di sini pastikan balasan server
	// memuat host-sig yang diverifikasi klien (Dial sukses = verifikasi lulus).
	f := start(t, agility.PQHybrid, nil)
	s := dial(t, f, f.cfg(agility.PQHybrid))
	if s.HostKey().DeviceID() != f.host.Public().DeviceID() {
		t.Fatal("kunci host terverifikasi harus kunci server")
	}
}

func TestFR205_CompositeRSAIdentityEndToEnd(t *testing.T) {
	k := mustKey(t, identity.KindMLDSA65RSA3072)
	f := start(t, agility.CompatRSA, func(c *lis.Config) {
		c.Authorize = func(p *identity.PublicKey) (service.Principal, error) {
			if p.DeviceID() == k.Public().DeviceID() {
				return service.Principal{Name: "rsa-user"}, nil
			}
			return service.Principal{}, errors.New("no")
		}
	})
	// kunci komposit ML-DSA-65 + RSA-3072 terdaftar → masuk
	c := f.cfg(agility.CompatRSA)
	c.Key = k
	s := dial(t, f, c)
	if _, out, _, err := s.Exec(ctx, "echo rsa"); err != nil || string(out) != "rsa" {
		t.Fatalf("%q %v", out, err)
	}
	// kunci komposit lain (tak terdaftar) → ditolak
	c.Key = mustKey(t, identity.KindMLDSA65RSA3072)
	if _, err := eng.Dial(ctx, f.addr, c); err == nil {
		t.Fatal("kunci tak terdaftar harus ditolak")
	}
}

func TestFR210_PureRSA3072IdentityOnlyInCompatProfiles(t *testing.T) {
	k := mustKey(t, identity.KindRSA3072)
	auth := func(p *identity.PublicKey) (service.Principal, error) { return service.Principal{Name: "r"}, nil }
	fs := start(t, agility.PQStrict, func(c *lis.Config) { c.Authorize = auth })
	cc := fs.cfg(agility.PQStrict)
	cc.Key = k
	_, err := eng.Dial(ctx, fs.addr, cc)
	if code, _ := core.CodeOf(err); code != core.CodeProfileRejected {
		t.Fatalf("pq-strict harus menolak RSA murni: %v", err)
	}
	fc := start(t, agility.Compat, func(c *lis.Config) { c.Authorize = auth })
	cc = fc.cfg(agility.Compat)
	cc.Key = k
	s := dial(t, fc, cc)
	if _, out, _, err := s.Exec(ctx, "echo r"); err != nil || string(out) != "r" {
		t.Fatalf("compat harus menerima RSA-3072: %v", err)
	}
}

func TestFR405_CapabilityEnforcedByServer(t *testing.T) {
	var f *fixture
	f = start(t, agility.PQHybrid, func(c *lis.Config) {
		c.Authorize = func(p *identity.PublicKey) (service.Principal, error) {
			return service.Principal{Name: "x", Cap: core.Capability{Kinds: []core.ChannelKind{core.KindDirectTCPIP}, Dest: []string{"10.0.0.1:22"}}}, nil
		}
	})
	s := dial(t, f, f.cfg(agility.PQHybrid))
	_, _, _, err := s.Exec(ctx, "echo hi")
	if code, _ := core.CodeOf(err); code != core.CodeCapabilityDenied {
		t.Fatalf("session harus CAPABILITY_DENIED: %v", err)
	}
	if _, err := s.Open(ctx, core.KindDirectTCPIP, "10.0.0.2:22", "forward", ""); err == nil {
		t.Fatal("tujuan di luar daftar harus ditolak")
	}
}

func TestFR503_ChannelLimitReturnsResourceLimit(t *testing.T) {
	f := start(t, agility.PQHybrid, func(c *lis.Config) { c.MaxChannels = 3 })
	s := dial(t, f, f.cfg(agility.PQHybrid))
	var chans []*eng.Chan
	for i := 0; i < 3; i++ {
		c, err := s.Open(ctx, core.KindSession, "", "exec", "cat")
		if err != nil {
			t.Fatal(err)
		}
		chans = append(chans, c)
	}
	_, err := s.Open(ctx, core.KindSession, "", "exec", "cat")
	if code, _ := core.CodeOf(err); code != core.CodeResourceLimit {
		t.Fatalf("harus RESOURCE_LIMIT: %v", err)
	}
	_ = chans
}

func TestFR604_ManyConcurrentChannelsOneConnection(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	s := dial(t, f, f.cfg(agility.PQHybrid))
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out, _, err := s.Exec(ctx, fmt.Sprintf("echo n%d", i))
			if err != nil || string(out) != fmt.Sprintf("n%d", i) {
				t.Errorf("%d: %q %v", i, out, err)
			}
		}()
	}
	wg.Wait()
}

// ---- Native Session Recovery ----

func readN(t *testing.T, c *eng.Chan, n int) string {
	t.Helper()
	buf := make([]byte, n)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(c, buf); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("baca: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout baca")
	}
	return string(buf)
}

func TestFR306_ResumeAfterConnectionDropNoLossNoDuplicate(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	c := f.cfg(agility.PQHybrid)
	c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
	s := dial(t, f, c)
	ch, err := s.Open(ctx, core.KindSession, "", "exec", "cat")
	if err != nil {
		t.Fatal(err)
	}
	ch.Write([]byte("satu."))
	if got := readN(t, ch, 5); got != "satu." {
		t.Fatalf("%q", got)
	}
	sid := s.ID()
	s.Ticket()
	s.Drop() // jaringan putus
	time.Sleep(100 * time.Millisecond)
	ch.Write([]byte("dua.tiga.")) // ditulis saat terputus: disimpan
	rc, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.Resume(rc); err != nil {
		t.Fatal(err)
	}
	if s.ID() != sid {
		t.Fatalf("id sesi harus sama: %s vs %s", s.ID(), sid)
	}
	if got := readN(t, ch, 9); got != "dua.tiga." {
		t.Fatalf("setelah resume: %q", got)
	}
	ch.Write([]byte("empat"))
	if got := readN(t, ch, 5); got != "empat" {
		t.Fatalf("%q", got)
	}
	if v := testutil.ToFloat64(f.m.Resume.WithLabelValues("ok")); v != 1 {
		t.Fatalf("ssh35_resume_total{ok} = %v", v)
	}
	if f.srv.SessionCount() != 1 {
		t.Fatalf("sesi harus tetap satu: %d", f.srv.SessionCount())
	}
}

func TestFR306_OutputProducedWhileDetachedIsDelivered(t *testing.T) {
	f := start(t, agility.PQHybrid, func(c *lis.Config) { c.ReplayBuf = 8 << 20 })
	c := f.cfg(agility.PQHybrid)
	c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
	s := dial(t, f, c)
	ch, _ := s.Open(ctx, core.KindSession, "", "exec", "flood")
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("server tidak memulai perintah")
	}
	s.Ticket()
	s.Drop()
	time.Sleep(100 * time.Millisecond)
	close(f.gate) // server menghasilkan 3,2 MB saat klien terputus
	time.Sleep(300 * time.Millisecond)
	rc, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.Resume(rc); err != nil {
		t.Fatal(err)
	}
	exit, out, _, err := ch.Wait(rc)
	if err != nil || exit != 0 {
		t.Fatalf("%d %v", exit, err)
	}
	total := len(out)
	if total != 400*8192+3 || ch.Gap() != 0 {
		t.Fatalf("diterima %d, mau %d, gap %d", total, 400*8192+3, ch.Gap())
	}
	if !bytes.HasSuffix(out, []byte("END")) {
		t.Fatal("harus berakhir dengan END")
	}
}

func TestFR306_GapReportedWhenReplayBufferOverflows(t *testing.T) {
	f := start(t, agility.PQHybrid, func(c *lis.Config) { c.ReplayBuf = 64 << 10 })
	c := f.cfg(agility.PQHybrid)
	c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
	s := dial(t, f, c)
	ch, _ := s.Open(ctx, core.KindSession, "", "exec", "flood")
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("server tidak memulai perintah")
	}
	s.Ticket()
	s.Drop()
	time.Sleep(100 * time.Millisecond)
	close(f.gate)
	time.Sleep(300 * time.Millisecond)
	rc, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.Resume(rc); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ch.Wait(rc); err != nil {
		t.Fatal(err)
	}
	if ch.Gap() == 0 {
		t.Fatal("buffer kecil + output besar harus menghasilkan GAP eksplisit, bukan hilang diam-diam")
	}
}

func TestFR306_ExpiredTicketReturnsResumeExpired(t *testing.T) {
	f := start(t, agility.PQHybrid, func(c *lis.Config) { c.ResumeTTL = 150 * time.Millisecond })
	c := f.cfg(agility.PQHybrid)
	c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
	s := dial(t, f, c)
	s.Ticket()
	s.Drop()
	time.Sleep(500 * time.Millisecond)
	err := s.Resume(ctx)
	if code, _ := core.CodeOf(err); code != core.CodeResumeExpired {
		t.Fatalf("harus RESUME_EXPIRED: %v", err)
	}
	if f.srv.SessionCount() != 0 {
		t.Fatal("sesi kedaluwarsa harus dibuang")
	}
}

func TestFR306_StolenTicketUselessWithoutIdentity(t *testing.T) {
	f := start(t, agility.PQHybrid, func(c *lis.Config) {
		c.Authorize = func(p *identity.PublicKey) (service.Principal, error) { return service.Principal{Name: "any"}, nil }
	})
	s := dial(t, f, f.cfg(agility.PQHybrid))
	ticket := s.Ticket()
	// penyerang punya tiket tetapi kunci lain
	atk := f.cfg(agility.PQHybrid)
	atk.Key = mustKey(t, identity.KindMLDSA65Ed25519)
	s2, err := eng.Dial(ctx, f.addr, atk)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	_ = ticket
	// Resume memakai tiket sesi lain tidak bisa dibangun lewat API publik; uji lewat rawConnect:
	pop := func(exp []byte) string {
		sig, _ := atk.Key.Sign(identity.RoleClient, exp, []byte("ssh35|0|"+string(agility.PQHybrid)))
		return base64.RawStdEncoding.EncodeToString(sig)
	}
	pc := tu.UDP(t)
	ua, _ := net.ResolveUDPAddr("udp", f.addr)
	qc, _ := (&quic.Transport{Conn: pc}).Dial(ctx, ua, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	defer qc.CloseWithError(0, "")
	stQ := qc.ConnectionState().TLS
	exp, _ := stQ.ExportKeyingMaterial(wire.ExporterAuth, nil, 32)
	hc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	<-hc.ReceivedSettings()
	rs, _ := hc.OpenRequestStream(ctx)
	req, _ := http.NewRequestWithContext(ctx, "CONNECT", "https://x/x", nil)
	req.Proto = wire.Protocol
	req.Header.Set(wire.HVersion, "0")
	req.Header.Set(wire.HProfile, string(agility.PQHybrid))
	req.Header.Set(wire.HID, base64.RawStdEncoding.EncodeToString(atk.Key.Public().Marshal()))
	req.Header.Set(wire.HPop, pop(exp))
	req.Header.Set(wire.HResume, ticket)
	_ = rs.SendRequestHeader(req)
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 200 || !strings.Contains(resp.Header.Get(wire.HError), "RESUME_EXPIRED") {
		t.Fatalf("tiket curian dengan identitas lain harus ditolak: %d %q", resp.StatusCode, resp.Header.Get(wire.HError))
	}
}

func TestFR306_AutoResumeIsTransparent(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	c := f.cfg(agility.PQHybrid)
	c.AutoResume = true
	c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
	s := dial(t, f, c)
	ch, _ := s.Open(ctx, core.KindSession, "", "exec", "cat")
	ch.Write([]byte("a"))
	readN(t, ch, 1)
	s.Ticket()
	s.Drop()
	time.Sleep(50 * time.Millisecond)
	ch.Write([]byte("bc"))
	if got := readN(t, ch, 2); got != "bc" {
		t.Fatalf("auto-resume: %q", got)
	}
}

func TestFR305_ConnectionMigrationKeepsSession(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	s := dial(t, f, f.cfg(agility.PQHybrid))
	ch, _ := s.Open(ctx, core.KindSession, "", "exec", "cat")
	ch.Write([]byte("sebelum"))
	readN(t, ch, 7)
	before := s.LocalAddr().String()
	sid := s.ID()
	np := tu.UDP(t) // "jaringan baru" (Wi-Fi → seluler)
	mc, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.Migrate(mc, np); err != nil {
		t.Fatal(err)
	}
	_ = before
	ch.Write([]byte("sesudah"))
	if got := readN(t, ch, 7); got != "sesudah" {
		t.Fatalf("%q", got)
	}
	// bukti sisi server: channel baru datang dari alamat berbeda, sesi sama.
	if _, _, _, err := s.Exec(ctx, "echo baru"); err != nil {
		t.Fatal(err)
	}
	if got := f.srv.SessionRemote(sid); got != np.LocalAddr().String() {
		t.Fatalf("server harus melihat alamat baru %s, melihat %q", np.LocalAddr(), got)
	}
	if testutil.ToFloat64(f.m.Migrations.WithLabelValues("ok")) < 1 {
		t.Fatal("ssh35_migrations_total harus naik")
	}
	if s.ID() != sid || f.srv.SessionCount() != 1 {
		t.Fatal("sesi harus tetap sama setelah migrasi")
	}
	if testutil.ToFloat64(f.m.Resume.WithLabelValues("ok")) != 0 {
		t.Fatal("migrasi bukan resume")
	}
}

// ---- SSO: sertifikat CA lewat listener SSH3.5 ----

func certFixture(t *testing.T, mut func(*lis.Config)) (*fixture, *identity.Key, *identity.Key) {
	t.Helper()
	caKey := mustKey(t, identity.KindMLDSA65Ed25519)
	f := start(t, agility.PQHybrid, func(c *lis.Config) {
		c.Authorize = nil // hanya SSO: tidak ada daftar kunci statis
		c.TrustedCAs = []*identity.PublicKey{caKey.Public()}
		if mut != nil {
			mut(c)
		}
	})
	return f, caKey, f.client
}

func issue(t *testing.T, caKey, user *identity.Key, mut func(*ca.Cert)) []byte {
	t.Helper()
	now := time.Now()
	c := &ca.Cert{Serial: "s1", Subject: "adi@example.test", Principals: []string{"adi"}, KeyID: user.Public().DeviceID(),
		NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(2 * time.Hour).Unix()}
	if mut != nil {
		mut(c)
	}
	sig, err := caKey.Sign(identity.RoleCA, []byte("ssh35-cert"), certBody(c))
	if err != nil {
		t.Fatal(err)
	}
	c.Sig = sig
	return c.Marshal()
}

func certBody(c *ca.Cert) []byte {
	cp := *c
	cp.Sig = nil
	b, _ := json.Marshal(&cp)
	return append([]byte("SSH35-CERT-v0\x00"), b...)
}

func TestFR402_ServerAcceptsCAIssuedCertWithoutStaticKeyList(t *testing.T) {
	f, caKey, user := certFixture(t, nil)
	c := f.cfg(agility.PQHybrid)
	c.Cert = issue(t, caKey, user, nil)
	s := dial(t, f, c)
	if _, out, _, err := s.Exec(ctx, "echo sso"); err != nil || string(out) != "sso" {
		t.Fatalf("%q %v", out, err)
	}
	if testutil.ToFloat64(f.m.Auth.WithLabelValues("cert", "ok")) != 1 {
		t.Fatal("metrik auth cert ok")
	}
	// tanpa sertifikat → ditolak (tidak ada Authorize statis)
	c.Cert = nil
	if _, err := eng.Dial(ctx, f.addr, c); err == nil {
		t.Fatal("tanpa sertifikat harus ditolak")
	}
}

func TestFR402_ExpiredStolenOrRogueCertsRejected(t *testing.T) {
	f, caKey, user := certFixture(t, nil)
	c := f.cfg(agility.PQHybrid)
	cases := map[string][]byte{
		"kedaluwarsa": issue(t, caKey, user, func(x *ca.Cert) {
			x.NotBefore = time.Now().Add(-3 * time.Hour).Unix()
			x.NotAfter = time.Now().Add(-time.Hour).Unix()
		}),
		"umur > 12 jam":    issue(t, caKey, user, func(x *ca.Cert) { x.NotAfter = time.Now().Add(30 * time.Hour).Unix() }),
		"untuk kunci lain": issue(t, caKey, mustKey(t, identity.KindMLDSA65Ed25519), nil),
		"CA tak dikenal":   issue(t, mustKey(t, identity.KindMLDSA65Ed25519), user, nil),
		"sampah":           []byte("{bukan sertifikat"),
	}
	for name, cert := range cases {
		c.Cert = cert
		_, err := eng.Dial(ctx, f.addr, c)
		if code, _ := core.CodeOf(err); code != core.CodeAuthFailed {
			t.Errorf("%s: harus AUTH_FAILED, dapat %v", name, err)
		}
	}
	if testutil.ToFloat64(f.m.Auth.WithLabelValues("cert", "denied")) < 5 {
		t.Fatal("metrik cert denied harus naik")
	}
}

func TestFR405_CertCapabilityEnforcedOnChannels(t *testing.T) {
	f, caKey, user := certFixture(t, nil)
	c := f.cfg(agility.PQHybrid)
	c.Cert = issue(t, caKey, user, func(x *ca.Cert) { x.Kinds = []string{"direct-tcpip"}; x.Dest = []string{"10.1.1.1:22"} })
	s := dial(t, f, c)
	if _, _, _, err := s.Exec(ctx, "echo x"); err == nil {
		t.Fatal("exec di luar capability sertifikat harus ditolak")
	} else if code, _ := core.CodeOf(err); code != core.CodeCapabilityDenied {
		t.Fatalf("%v", err)
	}
}

// patternData menghasilkan data yang kehilangan atau pertukaran urutan byte-nya pasti terdeteksi:
// tiap 4 byte berisi nomor urutnya.
func patternData(n int) []byte {
	b := make([]byte, n)
	for i := 0; i+4 <= n; i += 4 {
		binary.BigEndian.PutUint32(b[i:], uint32(i/4))
	}
	return b
}

// Input besar saat buffer server penuh lalu koneksi putus: setelah resume, tidak boleh ada byte
// yang hilang, ganda, atau tertukar urutannya.
func TestFR306_InputBackpressureThenResumeNoLossNoReorder(t *testing.T) {
	for round := 0; round < 3; round++ {
		f := start(t, agility.PQHybrid, func(c *lis.Config) { c.ReplayBuf = 16 << 20 })
		c := f.cfg(agility.PQHybrid)
		c.ReplayBuf = 16 << 20
		c.Redial = func(context.Context) (net.PacketConn, net.Addr, error) { return tu.UDP(t), f.addrUDP, nil }
		s := dial(t, f, c)
		ch, err := s.Open(ctx, core.KindSession, "", "exec", "slowcat")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-f.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("putaran %d: server tidak memulai perintah", round)
		}
		data := patternData(6 << 20) // lebih besar dari batas buffer input server (4 MiB)
		wrote := make(chan struct{})
		go func() {
			defer close(wrote)
			for off := 0; off < len(data); off += 32 << 10 {
				ch.Write(data[off:min(off+32<<10, len(data))])
			}
			ch.CloseWrite()
		}()
		time.Sleep(700 * time.Millisecond) // buffer server penuh, pembaca frame menunggu
		s.Ticket()
		s.Drop()
		time.Sleep(150 * time.Millisecond)
		rc, cancel := context.WithTimeout(ctx, 30*time.Second)
		go func() { // layanan mulai membaca saat resume berlangsung: pembaca lama dan baru berebut
			time.Sleep(300 * time.Millisecond)
			close(f.gate)
		}()
		if err := s.Resume(rc); err != nil {
			cancel()
			t.Fatal(err)
		}
		<-wrote
		exit, out, _, err := ch.Wait(rc)
		cancel()
		if err != nil || exit != 0 {
			t.Fatalf("putaran %d: exit=%d err=%v", round, exit, err)
		}
		if len(out) != len(data) || !bytes.Equal(out, data) {
			first := -1
			for i := 0; i < min(len(out), len(data)); i++ {
				if out[i] != data[i] {
					first = i
					break
				}
			}
			t.Fatalf("putaran %d: input rusak setelah resume: dikirim %d byte, kembali %d byte, beda pertama di offset %d", round, len(data), len(out), first)
		}
	}
}

// Layanan yang selesai tanpa membaca input tidak boleh membuat klien menggantung: input yang
// tidak akan dibaca dibuang oleh server, dan klien bisa menyelesaikan penulisan dan Wait.
func TestFR306_ServiceThatNeverReadsInputDoesNotStallTheClient(t *testing.T) {
	f := start(t, agility.PQHybrid, nil)
	c := f.cfg(agility.PQHybrid)
	c.ReplayBuf = 16 << 20
	s := dial(t, f, c)
	ch, err := s.Open(ctx, core.KindSession, "", "exec", "noread")
	if err != nil {
		t.Fatal(err)
	}
	data := patternData(8 << 20)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for off := 0; off < len(data); off += 32 << 10 {
			ch.Write(data[off:min(off+32<<10, len(data))])
		}
		ch.CloseWrite()
	}()
	rc, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	exit, _, _, err := ch.Wait(rc)
	if err != nil || exit != 0 {
		t.Fatalf("exit=%d err=%v", exit, err)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("penulisan input menggantung: server tidak membuang input yang tidak akan dibaca")
	}
}
