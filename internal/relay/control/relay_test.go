package control_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	eng "github.com/adisaputra10/ssh3/internal/engine/ssh35"
	lis "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/relay/control"
	"github.com/adisaputra10/ssh3/internal/service"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

var ctx = context.Background()

type world struct {
	relay     *control.Relay
	relayAddr string
	relayTLS  *tls.Config
	host      *identity.Key // identitas server = identitas agent = Device ID
	client    *identity.Key
	srv       *lis.Server
	tapMu     sync.Mutex
	tapped    bytes.Buffer
	closeAg   func()
	m         *telemetry.Metrics
}

func key(t testing.TB) *identity.Key {
	k, err := identity.Generate(identity.KindMLDSA65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func setup(t *testing.T, allowAgent func(string) bool) *world {
	t.Helper()
	return setupTokens(t, allowAgent, nil)
}

func setupTokens(t *testing.T, allowAgent func(string) bool, tokens []string) *world {
	t.Helper()
	w := &world{host: key(t), client: key(t), m: telemetry.New()}
	rtls := tu.SelfSignedTLS(t)
	w.relay = control.New(control.Config{TLS: rtls, AllowAgent: allowAgent, Tokens: tokens, Metrics: w.m, Tap: func(d string, p []byte) {
		w.tapMu.Lock()
		w.tapped.Write(p)
		w.tapMu.Unlock()
	}})
	rpc := tu.UDP(t)
	go w.relay.Serve(rpc)
	t.Cleanup(func() { w.relay.Close() })
	w.relayAddr = rpc.LocalAddr().String()
	w.relayTLS = &tls.Config{InsecureSkipVerify: true}
	time.Sleep(50 * time.Millisecond)

	srv, err := lis.New(lis.Config{
		TLS: tu.SelfSignedTLS(t), HostKey: w.host, Profile: agility.PQHybrid, Nested: true,
		Engine: &service.Engine{Exec: func(c context.Context, cmd string, in io.Reader, out, errw io.Writer) (uint32, error) {
			if cmd == "cat" {
				_, _ = io.Copy(out, in)
				return 0, nil
			}
			if cmd == "big" {
				_, _ = out.Write(bytes.Repeat([]byte("B"), 2<<20))
				return 0, nil
			}
			_, _ = io.WriteString(out, "relay:"+cmd)
			return 0, nil
		}},
		Authorize: func(p *identity.PublicKey) (service.Principal, error) {
			if p.DeviceID() == w.client.Public().DeviceID() {
				return service.Principal{Name: "adi"}, nil
			}
			return service.Principal{}, errors.New("no")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.srv = srv
	return w
}

// startAgent: server TIDAK membuka port apa pun; hanya koneksi keluar ke relay (FR-310).
func (w *world) startAgent(t *testing.T) {
	t.Helper()
	ag := &control.Agent{Key: w.host, TLS: w.relayTLS}
	vc, closeFn, err := ag.Connect(ctx, w.relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	w.closeAg = closeFn
	go w.srv.Serve(vc)
	t.Cleanup(func() { closeFn(); w.srv.Close() })
	for i := 0; i < 100 && !w.relay.HasAgent(w.host.Public().DeviceID()); i++ {
		time.Sleep(20 * time.Millisecond)
	}
}

func (w *world) dial(t *testing.T, id string) (*eng.Session, error) {
	t.Helper()
	cx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pc, raddr, err := control.DialViaRelay(cx, w.relayAddr, w.relayTLS, id)
	if err != nil {
		return nil, err
	}
	s, err := eng.Dial(cx, id+":22", eng.Config{
		Profile: agility.PQHybrid, Key: w.client, PacketConn: pc, RemoteAddr: raddr, Nested: true,
		// Alamat = hash kunci: kunci server yang benar adalah satu-satunya yang cocok dengan ID.
		HostCheck: func(h *identity.PublicKey) error {
			if h.DeviceID() != id {
				return core.Errorf(core.CodeAuthFailed, "kunci server bukan pemilik ID %s", id)
			}
			return nil
		},
	})
	if err == nil {
		t.Cleanup(func() { s.Close() })
	}
	return s, err
}

func TestFR303_ConnectViaRelayByDeviceID(t *testing.T) {
	w := setup(t, nil)
	w.startAgent(t)
	id := w.host.Public().DeviceID()
	s, err := w.dial(t, id)
	if err != nil {
		t.Fatal(err)
	}
	exit, out, _, err := s.Exec(ctx, "hello")
	if err != nil || exit != 0 || string(out) != "relay:hello" {
		t.Fatalf("%d %q %v", exit, out, err)
	}
}

func TestFR301_AgentNeedsOnlyOutboundConnection(t *testing.T) {
	w := setup(t, nil)
	w.startAgent(t)
	// server tidak pernah di-bind ke soket UDP; satu-satunya jalur adalah relay.
	if !w.relay.HasAgent(w.host.Public().DeviceID()) {
		t.Fatal("agent harus terdaftar")
	}
	if _, err := w.dial(t, w.host.Public().DeviceID()); err != nil {
		t.Fatal(err)
	}
}

func TestFR303_RelayCannotReadSessionContent(t *testing.T) {
	w := setup(t, nil)
	w.startAgent(t)
	s, err := w.dial(t, w.host.Public().DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := s.Open(ctx, core.KindSession, "", "exec", "cat")
	secret := "RAHASIA-PRIBADI-12345-TOKEN"
	ch.Write([]byte(secret))
	buf := make([]byte, len(secret))
	if _, err := io.ReadFull(ch, buf); err != nil || string(buf) != secret {
		t.Fatalf("%q %v", buf, err)
	}
	w.tapMu.Lock()
	defer w.tapMu.Unlock()
	if w.tapped.Len() == 0 {
		t.Fatal("relay seharusnya meneruskan paket")
	}
	if bytes.Contains(w.tapped.Bytes(), []byte(secret)) || bytes.Contains(w.tapped.Bytes(), []byte("cat")) && bytes.Contains(w.tapped.Bytes(), []byte("exec")) {
		t.Fatal("relay melihat plaintext: bukan ujung-ke-ujung")
	}
	t.Logf("relay meneruskan %d byte; tidak ada plaintext sesi", w.tapped.Len())
}

func TestFR303_LargeTransferThroughNestedQUIC(t *testing.T) {
	// Menguji risiko MTU/QUIC-bersarang: 2 MiB lewat relay harus utuh.
	w := setup(t, nil)
	w.startAgent(t)
	s, err := w.dial(t, w.host.Public().DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	cx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := time.Now()
	exit, out, _, err := s.Exec(cx, "big")
	if err != nil || exit != 0 || len(out) != 2<<20 {
		t.Fatalf("exit=%d len=%d err=%v", exit, len(out), err)
	}
	t.Logf("2 MiB lewat relay (QUIC bersarang, loopback): %v", time.Since(start))
}

func TestFR309_WrongIDCannotReachOtherAgent(t *testing.T) {
	w := setup(t, nil)
	w.startAgent(t)
	other := key(t).Public().DeviceID()
	_, err := w.dial(t, other)
	if err == nil || !strings.Contains(err.Error(), "is not registered") {
		t.Fatalf("ID tak terdaftar harus ditolak relay: %v", err)
	}
}

func TestFR309_HostKeyMustMatchTheIDRequested(t *testing.T) {
	// Agent jahat mendaftar dengan kuncinya sendiri tidak bisa menyamar sebagai ID korban:
	// relay memetakan ID dari kunci yang dibuktikan; klien juga memverifikasi hash kunci host.
	w := setup(t, nil)
	w.startAgent(t)
	victim := key(t).Public().DeviceID()
	evil := &control.Agent{Key: key(t), TLS: w.relayTLS}
	vc, closeFn, err := evil.Connect(ctx, w.relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	_ = vc
	if w.relay.HasAgent(victim) {
		t.Fatal("agent tidak boleh mengklaim ID yang bukan hash kuncinya")
	}
}

func TestFR303_AgentAllowlist(t *testing.T) {
	w := setup(t, func(string) bool { return false })
	ag := &control.Agent{Key: w.host, TLS: w.relayTLS}
	if _, _, err := ag.Connect(ctx, w.relayAddr); err == nil {
		t.Fatal("agent di luar allowlist harus ditolak")
	}
	if w.relay.AgentCount() != 0 {
		t.Fatal("tidak boleh terdaftar")
	}
}

func TestFR303_RelayIsNotAnOpenUDPProxy(t *testing.T) {
	w := setup(t, nil)
	// target UDP biasa (bukan Device ID) ditolak secara default.
	_, _, err := control.DialViaRelay(ctx, w.relayAddr, w.relayTLS, "d35-"+strings.Repeat("a", 34))
	if err == nil {
		t.Fatal("harus ditolak")
	}
}

func TestFR306_ResumeThroughRelay(t *testing.T) {
	w := setup(t, nil)
	w.startAgent(t)
	id := w.host.Public().DeviceID()
	cx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pc, raddr, err := control.DialViaRelay(cx, w.relayAddr, w.relayTLS, id)
	if err != nil {
		t.Fatal(err)
	}
	s, err := eng.Dial(cx, id+":22", eng.Config{
		Profile: agility.PQHybrid, Key: w.client, PacketConn: pc, RemoteAddr: raddr, Nested: true,
		HostCheck: func(h *identity.PublicKey) error {
			if h.DeviceID() != id {
				return errors.New("bad")
			}
			return nil
		},
		Redial: func(c context.Context) (net.PacketConn, net.Addr, error) {
			return control.DialViaRelay(c, w.relayAddr, w.relayTLS, id)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ch, _ := s.Open(cx, core.KindSession, "", "exec", "cat")
	ch.Write([]byte("satu"))
	b := make([]byte, 4)
	io.ReadFull(ch, b)
	s.Ticket()
	s.Drop()
	time.Sleep(100 * time.Millisecond)
	ch.Write([]byte("dua"))
	if err := s.Resume(cx); err != nil {
		t.Fatal(err)
	}
	b = make([]byte, 3)
	if _, err := io.ReadFull(ch, b); err != nil || string(b) != "dua" {
		t.Fatalf("%q %v", b, err)
	}
}

// Token hanya menjaga pendaftaran agent; relay tanpa token tetap menerima agent tanpa token.
func TestRelayToken_OnlyGuardsAgentRegistration(t *testing.T) {
	w := setupTokens(t, nil, []string{"token-rahasia-1234567", "token-baru-1234567890"})
	for name, tok := range map[string]string{"tanpa": "", "salah": "token-salah-1234567890"} {
		ag := &control.Agent{Key: w.host, TLS: w.relayTLS, Token: tok}
		_, _, err := ag.Connect(ctx, w.relayAddr)
		if err == nil || !strings.Contains(err.Error(), "token") {
			t.Fatalf("%s: agent harus ditolak karena token: %v", name, err)
		}
	}
	if w.relay.AgentCount() != 0 {
		t.Fatal("agent tanpa token yang benar tidak boleh terdaftar")
	}
	// Token lama dan baru sama-sama sah (rotasi); fitur lain tidak ikut terkunci.
	for _, tok := range []string{"token-rahasia-1234567", "token-baru-1234567890"} {
		ag := &control.Agent{Key: w.host, TLS: w.relayTLS, Token: tok}
		_, closeFn, err := ag.Connect(ctx, w.relayAddr)
		if err != nil {
			t.Fatalf("token sah ditolak: %v", err)
		}
		closeFn()
	}
	ag := &control.Agent{Key: w.host, TLS: w.relayTLS, Token: "token-rahasia-1234567"}
	vc, closeFn, err := ag.Connect(ctx, w.relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	go w.srv.Serve(vc)
	defer w.srv.Close()
	for i := 0; i < 100 && !w.relay.HasAgent(w.host.Public().DeviceID()); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	s, err := w.dial(t, w.host.Public().DeviceID())
	if err != nil {
		t.Fatalf("klien tidak butuh token: %v", err)
	}
	if exit, out, _, err := s.Exec(ctx, "hi"); err != nil || exit != 0 || string(out) != "relay:hi" {
		t.Fatalf("exit=%d out=%q err=%v", exit, out, err)
	}
}
