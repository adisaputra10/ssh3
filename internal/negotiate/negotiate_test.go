package negotiate

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adisaputra10/ssh3/internal/pinstore"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

var ctx = context.Background()

func ok(d time.Duration) Probe {
	return func(c context.Context) error {
		select {
		case <-time.After(d):
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
}
func bad(d time.Duration) Probe {
	return func(c context.Context) error {
		select {
		case <-time.After(d):
			return errors.New("gagal")
		case <-c.Done():
			return c.Err()
		}
	}
}

func TestFR601_QUICWinsWithoutStartingTCPWhenFast(t *testing.T) {
	var tcpStarted atomic.Bool
	r, err := Choose(ctx, Options{QUIC: ok(20 * time.Millisecond), TCP: func(context.Context) error { tcpStarted.Store(true); return nil }, RaceDelay: 200 * time.Millisecond})
	if err != nil || r.Proto != SSH35 {
		t.Fatalf("%+v %v", r, err)
	}
	time.Sleep(250 * time.Millisecond)
	if tcpStarted.Load() {
		t.Fatal("TCP tidak boleh dimulai bila QUIC sudah menang sebelum jeda")
	}
}

func TestFR601_TCPWinsWhenQUICSlow(t *testing.T) {
	r, err := Choose(ctx, Options{QUIC: ok(2 * time.Second), TCP: ok(10 * time.Millisecond), RaceDelay: 100 * time.Millisecond})
	if err != nil || r.Proto != SSH2 {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Waited < 100*time.Millisecond || r.Waited > time.Second {
		t.Fatalf("waktu tunggu %v", r.Waited)
	}
}

func TestFR601_QUICFailsFastFallsToTCP(t *testing.T) {
	r, err := Choose(ctx, Options{QUIC: bad(5 * time.Millisecond), TCP: ok(5 * time.Millisecond), RaceDelay: 50 * time.Millisecond})
	if err != nil || r.Proto != SSH2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestFR601_BothFailReportsBoth(t *testing.T) {
	_, err := Choose(ctx, Options{QUIC: bad(1), TCP: bad(1), RaceDelay: 10 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "ssh35") || !strings.Contains(err.Error(), "ssh2") {
		t.Fatalf("%v", err)
	}
}

func TestFR601_ForcedProtocols(t *testing.T) {
	r, _ := Choose(ctx, Options{Force: SSH2, QUIC: bad(1), TCP: bad(1)})
	if r.Proto != SSH2 {
		t.Fatal("--ssh2 harus melewati lomba")
	}
	if _, err := Choose(ctx, Options{Force: SSH35, QUIC: bad(1), TCP: ok(1)}); err == nil {
		t.Fatal("--ssh35 yang gagal tidak boleh jatuh ke SSH2")
	}
}

func TestFR602_PinnedPeerNeverSilentlyDowngrades(t *testing.T) {
	ps, _ := pinstore.Open(filepath.Join(t.TempDir(), "pins.json"))
	_ = ps.Set("host:22", pinstore.Entry{Proto: "ssh35", DeviceID: "d35-x"})
	var tcp atomic.Bool
	_, err := Choose(ctx, Options{QUIC: bad(1), TCP: func(context.Context) error { tcp.Store(true); return nil }, Pins: ps, Host: "host:22"})
	if !errors.Is(err, ErrDowngradeRefused) {
		t.Fatalf("harus ErrDowngradeRefused: %v", err)
	}
	if tcp.Load() {
		t.Fatal("TCP tidak boleh dicoba untuk peer yang dipin (cegah penurunan oleh penyerang yang memblokir UDP)")
	}
	r, err := Choose(ctx, Options{QUIC: bad(1), TCP: ok(1), Pins: ps, Host: "host:22", AllowDowngrade: true})
	if err != nil || r.Proto != SSH2 {
		t.Fatalf("downgrade eksplisit harus diizinkan: %+v %v", r, err)
	}
}

func TestFR602_PinStorePersistsAndRefusesWeakerOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "pins.json")
	ps, err := pinstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Set("h", pinstore.Entry{Proto: "ssh35", DeviceID: "d35-a"}); err != nil {
		t.Fatal(err)
	}
	ps2, _ := pinstore.Open(path)
	if e, ok := ps2.Get("h"); !ok || e.Proto != "ssh35" || e.DeviceID != "d35-a" {
		t.Fatalf("%+v", e)
	}
	if err := ps2.Set("h", pinstore.Entry{Proto: "ssh2"}); err == nil {
		t.Fatal("pin ssh35 tidak boleh ditimpa ssh2 diam-diam")
	}
	if err := ps2.Forget("h"); err != nil {
		t.Fatal(err)
	}
	if err := ps2.Set("h", pinstore.Entry{Proto: "ssh2"}); err != nil {
		t.Fatal(err)
	}
}

// Uji dengan soket sungguhan: satu nomor port, TCP + UDP bersamaan (kasus "hanya port 22").
func TestFR601_SamePortTCPAndUDPRealSockets(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := tcp.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	udp, err := net.ListenPacket("udp", "127.0.0.1:"+port) // port yang sama untuk UDP
	if err != nil {
		t.Skipf("port %s UDP tidak tersedia: %v", port, err)
	}
	udp.Close()
	// Tanpa server QUIC di UDP: QUIC probe gagal, TCP jalan → SSH2.
	r, err := Choose(ctx, Options{QUIC: QUICProbe(addr, 300*time.Millisecond), TCP: TCPProbe(addr, time.Second), RaceDelay: 50 * time.Millisecond})
	if err != nil || r.Proto != SSH2 {
		t.Fatalf("%+v %v", r, err)
	}
	_ = tu.UDP
}
