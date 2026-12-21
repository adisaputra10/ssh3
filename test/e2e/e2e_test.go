// Package e2e menguji skenario lintas komponen dari PRD: satu nomor port untuk SSH2 (TCP) dan
// SSH3.5 (UDP), negosiasi adaptif, dan tidak ada penurunan diam-diam.
package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	ssh2c "github.com/adisaputra10/ssh3/internal/engine/ssh2"
	eng "github.com/adisaputra10/ssh3/internal/engine/ssh35"
	ls2 "github.com/adisaputra10/ssh3/internal/listener/ssh2"
	ls35 "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/negotiate"
	"github.com/adisaputra10/ssh3/internal/pinstore"
	"github.com/adisaputra10/ssh3/internal/service"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

var ctx = context.Background()

func engine() *service.Engine {
	return &service.Engine{Exec: func(c context.Context, cmd string, in io.Reader, out, e io.Writer) (uint32, error) {
		_, _ = io.WriteString(out, "ok:"+cmd)
		return 0, nil
	}}
}

type duo struct {
	port     int
	addr     string
	hostPub  ssh.PublicKey
	userSign ssh.Signer
	id35     *identity.Key
	user35   *identity.Key
	srv35    *ls35.Server
	udp      net.PacketConn
	srv2     *ls2.Server
	closeUDP func()
}

// startDuo membuka TCP (SSH2) dan UDP (SSH3.5) di NOMOR PORT YANG SAMA.
func startDuo(t *testing.T) *duo {
	t.Helper()
	var tcp net.Listener
	var udp net.PacketConn
	for i := 0; i < 50; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(p))
		if err == nil {
			tcp, udp = l, u
			break
		}
		l.Close()
	}
	if tcp == nil {
		t.Skip("tidak menemukan port bebas untuk TCP+UDP")
	}
	d := &duo{port: tcp.Addr().(*net.TCPAddr).Port, addr: tcp.Addr().String(), udp: udp}
	host2, user2 := tu.Ed25519Signer(t), tu.Ed25519Signer(t)
	d.hostPub, d.userSign = host2.PublicKey(), user2
	var err error
	d.srv2, err = ls2.New(ls2.Config{HostKeys: []ssh.Signer{host2}, Profile: agility.PQHybrid, Engine: engine(),
		Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
			if string(k.Marshal()) == string(user2.PublicKey().Marshal()) {
				return service.Principal{Name: u}, nil
			}
			return service.Principal{}, errors.New("no")
		}})
	if err != nil {
		t.Fatal(err)
	}
	go d.srv2.Serve(tcp)
	d.id35, _ = identity.Generate(identity.KindMLDSA65Ed25519)
	d.user35, _ = identity.Generate(identity.KindMLDSA65Ed25519)
	d.srv35, err = ls35.New(ls35.Config{TLS: tu.SelfSignedTLS(t), HostKey: d.id35, Profile: agility.PQHybrid, Engine: engine(),
		Authorize: func(p *identity.PublicKey) (service.Principal, error) {
			if p.DeviceID() == d.user35.Public().DeviceID() {
				return service.Principal{Name: "adi"}, nil
			}
			return service.Principal{}, errors.New("no")
		}})
	if err != nil {
		t.Fatal(err)
	}
	go d.srv35.Serve(udp)
	d.closeUDP = func() { d.srv35.Close() }
	t.Cleanup(func() { d.srv2.Close(); d.srv35.Close() })
	return d
}

func (d *duo) opts(pins *pinstore.Store) negotiate.Options {
	return negotiate.Options{
		QUIC: negotiate.QUICProbe(d.addr, 400*time.Millisecond), TCP: negotiate.TCPProbe(d.addr, time.Second),
		RaceDelay: 600 * time.Millisecond, Pins: pins, Host: d.addr,
	}
}

func (d *duo) run(t *testing.T, p negotiate.Proto) string {
	t.Helper()
	cx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch p {
	case negotiate.SSH35:
		s, err := eng.Dial(cx, d.addr, eng.Config{Profile: agility.PQHybrid, Key: d.user35,
			HostCheck: func(h *identity.PublicKey) error {
				if h.DeviceID() != d.id35.Public().DeviceID() {
					return errors.New("host key mismatch")
				}
				return nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		_, out, _, err := s.Exec(cx, "x")
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	default:
		c, err := ssh2c.Dial(cx, d.addr, ssh2c.Config{Profile: agility.PQHybrid, User: "adi", Auth: []ssh.AuthMethod{ssh.PublicKeys(d.userSign)}, HostKey: ssh.FixedHostKey(d.hostPub), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		sess, _ := c.NewSession()
		defer sess.Close()
		out, err := sess.Output("x")
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
}

func TestFR601_SamePortServesBothProtocols_QUICChosenWhenAvailable(t *testing.T) {
	d := startDuo(t)
	r, err := negotiate.Choose(ctx, d.opts(nil))
	if err != nil || r.Proto != negotiate.SSH35 {
		t.Fatalf("%+v %v", r, err)
	}
	if got := d.run(t, r.Proto); got != "ok:x" {
		t.Fatal(got)
	}
	t.Logf("port %d: TCP(SSH2)+UDP(SSH3.5) bersamaan; pilihan=%s alasan=%q", d.port, r.Proto, r.Reason)
}

func TestFR601_UDPBlockedFallsBackToSSH2OnSamePort(t *testing.T) {
	d := startDuo(t)
	d.closeUDP() // UDP "diblokir"
	r, err := negotiate.Choose(ctx, d.opts(nil))
	if err != nil || r.Proto != negotiate.SSH2 {
		t.Fatalf("%+v %v", r, err)
	}
	if got := d.run(t, r.Proto); got != "ok:x" {
		t.Fatal(got)
	}
}

func TestFR602_PinnedHostRefusesSilentDowngradeWhenUDPBlocked(t *testing.T) {
	d := startDuo(t)
	pins, _ := pinstore.Open(filepath.Join(t.TempDir(), "p.json"))
	r, err := negotiate.Choose(ctx, d.opts(pins))
	if err != nil || r.Proto != negotiate.SSH35 {
		t.Fatalf("%+v %v", r, err)
	}
	_ = pins.Set(d.addr, pinstore.Entry{Proto: "ssh35", DeviceID: d.id35.Public().DeviceID()})
	d.closeUDP() // penyerang memblokir UDP
	_, err = negotiate.Choose(ctx, d.opts(pins))
	if !errors.Is(err, negotiate.ErrDowngradeRefused) {
		t.Fatalf("harus menolak penurunan: %v", err)
	}
}

// K1: klien OpenSSH asli masuk lewat TCP di port yang sama saat UDP juga aktif.
func TestFR103_RealOpenSSHClientOnSharedPort(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh tidak ada")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen tidak ada")
	}
	dir := t.TempDir()
	kp := filepath.Join(dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", kp).CombinedOutput(); err != nil {
		t.Skipf("%v %s", err, out)
	}
	pb, _ := os.ReadFile(kp + ".pub")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey(pb)
	host := tu.Ed25519Signer(t)
	srv, _ := ls2.New(ls2.Config{HostKeys: []ssh.Signer{host}, Profile: agility.Compat, Engine: engine(),
		Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
			if string(k.Marshal()) == string(pub.Marshal()) {
				return service.Principal{Name: u}, nil
			}
			return service.Principal{}, errors.New("no")
		}})
	var tcp net.Listener
	var udp net.PacketConn
	for i := 0; i < 50 && tcp == nil; i++ {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		p := l.Addr().(*net.TCPAddr).Port
		if u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			tcp, udp = l, u
		} else {
			l.Close()
		}
	}
	if tcp == nil {
		t.Skip("port")
	}
	defer udp.Close()
	go srv.Serve(tcp)
	defer srv.Close()
	port := strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port)
	kh := filepath.Join(dir, "kh")
	_ = os.WriteFile(kh, []byte("[127.0.0.1]:"+port+" "+string(ssh.MarshalAuthorizedKey(host.PublicKey()))), 0o600)
	var out, eb bytes.Buffer
	cmd := exec.Command(sshBin, "-F", "none", "-i", kp, "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+kh,
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-p", port, "u@127.0.0.1", "shared-port")
	cmd.Stdout, cmd.Stderr = &out, &eb
	if err := cmd.Run(); err != nil || out.String() != "ok:shared-port" {
		t.Fatalf("%v %q %s", err, out.String(), eb.String())
	}
	_ = core.CodeAuthFailed
}
