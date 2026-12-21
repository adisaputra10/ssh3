package ssh2_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	ssh2c "github.com/adisaputra10/ssh3/internal/engine/ssh2"
	ls "github.com/adisaputra10/ssh3/internal/listener/ssh2"
	"github.com/adisaputra10/ssh3/internal/service"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

type env struct {
	addr    string
	hostPub ssh.PublicKey
	user    ssh.Signer
	m       *telemetry.Metrics
	srv     *ls.Server
}

func echoEngine() *service.Engine {
	return &service.Engine{
		Exec: func(ctx context.Context, cmd string, in io.Reader, out, errw io.Writer) (uint32, error) {
			if cmd == "fail" {
				return 7, nil
			}
			_, _ = io.WriteString(out, "ran:"+cmd)
			return 0, nil
		},
		AllowSFTP: true,
		Dial:      func(ctx context.Context, n, a string) (net.Conn, error) { return net.Dial(n, a) },
	}
}

func start(t *testing.T, p agility.Profile, kex []string, capab core.Capability) *env {
	t.Helper()
	host, user := tu.Ed25519Signer(t), tu.Ed25519Signer(t)
	m := telemetry.New()
	srv, err := ls.New(ls.Config{
		HostKeys: []ssh.Signer{host}, Profile: p, KEXOverride: kex, Metrics: m, Engine: echoEngine(),
		Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
			if string(k.Marshal()) == string(user.PublicKey().Marshal()) {
				return service.Principal{Name: u, Cap: capab}, nil
			}
			return service.Principal{}, errors.New("unknown key")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := tu.Listen(t)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &env{addr: ln.Addr().String(), hostPub: host.PublicKey(), user: user, m: m, srv: srv}
}

func (e *env) client(p agility.Profile, m *telemetry.Metrics) ssh2c.Config {
	return ssh2c.Config{
		Profile: p, User: "adi", Auth: []ssh.AuthMethod{ssh.PublicKeys(e.user)},
		HostKey: ssh.FixedHostKey(e.hostPub), Timeout: 5 * time.Second, Metrics: m,
	}
}

func run(t *testing.T, c *ssh2c.Conn, cmd string) (string, error) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	out, err := s.Output(cmd)
	return string(out), err
}

func TestFR201_SSH2_MLKEMNegotiatedBetweenOurPeers(t *testing.T) {
	e := start(t, agility.PQStrict, nil, core.Capability{})
	cm := telemetry.New()
	c, err := ssh2c.Dial(context.Background(), e.addr, e.client(agility.PQStrict, cm))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.Suite.PQKEX || c.Suite.KEX != agility.KEXMLKEMSSH2 {
		t.Fatalf("suite: %+v", c.Suite)
	}
	out, err := run(t, c, "hello")
	if err != nil || out != "ran:hello" {
		t.Fatalf("%q %v", out, err)
	}
	if testutil.ToFloat64(cm.Fallback.WithLabelValues(agility.FallbackNoPQ)) != 0 {
		t.Fatal("tidak boleh ada fallback")
	}
}

func TestFR101_ExitStatusPropagates(t *testing.T) {
	e := start(t, agility.PQHybrid, nil, core.Capability{})
	c, err := ssh2c.Dial(context.Background(), e.addr, e.client(agility.PQHybrid, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = run(t, c, "fail")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 7 {
		t.Fatalf("exit status harus 7: %v", err)
	}
}

func TestFR208_FallbackToLegacyServerWarnsAndCounts(t *testing.T) {
	// Server lama: hanya curve25519 (seperti OpenSSH < 9.9).
	e := start(t, agility.Compat, []string{agility.KEXCurveSSH2}, core.Capability{})
	cm := telemetry.New()
	c, err := ssh2c.Dial(context.Background(), e.addr, e.client(agility.PQHybrid, cm))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Suite.PQKEX || c.Suite.FallbackReason != agility.FallbackNoPQ || len(c.Suite.Warnings) == 0 {
		t.Fatalf("fallback harus eksplisit dengan peringatan: %+v", c.Suite)
	}
	if v := testutil.ToFloat64(cm.Fallback.WithLabelValues(agility.FallbackNoPQ)); v != 1 {
		t.Fatalf("ssh35_fallback_total = %v, mau 1", v)
	}
	if out, err := run(t, c, "x"); err != nil || out != "ran:x" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestFR203_PQStrictRefusesLegacyServer(t *testing.T) {
	e := start(t, agility.Compat, []string{agility.KEXCurveSSH2}, core.Capability{})
	_, err := ssh2c.Dial(context.Background(), e.addr, e.client(agility.PQStrict, nil))
	if !errors.Is(err, ssh2c.ErrNoPQKEX) {
		t.Fatalf("pq-strict harus menolak server tanpa PQ: %v", err)
	}
}

func TestFR204_ClientNeverOffersForbiddenAlgorithms(t *testing.T) {
	for _, p := range []agility.Profile{agility.PQStrict, agility.PQHybrid, agility.Compat, agility.CompatRSA} {
		for _, a := range ssh2c.OfferedAlgorithms(p) {
			if err := agility.CheckAlgName(a); err != nil {
				t.Errorf("%s menawarkan %s", p, a)
			}
		}
	}
}

func TestFR204_WeakRSAHostKeyRejectedByClient(t *testing.T) {
	// kunci host RSA 1024 harus ditolak klien.
	rs, err := ssh.NewSignerFromKey(mustRSA(t, 1024))
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := ls.New(ls.Config{HostKeys: []ssh.Signer{rs}, Profile: agility.Compat, Engine: echoEngine(),
		Authorize: func(string, ssh.PublicKey) (service.Principal, error) { return service.Principal{}, nil }})
	ln := tu.Listen(t)
	go srv.Serve(ln)
	defer srv.Close()
	cfg := ssh2c.Config{Profile: agility.Compat, User: "u", Auth: []ssh.AuthMethod{ssh.Password("x")},
		HostKey: ssh.FixedHostKey(rs.PublicKey()), Timeout: 3 * time.Second}
	if _, err := ssh2c.Dial(context.Background(), ln.Addr().String(), cfg); err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Fatalf("RSA 1024 harus ditolak: %v", err)
	}
}

func TestFR101_NoSilentHostKeyAcceptance(t *testing.T) {
	e := start(t, agility.PQHybrid, nil, core.Capability{})
	cfg := e.client(agility.PQHybrid, nil)
	cfg.HostKey = nil
	if _, err := ssh2c.Dial(context.Background(), e.addr, cfg); err == nil {
		t.Fatal("tanpa verifikasi kunci host harus gagal")
	}
	cfg.HostKey = ssh.FixedHostKey(tu.Ed25519Signer(t).PublicKey()) // kunci salah
	if _, err := ssh2c.Dial(context.Background(), e.addr, cfg); err == nil {
		t.Fatal("kunci host salah harus gagal")
	}
}

func TestFR405_CapabilityDeniesForwardAndExec(t *testing.T) {
	// hanya direct-tcpip ke tujuan tertentu; exec ditolak.
	target := tu.Listen(t)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	e := start(t, agility.PQHybrid, nil, core.Capability{
		Kinds: []core.ChannelKind{core.KindDirectTCPIP}, Dest: []string{target.Addr().String()}})
	c, err := ssh2c.Dial(context.Background(), e.addr, e.client(agility.PQHybrid, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := run(t, c, "id"); err == nil {
		t.Fatal("exec harus ditolak oleh capability")
	}
	f, err := c.Dial("tcp", target.Addr().String())
	if err != nil {
		t.Fatalf("forward ke tujuan yang diizinkan harus jalan: %v", err)
	}
	_, _ = f.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(f, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	f.Close()
	if _, err := c.Dial("tcp", "127.0.0.1:9"); err == nil {
		t.Fatal("tujuan lain harus ditolak")
	}
}

// ---- K1: klien OpenSSH asli terhadap SSH2 Listener kita ----

func TestFR103_RealOpenSSHClientLogsInToOurListener(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("klien ssh tidak ada")
	}
	e := start(t, agility.Compat, nil, core.Capability{})
	dir := t.TempDir()
	// tulis kunci user OpenSSH dengan ssh-keygen; daftarkan di Authorize lewat server baru.
	keyPath := filepath.Join(dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	pubBytes, _ := os.ReadFile(keyPath + ".pub")
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	host := tu.Ed25519Signer(t)
	srv, _ := ls.New(ls.Config{HostKeys: []ssh.Signer{host}, Profile: agility.Compat, Engine: echoEngine(),
		Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
			if string(k.Marshal()) == string(pub.Marshal()) {
				return service.Principal{Name: u}, nil
			}
			return service.Principal{}, errors.New("no")
		}})
	ln := tu.Listen(t)
	go srv.Serve(ln)
	defer srv.Close()
	_ = e
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	kh := filepath.Join(dir, "kh")
	_ = os.WriteFile(kh, []byte("[127.0.0.1]:"+port+" "+string(ssh.MarshalAuthorizedKey(host.PublicKey()))), 0o600)
	var out, errb bytes.Buffer
	cmd := exec.Command(sshBin, "-v", "-F", "none", "-i", keyPath, "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile="+kh, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=publickey", "-p", port, "adi@127.0.0.1", "interop-ok")
	cmd.Stdout, cmd.Stderr = &out, &errb
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ssh gagal: %v\n%s", err, errb.String())
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timeout")
	}
	if out.String() != "ran:interop-ok" {
		t.Fatalf("output %q\n%s", out.String(), errb.String())
	}
	for _, l := range strings.Split(errb.String(), "\n") {
		if strings.Contains(l, "kex: algorithm:") {
			t.Logf("OpenSSH memilih → %s", strings.TrimSpace(l))
			if strings.Contains(l, "mlkem768x25519-sha256") {
				t.Log("K1+K2: klien OpenSSH asli bernegosiasi ML-KEM hybrid dengan listener kita")
			}
		}
	}
}

// opensshFixture: listener kita + kunci OpenSSH asli untuk klien ssh/sftp sungguhan.
func opensshFixture(t *testing.T) (port, key, knownHosts string) {
	t.Helper()
	if _, err := exec.LookPath("sftp"); err != nil {
		t.Skip("sftp tidak ada")
	}
	dir := t.TempDir()
	key = filepath.Join(dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	pb, _ := os.ReadFile(key + ".pub")
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pb)
	if err != nil {
		t.Fatal(err)
	}
	host := tu.Ed25519Signer(t)
	srv, err := ls.New(ls.Config{HostKeys: []ssh.Signer{host}, Profile: agility.Compat, Engine: echoEngine(),
		Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
			if string(k.Marshal()) == string(pub.Marshal()) {
				return service.Principal{Name: u}, nil
			}
			return service.Principal{}, errors.New("no")
		}})
	if err != nil {
		t.Fatal(err)
	}
	ln := tu.Listen(t)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	knownHosts = filepath.Join(dir, "kh")
	_ = os.WriteFile(knownHosts, []byte("[127.0.0.1]:"+port+" "+string(ssh.MarshalAuthorizedKey(host.PublicKey()))), 0o600)
	return
}

func sshArgs(key, kh string) []string {
	return []string{"-F", "none", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + kh,
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes"}
}

func TestFR604_RealSFTPClientPutGet(t *testing.T) {
	port, key, kh := opensshFixture(t)
	dir := t.TempDir()
	src, up, down := filepath.Join(dir, "src.bin"), filepath.Join(dir, "up.bin"), filepath.Join(dir, "down.bin")
	payload := bytes.Repeat([]byte("sftp-ssh35-"), 300_000) // ~3,3 MB
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	slash := filepath.ToSlash
	remote := slash(up)
	if runtime.GOOS == "windows" {
		remote = "/" + remote
	}
	batch := filepath.Join(dir, "batch")
	_ = os.WriteFile(batch, []byte(fmt.Sprintf("put %q %q\nget %q %q\n", slash(src), remote, remote, slash(down))), 0o600)
	cx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	args := append(sshArgs(key, kh), "-b", batch, "-P", port, "u@127.0.0.1")
	if out, err := exec.CommandContext(cx, "sftp", args...).CombinedOutput(); err != nil {
		t.Fatalf("sftp: %v\n%s", err, out)
	}
	for _, f := range []string{up, down} {
		got, err := os.ReadFile(f)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s: %d byte, mau %d (%v)", f, len(got), len(payload), err)
		}
	}
}

func TestFR604_RealOpenSSHForwardDirectTCPIP(t *testing.T) {
	port, key, kh := opensshFixture(t)
	target := tu.Listen(t)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, "halo-dari-target\n")
			}()
		}
	}()
	cx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append(sshArgs(key, kh), "-p", port, "-W", target.Addr().String(), "u@127.0.0.1")
	cmd := exec.CommandContext(cx, "ssh", args...)
	in, _ := cmd.StdinPipe()
	defer in.Close()
	var eb bytes.Buffer
	cmd.Stderr = &eb
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	_ = in.Close()
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if line != "halo-dari-target\n" {
		t.Fatalf("%q %s", line, eb.String())
	}
}

func mustRSA(t *testing.T, bits int) any {
	t.Helper()
	k, err := rsaGen(bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
