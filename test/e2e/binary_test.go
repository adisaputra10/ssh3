package e2e

// Uji biner `ssh35` sebagai proses sungguhan: keygen, server, relay, agent, connect.

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	builtBinOnce sync.Once
	builtBinPath string
	builtBinErr  error
)

func buildBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("SSH35_BIN"); bin != "" { // uji biner jadi di host tanpa toolchain Go
		return bin
	}
	builtBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ssh3-e2e-bin-*")
		if err != nil {
			builtBinErr = err
			return
		}
		bin := filepath.Join(dir, "ssh35")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/ssh3").CombinedOutput(); err != nil {
			builtBinErr = &buildError{err: err, out: string(out)}
			return
		}
		builtBinPath = bin
	})
	if builtBinErr != nil {
		t.Fatalf("build: %v", builtBinErr)
	}
	return builtBinPath
}

type buildError struct {
	err error
	out string
}

func (e *buildError) Error() string { return e.err.Error() + "\n" + e.out }

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// startDaemon menjalankan proses daemon dan menunggu baris yang memuat ready.
func startDaemon(t *testing.T, ready, bin string, args ...string) *syncBuf {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out := &syncBuf{}
	cmd.Stderr = out
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }) // hanya proses yang kita mulai
	found := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(pipe)
		var once sync.Once
		for sc.Scan() {
			out.Write([]byte(sc.Text() + "\n"))
			if strings.Contains(sc.Text(), ready) {
				once.Do(func() { close(found) })
			}
		}
	}()
	select {
	case <-found:
	case <-time.After(15 * time.Second):
		t.Fatalf("%v tidak siap:\n%s", args, out.String())
	}
	return out
}

func sh(t *testing.T, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("timeout %v\n%s%s", args, o.String(), e.String())
	}
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

func field(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, prefix); i >= 0 {
			return strings.TrimSpace(l[i+len(prefix):])
		}
	}
	return ""
}

type bins struct{ bin, dir, host, user, auth, userID, hostID string }

func prepare(t *testing.T) bins {
	t.Helper()
	b := bins{bin: buildBinary(t), dir: t.TempDir()}
	b.host, b.user, b.auth = filepath.Join(b.dir, "host"), filepath.Join(b.dir, "user"), filepath.Join(b.dir, "authorized_keys")
	for _, f := range []string{b.host, b.user} {
		if _, e, c := sh(t, b.bin, "keygen", "-f", f); c != 0 {
			t.Fatal(e)
		}
	}
	pub, _ := os.ReadFile(b.user + ".pub")
	if err := os.WriteFile(b.auth, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	o, _, _ := sh(t, b.bin, "id", b.host)
	b.hostID = strings.TrimSpace(o)
	return b
}

func TestBinary_DirectConnect_SSH35(t *testing.T) {
	b := prepare(t)
	out := startDaemon(t, "Device ID:", b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	addr := field(out.String(), "SSH3.5 listening on udp/")
	pins := filepath.Join(b.dir, "pins.json")

	// server baru tanpa --host-id/--accept-new ditolak
	_, e, c := sh(t, b.bin, "connect", "-i", b.user, "--pins", pins, addr, "echo", "x")
	if c == 0 || !strings.Contains(e, "unknown server") {
		t.Fatalf("server tak dikenal harus ditolak: %d %s", c, e)
	}
	o, e, c := sh(t, b.bin, "connect", "-i", b.user, "--pins", pins, "--host-id", b.hostID, addr, "echo", "halo-biner")
	if c != 0 || !strings.Contains(o, "halo-biner") {
		t.Fatalf("%d %q %s", c, o, e)
	}
	// sekarang dipin
	if o, e, c = sh(t, b.bin, "connect", "-i", b.user, "--pins", pins, addr, "echo", "kedua"); c != 0 || !strings.Contains(o, "kedua") {
		t.Fatalf("%d %q %s", c, o, e)
	}
	// exit status diteruskan
	if _, e, c = sh(t, b.bin, "connect", "-i", b.user, "--pins", pins, addr, "exit", "5"); c != 5 {
		t.Fatalf("exit code %d, mau 5: %s", c, e)
	}
	// kunci tak terdaftar
	other := filepath.Join(b.dir, "other")
	sh(t, b.bin, "keygen", "-f", other)
	if _, e, c = sh(t, b.bin, "connect", "-i", other, "--pins", pins, addr, "echo", "x"); c == 0 {
		t.Fatalf("kunci asing harus ditolak: %s", e)
	}
}

func TestBinary_ViaRelayByDeviceID(t *testing.T) {
	b := prepare(t)
	cert := filepath.Join(b.dir, "relay.pem")
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent")
	raddr := field(rout.String(), "relay listening on udp/")
	startDaemon(t, "Device ID:", b.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--host-key", b.host, "--authorized-keys", b.auth)
	pins := filepath.Join(b.dir, "pins.json")
	o, e, c := sh(t, b.bin, "connect", "-i", b.user, "--pins", pins, "--relay", raddr, "--relay-ca", cert, b.hostID, "echo", "lewat-relay")
	if c != 0 || !strings.Contains(o, "lewat-relay") {
		t.Fatalf("%d %q %s", c, o, e)
	}
	t.Logf("connect %s via relay → %q", b.hostID, strings.TrimSpace(o))
}

func TestBinary_OpenSSHClientToSameServer(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh tidak ada")
	}
	b := prepare(t)
	ossh := filepath.Join(b.dir, "ossh")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ossh).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %s", out)
	}
	p1, _ := os.ReadFile(b.user + ".pub")
	p2, _ := os.ReadFile(ossh + ".pub")
	os.WriteFile(b.auth, append(p1, p2...), 0o600)
	out := startDaemon(t, "Device ID:", b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	addr := field(out.String(), "SSH2   listening on tcp/")
	if addr != field(out.String(), "SSH3.5 listening on udp/") {
		t.Fatalf("SSH2 dan SSH3.5 harus di nomor port yang sama:\n%s", out.String())
	}
	_, port, _ := strings.Cut(addr, ":")
	kh := filepath.Join(b.dir, "kh")
	os.WriteFile(kh, []byte("[127.0.0.1]:"+port+" "+field(out.String(), "SSH2 host key: ")+"\n"), 0o600)
	o, e, c := sh(t, sshBin, "-F", "none", "-i", ossh, "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+kh,
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-p", port, "u@127.0.0.1", "echo", "dari-openssh")
	if c != 0 || !strings.Contains(o, "dari-openssh") {
		t.Fatalf("%d %q %s", c, o, e)
	}
}

func TestBinary_DaemonsNeedExplicitConfig(t *testing.T) {
	bin := buildBinary(t)
	for _, role := range []string{"server", "agent"} {
		if _, e, c := sh(t, bin, role); c != 2 || !strings.Contains(e, "explicit configuration") {
			t.Fatalf("%s: %d %s", role, c, e)
		}
	}
}

// `ssh3.5 HOST` tanpa -i memakai kunci bawaan di samping --pins bila server SSH3.5 menjawab.
func TestBinary_DefaultIdentitySelectsSSH35(t *testing.T) {
	b := prepare(t)
	out := startDaemon(t, "Device ID:", b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	addr := field(out.String(), "SSH3.5 listening on udp/")
	key, err := os.ReadFile(b.user)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.dir, "id"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	o, e, code := sh(t, b.bin, "-v", "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "pins.json"), addr, "echo", "halo")
	if code != 0 || !strings.Contains(o, "halo") || !strings.Contains(e, "protocol=ssh35") {
		t.Fatal(code, o, e)
	}
}

// `version HOST` membuktikan PQC: handshake hanya-X25519MLKEM768 lalu koneksi dengan login.
func TestBinary_VersionProvesPQC(t *testing.T) {
	b := prepare(t)
	out := startDaemon(t, "Device ID:", b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	addr := field(out.String(), "SSH3.5 listening on udp/")
	o, e, code := sh(t, b.bin, "version")
	if code != 0 || !strings.Contains(o, "X25519MLKEM768 (ID 0x11ec)") || !strings.Contains(o, "verified") {
		t.Fatal(code, o, e)
	}
	// Tanpa kunci bawaan koneksi login tidak bisa dilakukan; bagian handshake tetap terbukti.
	o, _, _ = sh(t, b.bin, "version", addr)
	if !strings.Contains(o, "QUIC handshake with only X25519MLKEM768: SUCCEEDED") {
		t.Fatal(o)
	}
}

// Server yang pernah SSH3.5 lalu UDP-nya mati: turun otomatis ke SSH2 dengan peringatan. User
// bawaan server dicatat saat tersambung lewat SSH3.5.
func TestBinary_AutoFallbackWhenSSH3Unavailable(t *testing.T) {
	b := prepare(t)
	k := addSSH2(t, b)
	addr, out := startServer(t, b)
	key, err := os.ReadFile(b.user)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.dir, "id"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(b.dir, "pins.json")
	if o, e, c := sh(t, b.bin, "--host-id", b.hostID, "--pins", pins, addr, "echo", "tiga"); c != 0 || !strings.Contains(o, "tiga") {
		t.Fatal(c, o, e)
	}
	saved, _ := os.ReadFile(pins)
	if !strings.Contains(string(saved), `"user"`) {
		t.Fatal("user bawaan server tidak dicatat: " + string(saved))
	}
	blocked := tcpOnly(t, addr)
	os.WriteFile(pins, []byte(strings.ReplaceAll(string(saved), addr, blocked)), 0o600)
	o, e, c := sh(t, b.bin, "-v", "--ssh2-key", k, "--known-hosts", knownHostsFor(t, b, blocked, out.String()), "--pins", pins, blocked, "echo", "dua")
	if c != 0 || !strings.Contains(o, "dua") || !strings.Contains(e, "WARNING: "+blocked+" is normally SSH3") || !strings.Contains(e, "protocol=ssh2") {
		t.Fatal(c, o, e)
	}
	if after, _ := os.ReadFile(pins); !strings.Contains(string(after), `"ssh35"`) {
		t.Fatal("pin SSH3 harus tetap ada: " + string(after))
	}
}

// Server mati di tengah sesi: klien memberi tahu, dan Ctrl-C menghentikannya (tidak menggantung).
func TestBinary_CtrlCWhenServerGone(t *testing.T) {
	b := prepare(t)
	srv := exec.Command(b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	sout := &syncBuf{}
	srv.Stdout, srv.Stderr = sout, sout
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	waitFor := func(buf *syncBuf, want string) {
		t.Helper()
		for i := 0; i < 600; i++ {
			if strings.Contains(buf.String(), want) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%q tidak muncul:\n%s", want, buf.String())
	}
	waitFor(sout, "Device ID:")
	cl := exec.Command(b.bin, "connect", "-tt", "-i", b.user, "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "pins.json"),
		field(sout.String(), "SSH3.5 listening on udp/"))
	in, err := cl.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := &syncBuf{}
	cl.Stdout, cl.Stderr = out, out
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer cl.Process.Kill()
	io.WriteString(in, "echo siap\n")
	waitFor(out, "siap")
	srv.Process.Kill()
	waitFor(out, "connection lost")
	in.Write([]byte{3})
	done := make(chan error, 1)
	go func() { done <- cl.Wait() }()
	select {
	case <-done:
		if !strings.Contains(out.String(), "stopped by the user") {
			t.Fatal(out.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("klien masih menggantung:\n" + out.String())
	}
}

// Relay dan agent diaktifkan dari satu config; klien cukup memakai nama node.
func TestBinary_DaemonConfigAndNodeByName(t *testing.T) {
	b := prepare(t)
	write := func(name, body string) string {
		p := filepath.Join(b.dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raddr := pc.LocalAddr().String()
	pc.Close()
	write("agents", b.hostID+" web-uji\n")
	uid, _, _ := sh(t, b.bin, "id", b.user)
	write("clients", strings.TrimSpace(uid)+"\n")
	conf := write("daemon.yaml", "relay:\n  listen: "+raddr+"\n  cert-out: relay.pem\n  agents: agents\n  clients: clients\n"+
		"agent:\n  relay: "+raddr+"\n  relay-ca: relay.pem\n  name: web-uji\n  host-key: host\n  authorized-keys: authorized_keys\n"+
		"server:\n  enabled: false\n")
	startDaemon(t, "agent registered with", b.bin, "daemon", "--config", conf)

	key, err := os.ReadFile(b.user)
	if err != nil {
		t.Fatal(err)
	}
	write("id", string(key))
	write("client.yaml", "relay: "+raddr+"\nrelay-ca: relay.pem\n")
	o, e, c := sh(t, b.bin, "-v", "--accept-new", "--pins", filepath.Join(b.dir, "pins.json"), "web-uji", "echo", "lewat-relay")
	if c != 0 || !strings.Contains(o, "lewat-relay") || !strings.Contains(e, "path=relay") {
		t.Fatal(c, o, e)
	}

	// Sambungan kedua: node sudah di-pin, tanpa --accept-new.
	if o, e, c := sh(t, b.bin, "--pins", filepath.Join(b.dir, "pins.json"), "web-uji", "echo", "kedua"); c != 0 || !strings.Contains(o, "kedua") {
		t.Fatal(c, o, e)
	}

	// Hostname mesin agent juga bisa dipakai, walaupun DNS mengenalnya.
	host, _ := os.Hostname()
	if h := strings.ToLower(host); !strings.ContainsAny(h, "._") {
		o, e, c := sh(t, b.bin, "-v", "--pins", filepath.Join(b.dir, "pins.json"), h, "echo", "via-hostname")
		if c != 0 || !strings.Contains(o, "via-hostname") || !strings.Contains(e, "path=relay") {
			t.Fatal(c, o, e)
		}
	}

	// `ls` di mesin agent: tanpa client.yaml atau identitas klien, cukup config agent.
	machine := t.TempDir()
	t.Setenv("APPDATA", machine)
	t.Setenv("XDG_CONFIG_HOME", machine)
	t.Setenv("HOME", machine)
	t.Setenv("USERPROFILE", machine)
	if _, err := os.Stat("/etc/ssh3/config.yaml"); err != nil {
		os.MkdirAll(filepath.Join(machine, "ssh35"), 0o700)
		os.WriteFile(filepath.Join(machine, "ssh35", "daemon.yaml"), []byte("agent:\n  relay: "+raddr+
			"\n  relay-ca: "+filepath.Join(b.dir, "relay.pem")+"\n  host-key: "+b.host+"\n"), 0o600)
		if o, e, c := sh(t, b.bin, "ls"); c != 0 || !strings.Contains(o, "web-uji") || !strings.Contains(o, "UPTIME") {
			t.Fatal(c, o, e)
		}
	}

	// Contoh di docs harus berbentuk benar; salah ketik bagian harus ditolak.
	if _, e, c := sh(t, b.bin, "daemon", "--config", write("salah.yaml", "serverr:\n  listen: x\n")); c != 2 || !strings.Contains(e, "unknown section") {
		t.Fatal(c, e)
	}
}

// Dua proses agent dengan kunci yang sama: menghentikan yang kedua tidak boleh menghilangkan
// yang pertama dari relay.
func TestBinary_SecondAgentSameKeyDoesNotOrphanFirst(t *testing.T) {
	b := prepare(t)
	cert := filepath.Join(b.dir, "relay.pem")
	agents := filepath.Join(b.dir, "agents")
	clients := filepath.Join(b.dir, "clients")
	uid, _, _ := sh(t, b.bin, "id", b.user)
	os.WriteFile(agents, []byte(b.hostID+" kembar\n"), 0o600)
	os.WriteFile(clients, []byte(strings.TrimSpace(uid)+"\n"), 0o600)
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--agents", agents, "--clients", clients)
	raddr := field(rout.String(), "relay listening on udp/")
	agentArgs := []string{"agent", "--relay", raddr, "--relay-ca", cert, "--name", "kembar", "--host-key", b.host, "--authorized-keys", b.auth}
	startDaemon(t, "agent registered with", b.bin, agentArgs...)

	second := exec.Command(b.bin, agentArgs...)
	out := &syncBuf{}
	second.Stdout, second.Stderr = out, out
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && !strings.Contains(out.String(), "agent registered with"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	second.Process.Kill()
	second.Wait()
	time.Sleep(35 * time.Second) // relay baru tahu setelah idle timeout

	o, e, c := sh(t, b.bin, "ls", "-i", b.user, "--relay", raddr, "--relay-ca", cert)
	if c != 0 || !strings.Contains(o, "kembar") {
		t.Fatal("agent pertama hilang dari daftar: ", c, o, e)
	}
	o, e, c = sh(t, b.bin, "connect", "-i", b.user, "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "p.json"),
		"--relay", raddr, "--relay-ca", cert, "kembar", "echo", "masih-bisa")
	if c != 0 || !strings.Contains(o, "masih-bisa") {
		t.Fatal(c, o, e)
	}
}

// Perintah dan shell di agent tercatat di berkas pada relay.
func TestBinary_RelayKeepsAgentSessionLog(t *testing.T) {
	b := prepare(t)
	cert, logs := filepath.Join(b.dir, "relay.pem"), filepath.Join(b.dir, "logs")
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent", "--log-dir", logs, "--log-days", "7")
	raddr := field(rout.String(), "relay listening on udp/")
	startDaemon(t, "agent registered with", b.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--name", "catat", "--host-key", b.host, "--authorized-keys", b.auth)
	base := []string{"connect", "-i", b.user, "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "p.json"), "--relay", raddr, "--relay-ca", cert}
	if o, e, c := sh(t, b.bin, append(base, "catat", "echo", "perintah-langsung")...); c != 0 {
		t.Fatal(c, o, e)
	}
	cmd := exec.Command(b.bin, append(base, "catat")...)
	cmd.Stdin = strings.NewReader("echo perintah-di-shell\nexit\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	var got string
	for i := 0; i < 50; i++ {
		files, _ := filepath.Glob(filepath.Join(logs, "catat", "sessions-*.log"))
		if len(files) > 0 {
			data, _ := os.ReadFile(files[0])
			got = string(data)
			if strings.Count(got, " end: exit 0") == 2 {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, want := range []string{"@catat host=", "start: exec echo perintah-langsung", "start: shell", "input: echo perintah-di-shell", "client=d35-"} {
		if !strings.Contains(got, want) {
			t.Fatalf("tidak ada %q:\n%s", want, got)
		}
	}
}

// Default mati: relay tanpa --log-dir tidak mencatat, dan agent bisa menolak meski relay meminta.
func TestBinary_SessionLogOffByDefault(t *testing.T) {
	b := prepare(t)
	for _, c := range []struct {
		name     string
		relayLog bool
		agentArg []string
	}{
		{"relay-tanpa-log", false, nil},
		{"agent-menolak", true, []string{"--log-to-relay=false"}},
		{"relay-log-false", true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			cert, logs := filepath.Join(b.dir, c.name+".pem"), filepath.Join(b.dir, c.name+"-logs")
			ra := []string{"relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent"}
			if c.relayLog {
				ra = append(ra, "--log-dir", logs)
			}
			if c.name == "relay-log-false" {
				ra = append(ra, "--log=false")
			}
			rout := startDaemon(t, "certificate:", b.bin, ra...)
			raddr := field(rout.String(), "relay listening on udp/")
			aa := append([]string{"agent", "--relay", raddr, "--relay-ca", cert, "--name", "diam", "--host-key", b.host, "--authorized-keys", b.auth}, c.agentArg...)
			startDaemon(t, "agent registered with", b.bin, aa...)
			o, e, code := sh(t, b.bin, "connect", "-i", b.user, "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "p.json"), "--relay", raddr, "--relay-ca", cert, "diam", "echo", "halo")
			if code != 0 || !strings.Contains(o, "halo") {
				t.Fatal(code, o, e)
			}
			time.Sleep(time.Second)
			if files, _ := filepath.Glob(filepath.Join(logs, "*", "*")); len(files) > 0 {
				for _, f := range files {
					if d, _ := os.ReadFile(f); len(d) > 0 {
						t.Fatalf("seharusnya tidak ada catatan: %s\n%s", f, d)
					}
				}
			}
		})
	}
}

// `ssh3 run`: satu perintah ke banyak node lewat relay, per node diberi label, gagal dilaporkan.
func TestBinary_RunOnManyNodes(t *testing.T) {
	b := prepare(t)
	cert := filepath.Join(b.dir, "multi.pem")
	clients := filepath.Join(b.dir, "clients")
	id, _, c := sh(t, b.bin, "id", b.user)
	if c != 0 {
		t.Fatal("id klien")
	}
	if err := os.WriteFile(clients, []byte(strings.TrimSpace(id)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent", "--clients", clients)
	raddr := field(rout.String(), "relay listening on udp/")
	for _, name := range []string{"web1", "web2"} {
		host := filepath.Join(b.dir, "host-"+name)
		if _, e, c := sh(t, b.bin, "keygen", "-f", host); c != 0 {
			t.Fatal(e)
		}
		startDaemon(t, "agent registered with", b.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--name", name, "--host-key", host, "--authorized-keys", b.auth)
	}
	base := []string{"run", "-i", b.user, "--pins", filepath.Join(b.dir, "multi.json"), "--relay", raddr, "--relay-ca", cert}

	// Belum dikenal dan tanpa --accept-new: ditolak, tidak bertanya apa pun.
	_, e, c := sh(t, b.bin, append(base, "web*", "echo", "x")...)
	if c == 0 || !strings.Contains(e, "unknown server") || !strings.Contains(e, "2 failed") {
		t.Fatal(c, e)
	}
	o, e, c := sh(t, b.bin, append(base, "--accept-new", "all", "echo", "halo-semua")...)
	if c != 0 || !strings.Contains(o, "web1 | halo-semua") || !strings.Contains(o, "web2 | halo-semua") || !strings.Contains(e, "2 succeeded") {
		t.Fatal(c, o, e)
	}
	// Pin keduanya tersimpan walau ditulis bersamaan: kini tanpa --accept-new pun bisa.
	o, e, c = sh(t, b.bin, append(base, "web1,web2,tidakada", "echo", "lagi")...)
	if c != 1 || !strings.Contains(o, "web1     | lagi") || !strings.Contains(o, "web2     | lagi") || !strings.Contains(e, "1 failed (tidakada)") {
		t.Fatal(c, o, e)
	}
}

// Token relay hanya menjaga pendaftaran agent: tanpa token agent ditolak, dengan token jalan, dan
// ls serta connect tidak butuh token.
func TestBinary_RelayTokenGuardsOnlyAgentRegistration(t *testing.T) {
	b := prepare(t)
	cert := filepath.Join(b.dir, "relay.pem")
	agents := filepath.Join(b.dir, "agents")
	clients := filepath.Join(b.dir, "clients")
	uid, _, _ := sh(t, b.bin, "id", b.user)
	os.WriteFile(agents, []byte(b.hostID+" bertoken\n"), 0o600)
	os.WriteFile(clients, []byte(strings.TrimSpace(uid)+"\n"), 0o600)
	tok, _, _ := sh(t, b.bin, "token")
	tok = strings.TrimSpace(tok)
	if len(tok) < 40 {
		t.Fatalf("token terlalu pendek: %q", tok)
	}
	tokFile := filepath.Join(b.dir, "relay.token")
	os.WriteFile(tokFile, []byte("# token relay\n"+tok+"\n"), 0o600)
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--agents", agents, "--clients", clients, "--token-file", tokFile)
	raddr := field(rout.String(), "relay listening on udp/")

	// Tanpa token (dan token salah): ditolak dengan pesan yang jelas.
	for _, extra := range [][]string{nil, {"--relay-token", "salah-salah-salah-salah"}} {
		args := append([]string{"agent", "--relay", raddr, "--relay-ca", cert, "--name", "bertoken", "--host-key", b.host, "--authorized-keys", b.auth}, extra...)
		bad := exec.Command(b.bin, args...)
		out := &syncBuf{}
		bad.Stdout, bad.Stderr = out, out
		if err := bad.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50 && !strings.Contains(out.String(), "wrong or missing token"); i++ {
			time.Sleep(100 * time.Millisecond)
		}
		bad.Process.Kill()
		bad.Wait()
		if !strings.Contains(out.String(), "wrong or missing token") || strings.Contains(out.String(), "registered with") {
			t.Fatalf("agent tanpa token sah harus ditolak: %s", out.String())
		}
	}
	if o, _, _ := sh(t, b.bin, "ls", "-i", b.user, "--relay", raddr, "--relay-ca", cert); strings.Contains(o, "bertoken") {
		t.Fatal("agent tanpa token tidak boleh muncul di ls: ", o)
	}

	// Dengan token: terdaftar; ls dan connect tidak butuh token.
	startDaemon(t, "agent registered with", b.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--name", "bertoken", "--host-key", b.host, "--authorized-keys", b.auth, "--relay-token-file", tokFile)
	o, e, c := sh(t, b.bin, "ls", "-i", b.user, "--relay", raddr, "--relay-ca", cert)
	if c != 0 || !strings.Contains(o, "bertoken") {
		t.Fatal(c, o, e)
	}
	o, e, c = sh(t, b.bin, "connect", "-i", b.user, "--host-id", b.hostID, "--pins", filepath.Join(b.dir, "p.json"),
		"--relay", raddr, "--relay-ca", cert, "bertoken", "echo", "lewat-token")
	if c != 0 || !strings.Contains(o, "lewat-token") {
		t.Fatal(c, o, e)
	}
	// Token pendek ditolak di relay.
	if _, e, c := sh(t, b.bin, "relay", "--allow-any-agent", "--token", "pendek"); c != 2 || !strings.Contains(e, "16 characters") {
		t.Fatal(c, e)
	}
}

// The client log: with `log: true` in client.yaml every connection is recorded under
// <config>/logs/<target>/sessions-<day>.log; without it nothing is written.
func TestBinary_ClientCommandLog(t *testing.T) {
	b := prepare(t)
	out := startDaemon(t, "Device ID:", b.bin, "server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth)
	addr := field(out.String(), "SSH3.5 listening on udp/")
	pins := filepath.Join(b.dir, "pins.json")
	connect := func(cmd ...string) {
		t.Helper()
		args := append([]string{"connect", "-i", b.user, "--pins", pins, "--host-id", b.hostID, addr}, cmd...)
		if _, e, _ := sh(t, b.bin, args...); strings.Contains(e, "panic") {
			t.Fatal(e)
		}
	}
	logs := filepath.Join(b.dir, "logs")
	connect("echo", "tanpa-log")
	if _, err := os.Stat(logs); err == nil {
		t.Fatal("the log is off by default: nothing may be written")
	}

	if err := os.WriteFile(filepath.Join(b.dir, "client.yaml"), []byte("log: true\nlog-days: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	connect("echo", "dengan-log")
	connect("exit", "5")
	files, _ := filepath.Glob(filepath.Join(logs, "*", "sessions-*.log"))
	if len(files) != 1 {
		t.Fatalf("one file per target and day, got %v", files)
	}
	data, _ := os.ReadFile(files[0])
	got := string(data)
	for _, want := range []string{"start: exec echo dengan-log", "start: exec exit 5", "end: exit 0", "end: exit 5", "host=ssh35/direct"} {
		if !strings.Contains(got, want) {
			t.Errorf("log lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "tanpa-log") {
		t.Errorf("a command run while the log was off must not appear:\n%s", got)
	}

	// log: false turns it off again, keeping what was written.
	os.WriteFile(filepath.Join(b.dir, "client.yaml"), []byte("log: false\nlog-dir: logs\n"), 0o600)
	connect("echo", "setelah-dimatikan")
	data, _ = os.ReadFile(files[0])
	if strings.Contains(string(data), "setelah-dimatikan") {
		t.Errorf("log: false must stop the logging:\n%s", data)
	}
}
