package e2e

// Uji per kriteria desain lewat biner `ssh35` sebagai proses sungguhan.

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startServer(t *testing.T, b bins, extra ...string) (addr string, out *syncBuf) {
	t.Helper()
	args := append([]string{"server", "--listen", "127.0.0.1:0", "--host-key", b.host, "--authorized-keys", b.auth}, extra...)
	out = startDaemon(t, "Device ID:", b.bin, args...)
	return field(out.String(), "SSH3.5 listening on udp/"), out
}

// addSSH2 menambahkan kunci OpenSSH ke authorized_keys dan mengembalikan path kunci privatnya.
func addSSH2(t *testing.T, b bins) string {
	t.Helper()
	k := filepath.Join(b.dir, "ossh")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %s", out)
	}
	p1, _ := os.ReadFile(b.user + ".pub")
	p2, _ := os.ReadFile(k + ".pub")
	os.WriteFile(b.auth, append(p1, p2...), 0o600)
	return k
}

func knownHostsFor(t *testing.T, b bins, addr, serverOut string) string {
	t.Helper()
	_, port, _ := strings.Cut(addr, ":")
	kh := filepath.Join(b.dir, "kh-"+port)
	os.WriteFile(kh, []byte("[127.0.0.1]:"+port+" "+field(serverOut, "SSH2 host key: ")+"\n"), 0o600)
	return kh
}

func TestCriteria_PQC_ReportedByBinary(t *testing.T) {
	b := prepare(t)
	k := addSSH2(t, b)
	addr, out := startServer(t, b, "--profile", "pq-strict")
	pins := filepath.Join(b.dir, "pins.json")
	_, e, c := sh(t, b.bin, "connect", "-v", "-i", b.user, "--profile", "pq-strict", "--pins", pins, "--host-id", b.hostID, addr, "echo", "x")
	if c != 0 || !strings.Contains(e, "kex=X25519MLKEM768 pqc-kex=yes") || !strings.Contains(e, "server-identity=mldsa65-ed25519 pqc=yes client-identity=mldsa65-ed25519 pqc=yes") {
		t.Fatalf("%d %s", c, e)
	}
	t.Log(strings.TrimSpace(e))
	kh := knownHostsFor(t, b, addr, out.String())
	_, e, c = sh(t, b.bin, "connect", "-v", "-2", "--ssh2-key", k, "--known-hosts", kh, "--pins", filepath.Join(b.dir, "p2"), "u@"+addr, "echo", "x")
	if c != 0 || !strings.Contains(e, "kex=mlkem768x25519-sha256 pqc-kex=yes") {
		t.Fatalf("%d %s", c, e)
	}
	t.Log(strings.TrimSpace(e))
}

// tcpOnly meneruskan TCP ke target tanpa membuka UDP (mensimulasikan UDP diblokir).
func tcpOnly(t *testing.T, target string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				d, err := net.Dial("tcp", target)
				if err != nil {
					c.Close()
					return
				}
				go func() { io.Copy(d, c); d.Close() }()
				io.Copy(c, d)
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestCriteria_Negotiation_AutoFallbackAndNoDowngrade(t *testing.T) {
	b := prepare(t)
	k := addSSH2(t, b)
	addr, out := startServer(t, b)
	run := func(target, kh, pins string) (string, string, int) {
		return sh(t, b.bin, "connect", "-v", "-i", b.user, "--ssh2-key", k, "--known-hosts", kh, "--pins", pins, "--host-id", b.hostID, target, "echo", "nego")
	}
	// UDP tersedia → SSH3.5
	o, e, c := run(addr, knownHostsFor(t, b, addr, out.String()), filepath.Join(b.dir, "a.json"))
	if c != 0 || !strings.Contains(e, "negotiation: ssh35") || !strings.Contains(o, "nego") {
		t.Fatalf("%d %q %s", c, o, e)
	}
	// UDP diblokir → SSH2
	blocked := tcpOnly(t, addr)
	kh := knownHostsFor(t, b, blocked, out.String())
	o, e, c = run(blocked, kh, filepath.Join(b.dir, "b.json"))
	if c != 0 || !strings.Contains(e, "negotiation: ssh2") || !strings.Contains(o, "nego") {
		t.Fatalf("%d %q %s", c, o, e)
	}
	// peer yang pernah SSH3.5 lalu UDP-nya diblokir → ditolak, tidak turun diam-diam
	pins := filepath.Join(b.dir, "c.json")
	os.WriteFile(pins, []byte(`{"`+blocked+`":{"proto":"ssh35","device_id":"`+b.hostID+`"}}`), 0o600)
	o, e, c = run(blocked, kh, pins)
	if c == 0 || strings.Contains(o, "nego") || !strings.Contains(e, "a downgrade to SSH2 is refused") {
		t.Fatalf("harus ditolak: %d %q %s", c, o, e)
	}
}

func TestCriteria_Router_DirectThenRelayAndRemembers(t *testing.T) {
	b := prepare(t)
	cert := filepath.Join(b.dir, "relay.pem")
	rout := startDaemon(t, "certificate:", b.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent")
	raddr := field(rout.String(), "relay listening on udp/")
	startDaemon(t, "Device ID:", b.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--host-key", b.host, "--authorized-keys", b.auth)
	direct, _ := startServer(t, b)
	pins := filepath.Join(b.dir, "pins.json")
	run := func(target string) (string, int) {
		_, e, c := sh(t, b.bin, "connect", "-v", "-i", b.user, "--pins", pins, "--host-id", b.hostID, "--relay", raddr, "--relay-ca", cert, target, "echo", "r")
		return e, c
	}
	if e, c := run(direct); c != 0 || !strings.Contains(e, "router: direct") {
		t.Fatalf("%d %s", c, e)
	}
	dead := "127.0.0.1:9" // tidak ada yang mendengar
	if e, c := run(dead); c != 0 || !strings.Contains(e, "router: relay (direct path failed)") {
		t.Fatalf("%d %s", c, e)
	}
	if e, c := run(dead); c != 0 || !strings.Contains(e, "recorded as failing") {
		t.Fatalf("router harus mengingat: %d %s", c, e)
	}
}

// udpCut meneruskan UDP; selama cut=true semua paket dibuang (jaringan mati).
func udpCut(t *testing.T, target string) (string, *atomic.Bool) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	ta, _ := net.ResolveUDPAddr("udp", target)
	cut := &atomic.Bool{}
	go func() {
		flows := map[string]*net.UDPConn{}
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				for _, c := range flows {
					c.Close()
				}
				return
			}
			up := flows[from.String()]
			if up == nil {
				up, err = net.DialUDP("udp", nil, ta)
				if err != nil {
					return
				}
				flows[from.String()] = up
				go func() {
					r := make([]byte, 2048)
					for {
						m, err := up.Read(r)
						if err != nil {
							return
						}
						if !cut.Load() {
							front.WriteTo(r[:m], from)
						}
					}
				}()
			}
			if !cut.Load() {
				up.Write(buf[:n])
			}
		}
	}()
	return front.LocalAddr().String(), cut
}

// Jaringan mati 35 detik (lebih lama dari idle timeout QUIC 30 detik) saat perintah berjalan:
// koneksi benar-benar putus, klien harus resume dan tidak kehilangan satu baris pun.
func TestCriteria_SessionRecovery_NetworkOutage(t *testing.T) {
	if testing.Short() {
		t.Skip("butuh ~70 detik")
	}
	b := prepare(t)
	addr, _ := startServer(t, b)
	via, cut := udpCut(t, addr)
	const n = 55
	args := []string{"ping", "-n", "55", "127.0.0.1"}
	if runtime.GOOS != "windows" {
		args = []string{"ping", "-c", "55", "127.0.0.1"}
	}
	cmd := exec.Command(b.bin, append([]string{"connect", "-v", "-i", b.user, "--pins", filepath.Join(b.dir, "p.json"), "--host-id", b.hostID, via}, args...)...)
	out, errb := &syncBuf{}, &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	replies := func() int { return strings.Count(strings.ToUpper(out.String()), "TTL=") }
	time.Sleep(6 * time.Second)
	before := replies()
	cut.Store(true)
	time.Sleep(35 * time.Second)
	during := replies()
	cut.Store(false)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, out.String(), errb.String())
		}
	case <-time.After(90 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("timeout; %d baris\n%s", replies(), errb.String())
	}
	t.Logf("balasan ping: %d sebelum putus, %d selama putus, %d total (diharapkan %d)", before, during, replies(), n)
	if !strings.Contains(errb.String(), "session resumed") {
		t.Fatalf("tidak ada resume: %s", errb.String())
	}
	if replies() != n {
		t.Fatalf("hilang/duplikat: %d, mau %d\n%s", replies(), n, out.String())
	}
}
