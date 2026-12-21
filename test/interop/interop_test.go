// Package interop menguji klien SSH3.5 terhadap sshd OpenSSH ASLI di Docker (FR-101, FR-201,
// FR-208, NFR-10). Dilewati bila Docker tidak ada. Set SSH35_NO_DOCKER=1 untuk melewati paksa.
package interop

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	ssh2c "github.com/adisaputra10/ssh3/internal/engine/ssh2"
	"github.com/adisaputra10/ssh3/internal/telemetry"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

const script = `apk add --no-cache openssh >/dev/null 2>&1
ssh-keygen -A >/dev/null
adduser -D -s /bin/sh tester
sed -i 's/^tester:!/tester:*/' /etc/shadow
mkdir -p /home/tester/.ssh && echo "$PUB" > /home/tester/.ssh/authorized_keys
chown -R tester:tester /home/tester/.ssh && chmod 700 /home/tester/.ssh && chmod 600 /home/tester/.ssh/authorized_keys
echo "VERSION: $(ssh -V 2>&1)"
exec /usr/sbin/sshd -D -e -p 22`

func needDocker(t *testing.T) {
	if os.Getenv("SSH35_NO_DOCKER") != "" {
		t.Skip("SSH35_NO_DOCKER")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("docker tidak tersedia")
	}
}

// startSSHD menjalankan sshd di container alpine:<tag> dan mengembalikan alamat host:port.
func startSSHD(t *testing.T, tag string, pub ssh.PublicKey) (addr, version string) {
	t.Helper()
	name := fmt.Sprintf("ssh35-interop-%s-%d", strings.ReplaceAll(tag, ".", ""), time.Now().UnixNano()%100000)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-e", "PUB="+pubLine,
		"-p", "127.0.0.1::22", "alpine:"+tag, "sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		po, _ := exec.Command("docker", "port", name, "22/tcp").Output()
		line := strings.TrimSpace(strings.SplitN(string(po), "\n", 2)[0])
		if line != "" {
			c, err := net.DialTimeout("tcp", line, time.Second)
			if err == nil {
				buf := make([]byte, 64)
				c.SetReadDeadline(time.Now().Add(time.Second))
				n, _ := c.Read(buf)
				c.Close()
				if bytes.HasPrefix(buf[:n], []byte("SSH-2.0-")) {
					logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
					for _, l := range strings.Split(string(logs), "\n") {
						if strings.HasPrefix(l, "VERSION:") {
							version = strings.TrimSpace(strings.TrimPrefix(l, "VERSION:"))
						}
					}
					return line, version
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	t.Fatalf("sshd tidak siap: %s", logs)
	return
}

func run(t *testing.T, addr string, signer ssh.Signer, p agility.Profile, m *telemetry.Metrics) (*ssh2c.Conn, string, error) {
	t.Helper()
	cx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := ssh2c.Dial(cx, addr, ssh2c.Config{Profile: p, User: "tester", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// uji saja: kunci host container baru tiap kali; tidak ada known_hosts
		HostKey: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second, Metrics: m})
	if err != nil {
		return nil, "", err
	}
	s, err := c.NewSession()
	if err != nil {
		c.Close()
		return nil, "", err
	}
	defer s.Close()
	out, err := s.Output("echo interop-$((6*7))")
	return c, strings.TrimSpace(string(out)), err
}

func TestFR101_NFR10_RealOpenSSH10_NegotiatesMLKEM(t *testing.T) {
	needDocker(t)
	signer := tu.Ed25519Signer(t)
	addr, ver := startSSHD(t, "3.22", signer.PublicKey())
	m := telemetry.New()
	c, out, err := run(t, addr, signer, agility.PQStrict, m) // pq-strict: gagal bila tidak PQ
	if err != nil {
		t.Fatalf("%s: %v", ver, err)
	}
	defer c.Close()
	if out != "interop-42" || !c.Suite.PQKEX || c.Suite.KEX != agility.KEXMLKEMSSH2 {
		t.Fatalf("%s: out=%q suite=%+v", ver, out, c.Suite)
	}
	if testutil.ToFloat64(m.Fallback.WithLabelValues(agility.FallbackNoPQ)) != 0 {
		t.Fatal("tidak boleh ada fallback")
	}
	t.Logf("server nyata: %s → KEX %s (post-quantum)", ver, c.Suite.KEX)
}

func TestFR208_NFR10_RealOpenSSH91_FallsBackToClassicWithWarning(t *testing.T) {
	needDocker(t)
	signer := tu.Ed25519Signer(t)
	addr, ver := startSSHD(t, "3.17", signer.PublicKey())
	m := telemetry.New()
	// pq-strict harus menolak server lama.
	if c, _, err := run(t, addr, signer, agility.PQStrict, m); err == nil {
		c.Close()
		t.Fatalf("%s: pq-strict harus menolak server tanpa ML-KEM", ver)
	}
	// pq-hybrid: fallback klasik eksplisit + peringatan + metrik.
	c, out, err := run(t, addr, signer, agility.PQHybrid, m)
	if err != nil {
		t.Fatalf("%s: %v", ver, err)
	}
	defer c.Close()
	if out != "interop-42" || c.Suite.PQKEX || c.Suite.FallbackReason != agility.FallbackNoPQ || len(c.Suite.Warnings) == 0 {
		t.Fatalf("%s: out=%q suite=%+v", ver, out, c.Suite)
	}
	if testutil.ToFloat64(m.Fallback.WithLabelValues(agility.FallbackNoPQ)) != 1 {
		t.Fatal("ssh35_fallback_total harus 1")
	}
	t.Logf("server nyata: %s → fallback %s, peringatan: %s", ver, c.Suite.KEX, c.Suite.Warnings[0])
}
