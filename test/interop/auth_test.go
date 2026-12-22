package interop

// Biner `ssh35` sebagai klien SSH2 biasa terhadap sshd OpenSSH asli: private key (termasuk
// ber-passphrase), password, dan known_hosts.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const authScript = `apk add --no-cache openssh >/dev/null 2>&1
ssh-keygen -A >/dev/null
adduser -D -s /bin/sh tester
echo "tester:$PW" | chpasswd >/dev/null 2>&1
mkdir -p /home/tester/.ssh && echo "$KEYS" > /home/tester/.ssh/authorized_keys
chown -R tester:tester /home/tester/.ssh && chmod 700 /home/tester/.ssh && chmod 600 /home/tester/.ssh/authorized_keys
exec /usr/sbin/sshd -D -e -p 22 -o PasswordAuthentication=yes`

func secret() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "Uji" + hex.EncodeToString(b)
}

func askpass(t *testing.T, dir string) string {
	t.Helper()
	p, body := filepath.Join(dir, "askpass.sh"), "#!/bin/sh\necho \"$SSH35_TEST_SECRET\"\n"
	if runtime.GOOS == "windows" {
		p, body = filepath.Join(dir, "askpass.cmd"), "@echo off\r\necho %SSH35_TEST_SECRET%\r\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBinaryAsSSH2Client_KeysAndPasswordAgainstRealSSHD(t *testing.T) {
	needDocker(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen tidak ada")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh35")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/ssh3").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	password, passphrase := secret(), secret()
	gen := func(name, pass string, args ...string) string {
		p := filepath.Join(dir, name)
		if out, err := exec.Command("ssh-keygen", append([]string{"-q", "-N", pass, "-f", p}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("ssh-keygen: %s", out)
		}
		return p
	}
	ed := gen("ed", "", "-t", "ed25519")
	enc := gen("enc", passphrase, "-t", "ed25519")
	rsa3072 := gen("rsa3072", "", "-t", "rsa", "-b", "3072")
	rsa2048 := gen("rsa2048", "", "-t", "rsa", "-b", "2048")
	stranger := gen("stranger", "", "-t", "ed25519")
	var keys []string
	for _, k := range []string{ed, enc, rsa3072, rsa2048} {
		b, _ := os.ReadFile(k + ".pub")
		keys = append(keys, strings.TrimSpace(string(b)))
	}
	name := fmt.Sprintf("ssh35-auth-%d", time.Now().UnixNano()%1000000)
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-e", "PW="+password, "-e", "KEYS="+strings.Join(keys, "\n"),
		"-p", "127.0.0.1::22", "alpine:3.22", "sh", "-c", authScript).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	var port string
	for i := 0; i < 120; i++ {
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		if strings.Contains(string(logs), "Server listening") {
			po, _ := exec.Command("docker", "port", name, "22/tcp").Output()
			line := strings.TrimSpace(strings.SplitN(string(po), "\n", 2)[0])
			_, port, _ = strings.Cut(line, ":")
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if port == "" {
		t.Fatal("sshd tidak siap")
	}
	kh, ask := filepath.Join(dir, "known_hosts"), askpass(t, dir)
	run := func(secretValue string, args ...string) (string, int) {
		cx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		full := append([]string{"connect", "--known-hosts", kh, "--pins", filepath.Join(dir, "pins.json"), "-p", port}, args...)
		cmd := exec.CommandContext(cx, bin, full...)
		cmd.Env = append(os.Environ(), "SSH35_ASKPASS="+ask, "SSH35_TEST_SECRET="+secretValue, "HOME="+dir, "USERPROFILE="+dir)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		_ = cmd.Run()
		return out.String(), cmd.ProcessState.ExitCode()
	}
	must := func(label, secretValue string, args ...string) {
		t.Helper()
		out, code := run(secretValue, append(args, "tester@127.0.0.1", "echo", "masuk-"+label)...)
		if code != 0 || !strings.Contains(out, "masuk-"+label) {
			t.Fatalf("%s: %d %s", label, code, out)
		}
		t.Log("berhasil:", label)
	}
	// host belum dikenal → ditolak; dengan --accept-new dicatat di known_hosts
	if out, code := run("", "-i", ed, "tester@127.0.0.1", "true"); code == 0 || !strings.Contains(out, "is not known yet") {
		t.Fatalf("%d %s", code, out)
	}
	must("ed25519", "", "-i", ed, "--accept-new")
	must("known-hosts", "", "-i", ed)
	must("passphrase", passphrase, "-i", enc)
	must("rsa3072", "", "-i", rsa3072)
	must("password", password, "--password")
	if out, code := run("", "-i", rsa2048, "tester@127.0.0.1", "true"); code == 0 || !strings.Contains(out, "compat") {
		t.Fatalf("RSA 2048 harus ditolak di pq-hybrid: %d %s", code, out)
	}
	must("rsa2048-compat", "", "-i", rsa2048, "--profile", "compat")
	if out, code := run("salah-semua", "--password", "tester@127.0.0.1", "true"); code == 0 {
		t.Fatalf("password salah harus gagal: %s", out)
	}
	if out, code := run("bukan", "-i", stranger, "tester@127.0.0.1", "true"); code == 0 {
		t.Fatalf("kunci asing harus gagal: %s", out)
	}
	// kunci host berubah → ditolak walau --accept-new
	other := gen("otherhost", "", "-t", "ed25519")
	op, _ := os.ReadFile(other + ".pub")
	os.WriteFile(kh, []byte("[127.0.0.1]:"+port+" "+string(op)), 0o600)
	if out, code := run("", "-i", ed, "--accept-new", "tester@127.0.0.1", "true"); code == 0 || !strings.Contains(out, "CHANGED") {
		t.Fatalf("kunci host berubah harus ditolak: %d %s", code, out)
	}
}
