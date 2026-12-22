package interop

// `user@host` terhadap server ssh35 yang berjalan sebagai root di Linux (container).

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestUserAtHost_RunsAsThatUser(t *testing.T) {
	if _, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		t.Skip("docker tidak tersedia")
	}
	work := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(work, "ssh35"), "../../cmd/ssh3")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := ssh.MarshalPrivateKey(sk, "")
	sshPub, _ := ssh.NewPublicKey(sk.Public())
	for name, data := range map[string][]byte{"openssh": pem.EncodeToMemory(blk), "openssh.pub": ssh.MarshalAuthorizedKey(sshPub)} {
		if err := os.WriteFile(filepath.Join(work, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	name := "ssh35-user-test"
	_ = exec.Command("docker", "rm", "-f", name).Run()
	if out, err := exec.Command("docker", "run", "-d", "--name", name, "-v", work+":/w", "alpine:3.22", "sleep", "300").CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	sh := func(script string) (string, error) {
		out, err := exec.Command("docker", "exec", name, "sh", "-c", script).CombinedOutput()
		return string(out), err
	}
	must := func(script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}
	must(`cp /w/ssh35 /usr/local/bin/ && chmod 755 /usr/local/bin/ssh35 && mkdir /k && cp /w/openssh /w/openssh.pub /k/ && chmod 600 /k/openssh &&
		adduser -D alice && adduser -D bob && addgroup alice wheel &&
		cd /k && for k in host admin akey; do ssh35 keygen -f $k >/dev/null; done && cp admin.pub central &&
		for u in alice bob; do mkdir -m 700 /home/$u/.ssh; done &&
		cat akey.pub openssh.pub > /home/alice/.ssh/authorized_keys && chown -R alice /home/alice/.ssh && chown -R bob /home/bob/.ssh`)
	// Baris OpenSSH di daftar pusat membuat TCP (SSH2) dibuka.
	must(`cd /k && ssh35 keygen -f other >/dev/null && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" >> central &&
		(ssh35 server --listen 127.0.0.1:2222 --host-key host --authorized-keys central --audit-log audit >srv.log 2>&1 &); sleep 2; grep -q SSH2 srv.log`)
	id := strings.TrimSpace(must(`ssh35 id /k/host`))

	connect := func(args string) (string, error) {
		return sh(`cd /k && ssh35 connect --pins /k/pins --host-id ` + id + ` ` + args + ` 2>&1`)
	}
	check := func(args string, want ...string) {
		t.Helper()
		out, err := connect(args)
		if err != nil {
			t.Errorf("%s: %v\n%s", args, err, out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: tidak ada %q\n%s", args, w, out)
			}
		}
	}
	deny := func(args string) {
		t.Helper()
		if out, err := connect(args); err == nil {
			t.Errorf("%s seharusnya ditolak:\n%s", args, out)
		}
	}

	const who = `'echo $(id -un) $(id -u) $HOME $USER $(pwd); id -Gn'`
	check(`-i admin 127.0.0.1:2222 `+who, "root 0 /root") // tanpa user: user proses server
	check(`-i admin alice@127.0.0.1:2222 `+who, "alice 1000 /home/alice alice /home/alice", "wheel")
	check(`-i admin root@127.0.0.1:2222 `+who, "root 0 /root root /root")
	check(`-i akey alice@127.0.0.1:2222 `+who, "alice 1000")
	check(`-i admin alice@127.0.0.1:2222 'touch f && stat -c %U f'`, "alice")
	deny(`-i akey root@127.0.0.1:2222 id`)
	deny(`-i akey bob@127.0.0.1:2222 id`)
	deny(`-i akey 127.0.0.1:2222 id`)
	deny(`-i other alice@127.0.0.1:2222 id`)
	deny(`-i admin tidakada@127.0.0.1:2222 id`)
	// Shell ber-PTY: login shell milik user, tty dimiliki user.
	out, _ := sh(`cd /k && (sleep 1; echo 'id -un; echo "0=$0"; stat -c tty-%U $(tty); exit') | ssh35 connect -tt -i admin --pins /k/pins alice@127.0.0.1:2222 2>&1`)
	for _, w := range []string{"alice", "0=-sh", "tty-alice"} {
		if !strings.Contains(out, w) {
			t.Errorf("shell: tidak ada %q\n%s", w, out)
		}
	}
	// Jalur SSH2 dengan kunci di authorized_keys milik user.
	const ssh2 = `ssh35 connect -2 -i openssh --known-hosts /k/kh --accept-new `
	if out, err := sh(`cd /k && ` + ssh2 + `alice@127.0.0.1:2222 'id -un' 2>&1`); err != nil || !strings.Contains(out, "alice") {
		t.Errorf("ssh2 alice: %v\n%s", err, out)
	}
	for _, u := range []string{"root", "bob"} {
		if out, err := sh(`cd /k && ` + ssh2 + u + `@127.0.0.1:2222 id 2>&1`); err == nil {
			t.Errorf("ssh2 %s seharusnya ditolak:\n%s", u, out)
		}
	}
	// Catatan sesi di relay: layar shell ber-PTY terekam, ketikan tanpa gema (password) tidak.
	must(`cd /k && (ssh35 relay --listen 127.0.0.1:4433 --cert-out r.pem --allow-any-agent --log-dir /k/logs >relay.log 2>&1 &); sleep 1;
		(ssh35 agent --relay 127.0.0.1:4433 --relay-ca r.pem --name catat --host-key host --authorized-keys central --log-to-relay >agent.log 2>&1 &); sleep 2; grep -q registered agent.log`)
	must(`cd /k && (sleep 1; echo 'echo perintah-terlihat; stty -echo; read x; stty echo'; sleep 1; echo RahasiaSekali9; sleep 1; echo exit) |
		ssh35 connect -tt -i admin --pins /k/pins-relay --accept-new --relay 127.0.0.1:4433 --relay-ca r.pem alice@catat >/dev/null 2>&1; sleep 1`)
	logged := must(`cat /k/logs/catat/sessions-*.log`)
	if !strings.Contains(logged, "alice@catat") || !strings.Contains(logged, "screen: ") || !strings.Contains(logged, "perintah-terlihat") || strings.Contains(logged, "RahasiaSekali9") {
		t.Errorf("catatan sesi:\n%s", logged)
	}
	// authorized_keys yang bisa ditulis orang lain diabaikan.
	must(`chmod 666 /home/alice/.ssh/authorized_keys`)
	deny(`-i akey alice@127.0.0.1:2222 id`)
	if t.Failed() {
		t.Log(must(`cat /k/srv.log /k/audit | tail -30`))
	}
}
