// Package teleport menguji topologi seperti Teleport dengan relay, agent, dan client di container
// terpisah:
//
//	jaringan "front": client ── relay1, relay2
//	jaringan "back" :           relay1, relay2 ── agent   (tanpa port yang dipublikasikan)
//
// Client tidak punya rute ke agent; satu-satunya jalur adalah relay. Dilewati tanpa Docker.
package teleport

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const image = "alpine:3.22"

type lab struct {
	t           *testing.T
	p           string // awalan nama
	work        string
	relays      string // "relay1:4433,relay2:4433"
	front, back string
}

func docker(args ...string) (string, error) {
	cx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cx, "docker", args...).CombinedOutput()
	return string(out), err
}

func (l *lab) must(args ...string) string {
	l.t.Helper()
	out, err := docker(args...)
	if err != nil {
		l.t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return out
}

func (l *lab) name(s string) string { return l.p + s }

// start menjalankan container yang hidup terus; biner dan kunci ada di /w.
func (l *lab) start(name, network, alias string, args ...string) {
	l.t.Helper()
	a := []string{"run", "-d", "--name", l.name(name), "--network", network, "--network-alias", alias,
		"--hostname", name, "-v", l.work + ":/w", "-w", "/w", image}
	l.must(append(a, args...)...)
	l.t.Cleanup(func() { _, _ = docker("rm", "-f", l.name(name)) })
}

func (l *lab) exec(container string, args ...string) (string, error) {
	return docker(append([]string{"exec", l.name(container)}, args...)...)
}

func (l *lab) sh(container, script string) (string, error) {
	return l.exec(container, "sh", "-c", script)
}

func (l *lab) logs(container string) string { o, _ := docker("logs", l.name(container)); return o }

func (l *lab) waitLog(container, want string, count int) {
	l.t.Helper()
	for i := 0; i < 120; i++ {
		if strings.Count(l.logs(container), want) >= count {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	l.t.Fatalf("%s: %q tidak muncul %d kali\n%s", container, want, count, l.logs(container))
}

const clientBase = "/w/ssh35 connect -i /w/client --relay-ca /w/ca.pem --pins /w/pins.json"

func (l *lab) connect(extra string) (string, error) {
	return l.sh("client", clientBase+" --relay "+l.relays+" "+extra)
}

func setup(t *testing.T) *lab {
	if os.Getenv("SSH35_NO_DOCKER") != "" {
		t.Skip("SSH35_NO_DOCKER")
	}
	if _, err := docker("info"); err != nil {
		t.Skip("docker tidak tersedia")
	}
	l := &lab{t: t, p: fmt.Sprintf("ssh35tp%d-", time.Now().UnixNano()%1000000), work: t.TempDir(), relays: "relay1:4433,relay2:4433"}
	l.front, l.back = l.p+"front", l.p+"back"

	// biner linux
	cmd := exec.Command("go", "build", "-o", filepath.Join(l.work, "ssh35"), "../../cmd/ssh3")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build linux: %v %s", err, out)
	}
	l.must("network", "create", l.front)
	t.Cleanup(func() { _, _ = docker("network", "rm", l.front) })
	l.must("network", "create", "--internal", l.back)
	t.Cleanup(func() { _, _ = docker("network", "rm", l.back) })

	// kunci dibuat oleh biner itu sendiri
	l.start("client", l.front, "client", "sleep", "900")
	for _, k := range []string{"agent", "client", "intruder", "rogue"} {
		if out, err := l.sh("client", "/w/ssh35 keygen -f /w/"+k); err != nil {
			t.Fatal(out)
		}
	}
	id := func(k string) string {
		o, err := l.sh("client", "/w/ssh35 id /w/"+k)
		if err != nil {
			t.Fatal(o)
		}
		return strings.TrimSpace(o)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(l.work, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("relay-agents", id("agent")+" web1\n")
	write("relay-clients", id("client")+"\n")
	pub, _ := os.ReadFile(filepath.Join(l.work, "client.pub"))
	write("authorized_keys", string(pub))

	for _, r := range []string{"relay1", "relay2"} {
		// relay dua kaki: front lalu back
		l.start(r, l.front, r, "/w/ssh35", "relay", "--listen", "0.0.0.0:4433", "--authority", r+":4433",
			"--cert-out", "/w/"+r+".pem", "--agents", "/w/relay-agents", "--clients", "/w/relay-clients")
		l.must("network", "connect", "--alias", r, l.back, l.name(r))
		l.waitLog(r, "relay listening", 1)
	}
	if o, err := l.sh("client", "cat /w/relay1.pem /w/relay2.pem > /w/ca.pem"); err != nil {
		t.Fatal(o)
	}
	l.start("agent", l.back, "agent", "/w/ssh35", "agent", "--relay", l.relays, "--relay-ca", "/w/ca.pem", "--name", "web1",
		"--host-key", "/w/agent", "--authorized-keys", "/w/authorized_keys", "--audit-log", "/w/audit.log")
	l.waitLog("agent", "agent registered with", 2)
	return l
}

func TestTeleportStyle_RelayAgentClient(t *testing.T) {
	l := setup(t)
	agentID, _ := l.sh("client", "/w/ssh35 id /w/agent")
	agentID = strings.TrimSpace(agentID)

	step := func(name string, fn func(t *testing.T)) {
		if !t.Run(name, fn) {
			t.Logf("log agent:\n%s\nlog relay1:\n%s", l.logs("agent"), l.logs("relay1"))
		}
	}

	step("01_client_tidak_bisa_menjangkau_agent_langsung", func(t *testing.T) {
		if o, err := l.sh("client", "getent hosts agent || ping -c1 -W1 agent"); err == nil {
			t.Fatalf("client seharusnya tidak punya rute ke agent: %s", o)
		}
	})
	step("02_ls_menampilkan_node", func(t *testing.T) {
		o, err := l.sh("client", "/w/ssh35 ls -i /w/client --relay relay1:4433 --relay-ca /w/ca.pem")
		if err != nil || !strings.Contains(o, "web1") || !strings.Contains(o, agentID) {
			t.Fatalf("%v %s", err, o)
		}
		t.Log("\n" + o)
	})
	step("03_ls_ditolak_untuk_kunci_asing", func(t *testing.T) {
		o, err := l.sh("client", "/w/ssh35 ls -i /w/intruder --relay relay1:4433 --relay-ca /w/ca.pem")
		if err == nil || strings.Contains(o, "web1") {
			t.Fatalf("%s", o)
		}
	})
	step("04_nama_baru_butuh_verifikasi_ID", func(t *testing.T) {
		o, err := l.connect("web1 hostname")
		if err == nil || !strings.Contains(o, "unknown server") {
			t.Fatalf("%v %s", err, o)
		}
	})
	step("05_connect_lewat_nama_node", func(t *testing.T) {
		o, err := l.connect("--host-id " + agentID + " web1 hostname")
		if err != nil || strings.TrimSpace(o) != "agent" {
			t.Fatalf("%v %q", err, o)
		}
	})
	step("06_connect_lewat_device_id", func(t *testing.T) {
		o, err := l.connect(agentID + " hostname")
		if err != nil || strings.TrimSpace(o) != "agent" {
			t.Fatalf("%v %q", err, o)
		}
	})
	step("07_shell_interaktif_dengan_PTY", func(t *testing.T) {
		o, err := l.sh("client", `printf 'tty\nX=41\necho hasil=$((X+1))\nexit\n' | `+clientBase+" --relay "+l.relays+" -tt web1")
		if err != nil || !strings.Contains(o, "/dev/pts/") || !strings.Contains(o, "hasil=42") {
			t.Fatalf("%v %q", err, o)
		}
	})
	step("08_klien_tak_terdaftar_ditolak_agent", func(t *testing.T) {
		o, err := l.sh("client", "/w/ssh35 connect -i /w/intruder --relay-ca /w/ca.pem --pins /w/p2.json --relay relay1:4433 --host-id "+agentID+" web1 hostname")
		if err == nil || !strings.Contains(o, "AUTH_FAILED") {
			t.Fatalf("%v %s", err, o)
		}
	})
	step("09_agent_tak_terdaftar_ditolak_relay", func(t *testing.T) {
		o, _ := l.sh("client", "timeout 8 /w/ssh35 agent --relay relay1:4433 --relay-ca /w/ca.pem --name web1 --host-key /w/rogue --authorized-keys /w/authorized_keys 2>&1; true")
		if !strings.Contains(o, "relay refused") || strings.Contains(o, "registered with") {
			t.Fatalf("%s", o)
		}
	})
	step("10_audit_log", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(l.work, "audit.log"))
		if err != nil || !strings.Contains(string(b), `"command":"hostname"`) || !strings.Contains(string(b), `"type":"shell"`) {
			t.Fatalf("%v %s", err, b)
		}
	})

	// sesi panjang berjalan di latar; lalu relay yang sedang dipakai dimatikan paksa.
	long := func(out string) {
		o, err := l.sh("client", clientBase+" --relay "+l.relays+` -v web1 'for i in $(seq 1 45); do echo baris-$i; sleep 1; done' >/w/`+out+`.out 2>/w/`+out+`.err; echo $?`)
		_ = os.WriteFile(filepath.Join(l.work, out+".code"), []byte(fmt.Sprintf("%s %v", o, err)), 0o644)
	}
	check := func(t *testing.T, out string) {
		o, _ := os.ReadFile(filepath.Join(l.work, out+".out"))
		e, _ := os.ReadFile(filepath.Join(l.work, out+".err"))
		c, _ := os.ReadFile(filepath.Join(l.work, out+".code"))
		lines := strings.Fields(string(o))
		for i, got := range lines {
			if got != fmt.Sprintf("baris-%d", i+1) {
				t.Fatalf("urutan rusak di %d: %q\n%s", i, got, e)
			}
		}
		if len(lines) != 45 || !strings.HasPrefix(string(c), "0") || !strings.Contains(string(e), "session resumed") {
			t.Fatalf("baris=%d kode=%q\n%s", len(lines), c, e)
		}
		t.Logf("45/45 baris utuh dan berurutan\n%s", e)
	}

	step("11_failover_relay_saat_sesi_berjalan", func(t *testing.T) {
		done := make(chan struct{})
		go func() { long("failover"); close(done) }()
		time.Sleep(8 * time.Second)
		l.must("kill", l.name("relay1"))
		select {
		case <-done:
		case <-time.After(150 * time.Second):
			t.Fatal("timeout")
		}
		check(t, "failover")
	})

	step("12_relay_hidup_lagi_agent_menyambung_ulang", func(t *testing.T) {
		before := strings.Count(l.logs("agent"), "agent registered with relay1:4433")
		l.must("start", l.name("relay1"))
		l.waitLog("agent", "agent registered with relay1:4433", before+1)
		o, err := l.sh("client", clientBase+" --relay relay1:4433 web1 hostname")
		if err != nil || strings.TrimSpace(o) != "agent" {
			t.Fatalf("%v %q", err, o)
		}
	})

	step("13_jaringan_agent_putus_20_detik", func(t *testing.T) {
		done := make(chan struct{})
		go func() { long("outage"); close(done) }()
		time.Sleep(8 * time.Second)
		l.must("network", "disconnect", l.back, l.name("agent"))
		time.Sleep(20 * time.Second)
		l.must("network", "connect", "--alias", "agent", l.back, l.name("agent"))
		select {
		case <-done:
		case <-time.After(180 * time.Second):
			t.Fatal("timeout")
		}
		check(t, "outage")
	})
}
