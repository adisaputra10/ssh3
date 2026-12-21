package interop

// `ssh35 login` terhadap Dex (penyedia OIDC sungguhan): device flow dan PKCE, lalu masuk ke node
// yang hanya mempercayai CA.

import (
	"bufio"
	"bytes"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

var (
	formRe  = regexp.MustCompile(`(?s)<form[^>]*>.*?</form>`)
	actRe   = regexp.MustCompile(`action="([^"]*)"`)
	inputRe = regexp.MustCompile(`<input[^>]*>`)
	nameRe  = regexp.MustCompile(`name="([^"]*)"`)
	valueRe = regexp.MustCompile(`value="([^"]*)"`)
)

// userAgent memainkan peran pengguna di browser: mengisi formulir Dex sampai selesai.
func userAgent(t *testing.T, start string, fill map[string]string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	resp, err := cl.Get(start)
	for step := 0; step < 5; step++ {
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			t.Fatalf("browser: %s %s: %s", resp.Status, resp.Request.URL, b)
		}
		form := formRe.FindString(string(b))
		if form == "" {
			return
		}
		action := resp.Request.URL.String()
		if m := actRe.FindStringSubmatch(form); m != nil && m[1] != "" {
			u, _ := resp.Request.URL.Parse(html.UnescapeString(m[1]))
			action = u.String()
		}
		vals := url.Values{}
		for _, in := range inputRe.FindAllString(form, -1) {
			n := nameRe.FindStringSubmatch(in)
			if n == nil {
				continue
			}
			v := ""
			if m := valueRe.FindStringSubmatch(in); m != nil {
				v = html.UnescapeString(m[1])
			}
			if f, ok := fill[n[1]]; ok {
				v = f
			}
			vals.Set(n[1], v)
		}
		resp, err = cl.PostForm(action, vals)
	}
	t.Fatal("browser: terlalu banyak formulir")
}

// daemon menjalankan proses dan mengembalikan output setelah ready muncul.
func daemon(t *testing.T, ready, bin string, args ...string) *lockedBuf {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out := &lockedBuf{}
	cmd.Stderr = out
	pipe, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	go func() {
		sc := bufio.NewScanner(pipe)
		for sc.Scan() {
			out.Write([]byte(sc.Text() + "\n"))
		}
	}()
	for i := 0; i < 150; i++ {
		if strings.Contains(out.String(), ready) {
			return out
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%v tidak siap: %s", args, out.String())
	return nil
}

func after(s, prefix string) string {
	_, rest, _ := strings.Cut(s, prefix)
	line, _, _ := strings.Cut(rest, "\n")
	return strings.TrimSpace(line)
}

func TestFR401_LoginAgainstRealDex(t *testing.T) {
	needDocker(t)
	const image = "ghcr.io/dexidp/dex:v2.43.1"
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		t.Skip("image Dex tidak ada: docker pull " + image)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh35")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/ssh3").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	issuer := fmt.Sprintf("http://127.0.0.1:%d/dex", port)
	pw := secret()
	hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	cfg := fmt.Sprintf(`issuer: %s
storage:
  type: memory
web:
  http: 0.0.0.0:5556
oauth2:
  skipApprovalScreen: true
enablePasswordDB: true
staticClients:
  - id: ssh35-cli
    name: ssh35
    public: true
staticPasswords:
  - email: adi@example.test
    hash: %q
    username: adi
    userID: "1001"
`, issuer, string(hash))
	cfgPath := filepath.Join(dir, "dex.yaml")
	os.WriteFile(cfgPath, []byte(cfg), 0o644)
	name := fmt.Sprintf("ssh35-dex-%d", port)
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", fmt.Sprintf("127.0.0.1:%d:5556", port),
		"-v", cfgPath+":/etc/dex/ssh35.yaml:ro", image, "dex", "serve", "/etc/dex/ssh35.yaml").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	ready := false
	for i := 0; i < 100 && !ready; i++ {
		if r, err := http.Get(issuer + "/.well-known/openid-configuration"); err == nil {
			ready = r.StatusCode == 200
			r.Body.Close()
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !ready {
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		t.Fatalf("dex tidak siap: %s", logs)
	}
	keygen := func(n string) string {
		p := filepath.Join(dir, n)
		if out, err := exec.Command(bin, "keygen", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
		return p
	}
	caKey, node := keygen("ca"), keygen("node")
	caTLS := filepath.Join(dir, "ca-tls.pem")
	caOut := daemon(t, "kunci publik CA:", bin, "ca", "--key", caKey, "--issuer", issuer, "--client-id", "ssh35-cli",
		"--allow-email", "adi@example.test", "--listen", "127.0.0.1:0", "--cert-out", caTLS)
	caURL := after(caOut.String(), "CA mendengar di ")
	srv := daemon(t, "Device ID:", bin, "server", "--listen", "127.0.0.1:0", "--host-key", node, "--trusted-ca", caKey+".pub")
	addr, nodeID := after(srv.String(), "SSH3.5 mendengar di udp/"), after(srv.String(), "Device ID: ")

	urlRe := regexp.MustCompile(`(?m)^(?:atau buka langsung: )?(http://127\.0\.0\.1:\d+/dex/\S*(?:user_code=|auth\?)\S*)\r?\n`)
	for _, flow := range []string{"device", "pkce"} {
		key := filepath.Join(dir, flow, "id")
		cmd := exec.Command(bin, "login", "--issuer", issuer, "--client-id", "ssh35-cli", "--ca-url", caURL, "--ca-cert", caTLS,
			"--flow", flow, "--no-browser", "--out", key, "--scopes", "openid email profile")
		out := &lockedBuf{}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		var u string
		for i := 0; i < 200 && u == ""; i++ {
			if m := urlRe.FindStringSubmatch(out.String()); m != nil {
				u = m[1]
			}
			time.Sleep(100 * time.Millisecond)
		}
		if u == "" {
			cmd.Process.Kill()
			t.Fatalf("%s: tidak ada URL: %s", flow, out.String())
		}
		userAgent(t, u, map[string]string{"login": "adi@example.test", "password": pw})
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			cmd.Process.Kill()
			t.Fatalf("%s: timeout: %s", flow, out.String())
		}
		if cmd.ProcessState.ExitCode() != 0 || !strings.Contains(out.String(), "login sebagai adi@example.test") {
			t.Fatalf("%s: %s", flow, out.String())
		}
		got, err := exec.Command(bin, "connect", "-i", key, "--pins", filepath.Join(dir, flow+".json"), "--host-id", nodeID, addr, "echo", "dex-"+flow).CombinedOutput()
		if err != nil || !strings.Contains(string(got), "dex-"+flow) {
			t.Fatalf("%s: %v %s", flow, err, got)
		}
		t.Logf("Dex %s → sertifikat → node: berhasil", flow)
	}
}
