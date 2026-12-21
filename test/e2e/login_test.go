package e2e

// `ssh35 ca` + `ssh35 login` + akses node dengan sertifikat, lewat biner, memakai IdP tiruan.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeIdP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu       sync.Mutex
	email    string
	verified bool
	deny     bool
	codes    map[string][2]string // code → {challenge, nonce}
	approved map[string]bool      // device_code
}

func rnd() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *fakeIdP) token(nonce string) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	signing := enc(map[string]string{"alg": "RS256", "kid": "k"}) + "." + enc(map[string]any{
		"iss": p.srv.URL, "aud": "ssh35-cli", "sub": "u1", "email": p.email, "email_verified": p.verified,
		"nonce": nonce, "exp": time.Now().Add(5 * time.Minute).Unix()})
	sum := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newFakeIdP(t *testing.T) *fakeIdP {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: k, email: "adi@example.test", verified: true, codes: map[string][2]string{}, approved: map[string]bool{}}
	js := func(w http.ResponseWriter, status int, v any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		u := p.srv.URL
		js(w, 200, map[string]string{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token",
			"device_authorization_endpoint": u + "/device", "jwks_uri": u + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
			http.Error(w, "butuh PKCE S256", 400)
			return
		}
		code := rnd()
		p.mu.Lock()
		p.codes[code] = [2]string{q.Get("code_challenge"), q.Get("nonce")}
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		dc := rnd()
		js(w, 200, map[string]any{"device_code": dc, "user_code": "ABCD-EFGH", "verification_uri": p.srv.URL + "/activate",
			"verification_uri_complete": p.srv.URL + "/activate?d=" + dc, "expires_in": 120, "interval": 1})
	})
	mux.HandleFunc("/activate", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.approved[r.URL.Query().Get("d")] = true
		p.mu.Unlock()
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			c, ok := p.codes[r.Form.Get("code")]
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c[0] {
				js(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			delete(p.codes, r.Form.Get("code"))
			js(w, 200, map[string]string{"id_token": p.token(c[1])})
		default:
			switch {
			case p.deny:
				js(w, 400, map[string]string{"error": "access_denied"})
			case !p.approved[r.Form.Get("device_code")]:
				js(w, 400, map[string]string{"error": "authorization_pending"})
			default:
				js(w, 200, map[string]string{"id_token": p.token("")})
			}
		}
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

type ssoEnv struct {
	bins
	idp                 *fakeIdP
	caURL, caTLS, caPub string
	caOut               *syncBuf
}

func startCA(t *testing.T, b bins, issuer, clientID string, extra ...string) (caURL, tlsFile, pubFile string, out *syncBuf) {
	t.Helper()
	key := filepath.Join(b.dir, "ca"+rnd())
	if _, e, c := sh(t, b.bin, "keygen", "-f", key); c != 0 {
		t.Fatal(e)
	}
	tlsFile = key + "-tls.pem"
	out = startDaemon(t, "kunci publik CA:", b.bin, append([]string{"ca", "--key", key, "--issuer", issuer, "--client-id", clientID,
		"--listen", "127.0.0.1:0", "--cert-out", tlsFile}, extra...)...)
	return field(out.String(), "CA mendengar di "), tlsFile, key + ".pub", out
}

// login menjalankan `ssh35 login` dan memainkan peran pengguna di browser.
func login(t *testing.T, bin string, args []string, visit func(u string)) (output string, code int) {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"login"}, args...)...)
	out := &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	re := regexp.MustCompile(`http://127\.0\.0\.1:\d+/(activate\?d=|auth\?)\S+`)
	visited := false
	for deadline := time.Now().Add(60 * time.Second); ; {
		if u := re.FindString(out.String()); u != "" && !visited && strings.Contains(out.String(), u+"\n") {
			visited = true
			visit(u)
		}
		select {
		case <-done:
			return out.String(), cmd.ProcessState.ExitCode()
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatalf("login timeout:\n%s", out.String())
		}
	}
}

func browse(t *testing.T) func(string) {
	return func(u string) {
		resp, err := http.Get(u) // mengikuti redirect ke loopback klien
		if err != nil {
			t.Error(err)
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func setupSSO(t *testing.T) ssoEnv {
	t.Helper()
	e := ssoEnv{bins: prepare(t), idp: newFakeIdP(t)}
	e.caURL, e.caTLS, e.caPub, e.caOut = startCA(t, e.bins, e.idp.srv.URL, "ssh35-cli", "--allow-domain", "example.test")
	return e
}

func (e ssoEnv) loginArgs(flow, out string) []string {
	return []string{"--issuer", e.idp.srv.URL, "--client-id", "ssh35-cli", "--ca-url", e.caURL, "--ca-cert", e.caTLS,
		"--flow", flow, "--no-browser", "--out", out}
}

func TestSSO_FR401_DeviceAndPKCELoginThenAccessWithoutStaticKeys(t *testing.T) {
	e := setupSSO(t)
	audit := filepath.Join(e.dir, "audit.log")
	// node TANPA authorized_keys: hanya percaya CA
	srv := startDaemon(t, "Device ID:", e.bin, "server", "--listen", "127.0.0.1:0", "--host-key", e.host, "--trusted-ca", e.caPub, "--audit-log", audit)
	addr := field(srv.String(), "SSH3.5 mendengar di udp/")
	for _, flow := range []string{"device", "pkce"} {
		key := filepath.Join(e.dir, flow, "id")
		out, code := login(t, e.bin, e.loginArgs(flow, key), browse(t))
		if code != 0 || !strings.Contains(out, "login sebagai adi@example.test") {
			t.Fatalf("%s: %d %s", flow, code, out)
		}
		o, er, c := sh(t, e.bin, "connect", "-i", key, "--pins", filepath.Join(e.dir, flow+".json"), "--host-id", e.hostID, addr, "echo", "sso-"+flow)
		if c != 0 || !strings.Contains(o, "sso-"+flow) {
			t.Fatalf("%s: %d %q %s", flow, c, o, er)
		}
	}
	log, _ := os.ReadFile(audit)
	if !strings.Contains(string(log), `"user":"adi@example.test"`) || !strings.Contains(string(log), `"auth":"cert"`) {
		t.Fatalf("audit harus memuat identitas SSO: %s", log)
	}
	// kunci statis yang tidak bersertifikat ditolak
	if _, _, c := sh(t, e.bin, "connect", "-i", e.user, "--pins", filepath.Join(e.dir, "s.json"), "--host-id", e.hostID, addr, "echo", "x"); c == 0 {
		t.Fatal("tanpa sertifikat harus ditolak")
	}
	// sertifikat dari CA lain ditolak
	otherURL, otherTLS, _, _ := startCA(t, e.bins, e.idp.srv.URL, "ssh35-cli", "--allow-domain", "example.test")
	e2 := e
	e2.caURL, e2.caTLS = otherURL, otherTLS
	key := filepath.Join(e.dir, "rogue", "id")
	if out, code := login(t, e.bin, e2.loginArgs("device", key), browse(t)); code != 0 {
		t.Fatal(out)
	}
	_, er, c := sh(t, e.bin, "connect", "-i", key, "--pins", filepath.Join(e.dir, "r.json"), "--host-id", e.hostID, addr, "echo", "x")
	if c == 0 || !strings.Contains(er, "sertifikat ditolak") {
		t.Fatalf("CA asing: %d %s", c, er)
	}
}

func TestSSO_FR404_PolicyRejectsAccounts(t *testing.T) {
	e := setupSSO(t)
	cases := []struct {
		name string
		set  func()
		want string
	}{
		{"domain lain", func() { e.idp.email, e.idp.verified = "x@evil.test", true }, "tidak diizinkan"},
		{"email belum diverifikasi", func() { e.idp.email, e.idp.verified = "adi@example.test", false }, "tidak diizinkan"},
		{"pengguna menolak", func() { e.idp.deny = true }, "access_denied"},
	}
	for _, c := range cases {
		e.idp.mu.Lock()
		c.set()
		e.idp.mu.Unlock()
		key := filepath.Join(e.dir, "p", "id")
		out, code := login(t, e.bin, e.loginArgs("device", key), browse(t))
		if code == 0 || !strings.Contains(out, c.want) {
			t.Errorf("%s: %d %s", c.name, code, out)
		}
		if _, err := os.Stat(key); err == nil {
			t.Errorf("%s: tidak boleh ada kunci tersimpan", c.name)
		}
	}
}

func TestSSO_FR405_CapsAndRelayListWithCert(t *testing.T) {
	e := setupSSO(t)
	capURL, capTLS, capPub, _ := startCA(t, e.bins, e.idp.srv.URL, "ssh35-cli", "--allow-email", "adi@example.test", "--caps", "direct-tcpip")
	cert := filepath.Join(e.dir, "relay.pem")
	rout := startDaemon(t, "sertifikat:", e.bin, "relay", "--listen", "127.0.0.1:0", "--cert-out", cert, "--allow-any-agent", "--trusted-ca", capPub)
	raddr := field(rout.String(), "relay mendengar di udp/")
	startDaemon(t, "agent terdaftar di", e.bin, "agent", "--relay", raddr, "--relay-ca", cert, "--name", "db1", "--host-key", e.host, "--trusted-ca", capPub)
	e2 := e
	e2.caURL, e2.caTLS = capURL, capTLS
	key := filepath.Join(e.dir, "c", "id")
	if out, code := login(t, e.bin, e2.loginArgs("pkce", key), browse(t)); code != 0 {
		t.Fatal(out)
	}
	o, er, c := sh(t, e.bin, "ls", "-i", key, "--relay", raddr, "--relay-ca", cert)
	if c != 0 || !strings.Contains(o, "db1") {
		t.Fatalf("ls dengan sertifikat: %d %q %s", c, o, er)
	}
	_, er, c = sh(t, e.bin, "connect", "-i", key, "--pins", filepath.Join(e.dir, "c.json"), "--relay", raddr, "--relay-ca", cert, "--host-id", e.hostID, "db1", "echo", "x")
	if c == 0 || !strings.Contains(er, "CAPABILITY_DENIED") {
		t.Fatalf("exec di luar capability harus ditolak: %d %s", c, er)
	}
	// tanpa sertifikat, ls ditolak
	if _, _, c := sh(t, e.bin, "ls", "-i", e.user, "--relay", raddr, "--relay-ca", cert); c == 0 {
		t.Fatal("ls tanpa sertifikat harus ditolak")
	}
}

func TestSSO_CARequiresExplicitPolicy(t *testing.T) {
	bin := buildBinary(t)
	_, e, c := sh(t, bin, "ca")
	if c != 2 || !strings.Contains(e, "konfigurasi eksplisit") {
		t.Fatalf("%d %s", c, e)
	}
}

func TestSSO_LoginAndCAFromConfigFile(t *testing.T) {
	b, idp := prepare(t), newFakeIdP(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, e, c := sh(t, b.bin, "keygen", "-f", filepath.Join(dir, "ca")); c != 0 {
		t.Fatal(e)
	}
	caConf := write("ca.yaml", "issuer: "+idp.srv.URL+"\nclient-id: ssh35-cli\nkey: ca\ncert-out: ca-tls.pem\nlisten: 127.0.0.1:0\nallow-domain: [example.test]\n")
	out := startDaemon(t, "kunci publik CA:", b.bin, "ca", "--config", caConf)
	conf := write("login.yaml", "issuer: "+idp.srv.URL+"\nclient-id: ssh35-cli\nca-url: "+field(out.String(), "CA mendengar di ")+
		"\nca-cert: ca-tls.pem\nflow: pkce\nno-browser: true\nout: sso/id\n")

	got, code := login(t, b.bin, []string{"--config", conf}, browse(t))
	if code != 0 || !strings.Contains(got, "login sebagai adi@example.test") {
		t.Fatal(code, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "sso", "id.cert")); err != nil {
		t.Fatal(err)
	}
}
