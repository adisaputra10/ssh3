package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	ssh2c "github.com/adisaputra10/ssh3/internal/engine/ssh2"
	eng "github.com/adisaputra10/ssh3/internal/engine/ssh35"
	ls2 "github.com/adisaputra10/ssh3/internal/listener/ssh2"
	ls35 "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/negotiate"
	"github.com/adisaputra10/ssh3/internal/pinstore"
	"github.com/adisaputra10/ssh3/internal/relay/control"
	"github.com/adisaputra10/ssh3/internal/resource"
	"github.com/adisaputra10/ssh3/internal/router"
	"github.com/adisaputra10/ssh3/internal/service"
)

var errUsage = errors.New("argumen tidak lengkap")

func usagef(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errUsage}, a...)...)
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("ssh3 "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	return nil
}

// ---- kunci ----

func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flags("keygen", stderr)
	kind := fs.String("t", string(identity.KindMLDSA65Ed25519), "jenis kunci")
	file := fs.String("f", "", "berkas kunci privat (bawaan: identitas klien)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" { // identitas bawaan klien: tidak pernah ditimpa
		*file = defaultIdentity()
		if fileExists(*file) {
			pub, err := os.ReadFile(*file + ".pub")
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "identitas sudah ada: %s\n%s", *file, pub)
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(*file), 0o700); err != nil {
			return err
		}
		defer func() {
			if pub, err := os.ReadFile(*file + ".pub"); err == nil {
				fmt.Fprintf(stdout, "\ntambahkan baris ini ke authorized_keys server atau agent:\n%s", pub)
			}
		}()
	}
	k, err := identity.Generate(identity.Kind(*kind))
	if err != nil {
		return err
	}
	// O_EXCL: kunci yang sudah ada tidak pernah ditimpa.
	f, err := os.OpenFile(*file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(k.MarshalPrivate()); err != nil {
		return err
	}
	if err := os.WriteFile(*file+".pub", []byte(k.Public().MarshalAuthorized()+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "kunci: %s\npublik: %s.pub\nDevice ID: %s\n", *file, *file, k.Public().DeviceID())
	return nil
}

func loadKey(path string) (*identity.Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return identity.ParsePrivate(b)
}

func printID(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return usagef("id FILE")
	}
	k, err := loadKey(args[0])
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, k.Public().DeviceID())
	return nil
}

// authorized berisi baris "ssh35-pub ..." (SSH3.5) dan/atau kunci OpenSSH (SSH2).
type authorized struct {
	ids  map[string]string // Device ID → komentar
	keys map[string]bool   // wire kunci SSH2
}

func loadAuthorized(path string) (*authorized, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a := &authorized{ids: map[string]string{}, keys: map[string]bool{}}
	for n, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "ssh35-pub "):
			p, err := identity.ParseAuthorized(line)
			if err != nil {
				return nil, fmt.Errorf("%s baris %d: %w", path, n+1, err)
			}
			a.ids[p.DeviceID()] = path
		default:
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("%s baris %d: %w", path, n+1, err)
			}
			if rk, ok := k.(ssh.CryptoPublicKey); ok {
				if err := checkSSHKey(rk, k.Type()); err != nil {
					return nil, fmt.Errorf("%s baris %d: %w", path, n+1, err)
				}
			}
			a.keys[string(k.Marshal())] = true
		}
	}
	if len(a.ids)+len(a.keys) == 0 {
		return nil, fmt.Errorf("%s: tidak ada kunci", path)
	}
	return a, nil
}

// selfSigned membuat sertifikat TLS sekali pakai; identitas sebenarnya ada di lapisan aplikasi.
func selfSigned(host string) (*tls.Config, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "ssh35"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = append(tpl.IPAddresses, ip)
	} else if host != "" {
		tpl.DNSNames = append(tpl.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ---- server & agent ----

type serverOpts struct {
	hostKey, authKeys, profile, res, audit, trusted, passwords *string
	trace                                                      func(service.Principal, service.Request) (io.Writer, func(uint32, error)) // agent: lapor ke relay
}

func serverFlags(fs *flag.FlagSet) serverOpts {
	return serverOpts{
		hostKey:   fs.String("host-key", "", "kunci host (ssh3 keygen)"),
		authKeys:  fs.String("authorized-keys", "", "kunci yang diizinkan"),
		profile:   fs.String("profile", string(agility.PQHybrid), "profil kripto"),
		res:       fs.String("resource", "auto", "profil sumber daya: auto|server|laptop|mobile|edge"),
		audit:     fs.String("audit-log", "", "berkas audit (JSON per baris)"),
		trusted:   fs.String("trusted-ca", "", "kunci publik CA SSO yang dipercaya"),
		passwords: fs.String("password-file", "", "aktifkan login password SSH2 (berkas dari `ssh3 passwd`)"),
	}
}

func engine(audit func(string, service.Principal, service.Request, uint32, error)) *service.Engine {
	return &service.Engine{Exec: service.OSExec, Shell: service.OSShell, AllowSFTP: true, Dial: (&net.Dialer{}).DialContext, Audit: audit}
}

// auditLog menulis satu baris JSON per kejadian; kosong = tanpa audit.
func auditLog(path string) (func(string, service.Principal, service.Request, uint32, error), error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return func(ev string, p service.Principal, r service.Request, exit uint32, rerr error) {
		m := map[string]any{"time": time.Now().UTC().Format(time.RFC3339Nano), "event": ev, "user": p.Name, "auth": p.Source,
			"kind": r.Kind, "type": r.Type, "command": r.Command, "dest": r.Dest}
		if p.Account != nil {
			m["os_user"] = p.Account.Name
		}
		if ev == "end" {
			m["exit"] = exit
			if rerr != nil {
				m["error"] = rerr.Error()
			}
		}
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(f).Encode(m)
	}, nil
}

// build35 menyiapkan SSH3.5 Listener; peran server tidak aktif tanpa konfigurasi eksplisit.
func build35(o serverOpts, nested bool) (*ls35.Server, *identity.Key, *authorized, agility.Profile, error) {
	if *o.hostKey == "" || (*o.authKeys == "" && *o.trusted == "" && *o.passwords == "") {
		return nil, nil, nil, "", usagef("butuh konfigurasi eksplisit: --host-key dan --authorized-keys atau --trusted-ca; tidak ada listener dibuka")
	}
	p, err := agility.ParseProfile(*o.profile)
	if err != nil {
		return nil, nil, nil, "", err
	}
	host, err := loadKey(*o.hostKey)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if *o.passwords != "" && nested {
		return nil, nil, nil, "", usagef("--password-file hanya untuk `server` (jalur SSH2), bukan agent")
	}
	auth := &authorized{ids: map[string]string{}, keys: map[string]bool{}}
	if *o.authKeys != "" {
		if auth, err = loadAuthorized(*o.authKeys); err != nil {
			return nil, nil, nil, "", err
		}
	}
	var cas []*identity.PublicKey
	if *o.trusted != "" {
		if cas, err = loadPublicKeys(*o.trusted); err != nil {
			return nil, nil, nil, "", err
		}
	}
	lim, err := resource.For(*o.res, resource.Probe())
	if err != nil {
		return nil, nil, nil, "", err
	}
	audit, err := auditLog(*o.audit)
	if err != nil {
		return nil, nil, nil, "", err
	}
	tlsConf, _, err := selfSigned("")
	if err != nil {
		return nil, nil, nil, "", err
	}
	eng35 := engine(audit)
	eng35.Trace = o.trace
	srv, err := ls35.New(ls35.Config{TLS: tlsConf, HostKey: host, Profile: p, Engine: eng35, Nested: nested, TrustedCAs: cas,
		Account: userPolicy35, DefaultUser: selfName(),
		MaxSessions: lim.MaxSessions, MaxChannels: lim.MaxChannels, ReplayBuf: lim.ReplayBuf, StreamWindow: lim.StreamWindow, ConnWindow: lim.ConnWindow,
		Authorize: func(k *identity.PublicKey) (service.Principal, error) {
			if _, ok := auth.ids[k.DeviceID()]; ok {
				return service.Principal{Name: k.DeviceID(), Source: "ssh35-id"}, nil
			}
			return service.Principal{}, errors.New("kunci tidak diizinkan")
		}})
	return srv, host, auth, p, err
}

// ssh2HostKey memuat atau membuat kunci host Ed25519 untuk jalur SSH2.
func ssh2HostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		blk, err := ssh.MarshalPrivateKey(sk, "ssh35")
		if err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(blk)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func runServer(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("server", stderr)
	o := serverFlags(fs)
	listen := fs.String("listen", "127.0.0.1:2222", "alamat; UDP untuk SSH3.5, TCP untuk SSH2")
	if err := parse(fs, args); err != nil {
		return err
	}
	srv, host, auth, profile, err := build35(o, false)
	if err != nil {
		return err
	}
	var users map[string][]byte
	if *o.passwords != "" {
		if users, err = readPasswordFile(*o.passwords); err != nil {
			return err
		}
	}
	// UDP dan TCP harus memakai nomor port yang sama. Di Windows ada rentang port yang hanya
	// terlarang untuk salah satunya, jadi pemilih port bergantian agar tidak macet di satu rentang.
	var pc net.PacketConn
	var ln net.Listener
	wantTCP := len(auth.keys) > 0 || len(users) > 0
	for try := 0; ; try++ {
		var err error
		switch {
		case !wantTCP:
			pc, err = net.ListenPacket("udp", *listen)
		case try%2 == 0:
			if ln, err = net.Listen("tcp", *listen); err == nil {
				pc, err = net.ListenPacket("udp", ln.Addr().String())
			}
		default:
			if pc, err = net.ListenPacket("udp", *listen); err == nil {
				ln, err = net.Listen("tcp", pc.LocalAddr().String())
			}
		}
		if err == nil {
			break
		}
		if ln != nil {
			ln.Close()
			ln = nil
		}
		if pc != nil {
			pc.Close()
			pc = nil
		}
		if try >= 20 || !strings.HasSuffix(*listen, ":0") {
			return err
		}
	}
	defer pc.Close()
	errc := make(chan error, 2)
	if wantTCP { // SSH2 hanya dibuka bila ada kunci OpenSSH atau password yang diaktifkan.
		signer, err := ssh2HostKey(*o.hostKey + ".ssh2")
		if err != nil {
			return err
		}
		audit, err := auditLog(*o.audit)
		if err != nil {
			return err
		}
		var pwAuth func(string, []byte) (service.Principal, error)
		if len(users) > 0 {
			pwAuth = passwordAuth(users)
			fmt.Fprintf(stdout, "login password AKTIF untuk %d pengguna\n", len(users))
		}
		var account func(string) (*service.Account, error)
		if service.CanSwitchUser() {
			account = service.LookupAccount
		}
		s2, err := ls2.New(ls2.Config{HostKeys: []ssh.Signer{signer}, Profile: profile, Engine: engine(audit), Password: pwAuth, Account: account,
			Authorize: func(u string, k ssh.PublicKey) (service.Principal, error) {
				if auth.keys[string(k.Marshal())] || userHasSSHKey(u, k) {
					return service.Principal{Name: u, Source: "publickey"}, nil
				}
				return service.Principal{}, errors.New("kunci tidak diizinkan")
			}})
		if err != nil {
			return err
		}
		defer s2.Close()
		go func() { errc <- s2.Serve(ln) }()
		fmt.Fprintf(stdout, "SSH2   mendengar di tcp/%s\nkunci host SSH2: %s", ln.Addr(), ssh.MarshalAuthorizedKey(signer.PublicKey()))
	}
	go func() { errc <- srv.Serve(pc) }()
	defer srv.Close()
	lim, _ := resource.For(*o.res, resource.Probe())
	fmt.Fprintf(stdout, "profil sumber daya: %s (channel %d, replay %d KiB)\n", lim.Class, lim.MaxChannels, lim.ReplayBuf>>10)
	fmt.Fprintf(stdout, "SSH3.5 mendengar di udp/%s\nDevice ID: %s\n", pc.LocalAddr(), host.Public().DeviceID())
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

// ---- relay & agent ----

// idList membaca baris "d35-... [nama]".
func idList(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for n, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if err := identity.ParseDeviceID(f[0]); err != nil {
			return nil, fmt.Errorf("%s baris %d: %w", path, n+1, err)
		}
		name := ""
		if len(f) > 1 {
			name = f[1]
		}
		m[f[0]] = name
	}
	return m, nil
}

// relayCert memuat sertifikat relay yang ada, atau membuat dan menyimpannya, agar --relay-ca
// milik agent dan klien tetap berlaku setelah relay direstart.
func relayCert(certPath, host string) (*tls.Config, error) {
	keyPath := certPath + ".key"
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return &tls.Config{Certificates: []tls.Certificate{c}}, nil
	}
	conf, certPEM, err := selfSigned(host)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(conf.Certificates[0].PrivateKey)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return conf, os.WriteFile(certPath, certPEM, 0o644)
}

func runRelay(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("relay", stderr)
	listen := fs.String("listen", "127.0.0.1:4433", "alamat UDP")
	certOut := fs.String("cert-out", "relay-cert.pem", "sertifikat relay (dipakai ulang bila sudah ada)")
	authority := fs.String("authority", "", "host:port yang dipakai klien (wajib bila listen di 0.0.0.0)")
	agentsFile := fs.String("agents", "", `agent yang boleh mendaftar: baris "d35-... nama"`)
	anyAgent := fs.Bool("allow-any-agent", false, "izinkan agent mana pun (hanya untuk uji)")
	logDir := fs.String("log-dir", "", "folder catatan sesi dari agent (satu berkas per hari)")
	logOn := fs.Bool("log", true, "catatan sesi hidup/mati; tanpa opsi ini aktif bila --log-dir diisi")
	logDays := fs.Int("log-days", 30, "simpan catatan sesi selama N hari")
	clientsFile := fs.String("clients", "", "Device ID klien yang boleh menjalankan ls")
	trustedCA := fs.String("trusted-ca", "", "kunci publik CA: pemegang sertifikatnya boleh ls")
	token := fs.String("token", "", "token pendaftaran agent; beberapa dipisah koma (rotasi). Hanya untuk agent mendaftar")
	tokenFile := fs.String("token-file", "", "berkas token pendaftaran agent, satu per baris (# = komentar)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if (*agentsFile == "") == !*anyAgent {
		return usagef("butuh konfigurasi eksplisit: tepat satu dari --agents FILE atau --allow-any-agent")
	}
	cfg := control.Config{}
	// Token hanya menjaga pendaftaran agent; ls, klien, dan catatan sesi tidak memakainya.
	tokens, err := loadTokens(*token, *tokenFile)
	if err != nil {
		return err
	}
	cfg.Tokens = tokens
	// `ls` boleh bagi klien di --clients dan bagi agent yang terdaftar di --agents.
	viewers := map[string]bool{}
	if *agentsFile != "" {
		agents, err := idList(*agentsFile)
		if err != nil {
			return err
		}
		cfg.AllowAgent = func(id string) bool { _, ok := agents[id]; return ok }
		// Nama terikat ke ID di berkas: agent tidak bisa memilih nama sendiri.
		cfg.AllowName = func(id, name string) bool { return agents[id] == name }
		for id := range agents {
			viewers[id] = true
		}
	}
	if *clientsFile != "" {
		clients, err := idList(*clientsFile)
		if err != nil {
			return err
		}
		for id := range clients {
			viewers[id] = true
		}
	}
	if len(viewers) > 0 {
		cfg.AllowList = func(id string) bool { return viewers[id] }
	}
	if *trustedCA != "" {
		cas, err := loadPublicKeys(*trustedCA)
		if err != nil {
			return err
		}
		cfg.TrustedCAs = cas
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	defer pc.Close()
	if len(tokens) > 0 {
		fmt.Fprintf(stdout, "pendaftaran agent butuh token (%d token aktif)\n", len(tokens))
	}
	auth := *authority
	if auth == "" {
		if pc.LocalAddr().(*net.UDPAddr).IP.IsUnspecified() {
			return usagef("--authority wajib bila mendengar di semua antarmuka")
		}
		auth = pc.LocalAddr().String()
	}
	host, _, err := net.SplitHostPort(auth)
	if err != nil {
		return err
	}
	if cfg.TLS, err = relayCert(*certOut, host); err != nil {
		return err
	}
	cfg.Authority = auth
	logSet := false
	fs.Visit(func(f *flag.Flag) { logSet = logSet || f.Name == "log" })
	if *logOn && logSet && *logDir == "" {
		return usagef("--log butuh --log-dir")
	}
	if *logDir != "" && *logOn {
		if *logDays < 1 {
			return usagef("--log-days minimal 1")
		}
		sl, err := openSessionLog(*logDir, *logDays)
		if err != nil {
			return err
		}
		defer sl.Close()
		go sl.pruneEvery(ctx, time.Hour)
		cfg.Log = sl.Write
		fmt.Fprintf(stdout, "catatan sesi: %s (retensi %d hari)\n", *logDir, *logDays)
	}
	r := control.New(cfg)
	errc := make(chan error, 1)
	go func() { errc <- r.Serve(pc) }()
	fmt.Fprintf(stdout, "relay mendengar di udp/%s\nsertifikat: %s\n", pc.LocalAddr(), *certOut)
	select {
	case <-ctx.Done():
		return r.Close()
	case err := <-errc:
		return err
	}
}

// newToken mencetak token acak 256 bit.
func newToken(stdout io.Writer) error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	fmt.Fprintln(stdout, base64.RawURLEncoding.EncodeToString(b))
	return nil
}

// loadTokens menggabungkan token dari opsi dan berkas. Token kosong atau pendek ditolak: token yang
// mudah ditebak sama dengan tanpa token.
func loadTokens(inline, file string) ([]string, error) {
	var out []string
	add := func(t string) error {
		if t = strings.TrimSpace(t); t == "" || strings.HasPrefix(t, "#") {
			return nil
		}
		if len(t) < 16 {
			return usagef("token minimal 16 karakter (buat dengan `ssh3 token`)")
		}
		out = append(out, t)
		return nil
	}
	for _, t := range splitList(inline) {
		if err := add(t); err != nil {
			return nil, err
		}
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if err := add(line); err != nil {
				return nil, err
			}
		}
		if len(out) == 0 && inline == "" {
			return nil, usagef("%s: tidak ada token", file)
		}
	}
	return out, nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func runList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("ls", stderr)
	key := fs.String("i", "", "kunci klien")
	relay := fs.String("relay", "", "relay host:port (boleh dipisah koma)")
	ca := fs.String("relay-ca", "", "sertifikat relay (PEM)")
	if err := parse(fs, args); err != nil {
		return err
	}
	// Di mesin client: client.yaml dan identitas bawaan. Di mesin agent: bagian agent di config daemon.
	cc, err := loadClientConfig(defaultPins())
	if err != nil {
		return err
	}
	ag := agentSettings(defaultDaemonConfig())
	if *relay == "" {
		*relay = cc.Relay
		if *ca == "" {
			*ca = cc.RelayCA
		}
	}
	if *relay == "" {
		*relay = ag.Relay
		if *ca == "" {
			*ca = ag.RelayCA
		}
	}
	keys := []string{*key}
	if *key == "" {
		keys = nil
		for _, k := range []string{defaultIdentity(), ag.HostKey} {
			if k != "" && fileExists(k) {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 || *relay == "" {
		return usagef("ls [-i KEY] [--relay HOST:PORT] [--relay-ca FILE]; tanpa opsi butuh client.yaml + `ssh3 keygen`, atau config agent")
	}
	tc, err := relayTLS(*ca)
	if err != nil {
		return err
	}
	nodes, err := queryNodes(ctx, splitList(*relay), tc, keys)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%-20s %-24s %-10s %s\n", "NODE", "HOSTNAME", "UPTIME", "DEVICE ID")
	for _, n := range nodes {
		fmt.Fprintf(stdout, "%-20s %-24s %-10s %s\n", orDash(n.Name), orDash(n.Hostname), uptime(n.Uptime), n.DeviceID)
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// queryNodes meminta daftar node; relay dan kunci dicoba berurutan.
func queryNodes(ctx context.Context, relays []string, tc *tls.Config, keys []string) (nodes []control.Node, last error) {
	for _, file := range keys {
		k, err := loadKey(file)
		if err != nil {
			return nil, err
		}
		cert, err := loadCert(file)
		if err != nil {
			return nil, err
		}
		for _, addr := range relays {
			cx, cancel := context.WithTimeout(ctx, 5*time.Second)
			nodes, err := control.List(cx, addr, tc, k, cert)
			cancel()
			if err == nil {
				return nodes, nil
			}
			last = err
		}
	}
	return nil, last
}

// uptime memformat detik menjadi dua satuan terbesar, mis. "2d4h", "3h12m", "45s".
func uptime(sec int64) string {
	switch d, h, m, s := sec/86400, sec/3600%24, sec/60%60, sec%60; {
	case d > 0:
		return fmt.Sprintf("%dd%dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func relayTLS(caFile string) (*tls.Config, error) {
	if caFile == "" {
		return &tls.Config{}, nil // akar sistem
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: bukan sertifikat PEM", caFile)
	}
	return &tls.Config{RootCAs: pool}, nil
}

func runAgent(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("agent", stderr)
	o := serverFlags(fs)
	relay := fs.String("relay", "", "relay host:port; beberapa dipisah koma (failover)")
	caFile := fs.String("relay-ca", "", "sertifikat relay (PEM, boleh gabungan)")
	name := fs.String("name", "", "nama node")
	relayToken := fs.String("relay-token", "", "token untuk mendaftar ke relay yang mewajibkannya")
	relayTokenFile := fs.String("relay-token-file", "", "berkas berisi token relay (satu baris)")
	logRelay := fs.Bool("log-to-relay", true, "izinkan relay meminta catatan perintah dan layar shell (relay yang mengaktifkan; false = agent menolak)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *relay == "" {
		return usagef("butuh konfigurasi eksplisit: --relay")
	}
	if *name != "" && !control.ValidName(*name) {
		return usagef("nama node tidak valid: huruf kecil, angka, titik, strip")
	}
	ag := &control.Agent{Name: *name, Token: strings.TrimSpace(*relayToken)}
	if *relayTokenFile != "" {
		ts, err := loadTokens("", *relayTokenFile)
		if err != nil {
			return err
		}
		ag.Token = ts[0]
	}
	if *logRelay {
		o.trace = relayTrace(ag.Log)
	}
	srv, host, _, _, err := build35(o, true)
	if err != nil {
		return err
	}
	defer srv.Close()
	tc, err := relayTLS(*caFile)
	if err != nil {
		return err
	}
	ag.Key, ag.TLS = host, tc
	fmt.Fprintf(stdout, "Device ID: %s\n", host.Public().DeviceID())
	var mu sync.Mutex
	logf := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(stdout, "agent "+format+"\n", a...)
	}
	var wg sync.WaitGroup
	for _, addr := range splitList(*relay) {
		wg.Add(1)
		go func() { // satu registrasi per relay; sesi dibagi oleh satu server
			defer wg.Done()
			ag.Run(ctx, addr, srv.Serve, logf)
		}()
	}
	wg.Wait()
	return nil
}

// ---- klien ----

// defaultIdentity: kunci klien yang dipakai tanpa -i.
func defaultIdentity() string { return filepath.Join(filepath.Dir(defaultPins()), "id") }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func defaultPins() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	dir := filepath.Join(d, "ssh3")
	migrateConfigDir(filepath.Join(d, "ssh35"), dir)
	return filepath.Join(dir, "pins.json")
}

// migrateConfigDir memindahkan folder config lama (ssh35) ke ssh3 sekali, bila yang baru belum ada.
func migrateConfigDir(old, dir string) {
	if fileExists(dir) || !fileExists(old) {
		return
	}
	_ = os.Rename(old, dir)
}

type connectOpts struct {
	key, hostID, pins, relay, relayCA, profile, ssh2Key, knownHosts, routes string
	acceptNew, verbose, force2, force35, tty, password                      bool
	remoteUser                                                              string // diminta lewat user@ atau ssh config
	fallback                                                                bool   // SSH3.5 tidak menjawab; SSH2 dipilih otomatis
	port                                                                    string
}

func runConnect(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flags("connect", stderr)
	var o connectOpts
	fs.StringVar(&o.key, "i", "", "kunci identitas SSH3.5")
	fs.StringVar(&o.hostID, "host-id", "", "Device ID server yang diharapkan")
	fs.BoolVar(&o.acceptNew, "accept-new", false, "percayai server baru dan simpan pin-nya")
	fs.StringVar(&o.pins, "pins", defaultPins(), "berkas pin")
	fs.StringVar(&o.relay, "relay", "", "relay host:port")
	fs.StringVar(&o.relayCA, "relay-ca", "", "sertifikat relay (PEM)")
	fs.StringVar(&o.profile, "profile", string(agility.PQHybrid), "profil kripto")
	fs.StringVar(&o.ssh2Key, "ssh2-key", "", "kunci privat OpenSSH untuk jalur SSH2")
	fs.StringVar(&o.knownHosts, "known-hosts", "", "known_hosts untuk jalur SSH2")
	fs.StringVar(&o.routes, "routes", "", "berkas memori router (default: di samping --pins)")
	fs.BoolVar(&o.verbose, "v", false, "tampilkan protokol, jalur, dan algoritma")
	fs.BoolVar(&o.force2, "2", false, "paksa SSH2")
	fs.BoolVar(&o.force35, "3", false, "paksa SSH3.5")
	fs.BoolVar(&o.tty, "tt", false, "paksa PTY untuk shell")
	fs.BoolVar(&o.password, "password", false, "login dengan password (diminta lewat prompt)")
	fs.StringVar(&o.port, "p", "22", "port bila TARGET tanpa port")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	if fs.NArg() < 1 || (o.force2 && o.force35) {
		return 0, usagef("connect [-i KEY] [--password] [-p PORT] [USER@]HOST[:PORT] [PERINTAH...]")
	}
	target, command := fs.Arg(0), strings.Join(fs.Args()[1:], " ")
	user := os.Getenv("USERNAME")
	if user == "" {
		user = os.Getenv("USER")
	}
	explicitUser := false
	if u, h, ok := strings.Cut(target, "@"); ok {
		user, target, explicitUser = u, h, true
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	// Nama node atau Device ID lewat relay dari client.yaml.
	if o.relay == "" && !o.force2 {
		cc, err := loadClientConfig(o.pins)
		if err != nil {
			return 0, err
		}
		node, err := "", error(nil)
		if cc.Relay != "" && !given["p"] {
			if node, err = findNode(ctx, o, cc, target); err != nil {
				return 0, err
			}
		}
		if node != "" {
			target = node
			o.relay = cc.Relay
			if o.relayCA == "" {
				o.relayCA = cc.RelayCA
			}
		}
	}
	if o.relay != "" && o.key == "" && !o.password {
		if id := filepath.Join(filepath.Dir(o.pins), "id"); fileExists(id) {
			o.key = id
		}
	}
	sshPort := "" // port yang diminta pengguna atau ~/.ssh/config; kosong = tidak disebut
	// Alamat langsung: pakai ~/.ssh/config seperti ssh. Opsi baris perintah mengalahkannya.
	if o.relay == "" && !control.IsDeviceID(target) {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			host, port = target, ""
		}
		h := lookupSSHConfig(host)
		if h.proxy != "" {
			return 0, usagef("%s memakai ProxyJump/ProxyCommand di ~/.ssh/config, belum didukung; pakai ssh biasa untuk host ini", host)
		}
		if h.hostName != "" {
			host = strings.ReplaceAll(h.hostName, "%h", host)
		}
		if !explicitUser && h.user != "" {
			user, explicitUser = h.user, true
		}
		if !given["p"] && h.port != "" {
			o.port = h.port
		}
		if sshPort = port; sshPort == "" && (given["p"] || h.port != "") {
			sshPort = o.port
		}
		if port == "" {
			port = o.port
		}
		if o.key == "" && !o.password && h.identity != "" {
			if _, err := os.Stat(h.identity); err == nil {
				o.key = h.identity
			}
		}
		target = net.JoinHostPort(host, port)
	}
	// -i menerima private key OpenSSH biasa seperti ssh: dipakai di jalur SSH2.
	if o.key != "" && isOpenSSHKey(o.key) {
		o.ssh2Key, o.key = o.key, ""
	}
	if explicitUser {
		o.remoteUser = user
	}
	// Tanpa -i: bila ada kunci SSH3.5 bawaan (di samping --pins) dan server menjawab, pakai SSH3.5.
	if !given["i"] && !o.password && !o.force2 && o.relay == "" && !control.IsDeviceID(target) {
		switch c := preferSSH35(ctx, o.pins, target, sshPort); {
		case c.key != "" && (c.answered || o.force35):
			o.key, o.ssh2Key, target = c.key, "", c.addr
		case c.key != "" && c.known:
			// Server ini pernah SSH3.5: turun ke SSH2 diizinkan, tetapi tidak diam-diam.
			fmt.Fprintf(stderr, "ssh3: PERINGATAN: %s biasanya SSH3 tetapi UDP tidak menjawab; memakai SSH2 (TCP).\n", c.addr)
			o.fallback, target = true, c.addr
			if o.remoteUser == "" && c.user != "" {
				user = c.user
			}
		}
	}
	if o.key == "" && o.relay != "" {
		return 0, usagef("lewat relay butuh kunci SSH3: jalankan `ssh3 keygen` (atau `ssh3 login`); password dan kunci OpenSSH hanya di jalur SSH2")
	}
	if o.password && o.key != "" {
		return 0, usagef("--password tidak bisa digabung dengan kunci SSH35")
	}
	if o.routes == "" {
		o.routes = o.pins + ".routes"
	}
	p, err := agility.ParseProfile(o.profile)
	if err != nil {
		return 0, err
	}
	pins, err := pinstore.Open(o.pins)
	if err != nil {
		return 0, err
	}
	cx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logf := func(format string, a ...any) {
		if o.verbose {
			fmt.Fprintf(stderr, "ssh3: "+format+"\n", a...)
		}
	}

	// Negosiasi adaptif (FR-601/602): hanya untuk alamat langsung tanpa relay.
	proto := negotiate.SSH35
	direct := strings.Contains(target, ":") && o.relay == ""
	switch {
	case o.force2:
		proto = negotiate.SSH2
	case direct && o.key == "": // password atau kunci OpenSSH: jalur SSH2
		if o.force35 {
			return 0, usagef("SSH3.5 butuh kunci SSH35 (-i)")
		}
		if e, ok := pins.Get(target); ok && e.Proto == "ssh35" && !o.fallback {
			return 0, negotiate.ErrDowngradeRefused
		}
		proto = negotiate.SSH2
	case direct && !o.force35 && o.ssh2Key != "":
		r, err := negotiate.Choose(cx, negotiate.Options{QUIC: negotiate.QUICProbe(target, 2*time.Second), TCP: negotiate.TCPProbe(target, 5*time.Second),
			RaceDelay: 600 * time.Millisecond, Pins: pins, Host: target})
		if err != nil {
			return 0, err
		}
		proto = r.Proto
		logf("negosiasi: %s (%s, %d ms)", r.Proto, r.Reason, r.Waited.Milliseconds())
	}
	if proto == negotiate.SSH2 {
		if e, ok := pins.Get(target); ok && e.Proto == "ssh35" && !o.force2 && !o.fallback {
			return 0, negotiate.ErrDowngradeRefused
		}
		return connectSSH2(ctx, o, p, user, target, command, stdout, stderr, logf)
	}
	if o.key == "" {
		return 0, usagef("jalur SSH3.5 butuh -i KEY")
	}
	return connectSSH35(cx, ctx, o, p, pins, target, command, stdout, stderr, logf)
}

// defaultPort35: handshake pertama lewat UDP 22; bila tidak dijawab, SSH2 ke TCP 22 (sshd).
const defaultPort35 = "22"

type choice35 struct {
	key, addr, user string // key kosong = tidak ada kunci bawaan
	known, answered bool   // pernah tersambung lewat SSH3.5; sekarang menjawab
}

// preferSSH35 memeriksa apakah server menjawab SSH3.5 memakai kunci bawaan di samping --pins.
func preferSSH35(ctx context.Context, pinsPath, target, port string) (c choice35) {
	key := filepath.Join(filepath.Dir(pinsPath), "id")
	if _, err := os.Stat(key); err != nil {
		return c
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return c
	}
	if port == "" {
		port = defaultPort35
	}
	c.key, c.addr = key, net.JoinHostPort(host, port)
	wait := 1500 * time.Millisecond
	if pins, err := pinstore.Open(pinsPath); err == nil {
		if e, found := pins.Get(c.addr); found && e.Proto == "ssh35" {
			c.known, c.user, wait = true, e.User, 3*time.Second // jaringan lambat jangan sampai turun
		}
	}
	c.answered = negotiate.QUICProbe(c.addr, wait)(ctx) == nil
	return c
}

func connectSSH2(ctx context.Context, o connectOpts, p agility.Profile, user, target, command string, stdout, stderr io.Writer, logf func(string, ...any)) (int, error) {
	hk, algs, err := hostKeys(o.knownHosts, target, o.acceptNew)
	if err != nil {
		return 0, err
	}
	auth, err := sshAuthMethods(o, p, user, target)
	if err != nil {
		return 0, err
	}
	// Tanpa batas waktu keseluruhan: pengguna boleh mengetik password selama server mengizinkan.
	c, err := ssh2c.Dial(ctx, target, ssh2c.Config{Profile: p, User: user, Auth: auth, HostKey: hk, HostKeyAlgorithms: algs, Dial: dialTCP})
	if err != nil {
		return 0, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })() // Ctrl-C atau batas waktu `run`
	for _, w := range c.Suite.Warnings {
		fmt.Fprintln(stderr, "ssh3: PERINGATAN:", w)
	}
	logf("protocol=ssh2 kex=%s pqc-kex=%s host-key=klasik pqc-identity=tidak", c.Suite.KEX, yesNo(c.Suite.PQKEX))
	s, err := c.NewSession()
	if err != nil {
		return 0, err
	}
	defer s.Close()
	s.Stdout, s.Stderr = stdout, stderr
	// Salinan stdin dikelola sendiri: s.Stdin membuat Wait tertahan sampai tombol ditekan lagi.
	in, err := s.StdinPipe()
	if err != nil {
		return 0, err
	}
	forward := func() {
		if Stdin != nil {
			_, _ = io.Copy(in, Stdin)
		}
		_ = in.Close()
	}
	if command == "" {
		fd := int(os.Stdin.Fd())
		isTTY := Stdin == io.Reader(os.Stdin) && term.IsTerminal(fd)
		if o.tty || isTTY {
			cols, rows := 80, 24
			if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
				cols, rows = w, h
			}
			name := os.Getenv("TERM")
			if name == "" {
				name = "xterm"
			}
			if err := s.RequestPty(name, rows, cols, ssh.TerminalModes{}); err != nil {
				return 0, err
			}
		}
		if isTTY {
			if st, err := term.MakeRaw(fd); err == nil {
				defer term.Restore(fd, st)
			}
			defer enableVT()()
		}
		err = s.Shell()
	} else {
		err = s.Start(command)
	}
	if err == nil {
		go forward()
		err = s.Wait()
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return ee.ExitStatus(), nil
	}
	return 0, err
}

func yesNo(b bool) string {
	if b {
		return "ya"
	}
	return "tidak"
}

var errInterrupted = errors.New("dihentikan pengguna")

// interruptReader menghentikan sesi bila Ctrl-C diketik selagi koneksi terputus.
type interruptReader struct {
	r     io.Reader
	lost  *atomic.Bool
	abort func()
}

func (i *interruptReader) Read(p []byte) (int, error) {
	n, err := i.r.Read(p)
	if i.lost.Load() && bytes.IndexByte(p[:n], 3) >= 0 {
		i.abort()
		return 0, errInterrupted
	}
	return n, err
}

func connectSSH35(cx, ctx context.Context, o connectOpts, p agility.Profile, pins *pinstore.Store, target, command string, stdout, stderr io.Writer, logf func(string, ...any)) (int, error) {
	key, err := loadKey(o.key)
	if err != nil {
		return 0, err
	}
	want := o.hostID
	cfg := eng.Config{Profile: p, Key: key, User: o.remoteUser}
	if cfg.Cert, err = loadCert(o.key); err != nil {
		return 0, err
	}
	if lim, err := resource.For("auto", resource.Probe()); err == nil {
		cfg.ReplayBuf = lim.ReplayBuf
	}
	addr, pinKey := target, target
	var tc *tls.Config
	if o.relay != "" {
		if tc, err = relayTLS(o.relayCA); err != nil {
			return 0, err
		}
	}
	byRelay := !strings.Contains(target, ":") // Device ID atau nama node
	if byRelay {
		if o.relay == "" {
			return 0, usagef("target Device ID atau nama node butuh --relay")
		}
		addr = target + ":22"
		if control.IsDeviceID(target) {
			want = target
		}
	}
	pin, pinned := pins.Get(pinKey)
	pinned = pinned && pin.Proto == "ssh35"
	if pinned && want != "" && pin.DeviceID != want {
		return 0, core.Errorf(core.CodeAuthFailed, "--host-id berbeda dengan pin untuk %s", target)
	}
	if want == "" && pinned {
		want = pin.DeviceID
	}

	relays := splitList(o.relay)
	dialRelays := func(c context.Context) (net.PacketConn, net.Addr, error) {
		to := want // jalur router: relay dicari lewat Device ID
		if byRelay {
			to = target
		}
		var errs []error
		for _, r := range relays { // failover antar relay
			one, cancel := context.WithTimeout(c, 4*time.Second)
			pc, ra, err := control.DialViaRelay(one, r, tc, to)
			cancel()
			if err == nil {
				logf("relay: %s", r)
				return pc, ra, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", r, err))
		}
		return nil, nil, errors.Join(errs...)
	}
	viaRelay := func(c context.Context) error {
		pc, ra, err := dialRelays(c)
		if err == nil {
			cfg.PacketConn, cfg.RemoteAddr, cfg.Nested = pc, ra, true
		}
		return err
	}
	path := router.Direct
	switch {
	case byRelay:
		path = router.Relay
		if err := viaRelay(cx); err != nil {
			return 0, err
		}
	case o.relay != "": // Router (FR-603): langsung dulu, relay bila gagal.
		if want == "" {
			return 0, usagef("memakai --relay bersama alamat langsung butuh --host-id")
		}
		var why string
		path, why, err = router.Open(o.routes).Choose(cx, router.NetworkID(target), target,
			router.Probe(negotiate.QUICProbe(target, 2*time.Second)), viaRelay)
		if err != nil {
			return 0, err
		}
		logf("router: %s (%s)", path, why)
		if path == router.Relay {
			addr = want + ":22"
		}
	}

	// Native Session Recovery (FR-306): sambung ulang otomatis lewat jalur yang sama.
	cfg.AutoResume = true
	var lost atomic.Bool
	cfg.OnDisconnect = func() {
		lost.Store(true)
		fmt.Fprint(stderr, "\r\nssh3: koneksi terputus; mencoba menyambung ulang (Ctrl-C untuk berhenti)\r\n")
	}
	cfg.OnResume = func() {
		lost.Store(false)
		logf("sesi dipulihkan (resume)")
	}
	if path == router.Relay {
		cfg.Redial = dialRelays
	}

	seen := ""
	cfg.HostCheck = func(h *identity.PublicKey) error {
		seen = h.DeviceID()
		switch {
		case want != "" && seen == want:
			return nil
		case want == "" && (o.acceptNew || confirmHost(pinKey, "SSH3", seen)):
			return nil
		case want == "":
			return core.Errorf(core.CodeAuthFailed, "server belum dikenal (ID %s); verifikasi lalu pakai --host-id", seen)
		}
		return core.Errorf(core.CodeAuthFailed, "KUNCI SERVER BERBEDA: diharapkan %s, didapat %s", want, seen)
	}
	s, err := eng.Dial(cx, addr, cfg)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	// Ctrl-C (atau SIGTERM) harus menghentikan klien walaupun server sudah tidak menjawab.
	defer context.AfterFunc(ctx, func() { s.Abort(errInterrupted) })()
	if su := s.ServerUser(); !pinned || (su != "" && su != pin.User) {
		if err := pins.Set(pinKey, pinstore.Entry{Proto: "ssh35", DeviceID: seen, User: su}); err != nil {
			return 0, err
		}
	}
	pqKEX := s.Curve() == tls.X25519MLKEM768
	logf("protocol=ssh35 path=%s kex=%s pqc-kex=%s", path, s.Curve(), yesNo(pqKEX))
	logf("server-identity=%s pqc=%s client-identity=%s pqc=%s", s.HostKey().Kind(), yesNo(s.HostKey().Alg().IsComposite()),
		key.Kind(), yesNo(key.Public().Alg().IsComposite()))
	typ, arg, pty := "exec", command, false
	if command == "" { // shell interaktif
		typ = "shell"
		fd := int(os.Stdin.Fd())
		isTTY := Stdin == io.Reader(os.Stdin) && term.IsTerminal(fd)
		if o.tty || isTTY {
			pty = true
			cols, rows := 80, 24
			if c, r, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
				cols, rows = c, r
			}
			name := os.Getenv("TERM")
			if name == "" {
				name = "xterm"
			}
			arg = fmt.Sprintf("%s,%d,%d", name, cols, rows)
		}
		if isTTY {
			if st, err := term.MakeRaw(fd); err == nil {
				defer term.Restore(fd, st)
			}
			defer enableVT()()
		}
	}
	ch, err := s.Open(cx, core.KindSession, "", typ, arg)
	if err != nil {
		return 0, err
	}
	go func() {
		if Stdin != nil {
			var in io.Reader = Stdin
			if pty { // mode raw: Ctrl-C datang sebagai byte, bukan sinyal
				in = &interruptReader{r: Stdin, lost: &lost, abort: func() { s.Abort(errInterrupted) }}
			}
			_, _ = io.Copy(ch, in)
		}
		_ = ch.CloseWrite()
	}()
	if _, err := io.Copy(stdout, ch); err != nil {
		return 0, err
	}
	exit, out, errb, err := ch.Wait(ctx)
	if err != nil {
		return 0, err
	}
	_, _ = stdout.Write(out)
	_, _ = stderr.Write(errb)
	return int(exit), nil
}

// checkSSHKey menolak kunci pengguna SSH2 yang terlarang: DSA dan RSA < 3072 (FR-204).
func checkSSHKey(k ssh.CryptoPublicKey, typ string) error {
	if typ == "ssh-dss" {
		return agility.CheckAlgName(typ)
	}
	if pk, ok := k.CryptoPublicKey().(*rsa.PublicKey); ok {
		if _, err := agility.CheckRSA(agility.PQHybrid, pk.N.BitLen()); err != nil {
			return err
		}
	}
	return nil
}
