package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/ca/caserver"
	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/login"
	"github.com/adisaputra10/ssh3/internal/sso"
)

// loadPublicKeys membaca baris "ssh35-pub ..." (mis. kunci publik CA).
func loadPublicKeys(path string) ([]*identity.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*identity.PublicKey
	for _, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := identity.ParseAuthorized(line)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no key", path)
	}
	return out, nil
}

// loadCert memuat KEY.cert bila ada; sertifikat kedaluwarsa ditolak dengan petunjuk.
func loadCert(keyFile string) ([]byte, error) {
	b, err := os.ReadFile(keyFile + ".cert")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := ca.Parse(b)
	if err != nil {
		return nil, err
	}
	if time.Now().After(time.Unix(c.NotAfter, 0)) {
		return nil, fmt.Errorf("certificate %s.cert has expired; run `ssh3 login` again", keyFile)
	}
	return b, nil
}

func defaultLoginKey() string {
	return filepath.Join(filepath.Dir(defaultPins()), "sso", "id")
}

// openBrowser diganti di uji.
var openBrowser = func(u string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		return exec.Command("open", u).Start()
	}
	return exec.Command("xdg-open", u).Start()
}

func runLogin(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("login", stderr)
	issuer := fs.String("issuer", "", "URL issuer OIDC")
	clientID := fs.String("client-id", "", "client ID OIDC")
	caURL := fs.String("ca-url", "", "URL CA (https)")
	caCert := fs.String("ca-cert", "", "CA TLS certificate (PEM)")
	flow := fs.String("flow", "device", "device (no local browser) or pkce (browser)")
	noBrowser := fs.Bool("no-browser", false, "pkce: do not open the browser automatically")
	out := fs.String("out", defaultLoginKey(), "key file produced by login (certificate in FILE.cert)")
	ttl := fs.Duration("ttl", 0, "requested certificate lifetime (max 12h)")
	scopes := fs.String("scopes", "", "OIDC scopes, space-separated")
	config := fs.String("config", "", "YAML config file (default: <user config>/ssh3/login.yaml)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *config == "" {
		*config = defaultConfig("login")
	}
	var clientSecret string
	if err := applyConfig(fs, *config, map[string]*string{"client-secret": &clientSecret}); err != nil {
		return err
	}
	if env := os.Getenv("SSH35_OIDC_CLIENT_SECRET"); env != "" {
		clientSecret = env
	}
	if *issuer == "" || *clientID == "" || *caURL == "" {
		return usagef("login [--config F] --issuer URL --client-id ID --ca-url https://... [--flow device|pkce]")
	}
	caTLS, err := relayTLS(*caCert)
	if err != nil {
		return err
	}
	p, err := login.Discover(ctx, nil, *issuer)
	if err != nil {
		return err
	}
	o := login.Options{Provider: p, ClientID: *clientID, ClientSecret: clientSecret, Scopes: strings.Fields(*scopes),
		Prompt: func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) }}
	var token string
	switch *flow {
	case "device":
		token, err = login.Device(ctx, o)
	case "pkce":
		if !*noBrowser {
			o.OpenBrowser = openBrowser
		}
		token, err = login.PKCE(ctx, o)
	default:
		return usagef("--flow must be device or pkce")
	}
	if err != nil {
		return err
	}
	// Kunci baru di setiap login: sertifikat lama tidak bisa dipakai dengan kunci ini.
	key, err := identity.Generate(identity.KindMLDSA65Ed25519)
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: caTLS}}
	cert, err := login.Certificate(ctx, hc, *caURL, token, key, *ttl)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	for name, data := range map[string][]byte{*out: key.MarshalPrivate(), *out + ".cert": cert.Marshal()} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "logged in as %s\ncertificate valid until %s\nkey: %s\n", cert.Subject,
		time.Unix(cert.NotAfter, 0).Local().Format(time.RFC3339), *out)
	return nil
}

func runCA(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("ca", stderr)
	keyFile := fs.String("key", "", "CA key (ssh3 keygen)")
	issuer := fs.String("issuer", "", "URL issuer OIDC")
	clientID := fs.String("client-id", "", "accepted audience")
	emails := fs.String("allow-email", "", "allowed emails (comma-separated)")
	domains := fs.String("allow-domain", "", "allowed email domains (comma-separated)")
	groups := fs.String("allow-group", "", "allowed groups (comma-separated)")
	caps := fs.String("caps", "", "restrict capabilities, e.g. session,direct-tcpip (empty = all)")
	maxTTL := fs.Duration("ttl", 8*time.Hour, "certificate lifetime (max 12h)")
	listen := fs.String("listen", "127.0.0.1:4434", "HTTPS address")
	certOut := fs.String("cert-out", "ca-tls.pem", "CA TLS certificate (reused if present)")
	config := fs.String("config", "", "YAML config file")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := applyConfig(fs, *config, nil); err != nil {
		return err
	}
	if *keyFile == "" || *issuer == "" || *clientID == "" {
		return usagef("explicit configuration required: --key, --issuer, --client-id, and at least one --allow-*")
	}
	rules := caserver.Rules{Emails: splitList(*emails), Domains: splitList(*domains), Groups: splitList(*groups)}
	for _, k := range splitList(*caps) {
		rules.Kinds = append(rules.Kinds, core.ChannelKind(k))
	}
	policy, err := rules.Policy()
	if err != nil {
		return usagef("%v", err)
	}
	key, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	p, err := login.Discover(ctx, nil, *issuer)
	if err != nil {
		return err
	}
	authority := &ca.CA{Key: key, Policy: policy, TTL: *maxTTL, Verifier: &sso.Verifier{Issuer: p.Issuer, Audience: *clientID, JWKSURL: p.JWKSURL}}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	tlsConf, err := relayCert(*certOut, host)
	if err != nil {
		return err
	}
	tlsConf.MinVersion = tls.VersionTLS13
	srv := &http.Server{TLSConfig: tlsConf, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second,
		Handler: caserver.Handler(authority, func(user, keyID string, err error) {
			if err != nil {
				fmt.Fprintf(stdout, "refused key=%s: %v\n", keyID, err)
				return
			}
			fmt.Fprintf(stdout, "terbit user=%s key=%s\n", user, keyID)
		})}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	fmt.Fprintf(stdout, "CA listening on https://%s\nTLS certificate: %s\nCA public key: %s\n", ln.Addr(), *certOut, key.Public().MarshalAuthorized())
	select {
	case <-ctx.Done():
		return srv.Close()
	case err := <-errc:
		return err
	}
}
