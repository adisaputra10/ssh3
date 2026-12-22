// Package login adalah klien OIDC untuk `ssh35 login`: device flow (tanpa browser lokal) dan
// authorization code + PKCE dengan redirect loopback, lalu penukaran ID token ke CA.
//
// Requirement: FR-401, FR-403.
package login

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/ca/caserver"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
)

// Provider adalah hasil discovery OIDC.
type Provider struct {
	Issuer    string `json:"issuer"`
	AuthURL   string `json:"authorization_endpoint"`
	TokenURL  string `json:"token_endpoint"`
	DeviceURL string `json:"device_authorization_endpoint"`
	JWKSURL   string `json:"jwks_uri"`
}

// SecureURL mewajibkan https; http hanya untuk loopback (pengembangan).
func SecureURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	h := u.Hostname()
	if u.Scheme == "http" && (h == "localhost" || net.ParseIP(h).IsLoopback()) {
		return nil
	}
	return fmt.Errorf("login: %q must be https", raw)
}

func client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 20 * time.Second}
}

// Discover mengambil /.well-known/openid-configuration dan memastikan issuer cocok.
func Discover(ctx context.Context, hc *http.Client, issuer string) (*Provider, error) {
	if err := SecureURL(issuer); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client(hc).Do(req)
	if err != nil {
		return nil, fmt.Errorf("login: discovery: %w", err)
	}
	defer resp.Body.Close()
	var p Provider
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("login: discovery: %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p); err != nil {
		return nil, fmt.Errorf("login: discovery: %w", err)
	}
	if p.Issuer != issuer {
		return nil, fmt.Errorf("login: issuer discovery %q does not match %q", p.Issuer, issuer)
	}
	for _, u := range []string{p.AuthURL, p.TokenURL, p.JWKSURL, p.DeviceURL} {
		if u != "" {
			if err := SecureURL(u); err != nil {
				return nil, err
			}
		}
	}
	return &p, nil
}

// Options untuk satu login.
type Options struct {
	Provider     *Provider
	ClientID     string
	ClientSecret string // opsional (sebagian IdP mewajibkannya)
	Scopes       []string
	HTTP         *http.Client
	// Prompt menampilkan instruksi ke pengguna.
	Prompt func(format string, a ...any)
	// OpenBrowser dipakai alur PKCE; nil = hanya tampilkan URL.
	OpenBrowser func(url string) error
	// PollInterval minimum untuk device flow (uji); 0 = ikut server.
	PollInterval time.Duration
}

func (o Options) scopes() string {
	if len(o.Scopes) == 0 {
		return "openid email profile groups"
	}
	return strings.Join(o.Scopes, " ")
}

type tokenResp struct {
	IDToken string `json:"id_token"`
	Error   string `json:"error"`
	Desc    string `json:"error_description"`
}

func (o Options) post(ctx context.Context, endpoint string, form url.Values, out any) (int, error) {
	form.Set("client_id", o.ClientID)
	if o.ClientSecret != "" {
		form.Set("client_secret", o.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client(o.HTTP).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("login: invalid IdP response (%s)", resp.Status)
	}
	return resp.StatusCode, nil
}

// Device menjalankan OAuth 2.0 Device Authorization Grant (RFC 8628) dan mengembalikan ID token.
func Device(ctx context.Context, o Options) (string, error) {
	if o.Provider.DeviceURL == "" {
		return "", errors.New("login: the IdP does not support the device flow; use --flow pkce")
	}
	var d struct {
		DeviceCode  string `json:"device_code"`
		UserCode    string `json:"user_code"`
		URI         string `json:"verification_uri"`
		URIComplete string `json:"verification_uri_complete"`
		ExpiresIn   int    `json:"expires_in"`
		Interval    int    `json:"interval"`
		Error       string `json:"error"`
	}
	if _, err := o.post(ctx, o.Provider.DeviceURL, url.Values{"scope": {o.scopes()}}, &d); err != nil {
		return "", err
	}
	if d.Error != "" || d.DeviceCode == "" {
		return "", fmt.Errorf("login: the IdP refused the device flow: %s", d.Error)
	}
	o.Prompt("Open %s and enter the code %s", d.URI, d.UserCode)
	if d.URIComplete != "" {
		o.Prompt("or open directly: %s", d.URIComplete)
	}
	interval := time.Duration(max(d.Interval, 5)) * time.Second
	if o.PollInterval > 0 {
		interval = o.PollInterval
	}
	ttl := time.Duration(d.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return "", errors.New("login: timed out waiting for approval")
		case <-time.After(interval):
		}
		var t tokenResp
		if _, err := o.post(ctx, o.Provider.TokenURL, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {d.DeviceCode}}, &t); err != nil {
			return "", err
		}
		switch t.Error {
		case "":
			if t.IDToken == "" {
				return "", errors.New("login: the IdP did not send an id_token (openid scope?)")
			}
			return t.IDToken, nil
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		default:
			return "", fmt.Errorf("login: %s %s", t.Error, t.Desc)
		}
	}
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// PKCE menjalankan authorization code + PKCE (S256) dengan redirect ke 127.0.0.1.
func PKCE(ctx context.Context, o Options) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	redirect := "http://" + ln.Addr().String() + "/callback"
	verifier, state, nonce := random(), random(), random()
	sum := sha256.Sum256([]byte(verifier))
	u, err := url.Parse(o.Provider.AuthURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": o.ClientID, "redirect_uri": redirect,
		"scope": o.scopes(), "state": state, "nonce": nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]),
		"code_challenge_method": "S256"} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	type result struct{ code, err string }
	got := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Permintaan tanpa state yang benar diabaikan (halaman lain tidak bisa menyuntik kode).
		if r.URL.Path != "/callback" || r.URL.Query().Get("state") != state {
			http.Error(w, "unknown request", http.StatusBadRequest)
			return
		}
		res := result{code: r.URL.Query().Get("code"), err: r.URL.Query().Get("error")}
		fmt.Fprintln(w, "Login complete. You can return to the terminal.")
		select {
		case got <- res:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		cx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(cx)
	}()
	o.Prompt("Open this URL to log in:\n%s", u.String())
	if o.OpenBrowser != nil {
		if err := o.OpenBrowser(u.String()); err != nil {
			o.Prompt("(the browser could not be opened automatically: %v)", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var res result
	select {
	case res = <-got:
	case <-ctx.Done():
		return "", errors.New("login: timed out waiting for the redirect")
	}
	if res.err != "" || res.code == "" {
		return "", fmt.Errorf("login: the IdP refused: %s", res.err)
	}
	var t tokenResp
	if _, err := o.post(ctx, o.Provider.TokenURL, url.Values{"grant_type": {"authorization_code"}, "code": {res.code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}}, &t); err != nil {
		return "", err
	}
	if t.Error != "" || t.IDToken == "" {
		return "", fmt.Errorf("login: code exchange failed: %s %s", t.Error, t.Desc)
	}
	if nonceOf(t.IDToken) != nonce {
		return "", errors.New("login: token nonce mismatch")
	}
	return t.IDToken, nil
}

func nonceOf(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Nonce
}

// Certificate menukar ID token dengan sertifikat di CA dan memeriksa bahwa sertifikat itu
// memang untuk kunci kita.
func Certificate(ctx context.Context, hc *http.Client, caURL, token string, key *identity.Key, ttl time.Duration) (*ca.Cert, error) {
	if err := SecureURL(caURL); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(caserver.Request{Token: token, PublicKey: base64.StdEncoding.EncodeToString(key.Public().Marshal()), TTL: int(ttl.Seconds())})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(caURL, "/")+caserver.Path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client(hc).Do(req)
	if err != nil {
		return nil, fmt.Errorf("login: CA: %w", err)
	}
	defer resp.Body.Close()
	var r caserver.Response
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("login: invalid CA response (%s)", resp.Status)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("login: the CA refused: %s", r.Error)
	}
	raw, err := base64.StdEncoding.DecodeString(r.Certificate)
	if err != nil {
		return nil, err
	}
	cert, err := ca.Parse(raw)
	if err != nil {
		return nil, err
	}
	if cert.KeyID != key.Public().DeviceID() {
		return nil, errors.New("login: the CA sent a certificate for another key")
	}
	return cert, nil
}
