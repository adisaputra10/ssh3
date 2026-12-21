package ca_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/ca"
	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/sso"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

var ctx = context.Background()

// idp adalah penyedia OIDC palsu: JWKS + penerbit token.
type idp struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string
}

func newIdP(t *testing.T) *idp {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{key: k, kid: "k1"}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": p.kid, "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *idp) token(t *testing.T, mut func(h, c map[string]any)) string {
	t.Helper()
	h := map[string]any{"alg": "RS256", "kid": p.kid, "typ": "JWT"}
	c := map[string]any{"iss": "https://idp.test", "aud": "ssh35", "sub": "adi", "email": "adi@example.test",
		"groups": []string{"ops"}, "exp": time.Now().Add(time.Hour).Unix()}
	if mut != nil {
		mut(h, c)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	signing := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	return signing + "." + b64(sig)
}

func (p *idp) verifier() *sso.Verifier {
	return &sso.Verifier{Issuer: "https://idp.test", Audience: "ssh35", JWKSURL: p.srv.URL}
}

func TestFR402_OIDCTokenVerification(t *testing.T) {
	p := newIdP(t)
	v := p.verifier()
	if c, err := v.Verify(ctx, p.token(t, nil)); err != nil || c.Subject != "adi" || c.Groups[0] != "ops" {
		t.Fatalf("%+v %v", c, err)
	}
	bad := map[string]func(h, c map[string]any){
		"kedaluwarsa":    func(h, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"audience salah": func(h, c map[string]any) { c["aud"] = "lain" },
		"issuer salah":   func(h, c map[string]any) { c["iss"] = "https://evil.test" },
		"alg none":       func(h, c map[string]any) { h["alg"] = "none" },
		"alg HS256":      func(h, c map[string]any) { h["alg"] = "HS256" },
		"kid asing":      func(h, c map[string]any) { h["kid"] = "zzz" },
		"tanpa sub":      func(h, c map[string]any) { delete(c, "sub") },
	}
	for name, mut := range bad {
		if _, err := v.Verify(ctx, p.token(t, mut)); err == nil {
			t.Errorf("%s: harus ditolak", name)
		}
	}
	// tanda tangan dari kunci lain
	other := newIdP(t)
	if _, err := v.Verify(ctx, other.token(t, nil)); err == nil {
		t.Error("tanda tangan kunci lain harus ditolak")
	}
	tok := p.token(t, nil)
	parts := strings.Split(tok, ".")
	if _, err := v.Verify(ctx, parts[0]+"."+parts[1]+"."+b64([]byte("palsu"))); err == nil {
		t.Error("tanda tangan palsu harus ditolak")
	}
}

func newCA(t *testing.T, p *idp) *ca.CA {
	t.Helper()
	k, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	return &ca.CA{Key: k, Verifier: p.verifier(), Policy: func(c *sso.Claims) ([]string, core.Capability, error) {
		for _, g := range c.Groups {
			if g == "ops" {
				return []string{"adi"}, core.Capability{Kinds: []core.ChannelKind{core.KindSession}}, nil
			}
		}
		return nil, core.Capability{}, errors.New("bukan anggota ops")
	}}
}

func TestFR402_CAIssuesShortLivedCertBoundToKey(t *testing.T) {
	p := newIdP(t)
	c := newCA(t, p)
	user, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	cert, err := c.Issue(ctx, p.token(t, nil), user.Public(), 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := cert.Verify([]*identity.PublicKey{c.Key.Public()}, now, user.Public()); err != nil {
		t.Fatal(err)
	}
	if life := time.Unix(cert.NotAfter, 0).Sub(time.Unix(cert.NotBefore, 0)); life > ca.MaxLifetime {
		t.Fatalf("umur %v", life)
	}
	// parse ulang dari wire
	c2, err := ca.Parse(cert.Marshal())
	if err != nil || c2.Verify([]*identity.PublicKey{c.Key.Public()}, now, user.Public()) != nil {
		t.Fatalf("round trip: %v", err)
	}
	// dicuri: kunci lain
	thief, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	if cert.Verify([]*identity.PublicKey{c.Key.Public()}, now, thief.Public()) == nil {
		t.Fatal("sertifikat curian dengan kunci lain harus ditolak")
	}
	// CA lain
	rogue, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	if cert.Verify([]*identity.PublicKey{rogue.Public()}, now, user.Public()) == nil {
		t.Fatal("CA tak dipercaya harus ditolak")
	}
	// kedaluwarsa
	if cert.Verify([]*identity.PublicKey{c.Key.Public()}, now.Add(13*time.Hour), user.Public()) == nil {
		t.Fatal("harus kedaluwarsa")
	}
	// dirusak
	c2.Principals = []string{"root"}
	if c2.Verify([]*identity.PublicKey{c.Key.Public()}, now, user.Public()) == nil {
		t.Fatal("sertifikat yang diubah harus ditolak")
	}
}

func TestFR402_TTLNeverExceeds12Hours(t *testing.T) {
	p := newIdP(t)
	c := newCA(t, p)
	c.TTL = 100 * time.Hour // salah konfigurasi
	user, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	cert, err := c.Issue(ctx, p.token(t, nil), user.Public(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if life := time.Unix(cert.NotAfter, 0).Sub(time.Unix(cert.NotBefore, 0)); life > ca.MaxLifetime+time.Minute {
		t.Fatalf("umur %v > 12 jam", life)
	}
	// sertifikat berumur panjang buatan pihak lain ditolak verifier
	long := *cert
	long.NotAfter = time.Now().Add(48 * time.Hour).Unix()
	if long.Verify([]*identity.PublicKey{c.Key.Public()}, time.Now(), user.Public()) == nil {
		t.Fatal("umur > 12 jam harus ditolak")
	}
}

func TestFR404_PolicyAndTokenGateIssuance(t *testing.T) {
	p := newIdP(t)
	c := newCA(t, p)
	user, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	if _, err := c.Issue(ctx, p.token(t, func(h, c map[string]any) { c["groups"] = []string{"tamu"} }), user.Public(), 0); err == nil {
		t.Fatal("bukan anggota ops harus ditolak kebijakan")
	}
	if _, err := c.Issue(ctx, p.token(t, func(h, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), user.Public(), 0); err == nil {
		t.Fatal("token kedaluwarsa harus ditolak")
	}
}

func TestFR405_CapabilityEmbeddedInCert(t *testing.T) {
	p := newIdP(t)
	c := newCA(t, p)
	user, _ := identity.Generate(identity.KindMLDSA65Ed25519)
	cert, _ := c.Issue(ctx, p.token(t, nil), user.Public(), 0)
	cp := cert.Capability()
	if cp.Allows(core.KindDirectTCPIP, "x:1") || !cp.Allows(core.KindSession, "") {
		t.Fatalf("capability tidak sesuai: %+v", cp)
	}
}

func TestFR402_SSH2OpenSSHCertificateViaCA(t *testing.T) {
	p := newIdP(t)
	c := newCA(t, p)
	c.SSHSigner = tu.Ed25519Signer(t)
	user := tu.Ed25519Signer(t)
	cert, err := c.IssueSSH(ctx, p.token(t, nil), user.PublicKey(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if time.Unix(int64(cert.ValidBefore), 0).Sub(time.Unix(int64(cert.ValidAfter), 0)) > ca.MaxLifetime+time.Minute {
		t.Fatal("umur > 12 jam")
	}
	chk := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return string(a.Marshal()) == string(c.SSHSigner.PublicKey().Marshal()) }}
	if err := chk.CheckCert("adi", cert); err != nil {
		t.Fatal(err)
	}
	if err := chk.CheckCert("root", cert); err == nil {
		t.Fatal("principal lain harus ditolak")
	}
	_ = io.EOF
}
