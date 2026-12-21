// Package sso memverifikasi ID token OIDC (RS256, via JWKS). Token hanya dikirim ke CA;
// server SSH tidak pernah melihatnya.
//
// Requirement: FR-401..FR-404 (SSO/OIDC).
package sso

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Claims adalah klaim yang dipakai CA.
type Claims struct {
	Subject string
	Email   string
	// EmailVerified harus true sebelum email dipakai untuk kebijakan.
	EmailVerified bool
	Groups        []string
	Expires       time.Time
}

// Verifier memverifikasi token dari satu penerbit.
type Verifier struct {
	Issuer   string
	Audience string
	JWKSURL  string
	Client   *http.Client
	Now      func() time.Time
	Skew     time.Duration // default 60 detik

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	lastRefresh time.Time
	// MinRefresh membatasi laju pengambilan ulang JWKS saat kid tak dikenal (bawaan 15 detik).
	MinRefresh time.Duration
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify memeriksa tanda tangan dan klaim.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("sso: token bukan JWT")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("sso: encoding token tidak valid")
	}
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("sso: header tidak valid")
	}
	if h.Alg != "RS256" { // tolak none/HS256 (serangan algorithm-confusion)
		return nil, fmt.Errorf("sso: algoritma %q tidak diizinkan", h.Alg)
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("sso: tanda tangan token tidak valid")
	}
	var c struct {
		Iss    string          `json:"iss"`
		Aud    json.RawMessage `json:"aud"`
		Sub    string          `json:"sub"`
		Email  string          `json:"email"`
		EmailV bool            `json:"email_verified"`
		Groups []string        `json:"groups"`
		Exp    int64           `json:"exp"`
		Nbf    int64           `json:"nbf"`
	}
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, errors.New("sso: klaim tidak valid")
	}
	if c.Iss != v.Issuer {
		return nil, fmt.Errorf("sso: issuer %q tidak dipercaya", c.Iss)
	}
	if !audMatches(c.Aud, v.Audience) {
		return nil, errors.New("sso: audience tidak cocok")
	}
	skew := v.Skew
	if skew == 0 {
		skew = 60 * time.Second
	}
	now := v.now()
	if c.Exp == 0 || now.After(time.Unix(c.Exp, 0).Add(skew)) {
		return nil, errors.New("sso: token kedaluwarsa")
	}
	if c.Nbf != 0 && now.Before(time.Unix(c.Nbf, 0).Add(-skew)) {
		return nil, errors.New("sso: token belum berlaku")
	}
	if c.Sub == "" {
		return nil, errors.New("sso: tanpa subject")
	}
	return &Claims{Subject: c.Sub, Email: c.Email, EmailVerified: c.EmailV, Groups: c.Groups, Expires: time.Unix(c.Exp, 0)}, nil
}

func audMatches(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	k := v.keys[kid]
	minWait := v.MinRefresh
	if minWait == 0 {
		minWait = 15 * time.Second
	}
	tooSoon := len(v.keys) > 0 && v.now().Sub(v.lastRefresh) < minWait
	v.mu.Unlock()
	if k != nil {
		return k, nil
	}
	if tooSoon {
		return nil, fmt.Errorf("sso: kid %q tidak dikenal", kid)
	}
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if k = v.keys[kid]; k == nil {
		return nil, fmt.Errorf("sso: kid %q tidak dikenal", kid)
	}
	return k, nil
}

func (v *Verifier) refresh(ctx context.Context) error {
	cl := v.Client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("sso: ambil JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sso: ambil JWKS: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var set struct {
		Keys []struct{ Kty, Kid, N, E string } `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return err
	}
	m := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, e1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, e2 := base64.RawURLEncoding.DecodeString(k.E)
		if e1 != nil || e2 != nil {
			continue
		}
		exp := new(big.Int).SetBytes(eb)
		if !exp.IsInt64() {
			continue
		}
		e := exp.Int64()
		if e < 3 || e%2 == 0 || e > (1<<31)-1 {
			continue
		}
		pk := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e)}
		if pk.N.BitLen() >= 2048 {
			m[k.Kid] = pk
		}
	}
	v.mu.Lock()
	v.lastRefresh = v.now()
	if len(m) > 0 {
		v.keys = m
	}
	v.mu.Unlock()
	return nil
}
