// Package ca adalah CA SSH3.5: menukar ID token OIDC dengan sertifikat berumur pendek (<= 12 jam)
// yang terikat ke kunci komposit klien. Tidak ada daftar pencabutan: umur pendek adalah mekanismenya.
//
// Requirement: FR-401..FR-405 (SSO), FR-405 (capability dalam sertifikat), keputusan "revokasi = TTL pendek".
package ca

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/sso"
)

// MaxLifetime adalah umur sertifikat maksimum yang akan diterbitkan DAN diterima.
const MaxLifetime = 12 * time.Hour

// TokenVerifier memverifikasi token OIDC.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*sso.Claims, error)
}

// Policy memetakan klaim ke principal dan capability; error = tolak.
type Policy func(*sso.Claims) (principals []string, capab core.Capability, err error)

// Cert adalah sertifikat SSH3.5.
type Cert struct {
	Version    int      `json:"v"`
	Serial     string   `json:"serial"`
	Subject    string   `json:"sub"`
	Principals []string `json:"principals"`
	KeyID      string   `json:"key_id"` // Device ID kunci klien
	NotBefore  int64    `json:"nbf"`
	NotAfter   int64    `json:"naf"`
	Kinds      []string `json:"kinds,omitempty"`
	Dest       []string `json:"dest,omitempty"`
	Sig        []byte   `json:"sig,omitempty"`
}

func (c *Cert) body() []byte {
	cp := *c
	cp.Sig = nil
	b, _ := json.Marshal(&cp)
	return append([]byte("SSH35-CERT-v0\x00"), b...)
}

// Marshal menyerialkan sertifikat.
func (c *Cert) Marshal() []byte { b, _ := json.Marshal(c); return b }

// Parse mengurai sertifikat (dengan batas ukuran).
func Parse(b []byte) (*Cert, error) {
	if len(b) > 64*1024 {
		return nil, errors.New("ca: certificate too large")
	}
	var c Cert
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("ca: invalid certificate: %w", err)
	}
	if c.Version != 0 {
		return nil, errors.New("ca: unsupported certificate version")
	}
	return &c, nil
}

// Capability mengembalikan capability yang tertanam.
func (c *Cert) Capability() core.Capability {
	var cp core.Capability
	for _, k := range c.Kinds {
		cp.Kinds = append(cp.Kinds, core.ChannelKind(k))
	}
	cp.Dest = c.Dest
	return cp
}

// Verify memeriksa tanda tangan CA, jendela waktu, umur maksimum, dan ikatan ke kunci.
func (c *Cert) Verify(trusted []*identity.PublicKey, now time.Time, key *identity.PublicKey) error {
	t0, t1 := time.Unix(c.NotBefore, 0), time.Unix(c.NotAfter, 0)
	if t1.Sub(t0) > MaxLifetime {
		return fmt.Errorf("ca: certificate lifetime %v exceeds the limit %v", t1.Sub(t0), MaxLifetime)
	}
	if now.Before(t0) || now.After(t1) {
		return errors.New("ca: certificate outside its validity period")
	}
	if c.KeyID != key.DeviceID() {
		return errors.New("ca: certificate is not for this key")
	}
	ok := false
	for _, ca := range trusted {
		if ca.Verify(identity.RoleCA, []byte("ssh35-cert"), c.body(), c.Sig) == nil {
			ok = true
			break
		}
	}
	if !ok {
		return errors.New("ca: signature is not from a trusted CA")
	}
	return nil
}

// CA menerbitkan sertifikat.
type CA struct {
	Key      *identity.Key
	Verifier TokenVerifier
	Policy   Policy
	TTL      time.Duration // default 8 jam; dibatasi MaxLifetime
	Now      func() time.Time
	// SSHSigner opsional: menerbitkan sertifikat OpenSSH untuk jalur SSH2.
	SSHSigner ssh.Signer
}

func (c *CA) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *CA) ttl(req time.Duration) time.Duration {
	t := c.TTL
	if t == 0 {
		t = 8 * time.Hour
	}
	if req > 0 && req < t {
		t = req
	}
	if t > MaxLifetime {
		t = MaxLifetime
	}
	return t
}

func (c *CA) authorize(ctx context.Context, token string) (*sso.Claims, []string, core.Capability, error) {
	cl, err := c.Verifier.Verify(ctx, token)
	if err != nil {
		return nil, nil, core.Capability{}, err
	}
	pr, cp, err := c.Policy(cl)
	if err != nil {
		return nil, nil, core.Capability{}, fmt.Errorf("ca: policy refused: %w", err)
	}
	return cl, pr, cp, nil
}

// Issue menerbitkan sertifikat SSH3.5 untuk kunci komposit klien.
func (c *CA) Issue(ctx context.Context, token string, key *identity.PublicKey, reqTTL time.Duration) (*Cert, error) {
	cl, pr, cp, err := c.authorize(ctx, token)
	if err != nil {
		return nil, err
	}
	now := c.now()
	var serial [8]byte
	_, _ = rand.Read(serial[:])
	subject := cl.Subject
	if len(pr) > 0 {
		subject = pr[0] // nama yang terbaca (mis. email terverifikasi) untuk audit
	}
	cert := &Cert{Serial: base64.RawURLEncoding.EncodeToString(serial[:]), Subject: subject, Principals: pr, KeyID: key.DeviceID(),
		NotBefore: now.Add(-30 * time.Second).Unix(), NotAfter: now.Add(c.ttl(reqTTL)).Unix(), Dest: cp.Dest}
	for _, k := range cp.Kinds {
		cert.Kinds = append(cert.Kinds, string(k))
	}
	sig, err := c.Key.Sign(identity.RoleCA, []byte("ssh35-cert"), cert.body())
	if err != nil {
		return nil, err
	}
	cert.Sig = sig
	return cert, nil
}

// IssueSSH menerbitkan sertifikat OpenSSH untuk klien SSH2 (kunci klasik).
func (c *CA) IssueSSH(ctx context.Context, token string, pub ssh.PublicKey, reqTTL time.Duration) (*ssh.Certificate, error) {
	if c.SSHSigner == nil {
		return nil, errors.New("ca: SSHSigner is not configured")
	}
	cl, pr, cp, err := c.authorize(ctx, token)
	if err != nil {
		return nil, err
	}
	now := c.now()
	cert := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: cl.Subject, ValidPrincipals: pr,
		ValidAfter: uint64(now.Add(-30 * time.Second).Unix()), ValidBefore: uint64(now.Add(c.ttl(reqTTL)).Unix()),
		Permissions: ssh.Permissions{Extensions: core.CapabilityExtensions(cp)},
	}
	if err := cert.SignCert(rand.Reader, c.SSHSigner); err != nil {
		return nil, err
	}
	return cert, nil
}

var _ = binary.BigEndian
