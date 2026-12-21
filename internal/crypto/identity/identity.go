// Package identity: kunci identitas SSH3.5 (komposit ML-DSA + klasik, Ed25519, RSA),
// bukti kepemilikan atas TLS exporter, format file kunci, dan Device ID.
//
// Requirement: FR-202, FR-205, FR-207, FR-210, FR-309.
//
// Konstruksi komposit di sini mengikuti POLA draft-ietf-lamps-pq-composite-sigs
// (pesan berawalan label dan domain, kedua tanda tangan wajib valid), tetapi BUKAN
// implementasi identik draf itu. Wajib direview kriptografer sebelum dipakai produksi.
package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"strings"
)

// Role mencegah tanda tangan klien dipakai sebagai tanda tangan server (refleksi).
type Role string

const (
	RoleClient Role = "client"
	RoleServer Role = "server"
	RoleCA     Role = "ca" // tanda tangan sertifikat oleh CA
)

// Kind adalah jenis kunci (nama sama dengan `ssh35 keygen --type`).
type Kind string

const (
	KindMLDSA65Ed25519 Kind = "mldsa65-ed25519"
	KindMLDSA44Ed25519 Kind = "mldsa44-ed25519"
	KindMLDSA65RSA3072 Kind = "mldsa65-rsa3072"
	KindEd25519        Kind = "ed25519"
	KindRSA3072        Kind = "rsa3072"
)

const domain = "SSH35-COMPOSITE-SIG-v0"

// Key adalah kunci privat identitas.
type Key struct {
	kind  Kind
	pq    *mldsa.PrivateKey
	ed    ed25519.PrivateKey
	rsaSK *rsa.PrivateKey
}

// PublicKey adalah kunci publik identitas.
type PublicKey struct {
	kind  Kind
	pq    *mldsa.PublicKey
	ed    ed25519.PublicKey
	rsaPK *rsa.PublicKey
}

func params(k Kind) (mldsa.Parameters, bool) {
	switch k {
	case KindMLDSA65Ed25519, KindMLDSA65RSA3072:
		return mldsa.MLDSA65(), true
	case KindMLDSA44Ed25519:
		return mldsa.MLDSA44(), true
	}
	return mldsa.Parameters{}, false
}

// Generate membuat kunci baru (FR-207).
func Generate(kind Kind) (*Key, error) {
	k := &Key{kind: kind}
	if p, ok := params(kind); ok {
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			return nil, err
		}
		k.pq = sk
	}
	switch kind {
	case KindMLDSA65Ed25519, KindMLDSA44Ed25519, KindEd25519:
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		k.ed = sk
	case KindMLDSA65RSA3072, KindRSA3072:
		sk, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, err
		}
		k.rsaSK = sk
	default:
		return nil, fmt.Errorf("identity: jenis kunci tidak dikenal %q", kind)
	}
	return k, nil
}

// Kind mengembalikan jenis kunci.
func (k *Key) Kind() Kind { return k.kind }

// Public mengembalikan kunci publik.
func (k *Key) Public() *PublicKey {
	p := &PublicKey{kind: k.kind}
	if k.pq != nil {
		p.pq = k.pq.PublicKey()
	}
	if k.ed != nil {
		p.ed = k.ed.Public().(ed25519.PublicKey)
	}
	if k.rsaSK != nil {
		p.rsaPK = &k.rsaSK.PublicKey
	}
	return p
}

// Kind mengembalikan jenis kunci publik.
func (p *PublicKey) Kind() Kind { return p.kind }

func lp(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// Marshal menghasilkan bentuk wire kunci publik: kind, lalu komponen (PQ, Ed25519, RSA).
func (p *PublicKey) Marshal() []byte {
	var pq, ed, rs []byte
	if p.pq != nil {
		pq = p.pq.Bytes()
	}
	if p.ed != nil {
		ed = []byte(p.ed)
	}
	if p.rsaPK != nil {
		rs = x509.MarshalPKCS1PublicKey(p.rsaPK)
	}
	var b []byte
	b = append(b, lp([]byte(p.kind))...)
	b = append(b, lp(pq)...)
	b = append(b, lp(ed)...)
	b = append(b, lp(rs)...)
	return b
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) next(max int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < 4 {
		r.err = errors.New("identity: data terpotong")
		return nil
	}
	n := int(binary.BigEndian.Uint32(r.b))
	if n < 0 || n > max || len(r.b)-4 < n { // batas ukuran sebelum alokasi
		r.err = errors.New("identity: panjang field tidak valid")
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

// ParsePublic mengurai kunci publik wire.
func ParsePublic(b []byte) (*PublicKey, error) {
	if len(b) > 16*1024 {
		return nil, errors.New("identity: kunci publik terlalu besar")
	}
	r := &reader{b: b}
	kind := Kind(r.next(64))
	pq, ed, rs := r.next(4096), r.next(64), r.next(1024)
	if r.err != nil {
		return nil, r.err
	}
	if len(r.b) != 0 {
		return nil, errors.New("identity: sisa data setelah kunci publik")
	}
	p := &PublicKey{kind: kind}
	if prm, ok := params(kind); ok {
		pk, err := mldsa.NewPublicKey(prm, pq)
		if err != nil {
			return nil, fmt.Errorf("identity: ML-DSA publik: %w", err)
		}
		p.pq = pk
	}
	switch kind {
	case KindMLDSA65Ed25519, KindMLDSA44Ed25519, KindEd25519:
		if len(ed) != ed25519.PublicKeySize {
			return nil, errors.New("identity: Ed25519 publik tidak valid")
		}
		p.ed = ed25519.PublicKey(bytes.Clone(ed))
	case KindMLDSA65RSA3072, KindRSA3072:
		pk, err := x509.ParsePKCS1PublicKey(rs)
		if err != nil {
			return nil, fmt.Errorf("identity: RSA publik: %w", err)
		}
		p.rsaPK = pk
	default:
		return nil, fmt.Errorf("identity: jenis tidak dikenal %q", kind)
	}
	return p, nil
}

// RSABits mengembalikan ukuran kunci RSA (0 bila tidak ada).
func (p *PublicKey) RSABits() int {
	if p.rsaPK == nil {
		return 0
	}
	return p.rsaPK.N.BitLen()
}

func (k Kind) ctx(role Role) string { return "ssh35/" + string(k) + "/" + string(role) }

// message membentuk M' berawalan domain: mengikat jenis, peran, exporter, dan data tambahan.
func message(kind Kind, role Role, exporter, extra []byte) []byte {
	var m []byte
	m = append(m, domain...)
	m = append(m, lp([]byte(kind))...)
	m = append(m, lp([]byte(role))...)
	m = append(m, lp(exporter)...)
	m = append(m, lp(extra)...)
	return m
}

// Sign menandatangani bukti kepemilikan atas TLS exporter (dan data tambahan) untuk peran role.
// Tanda tangan komposit memuat semua komponen; verifikasi mewajibkan semuanya valid.
func (k *Key) Sign(role Role, exporter, extra []byte) ([]byte, error) {
	m := message(k.kind, role, exporter, extra)
	var out []byte
	if k.pq != nil {
		s, err := k.pq.Sign(rand.Reader, m, &mldsa.Options{Context: k.kind.ctx(role)})
		if err != nil {
			return nil, err
		}
		out = append(out, lp(s)...)
	} else {
		out = append(out, lp(nil)...)
	}
	switch {
	case k.ed != nil:
		out = append(out, lp(ed25519.Sign(k.ed, m))...)
	case k.rsaSK != nil:
		h := sha256.Sum256(m)
		s, err := rsa.SignPKCS1v15(rand.Reader, k.rsaSK, crypto.SHA256, h[:])
		if err != nil {
			return nil, err
		}
		out = append(out, lp(s)...)
	}
	return out, nil
}

// Verify memeriksa tanda tangan; semua komponen wajib valid.
func (p *PublicKey) Verify(role Role, exporter, extra, sig []byte) error {
	m := message(p.kind, role, exporter, extra)
	r := &reader{b: sig}
	pqSig, clSig := r.next(8192), r.next(1024)
	if r.err != nil || len(r.b) != 0 {
		return errors.New("identity: format tanda tangan tidak valid")
	}
	if p.pq != nil {
		if err := mldsa.Verify(p.pq, m, pqSig, &mldsa.Options{Context: p.kind.ctx(role)}); err != nil {
			return fmt.Errorf("identity: komponen ML-DSA tidak valid: %w", err)
		}
	} else if len(pqSig) != 0 {
		return errors.New("identity: komponen PQ tak terduga")
	}
	switch {
	case p.ed != nil:
		if !ed25519.Verify(p.ed, m, clSig) {
			return errors.New("identity: komponen Ed25519 tidak valid")
		}
	case p.rsaPK != nil:
		h := sha256.Sum256(m)
		if err := rsa.VerifyPKCS1v15(p.rsaPK, crypto.SHA256, h[:], clSig); err != nil {
			return errors.New("identity: komponen RSA tidak valid")
		}
	}
	return nil
}

// ---- Device ID (FR-309) ----

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// DeviceID: "d35-" + base32(SHA-256(kunci publik)[:20]) huruf kecil + 2 karakter checksum.
func (p *PublicKey) DeviceID() string {
	h := sha256.Sum256(p.Marshal())
	body := strings.ToLower(b32.EncodeToString(h[:20]))
	return "d35-" + body + checksum(body)
}

func checksum(body string) string {
	h := sha256.Sum256([]byte("ssh35-device-id-check" + body))
	return strings.ToLower(b32.EncodeToString(h[:1]))[:2]
}

// ParseDeviceID memvalidasi format, panjang (<= 63, label DNS), dan checksum.
func ParseDeviceID(s string) error {
	if !strings.HasPrefix(s, "d35-") || len(s) > 63 {
		return errors.New("identity: format Device ID tidak valid")
	}
	rest := s[4:]
	if len(rest) != 34 {
		return errors.New("identity: panjang Device ID tidak valid")
	}
	if rest[:32]+checksum(rest[:32]) != rest {
		return errors.New("identity: checksum Device ID salah")
	}
	return nil
}

// ---- format file (FR-207) ----
//
// Privat: PEM "SSH35 PRIVATE KEY"; isi = kind, seed ML-DSA (32 B), seed Ed25519 (32 B),
// RSA PKCS#8 DER (panjang-berawalan). Publik: "ssh35-pub <kind> <base64 wire>".

// MarshalPrivate menyerialkan kunci privat ke PEM.
func (k *Key) MarshalPrivate() []byte {
	var pq, ed, rs []byte
	if k.pq != nil {
		pq = k.pq.Bytes()
	}
	if k.ed != nil {
		ed = k.ed.Seed()
	}
	if k.rsaSK != nil {
		rs, _ = x509.MarshalPKCS8PrivateKey(k.rsaSK)
	}
	var b []byte
	b = append(b, lp([]byte(k.kind))...)
	b = append(b, lp(pq)...)
	b = append(b, lp(ed)...)
	b = append(b, lp(rs)...)
	return pem.EncodeToMemory(&pem.Block{Type: "SSH35 PRIVATE KEY", Bytes: b})
}

// ParsePrivate mengurai PEM kunci privat.
func ParsePrivate(data []byte) (*Key, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "SSH35 PRIVATE KEY" || len(blk.Bytes) > 32*1024 {
		return nil, errors.New("identity: bukan kunci privat SSH35")
	}
	r := &reader{b: blk.Bytes}
	kind := Kind(r.next(64))
	pq, ed, rs := r.next(64), r.next(64), r.next(8192)
	if r.err != nil {
		return nil, r.err
	}
	k := &Key{kind: kind}
	if prm, ok := params(kind); ok {
		sk, err := mldsa.NewPrivateKey(prm, pq)
		if err != nil {
			return nil, err
		}
		k.pq = sk
	}
	switch kind {
	case KindMLDSA65Ed25519, KindMLDSA44Ed25519, KindEd25519:
		if len(ed) != ed25519.SeedSize {
			return nil, errors.New("identity: seed Ed25519 tidak valid")
		}
		k.ed = ed25519.NewKeyFromSeed(ed)
	case KindMLDSA65RSA3072, KindRSA3072:
		v, err := x509.ParsePKCS8PrivateKey(rs)
		if err != nil {
			return nil, err
		}
		sk, ok := v.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("identity: bukan kunci RSA")
		}
		k.rsaSK = sk
	default:
		return nil, fmt.Errorf("identity: jenis tidak dikenal %q", kind)
	}
	return k, nil
}

// MarshalAuthorized menghasilkan baris kunci publik berformat teks.
func (p *PublicKey) MarshalAuthorized() string {
	return "ssh35-pub " + string(p.kind) + " " + base64.StdEncoding.EncodeToString(p.Marshal())
}

// ParseAuthorized mengurai baris "ssh35-pub <kind> <base64>".
func ParseAuthorized(line string) (*PublicKey, error) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "ssh35-pub" {
		return nil, errors.New("identity: format kunci publik teks tidak valid")
	}
	raw, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil {
		return nil, err
	}
	p, err := ParsePublic(raw)
	if err != nil {
		return nil, err
	}
	if string(p.kind) != f[1] {
		return nil, errors.New("identity: kind tidak cocok")
	}
	return p, nil
}

// Alg memetakan jenis kunci ke nama algoritma di registry agility.
func (p *PublicKey) Alg() agility.IdentityAlg {
	if p.kind == KindRSA3072 {
		return agility.IDRSA
	}
	return agility.IdentityAlg(p.kind)
}
