// Package agility adalah registry algoritma dan profil kripto SSH3.5.
//
// Requirement: FR-201, FR-203, FR-204, FR-208 (PRD v1.1).
package agility

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Profile adalah kumpulan algoritma yang diizinkan.
type Profile string

const (
	PQStrict  Profile = "pq-strict"
	PQHybrid  Profile = "pq-hybrid"
	Compat    Profile = "compat"
	CompatRSA Profile = "compat-rsa"
)

// ParseProfile mengurai nama profil.
func ParseProfile(s string) (Profile, error) {
	switch p := Profile(s); p {
	case PQStrict, PQHybrid, Compat, CompatRSA:
		return p, nil
	}
	return "", fmt.Errorf("agility: profil tidak dikenal %q", s)
}

// Protocol adalah jalur protokol.
type Protocol string

const (
	SSH2  Protocol = "ssh2"
	SSH35 Protocol = "ssh35"
)

// Nama KEX.
const (
	KEXMLKEMSSH2   = "mlkem768x25519-sha256"
	KEXCurveSSH2   = "curve25519-sha256"
	KEXMLKEMTLS    = "X25519MLKEM768"
	KEXX25519TLS   = "X25519"
	FallbackNoPQ   = "peer_no_pq"
	identityPrefix = "agility: "
)

// IdentityAlg adalah algoritma identitas host/user.
type IdentityAlg string

const (
	IDMLDSA65Ed25519 IdentityAlg = "mldsa65-ed25519"
	IDMLDSA44Ed25519 IdentityAlg = "mldsa44-ed25519"
	IDMLDSA65RSA3072 IdentityAlg = "mldsa65-rsa3072"
	IDEd25519        IdentityAlg = "ed25519"
	IDRSA            IdentityAlg = "rsa-sha2"
)

// IsComposite melaporkan apakah identitas memuat komponen post-quantum.
func (a IdentityAlg) IsComposite() bool {
	return a == IDMLDSA65Ed25519 || a == IDMLDSA44Ed25519 || a == IDMLDSA65RSA3072
}

// PeerCaps adalah kemampuan yang diumumkan peer.
type PeerCaps struct {
	Protocol Protocol
	KEX      []string
	Identity []IdentityAlg
	// RSABits adalah ukuran kunci RSA peer bila Identity memuat IDRSA.
	RSABits int
}

// Suite adalah hasil resolusi: algoritma yang benar-benar dipakai.
type Suite struct {
	Protocol       Protocol
	KEX            string
	Identity       IdentityAlg
	PQKEX          bool
	FallbackReason string // kosong bila tidak ada fallback
	Warnings       []string
}

// Kesalahan terstruktur.
var (
	ErrProfileRejected = errors.New(identityPrefix + "profil tidak terpenuhi peer")
	ErrForbiddenAlg    = errors.New(identityPrefix + "algoritma dilarang kebijakan")
	ErrWeakRSA         = errors.New(identityPrefix + "kunci RSA terlalu pendek untuk profil")
)

// Registry menerjemahkan profil + kemampuan peer menjadi suite.
type Registry struct{}

// Resolve memilih suite untuk profil p dan kemampuan peer.
func (Registry) Resolve(p Profile, peer PeerCaps) (Suite, error) {
	s := Suite{Protocol: peer.Protocol}
	if err := resolveKEX(p, peer, &s); err != nil {
		return Suite{}, err
	}
	if err := resolveIdentity(p, peer, &s); err != nil {
		return Suite{}, err
	}
	return s, nil
}

func resolveKEX(p Profile, peer PeerCaps, s *Suite) error {
	pq, classic := KEXMLKEMTLS, KEXX25519TLS
	if peer.Protocol == SSH2 {
		pq, classic = KEXMLKEMSSH2, KEXCurveSSH2
	}
	if slices.Contains(peer.KEX, pq) {
		s.KEX, s.PQKEX = pq, true
		return nil
	}
	// Peer tanpa PQ.
	switch p {
	case PQStrict:
		return fmt.Errorf("%w: pq-strict menolak KEX klasik (peer menawarkan %s)", ErrProfileRejected, strings.Join(peer.KEX, ","))
	case PQHybrid:
		if peer.Protocol == SSH35 {
			return fmt.Errorf("%w: pq-hybrid mewajibkan %s di SSH3.5", ErrProfileRejected, pq)
		}
	}
	// compat, compat-rsa (SSH3.5/SSH2) dan pq-hybrid (hanya SSH2): fallback klasik eksplisit (FR-208).
	if !slices.Contains(peer.KEX, classic) {
		return fmt.Errorf("%w: tidak ada KEX yang sama", ErrProfileRejected)
	}
	s.KEX = classic
	s.FallbackReason = FallbackNoPQ
	s.Warnings = append(s.Warnings, "peer tanpa KEX post-quantum: memakai "+classic+" (rentan 'simpan sekarang, buka nanti')")
	return nil
}

func resolveIdentity(p Profile, peer PeerCaps, s *Suite) error {
	if len(peer.Identity) == 0 {
		return nil // identitas dinegosiasikan di lapisan lain (SSH2 host key diverifikasi oleh x/crypto/ssh)
	}
	for _, id := range preference(p, peer.Protocol) {
		if !slices.Contains(peer.Identity, id) {
			continue
		}
		if id == IDRSA {
			w, err := CheckRSA(p, peer.RSABits)
			if err != nil {
				return err
			}
			if w != "" {
				s.Warnings = append(s.Warnings, w)
			}
		}
		s.Identity = id
		return nil
	}
	return fmt.Errorf("%w: tidak ada identitas yang diizinkan profil %s", ErrProfileRejected, p)
}

// preference mengembalikan identitas yang diizinkan profil, urut dari terkuat.
//
// Catatan interpretasi: SSH2 tidak punya identitas post-quantum, sehingga pq-strict di
// SSH2 hanya menegakkan KEX PQ dan menerima kunci host klasik. Ini perlu dikonfirmasi
// di docs/spec.md (lihat docs/COVERAGE.md).
func preference(p Profile, proto Protocol) []IdentityAlg {
	if proto == SSH2 {
		return []IdentityAlg{IDEd25519, IDRSA}
	}
	switch p {
	case PQStrict:
		return []IdentityAlg{IDMLDSA65Ed25519, IDMLDSA65RSA3072, IDMLDSA44Ed25519}
	case PQHybrid:
		return []IdentityAlg{IDMLDSA65Ed25519, IDMLDSA65RSA3072, IDMLDSA44Ed25519}
	case Compat:
		return []IdentityAlg{IDMLDSA65Ed25519, IDMLDSA65RSA3072, IDMLDSA44Ed25519, IDEd25519, IDRSA}
	case CompatRSA:
		return []IdentityAlg{IDMLDSA65RSA3072, IDMLDSA65Ed25519, IDMLDSA44Ed25519, IDRSA, IDEd25519}
	}
	return nil
}

// CheckRSA menegakkan FR-204: >=3072 diterima; 2048-3071 hanya compat/compat-rsa dengan
// peringatan; <2048 selalu ditolak.
func CheckRSA(p Profile, bits int) (warning string, err error) {
	switch {
	case bits < 2048:
		return "", fmt.Errorf("%w: RSA %d bit < 2048 selalu ditolak", ErrWeakRSA, bits)
	case bits < 3072:
		if p == Compat || p == CompatRSA {
			return fmt.Sprintf("RSA %d bit di bawah 3072 diterima hanya di profil %s", bits, p), nil
		}
		return "", fmt.Errorf("%w: RSA %d bit ditolak di profil %s (butuh >= 3072)", ErrWeakRSA, bits, p)
	}
	return "", nil
}

var forbidden = []string{"ssh-rsa", "ssh-dss", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}

// CheckAlgName menolak nama algoritma terlarang: ssh-rsa (SHA-1), DSA, dan cipher CBC.
func CheckAlgName(name string) error {
	if slices.Contains(forbidden, name) || strings.HasSuffix(name, "-cbc") || strings.Contains(name, "-cbc@") {
		return fmt.Errorf("%w: %s", ErrForbiddenAlg, name)
	}
	return nil
}

// SSH2KEXOffer mengembalikan daftar KEX yang ditawarkan klien SSH2 untuk profil p,
// dalam dua tahap: percobaan pertama (PQ), dan fallback klasik bila profil mengizinkan.
func SSH2KEXOffer(p Profile) (first []string, fallback []string) {
	first = []string{KEXMLKEMSSH2}
	switch p {
	case PQHybrid, Compat, CompatRSA:
		fallback = []string{KEXCurveSSH2}
	}
	return first, fallback
}
