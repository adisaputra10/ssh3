package agility

import (
	"errors"
	"testing"
)

var reg Registry

func TestFR203_ProfilesParse(t *testing.T) {
	for _, s := range []string{"pq-strict", "pq-hybrid", "compat", "compat-rsa"} {
		if _, err := ParseProfile(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if _, err := ParseProfile("yolo"); err == nil {
		t.Fatal("profil tidak dikenal harus ditolak")
	}
}

func TestFR201_PrefersMLKEMOnBothPaths(t *testing.T) {
	s, err := reg.Resolve(PQHybrid, PeerCaps{Protocol: SSH2, KEX: []string{KEXCurveSSH2, KEXMLKEMSSH2}})
	if err != nil || s.KEX != KEXMLKEMSSH2 || !s.PQKEX || s.FallbackReason != "" {
		t.Fatalf("ssh2: %+v %v", s, err)
	}
	s, err = reg.Resolve(PQHybrid, PeerCaps{Protocol: SSH35, KEX: []string{KEXX25519TLS, KEXMLKEMTLS}})
	if err != nil || s.KEX != KEXMLKEMTLS || !s.PQKEX {
		t.Fatalf("ssh35: %+v %v", s, err)
	}
}

func TestFR203_PQStrictRejectsClassicKEX(t *testing.T) {
	_, err := reg.Resolve(PQStrict, PeerCaps{Protocol: SSH2, KEX: []string{KEXCurveSSH2}})
	if !errors.Is(err, ErrProfileRejected) {
		t.Fatalf("pq-strict harus menolak KEX klasik: %v", err)
	}
	_, err = reg.Resolve(PQStrict, PeerCaps{Protocol: SSH35, KEX: []string{KEXX25519TLS}})
	if !errors.Is(err, ErrProfileRejected) {
		t.Fatalf("pq-strict SSH3.5: %v", err)
	}
}

func TestFR203_PQHybridRequiresPQOnSSH35(t *testing.T) {
	_, err := reg.Resolve(PQHybrid, PeerCaps{Protocol: SSH35, KEX: []string{KEXX25519TLS}})
	if !errors.Is(err, ErrProfileRejected) {
		t.Fatalf("pq-hybrid wajib PQ di SSH3.5: %v", err)
	}
}

func TestFR203_CompatAllowsX25519OnSSH35WithWarning(t *testing.T) {
	s, err := reg.Resolve(Compat, PeerCaps{Protocol: SSH35, KEX: []string{KEXX25519TLS}})
	if err != nil || s.KEX != KEXX25519TLS || s.FallbackReason != FallbackNoPQ || len(s.Warnings) == 0 {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestFR208_ClassicFallbackToLegacyPeerIsExplicit(t *testing.T) {
	// OpenSSH < 9.9: hanya curve25519.
	s, err := reg.Resolve(PQHybrid, PeerCaps{Protocol: SSH2, KEX: []string{KEXCurveSSH2}})
	if err != nil {
		t.Fatal(err)
	}
	if s.KEX != KEXCurveSSH2 || s.PQKEX || s.FallbackReason != FallbackNoPQ {
		t.Fatalf("fallback harus eksplisit: %+v", s)
	}
	if len(s.Warnings) == 0 {
		t.Fatal("fallback harus disertai peringatan")
	}
}

func TestFR208_NoCommonKEXFails(t *testing.T) {
	if _, err := reg.Resolve(Compat, PeerCaps{Protocol: SSH2, KEX: []string{"diffie-hellman-group1-sha1"}}); err == nil {
		t.Fatal("tanpa KEX bersama harus gagal")
	}
}

func TestFR208_SSH2KEXOffer(t *testing.T) {
	first, fb := SSH2KEXOffer(PQHybrid)
	if len(first) != 1 || first[0] != KEXMLKEMSSH2 || len(fb) != 1 || fb[0] != KEXCurveSSH2 {
		t.Fatalf("%v %v", first, fb)
	}
	if _, fb = SSH2KEXOffer(PQStrict); len(fb) != 0 {
		t.Fatal("pq-strict tidak boleh punya fallback")
	}
}

func TestFR204_RSAPolicy(t *testing.T) {
	cases := []struct {
		p    Profile
		bits int
		ok   bool
		warn bool
	}{
		{PQHybrid, 3072, true, false}, {PQStrict, 4096, true, false},
		{PQHybrid, 2048, false, false}, {PQStrict, 2048, false, false},
		{Compat, 2048, true, true}, {CompatRSA, 2560, true, true},
		{Compat, 1024, false, false}, {CompatRSA, 2047, false, false},
	}
	for _, c := range cases {
		w, err := CheckRSA(c.p, c.bits)
		if (err == nil) != c.ok || (w != "") != c.warn {
			t.Errorf("%s/%d: warn=%q err=%v", c.p, c.bits, w, err)
		}
		if err != nil && !errors.Is(err, ErrWeakRSA) {
			t.Errorf("%s/%d: error bukan ErrWeakRSA", c.p, c.bits)
		}
	}
}

func TestFR204_ForbiddenAlgorithms(t *testing.T) {
	for _, n := range []string{"ssh-rsa", "ssh-dss", "aes128-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se", "diffie-hellman-group1-sha1"} {
		if err := CheckAlgName(n); !errors.Is(err, ErrForbiddenAlg) {
			t.Errorf("%s harus ditolak", n)
		}
	}
	for _, n := range []string{"rsa-sha2-256", "rsa-sha2-512", "ssh-ed25519", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"} {
		if err := CheckAlgName(n); err != nil {
			t.Errorf("%s harus diterima: %v", n, err)
		}
	}
}

func TestFR204_IdentityRSAEnforcedInResolve(t *testing.T) {
	_, err := reg.Resolve(CompatRSA, PeerCaps{Protocol: SSH35, KEX: []string{KEXMLKEMTLS}, Identity: []IdentityAlg{IDRSA}, RSABits: 1024})
	if !errors.Is(err, ErrWeakRSA) {
		t.Fatalf("RSA 1024 harus ditolak: %v", err)
	}
}

func TestFR210_RSAIdentityOnlyInCompatProfiles(t *testing.T) {
	peer := PeerCaps{Protocol: SSH35, KEX: []string{KEXMLKEMTLS}, Identity: []IdentityAlg{IDRSA}, RSABits: 3072}
	for _, p := range []Profile{PQStrict, PQHybrid} {
		if _, err := reg.Resolve(p, peer); !errors.Is(err, ErrProfileRejected) {
			t.Errorf("%s harus menolak RSA murni di SSH3.5: %v", p, err)
		}
	}
	for _, p := range []Profile{Compat, CompatRSA} {
		s, err := reg.Resolve(p, peer)
		if err != nil || s.Identity != IDRSA {
			t.Errorf("%s harus menerima RSA murni: %+v %v", p, s, err)
		}
	}
}

func TestFR205_CompositeRSAPreferredInCompatRSA(t *testing.T) {
	peer := PeerCaps{Protocol: SSH35, KEX: []string{KEXMLKEMTLS}, Identity: []IdentityAlg{IDMLDSA65Ed25519, IDMLDSA65RSA3072, IDRSA}, RSABits: 3072}
	s, err := reg.Resolve(CompatRSA, peer)
	if err != nil || s.Identity != IDMLDSA65RSA3072 {
		t.Fatalf("%+v %v", s, err)
	}
	s, err = reg.Resolve(PQStrict, peer)
	if err != nil || !s.Identity.IsComposite() {
		t.Fatalf("pq-strict hanya komposit: %+v %v", s, err)
	}
}

func TestFR203_PQStrictRejectsClassicIdentityOnSSH35(t *testing.T) {
	_, err := reg.Resolve(PQStrict, PeerCaps{Protocol: SSH35, KEX: []string{KEXMLKEMTLS}, Identity: []IdentityAlg{IDEd25519}})
	if !errors.Is(err, ErrProfileRejected) {
		t.Fatalf("%v", err)
	}
}
