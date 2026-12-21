package identity

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

var (
	once sync.Once
	keys map[Kind]*Key
)

func key(t testing.TB, k Kind) *Key {
	t.Helper()
	once.Do(func() { keys = map[Kind]*Key{} })
	if keys[k] == nil {
		kk, err := Generate(k)
		if err != nil {
			t.Fatal(err)
		}
		keys[k] = kk
	}
	return keys[k]
}

var allKinds = []Kind{KindMLDSA65Ed25519, KindMLDSA44Ed25519, KindMLDSA65RSA3072, KindEd25519, KindRSA3072}

func TestFR202_CompositeSignVerifyRoundTrip(t *testing.T) {
	for _, kind := range allKinds {
		k := key(t, kind)
		exp := bytes.Repeat([]byte{7}, 32)
		sig, err := k.Sign(RoleServer, exp, []byte("sid-1"))
		if err != nil {
			t.Fatal(kind, err)
		}
		if err := k.Public().Verify(RoleServer, exp, []byte("sid-1"), sig); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

func TestFR202_TamperedSignatureRejected(t *testing.T) {
	k := key(t, KindMLDSA65Ed25519)
	exp := make([]byte, 32)
	sig, _ := k.Sign(RoleClient, exp, nil)
	// ubah 1 bit di komponen ML-DSA (bagian awal) dan di komponen Ed25519 (bagian akhir).
	for _, idx := range []int{10, len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[idx] ^= 1
		if err := k.Public().Verify(RoleClient, exp, nil, bad); err == nil {
			t.Fatalf("tanda tangan rusak di byte %d harus ditolak", idx)
		}
	}
}

func TestFR202_BothComponentsRequired(t *testing.T) {
	// Kunci A dan B berbagi tidak ada komponen; tukar komponen klasik saja dengan milik kunci lain.
	a := key(t, KindMLDSA65Ed25519)
	b, _ := Generate(KindMLDSA65Ed25519)
	exp := make([]byte, 32)
	sa, _ := a.Sign(RoleClient, exp, nil)
	sb, _ := b.Sign(RoleClient, exp, nil)
	// sig = lp(pq) lp(ed); ambil pq dari A, ed dari B
	pqLen := 4 + int(uint32(sa[0])<<24|uint32(sa[1])<<16|uint32(sa[2])<<8|uint32(sa[3]))
	pqLenB := 4 + int(uint32(sb[0])<<24|uint32(sb[1])<<16|uint32(sb[2])<<8|uint32(sb[3]))
	mixed := append(bytes.Clone(sa[:pqLen]), sb[pqLenB:]...)
	if err := a.Public().Verify(RoleClient, exp, nil, mixed); err == nil {
		t.Fatal("komposit dengan komponen klasik milik kunci lain harus ditolak")
	}
	mixed2 := append(bytes.Clone(sb[:pqLenB]), sa[pqLen:]...)
	if err := a.Public().Verify(RoleClient, exp, nil, mixed2); err == nil {
		t.Fatal("komposit dengan komponen PQ milik kunci lain harus ditolak")
	}
}

func TestFR202_ExporterBindingAndReflection(t *testing.T) {
	k := key(t, KindMLDSA65Ed25519)
	exp1, exp2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sig, _ := k.Sign(RoleClient, exp1, nil)
	if err := k.Public().Verify(RoleClient, exp2, nil, sig); err == nil {
		t.Fatal("tanda tangan di exporter lain harus ditolak (tidak bisa dipakai ulang)")
	}
	if err := k.Public().Verify(RoleServer, exp1, nil, sig); err == nil {
		t.Fatal("tanda tangan klien tidak boleh diterima sebagai tanda tangan server (refleksi)")
	}
	if err := k.Public().Verify(RoleClient, exp1, []byte("x"), sig); err == nil {
		t.Fatal("data tambahan harus terikat")
	}
}

func TestFR202_SignaturesAreSizeBounded(t *testing.T) {
	// NFR-02: bukti komposit ML-DSA-65 kira-kira 3,3 KB + kunci publik ~2 KB.
	k := key(t, KindMLDSA65Ed25519)
	sig, _ := k.Sign(RoleServer, make([]byte, 32), nil)
	pub := k.Public().Marshal()
	t.Logf("ML-DSA-65+Ed25519: tanda tangan=%d B, kunci publik=%d B", len(sig), len(pub))
	if len(sig) > 3500 || len(pub) > 2200 {
		t.Fatalf("ukuran bukti melebihi perkiraan PRD: sig=%d pub=%d", len(sig), len(pub))
	}
}

func TestFR205_CompositeMLDSA65RSA3072(t *testing.T) {
	k := key(t, KindMLDSA65RSA3072)
	if k.Public().RSABits() != 3072 {
		t.Fatalf("RSA bits = %d", k.Public().RSABits())
	}
	exp := make([]byte, 32)
	sig, _ := k.Sign(RoleServer, exp, nil)
	if err := k.Public().Verify(RoleServer, exp, nil, sig); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(sig)
	bad[len(bad)-1] ^= 1
	if k.Public().Verify(RoleServer, exp, nil, bad) == nil {
		t.Fatal("komponen RSA rusak harus ditolak")
	}
}

func TestFR210_PureRSAIdentity(t *testing.T) {
	k := key(t, KindRSA3072)
	exp := make([]byte, 32)
	sig, _ := k.Sign(RoleClient, exp, nil)
	if err := k.Public().Verify(RoleClient, exp, nil, sig); err != nil {
		t.Fatal(err)
	}
	if k.Public().RSABits() < 3072 {
		t.Fatal("rsa3072 harus >= 3072 bit")
	}
}

func TestFR207_KeygenFileFormatRoundTrip(t *testing.T) {
	for _, kind := range allKinds {
		k := key(t, kind)
		pemBytes := k.MarshalPrivate()
		if !strings.Contains(string(pemBytes), "BEGIN SSH35 PRIVATE KEY") {
			t.Fatal("format PEM tidak sesuai dokumen")
		}
		k2, err := ParsePrivate(pemBytes)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		exp := make([]byte, 32)
		sig, _ := k2.Sign(RoleClient, exp, nil)
		if err := k.Public().Verify(RoleClient, exp, nil, sig); err != nil {
			t.Fatalf("%s: kunci hasil parse harus identik: %v", kind, err)
		}
		line := k.Public().MarshalAuthorized()
		p2, err := ParseAuthorized(line)
		if err != nil || p2.DeviceID() != k.Public().DeviceID() {
			t.Fatalf("%s: kunci publik teks: %v", kind, err)
		}
	}
}

func TestFR207_ParseRejectsGarbage(t *testing.T) {
	if _, err := ParsePrivate([]byte("bukan pem")); err == nil {
		t.Fatal("harus gagal")
	}
	if _, err := ParsePublic([]byte{0, 0, 0, 5, 'a'}); err == nil {
		t.Fatal("harus gagal")
	}
	if _, err := ParsePublic(bytes.Repeat([]byte{0xff}, 100)); err == nil {
		t.Fatal("panjang absurd harus ditolak sebelum alokasi")
	}
	if _, err := ParseAuthorized("ssh-ed25519 AAAA x"); err == nil {
		t.Fatal("format salah harus ditolak")
	}
}

func TestFR309_DeviceIDFormat(t *testing.T) {
	k := key(t, KindMLDSA65Ed25519)
	id := k.Public().DeviceID()
	if !strings.HasPrefix(id, "d35-") || len(id) > 63 {
		t.Fatalf("id = %q (%d)", id, len(id))
	}
	if strings.ToLower(id) != id {
		t.Fatal("harus huruf kecil")
	}
	if err := ParseDeviceID(id); err != nil {
		t.Fatal(err)
	}
	if id != k.Public().DeviceID() {
		t.Fatal("harus deterministik")
	}
	if key(t, KindEd25519).Public().DeviceID() == id {
		t.Fatal("kunci berbeda harus ID berbeda")
	}
	// satu karakter salah → checksum menolak
	bad := []byte(id)
	if bad[10] == 'a' {
		bad[10] = 'b'
	} else {
		bad[10] = 'a'
	}
	if ParseDeviceID(string(bad)) == nil {
		t.Fatal("checksum harus menangkap salah ketik")
	}
	if ParseDeviceID("d35-"+strings.Repeat("a", 80)) == nil || ParseDeviceID("xyz") == nil {
		t.Fatal("format lain harus ditolak")
	}
}
