package core_test

import (
	"os/exec"
	"strings"
	"testing"
)

// core adalah paket paling bawah: tidak boleh bergantung pada paket internal lain.
func TestArch_CoreHasNoInternalDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/adisaputra10/ssh3/internal/core").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "github.com/adisaputra10/ssh3/") && !strings.HasSuffix(l, "/internal/core") {
			t.Errorf("core mengimpor %s", l)
		}
	}
}

func TestFR405_CapabilityExtensionsRoundTrip(t *testing.T) {
	c := capab()
	got := roundTrip(c)
	if !got.Allows("direct-tcpip", "a:1") || got.Allows("direct-tcpip", "b:2") || got.Allows("session", "") {
		t.Fatalf("%+v", got)
	}
	// ekstensi ada tetapi kosong = tolak semua, bukan izinkan semua
	empty := roundTripExt(map[string]string{"ssh35-kinds@ssh35.dev": ""})
	if empty.Allows("session", "") {
		t.Fatal("ekstensi kosong harus menolak semua")
	}
}
