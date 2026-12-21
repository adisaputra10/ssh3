package data_test

import (
	"os/exec"
	"strings"
	"testing"
)

// NFR-12 / aturan dependensi PRD: bidang data relay tidak boleh mengimpor crypto/identity,
// sehingga relay tidak punya jalur kode untuk menafsirkan identitas atau isi sesi.
func TestNFR12_RelayDataDoesNotImportIdentityOrSSH(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/adisaputra10/ssh3/internal/relay/data").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, bad := range []string{"internal/crypto/identity", "internal/listener", "internal/engine", "internal/service", "x/crypto/ssh", "internal/ca"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("relay/data mengimpor %s", bad)
		}
	}
}
