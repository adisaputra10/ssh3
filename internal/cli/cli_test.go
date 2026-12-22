package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFR101_MultiCallRoles(t *testing.T) {
	cases := []struct {
		argv []string
		role Role
		util string
	}{
		{[]string{"ssh35"}, RoleClient, ""},
		{[]string{"ssh35", "server"}, RoleServer, ""},
		{[]string{"ssh35", "agent"}, RoleAgent, ""},
		{[]string{"ssh35", "relay"}, RoleRelay, ""},
		{[]string{"ssh35", "ca"}, RoleCA, ""},
		{[]string{"/usr/sbin/ssh35d"}, RoleServer, ""},
		{[]string{`C:\bin\ssh35-agent.exe`}, RoleAgent, ""},
		{[]string{"ssh35-relay"}, RoleRelay, ""},
		{[]string{"ssh35-ca"}, RoleCA, ""},
		{[]string{"ssh35", "keygen"}, RoleClient, "keygen"},
		{[]string{"ssh3", "keygen"}, RoleClient, "keygen"},
		{[]string{"ssh3-agent"}, RoleAgent, ""},
		{[]string{"ssh3.exe", "ls"}, RoleClient, "ls"},
		{[]string{"ssh35", "user@host"}, RoleClient, ""},
	}
	for _, c := range cases {
		r, u, _ := Resolve(c.argv)
		if r != c.role || u != c.util {
			t.Errorf("%v → %s/%q, mau %s/%q", c.argv, r, u, c.role, c.util)
		}
	}
}

func TestFR101_ServerRoleInactiveWithoutConfig(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Main([]string{"ssh35", "server"}, &out, &errb); code == 0 {
		t.Fatal("peran server tanpa konfigurasi tidak boleh sukses/membuka port")
	}
	if !bytes.Contains(errb.Bytes(), []byte("explicit configuration")) {
		t.Fatalf("pesan: %s", errb.String())
	}
}

func TestConfigDirDarwinXDG(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("khusus darwin")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")

	// Migrasi otomatis dari ~/Library/Application Support/ssh3 ke ~/.config/ssh3.
	legacy := filepath.Join(home, "Library", "Application Support", "ssh3")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "id.pub"), []byte("test-key\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	want := filepath.Join(home, ".config", "ssh3", "pins.json")
	if got := defaultPins(); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "ssh3", "id.pub")); err != nil {
		t.Fatalf("migrasi tidak memindahkan id.pub: %v", err)
	}

	// XDG_CONFIG_HOME dihormati bila diset absolut.
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got, want := defaultPins(), filepath.Join(xdg, "ssh3", "pins.json"); got != want {
		t.Fatalf("xdg: got %q want %q", got, want)
	}
}
