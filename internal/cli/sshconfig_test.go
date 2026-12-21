package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSHConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := "# x\r\nHost vm web-?\r\n  HostName 10.0.0.1\r\n  User=root\r\n  Port 2200\r\n  IdentityFile ~/.ssh/k\r\n" +
		"Host jump !jump2\r\n  ProxyJump bastion\r\nHost *\r\n  User lain\r\n"
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	want := sshHost{hostName: "10.0.0.1", user: "root", port: "2200", identity: filepath.Join(home, ".ssh", "k")}
	for _, alias := range []string{"vm", "web-1"} {
		if got := lookupSSHConfig(alias); got != want {
			t.Errorf("%s: %+v", alias, got)
		}
	}
	if got := lookupSSHConfig("jump"); got.proxy != "bastion" || got.user != "lain" {
		t.Errorf("jump: %+v", got)
	}
	if got := lookupSSHConfig("lainnya"); got != (sshHost{user: "lain"}) {
		t.Errorf("lainnya: %+v", got)
	}
}
