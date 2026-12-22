package cli

import (
	"bytes"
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
