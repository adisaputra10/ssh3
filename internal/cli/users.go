package cli

// Kebijakan `user@host` di server, mengikuti sshd.

import (
	"errors"
	"os"
	"os/user"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	"github.com/adisaputra10/ssh3/internal/service"
)

var errUser = errors.New("tidak diizinkan sebagai user ini")

// userPolicy35: server root menjalankan sesi sebagai user yang diminta bila kunci ada di daftar
// pusat (pemegangnya sudah setara root) atau di ~/.ssh/authorized_keys user itu. Sertifikat SSO
// dan server non-root hanya boleh memakai user proses server.
func userPolicy35(name string, pub *identity.PublicKey, base service.Principal, ok bool) (service.Principal, error) {
	own := isSelf(name)
	if !service.CanSwitchUser() || (ok && base.Source == "cert") {
		if ok && own {
			return base, nil
		}
		return base, errUser
	}
	acct, err := service.LookupAccount(name)
	if err != nil {
		return base, errUser
	}
	if !ok {
		if !userHasKey35(acct, pub) {
			return base, errUser
		}
		base = service.Principal{Name: pub.DeviceID(), Source: "authorized_keys"}
	}
	base.Account = acct
	return base, nil
}

// selfName: user proses ini tanpa awalan domain Windows.
func selfName() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.Username[strings.LastIndex(u.Username, `\`)+1:]
}

func isSelf(name string) bool {
	self := selfName()
	if os.PathSeparator == '\\' {
		return strings.EqualFold(self, name)
	}
	return self == name
}

func userHasKey35(a *service.Account, pub *identity.PublicKey) bool {
	lines, err := a.AuthorizedKeys()
	if err != nil {
		return false
	}
	for _, line := range lines {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "ssh35-pub ") {
			continue
		}
		if p, err := identity.ParseAuthorized(line); err == nil && p.DeviceID() == pub.DeviceID() {
			return true
		}
	}
	return false
}

// userHasSSHKey memeriksa kunci OpenSSH di authorized_keys user. Baris beropsi (command=, from=)
// dilewati karena pembatasannya belum bisa ditegakkan.
func userHasSSHKey(name string, key ssh.PublicKey) bool {
	if !service.CanSwitchUser() {
		return false
	}
	a, err := service.LookupAccount(name)
	if err != nil {
		return false
	}
	lines, err := a.AuthorizedKeys()
	if err != nil {
		return false
	}
	for _, line := range lines {
		k, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(opts) != 0 || string(k.Marshal()) != string(key.Marshal()) {
			continue
		}
		if rk, ok := k.(ssh.CryptoPublicKey); ok {
			if checkSSHKey(rk, k.Type()) != nil {
				continue
			}
		}
		return true
	}
	return false
}
