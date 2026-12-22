package service

// Akun OS tujuan sebuah sesi, seperti `user@host` pada sshd.

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Account adalah user OS yang diminta klien. Proses dijalankan sebagai user ini.
type Account struct {
	Name, Home, Shell string
	UID, GID          uint32
	Groups            []uint32
}

type accountKey struct{}

func withAccount(ctx context.Context, a *Account) context.Context {
	if a == nil {
		return ctx
	}
	return context.WithValue(ctx, accountKey{}, a)
}

func accountFrom(ctx context.Context) *Account {
	a, _ := ctx.Value(accountKey{}).(*Account)
	return a
}

// AuthorizedKeys membaca ~/.ssh/authorized_keys milik akun. Seperti StrictModes sshd, berkas
// atau folder yang bisa ditulis pihak lain ditolak.
func (a *Account) AuthorizedKeys() ([]string, error) {
	dir := filepath.Join(a.Home, ".ssh")
	path := filepath.Join(dir, "authorized_keys")
	for _, p := range []string{a.Home, dir, path} {
		if err := checkOwned(p, a.UID); err != nil {
			return nil, err
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil, errors.New("authorized_keys is not a regular file or is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	return strings.Split(string(b), "\n"), nil
}
