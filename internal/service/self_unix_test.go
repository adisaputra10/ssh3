//go:build linux

package service

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Layanan systemd tidak menyetel SHELL/HOME: tanpa user yang diminta, sesi tetap harus
// memakai login shell dan home dari akun proses (seperti sshd).
func TestSessionUsesOwnLoginShellWithoutEnv(t *testing.T) {
	a := selfAccount()
	if a == nil {
		t.Skip("akun proses tidak terbaca")
	}
	t.Setenv("SHELL", "")
	t.Setenv("HOME", "")
	var out bytes.Buffer
	if _, err := OSExec(context.Background(), `echo "$SHELL|$HOME|$PWD"`, strings.NewReader(""), &out, &out); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(out.String()), a.Shell+"|"+a.Home+"|"+a.Home; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
