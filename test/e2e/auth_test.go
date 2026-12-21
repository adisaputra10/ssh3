package e2e

// Password di server kita: mati secara bawaan, aktif hanya dengan --password-file.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPassword_ServerOptIn_OurClientAndRealOpenSSH(t *testing.T) {
	b := prepare(t)
	const pw = "UjiPasswordPanjang123"
	ask, body := filepath.Join(b.dir, "askpass.sh"), "#!/bin/sh\necho \"$SSH35_TEST_SECRET\"\n"
	if runtime.GOOS == "windows" {
		ask, body = filepath.Join(b.dir, "askpass.cmd"), "@echo off\r\necho %SSH35_TEST_SECRET%\r\n"
	}
	os.WriteFile(ask, []byte(body), 0o700)
	run := func(secretValue, bin string, extra []string, args ...string) (string, int) {
		cx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cx, bin, args...)
		cmd.Env = append(append(os.Environ(), "SSH35_ASKPASS="+ask, "SSH35_TEST_SECRET="+secretValue, "HOME="+b.dir, "USERPROFILE="+b.dir), extra...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		_ = cmd.Run()
		return out.String(), cmd.ProcessState.ExitCode()
	}
	pwFile := filepath.Join(b.dir, "passwords")
	if o, c := run(pw, b.bin, nil, "passwd", pwFile, "budi"); c != 0 {
		t.Fatal(o)
	}
	if data, _ := os.ReadFile(pwFile); strings.Contains(string(data), pw) || !strings.HasPrefix(string(data), "budi:$2") {
		t.Fatalf("password harus disimpan sebagai hash bcrypt: %s", data)
	}
	if _, c := run("pendek", b.bin, nil, "passwd", pwFile, "ani"); c == 0 {
		t.Fatal("password pendek harus ditolak")
	}
	connect := func(out *syncBuf, addr, secretValue, user string) (string, int) {
		kh := knownHostsFor(t, b, addr, out.String())
		return run(secretValue, b.bin, nil, "connect", "--password", "--known-hosts", kh, "--pins", filepath.Join(b.dir, "pp.json"), user+"@"+addr, "echo", "masuk-password")
	}

	// bawaan: tanpa --password-file, password TIDAK diterima
	addSSH2(t, b)
	addr, out := startServer(t, b)
	if o, c := connect(out, addr, pw, "budi"); c == 0 {
		t.Fatalf("password harus mati secara bawaan: %s", o)
	}
	// diaktifkan eksplisit
	addr, out = startServer(t, b, "--password-file", pwFile)
	if o, c := connect(out, addr, pw, "budi"); c != 0 || !strings.Contains(o, "masuk-password") {
		t.Fatalf("%d %s", c, o)
	}
	if o, c := connect(out, addr, "PasswordYangSalah1", "budi"); c == 0 {
		t.Fatalf("salah: %s", o)
	}
	if o, c := connect(out, addr, pw, "orang-lain"); c == 0 {
		t.Fatalf("pengguna tak dikenal: %s", o)
	}
	// klien OpenSSH asli dengan password
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh tidak ada")
	}
	_, port, _ := strings.Cut(addr, ":")
	o, c := run(pw, sshBin, []string{"SSH_ASKPASS=" + ask, "SSH_ASKPASS_REQUIRE=force"}, "-F", "none",
		"-o", "UserKnownHostsFile="+knownHostsFor(t, b, addr, out.String()), "-o", "StrictHostKeyChecking=yes",
		"-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-p", port, "budi@127.0.0.1", "echo", "dari-ssh-asli")
	if c != 0 || !strings.Contains(o, "dari-ssh-asli") {
		t.Fatalf("%d %s", c, o)
	}
}
