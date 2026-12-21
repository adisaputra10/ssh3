package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adisaputra10/ssh3/internal/relay/control"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfig_ValuesListsPrecedenceAndRelativePaths(t *testing.T) {
	path := write(t, "\ufeffissuer: https://file\nclient-id: dari-berkas\nallow-domain: [a.test, b.test]\nscopes: [openid, email]\nttl: 2h\nno-browser: true\nkey: k/ca\nclient-secret: s3\n")
	fs := flags("x", &bytes.Buffer{})
	issuer := fs.String("issuer", "", "")
	id := fs.String("client-id", "", "")
	domains := fs.String("allow-domain", "", "")
	scopes := fs.String("scopes", "", "")
	ttl := fs.Duration("ttl", 0, "")
	noBrowser := fs.Bool("no-browser", false, "")
	key := fs.String("key", "", "")
	if err := parse(fs, []string{"--client-id", "dari-flag"}); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := applyConfig(fs, path, map[string]*string{"client-secret": &secret}); err != nil {
		t.Fatal(err)
	}
	if *issuer != "https://file" || *id != "dari-flag" || *domains != "a.test,b.test" || *scopes != "openid email" ||
		ttl.Hours() != 2 || !*noBrowser || secret != "s3" || *key != filepath.Join(filepath.Dir(path), "k", "ca") {
		t.Fatal(*issuer, *id, *domains, *scopes, *ttl, *noBrowser, secret, *key)
	}
}

func TestConfig_Rejects(t *testing.T) {
	for _, body := range []string{"isuer: x", "config: y", "client-secret: s", "issuer: {a: b}", "ttl: lama", "issuer: [", "- a"} {
		fs := flags("x", &bytes.Buffer{})
		fs.String("issuer", "", "")
		fs.Duration("ttl", 0, "")
		fs.String("config", "", "")
		if err := applyConfig(fs, write(t, body), nil); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// Contoh di docs/examples harus diterima: galat yang muncul bukan galat konfigurasi.
func TestConfig_Examples(t *testing.T) {
	var out bytes.Buffer
	err := runLogin(context.Background(), []string{"--config", "../../docs/examples/login.yaml", "--issuer", "http://127.0.0.1:1"}, &out, &out)
	if err == nil || errors.Is(err, errUsage) {
		t.Fatal("login:", err)
	}
	err = runCA(context.Background(), []string{"--config", "../../docs/examples/ca.yaml"}, &out, &out)
	if !errors.Is(err, os.ErrNotExist) { // konfigurasi lolos; kunci CA contoh memang tidak ada
		t.Fatal("ca:", err)
	}
}

func TestUptimeFormat(t *testing.T) {
	for sec, want := range map[int64]string{0: "0s", 45: "45s", 125: "2m5s", 3*3600 + 720: "3h12m", 2*86400 + 4*3600: "2d4h"} {
		if got := uptime(sec); got != want {
			t.Errorf("%d: %s", sec, got)
		}
	}
}

func TestMatchNode(t *testing.T) {
	nodes := []control.Node{{Name: "laptop", Hostname: "pc"}, {Name: "wsl", Hostname: "pc"}, {Name: "web", Hostname: "srv1"}, {Name: "srv2", Hostname: "lain"}, {Name: "x", Hostname: "srv2"}}
	for in, want := range map[string]string{"web": "web", "srv1": "web", "srv2": "srv2", "tidakada": ""} {
		if got, err := matchNode(nodes, in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	if _, err := matchNode(nodes, "pc"); err == nil || !strings.Contains(err.Error(), "laptop, wsl") {
		t.Error("hostname kembar harus ditolak:", err)
	}
}

func TestMigrateConfigDir(t *testing.T) {
	root := t.TempDir()
	old, dir := filepath.Join(root, "ssh35"), filepath.Join(root, "ssh3")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "id"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	migrateConfigDir(old, dir)
	if b, err := os.ReadFile(filepath.Join(dir, "id")); err != nil || string(b) != "k" || fileExists(old) {
		t.Fatal("folder lama tidak dipindah", err)
	}
	// folder baru sudah ada: yang lama tidak disentuh
	os.MkdirAll(old, 0o700)
	migrateConfigDir(old, dir)
	if !fileExists(old) {
		t.Fatal("folder lama tidak boleh ditimpa")
	}
}
