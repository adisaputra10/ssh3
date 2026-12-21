package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adisaputra10/ssh3/internal/relay/control"
)

func TestSessionLog_RetentionAndInjection(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"sessions-2000-01-01.log", "lain.txt"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	l, err := openSessionLog(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	day := time.Date(2030, 5, 10, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return day }
	l.Write("web", "h1", control.LogRecord{User: "a", Event: "start", Detail: "exec ls\n2030-01-01 root@web palsu\x1b[31m"})
	got, _ := os.ReadFile(filepath.Join(dir, "web", "sessions-2030-05-10.log"))
	if strings.Count(string(got), "\n") != 1 || strings.Contains(string(got), "\x1b") || !strings.Contains(string(got), "a@web host=h1") {
		t.Fatalf("%q", got)
	}
	l.Write("db", "h2", control.LogRecord{User: "b", Event: "start"})
	l.Write("..", "h3", control.LogRecord{Event: "start"})
	other, _ := os.ReadFile(filepath.Join(dir, "db", "sessions-2030-05-10.log"))
	if !strings.Contains(string(other), "b@db") || strings.Contains(string(other), "a@web") {
		t.Fatalf("log tiap agent harus terpisah: %q", other)
	}
	if _, err := os.Stat(filepath.Join(dir, "_", "sessions-2030-05-10.log")); err != nil {
		t.Fatal("nama berbahaya harus dinetralkan:", err)
	}
	day = day.AddDate(0, 0, 2) // masih dalam 3 hari
	l.Write("web", "h1", control.LogRecord{Event: "end"})
	if _, err := os.Stat(filepath.Join(dir, "web", "sessions-2030-05-10.log")); err != nil {
		t.Fatal("belum waktunya dihapus")
	}
	day = day.AddDate(0, 0, 1)
	l.Write("web", "h1", control.LogRecord{Event: "end"})
	if _, err := os.Stat(filepath.Join(dir, "web", "sessions-2030-05-10.log")); !os.IsNotExist(err) {
		t.Fatal("harus dihapus", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "db")); !os.IsNotExist(err) {
		t.Fatal("folder kosong harus dihapus", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "lain.txt")); err != nil {
		t.Fatal("berkas lain tidak boleh disentuh")
	}
}

func TestCleanLine(t *testing.T) {
	if got := cleanLine("\x1b]0;judul\x07\x1b[01;32muser@h\x1b[00m:~$ lx\bs -la\r"); got != "user@h:~$ ls -la" {
		t.Fatalf("%q", got)
	}
}
