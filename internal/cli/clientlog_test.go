package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func boolp(b bool) *bool { return &b }

func TestClientLogSettings(t *testing.T) {
	pins := filepath.Join("cfg", "pins.json")
	cases := []struct {
		name string
		cc   clientConfig
		on   bool
		dir  string
		days int
	}{
		{"off by default", clientConfig{}, false, filepath.Join("cfg", "logs"), 30},
		{"log: true uses the default folder", clientConfig{Log: boolp(true)}, true, filepath.Join("cfg", "logs"), 30},
		{"log-dir alone turns it on", clientConfig{LogDir: "/var/l"}, true, "/var/l", 30},
		{"log: false wins over log-dir", clientConfig{Log: boolp(false), LogDir: "/var/l"}, false, "/var/l", 30},
		{"retention", clientConfig{Log: boolp(true), LogDays: 7}, true, filepath.Join("cfg", "logs"), 7},
	}
	for _, c := range cases {
		dir, days, on := clientLogSettings(c.cc, pins)
		if on != c.on || dir != c.dir || days != c.days {
			t.Errorf("%s: got on=%v dir=%q days=%d", c.name, on, dir, days)
		}
	}
}

// An exec session writes a start and an end record under <dir>/<target>/sessions-<UTC day>.log.
func TestClientLogRecordsExec(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(closeClientLogs)
	pins := filepath.Join(dir, "pins.json")
	cc := clientConfig{Log: boolp(true), LogDir: filepath.Join(dir, "logs")}
	var out bytes.Buffer
	w, done := startClientLog(cc, pins, "web1", "root", "ssh35", "relay", "df -h /", &out)
	if w != &out {
		t.Fatal("an exec session must not wrap the output writer")
	}
	done(3, nil)
	b, err := os.ReadFile(filepath.Join(dir, "logs", "web1", "sessions-"+time.Now().UTC().Format(time.DateOnly)+".log"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"root@web1", "host=ssh35/relay", "start: exec df -h /", "end: exit 3"} {
		if !strings.Contains(got, want) {
			t.Errorf("log lacks %q:\n%s", want, got)
		}
	}
}

// A shell records the screen lines (what the user sees), cleaned of escape sequences.
func TestClientLogRecordsShellScreen(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(closeClientLogs)
	cc := clientConfig{LogDir: filepath.Join(dir, "logs")}
	var out bytes.Buffer
	w, done := startClientLog(cc, filepath.Join(dir, "pins.json"), "db1", "adi", "ssh2", "direct", "", &out)
	w.Write([]byte("\x1b[32mhello\x1b[0m\r\nsecond line\r\n"))
	done(0, nil)
	if out.String() != "\x1b[32mhello\x1b[0m\r\nsecond line\r\n" {
		t.Fatalf("the terminal output must pass through unchanged: %q", out.String())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "logs", "db1", "sessions-"+time.Now().UTC().Format(time.DateOnly)+".log"))
	for _, want := range []string{"start: shell", "screen: hello", "screen: second line", "end: exit 0"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("log lacks %q:\n%s", want, b)
		}
	}
}

func TestClientLogOffWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(closeClientLogs)
	var out bytes.Buffer
	_, done := startClientLog(clientConfig{}, filepath.Join(dir, "pins.json"), "web1", "root", "ssh2", "direct", "ls", &out)
	done(0, nil)
	if _, err := os.Stat(filepath.Join(dir, "logs")); err == nil {
		t.Fatal("a disabled log must not create its folder")
	}
}

// Retention: files older than log-days are removed when the logger opens, including empty folders.
func TestClientLogRetentionRemovesOldDays(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(closeClientLogs)
	old := time.Now().UTC().AddDate(0, 0, -10).Format(time.DateOnly)
	recent := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	sub := filepath.Join(dir, "logs", "web1")
	os.MkdirAll(sub, 0o700)
	os.WriteFile(filepath.Join(sub, "sessions-"+old+".log"), []byte("x\n"), 0o600)
	os.WriteFile(filepath.Join(sub, "sessions-"+recent+".log"), []byte("x\n"), 0o600)
	os.WriteFile(filepath.Join(sub, "notes.txt"), []byte("keep\n"), 0o600) // not ours: must stay
	cc := clientConfig{Log: boolp(true), LogDir: filepath.Join(dir, "logs"), LogDays: 3}
	_, done := startClientLog(cc, filepath.Join(dir, "pins.json"), "web1", "root", "ssh2", "direct", "ls", &bytes.Buffer{})
	done(0, nil)
	for name, want := range map[string]bool{"sessions-" + old + ".log": false, "sessions-" + recent + ".log": true, "notes.txt": true} {
		if _, err := os.Stat(filepath.Join(sub, name)); (err == nil) != want {
			t.Errorf("%s: exists=%v, want %v", name, err == nil, want)
		}
	}
}
