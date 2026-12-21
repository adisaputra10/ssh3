package cli

// `ssh3 daemon --config F`: server, relay, dan agent diaktifkan lewat satu berkas YAML.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// defaultDaemonConfig: /etc/ssh3/config.yaml bila ada (server), selain itu daemon.yaml milik user.
func defaultDaemonConfig() string {
	const system = "/etc/ssh3/config.yaml"
	if runtime.GOOS != "windows" && fileExists(system) {
		return system
	}
	return filepath.Join(filepath.Dir(defaultPins()), "daemon.yaml")
}

// Urutan penting: relay harus sudah menulis sertifikatnya sebelum agent di proses yang sama.
var daemonRoles = []string{"server", "relay", "agent"}

// daemonArgs mengubah satu bagian config menjadi argumen flag. Kunci tak dikenal ditolak oleh
// flag set perannya.
func daemonArgs(path string, section map[string]any) (args []string, enabled bool, err error) {
	for key, raw := range section {
		if key == "enabled" {
			on, ok := raw.(bool)
			if !ok {
				return nil, false, errors.New("enabled harus true atau false")
			}
			if !on {
				return nil, false, nil
			}
			continue
		}
		if raw == nil {
			continue
		}
		value, err := scalar(raw, ",")
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", key, err)
		}
		isPath := slices.Contains([]string{"host-key", "authorized-keys", "agents", "clients", "trusted-ca", "cert-out", "audit-log", "password-file", "relay-ca", "log-dir", "token-file", "relay-token-file"}, key)
		if isPath && value != "" && !filepath.IsAbs(value) {
			value = filepath.Join(filepath.Dir(path), value)
		}
		args = append(args, "--"+key+"="+value)
	}
	slices.Sort(args)
	return args, true, nil
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func runDaemon(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flags("daemon", stderr)
	path := fs.String("config", defaultDaemonConfig(), "berkas konfigurasi YAML")
	if err := parse(fs, args); err != nil {
		return err
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		return usagef("config: %v", err)
	}
	var conf map[string]map[string]any
	if err := yaml.NewDecoder(bytes.NewReader(b)).Decode(&conf); err != nil && !errors.Is(err, io.EOF) {
		return usagef("config %s: %v", *path, err)
	}
	for name := range conf {
		if !slices.Contains(daemonRoles, name) {
			return usagef("config %s: bagian tidak dikenal %q (server, relay, agent)", *path, name)
		}
	}
	roles := map[string][]string{}
	for _, name := range daemonRoles {
		section, present := conf[name]
		if !present {
			continue
		}
		a, enabled, err := daemonArgs(*path, section)
		if err != nil {
			return usagef("config %s: %s: %v", *path, name, err)
		}
		if enabled {
			roles[name] = a
		}
	}
	if len(roles) == 0 {
		return usagef("config %s: tidak ada peran yang aktif", *path)
	}

	out, errw := &lockedWriter{w: stdout}, &lockedWriter{w: stderr}
	cx, cancel := context.WithCancel(ctx)
	defer cancel()
	run := map[string]func(context.Context, []string, io.Writer, io.Writer) error{"server": runServer, "relay": runRelay, "agent": runAgent}
	errc := make(chan error, len(roles))
	for _, name := range daemonRoles {
		a, ok := roles[name]
		if !ok {
			continue
		}
		if name == "agent" && roles["relay"] != nil {
			waitRelayCert(cx, conf["agent"], *path)
		}
		fmt.Fprintf(out, "peran %s aktif\n", name)
		go func() {
			err := run[name](cx, a, out, errw)
			if err != nil {
				err = fmt.Errorf("%s: %w", name, err)
			}
			errc <- err
		}()
	}
	// Satu peran gagal menghentikan semuanya, supaya systemd melihat kegagalan.
	var first error
	for range roles {
		if err := <-errc; err != nil && first == nil {
			first = err
			cancel()
		}
	}
	return first
}

func waitRelayCert(ctx context.Context, agent map[string]any, path string) {
	file, _ := agent["relay-ca"].(string)
	if file == "" {
		return
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(filepath.Dir(path), file)
	}
	for i := 0; i < 50 && ctx.Err() == nil; i++ {
		if st, err := os.Stat(file); err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}
