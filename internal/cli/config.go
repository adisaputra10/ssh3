package cli

// Berkas konfigurasi YAML untuk `ssh3 login` dan `ssh3 ca`. Kuncinya sama dengan nama flag;
// flag di baris perintah mengalahkan isi berkas.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// pathKeys: nilai relatif dihitung dari folder berkas konfigurasi, bukan folder kerja.
var pathKeys = []string{"ca-cert", "cert-out", "key", "out"}

// defaultConfig mengembalikan <config user>/ssh3/NAMA.yaml bila ada, selain itu kosong.
func defaultConfig(name string) string {
	p := filepath.Join(filepath.Dir(defaultPins()), name+".yaml")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// applyConfig mengisi flag yang tidak diberikan di baris perintah dari berkas YAML. extra memuat
// kunci yang hanya boleh ada di berkas (mis. rahasia, agar tidak muncul di daftar proses). Kunci
// tak dikenal ditolak supaya salah ketik tidak diam-diam diabaikan.
func applyConfig(fs *flag.FlagSet, path string, extra map[string]*string) error {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return usagef("config: %v", err)
	}
	var values map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
	if err := dec.Decode(&values); err != nil && !errors.Is(err, io.EOF) {
		return usagef("config %s: %v", path, err)
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for key, raw := range values {
		if raw == nil {
			continue
		}
		sep := ","
		if key == "scopes" {
			sep = " "
		}
		value, err := scalar(raw, sep)
		if err != nil {
			return usagef("config %s: %s: %v", path, key, err)
		}
		if p, ok := extra[key]; ok {
			*p = value
			continue
		}
		if key == "config" || fs.Lookup(key) == nil {
			return usagef("config %s: kunci tidak dikenal %q", path, key)
		}
		if given[key] {
			continue
		}
		if slices.Contains(pathKeys, key) && value != "" && !filepath.IsAbs(value) {
			value = filepath.Join(filepath.Dir(path), value)
		}
		if err := fs.Set(key, value); err != nil {
			return usagef("config %s: %s: %v", path, key, err)
		}
	}
	return nil
}

// scalar meratakan nilai YAML (teks, angka, boolean, atau daftar) menjadi teks flag.
func scalar(v any, sep string) (string, error) {
	switch x := v.(type) {
	case string, bool, int:
		return fmt.Sprint(x), nil
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			s, ok := e.(string)
			if !ok {
				return "", errors.New("isi daftar harus teks")
			}
			parts[i] = s
		}
		return strings.Join(parts, sep), nil
	}
	return "", errors.New("harus teks, angka, boolean, atau daftar")
}
