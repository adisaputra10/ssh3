// Package pinstore menyimpan protokol yang pernah dipakai tiap host (pin) agar penurunan
// ke SSH2 tidak terjadi diam-diam.
//
// Requirement: FR-602. Catatan: PRD menyebut bbolt; berkas JSON atomik dipakai di sini
// (jumlah entri kecil, tanpa dependensi CGO). Dicatat di docs/COVERAGE.md.
package pinstore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry adalah satu pin.
type Entry struct {
	// User: user bawaan server SSH3.5, dipakai lagi bila harus turun ke SSH2.
	User      string    `json:"user,omitempty"`
	Proto     string    `json:"proto"` // "ssh35" atau "ssh2"
	DeviceID  string    `json:"device_id,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
}

// fileMu menjaga tulis bersamaan dari beberapa Store dalam satu proses (`ssh3 run`).
var fileMu sync.Mutex

// reload membaca ulang berkas agar pin yang ditulis Store lain tidak tertimpa.
func (s *Store) reload() error {
	n, err := Open(s.path)
	if err != nil {
		return err
	}
	s.m = n.m
	return nil
}

// Store adalah penyimpan pin berbasis berkas.
type Store struct {
	path string
	mu   sync.Mutex
	m    map[string]Entry
}

// Open membuka (atau membuat) store.
func Open(path string) (*Store, error) {
	s := &Store{path: path, m: map[string]Entry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.m); err != nil {
		return nil, err
	}
	return s, nil
}

// Get mengembalikan pin untuk host.
func (s *Store) Get(host string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[host]
	return e, ok
}

// Set menyimpan pin dan menulis berkas secara atomik. Pin ssh35 tidak pernah diturunkan
// otomatis ke ssh2: pemanggil harus Forget secara eksplisit.
func (s *Store) Set(host string, e Entry) error {
	fileMu.Lock()
	defer fileMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return err
	}
	if old, ok := s.m[host]; ok && old.Proto == "ssh35" && e.Proto != "ssh35" {
		return errors.New("pinstore: pin ssh35 tidak boleh diganti ke protokol lebih lemah; gunakan Forget")
	}
	if e.FirstSeen.IsZero() {
		e.FirstSeen = time.Now().UTC()
	}
	s.m[host] = e
	return s.save()
}

// Forget menghapus pin (tindakan eksplisit pengguna).
func (s *Store) Forget(host string) error {
	fileMu.Lock()
	defer fileMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return err
	}
	delete(s.m, host)
	return s.save()
}

func (s *Store) save() error {
	b, err := json.MarshalIndent(s.m, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pins-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
