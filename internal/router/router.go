// Package router memilih jalur langsung atau relay dan mengingat jaringan tempat jalur langsung gagal.
//
// Requirement: FR-603. Catatan: relay di sini masih UDP (FR-304 HTTP/2 belum ada), jadi jaringan
// yang memblokir SEMUA UDP belum terlayani.
package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Path adalah jalur terpilih.
type Path string

const (
	Direct Path = "direct"
	Relay  Path = "relay"
)

// Probe memeriksa satu jalur.
type Probe func(context.Context) error

// Router menyimpan memori kegagalan jalur langsung per (jaringan, target).
type Router struct {
	TTL  time.Duration // default 10 menit
	Now  func() time.Time
	File string // kosong = hanya di memori

	mu      sync.Mutex
	blocked map[string]time.Time
}

// Open memuat memori router dari berkas (boleh belum ada).
func Open(file string) *Router {
	r := &Router{File: file, blocked: map[string]time.Time{}}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &r.blocked)
		if r.blocked == nil {
			r.blocked = map[string]time.Time{}
		}
	}
	return r
}

func (r *Router) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Choose memilih jalur. direct atau relay boleh nil bila jalur itu tidak tersedia.
func (r *Router) Choose(ctx context.Context, network, target string, direct, relay Probe) (Path, string, error) {
	key := network + "|" + target
	ttl := r.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	r.mu.Lock()
	if r.blocked == nil {
		r.blocked = map[string]time.Time{}
	}
	at, seen := r.blocked[key]
	skip := seen && r.now().Sub(at) < ttl && relay != nil
	r.mu.Unlock()

	var errs []error
	if direct != nil && !skip {
		if err := direct(ctx); err == nil {
			r.set(key, false)
			return Direct, "jalur langsung berhasil", nil
		} else {
			errs = append(errs, fmt.Errorf("langsung: %w", err))
			r.set(key, true)
		}
	}
	if relay != nil {
		err := relay(ctx)
		if err == nil {
			if skip {
				return Relay, "jaringan ini tercatat gagal langsung", nil
			}
			return Relay, "jalur langsung gagal", nil
		}
		errs = append(errs, fmt.Errorf("relay: %w", err))
	}
	if skip && direct != nil { // memori salah atau relay mati: coba langsung lagi
		if err := direct(ctx); err == nil {
			r.set(key, false)
			return Direct, "relay gagal, jalur langsung pulih", nil
		} else {
			errs = append(errs, fmt.Errorf("langsung: %w", err))
		}
	}
	if len(errs) == 0 {
		return "", "", errors.New("router: tidak ada jalur")
	}
	return "", "", errors.Join(errs...)
}

func (r *Router) set(key string, blocked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if blocked {
		r.blocked[key] = r.now()
	} else {
		delete(r.blocked, key)
	}
	if r.File == "" {
		return
	}
	if b, err := json.Marshal(r.blocked); err == nil {
		dir := filepath.Dir(r.File)
		if os.MkdirAll(dir, 0o700) == nil {
			if f, err := os.CreateTemp(dir, ".routes-*.tmp"); err == nil {
				tmp := f.Name()
				_, werr := f.Write(b)
				cerr := f.Chmod(0o600)
				clerr := f.Close()
				if werr == nil && cerr == nil && clerr == nil {
					if os.Rename(tmp, r.File) != nil {
						_ = os.Remove(tmp)
					}
				} else {
					_ = os.Remove(tmp)
				}
			}
		}
	}
}

// NetworkID mengidentifikasi jaringan saat ini: alamat lokal yang dipakai menuju target.
func NetworkID(target string) string {
	c, err := net.Dial("udp", target) // tidak mengirim paket
	if err != nil {
		return "unknown"
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}
