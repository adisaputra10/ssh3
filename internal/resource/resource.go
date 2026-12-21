// Package resource memilih batas sumber daya dan urutan cipher dari probe perangkat.
//
// Requirement: FR-501 (profil server/laptop/mobile/edge), FR-502 (AES-GCM bila ada akselerasi,
// ChaCha20 bila tidak), FR-503 (batas memori per sesi/stream).
package resource

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/cpu"
)

// Device adalah hasil probe.
type Device struct {
	CPUs     int
	MemBytes uint64 // 0 = tidak diketahui
	HasAES   bool
	OS       string
}

// Probe membaca perangkat ini.
func Probe() Device {
	aes := (cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ) || (cpu.ARM64.HasAES && cpu.ARM64.HasPMULL) ||
		(runtime.GOOS == "darwin" && runtime.GOARCH == "arm64")
	return Device{CPUs: runtime.NumCPU(), MemBytes: totalMemory(), HasAES: aes, OS: runtime.GOOS}
}

// Class adalah profil sumber daya.
type Class string

const (
	Server Class = "server"
	Laptop Class = "laptop"
	Mobile Class = "mobile"
	Edge   Class = "edge"
)

// Limits adalah batas untuk satu profil. Anggaran replay terburuk per sesi = MaxChannels * ReplayBuf.
type Limits struct {
	Class        Class
	MaxSessions  int
	MaxChannels  int
	ReplayBuf    int
	StreamWindow uint64
	ConnWindow   uint64
}

var table = map[Class]Limits{
	Server: {Server, 4096, 128, 1 << 20, 6 << 20, 15 << 20},
	Laptop: {Laptop, 64, 64, 1 << 20, 4 << 20, 8 << 20},
	Mobile: {Mobile, 4, 16, 256 << 10, 1 << 20, 2 << 20},
	Edge:   {Edge, 16, 8, 128 << 10, 512 << 10, 1 << 20},
}

// Classify menentukan kelas dari probe.
func Classify(d Device) Class {
	switch {
	case d.OS == "android" || d.OS == "ios":
		return Mobile
	case d.CPUs <= 2 || (d.MemBytes > 0 && d.MemBytes < 2<<30):
		return Edge
	case d.CPUs >= 8 && d.MemBytes >= 30<<30 && d.OS == "linux":
		return Server
	}
	return Laptop
}

// For mengembalikan batas untuk nama profil; "auto" atau "" memakai probe d.
func For(name string, d Device) (Limits, error) {
	if name == "" || name == "auto" {
		return table[Classify(d)], nil
	}
	l, ok := table[Class(name)]
	if !ok {
		return Limits{}, fmt.Errorf("resource: profil tidak dikenal %q (auto|server|laptop|mobile|edge)", name)
	}
	return l, nil
}

// SSH2Ciphers mengurutkan cipher SSH2 sesuai akselerasi perangkat (preferensi klien yang menang).
// TLS 1.3 (SSH3.5) tidak bisa diurutkan lewat Go; crypto/tls sudah memilih menurut perangkat.
func SSH2Ciphers(hasAES bool) []string {
	gcm := []string{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com"}
	cha := []string{"chacha20-poly1305@openssh.com"}
	tail := []string{"aes256-ctr", "aes192-ctr", "aes128-ctr"}
	if hasAES {
		return append(append(gcm, cha...), tail...)
	}
	return append(append(cha, gcm...), tail...)
}
