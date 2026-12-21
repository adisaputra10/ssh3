// Package core berisi tipe bersama dan kode kesalahan wire SSH3.5 v0.
//
// Requirement: FR-306 (RESUME_EXPIRED), PRD "Kode kesalahan v0".
package core

import (
	"errors"
	"fmt"
)

// WireCode adalah kode kesalahan wire SSH3.5 v0 (PRD, "Kode kesalahan v0").
type WireCode uint8

const (
	CodeProfileRejected    WireCode = 0x01
	CodeAuthFailed         WireCode = 0x02
	CodeCapabilityDenied   WireCode = 0x03
	CodeResumeExpired      WireCode = 0x04
	CodeResourceLimit      WireCode = 0x05
	CodeVersionUnsupported WireCode = 0x06
)

func (c WireCode) String() string {
	switch c {
	case CodeProfileRejected:
		return "PROFILE_REJECTED"
	case CodeAuthFailed:
		return "AUTH_FAILED"
	case CodeCapabilityDenied:
		return "CAPABILITY_DENIED"
	case CodeResumeExpired:
		return "RESUME_EXPIRED"
	case CodeResourceLimit:
		return "RESOURCE_LIMIT"
	case CodeVersionUnsupported:
		return "VERSION_UNSUPPORTED"
	}
	return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(c))
}

// Error adalah kesalahan dengan kode wire; dibungkus dengan %w oleh pemanggil.
type Error struct {
	Code WireCode
	Msg  string
}

func (e *Error) Error() string { return e.Code.String() + ": " + e.Msg }

// Errorf membuat *Error.
func Errorf(code WireCode, format string, a ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// CodeOf mengambil kode wire dari rantai error; ok=false bila tidak ada.
func CodeOf(err error) (WireCode, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, true
	}
	return 0, false
}

// ChannelKind adalah jenis channel (PRD, frame CHANNEL_OPEN).
type ChannelKind string

const (
	KindSession      ChannelKind = "session"
	KindDirectTCPIP  ChannelKind = "direct-tcpip"
	KindForwardedTCP ChannelKind = "forwarded-tcpip"
	KindDirectUDP    ChannelKind = "direct-udp"
	KindIP           ChannelKind = "ip"
)

// Capability membatasi apa yang boleh dibuka sebuah identitas (FR-405).
// Nilai nol berarti tidak ada batasan tambahan.
type Capability struct {
	// Kinds yang diizinkan; kosong = semua.
	Kinds []ChannelKind
	// Dest yang diizinkan untuk direct-tcpip, bentuk "host:port"; kosong = semua.
	Dest []string
}

// Allows memeriksa apakah channel kind (dan tujuan, bila ada) diizinkan.
func (c Capability) Allows(kind ChannelKind, dest string) bool {
	if len(c.Kinds) > 0 {
		ok := false
		for _, k := range c.Kinds {
			if k == kind {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if kind == KindDirectTCPIP && len(c.Dest) > 0 {
		for _, d := range c.Dest {
			if d == dest {
				return true
			}
		}
		return false
	}
	return true
}

// Ekstensi sertifikat untuk capability (FR-405), dipakai CA dan kedua listener.
const (
	ExtKinds = "ssh35-kinds@ssh35.dev"
	ExtDest  = "ssh35-dest@ssh35.dev"
)

// CapabilityExtensions menyerialkan capability ke ekstensi sertifikat.
func CapabilityExtensions(c Capability) map[string]string {
	m := map[string]string{}
	if len(c.Kinds) > 0 {
		var s []string
		for _, k := range c.Kinds {
			s = append(s, string(k))
		}
		m[ExtKinds] = joinComma(s)
	}
	if len(c.Dest) > 0 {
		m[ExtDest] = joinComma(c.Dest)
	}
	return m
}

// CapabilityFromExtensions membaca capability dari ekstensi sertifikat.
func CapabilityFromExtensions(ext map[string]string) Capability {
	var c Capability
	if v, ok := ext[ExtKinds]; ok {
		for _, k := range splitComma(v) {
			c.Kinds = append(c.Kinds, ChannelKind(k))
		}
		if len(c.Kinds) == 0 {
			c.Kinds = []ChannelKind{"none"} // ekstensi ada tapi kosong: tolak semua
		}
	}
	if v, ok := ext[ExtDest]; ok {
		c.Dest = splitComma(v)
		if len(c.Dest) == 0 {
			c.Dest = []string{"none:0"}
		}
	}
	return c
}

func joinComma(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ","
		}
		out += v
	}
	return out
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
