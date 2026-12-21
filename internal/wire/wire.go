// Package wire: header HTTP/3 dan frame SSH3.5 v0.
//
// Requirement: PRD "Wire protocol v0", FR-301, FR-306.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Header HTTP (PRD).
const (
	Protocol  = "ssh35"      // :protocol sesi
	ProtoChan = "ssh35-chan" // :protocol channel (satu request stream per channel)

	HVersion    = "Ssh35-Version"
	HProfile    = "Ssh35-Profile"
	HCaps       = "Ssh35-Caps"
	HID         = "Ssh35-Id"
	HPop        = "Ssh35-Pop"
	HCert       = "Ssh35-Cert"        // sertifikat CA (opsional), base64
	HUser       = "Ssh35-User"        // user OS yang diminta; server mengulanginya bila dipenuhi
	HServerUser = "Ssh35-Server-User" // user bawaan server bila klien tidak meminta user
	HResume     = "Ssh35-Resume"
	HSessionID  = "Ssh35-Session-Id"
	HResumeTTL  = "Ssh35-Resume-Ttl"
	HHostID     = "Ssh35-Host-Id"
	HHostSig    = "Ssh35-Host-Sig"
	HError      = "Ssh35-Error"
	HConn       = "Ssh35-Conn"
	HChanID     = "Ssh35-Chan-Id"
	HKind       = "Ssh35-Kind"
	HDest       = "Ssh35-Dest"
	HRecv       = "Ssh35-Recv"    // byte output yang sudah diterima klien
	HInRecv     = "Ssh35-In-Recv" // byte input yang sudah diterima server
	HInGap      = "Ssh35-In-Gap"

	Version = "0"

	ExporterAuth = "EXPORTER-ssh35-auth"
	ExporterConn = "EXPORTER-ssh35-conn"
)

// FrameType adalah jenis frame.
type FrameType uint8

const (
	Data         FrameType = 0
	ExtData      FrameType = 1
	Request      FrameType = 2 // CHANNEL_REQUEST: "exec\x00cmd", "shell", "subsystem\x00name"
	Exit         FrameType = 3 // CHANNEL_EXIT: uint32
	Close        FrameType = 4 // CHANNEL_CLOSE: EOF input
	Gap          FrameType = 5 // GAP: uint64 byte yang hilang
	ResumeTicket FrameType = 6
	Goaway       FrameType = 7
	Capability   FrameType = 8
	Ack          FrameType = 9 // klien sudah menerima EXIT; server boleh membuang channel
)

// MaxPayload membatasi satu frame (cegah alokasi tak terbatas dari peer).
const MaxPayload = 64 * 1024

// HeaderLen = 1 byte tipe + 4 byte panjang.
const HeaderLen = 5

// ErrFrameTooLarge menandai frame melebihi batas.
var ErrFrameTooLarge = errors.New("wire: frame terlalu besar")

// Encode membentuk satu frame utuh.
func Encode(t FrameType, p []byte) []byte {
	b := make([]byte, HeaderLen+len(p))
	b[0] = byte(t)
	binary.BigEndian.PutUint32(b[1:], uint32(len(p)))
	copy(b[HeaderLen:], p)
	return b
}

// Read membaca satu frame; panjang divalidasi sebelum alokasi.
func Read(r io.Reader) (FrameType, []byte, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxPayload {
		return 0, nil, fmt.Errorf("%w: %d", ErrFrameTooLarge, n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return FrameType(h[0]), p, nil
}

// U32 / U64 pembantu payload.
func U32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func U64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
