// Package data adalah bidang data relay: meneruskan paket UDP (QUIC ujung-ke-ujung) antara klien
// CONNECT-UDP dan agent, tanpa pernah membaca isinya. Paket ini TIDAK boleh mengimpor
// crypto/identity (aturan dependensi PRD; dijaga oleh TestNFR_RelayDataDoesNotImportIdentity).
//
// Requirement: FR-303, NFR-12 (relay tidak mendekripsi).
package data

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// Link adalah jalur datagram ke agent (stream request HTTP/3 dengan datagram, RFC 9297).
type Link interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

func putUvarint(id uint64) []byte { return binary.AppendUvarint(nil, id) }

// Hub memultipleks banyak flow klien di atas satu Link ke agent.
type Hub struct {
	link Link
	// Tap dipanggil untuk setiap paket yang lewat (uji: bukti relay hanya melihat ciphertext).
	Tap func(dir string, p []byte)

	mu    sync.Mutex
	flows map[uint64]*flow
	next  uint64
}

type flow struct {
	b     *net.UDPConn // sisi relay, tak terhubung
	aAddr net.Addr     // alamat soket yang diberikan ke proxy MASQUE
}

// NewHub memulai pembacaan dari agent.
func NewHub(link Link) *Hub {
	h := &Hub{link: link, flows: map[uint64]*flow{}}
	return h
}

// Run membaca datagram dari agent dan mendistribusikan ke flow; kembali saat Link tutup.
func (h *Hub) Run(ctx context.Context) error {
	for {
		d, err := h.link.ReceiveDatagram(ctx)
		if err != nil {
			h.closeAll()
			return err
		}
		id, n := binary.Uvarint(d)
		if n <= 0 {
			continue
		}
		h.mu.Lock()
		f := h.flows[id]
		h.mu.Unlock()
		if f == nil {
			continue
		}
		if h.Tap != nil {
			h.Tap("agent->client", d[n:])
		}
		_, _ = f.b.WriteTo(d[n:], f.aAddr)
	}
}

func (h *Hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, f := range h.flows {
		_ = f.b.Close()
		delete(h.flows, id)
	}
}

// ErrMTU berarti datagram tidak muat di jalur ke agent.
var ErrMTU = errors.New("relay: packet does not fit in the agent path datagram")

// NewFlow membuat satu flow: mengembalikan soket terhubung untuk Proxy MASQUE dan fungsi tutup.
func (h *Hub) NewFlow() (*net.UDPConn, func(), error) {
	b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	a, err := net.DialUDP("udp", nil, b.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Close()
		return nil, nil, err
	}
	h.mu.Lock()
	h.next++
	id := h.next
	h.flows[id] = &flow{b: b, aAddr: a.LocalAddr()}
	h.mu.Unlock()
	go func() { // klien → agent
		buf := make([]byte, 2048)
		prefix := putUvarint(id)
		for {
			_ = b.SetReadDeadline(time.Now().Add(5 * time.Minute))
			n, _, err := b.ReadFrom(buf)
			if err != nil {
				return
			}
			if h.Tap != nil {
				h.Tap("client->agent", buf[:n])
			}
			_ = h.link.SendDatagram(append(append([]byte{}, prefix...), buf[:n]...))
		}
	}()
	closeFn := func() {
		h.mu.Lock()
		delete(h.flows, id)
		h.mu.Unlock()
		_ = b.Close()
	}
	return a, closeFn, nil
}

// FlowCount untuk observabilitas dan uji.
func (h *Hub) FlowCount() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.flows) }

// ---- sisi agent: PacketConn virtual ----

// FlowAddr adalah alamat peer virtual (satu flow klien lewat relay).
type FlowAddr struct{ ID uint64 }

func (FlowAddr) Network() string  { return "ssh35-relay-flow" }
func (a FlowAddr) String() string { return "flow:" + itoa(a.ID) }

func itoa(v uint64) string { return fmtU(v) }
func fmtU(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

type packet struct {
	b    []byte
	addr FlowAddr
}

// VConn adalah net.PacketConn di agent yang dipakai server SSH3.5 seolah soket UDP biasa.
type VConn struct {
	link   Link
	in     chan packet
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rdl    time.Time
	local  net.Addr
	closed bool
}

// NewVConn membungkus link; local dilaporkan sebagai LocalAddr.
func NewVConn(link Link, local net.Addr) *VConn {
	return &VConn{link: link, in: make(chan packet, 256), done: make(chan struct{}), local: local}
}

// Run membaca datagram dari relay; kembali saat link tutup.
func (v *VConn) Run(ctx context.Context) error {
	defer v.Close()
	for {
		d, err := v.link.ReceiveDatagram(ctx)
		if err != nil {
			return err
		}
		id, n := binary.Uvarint(d)
		if n <= 0 {
			continue
		}
		select {
		case v.in <- packet{b: append([]byte(nil), d[n:]...), addr: FlowAddr{id}}:
		default: // antrean penuh: buang (UDP)
		}
	}
}

func (v *VConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		v.mu.Lock()
		dl := v.rdl
		v.mu.Unlock()
		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, errTimeout{}
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timer = t.C
		}
		select {
		case pk := <-v.in:
			return copy(p, pk.b), pk.addr, nil
		case <-v.done:
			return 0, nil, net.ErrClosed
		case <-timer:
			return 0, nil, errTimeout{}
		}
	}
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

func (v *VConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	fa, ok := addr.(FlowAddr)
	if !ok {
		return 0, errors.New("relay: address is not a flow")
	}
	if err := v.link.SendDatagram(append(putUvarint(fa.ID), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (v *VConn) Close() error {
	v.once.Do(func() { close(v.done) })
	return nil
}
func (v *VConn) LocalAddr() net.Addr { return v.local }
func (v *VConn) SetDeadline(t time.Time) error {
	return v.SetReadDeadline(t)
}
func (v *VConn) SetReadDeadline(t time.Time) error {
	v.mu.Lock()
	v.rdl = t
	v.mu.Unlock()
	return nil
}
func (v *VConn) SetWriteDeadline(time.Time) error { return nil }
