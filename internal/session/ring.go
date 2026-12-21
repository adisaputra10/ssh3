// Package session: buffer replay berbasis offset untuk Native Session Recovery.
//
// Requirement: FR-306. Offset dihitung dalam byte frame ter-encode, selalu di batas frame,
// sehingga resume = "kirim ulang mulai offset N" tanpa duplikasi.
package session

import "sync"

type chunk struct {
	off uint64
	b   []byte
}

// Ring menyimpan frame terkirim sampai batas kapasitas.
type Ring struct {
	mu     sync.Mutex
	cond   *sync.Cond
	chunks []chunk
	base   uint64 // offset byte tertua yang masih disimpan
	total  uint64 // offset berikutnya
	size   int
	cap    int
	closed bool
}

// NewRing membuat ring berkapasitas cap byte.
func NewRing(cap int) *Ring {
	r := &Ring{cap: cap}
	r.cond = sync.NewCond(&r.mu)
	return r
}

// Total mengembalikan offset akhir.
func (r *Ring) Total() uint64 { r.mu.Lock(); defer r.mu.Unlock(); return r.total }

// Append menambah satu frame utuh. Bila tersambung dan frame ini akan membuat data belum terkirim
// melebihi kapasitas, pemanggil menunggu (backpressure), sehingga yang belum terkirim tidak pernah
// terbuang. Bila terputus, frame tertua dibuang.
func (r *Ring) Append(frame []byte, attached func() (sent uint64, ok bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for !r.closed {
		sent, ok := uint64(0), false
		if attached != nil {
			sent, ok = attached()
		}
		if ok && r.total > sent && r.total-sent+uint64(len(frame)) > uint64(r.cap) {
			r.cond.Wait()
			continue
		}
		break
	}
	r.chunks = append(r.chunks, chunk{off: r.total, b: frame})
	r.total += uint64(len(frame))
	r.size += len(frame)
	for r.size > r.cap && len(r.chunks) > 1 {
		r.size -= len(r.chunks[0].b)
		r.chunks[0].b = nil
		r.base = r.chunks[1].off
		r.chunks = r.chunks[1:]
	}
}

// Wake membangunkan Append yang menunggu (setelah sent maju atau status koneksi berubah).
func (r *Ring) Wake() { r.mu.Lock(); r.cond.Broadcast(); r.mu.Unlock() }

// Close menghentikan penantian.
func (r *Ring) Close() { r.mu.Lock(); r.closed = true; r.cond.Broadcast(); r.mu.Unlock() }

// From mengembalikan frame-frame mulai offset off. Bila off sudah terbuang, gap > 0 adalah
// jumlah byte yang hilang dan data dimulai dari offset (off+gap). Bila off di tengah frame
// (tidak seharusnya), dimajukan ke frame berikutnya dan dihitung sebagai gap.
func (r *Ring) From(off uint64) (frames [][]byte, start uint64, gap uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if off > r.total {
		off = r.total
	}
	start = off
	for _, c := range r.chunks {
		end := c.off + uint64(len(c.b))
		if end <= off {
			continue
		}
		if c.off < off { // frame terpotong → lewati utuh
			continue
		}
		if len(frames) == 0 {
			start = c.off
		}
		frames = append(frames, c.b)
	}
	if len(frames) == 0 {
		start = r.total
		if off < r.base {
			start = r.base
		}
	}
	if start > off {
		gap = start - off
	}
	return frames, start, gap
}

// Base mengembalikan offset tertua yang tersimpan.
func (r *Ring) Base() uint64 { r.mu.Lock(); defer r.mu.Unlock(); return r.base }
