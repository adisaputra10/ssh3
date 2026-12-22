// Package session: buffer replay berbasis offset untuk Native Session Recovery.
//
// Requirement: FR-306. Offset dihitung dalam byte frame ter-encode, selalu di batas frame,
// sehingga resume = "kirim ulang mulai offset N" tanpa duplikasi.
package session

import (
	"sort"
	"sync"
)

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
	update chan struct{} // ditutup saat ada yang baru; nil bila tidak ada yang menunggu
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
	r.signal()
	for r.size > r.cap && len(r.chunks) > 1 {
		r.size -= len(r.chunks[0].b)
		r.chunks[0].b = nil
		r.base = r.chunks[1].off
		r.chunks[0] = chunk{} // lepaskan frame agar bisa di-GC
		r.chunks = r.chunks[1:]
	}
}

// Updated mengembalikan kanal yang ditutup pada Append, Signal, atau Close berikutnya. Ambil
// kanal ini sebelum memeriksa keadaan, supaya perubahan di antaranya tidak terlewat.
func (r *Ring) Updated() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.update == nil {
		r.update = make(chan struct{})
		if r.closed {
			close(r.update)
		}
	}
	return r.update
}

// Signal membangunkan penunggu Updated tanpa menambah frame.
func (r *Ring) Signal() { r.mu.Lock(); r.signal(); r.mu.Unlock() }

func (r *Ring) signal() {
	if r.update != nil && !r.closed {
		close(r.update)
		r.update = nil
	}
}

// Wake membangunkan Append yang menunggu (setelah sent maju atau status koneksi berubah).
func (r *Ring) Wake() { r.mu.Lock(); r.cond.Broadcast(); r.mu.Unlock() }

// Close menghentikan penantian.
func (r *Ring) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.update != nil && !r.closed {
		close(r.update)
	}
	r.closed = true
	r.cond.Broadcast()
}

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
	// Offset naik terus, jadi cukup cari biner; frame yang terpotong dilewati utuh.
	first := sort.Search(len(r.chunks), func(i int) bool { return r.chunks[i].off >= off })
	for _, c := range r.chunks[first:] {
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
