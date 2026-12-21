package session

import (
	"bytes"
	"testing"
)

func fr(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }

func TestFR306_RingReplayFromOffset(t *testing.T) {
	r := NewRing(1000)
	r.Append(fr(10, 'a'), nil)
	r.Append(fr(10, 'b'), nil)
	r.Append(fr(10, 'c'), nil)
	frames, start, gap := r.From(10)
	if gap != 0 || start != 10 || len(frames) != 2 || frames[0][0] != 'b' || frames[1][0] != 'c' {
		t.Fatalf("%v %d %d", frames, start, gap)
	}
	if f, _, _ := r.From(30); len(f) != 0 {
		t.Fatal("offset == total → tidak ada yang diputar ulang")
	}
}

func TestFR306_RingOverflowReportsGap(t *testing.T) {
	r := NewRing(25) // muat 2 frame × 10 B
	for i := 0; i < 5; i++ {
		r.Append(fr(10, byte('a'+i)), nil)
	}
	frames, start, gap := r.From(0)
	if gap == 0 || start != r.Base() {
		t.Fatalf("harus melaporkan gap: start=%d gap=%d base=%d", start, gap, r.Base())
	}
	if start+gap < start || gap != start { // off 0 → gap = start
		t.Fatalf("gap=%d start=%d", gap, start)
	}
	if len(frames) == 0 || frames[len(frames)-1][0] != 'e' {
		t.Fatal("frame terbaru harus tersimpan")
	}
}

func TestFR306_BackpressureWhenAttachedBlocksUntilWake(t *testing.T) {
	r := NewRing(20)
	sent := uint64(0)
	att := func() (uint64, bool) { return sent, true }
	r.Append(fr(10, 'a'), att)
	r.Append(fr(10, 'b'), att)
	done := make(chan struct{})
	go func() { r.Append(fr(10, 'c'), att); close(done) }()
	select {
	case <-done:
		t.Fatal("harus menunggu: data belum terkirim sudah penuh")
	default:
	}
	sent = 20
	r.Wake()
	<-done
}
