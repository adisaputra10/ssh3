package session

import (
	"sync/atomic"
	"testing"
	"time"
)

// Selama tersambung, frame yang belum terkirim tidak boleh terbuang: Append harus menunggu.
func TestRing_NeverDropsUnsentWhileAttached(t *testing.T) {
	r := NewRing(100)
	var sent atomic.Uint64
	attached := func() (uint64, bool) { return sent.Load(), true }
	for range 3 {
		r.Append(make([]byte, 30), attached)
	}
	done := make(chan struct{})
	go func() { r.Append(make([]byte, 30), attached); close(done) }()
	select {
	case <-done:
		_, _, gap := r.From(sent.Load())
		t.Fatalf("Append tidak menunggu; %d byte belum terkirim hilang", gap)
	case <-time.After(100 * time.Millisecond):
	}
	sent.Store(30)
	r.Wake()
	<-done
	if frames, _, gap := r.From(sent.Load()); gap != 0 || len(frames) != 3 {
		t.Fatal(len(frames), gap)
	}
}
