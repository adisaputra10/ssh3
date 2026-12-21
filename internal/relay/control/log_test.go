package control

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"
)

type slowWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *slowWriter) Write(p []byte) (int, error) {
	time.Sleep(20 * time.Microsecond)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *slowWriter) lines() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Count(w.b.Bytes(), []byte("\n"))
}

// Selama relay tersambung, ledakan catatan menahan sesi; tidak ada yang dibuang.
func TestAgentLog_NoLossWhileConnected(t *testing.T) {
	a, w := &Agent{}, &slowWriter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sendLogs(ctx, w)
	for a.senders.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	const n = 3 * logQueue
	for range n {
		a.Log(LogRecord{Event: "screen"})
	}
	for deadline := time.Now().Add(20 * time.Second); w.lines() < n && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if w.lines() != n || a.dropped.Load() != 0 {
		t.Fatal(w.lines(), a.dropped.Load())
	}
}

// Tanpa relay, sesi tidak boleh macet: kelebihan antrean dibuang dan dihitung.
func TestAgentLog_DropsWhenDisconnected(t *testing.T) {
	a := &Agent{}
	done := make(chan struct{})
	go func() {
		for range logQueue + 10 {
			a.Log(LogRecord{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Log menahan sesi tanpa relay")
	}
	if a.dropped.Load() != 10 {
		t.Fatal(a.dropped.Load())
	}
}
