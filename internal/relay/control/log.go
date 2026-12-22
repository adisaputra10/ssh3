package control

// Catatan sesi dari agent ke relay. Relay tidak bisa membaca sesi (enkripsi ujung-ke-ujung),
// jadi agent yang melaporkan, lewat stream pendaftarannya sendiri (satu JSON per baris).

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"time"
)

// LogRecord adalah satu kejadian sesi di agent.
type LogRecord struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`             // user OS tempat sesi berjalan
	Client  string    `json:"client"`           // Device ID klien atau subjek sertifikat
	Session string    `json:"session"`          // pengenal sesi
	Event   string    `json:"event"`            // start, screen, input, end
	Detail  string    `json:"detail,omitempty"` // perintah, baris layar, atau exit status
}

const logQueue = 4096

func (a *Agent) logs() chan LogRecord {
	a.logOnce.Do(func() { a.queue = make(chan LogRecord, logQueue) })
	return a.queue
}

// logWait: batas menahan sesi bila relay tersambung tetapi tidak mengambil catatan.
const logWait = 10 * time.Second

// Log mengantre catatan untuk relay. Selama tersambung, antrean penuh menahan sesi (audit lengkap
// lebih penting daripada kecepatan output); tanpa relay catatan dibuang dan dihitung.
func (a *Agent) Log(r LogRecord) {
	if a.logOff.Load() {
		return
	}
	q := a.logs()
	select {
	case q <- r:
		return
	default:
	}
	if a.senders.Load() > 0 {
		t := time.NewTimer(logWait)
		defer t.Stop()
		select {
		case q <- r:
			return
		case <-t.C:
		}
	}
	a.dropped.Add(1)
}

// requeue tidak boleh menunggu: pemanggilnya adalah pengirim antrean itu sendiri.
func (a *Agent) requeue(r LogRecord) {
	select {
	case a.logs() <- r:
	default:
		a.dropped.Add(1)
	}
}

func (a *Agent) sendLogs(ctx context.Context, w io.Writer) {
	enc := json.NewEncoder(w)
	a.senders.Add(1)
	defer a.senders.Add(-1)
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-a.logs():
			if n := a.dropped.Swap(0); n > 0 {
				_ = enc.Encode(LogRecord{Time: time.Now(), Event: "lost", Detail: itoa(n) + " records lost while the relay was unreachable"})
			}
			if err := enc.Encode(r); err != nil {
				a.requeue(r) // dikirim lagi setelah tersambung ulang
				return
			}
		}
	}
}

// readLogs membaca catatan agent sampai stream putus.
func readLogs(r io.Reader, emit func(LogRecord)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		var rec LogRecord
		if emit != nil && json.Unmarshal(sc.Bytes(), &rec) == nil {
			emit(rec)
		}
	}
	_, _ = io.Copy(io.Discard, r) // baris kepanjangan: tetap pantau sampai stream putus
}
