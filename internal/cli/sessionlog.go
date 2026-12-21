package cli

// Catatan sesi: agent menyusun baris, relay menyimpannya per hari dan menghapus yang lama.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/adisaputra10/ssh3/internal/relay/control"
	"github.com/adisaputra10/ssh3/internal/service"
)

const maxLine = 4096

// ---- sisi agent ----

func relayTrace(send func(control.LogRecord)) func(service.Principal, service.Request) (io.Writer, func(uint32, error)) {
	return func(p service.Principal, r service.Request) (io.Writer, func(uint32, error)) {
		var b [4]byte
		_, _ = rand.Read(b[:])
		base := control.LogRecord{Client: p.Name, Session: hex.EncodeToString(b[:]), User: selfName()}
		if p.Account != nil {
			base.User = p.Account.Name
		}
		emit := func(event, detail string) {
			rec := base
			rec.Time, rec.Event, rec.Detail = time.Now(), event, detail
			if len(rec.Detail) > maxLine {
				rec.Detail = rec.Detail[:maxLine] + " …(dipotong)"
			}
			send(rec)
		}
		what := r.Type
		switch {
		case r.Type == "exec" || r.Type == "subsystem":
			what += " " + r.Command
		case r.Dest != "":
			what += " " + r.Dest
		}
		emit("start", what)
		var lines *lineWriter
		var screen io.Writer
		if r.Type == "shell" {
			event := "screen"
			if r.Command == "" {
				event = "input"
			}
			lines = &lineWriter{emit: func(s string) { emit(event, s) }}
			screen = lines
		}
		return screen, func(exit uint32, err error) {
			if lines != nil {
				lines.Flush()
			}
			d := "exit " + strconv.FormatUint(uint64(exit), 10)
			if err != nil {
				d += ": " + err.Error()
			}
			emit("end", d)
		}
	}
}

// ansi: urutan escape terminal (CSI, OSC, dan dua karakter).
var ansi = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)|\x1b[@-_]")

// cleanLine membuang escape dan karakter kendali serta menerapkan backspace.
func cleanLine(s string) string {
	var out []rune
	for _, c := range ansi.ReplaceAllString(s, "") {
		switch {
		case c == '\b':
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case c == '\t':
			out = append(out, ' ')
		case !unicode.IsControl(c):
			out = append(out, c)
		}
	}
	return strings.TrimRight(string(out), " ")
}

type lineWriter struct {
	mu   sync.Mutex
	buf  []byte
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range p {
		if c == '\n' || len(w.buf) >= maxLine {
			w.flush()
		}
		if c != '\n' {
			w.buf = append(w.buf, c)
		}
	}
	return len(p), nil
}

func (w *lineWriter) Flush() { w.mu.Lock(); defer w.mu.Unlock(); w.flush() }

func (w *lineWriter) flush() {
	if s := cleanLine(string(w.buf)); s != "" {
		w.emit(s)
	}
	w.buf = w.buf[:0]
}

// ---- sisi relay ----

// sessionLog menyimpan <dir>/<node>/sessions-TANGGAL.log: satu folder per agent.
type sessionLog struct {
	dir  string
	days int
	now  func() time.Time

	mu    sync.Mutex
	day   string
	files map[string]*os.File // per folder node, untuk hari l.day
}

var logName = regexp.MustCompile(`^sessions-(\d{4}-\d{2}-\d{2})\.log$`)

func openSessionLog(dir string, days int) (*sessionLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &sessionLog{dir: dir, days: days, now: time.Now, files: map[string]*os.File{}}
	l.prune()
	return l, nil
}

// prune menghapus berkas catatan yang lebih tua dari retensi (hari ini dihitung hari pertama),
// di folder utama dan tiap folder node, lalu folder node yang sudah kosong.
func (l *sessionLog) prune() {
	oldest := l.now().UTC().AddDate(0, 0, -(l.days - 1)).Format(time.DateOnly)
	clean := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if m := logName.FindStringSubmatch(e.Name()); m != nil && !e.IsDir() && m[1] < oldest {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	clean(l.dir)
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			sub := filepath.Join(l.dir, e.Name())
			clean(sub)
			_ = os.Remove(sub) // hanya berhasil bila kosong
		}
	}
}

func (l *sessionLog) pruneEvery(ctx context.Context, d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.mu.Lock() // jangan hapus folder yang sedang dibuatkan berkas
			l.prune()
			l.mu.Unlock()
		}
	}
}

// folderName: nama node sudah diverifikasi relay, tetapi tetap tidak boleh keluar dari dir.
func folderName(node string) string {
	if node == "" || strings.Trim(node, ".") == "" || strings.ContainsAny(node, `/\:`) {
		return "_"
	}
	return node
}

func (l *sessionLog) file(node, day string) (*os.File, error) {
	if day != l.day {
		l.closeAll()
		l.day = day
		l.prune()
	}
	name := folderName(node)
	if f := l.files[name]; f != nil {
		return f, nil
	}
	dir := filepath.Join(l.dir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "sessions-"+day+".log"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		l.files[name] = f
	}
	return f, err
}

func (l *sessionLog) closeAll() {
	for name, f := range l.files {
		_ = f.Close()
		delete(l.files, name)
	}
}

// field membuat nilai aman untuk satu kolom: tanpa baris baru atau karakter kendali.
func field(s string) string {
	if s = cleanLine(strings.NewReplacer("\r", " ", "\n", " ; ").Replace(s)); s == "" {
		return "-"
	}
	return s
}

// Write menambah satu baris. Waktu dicatat oleh relay agar tidak bisa diatur agent.
func (l *sessionLog) Write(node, hostname string, r control.LogRecord) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC()
	f, err := l.file(node, now.Format(time.DateOnly))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh3: catatan sesi:", err)
		return
	}
	word := func(s string) string { return strings.ReplaceAll(field(s), " ", "_") }
	_, _ = fmt.Fprintf(f, "%s %s@%s host=%s session=%s client=%s %s: %s\n", now.Format(time.RFC3339),
		word(r.User), node, word(hostname), word(r.Session), word(r.Client), word(r.Event), field(r.Detail))
}

func (l *sessionLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeAll()
	return nil
}
