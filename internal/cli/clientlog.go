package cli

// Client-side command log: every `ssh3 ...` connection made from this machine is recorded in
// <log-dir>/<target>/sessions-DATE.log (one file per UTC day, old files removed after log-days),
// in the same format as the relay's session log. Off by default; enable it in client.yaml.

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/adisaputra10/ssh3/internal/relay/control"
)

const defaultClientLogDays = 30

// clientLogSettings decides whether the client log is on, where it goes, and how long it is kept.
// `log: true` turns it on with the default folder (next to the pin file); `log-dir` alone also turns
// it on; `log: false` turns it off without removing log-dir.
func clientLogSettings(cc clientConfig, pins string) (dir string, days int, on bool) {
	on = cc.Log != nil && *cc.Log || cc.Log == nil && cc.LogDir != ""
	dir = cc.LogDir
	if dir == "" {
		dir = filepath.Join(filepath.Dir(pins), "logs")
	}
	days = cc.LogDays
	if days < 1 {
		days = defaultClientLogDays
	}
	return dir, days, on
}

// One logger per folder for the whole process, so `ssh3 run` (many connections at once) shares it.
var (
	clientLogsMu sync.Mutex
	clientLogs   = map[string]*sessionLog{}
)

func clientLogFor(dir string, days int) (*sessionLog, error) {
	clientLogsMu.Lock()
	defer clientLogsMu.Unlock()
	if l := clientLogs[dir]; l != nil {
		return l, nil
	}
	l, err := openSessionLog(dir, days)
	if err != nil {
		return nil, err
	}
	clientLogs[dir] = l
	return l, nil
}

// closeClientLogs closes the open log files (tests need it on Windows before removing the folder).
func closeClientLogs() {
	clientLogsMu.Lock()
	defer clientLogsMu.Unlock()
	for dir, l := range clientLogs {
		_ = l.Close()
		delete(clientLogs, dir)
	}
}

// startClientLog writes the "start" record and returns the writer to use for the remote output plus
// a function that writes the "end" record. When the log is off it returns the writer unchanged.
func startClientLog(cc clientConfig, pins, node, user, proto, path, command string, stdout io.Writer) (io.Writer, func(exit int, err error)) {
	dir, days, on := clientLogSettings(cc, pins)
	if !on {
		return stdout, func(int, error) {}
	}
	l, err := clientLogFor(dir, days)
	if err != nil {
		os.Stderr.WriteString("ssh3: command log: " + err.Error() + "\n")
		return stdout, func(int, error) {}
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	base := control.LogRecord{User: user, Client: selfName(), Session: hex.EncodeToString(b[:])}
	emit := func(event, detail string) {
		rec := base
		rec.Event, rec.Detail = event, detail
		if len(rec.Detail) > maxLine {
			rec.Detail = rec.Detail[:maxLine] + " …(truncated)"
		}
		l.Write(node, proto+"/"+path, rec)
	}
	what := "shell"
	if command != "" {
		what = "exec " + command
	}
	emit("start", what)
	t0 := time.Now()
	var lines *lineWriter
	if command == "" { // interactive shell: record the screen, as the relay does
		lines = &lineWriter{emit: func(s string) { emit("screen", s) }}
		stdout = io.MultiWriter(stdout, lines)
	}
	return stdout, func(exit int, err error) {
		if lines != nil {
			lines.Flush()
		}
		d := "exit " + strconv.Itoa(exit) + " (" + time.Since(t0).Round(time.Millisecond).String() + ")"
		if err != nil {
			d += ": " + err.Error()
		}
		emit("end", d)
	}
}
