package cli

// `ssh3 run NODE1,NODE2 PERINTAH...`: satu perintah ke banyak node sekaligus. Tiap node memakai
// jalur `connect` yang sama (pin, relay, SSH2), tetapi tanpa prompt apa pun.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

func runMulti(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flags("run", stderr)
	parallel := fs.Int("j", 10, "jumlah node yang dikerjakan bersamaan")
	timeout := fs.Duration("t", 60*time.Second, "batas waktu per node (0 = tanpa batas)")
	user := fs.String("l", "", "user untuk node yang ditulis tanpa user@")
	// Diteruskan ke connect.
	key := fs.String("i", "", "kunci identitas")
	relay := fs.String("relay", "", "relay host:port")
	ca := fs.String("relay-ca", "", "sertifikat relay (PEM)")
	pins := fs.String("pins", defaultPins(), "berkas pin")
	acceptNew := fs.Bool("accept-new", false, "percayai node yang belum dikenal dan simpan pin-nya")
	if err := parse(fs, args); err != nil {
		return 0, err
	}
	rest := fs.Args()
	if len(rest) > 1 && rest[1] == "--" {
		rest = slices.Delete(rest, 1, 2)
	}
	if len(rest) < 2 || *parallel < 1 {
		return 0, usagef("run [-j N] [-t DURASI] [-l USER] [--accept-new] NODE1,NODE2|all|web* PERINTAH...")
	}
	command := strings.Join(rest[1:], " ")

	targets, err := expandTargets(rest[0], *user, func() ([]string, error) {
		return relayNodeNames(ctx, *key, *relay, *ca, *pins)
	})
	if err != nil {
		return 0, err
	}

	base := []string{"--pins", *pins}
	for flagName, v := range map[string]string{"-i": *key, "--relay": *relay, "--relay-ca": *ca} {
		if v != "" {
			base = append(base, flagName, v)
		}
	}
	if *acceptNew {
		base = append(base, "--accept-new")
	}

	// Perintah massal tidak punya stdin dan tidak boleh bertanya apa pun.
	saved := Stdin
	Stdin = nil
	defer func() { Stdin = saved }()

	width := 0
	for _, t := range targets {
		width = max(width, len(t))
	}
	var (
		mu     sync.Mutex // satu blok output per node, tidak bercampur
		wg     sync.WaitGroup
		failed []string
		slots  = make(chan struct{}, *parallel)
	)
	for _, target := range targets {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			cx, cancel := ctx, context.CancelFunc(func() {})
			if *timeout > 0 {
				cx, cancel = context.WithTimeout(ctx, *timeout)
			}
			defer cancel()
			var out, errb bytes.Buffer
			exit, err := runConnect(cx, append(slices.Clone(base), target, command), &out, &errb)

			mu.Lock()
			defer mu.Unlock()
			label := fmt.Sprintf("%-*s | ", width, target)
			prefixLines(stdout, label, out.String())
			prefixLines(stderr, label, errb.String())
			switch {
			case cx.Err() == context.DeadlineExceeded:
				fmt.Fprintf(stderr, "%sGAGAL: melewati batas waktu %s\n", label, *timeout)
			case err != nil:
				fmt.Fprintf(stderr, "%sGAGAL: %v\n", label, err)
			case exit != 0:
				fmt.Fprintf(stderr, "%sGAGAL: exit %d\n", label, exit)
			default:
				return
			}
			failed = append(failed, target)
		}()
	}
	wg.Wait()
	slices.Sort(failed)
	fmt.Fprintf(stderr, "ssh3: %d node, %d berhasil, %d gagal", len(targets), len(targets)-len(failed), len(failed))
	if len(failed) > 0 {
		fmt.Fprintf(stderr, " (%s)", strings.Join(failed, ", "))
	}
	fmt.Fprintln(stderr)
	if len(failed) > 0 {
		return 1, nil
	}
	return 0, nil
}

func prefixLines(w io.Writer, label, text string) {
	text = strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if text == "" {
		return
	}
	for _, line := range strings.Split(text, "\n") {
		fmt.Fprintln(w, label+line)
	}
}

// expandTargets mengurai "a,user@b,web*,all". nodes hanya dipanggil bila ada all atau pola.
func expandTargets(spec, user string, nodes func() ([]string, error)) ([]string, error) {
	var out, known []string
	seen := map[string]bool{}
	add := func(u, host string) {
		if u != "" {
			host = u + "@" + host
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	for _, item := range splitList(spec) {
		u, host, ok := strings.Cut(item, "@")
		if !ok {
			u, host = user, item
		}
		if host != "all" && !strings.ContainsAny(host, "*?[") {
			add(u, host)
			continue
		}
		if known == nil {
			var err error
			if known, err = nodes(); err != nil {
				return nil, err
			}
		}
		pattern, found := host, false
		if pattern == "all" {
			pattern = "*"
		}
		for _, n := range known {
			match, err := path.Match(pattern, n)
			if err != nil {
				return nil, usagef("pola node tidak valid: %q", host)
			}
			if match {
				add(u, n)
				found = true
			}
		}
		if !found {
			return nil, usagef("tidak ada node di relay yang cocok dengan %q", host)
		}
	}
	if len(out) == 0 {
		return nil, usagef("daftar node kosong")
	}
	return out, nil
}

// relayNodeNames mengambil nama node dari relay, memakai sumber konfigurasi yang sama dengan `ls`.
func relayNodeNames(ctx context.Context, key, relay, ca, pins string) ([]string, error) {
	cc, err := loadClientConfig(pins)
	if err != nil {
		return nil, err
	}
	ag := agentSettings(defaultDaemonConfig())
	for _, c := range []agentConfig{{Relay: cc.Relay, RelayCA: cc.RelayCA}, ag} {
		if relay == "" && c.Relay != "" {
			relay = c.Relay
			if ca == "" {
				ca = c.RelayCA
			}
		}
	}
	keys := []string{key}
	if key == "" {
		keys = nil
		for _, k := range []string{strings.TrimSuffix(pins, "pins.json") + "id", ag.HostKey} {
			if k != "" && fileExists(k) {
				keys = append(keys, k)
			}
		}
	}
	if relay == "" || len(keys) == 0 {
		return nil, usagef("all dan pola nama butuh relay (client.yaml atau --relay) dan kunci (`ssh3 keygen`)")
	}
	tc, err := relayTLS(ca)
	if err != nil {
		return nil, err
	}
	list, err := queryNodes(ctx, splitList(relay), tc, keys)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list))
	for _, n := range list {
		if n.Name != "" {
			names = append(names, n.Name)
		} else {
			names = append(names, n.DeviceID)
		}
	}
	slices.Sort(names)
	return names, nil
}
