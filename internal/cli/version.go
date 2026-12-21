package cli

// `ssh3 version [HOST]`: bukti PQC dari operasi yang benar-benar dijalankan, bukan klaim tetap.

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/adisaputra10/ssh3/internal/crypto/identity"
)

func runVersion(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) > 1 {
		return 0, usagef("version [[USER@]HOST[:PORT]]")
	}
	fmt.Fprintf(stdout, "ssh3 %s (%s, %s/%s)\n\nUji lokal:\n", Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)

	curve, err := localHandshake(ctx)
	if err != nil {
		return 0, fmt.Errorf("uji KEX: %w", err)
	}
	fmt.Fprintf(stdout, "  pertukaran kunci  %s (ID 0x%04x), handshake TLS 1.3 berhasil\n", curve, uint16(curve))

	k, err := identity.Generate(identity.KindMLDSA65Ed25519)
	if err != nil {
		return 0, err
	}
	msg, extra := []byte("ssh3-version"), []byte("uji")
	sig, err := k.Sign(identity.RoleClient, msg, extra)
	if err == nil {
		err = k.Public().Verify(identity.RoleClient, msg, extra, sig)
	}
	if err != nil {
		return 0, fmt.Errorf("uji tanda tangan: %w", err)
	}
	fmt.Fprintf(stdout, "  identitas         %s: tanda tangan %d byte, kunci publik %d byte, terverifikasi\n",
		k.Kind(), len(sig), len(k.Public().Marshal()))
	fmt.Fprintln(stdout, "  jalur SSH2        mlkem768x25519-sha256 ditawarkan (dipakai bila server mendukung)")
	if len(args) == 0 {
		fmt.Fprintln(stdout, "\nUntuk membuktikan terhadap server: ssh3 version HOST")
		return 0, nil
	}

	addr := args[0][strings.LastIndex(args[0], "@")+1:]
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, ""
	}
	h := lookupSSHConfig(host)
	if h.hostName != "" {
		host = strings.ReplaceAll(h.hostName, "%h", host)
	}
	if port == "" {
		port = h.port
	}
	if port == "" {
		port = defaultPort35
	}
	addr = net.JoinHostPort(host, port)
	fmt.Fprintf(stdout, "\nServer %s:\n", addr)
	// Hanya X25519MLKEM768 yang ditawarkan: handshake berhasil berarti server memang memakainya.
	cx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(cx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, nil)
	if err != nil {
		fmt.Fprintf(stdout, "  handshake PQC lewat QUIC/UDP GAGAL: %v\n", err)
	} else {
		fmt.Fprintf(stdout, "  handshake QUIC hanya dengan %s: BERHASIL\n", qc.ConnectionState().TLS.CurveID)
		_ = qc.CloseWithError(0, "version")
	}
	fmt.Fprintln(stdout, "  koneksi dengan login:")
	// Koneksi biasa dengan -v: menampilkan protokol, KEX, dan identitas yang benar-benar dipakai.
	return runConnect(ctx, []string{"-v", args[0], "exit 0"}, stdout, stdout)
}

// localHandshake menjalankan TLS 1.3 lewat pipa memori dan mengembalikan grup yang dipakai.
func localHandshake(ctx context.Context) (tls.CurveID, error) {
	server, _, err := selfSigned("")
	if err != nil {
		return 0, err
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		s := tls.Server(b, server)
		err := s.HandshakeContext(cx)
		if err == nil {
			_, err = s.Write([]byte{1})
		}
		done <- err
	}()
	c := tls.Client(a, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err := c.HandshakeContext(cx); err != nil {
		return 0, err
	}
	if _, err := c.Read(make([]byte, 1)); err != nil {
		return 0, err
	}
	return c.ConnectionState().CurveID, <-done
}
