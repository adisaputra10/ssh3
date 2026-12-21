package e2e

// Pengukuran sumber daya (NFR-05, NFR-15). Loopback; klien dan server satu proses.

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	"github.com/adisaputra10/ssh3/internal/crypto/identity"
	eng "github.com/adisaputra10/ssh3/internal/engine/ssh35"
	ls35 "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	"github.com/adisaputra10/ssh3/internal/service"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

type countingPC struct {
	net.PacketConn
	rx, tx atomic.Int64
}

func (c *countingPC) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	c.rx.Add(int64(n))
	return n, a, err
}
func (c *countingPC) WriteTo(p []byte, a net.Addr) (int, error) {
	c.tx.Add(int64(len(p)))
	return c.PacketConn.WriteTo(p, a)
}

const bulk = 8 << 20

func perfServer(t *testing.T) (addr string, host, user *identity.Key) {
	t.Helper()
	host, _ = identity.Generate(identity.KindMLDSA65Ed25519)
	user, _ = identity.Generate(identity.KindMLDSA65Ed25519)
	srv, err := ls35.New(ls35.Config{TLS: tu.SelfSignedTLS(t), HostKey: host, Profile: agility.PQHybrid,
		Engine: &service.Engine{Exec: func(c context.Context, cmd string, in io.Reader, out, e io.Writer) (uint32, error) {
			if cmd == "bulk" {
				_, _ = out.Write(bytes.Repeat([]byte("z"), bulk))
				return 0, nil
			}
			_, _ = io.Copy(out, in)
			return 0, nil
		}},
		Authorize: func(*identity.PublicKey) (service.Principal, error) { return service.Principal{Name: "u"}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	pc := tu.UDP(t)
	go srv.Serve(pc)
	t.Cleanup(func() { srv.Close() })
	return pc.LocalAddr().String(), host, user
}

func perfDial(t *testing.T, addr string, host, user *identity.Key, pc net.PacketConn) *eng.Session {
	t.Helper()
	cx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s, err := eng.Dial(cx, addr, eng.Config{Profile: agility.PQHybrid, Key: user, PacketConn: pc,
		HostCheck: func(*identity.PublicKey) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestNFR15_BandwidthOverhead(t *testing.T) {
	addr, host, user := perfServer(t)
	cpc := &countingPC{PacketConn: tu.UDP(t)}
	s := perfDial(t, addr, host, user, cpc)
	t.Logf("handshake PQ (ML-KEM + komposit dua arah): diterima %d B, dikirim %d B", cpc.rx.Load(), cpc.tx.Load())

	rx0, tx0 := cpc.rx.Load(), cpc.tx.Load()
	cx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, out, _, err := s.Exec(cx, "bulk")
	if err != nil || len(out) != bulk {
		t.Fatalf("%d %v", len(out), err)
	}
	down := float64(cpc.rx.Load()-rx0-bulk) / bulk * 100
	acks := float64(cpc.tx.Load()-tx0) / bulk * 100
	t.Logf("unduh %d MiB: overhead arah data %.2f%%, ACK balik %.2f%% (total %.2f%%)", bulk>>20, down, acks, down+acks)
	if down > 3 {
		t.Errorf("NFR-15: overhead arah data %.2f%% > 3%%", down)
	}

	ch, err := s.Open(ctx, core.KindSession, "", "exec", "cat")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	rx0, tx0 = cpc.rx.Load(), cpc.tx.Load()
	const keys = 50
	one := make([]byte, 1)
	for i := 0; i < keys; i++ {
		ch.Write([]byte("k"))
		if _, err := io.ReadFull(ch, one); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Logf("keystroke + echo (%d kali): rata-rata %d B UDP kirim, %d B UDP terima per ketukan (termasuk header QUIC, tag, ACK)",
		keys, (cpc.tx.Load()-tx0)/keys, (cpc.rx.Load()-rx0)/keys)
}

func TestNFR05_MemoryPerIdleSession(t *testing.T) {
	addr, host, user := perfServer(t)
	mem := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse + m.StackInuse
	}
	perfDial(t, addr, host, user, nil) // pemanasan
	before := mem()
	const n = 40
	for i := 0; i < n; i++ {
		perfDial(t, addr, host, user, nil)
	}
	time.Sleep(300 * time.Millisecond)
	per := (int64(mem()) - int64(before)) / n
	t.Logf("memori per sesi idle (klien+server digabung, jadi batas atas untuk server): %d KiB", per>>10)
	if per > 2<<20 {
		t.Errorf("NFR-05: %d KiB > 2 MiB", per>>10)
	}
}

// BenchmarkDownload: throughput unduhan di loopback (klien dan server satu proses).
func BenchmarkDownload(b *testing.B) {
	t := &testing.T{}
	addr, host, user := perfServer(t)
	s := perfDial(t, addr, host, user, nil)
	defer s.Close()
	b.SetBytes(bulk)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, out, _, err := s.Exec(context.Background(), "bulk")
		if err != nil || len(out) != bulk {
			b.Fatal(len(out), err)
		}
	}
}
