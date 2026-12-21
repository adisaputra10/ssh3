package control_test

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adisaputra10/ssh3/internal/relay/control"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

// flakyUDP meneruskan paket agent <-> relay; saat down=true semua paket dibuang (internet mati).
func flakyUDP(t *testing.T, target string, down *atomic.Bool) string {
	t.Helper()
	front := tu.UDP(t)
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	conns := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			if down.Load() {
				continue
			}
			mu.Lock()
			c := conns[from.String()]
			if c == nil {
				if c, err = net.DialUDP("udp", nil, raddr); err != nil {
					mu.Unlock()
					continue
				}
				conns[from.String()] = c
				go func(c *net.UDPConn, from net.Addr) {
					b := make([]byte, 64<<10)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						if !down.Load() {
							_, _ = front.WriteTo(b[:n], from)
						}
					}
				}(c, from)
			}
			mu.Unlock()
			_, _ = c.Write(buf[:n])
		}
	}()
	return front.LocalAddr().String()
}

// Agent harus terdaftar lagi sendiri setelah internet kembali: baik bila mati sejak awal
// (boot tanpa jaringan) maupun putus lebih lama dari idle timeout.
func TestAgentReconnectsAfterNetworkOutage(t *testing.T) {
	if testing.Short() {
		t.Skip("lambat: menunggu idle timeout")
	}
	w := setup(t, nil)
	var down atomic.Bool
	down.Store(true)
	proxy := flakyUDP(t, w.relayAddr, &down)
	cx, cancel := context.WithCancel(ctx)
	t.Cleanup(func() { cancel(); w.srv.Close() })
	ag := &control.Agent{Key: w.host, TLS: w.relayTLS}
	go ag.Run(cx, proxy, w.srv.Serve, t.Logf)
	id := w.host.Public().DeviceID()

	registered := func(within time.Duration) {
		t.Helper()
		end := time.Now().Add(within)
		for !w.relay.HasAgent(id) {
			if time.Now().After(end) {
				t.Fatalf("agent belum terdaftar lagi setelah %s", within)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	usable := func() {
		t.Helper()
		s, err := w.dial(t, id)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}

	time.Sleep(12 * time.Second) // sudah beberapa kali gagal
	if w.relay.HasAgent(id) {
		t.Fatal("terdaftar padahal jaringan mati")
	}
	down.Store(false)
	registered(25 * time.Second)
	usable()

	down.Store(true)
	for end := time.Now().Add(45 * time.Second); w.relay.HasAgent(id); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("relay tidak melepas agent yang putus")
		}
	}
	time.Sleep(5 * time.Second)
	down.Store(false)
	registered(25 * time.Second)
	usable()
}
