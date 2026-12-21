package router

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

var ctx = context.Background()

type counter struct {
	n   int
	err error
}

func (c *counter) probe(context.Context) error { c.n++; return c.err }

func TestFR603_PrefersDirectThenFallsBackToRelay(t *testing.T) {
	r := &Router{}
	d, rl := &counter{}, &counter{}
	p, _, err := r.Choose(ctx, "wifi", "h:1", d.probe, rl.probe)
	if err != nil || p != Direct || rl.n != 0 {
		t.Fatalf("%s %v %d", p, err, rl.n)
	}
	d.err = errors.New("diblokir")
	p, _, err = r.Choose(ctx, "wifi", "h:1", d.probe, rl.probe)
	if err != nil || p != Relay {
		t.Fatalf("%s %v", p, err)
	}
}

func TestFR603_RemembersBlockedNetworkPerNetworkAndExpires(t *testing.T) {
	now := time.Now()
	file := filepath.Join(t.TempDir(), "r.json")
	r := Open(file)
	r.Now = func() time.Time { return now }
	d, rl := &counter{err: errors.New("x")}, &counter{}
	r.Choose(ctx, "kantor", "h:1", d.probe, rl.probe)
	d.n = 0
	r2 := Open(file) // proses baru: memori bertahan
	r2.Now = r.Now
	p, why, _ := r2.Choose(ctx, "kantor", "h:1", d.probe, rl.probe)
	if p != Relay || d.n != 0 {
		t.Fatalf("jaringan yang diingat tidak boleh mencoba langsung: %s %s %d", p, why, d.n)
	}
	// jaringan lain tidak terpengaruh
	d.err = nil
	if p, _, _ = r2.Choose(ctx, "rumah", "h:1", d.probe, rl.probe); p != Direct {
		t.Fatal("jaringan lain harus mencoba langsung")
	}
	// kedaluwarsa → coba langsung lagi
	now = now.Add(11 * time.Minute)
	if p, _, _ = r2.Choose(ctx, "kantor", "h:1", d.probe, rl.probe); p != Direct {
		t.Fatal("setelah TTL harus coba langsung")
	}
}

func TestFR603_RelayDownRetriesDirectAndAllFailReported(t *testing.T) {
	r := &Router{}
	d, rl := &counter{err: errors.New("d")}, &counter{}
	r.Choose(ctx, "n", "h", d.probe, rl.probe)
	d.err, rl.err = nil, errors.New("relay mati")
	p, _, err := r.Choose(ctx, "n", "h", d.probe, rl.probe)
	if err != nil || p != Direct {
		t.Fatalf("%s %v", p, err)
	}
	d.err = errors.New("d")
	if _, _, err = r.Choose(ctx, "n", "h", d.probe, rl.probe); err == nil {
		t.Fatal("semua gagal harus error")
	}
}
