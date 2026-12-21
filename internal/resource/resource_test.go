package resource

import "testing"

func TestFR501_ClassifyDevices(t *testing.T) {
	cases := []struct {
		d    Device
		want Class
	}{
		{Device{CPUs: 32, MemBytes: 64 << 30, OS: "linux"}, Server},
		{Device{CPUs: 8, MemBytes: 16 << 30, OS: "windows"}, Laptop},
		{Device{CPUs: 8, MemBytes: 8 << 30, OS: "android"}, Mobile},
		{Device{CPUs: 1, MemBytes: 512 << 20, OS: "linux"}, Edge},
		{Device{CPUs: 4, MemBytes: 1 << 30, OS: "linux"}, Edge},
		{Device{CPUs: 4, MemBytes: 0, OS: "darwin"}, Laptop},
	}
	for _, c := range cases {
		if got := Classify(c.d); got != c.want {
			t.Errorf("%+v → %s, mau %s", c.d, got, c.want)
		}
	}
}

func TestFR501_ProbeThisMachine(t *testing.T) {
	d := Probe()
	if d.CPUs < 1 || d.MemBytes < 1<<30 {
		t.Fatalf("%+v", d)
	}
	l, _ := For("auto", d)
	t.Logf("mesin ini: CPU=%d RAM=%.1f GiB AES=%v → profil %s (channel %d, replay %d KiB)", d.CPUs, float64(d.MemBytes)/(1<<30), d.HasAES, l.Class, l.MaxChannels, l.ReplayBuf>>10)
}

func TestFR503_EdgeBudgetSmallerThanServer(t *testing.T) {
	e, _ := For("edge", Device{})
	s, _ := For("server", Device{})
	if e.MaxChannels*e.ReplayBuf >= s.MaxChannels*s.ReplayBuf || e.ConnWindow >= s.ConnWindow {
		t.Fatal("edge harus lebih hemat dari server")
	}
	if _, err := For("kulkas", Device{}); err == nil {
		t.Fatal("profil tak dikenal harus ditolak")
	}
}

func TestFR502_CipherOrderFollowsAcceleration(t *testing.T) {
	if SSH2Ciphers(true)[0] != "aes256-gcm@openssh.com" {
		t.Fatal("dengan AES-NI, AES-GCM dulu")
	}
	if SSH2Ciphers(false)[0] != "chacha20-poly1305@openssh.com" {
		t.Fatal("tanpa AES, ChaCha20 dulu")
	}
}
