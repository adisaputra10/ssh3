package ssh35_test

import (
	"io"
	"net"
	"testing"

	"github.com/adisaputra10/ssh3/internal/core"
	"github.com/adisaputra10/ssh3/internal/crypto/agility"
	lis "github.com/adisaputra10/ssh3/internal/listener/ssh35"
	tu "github.com/adisaputra10/ssh3/internal/testutil"
)

func TestFR604_DirectTCPIPForwardOverSSH35(t *testing.T) {
	target := tu.Listen(t)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	f := start(t, agility.PQHybrid, func(c *lis.Config) { c.Engine.Dial = (&net.Dialer{}).DialContext })
	s := dial(t, f, f.cfg(agility.PQHybrid))
	ch, err := s.Open(ctx, core.KindDirectTCPIP, target.Addr().String(), "forward", "")
	if err != nil {
		t.Fatal(err)
	}
	ch.Write([]byte("lewat-forward"))
	if got := readN(t, ch, 13); got != "lewat-forward" {
		t.Fatalf("%q", got)
	}
}
