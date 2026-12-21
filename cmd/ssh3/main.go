// Command ssh3 adalah binary tunggal multi-call (FR-101, PRD "Satu binary").
package main

import (
	"io"
	"log"
	"os"

	"github.com/adisaputra10/ssh3/internal/cli"
)

func main() {
	// Log internal quic-go/masque-go (mis. peringatan buffer UDP) tidak dicampur ke output
	// perintah pengguna; set SSH3_DEBUG=1 untuk melihatnya.
	if os.Getenv("SSH3_DEBUG") == "" && os.Getenv("SSH35_DEBUG") == "" {
		log.SetOutput(io.Discard)
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
	os.Exit(cli.Main(os.Args, os.Stdout, os.Stderr))
}
