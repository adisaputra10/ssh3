// Package cli menyelesaikan peran binary dari argv[0] atau subcommand.
//
// Requirement: PRD "Satu binary": subcommand server|agent|relay|ca|keygen|... dan alias
// nama berkas ssh3d, ssh3-agent, ssh3-relay, ssh3-ca (ssh35* lama tetap dikenali). Peran server tidak aktif tanpa
// konfigurasi eksplisit.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

// Role adalah peran proses.
type Role string

const (
	RoleClient Role = "client"
	RoleServer Role = "server"
	RoleAgent  Role = "agent"
	RoleRelay  Role = "relay"
	RoleCA     Role = "ca"
)

var aliases = map[string]Role{
	"ssh3d": RoleServer, "ssh3-agent": RoleAgent, "ssh3-relay": RoleRelay, "ssh3-ca": RoleCA,
	"ssh35d": RoleServer, "ssh35-agent": RoleAgent, "ssh35-relay": RoleRelay, "ssh35-ca": RoleCA,
}

var subcommands = map[string]Role{
	"server": RoleServer, "agent": RoleAgent, "relay": RoleRelay, "ca": RoleCA,
}

// utility adalah subcommand klien (bukan peran daemon).
var utility = map[string]bool{"passwd": true, "daemon": true, "login": true, "ls": true, "keygen": true, "version": true, "help": true, "connect": true, "id": true, "run": true, "token": true}

// Resolve menentukan peran dan sisa argumen. argv[0] alias menang atas subcommand.
func Resolve(argv []string) (role Role, util string, rest []string) {
	if len(argv) == 0 {
		return RoleClient, "", nil
	}
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(argv[0])), ".exe")
	if r, ok := aliases[base]; ok {
		return r, "", argv[1:]
	}
	if len(argv) > 1 {
		if r, ok := subcommands[argv[1]]; ok {
			return r, "", argv[2:]
		}
		if utility[argv[1]] {
			return RoleClient, argv[1], argv[2:]
		}
	}
	return RoleClient, "", argv[1:]
}

// Version string dibuat saat build.
var Version = "0.1.0-dev"

const usage = `ssh3 - satu biner untuk semua peran

Pemakaian sehari-hari, seperti ssh:
  ssh3 [USER@]HOST [PERINTAH...]        (SSH3.5 di UDP 22 bila server menjawab, selain itu SSH2 di TCP 22)
  ssh3 keygen                           (buat identitas klien bawaan, sekali per komputer)
  ssh3 NAMA                             (node lewat relay; isi relay dan relay-ca di client.yaml)
  ssh3 ls                               (daftar node di relay)
  ssh3 run web1,db1|web*|all PERINTAH   (satu perintah ke banyak node sekaligus)
  ssh3 daemon --config /etc/ssh3/config.yaml   (server, relay, agent sesuai berkas)

Lainnya:
  ssh3 keygen -f FILE [-t mldsa65-ed25519|mldsa44-ed25519|mldsa65-rsa3072|ed25519|rsa3072]
  ssh3 id FILE                       cetak Device ID sebuah kunci
  ssh3 server --host-key FILE --authorized-keys FILE [--listen 127.0.0.1:2222]
  ssh3 token                         cetak token acak untuk relay (token-file) dan agent (relay-token-file)
  ssh3 relay   --agents FILE [--clients FILE] [--listen ADDR] [--cert-out FILE] [--token-file F]
  ssh3 agent   --relay R[,R2] --relay-ca F --host-key F --authorized-keys F [--name web1] [--audit-log F] [--relay-token-file F]
  ssh3 ls      -i KEY --relay R --relay-ca FILE
  ssh3 connect -i KEY --relay R[,R2] --relay-ca F [--accept-new] NAMA|d35-... [PERINTAH...]  (tanpa perintah = shell)
  ssh3 connect -i KEY [--host-id d35-... | --accept-new] [-v] HOST:PORT PERINTAH...
  ssh3 connect -i KEY --ssh2-key K --known-hosts F [-2|-3] USER@HOST:PORT PERINTAH...   (negosiasi)
  ssh3 connect -i KEY --host-id d35-... --relay R --relay-ca F HOST:PORT PERINTAH...    (router)
  ssh3 connect -i KEY --relay HOST:PORT --relay-ca FILE d35-... PERINTAH...
  ssh3 ca      --key F --issuer URL --client-id ID --allow-email|--allow-domain|--allow-group X
  ssh3 login   --issuer URL --client-id ID --ca-url https://... [--ca-cert F] [--flow device|pkce]
  ssh3 ca|login --config FILE.yaml   (kunci = nama flag; login membaca <config user>/ssh3/login.yaml)
                lalu: ssh3 connect -i <kunci hasil login> ...   (node/relay: --trusted-ca ca.pub)
  ssh3 connect USER@HOST [PERINTAH...]                 (SSH2 biasa: kunci ~/.ssh, lalu password)
  ssh3 connect -i ~/.ssh/id_ed25519 [-p 22] USER@HOST  (private key OpenSSH)
  ssh3 connect --password USER@HOST
  ssh3 passwd FILE USER                                (untuk server --password-file, bawaan mati)
  ssh3 version [HOST]                  (bukti PQC: uji lokal, lalu terhadap server)
`

// Stdin dipakai `connect`; variabel agar bisa diganti di uji.
var Stdin io.Reader = os.Stdin

// Main adalah titik masuk yang dapat diuji.
func Main(argv []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	role, util, rest := Resolve(argv)
	var err error
	switch {
	case util == "version":
		var exit int
		if exit, err = runVersion(ctx, rest, stdout, stderr); err == nil {
			return exit
		}
	case util == "help":
		fmt.Fprint(stdout, usage)
		return 0
	case util == "ls":
		err = runList(ctx, rest, stdout, stderr)
	case util == "keygen":
		err = keygen(rest, stdout, stderr)
	case util == "id":
		err = printID(rest, stdout)
	case util == "token":
		err = newToken(stdout)
	case role == RoleServer:
		err = runServer(ctx, rest, stdout, stderr)
	case role == RoleAgent:
		err = runAgent(ctx, rest, stdout, stderr)
	case role == RoleRelay:
		err = runRelay(ctx, rest, stdout, stderr)
	case role == RoleCA:
		err = runCA(ctx, rest, stdout, stderr)
	case util == "passwd":
		err = runPasswd(rest, stdout)
	case util == "daemon":
		err = runDaemon(ctx, rest, stdout, stderr)
	case util == "login":
		err = runLogin(ctx, rest, stdout, stderr)
	case util == "run":
		var exit int
		exit, err = runMulti(ctx, rest, stdout, stderr)
		if err == nil {
			return exit
		}
	case util == "connect" || len(rest) > 0:
		var exit int
		exit, err = runConnect(ctx, rest, stdout, stderr)
		if err == nil {
			return exit
		}
	default:
		fmt.Fprint(stdout, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "ssh3:", err)
		if errors.Is(err, errUsage) {
			return 2
		}
		return 1
	}
	return 0
}
