# ssh3

SSH di atas QUIC dengan pertukaran kunci post-quantum, relay, dan agent. Satu biner Go untuk klien, server,
relay, dan agent. Tetap kompatibel dengan SSH2: kalau server tidak menjawab SSH3, koneksi otomatis jatuh ke SSH2.

> **Status: pra-1.0 (0.1.x).** Kriptografi komposit (ML-DSA-65 + Ed25519) belum ditinjau kriptografer.
> Jangan dipakai sebagai satu-satunya pagar keamanan sebelum diaudit. Lihat [Batasan](#batasan).

## Fitur

| | |
|---|---|
| **Interoperabilitas SSH2** | `ssh3 USER@HOST` memakai SSH3 (UDP 22) bila server menjawab, selain itu SSH2 (TCP 22). Server SSH3 juga melayani klien SSH2 biasa. Hanya port 22 yang dibuka. |
| **Post-quantum** | TLS 1.3 dengan X25519MLKEM768; identitas komposit ML-DSA-65 + Ed25519; SSH2 menawarkan `mlkem768x25519-sha256`. `ssh3 version` membuktikannya dari operasi nyata. |
| **Relay dan agent (akses lewat nama)** | Agent tanpa port masuk mendaftar ke relay; klien terhubung dengan `ssh3 NAMA`. Sesi terenkripsi ujung ke ujung, relay tidak bisa membacanya. Mirip Teleport. |
| **Pemulihan sesi** | Sesi tetap hidup saat koneksi putus dan dilanjutkan otomatis. |
| **OIDC/SSO** | `ssh3 ca` menerbitkan sertifikat pendek setelah login OIDC; `ssh3 login` memakai device flow atau PKCE. |
| **Hemat sumber daya** | Profil sumber daya, batas memori, dan kompresi disesuaikan kondisi. |
| **Catatan sesi** | Relay dapat mencatat perintah dan layar shell agent, satu berkas per agent per hari, dengan retensi. Mati secara bawaan. |
| **`user@host`** | Seperti `sshd`: server yang berjalan sebagai root berpindah ke user OS yang diminta (Linux/macOS). |

## Pasang

**Ubuntu 24.04 (PPA)**

```bash
sudo add-apt-repository ppa:adisaputra10/ssh3
sudo apt install ssh3
```

**Paket .deb** (amd64, arm64): `sudo apt install ./ssh3_0.1.0_amd64.deb`

**Windows** (tanpa hak admin): jalankan `ssh3-setup-0.1.0-windows-amd64.exe`. Menambahkan `ssh3` ke PATH dan,
bila diminta, menjalankan `ssh3 daemon` saat login. Opsi: `--silent`, `--daemon yes`, `--dir`, `--uninstall`.

**Dari source** (perlu Go 1.27, karena memakai `crypto/mldsa`):

```bash
go install github.com/adisaputra10/ssh3/cmd/ssh3@latest
# atau dari hasil clone:
go build -trimpath -o ssh3 ./cmd/ssh3
```

Detail pembuatan installer dan PPA: [installer/README.md](installer/README.md), [installer/ppa/README.md](installer/ppa/README.md).

## Pemakaian

```bash
ssh3 keygen                      # sekali per komputer: identitas klien di folder config
ssh3 user@host                   # SSH3 bila ada, otomatis SSH2 bila tidak
ssh3 user@host uptime            # satu perintah
ssh3 version                     # bukti PQC secara lokal
ssh3 version host                # bukti PQC terhadap server
```

Host SSH3 baru ditanyakan sekali (Device ID dipin, mirip `known_hosts`). Sebagian `~/.ssh/config`
dibaca: `HostName`, `User`, `Port`, `IdentityFile`. Kunci OpenSSH dan password tetap bisa untuk SSH2.

### Server

Salin [docs/examples/daemon.yaml](docs/examples/daemon.yaml) ke `/etc/ssh3/config.yaml`, sesuaikan, lalu:

```bash
sudo ssh3 keygen -f /etc/ssh3/host
sudo systemctl enable --now ssh3        # atau: ssh3 daemon --config /etc/ssh3/config.yaml
```

Satu berkas YAML menentukan peran: `server`, `relay`, `agent` (kunci = nama flag, `enabled: false` untuk mematikan).
`authorized_keys` boleh berisi kunci SSH3 dan kunci OpenSSH.

### Relay dan agent

```yaml
# relay.example.com
relay:
  listen: 0.0.0.0:4433
  authority: relay.example.com:4433
  cert-out: relay.pem
  agents: agents        # baris: "d35-... nama"
  clients: clients      # Device ID yang boleh `ssh3 ls`

# mesin di balik NAT
agent:
  relay: relay.example.com:4433
  relay-ca: relay.pem
  name: web1
  host-key: agent-host
  authorized-keys: authorized_keys
```

```bash
ssh3 ls                  # daftar node, hostname, dan uptime
ssh3 user@web1           # lewat nama node atau hostname agent
```

Isi `relay` dan `relay-ca` sekali di `client.yaml` ([contoh](docs/examples/client.yaml)).

### Catatan sesi di relay

Mati secara bawaan. Aktifkan di relay saja (agent mengikuti; agent bisa menolak dengan `log-to-relay: false`):

```yaml
relay:
  log-dir: /var/log/ssh3/sessions   # <log-dir>/<node>/sessions-TANGGAL.log
  log-days: 30
  log: true                         # false = matikan tanpa menghapus log-dir
```

### SSO / OIDC

`ssh3 ca --config ca.yaml` (penerbit sertifikat) dan `ssh3 login --config login.yaml` (klien). Contoh:
[ca.yaml](docs/examples/ca.yaml), [login.yaml](docs/examples/login.yaml).

## Lokasi berkas

| | Windows | Linux/macOS |
|---|---|---|
| Config klien, identitas, pin | `%APPDATA%\ssh3` | `~/.config/ssh3` |
| Config daemon | `%APPDATA%\ssh3\daemon.yaml` | `/etc/ssh3/config.yaml` bila ada |

Folder `ssh35` dari versi lama dipindahkan otomatis ke `ssh3` saat pertama kali dijalankan.

## Pengujian dan benchmark

```bash
go test ./...                        # unit, e2e (proses nyata), interop (OpenSSH asli di Docker), Teleport
```

Hasil benchmark SSH2 vs SSH3 (internet dan lab dengan latensi/loss): [docs/BENCHMARK-ULANG-2026-12-20.md](docs/BENCHMARK-ULANG-2026-12-20.md)
dan [docs/BENCHMARK-SSH2-vs-SSH3.md](docs/BENCHMARK-SSH2-vs-SSH3.md). Ringkasnya: SSH3 lebih cepat lewat internet dan jaringan
berlatensi tinggi, SSH2 lebih cepat di LAN, dan shell dengan output sangat besar lebih lambat saat dicatat.
Peta kebutuhan ke pengujian: [docs/COVERAGE.md](docs/COVERAGE.md).

## Batasan

- Relay belum membatasi laju dan tidak mengautentikasi klien terowongan (hanya `ls` yang dibatasi).
- Kriptografi komposit belum diaudit. Kunci identitas disimpan tanpa enkripsi di disk.
- Agent Windows menjalankan shell tanpa PTY. Koneksi langsung (bukan lewat agent) tidak masuk catatan relay.
- SFTP/scp terbatas. Belum ada ssh-agent forwarding dan `ProxyJump`.
- `~/.ssh/config` hanya sebagian yang dibaca.

## Struktur

```
cmd/ssh3          biner tunggal (klien, server, relay, agent, ca)
cmd/ssh3-setup    installer Windows
internal/         protokol, relay, sesi, kriptografi, CLI
debian/           source package untuk Launchpad PPA
installer/        pembuat .deb, installer Windows, skrip PPA
docs/             contoh config, cakupan uji, benchmark
test/             e2e, interop (OpenSSH), Teleport
```

Nama internal protokol adalah "SSH3.5" (`ssh35` pada berkas kunci, pin, dan jaringan); nama perintah dan folder config adalah `ssh3`.

## Lisensi

Apache-2.0, lihat [LICENSE](LICENSE).
