# ssh3

SSH di atas QUIC dengan pertukaran kunci post-quantum, relay, dan agent. Satu biner Go untuk klien, server,
relay, dan agent. Tetap kompatibel dengan SSH2: kalau server tidak menjawab SSH3, koneksi otomatis jatuh ke SSH2.

> **Status: pra-1.0 (0.1.x).** Kriptografi komposit (ML-DSA-65 + Ed25519) belum ditinjau kriptografer.
> Jangan dipakai sebagai satu-satunya pagar keamanan sebelum diaudit. Lihat [Batasan](#batasan).

## Simulasi: SSH3 dibanding SSH2

[![Simulasi ssh3 vs SSH2: koneksi, PQC, relay, pemulihan sesi, benchmark](docs/media/ssh3-vs-ssh2.gif)](docs/media/ssh3-vs-ssh2.mp4)

Pratinjau 92 detik di atas bergerak otomatis tanpa suara. Versi HD **bersuara** (narasi bahasa Indonesia dan musik latar):
[ssh3-vs-ssh2.mp4](docs/media/ssh3-vs-ssh2.mp4). Ini ilustrasi, bukan rekaman layar, dan menyoroti keunggulan SSH3; hasil lengkap ada di
[benchmark](docs/BENCHMARK-ULANG-2026-12-20.md). Dibuat ulang dengan `python docs/media/make_video.py`.

## Fitur

| | |
|---|---|
| **Interoperabilitas SSH2** | `ssh3 USER@HOST` memakai SSH3 (UDP 22) bila server menjawab, selain itu SSH2 (TCP 22). Server SSH3 juga melayani klien SSH2 biasa. Hanya port 22 yang dibuka. |
| **Post-quantum** | TLS 1.3 dengan X25519MLKEM768; identitas komposit ML-DSA-65 + Ed25519; SSH2 menawarkan `mlkem768x25519-sha256`. `ssh3 version` membuktikannya dari operasi nyata. |
| **Relay dan agent (akses lewat nama)** | Agent tanpa port masuk mendaftar ke relay; klien terhubung dengan `ssh3 NAMA`. Sesi terenkripsi ujung ke ujung, relay tidak bisa membacanya. Mirip Teleport. |
| **Pemulihan sesi** | Sesi tetap hidup saat koneksi putus dan dilanjutkan otomatis. |
| **OIDC/SSO** | `ssh3 ca` menerbitkan sertifikat pendek setelah login OIDC; `ssh3 login` memakai device flow atau PKCE. |
| **Hemat sumber daya** | Profil sumber daya, batas memori, dan kompresi disesuaikan kondisi. |
| **Perintah massal** | `ssh3 run web*,db1 uptime` menjalankan satu perintah ke banyak agent sekaligus, output diberi label per node. |
| **Catatan sesi** | Relay dapat mencatat perintah dan layar shell agent, satu berkas per agent per hari, dengan retensi. Mati secara bawaan. |
| **`user@host`** | Seperti `sshd`: server yang berjalan sebagai root berpindah ke user OS yang diminta (Linux/macOS). |

## Platform yang didukung

| Platform | Klien | Server, relay, agent | Cara pasang | Status |
|---|---|---|---|---|
| **Linux amd64** (Ubuntu/Debian) | ya | ya, dengan layanan systemd | PPA, `.deb`, source | diuji (Ubuntu 24.04, Alpine di Docker) |
| **Linux arm64** | ya | ya | `.deb`, source | dibangun, belum dijalankan |
| **Windows 10/11 amd64** | ya | ya (agent: shell tanpa PTY) | installer `.exe`, source | diuji di Windows 11 |
| macOS (Intel/Apple Silicon) | ya | ya | source | dapat dibangun, belum diuji |

`user@host` berpindah user OS hanya di Linux dan macOS. Di Windows server berjalan sebagai user yang menjalankannya.

## Pasang

### Windows (installer)

Persyaratan: Windows 10 atau 11, 64-bit. **Tidak perlu hak admin**: dipasang per pengguna di
`%LOCALAPPDATA%\Programs\ssh3`.

1. Dapatkan `ssh3-setup-<versi>-windows-amd64.exe`. Belum ada rilis di GitHub, jadi bangun sendiri
   (perlu [Go 1.27](https://go.dev/dl/)); hasilnya ada di folder `dist\`:
   ```powershell
   git clone https://github.com/adisaputra10/ssh3.git
   cd ssh3
   powershell -File installer\build-windows.ps1 -Version 0.1.0
   ```
2. Jalankan installer dengan klik dua kali, atau dari PowerShell:
   ```powershell
   .\dist\ssh3-setup-0.1.0-windows-amd64.exe
   ```
   Installer belum ditandatangani, jadi Windows SmartScreen bisa menampilkan "Windows protected your PC".
   Klik **More info** lalu **Run anyway**.
3. Installer menyalin `ssh3.exe` dan `ssh3-uninstall.exe`, menambahkan folder pemasangan ke PATH pengguna,
   dan mendaftarkan `ssh3` di **Settings > Apps**. Kalau `%APPDATA%\ssh3\daemon.yaml` sudah ada, installer bertanya
   apakah `ssh3 daemon` dijalankan otomatis saat login (tugas terjadwal `ssh3-daemon`, tanpa jendela).
4. **Buka terminal baru** (supaya PATH terbaca), lalu cek:
   ```powershell
   ssh3 version
   ssh3 keygen
   ssh3 user@host
   ```

Opsi installer:

| Opsi | Fungsi |
|---|---|
| `--silent` (`-S`) | tanpa pertanyaan |
| `--daemon yes\|no\|ask` | jalankan `ssh3 daemon` saat login (bawaan `ask`) |
| `--dir D:\alat\ssh3` | folder pemasangan lain |
| `--no-path` | jangan ubah PATH |
| `--uninstall` | hapus ssh3 |

Contoh pemasangan senyap dengan agent otomatis:

```powershell
.\ssh3-setup-0.1.0-windows-amd64.exe --silent --daemon yes
```

Pasang ulang di atas versi lama aman, walau `ssh3.exe` sedang berjalan. **Hapus**: Settings > Apps > ssh3, atau
`ssh3-uninstall.exe --uninstall`. Config dan kunci di `%APPDATA%\ssh3` tidak ikut terhapus.

### Linux

**Ubuntu 24.04 (PPA)**

```bash
sudo add-apt-repository ppa:adisaputra10/ssh3
sudo apt install ssh3
```

**Paket .deb** (amd64, arm64):

```bash
sudo apt install ./ssh3_0.1.0_amd64.deb
```

Paket memasang `/usr/bin/ssh3` dan layanan `ssh3.service`. Layanan **tidak aktif otomatis** dan hanya jalan bila
`/etc/ssh3/config.yaml` ada (lihat [Server](#server)). `apt remove` tidak menghapus `/etc/ssh3`.

### Dari source (semua platform)

Perlu Go 1.27, karena memakai `crypto/mldsa`:

```bash
go install github.com/adisaputra10/ssh3/cmd/ssh3@latest
# atau dari hasil clone:
go build -trimpath -o ssh3 ./cmd/ssh3                  # Windows: -o ssh3.exe
GOOS=linux GOARCH=arm64 go build -trimpath -o ssh3 ./cmd/ssh3   # lintas platform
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

#### Token pendaftaran agent

Secara bawaan relay hanya menerima agent yang Device ID-nya ada di `agents`. Tambahkan token supaya agent juga harus
membuktikan rahasia bersama saat mendaftar:

```bash
ssh3 token > relay.token     # token acak 256 bit; di relay: chmod 600 relay.token
```

```yaml
relay:
  token-file: relay.token     # satu token per baris; beberapa token = rotasi tanpa putus
agent:
  relay-token-file: relay.token   # salin berkas yang sama ke mesin agent
```

(atau `token: ...` di relay dan `relay-token: ...` di agent; token minimal 16 karakter.)

- Token **hanya** diperiksa saat agent mendaftar. `ssh3 ls`, `ssh3 NAMA`, `ssh3 run`, dan catatan sesi tidak berubah dan
  tidak butuh token. Relay tanpa token berperilaku seperti sebelumnya.
- Token tidak dikirim apa adanya: agent mengirim HMAC atas rahasia koneksi TLS, jadi relay palsu tidak mendapat token dan
  bukti tidak bisa dipakai ulang di koneksi lain. Token tetap perlu dijaga seperti kata sandi; `agents` tetap berlaku.
- Agent tanpa token atau dengan token salah mencatat `relay menolak: token salah atau belum diisi` dan mencoba lagi.
- Rotasi: tambahkan token baru di `token-file` relay (dua baris), ganti di semua agent, lalu hapus token lama.
  Relay membaca berkas saat start, jadi restart relay setelah mengubahnya.

Agent menyambung ulang sendiri bila internet atau relay terputus (jeda 0,5 sampai 5 detik antar percobaan); tidak perlu
restart. Putus yang lama terdeteksi dalam sekitar 15 detik.

Isi `relay` dan `relay-ca` sekali di `client.yaml` ([contoh](docs/examples/client.yaml)).

### Satu perintah ke banyak node

```bash
ssh3 run web1,db1 uptime                  # daftar node
ssh3 run all hostname                     # semua node di relay
ssh3 run -l root 'web*' systemctl is-active nginx     # pola nama, satu user
ssh3 run root@web1,deploy@db1 "df -h /"   # user per node
```

Bentuk: `ssh3 run [opsi] TARGET PERINTAH...`. Perintah dijalankan di tiap node lewat jalur yang sama dengan `ssh3 NODE`
(pin kunci host, relay, lalu SSH2 bila perlu), jadi tetap terenkripsi ujung ke ujung.

**Target** (dipisah koma, boleh dicampur):

| Penulisan | Arti |
|---|---|
| `web1,db1` | daftar nama node |
| `all` | semua node yang terdaftar di relay |
| `web*`, `db-?`, `app[12]` | pola nama (glob) terhadap node di relay |
| `root@web1` | user khusus untuk satu node |

`all` dan pola butuh `relay` di `client.yaml` (atau `--relay`) serta kunci dari `ssh3 keygen`. Pola yang tidak cocok dengan
node mana pun dianggap salah ketik dan perintah tidak dijalankan.

**Opsi:**

| Opsi | Bawaan | Arti |
|---|---|---|
| `-l USER` | user sekarang | user untuk node yang ditulis tanpa `user@` |
| `-j N` | 10 | jumlah node yang dikerjakan bersamaan |
| `-t DURASI` | 60s | batas waktu per node, mis. `30s`, `5m`; `0` = tanpa batas |
| `--accept-new` | mati | percayai node yang belum dikenal dan simpan pin-nya |
| `-i`, `--relay`, `--relay-ca`, `--pins` | dari config | sama seperti `ssh3 NODE` |

**Contoh output:**

```
$ ssh3 run -l root 'web*' systemctl is-active nginx
web1 | active
web2 | active
web3 | inactive
web3 | GAGAL: exit 3
ssh3: 3 node, 2 berhasil, 1 gagal (web3)
```

- Tiap baris diberi label node, dan blok output satu node tidak bercampur dengan node lain (urutan antar node mengikuti
  siapa yang selesai lebih dulu).
- Node yang gagal, kehabisan waktu, atau tidak terjangkau tidak menghentikan node lain; semuanya tercantum di ringkasan.
- Exit code `0` bila semua berhasil, `1` bila ada yang gagal, jadi aman dipakai di skrip dan CI.
- Tidak ada prompt dan stdin tidak dibaca: node yang belum dikenal ditolak (sambungkan sekali dengan `ssh3 NODE`, atau
  pakai `--accept-new` bila Anda percaya). Karena itu perintah yang menunggu input tidak cocok; berikan sebagai argumen.
- Perintah dengan tanda kutip, pipa, atau `$` harus dikutip agar shell lokal tidak memprosesnya lebih dulu, mis.
  `ssh3 run all "df -h / | tail -1"`.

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

## Arsitektur

Satu biner menjalankan semua peran: klien, server, relay, dan agent.

```mermaid
flowchart LR
    subgraph Klien["Komputer klien: ssh3 USER@HOST / ssh3 NAMA"]
        C[CLI klien]
        NEG[negotiate<br/>pilih protokol]
        RT[router<br/>langsung atau relay]
        PIN[(pinstore<br/>pins.json)]
        C --> NEG --> RT
        NEG -.-> PIN
    end

    subgraph Server["Server: ssh3 daemon, peran server"]
        L35[Listener SSH3.5<br/>QUIC + HTTP/3, UDP 22]
        L2[Listener SSH2<br/>x/crypto/ssh]
        SVC[service<br/>exec, shell, PTY, SFTP<br/>user OS, audit]
        SES[session<br/>ring buffer replay]
        L35 --> SVC
        L2 --> SVC
        L35 --- SES
    end

    subgraph Relay["Relay publik: peran relay"]
        CTL[control<br/>daftar agent, nama, ls, log]
        DAT[data<br/>teruskan paket UDP]
        CTL --- DAT
    end

    subgraph Agent["Mesin di balik NAT: peran agent"]
        AG[Agent<br/>mendaftar ke relay]
        L35A[Listener SSH3.5<br/>di atas VConn]
        AG --> L35A --> SVCA[service]
    end

    CA[CA SSO<br/>ssh3 ca]
    IDP[(IdP OIDC)]

    RT -- "UDP 22, QUIC (langsung)" --> L35
    NEG -- "TCP 22, SSH2 (fallback)" --> L2
    RT -- "CONNECT-UDP" --> DAT
    DAT -- "paket QUIC utuh" --> AG
    AG -- "daftar + log sesi" --> CTL
    C -. "ssh3 login" .-> CA
    CA -.- IDP
```

Relay dan agent: agent hanya membuat koneksi keluar, relay hanya meneruskan paket, dan sesi tetap terenkripsi dari
klien sampai agent.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (di balik NAT)
    participant R as Relay
    participant K as Klien

    Note over A,R: 1. Pendaftaran (berulang dengan backoff bila putus)
    A->>R: QUIC ke relay, CONNECT :protocol=ssh35-agent<br/>Ssh35-Id + Pop, nama node, hostname, uptime,<br/>bukti token (bila relay mewajibkan)
    R->>R: cek bukti token (hanya pendaftaran agent),<br/>Device ID ada di daftar agents,<br/>nama belum dipakai ID lain
    R-->>A: 200 (+ Ssh35-Log: 1 bila relay mencatat sesi)
    Note over A,R: stream pendaftaran tetap terbuka:<br/>membawa paket data dan catatan sesi

    Note over K,R: 2. Daftar node
    K->>R: CONNECT :protocol=ssh35-ls (Pop, harus ada di clients)
    R-->>K: JSON: nama, hostname, uptime, Device ID

    Note over K,A: 3. Sambungan
    K->>R: CONNECT-UDP ke nama atau Device ID agent
    R->>A: datagram diteruskan lewat stream pendaftaran
    K->>A: QUIC + TLS + handshake SSH3.5 (bagian 4),<br/>bersarang di dalam datagram, ujung ke ujung
    Note over R: relay hanya melihat paket UDP terenkripsi
```

Komponen, alur handshake, pemulihan sesi, SSO, dan catatan sesi digambarkan lengkap di
[docs/ARSITEKTUR.md](docs/ARSITEKTUR.md).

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
