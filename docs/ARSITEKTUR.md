# Arsitektur dan alur ssh3

Dokumen ini menjelaskan bagian-bagian ssh3 dan urutan kejadian pada alur utamanya. Diagram memakai Mermaid,
yang tampil otomatis di GitHub. Nama internal protokol adalah **SSH3.5** (`ssh35` pada header, berkas kunci, dan pin);
nama perintah adalah `ssh3`. Peta kebutuhan ke pengujian ada di [COVERAGE.md](COVERAGE.md).

## 1. Gambaran besar

Satu biner (`ssh3`) menjalankan semua peran. Peran daemon dipilih lewat satu berkas YAML (`ssh3 daemon --config ...`);
peran klien dipilih lewat subcommand atau argumen `[USER@]HOST`.

![Arsitektur berlapis ssh3 dengan PQC](arsitektur-pqc.png)

Komponen dan hubungannya:

![Arsitektur ssh3](arsitektur.png)

Versi teks (Mermaid) dari gambar di atas:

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

Tiga sifat desain yang perlu diingat:

- **Satu port.** Server memakai UDP 22 untuk SSH3.5. SSH2 tetap di TCP 22 (di VM contoh, `sshd` memegangnya).
  Relay memakai UDP 4433 (bebas dipilih).
- **Relay buta.** Sesi adalah QUIC ujung ke ujung antara klien dan agent. Relay hanya meneruskan paket UDP dan tidak
  pernah memegang kunci sesi. Paket `internal/relay/data` dilarang mengimpor `crypto/identity` (dijaga oleh test).
- **SSH2 tetap jalan.** Klien SSH2 biasa bisa terhubung ke server, dan `ssh3` bisa menjadi klien SSH2 ke `sshd` mana pun.

## 2. Peta paket

| Paket | Tugas |
|---|---|
| `cmd/ssh3` | titik masuk biner; `cmd/ssh3-setup` adalah installer Windows |
| `internal/cli` | subcommand, `daemon`, config YAML, `client.yaml`, `~/.ssh/config`, `ls`, `login`, `ca`, catatan sesi |
| `internal/negotiate` | memilih SSH3.5 atau SSH2 (balapan QUIC dan TCP, aturan pin) |
| `internal/router` | memilih jalur langsung atau lewat relay, mengingat jaringan tempat jalur langsung gagal |
| `internal/engine/ssh35`, `internal/engine/ssh2` | mesin klien untuk tiap protokol |
| `internal/listener/ssh35`, `internal/listener/ssh2` | penerima koneksi di server |
| `internal/service` | menjalankan perintah, shell, PTY, SFTP; pindah user OS; hook audit dan catatan sesi |
| `internal/session` | buffer replay berbasis offset untuk pemulihan sesi |
| `internal/wire` | nama header HTTP/3 dan format frame |
| `internal/crypto/identity` | kunci komposit ML-DSA-65 + Ed25519, Device ID `d35-...` |
| `internal/crypto/agility` | daftar algoritma yang diizinkan dan urutan preferensi |
| `internal/relay/control` | bidang kontrol relay (daftar agent, nama, `ls`, log) dan sisi agent |
| `internal/relay/data` | bidang data relay (teruskan datagram) |
| `internal/ca`, `internal/sso`, `internal/login` | penerbit sertifikat, verifikasi token OIDC, login klien |
| `internal/resource` | profil perangkat (server, laptop, mobile, edge), batas memori, pilihan cipher |
| `internal/pinstore` | menyimpan protokol dan Device ID yang pernah dipakai tiap host |
| `internal/telemetry` | metrik Prometheus |

## 3. Klien memilih protokol

`ssh3 USER@HOST` tidak meminta pengguna memilih. Aturannya:

```mermaid
flowchart TD
    A["ssh3 [USER@]HOST"] --> B{"Opsi -2 atau -3?"}
    B -- "-3" --> S35["SSH3.5 saja (ketat)"]
    B -- "-2" --> S2["SSH2 saja"]
    B -- "tidak" --> C{"Identitas SSH3 ada?<br/>folder config/id"}
    C -- "tidak" --> S2
    C -- "ya" --> D["Coba SSH3.5 di UDP 22"]
    D -- "server menjawab" --> E{"Host baru?"}
    E -- "ya" --> F["Tanya Device ID,<br/>simpan di pins.json"]
    E -- "tidak" --> G["Cocokkan Device ID<br/>dengan pin"]
    F --> OK["Sesi SSH3.5"]
    G -- "cocok" --> OK
    G -- "beda" --> X["Tolak: kunci host berubah"]
    D -- "UDP tidak menjawab" --> H{"Host pernah SSH3.5?"}
    H -- "tidak" --> S2
    H -- "ya" --> W["Peringatan, lalu<br/>fallback otomatis ke SSH2"]
    W --> S2
    S2 --> K["Kunci ~/.ssh, lalu password"]
```

Catatan: dengan `-i` atau `-3` klien tetap ketat dan tidak turun ke SSH2 diam-diam. Fallback otomatis untuk host yang pernah SSH3.5
adalah keputusan produk (selalu disertai peringatan); PRD awal menolak penurunan.

## 4. Handshake dan autentikasi SSH3.5

Transportnya QUIC dengan TLS 1.3 (`X25519MLKEM768`). Identitas tidak memakai sertifikat TLS: kedua sisi membuktikan kunci
dengan menandatangani nilai TLS exporter, sehingga bukti terikat ke koneksi itu saja.

```mermaid
sequenceDiagram
    autonumber
    participant K as Klien
    participant S as Server (UDP 22)

    K->>S: QUIC + TLS 1.3 (X25519MLKEM768)
    Note over K,S: kedua sisi menurunkan exporter<br/>EXPORTER-ssh35-auth dari sesi TLS
    K->>S: HTTP/3 Extended CONNECT, :protocol=ssh35<br/>Ssh35-Id (kunci publik klien)<br/>Ssh35-Pop = tanda tangan(exporter)<br/>Ssh35-Cert (opsional, dari CA)<br/>Ssh35-User (opsional)
    S->>S: cek Pop, cek kunci ada di authorized_keys<br/>atau sertifikat CA tepercaya
    S-->>K: 200 + Ssh35-Host-Id, Ssh35-Host-Sig<br/>Ssh35-Session-Id, Ssh35-Resume-Ttl
    K->>K: cocokkan Device ID server dengan pin
    Note over K,S: sesi terbentuk
    loop tiap channel
        K->>S: request stream HTTP/3 :protocol=ssh35-chan
        K->>S: frame REQUEST (exec / shell / subsystem)
        S-->>K: frame DATA, EXIT, ...
    end
```

Frame di dalam stream: `Data`, `ExtData`, `Request`, `Exit`, `Close`, `Gap`, `ResumeTicket`, `Goaway`, `Capability`, `Ack`.
Satu frame maksimal 64 KiB. Satu channel adalah satu request stream HTTP/3.

Kunci identitas default `mldsa65-ed25519` (komposit: tanda tangan harus sah di **kedua** algoritma). Alternatif:
`mldsa44-ed25519`, `mldsa65-rsa3072`, `ed25519`, `rsa3072`.

## 5. Relay dan agent

Agent tidak membuka port masuk. Ia membuka koneksi keluar ke relay dan menunggu. Klien menyebut nama node; relay
mempertemukan keduanya dan hanya meneruskan paket.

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

Aturan nama: klien memakai nama node (prioritas) atau hostname agent; hostname yang kembar menghasilkan error
"ambigu". Satu Device ID boleh punya beberapa pendaftaran (yang terbaru dipakai); relay baru menghapus node bila semuanya putus.

Router klien (`internal/router`) mencoba jalur langsung dulu dan memakai relay bila langsung gagal. Jaringan tempat jalur
langsung gagal diingat supaya sambungan berikutnya langsung lewat relay. Relay masih berbasis UDP, jadi jaringan yang
memblokir seluruh UDP belum terlayani.

## 6. Pemulihan sesi

Server menyimpan keluaran tiap sesi di buffer melingkar berbasis offset (`internal/session`). Saat koneksi putus, sesi
tetap hidup selama TTL. Klien yang tersambung ulang mengirim offset terakhir yang ia terima.

```mermaid
sequenceDiagram
    participant K as Klien
    participant S as Server
    K->>S: sesi berjalan, output mengalir
    Note over K,S: koneksi putus (jaringan pindah, laptop tidur)
    S->>S: sesi tetap hidup, output masuk ring buffer
    K->>S: CONNECT baru + Ssh35-Resume, Ssh35-Session-Id<br/>Ssh35-Recv = byte output yang sudah diterima
    alt offset masih di dalam buffer
        S-->>K: kirim ulang mulai offset itu, tanpa duplikasi
    else offset sudah terbuang
        S-->>K: frame GAP (jumlah byte hilang), lanjut dari data terbaru
    else TTL habis
        S-->>K: RESUME_EXPIRED
    end
    Note over S: input yang belum diterima server<br/>dikoordinasikan lewat Ssh35-In-Recv / In-Gap
```

Tekanan balik: bila klien yang lambat membuat buffer penuh, server menahan pengirim (tidak membuang data diam-diam).

## 7. SSO (OIDC)

Pengguna tidak perlu membagikan `authorized_keys`: CA menerbitkan sertifikat berumur pendek setelah login OIDC.

```mermaid
sequenceDiagram
    autonumber
    participant U as Pengguna
    participant L as ssh3 login
    participant I as IdP OIDC
    participant C as ssh3 ca
    participant S as Server / relay (trusted-ca)

    U->>L: ssh3 login (device flow atau PKCE)
    L->>I: minta otorisasi
    I-->>U: halaman login
    U->>I: login dan setuju
    I-->>L: token ID
    L->>C: token ID + kunci publik klien
    C->>C: verifikasi token, cek --allow-email / --allow-domain / --allow-group
    C-->>L: sertifikat pendek (berkas KUNCI.cert)
    L->>L: simpan di samping kunci
    U->>S: ssh3 user@host (mengirim Ssh35-Cert)
    S->>S: cek tanda tangan CA, masa berlaku, klaim
```

Sertifikat SSO hanya dipetakan ke user proses server (belum ke user OS lain). Config `ca.yaml` dan `login.yaml`
ada di [docs/examples](examples).

## 8. Catatan sesi di relay

Relay tidak bisa membaca sesi, jadi **agent yang melaporkan**, lewat stream pendaftarannya sendiri.

```mermaid
flowchart LR
    SVC["service (agent)<br/>hook Trace"] --> RT["relayTrace<br/>exec: start/end<br/>shell PTY: baris layar<br/>shell tanpa PTY: baris input"]
    RT --> Q[("antrean 4096")]
    Q -- "tersambung: blok maksimal 10 dtk" --> ST["stream pendaftaran"]
    Q -- "terputus: buang dan hitung" --> LOST["catatan 'lost'"]
    ST --> R["relay: log-dir"]
    R --> F["log-dir/NODE/sessions-TANGGAL.log<br/>(UTC, retensi log-days)"]
```

Pengaktifan ditentukan relay: relay memberi tanda `Ssh35-Log: 1` pada respons pendaftaran bila `log-dir` terisi dan
`log` tidak `false`. Agent yang diatur `log-to-relay: false` tetap menolak. Default mati. Password yang tidak
ditampilkan di layar tidak tercatat.

## 9. Berkas dan lokasi

| Apa | Lokasi |
|---|---|
| Identitas klien, pin, `client.yaml`, `daemon.yaml` | `%APPDATA%\ssh3` (Windows), `~/.config/ssh3` (Linux/macOS) |
| Config daemon sistem | `/etc/ssh3/config.yaml` (diutamakan bila ada) |
| Kunci host, `authorized_keys`, `agents`, `clients`, `relay.pem` | folder config daemon |
| Catatan sesi relay | `<log-dir>/<node>/sessions-TANGGAL.log` |
| Audit server/agent | `audit-log` di config |

## 10. Batasan arsitektur

- Relay belum membatasi laju dan tidak mengautentikasi klien terowongan CONNECT-UDP (hanya `ls` yang dibatasi lewat `clients`);
  autentikasi sebenarnya terjadi ujung ke ujung di agent.
- Channel dibawa sebagai request stream HTTP/3, bukan stream QUIC mentah, karena `quic-go` tidak punya hook publik untuk
  stream bidi non-HTTP di samping HTTP/3. Ini menambah header HTTP per channel dan menyimpang dari PRD.
- Penyimpanan pin berupa berkas JSON atomik, bukan bbolt seperti di PRD.
- Jaringan yang memblokir seluruh UDP belum terlayani oleh relay (relay HTTP/2 belum ada).
- Kriptografi komposit belum ditinjau kriptografer.

Daftar lengkap ada di [COVERAGE.md](COVERAGE.md).
