# PRD SSH3.5 v1.1 (draf revisi)

Revisi dari v1.0 (20 Des 2026) berdasarkan review. Penanda **[REV]** menandai bagian yang berubah. Keputusan bertanda **[USULAN]** belum final dan masuk daftar keputusan di bagian akhir; semuanya harus dikunci lewat ADR sebelum atau di M0.

## Log perubahan v1.0 → v1.1

| # | Perubahan | Alasan |
| --- | --- | --- |
| A1 | KEX PQ di SSH2 dibatasi OpenSSH ≥ 9.9; ke server lama ada aturan fallback eksplisit; skenario #1 ditulis ulang | `mlkem768x25519-sha256` baru ada di OpenSSH 9.9; 8.5–9.8 hanya sntrup761, 8.0–8.4 tanpa PQ |
| A2 | Identitas komposit dibuktikan di lapisan aplikasi atas TLS exporter, dua arah (tambah bukti server); TLS memakai sertifikat klasik | `crypto/tls` dan `crypto/x509` tidak mendukung ML-DSA/komposit |
| A3 | Relay buta memakai CONNECT-UDP (RFC 9298), QUIC end-to-end di dalam tunnel, juga di jalur 443/TCP | Relay yang mengakhiri TLS bisa membaca isi |
| A4 | Token OIDC hanya dipakai ke CA; koneksi memakai sertifikat singkat yang terikat kunci klien; `Bearer` dihapus dari wire | Bearer tanpa kunci PoP tidak bermakna |
| A5 | CA menjadi komponen tersendiri (`ssh35-ca`, `internal/ca`) dengan requirement operasional | FR-402 tidak punya rumah |
| B | Spike teknis dan penulisan spesifikasi dimajukan ke M0–M1; risiko jadwal dicatat; design review kripto setelah M3 | M2 terlalu padat, Lebaran di M6, audit→GA 10 hari |
| D1 | Tabel keterlacakan kriteria → requirement ditambahkan | Memastikan 6 kriteria asli tercakup |
| D2 | FR-210 baru dan FR-205 naik ke Should: RSA di jalur SSH3.5 | Kriteria 2 "PQC dan RSA" belum jelas di SSH3.5 |
| D3 | Resource-aware dikuatkan: FR-501 dan FR-505 jadi Must, FR-506 dan NFR-15 (target bandwidth) baru | Kriteria 5 terlalu tipis di sisi bandwidth |
| D4 | SSH2 Listener: prototipe dimajukan ke M4, final tetap M6 | Skenario #2 dan interop arah 3 butuh ini sebelum M6 |
| D5 | Penegasan lingkup "seperti Teleport" | Kriteria 3 |
| D6 | **Satu binary `ssh35` untuk semua peran** (klien, server, agent, relay, CA) menggantikan lima binary | Keputusan pemilik: distribusi, rilis, dan penandatanganan lebih sederhana |
| C1–C15 | Lihat bagian terkait (toolchain, memori, RSA/ECDSA/FIDO, race, bridge, Device ID, CLI, aturan import, nama paket, ssh_config, Windows, audit, NFR-05, telemetri) | Celah dan inkonsistensi |

## Keterlacakan kriteria desain

Enam kriteria asal desain ulang, dan requirement yang memenuhinya.

| # | Kriteria asal | Requirement | Komponen / paket utama | Milestone |
| --- | --- | --- | --- | --- |
| 1 | SSH2 Interoperability (kompatibel dengan SSH2 existing) | K1: FR-101–107; FR-208, 209; NFR-10 | `engine/ssh2`, `listener/ssh2`, `listener/bridge`, `proxy` | M1, M2, M4, M6 |
| 2 | PQC (ML-KEM), Cryptographic Agility, PQC dan RSA | K2: FR-201–210; NFR-02 | `crypto/agility`, `crypto/identity` | M1–M3 |
| 3 | Relay tunnel via ID (seperti Teleport), Native Session Recovery | K3: FR-301–309; NFR-07, 08, 09 | `relay/*`, `session`, `router` | M2, M5 |
| 4 | OIDC/SSO | K4: FR-401–406 | `sso`, `ca` | M7 |
| 5 | Resource-Aware Protocol: CPU, RAM, bandwidth | K5: FR-501–506; NFR-04, 05, 06, 15 | `resource` | M6, M8 |
| 6 | Adaptive Negotiation, Router, Universal Relay, Service Engine, SSH2 Listener | K6: FR-601–608; FR-103, 107; FR-604–606 | `negotiate`, `router`, `relay/*`, `service`, `listener/ssh2` | M4–M6 |

**Penegasan "seperti Teleport" (kriteria 3):** yang dicakup v1.0 adalah akses lewat ID, agent di balik NAT tanpa port masuk, relay buta, dan pemulihan sesi. Perekaman sesi, RBAC terpusat, web UI, dan join sesi **tidak** dicakup (lihat Bukan tujuan).

## Ringkasan produk

SSH3.5 adalah klien dan server secure shell dalam Go yang tetap kompatibel dengan SSH2, memakai QUIC dan kriptografi post-quantum bila kedua pihak mendukung, menjangkau perangkat di balik NAT lewat Device ID, dan memulihkan sesi setelah koneksi putus. Dokumen ini adalah acuan untuk memulai pengembangan v1.0 pada 4 Januari 2027.

| Butir | Isi |
| --- | --- |
| Produk | **[REV]** Satu binary Go, `ssh35`, dengan lima peran: klien (default), `server` (`ssh35d`), `agent` (`ssh35-agent`), `relay` (`ssh35-relay`), `ca` (`ssh35-ca`). Nama lama di dokumen ini adalah nama peran |
| Versi target | v1.0 GA, 24 Mei 2027 (Opsi A, tanpa buffer; lihat risiko jadwal) |
| Model pengembangan | Agent AI menulis kode; manusia menulis spesifikasi, menyetujui uji, mereview, dan memutuskan merge |
| Dokumen terkait | Arsitektur SSH3.5 revisi 4 (perlu revisi 5 mengikuti A2, A3, A5), Rencana proyek SSH3.5, PoC kelayakan (13 uji, 12 lulus) |
| Pemilik | Lead / arsitek. **[REV]** Tambah wakil pemilik dan reviewer keamanan bernama (lihat Kapasitas) |

PRD ini menetapkan **apa** yang dibangun dan **kapan dianggap selesai**. Format wire byte demi byte ditetapkan di `docs/spec.md`, **[REV]** yang sekarang mulai ditulis di M0 dan dikunci di akhir M1 (sebelumnya M2).

## Masalah, tujuan, dan metrik sukses

SSH2 aman dan ada di mana-mana, tetapi lambat terhubung di jaringan jauh, putus saat ganti jaringan, tidak bisa menjangkau perangkat di balik NAT tanpa bastion, belum punya tanda tangan post-quantum, dan butuh tool pihak ketiga untuk SSO.

**Masalah yang diselesaikan**

1. Sesi SSH putus saat jaringan berganti atau laptop tidur, dan pekerjaan di shell hilang
2. Server dan perangkat di balik NAT atau CGNAT butuh bastion, VPN, atau reverse tunnel manual
3. Identitas host dan user masih memakai tanda tangan klasik yang rentan terhadap komputer kuantum di masa depan
4. Kunci SSH statis sulit dikelola dan dicabut; SSO butuh sistem tambahan
5. Perangkat kecil dan jaringan seluler butuh protokol yang hemat CPU, RAM, dan bandwidth

**Tujuan v1.0**

- Bekerja dengan klien dan server SSH2 yang ada, dua arah, tanpa mengubah server lama. **[REV]** Server lama yang belum punya KEX PQ tetap bisa dijangkau lewat fallback klasik yang eksplisit (FR-208); PQ penuh ke OpenSSH hanya untuk versi ≥ 9.9
- Pertukaran kunci post-quantum di semua jalur **yang didukung peer** dan identitas post-quantum di jalur SSH3.5, dengan RSA tetap didukung
- Akses lewat Device ID dan pemulihan sesi bawaan
- Login OIDC/SSO dengan sertifikat berumur pendek
- Setelan protokol yang menyesuaikan perangkat dan jaringan

**Bukan tujuan v1.0**

- Menggantikan sshd di server yang sudah ada
- Kompatibilitas wire dengan proyek SSH3 asli
- QUIC multipath (belum didukung quic-go)
- GUI, VPN di macOS/Windows, perekaman sesi penuh
- **[REV]** Kunci FIDO (`sk-*`) untuk penandatanganan di klien (butuh cgo/libfido2); kunci FIDO tetap bisa dipakai lewat ssh-agent eksternal
- **[REV]** Mempertahankan sesi melewati restart `ssh35d` (v1.1)

**Metrik sukses**

| Metrik | Target v1.0 | Cara ukur |
| --- | --- | --- |
| Arah koneksi SSH2 yang lulus | 5 dari 5 | Matriks uji interop di CI |
| Waktu sampai sesi siap, RTT 50 ms | ≤ 3 RTT (PoC: 2,1 RTT) | Harness RTT di CI |
| Sesi yang bertahan saat ganti jaringan | ≥ 99% di uji lab | Uji migrasi otomatis |
| Sesi yang pulih setelah putus ≤ TTL | ≥ 95% | Uji resume otomatis |
| Throughput SFTP di LAN | ≥ 70% OpenSSH | Mesin benchmark |
| Temuan audit kritis/tinggi terbuka saat GA | 0 | Laporan auditor |
| Overhead protokol dan byte handshake | Sesuai NFR-15 | Capture paket, harness RTT |
| Pengguna pilot yang tetap memakai setelah 4 minggu | ≥ 70% | **[REV]** Telemetri pilot opt-in dan survei (lihat Observabilitas) |

## Pengguna dan skenario utama

Lima jenis pengguna; tiga pertama adalah sasaran pilot.

| Pengguna | Kebutuhan utama | Skenario |
| --- | --- | --- |
| Engineer / DevOps | Shell cepat yang tidak putus, port forward, SFTP | Bekerja dari laptop di kereta; ganti Wi-Fi ke seluler tanpa kehilangan shell |
| Admin infrastruktur | Akses ke server dan perangkat di balik NAT tanpa membuka port | `ssh35 admin@d35-…` ke server di kantor cabang lewat relay |
| Tim keamanan | Kebijakan kripto terpusat, SSO, audit, kesiapan post-quantum | Mewajibkan profil pq-hybrid untuk semua server dan login hanya lewat SSO |
| Pengguna tool otomasi | git, rsync, Ansible, CI tetap berjalan | Ansible memakai `ssh` biasa dengan ProxyCommand `ssh35 proxy` |
| Operator perangkat edge | Agent ringan di perangkat RAM kecil | `ssh35-agent` profil edge di gateway IoT |

**Skenario yang wajib berjalan di v1.0**

1. **[REV]** Klien `ssh35` login ke server OpenSSH lama. Ke OpenSSH ≥ 9.9: KEX `mlkem768x25519-sha256`. Ke OpenSSH < 9.9: KEX klasik (curve25519) dengan peringatan jelas dan metrik fallback, kecuali profil `pq-strict` yang menolak dengan pesan yang menyebut versi peer
2. Klien OpenSSH biasa login ke server yang hanya menjalankan `ssh35d` (SSH2 Listener)
3. Klien OpenSSH memakai QUIC dan relay lewat ProxyCommand, ke sshd lama lewat bridge
4. Klien `ssh35` ke `ssh35d` dengan QUIC, identitas komposit, dan login SSO
5. Akses ke `ssh35-agent` di balik NAT hanya dengan Device ID
6. Shell tetap hidup setelah laptop tidur 2 jam, lalu disambung ulang
7. Klien di jaringan yang memblokir UDP tetap bisa masuk lewat TCP atau relay 443/TCP

## Ruang lingkup v1.0

Ruang lingkup dikunci per 4 Januari 2027; perubahan sesudahnya lewat ADR dan persetujuan lead.

| Area | Masuk v1.0 | Ditunda |
| --- | --- | --- |
| Protokol | SSH2 (klien dan server), SSH3.5 di QUIC + HTTP/3 | Kompatibilitas wire SSH3 asli, QUIC multipath |
| Server | `ssh35d` mode native, bridge ke sshd, SSH2 Listener | Pengganti penuh sshd (PAM lengkap, GSSAPI, `Match`) |
| Kripto | ML-KEM hybrid, ML-DSA-65/44 + Ed25519 (komposit di lapisan aplikasi), Ed25519, ECDSA (nistp256/384, hanya verifikasi dan klien SSH2), RSA-SHA2 ≥ 3072, AES-GCM, ChaCha20 | ML-KEM-1024 + P-384, sntrup761 (ADR-003), kunci FIDO, algoritma PQ lain |
| Akses | Device ID, relay 443/UDP dan 443/TCP (CONNECT-UDP), ACL per ID | Hole punching P2P otomatis (boleh eksperimental) |
| Sesi | Migrasi QUIC, pindah jalur, resume token | Perekaman sesi penuh, sesi melewati restart server |
| Identitas | OIDC (device flow headless; auth code + PKCE loopback di desktop), CA sertifikat singkat, capability per channel | SCIM, provisioning user otomatis |
| Layanan | Shell, exec, SFTP, -L -R -D, forward UDP, VPN di Linux | VPN macOS/Windows, X11 forwarding, RDP/DB/web sebagai fitur khusus |
| Platform | Server dan relay Linux amd64/arm64; klien Linux, macOS, Windows | BSD, mobile native |
| Antarmuka | CLI, file konfigurasi YAML, metrik Prometheus | GUI, API manajemen relay |

## Requirement fungsional

**[REV]** 47 requirement (v1.0: 40; tambah FR-208–210, FR-309, FR-406, FR-506, FR-701), dikelompokkan per kriteria K1–K7. Must = wajib untuk GA; Should = diharapkan di GA, boleh mundur ke v1.1 dengan persetujuan lead; Could = bila waktu cukup. Setiap requirement harus punya minimal satu uji otomatis yang menyebut ID-nya.

### K1 — SSH2 Interoperability

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-101 | Klien `ssh35` terhubung ke server SSH2 (OpenSSH 8.x–10.x) dengan auth kunci, ssh-agent (Unix socket dan named pipe Windows), dan sertifikat | Must | M1 |
| FR-102 | **[REV]** Klien membaca `~/.ssh/config` (Host, HostName, User, Port, IdentityFile, ProxyJump, `Include`), `known_hosts`, dan kunci yang sudah ada. Direktif `Match` tidak didukung: bila ditemukan, klien mencetak peringatan yang menyebut baris dan mengabaikan blok itu (bukan gagal diam-diam) | Must | M1 |
| FR-103 | **[REV]** `ssh35d` menjalankan SSH2 Listener di TCP/22 sehingga klien OpenSSH bisa login tanpa sshd. M4: prototipe (auth kunci, shell, exec) agar interop arah 3 teruji sejak alpha; M6: final dengan Service Engine penuh dan kebijakan bersama | Must | M4, M6 |
| FR-104 | **[REV]** Bridge mode: sesi QUIC diteruskan ke sshd lokal. Auth: `ssh35d` mengautentikasi peer SSH3.5 (identitas/sertifikat) lebih dulu sebagai gerbang transport, lalu sshd melakukan auth SSH2 sendiri atas koneksi TCP yang diteruskan (dua lapis auth disengaja; tanpa auth ganda di sisi pengguna bila kunci sama lewat agent). Detail di `docs/spec.md` | Must | M2 |
| FR-105 | `ssh35 proxy %h %p` sebagai ProxyCommand: stdio ↔ QUIC langsung atau lewat relay | Must | M2, M5 |
| FR-106 | git, rsync, scp, Ansible, dan VS Code Remote-SSH berjalan lewat ProxyCommand | Must | M4 |
| FR-107 | SSH2 Listener dan SSH3.5 memakai kebijakan, auth, dan Service Engine yang sama | Should | M6 |

### K2 — PQC dan crypto agility

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-201 | **[REV]** KEX hybrid default: `mlkem768x25519-sha256` di SSH2 (peer OpenSSH ≥ 9.9), `X25519MLKEM768` di SSH3.5 | Must | M1, M2 |
| FR-202 | **[REV]** Identitas host dan user komposit ML-DSA-65 + Ed25519 di SSH3.5, dibuktikan di lapisan aplikasi (bukan di sertifikat TLS) dengan konstruksi yang mengikuti draft-ietf-lamps-pq-composite-sigs (domain separation dan context string ML-DSA), **dua arah**: klien dan server sama-sama menandatangani TLS exporter | Must | M3 |
| FR-203 | Registry algoritma dengan profil pq-strict, pq-hybrid, compat, compat-rsa; profil bisa dipaksa per host. **[REV]** Semantik: `pq-strict` menolak semua KEX/identitas non-PQ; `pq-hybrid` mewajibkan PQ di SSH3.5 dan mengizinkan fallback klasik **hanya** di SSH2 ke peer tanpa PQ, dengan peringatan dan metrik; `compat` dan `compat-rsa` mengizinkan klasik | Must | M3 |
| FR-204 | **[REV]** RSA-SHA2 ≥ 3072 bit diterima di semua profil. RSA 2048–3071: diterima hanya di `compat` dan `compat-rsa` dengan peringatan; ditolak di `pq-strict` dan `pq-hybrid`. Selalu ditolak: `ssh-rsa` (SHA-1), DSA, RSA < 2048 | Must | M3 |
| FR-205 | **[REV]** Komposit ML-DSA-65 + RSA-3072 untuk instansi yang mewajibkan RSA dengan perlindungan PQ (dikonfirmasi dibutuhkan) | Must | M3 |
| FR-210 | **[REV]** RSA di jalur SSH3.5: identitas RSA-SHA2 ≥ 3072 murni (tanpa komponen PQ) diterima di profil `compat-rsa` (dan `compat`), dibuktikan di lapisan aplikasi atas TLS exporter seperti FR-202. Ditolak di `pq-strict` dan `pq-hybrid`. Dengan ini PQC dan RSA berjalan di kedua jalur (SSH2 dan SSH3.5) | Must | M3 |
| FR-206 | Profil ML-DSA-44 + Ed25519 untuk perangkat edge | Should | M3 |
| FR-207 | `ssh35 keygen` membuat kunci komposit, Ed25519, dan RSA dengan format file terdokumentasi | Must | M3 |
| FR-208 | **[REV]** Fallback KEX ke peer SSH2 tanpa ML-KEM: bila profil mengizinkan, pakai curve25519-sha256, cetak peringatan yang menyebut versi peer, tambah `ssh35_fallback_total{reason="peer_no_pq"}`. Diputuskan: sntrup761x25519 tidak dibuat di v1.0 dan ditinjau di v1.1 (ADR-003) | Must | M1 |
| FR-209 | **[REV]** ECDSA nistp256/384: didukung untuk verifikasi kunci host dan auth user di klien SSH2 (kompatibilitas known_hosts dan server lama); tidak dipakai di jalur SSH3.5 | Should | M1 |

### K3 — Relay via ID dan session recovery

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-301 | Agent mendaftarkan Device ID ke ≥ 2 relay lewat koneksi keluar | Must | M5 |
| FR-302 | **[REV]** Klien terhubung dengan `user@d35-…`; kunci identitas server dibuktikan lewat tanda tangan atas TLS exporter pada koneksi end-to-end (melewati relay) dan diverifikasi terhadap hash Device ID | Must | M5 |
| FR-303 | **[REV]** Relay meneruskan datagram/stream UDP-over-HTTP (CONNECT-UDP, RFC 9298) tanpa mendekripsi QUIC end-to-end di dalamnya; ACL per ID dan rate limit | Must | M5 |
| FR-304 | **[REV]** Relay 443/TCP: CONNECT-UDP lewat HTTP/2 Extended CONNECT (RFC 8441) dengan capsule (RFC 9297/9298), membawa QUIC end-to-end yang sama. Migrasi, resume, dan datagram tetap berfungsi; performa lebih rendah diterima | Must | M5 |
| FR-305 | Migrasi QUIC saat alamat klien berubah, tanpa memutus channel | Must | M2 |
| FR-306 | **[REV]** Session Store menjaga PTY tetap hidup; resume token terikat identitas; output yang terlewat diputar ulang dari buffer. Bila output melebihi scrollback, klien menerima penanda gap (`[output hilang: N byte]`) dan sesi tetap lanjut. Di mode bridge, bridge menyangga byte TCP ke sshd selama klien putus hingga batas `bridge.buffer` | Must | M2 |
| FR-307 | Pindah jalur langsung ↔ relay tanpa kehilangan sesi | Should | M5 |
| FR-308 | `ssh35 sessions` dan `ssh35 attach` untuk melihat dan menyambung sesi | Should | M2 |
| FR-309 | **[REV]** Format Device ID: `d35-` + base32 (huruf kecil, tanpa padding) dari SHA-256 kunci identitas publik komposit, dipotong 160 bit, ditambah checksum 2 karakter; panjang ≤ 63 karakter agar valid sebagai label DNS. Rotasi kunci menghasilkan ID baru; ID lama tetap berlaku selama masa transisi lewat tanda tangan rotasi yang dipublikasi ke relay. Dikunci di `docs/spec.md` | Must | M5 |

### K4 — OIDC/SSO

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-401 | **[REV]** `ssh35 login`: OIDC device flow (headless) atau authorization code + PKCE dengan redirect loopback (desktop) ke IdP yang dikonfigurasi | Must | M7 |
| FR-402 | **[REV]** `ssh35-ca` menerbitkan sertifikat SSH dan sertifikat identitas SSH3.5 berumur pendek (≤ 12 jam) yang diikat ke kunci publik klien yang dibuat di perangkat, dari token OIDC yang divalidasi | Must | M7 |
| FR-403 | **[REV]** Koneksi SSH3.5 tidak membawa token OIDC. Klien membuktikan kepemilikan kunci sertifikat dengan menandatangani TLS exporter (`ssh35-pop`); bukti yang dipakai di koneksi lain ditolak | Must | M7 |
| FR-404 | Pemetaan klaim OIDC (email, grup) ke user lokal dan principal | Must | M7 |
| FR-405 | Capability per channel, misalnya hanya shell atau hanya forward ke host:port tertentu | Should | M7 |
| FR-406 | **[REV]** Operasional CA: kunci CA di HSM/KMS atau file terenkripsi dengan prosedur rotasi; tanpa daftar pencabutan di v1.0 (cukup TTL ≤ 12 jam, diputuskan); log audit penerbitan; ketersediaan dua instance; `ssh35-ca` bisa berjalan terpisah dari relay dan server | Must | M7 |

### K5 — Resource-aware

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-501 | Resource Manager memilih profil server, laptop, mobile, atau edge dari probe perangkat | **[REV]** Must | M6 |
| FR-502 | Pemilihan cipher otomatis: AES-GCM bila ada akselerasi, ChaCha20 bila tidak | Must | M6 |
| FR-503 | Batas memori per sesi dan per stream; pool buffer bersama. **[REV]** Scrollback dihitung terpisah dari anggaran memori sesi (lihat NFR-05) | Must | M6 |
| FR-504 | Kompresi adaptif untuk aliran besar, tidak untuk keystroke | Could | M6 |
| FR-505 | Window dan keepalive menyesuaikan RTT dan loss selama sesi | **[REV]** Must | M6 |
| FR-506 | **[REV]** Optimasi bandwidth: header per channel ringkas (varint), tanpa pengulangan header HTTP setelah CONNECT, coalescing keystroke kecil (maks 5 ms penundaan, dimatikan di profil latensi-rendah), keepalive adaptif yang diperpanjang di jaringan seluler saat idle, dan penghitungan byte handshake per profil | Must | M6 |

### K6 — Negotiation, Router, Relay, Service

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-601 | **[REV]** Race transport mirip Happy Eyeballs: QUIC UDP dimulai lebih dulu, TCP/22 menyusul setelah ±250 ms. Race hanya sampai transport siap (sebelum auth), sehingga tidak ada dua percobaan login. Peer yang ter-pin SSH3.5 tidak ikut race ke SSH2 | Must | M4 |
| FR-602 | Pin Store: peer yang pernah SSH3.5 tidak diturunkan diam-diam ke SSH2 | Must | M4 |
| FR-603 | Router memilih jalur langsung atau relay dan mengingat jaringan yang memblokir UDP | Must | M4, M5 |
| FR-604 | Service Engine: shell, exec, PTY, SFTP, forward -L, -R, -D | Must | M6 |
| FR-605 | Forward UDP lewat datagram QUIC | Should | M6 |
| FR-606 | VPN pola CONNECT-IP dengan TUN di Linux | Could | M6 |
| FR-607 | Opsi paksa: `-2` (SSH2), `-3` (SSH3.5), `--via relay` | Must | M4 |
| FR-608 | Pesan kesalahan membedakan UDP diblokir dari dugaan serangan downgrade | Should | M4 |

### K7 — Operasional dan platform **[REV]**

| ID | Requirement | Prioritas | Milestone |
| --- | --- | --- | --- |
| FR-701 | Klien Windows memakai VT mode konsol untuk terminal lokal; ConPTY hanya untuk server/agent Windows bila diperlukan (di luar v1.0 untuk server) | Should | M4 |

## Requirement non-fungsional

Setiap target punya cara ukur yang bisa dijalankan di CI atau di mesin benchmark. Target bertanda “awal” belum pernah diukur dan boleh direvisi setelah M2 dengan ADR.

| ID | Kategori | Target | Cara ukur |
| --- | --- | --- | --- |
| NFR-01 | Latensi handshake | SSH3.5 ≤ 3 RTT sampai sesi siap; selalu lebih cepat dari SSH2 di RTT yang sama (PoC: 2,1 vs 7,2 RTT) | Harness RTT 1/50/200 ms |
| NFR-02 | **[REV]** Latensi handshake dengan PQ | Karena identitas komposit di lapisan aplikasi, sertifikat TLS tetap kecil (klasik) dan tidak melampaui batas anti-amplification QUIC. Bukti identitas komposit (tanda tangan ML-DSA-65 ≈ 3,3 KB + kunci publik ≈ 2 KB per sisi) dikirim di dalam sesi H3 dan total handshake PQ ≤ 3 RTT, tidak lebih dari +1 RTT dibanding identitas Ed25519 saja | Harness RTT, cek ukuran paket di CI |
| NFR-03 | Throughput | SFTP ≥ 70% OpenSSH di LAN 1 Gbps; lebih baik dari SSH2 pada WAN dengan loss 1% | Mesin benchmark, `tc netem` |
| NFR-04 | CPU | ≤ 1,5× CPU OpenSSH per Gbps di profil server (awal) | `pprof` + benchmark |
| NFR-05 | **[REV]** RAM | Sesi idle ≤ 2 MB di server **tidak termasuk scrollback**; scrollback dibatasi terpisah (`session.scrollback`, default 256 KiB, naik hanya bila dikonfigurasi) dan dihitung di anggaran host: `max_sessions × (max_mem_per_session + scrollback)` tidak boleh melampaui `resource.max_total_mem`. Relay ≤ 100 KB per sesi (awal). Profil edge ≤ 32 MB total proses (awal) | Benchmark sumber daya M8 |
| NFR-06 | Bandwidth | Overhead keepalive ≤ 1 paket per 20 dtk saat idle | Capture paket |
| NFR-15 | **[REV]** Bandwidth aktif (awal) | Overhead protokol ≤ 3% byte untuk transfer besar dan ≤ 40 byte per keystroke di atas payload QUIC; total byte handshake ≤ 8 KB (profil Ed25519+X25519MLKEM768) dan ≤ 20 KB (komposit ML-DSA-65); resume ≤ 2 KB selain replay output; di loss 5% dan RTT 200 ms sesi interaktif tetap responsif (p95 echo keystroke ≤ 2,5× RTT) | Capture paket, `tc netem`, benchmark M6 dan M8 |
| NFR-07 | Keandalan sesi | ≥ 99% sesi bertahan saat ganti jaringan; ≥ 95% pulih setelah putus ≤ TTL | Uji migrasi dan resume otomatis |
| NFR-08 | Fallback | Fallback ke TCP < 1 dtk saat UDP diblokir; 100% simulasi downgrade ke peer ter-pin terdeteksi | Matriks uji M4 |
| NFR-09 | Relay | ≥ 1000 sesi idle per core; failover agent ke relay kedua < 5 dtk | Uji beban M5 |
| NFR-10 | Kompatibilitas | 5 dari 5 arah koneksi SSH2 lulus; OpenSSH 8.x, 9.x, 10.x (**[REV]** termasuk verifikasi fallback klasik di < 9.9 dan PQ di ≥ 9.9) | Matriks interop |
| NFR-11 | Keamanan | 0 temuan kritis/tinggi terbuka dari audit; fuzzing 24 jam tanpa crash; `govulncheck` bersih; **[REV]** toolchain Go yang masih mendapat patch keamanan | Audit, CI |
| NFR-12 | Portabilitas | **[REV]** Satu biner statis `ssh35` untuk Linux amd64/arm64, macOS amd64/arm64, Windows amd64; varian ramping (`client`, `edge`) lewat build tag dari kode yang sama | CI build matrix |
| NFR-13 | Operasional | Restart `ssh35d` memakai graceful drain; konfigurasi di-reload tanpa restart. Sesi melewati restart ditunda ke v1.1 | Uji e2e |
| NFR-14 | Kualitas kode | Cakupan uji ≥ 80% di `crypto/`, `engine/`, `negotiate/`, `session/`; ≥ 60% di paket lain | CI coverage |

## Arsitektur dan paket Go

Arsitektur lengkap ada di dokumen Arsitektur SSH3.5 (revisi 4; **perlu revisi 5** untuk A2, A3, A5). Setiap komponen menjadi satu paket Go, sehingga satu tugas agent cukup menyentuh satu paket.

| Komponen | Paket Go | Dipakai oleh peran (satu binary `ssh35`) | Requirement |
| --- | --- | --- | --- |
| **[REV]** Kontrak (interface inti, tipe bersama) | `internal/core` | semua | — |
| Adaptive Negotiation | `internal/negotiate` | ssh35 | FR-601, 602, 607, 608 |
| SSH2 Engine (klien) | `internal/engine/ssh2` | ssh35 | FR-101, 102, 201, 208, 209 |
| SSH3.5 Engine (klien) | `internal/engine/ssh35` | ssh35 | FR-201, 202, 403 |
| SSH3.5 Listener | `internal/listener/ssh35` | ssh35d, ssh35-agent | FR-201, 202 |
| SSH2 Listener | `internal/listener/ssh2` | ssh35d, ssh35-agent | FR-103, 107 |
| Bridge ke sshd | `internal/listener/bridge` | ssh35d | FR-104 |
| ProxyCommand | `internal/proxy` | ssh35 | FR-105, 106 |
| PQC dan crypto agility | `internal/crypto/agility`, `internal/crypto/identity` | semua | FR-203–210 |
| Session Manager dan Store | `internal/session` | ssh35, ssh35d, ssh35-agent | FR-305–308 |
| Resource Manager dan Governor | `internal/resource` | semua | FR-501–506 |
| Router | `internal/router` | ssh35, ssh35-agent | FR-603, 307 |
| Universal Relay | `internal/relay/control`, `internal/relay/data` | ssh35-relay, ssh35-agent | FR-301–304, 309 |
| **[REV]** SSO klien dan validasi token (sebelumnya `internal/identity`) | `internal/sso` | semua | FR-401, 403–405 |
| **[REV]** CA | `internal/ca` | ssh35-ca | FR-402, 406 |
| Service Engine | `internal/service` (shell, sftp, fwd, udp, vpn) | ssh35d, ssh35-agent | FR-604–606 |
| Konfigurasi | `internal/config` | semua | — |
| Observabilitas | `internal/telemetry` | semua | NFR-01–09 |

**Aturan dependensi antarpaket**

- `engine/*` dan `listener/*` tidak saling mengimpor; keduanya bergantung pada `core`, `session`, `service`, dan `crypto/agility`
- **[REV]** Paket kripto diimpor lewat allowlist eksplisit di konfigurasi linter, bukan larangan mutlak:
  - `crypto/*` (milik proyek): semua paket kripto (`crypto/mlkem`, `crypto/mldsa`, CIRCL, `x/crypto`)
  - `engine/ssh2`, `listener/ssh2`: `golang.org/x/crypto/ssh` saja
  - `engine/ssh35`, `listener/ssh35`, `relay/*`: `crypto/tls` dan `quic-go` untuk transport
  - `relay/data`: boleh `crypto/sha256` (Device ID); tidak boleh `crypto/identity` atau apa pun yang bisa mendekripsi sesi
  - `sso`, `ca`: `crypto/x509`, `go-oidc`
- Aturan ini dicek otomatis di CI (linter import)

## Antarmuka: CLI, konfigurasi, dan file

Perintah klien meniru OpenSSH sejauh mungkin. Opsi OpenSSH yang umum (`-p`, `-i`, `-L`, `-R`, `-D`, `-J`, `-o`) berperilaku sama.

**[REV] Aturan parsing subcommand:** subcommand (`proxy`, `login`, `logout`, `sftp`, `sessions`, `attach`, `keygen`, `pin`, `doctor`, `vpn`, `server`, `agent`, `relay`, `ca`) hanya dikenali sebagai argumen posisi pertama. Untuk menghubungi host yang kebetulan bernama sama, pakai `ssh35 connect <host>` atau `ssh35 -- <host>`. Bila argumen pertama cocok dengan subcommand **dan** alias Host di `~/.ssh/config`, klien mencetak peringatan ambiguitas dan memilih subcommand.

**Klien `ssh35`**

| Perintah | Fungsi | Requirement |
| --- | --- | --- |
| `ssh35 [user@]host [cmd]` | Terhubung; protokol dan jalur dipilih otomatis | FR-101, 601 |
| `ssh35 connect host` | Terhubung ke host yang namanya sama dengan subcommand | FR-101 |
| `ssh35 user@d35-<id>` | Terhubung ke perangkat lewat Device ID dan relay | FR-302 |
| `ssh35 -2 …` / `ssh35 -3 …` | Paksa SSH2 / paksa SSH3.5 | FR-607 |
| `ssh35 --via relay …` | Paksa lewat relay | FR-607 |
| `ssh35 --profile pq-strict\|pq-hybrid\|compat\|compat-rsa …` | Pilih profil kripto | FR-203 |
| `ssh35 -L/-R/-D …`, `ssh35 -U lport:host:rport` | Forward TCP; `-U` forward UDP | FR-604, 605 |
| `ssh35 sftp [user@]host` | Sesi SFTP | FR-604 |
| `ssh35 vpn up\|down host` | VPN (Linux) | FR-606 |
| `ssh35 proxy %h %p` | Mode ProxyCommand untuk OpenSSH | FR-105 |
| `ssh35 login` / `ssh35 logout` | Login OIDC, ambil atau hapus sertifikat | FR-401 |
| `ssh35 sessions` / `ssh35 attach <id>` | Daftar sesi yang bisa disambung; sambung ulang | FR-308 |
| `ssh35 keygen --type mldsa65-ed25519\|mldsa44-ed25519\|ed25519\|rsa3072` | Buat kunci | FR-207 |
| `ssh35 pin list\|forget host` | Kelola Pin Store | FR-602 |
| `ssh35 doctor host` | Diagnosis: UDP terbuka?, profil peer, versi OpenSSH peer, rute | FR-608 |

**[REV] Satu binary, banyak peran.** Hanya ada binary `ssh35`. Peran dipilih lewat subcommand, atau lewat nama file (symlink/hard link, pola multi-call) agar unit systemd dan skrip lama tetap rapi.

| Peran | Perintah | Alias nama file | Catatan |
| --- | --- | --- | --- |
| Klien | `ssh35 [user@]host …` | `ssh35` | Default; semua perintah klien di atas |
| Server | `ssh35 server --config /etc/ssh35/ssh35d.yaml` | `ssh35d` | Mode: `native`, `bridge`, `ssh2-listener`, boleh lebih dari satu |
| Agent | `ssh35 agent --config /etc/ssh35/agent.yaml` | `ssh35-agent` | Sama dengan server plus dial keluar ke relay |
| Relay | `ssh35 relay --config /etc/ssh35/relay.yaml` | `ssh35-relay` | Control plane dan data plane dalam satu proses, bisa dipisah lewat konfigurasi |
| CA | `ssh35 ca --config /etc/ssh35/ca.yaml` | `ssh35-ca` | Memvalidasi token OIDC, menerbitkan sertifikat singkat; kunci CA di HSM/KMS atau file terenkripsi |

Konsekuensi yang dikelola: (1) permukaan serangan di mesin klien bertambah karena kode server ikut terkirim, sehingga peran server/relay/ca **tidak aktif** kecuali ada file konfigurasi eksplisit dan tidak membuka port tanpa itu; (2) ukuran binary lebih besar, jadi build tag menyediakan varian ramping opsional (`client`, `edge`) dari kode yang sama untuk NFR-05; (3) aturan dependensi antarpaket tetap berlaku per paket, bukan per binary, termasuk larangan `relay/data` mengimpor `crypto/identity`; (4) satu rilis, satu SBOM, satu tanda tangan.

**Port server: hanya port 22.** SSH2 memakai TCP/22 dan SSH3.5 memakai UDP/22; keduanya tidak bentrok karena TCP dan UDP adalah soket terpisah. Firewall membuka TCP/22 dan UDP/22. Bila hanya TCP/22 yang terbuka, klien jatuh ke SSH2 (FR-601). Agent di balik NAT tidak membuka port (dial keluar); relay memakai 443 di server terpisah.

| Situasi | Konfigurasi | Port terbuka |
| --- | --- | --- |
| **A. Server dengan sshd** (default) | Mode `bridge`; SSH2 Listener **dimatikan** karena sshd sudah melayani SSH2 | UDP/22 (ssh35) + TCP/22 (sshd) |
| **B. Server tanpa sshd** | Mode `ssh2-listener` di TCP/22 + `native` di UDP/22 | UDP/22 + TCP/22 (keduanya ssh35) |
| **C. sshd dan SSH2 Listener ssh35 bersamaan** (jarang) | SSH2 Listener pindah ke port lain, misalnya TCP/2222, karena dua proses tidak bisa berbagi TCP/22 | UDP/22 + TCP/22 (sshd) + TCP/2222 |

**Contoh A: server dengan sshd (`ssh35d.yaml`)**

```yaml
listen:
  ssh35: "udp://0.0.0.0:22"     # SSH3.5 Listener; tidak bentrok dengan sshd di TCP/22
  # ssh2 tidak diisi: sshd lokal tetap melayani SSH2 di TCP/22
bridge:
  enabled: true
  target: "tcp://127.0.0.1:22"   # sshd lokal
  buffer: 1MiB                    # penyangga byte saat klien putus
crypto:
  profile: pq-hybrid
  host_keys:
    - /etc/ssh35/host_mldsa65_ed25519
    - /etc/ssh35/host_rsa3072        # untuk klien compat-rsa
auth:
  authorized_keys: "~/.ssh/authorized_keys"
  trusted_ca: /etc/ssh35/ca.pub      # CA ssh35-ca; token OIDC tidak dikirim ke server
session:
  resume_ttl: 8h                     # keputusan #6
  scrollback: 256KiB
resource:
  profile: server
  max_sessions: 2000
  max_mem_per_session: 2MiB
  max_total_mem: 4GiB
audit:
  log_exec_command: false            # true bila kebijakan keamanan mewajibkan
telemetry:
  prometheus: "127.0.0.1:9535"
```

**Contoh B: server tanpa sshd** (hanya bagian yang berbeda dari A; bagian lain sama)

```yaml
listen:
  ssh35: "udp://0.0.0.0:22"     # SSH3.5 Listener
  ssh2: "tcp://0.0.0.0:22"      # SSH2 Listener menggantikan sshd; FR-103
bridge:
  enabled: false                 # tidak ada sshd untuk dituju
auth:
  password: false                # default; login password nonaktif
```

**File di sisi klien**

| Path | Isi |
| --- | --- |
| `~/.ssh/config`, `~/.ssh/known_hosts`, `~/.ssh/id_*` | Dibaca apa adanya untuk kompatibilitas |
| `~/.ssh35/config.yaml` | Setelan khusus SSH3.5: profil, relay, OIDC |
| `~/.ssh35/id_mldsa65_ed25519`, `.pub` | Kunci komposit user |
| `~/.ssh35/pins.db` | Pin Store (bbolt) |
| `~/.ssh35/sessions/` | Resume token, dienkripsi dengan kunci perangkat |
| `~/.ssh35/certs/` | Sertifikat singkat hasil `ssh35 login` |

## Protokol wire SSH3.5 v0

SSH3.5 v0 memakai semantik SSH Connection protocol (RFC 4254) di atas HTTP/3 Extended CONNECT. Bagian ini menetapkan struktur dan nama; nilai byte dan urutan field ditulis di `docs/spec.md` (mulai M0, dikunci akhir M1).

**Lapisan transport**

| Lapis | Ketentuan |
| --- | --- |
| Transport | QUIC v1 (RFC 9000), TLS 1.3, ALPN `h3`; default UDP/22 (diputuskan; tidak bentrok dengan sshd di TCP/22), bisa diubah ke 443 |
| Pertukaran kunci | Grup TLS `X25519MLKEM768` wajib untuk profil PQ; X25519 hanya di profil compat |
| **[REV]** Sertifikat TLS | Klasik (Ed25519 atau ECDSA), hanya untuk transport. Identitas SSH3.5 dibuktikan di lapisan aplikasi (lihat bawah) |
| Datagram | QUIC datagram (RFC 9221) dan HTTP Datagram (RFC 9297) aktif |
| Keepalive | QUIC PING, periode dari Resource Manager (20–30 dtk) |
| **[REV]** Fallback TCP / relay | CONNECT-UDP (RFC 9298) lewat HTTP/3 atau HTTP/2 Extended CONNECT (RFC 8441, capsule). Di dalamnya berjalan sesi QUIC/TLS end-to-end antara klien dan server; relay hanya melihat byte terenkripsi |

**Membuka sesi**

Klien mengirim Extended CONNECT:

```
:method = CONNECT
:protocol = ssh35
:scheme = https
:authority = server.example.go.id
:path = /ssh35            (bisa diganti path rahasia)
ssh35-version = 0
ssh35-profile = pq-hybrid
ssh35-caps = resume, udp, vpn, compress, res=laptop
ssh35-id = <sertifikat identitas klien atau kunci publik komposit>
ssh35-pop = <tanda tangan komposit klien atas TLS exporter>
```

**[REV]** Server menjawab `200` dengan `ssh35-version`, `ssh35-caps`, `ssh35-session-id`, `ssh35-resume-ttl`, **`ssh35-host-id`** (kunci identitas komposit server atau sertifikatnya) dan **`ssh35-host-sig`** (tanda tangan komposit server atas TLS exporter). Klien memverifikasi `ssh35-host-sig` terhadap known_hosts/Pin Store (atau hash Device ID) sebelum mengirim data sensitif; kegagalan memutus koneksi dengan `AUTH_FAILED`. Bila auth atau kebijakan gagal: `401`/`403`.

Kedua tanda tangan dihitung atas TLS exporter berlabel `EXPORTER-ssh35-auth` dengan label konteks berbeda untuk klien dan server (mencegah refleksi), sehingga tidak bisa dipakai ulang di koneksi lain. **Tidak ada token OIDC di wire**; login SSO terjadi sebelumnya (`ssh35 login`) dan hasilnya sertifikat di `ssh35-id`.

**Model channel**

- Stream CONNECT menjadi **control stream** yang membawa frame kontrol
- Setiap channel dibuka sebagai stream QUIC dua arah baru, diawali header yang menyebut session ID dan channel ID. **[REV]** Mekanisme (stream hijacking di `http3.Server` atau `webtransport-go`) diputuskan lewat spike di M0 dan dicatat di ADR-004
- Semua frame: `type (varint) · length (varint) · payload`; frame dengan type tidak dikenal diabaikan

| Frame | Arah | Fungsi |
| --- | --- | --- |
| `CAPABILITY` | dua arah | Kemampuan, batas sumber daya, profil resource |
| `CHANNEL_OPEN` / `_OK` / `_FAIL` | dua arah | Membuka channel: `session`, `direct-tcpip`, `forwarded-tcpip`, `direct-udp`, `ip` (VPN) |
| `CHANNEL_REQUEST` | dua arah | `pty-req`, `shell`, `exec`, `subsystem` (sftp), `window-change`, `signal`, `env` |
| `DATA` / `EXT_DATA` | dua arah | Data channel; `EXT_DATA` untuk stderr |
| `CHANNEL_EXIT` | server → klien | Exit status atau signal |
| `CHANNEL_CLOSE` | dua arah | Menutup channel |
| `GLOBAL_REQUEST` | dua arah | `tcpip-forward` untuk -R, `cancel-tcpip-forward` |
| `RESUME_TICKET` | server → klien | Resume token baru (sekali pakai) |
| `GOAWAY` | server → klien | Drain sebelum restart; klien bersiap pindah atau resume |
| **[REV]** `GAP` | server → klien | Penanda output hilang saat resume bila melebihi scrollback |

**Datagram:** forward UDP dan paket IP VPN dikirim sebagai HTTP Datagram dengan context ID = channel ID.

**Resume:** klien membuka Extended CONNECT baru dengan header `ssh35-resume = <token>` dan bukti identitas yang sama (`ssh35-pop`); server memasang ulang channel yang masih hidup dan mengirim output sejak offset terakhir yang diterima klien.

**Kode kesalahan v0 (contoh)**

| Kode | Nama | Arti |
| --- | --- | --- |
| 0x01 | `PROFILE_REJECTED` | Profil kripto tidak memenuhi kebijakan server |
| 0x02 | `AUTH_FAILED` | Auth, PoP, atau bukti identitas server tidak valid |
| 0x03 | `CAPABILITY_DENIED` | Channel atau tujuan forward di luar capability |
| 0x04 | `RESUME_EXPIRED` | Resume token kedaluwarsa atau sudah dipakai |
| 0x05 | `RESOURCE_LIMIT` | Batas sesi, stream, atau memori tercapai |
| 0x06 | `VERSION_UNSUPPORTED` | Tidak ada versi wire yang sama |

## Spesifikasi teknis Go

Satu modul Go, **satu** binary (`ssh35`, lima peran), semua dependensi dikunci di `go.mod` dan direview manusia. Versi akhir ditetapkan di ADR-002 pada M0.

**Toolchain** **[REV]**

- **Diputuskan: Go 1.27** (stdlib `crypto/mldsa`, harus diverifikasi ada dan stabil di spike M0). Go 1.24 tidak dipakai: di luar masa dukungan dan bertentangan dengan NFR-11. Bila `crypto/mldsa` kurang, CIRCL ditambahkan lewat ADR-002 tanpa mengganti versi Go
- Build statis: `CGO_ENABLED=0`, `-trimpath`, reproducible build
- Target: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64

**Dependensi (kandidat)**

| Kebutuhan | Paket | Catatan |
| --- | --- | --- |
| QUIC dan HTTP/3 | `github.com/quic-go/quic-go` (≥ v0.58) | Diuji di PoC; tidak ada multipath |
| **[REV]** CONNECT-UDP | `github.com/quic-go/masque-go` (kandidat) atau implementasi sendiri atas `quic-go/http3` | Spike M0: dukungan H2 capsule belum tentu ada |
| **[REV]** WebTransport (alternatif channel) | `github.com/quic-go/webtransport-go` | Kandidat ADR-004 |
| SSH2 | `golang.org/x/crypto/ssh` (≥ v0.41) | mlkem768x25519 diuji di PoC; **tanpa** sntrup761 |
| ML-KEM | `crypto/mlkem` (stdlib) | Diuji di PoC |
| ML-DSA | `crypto/mldsa` (Go 1.27) atau `github.com/cloudflare/circl` | CIRCL v1.6.1 diuji di PoC |
| SFTP | `github.com/pkg/sftp` | Server dan klien |
| PTY | `github.com/creack/pty` | Server Unix; klien Windows memakai VT mode |
| **[REV]** Named pipe Windows | `github.com/Microsoft/go-winio` | ssh-agent Windows |
| OIDC | `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2` | Device flow dan PKCE |
| TUN untuk VPN | `golang.zx2c4.com/wireguard/tun` | Hanya Linux di v1.0 |
| Parsing `~/.ssh/config` | `github.com/kevinburke/ssh_config` | Tidak mendukung `Match`, `Include` sebagian: perilaku diatur FR-102; parser sendiri bila perlu |
| CLI | `github.com/spf13/cobra` | — |
| Konfigurasi | `gopkg.in/yaml.v3` | — |
| Penyimpanan lokal | `go.etcd.io/bbolt` | Pin Store, resume token |
| Metrik | `github.com/prometheus/client_golang` | — |

**Interface inti** (kontrak yang diberikan ke agent sejak M0; **[REV]** semuanya tinggal di `internal/core`)

```go
type Engine interface {
    Name() string // "ssh2" | "ssh35"
    Dial(ctx context.Context, t Target, p agility.Profile, r resource.Tuning) (Session, error)
}

type Session interface {
    Peer() identity.Peer
    Suite() agility.Suite          // algoritma yang benar-benar dipakai
    Open(ctx context.Context, kind ChannelKind, c Capability) (Channel, error)
    ResumeToken() (session.Token, bool)
    Close() error
}

type ChannelHandler interface { // Service Engine, dipakai kedua listener
    Serve(ctx context.Context, s Session, ch Channel, c Capability) error
}

type Registry interface { // crypto agility
    Resolve(p Profile, peer PeerCaps) (Suite, error)
}

type Governor interface { // resource-aware
    Initial(d Device, n NetInfo) Tuning
    Observe(rtt time.Duration, loss float64, cpu float64) Tuning
}
```

**Aturan kode**

- `context.Context` di setiap operasi jaringan; tidak ada goroutine tanpa jalur pembatalan
- Semua input dari jaringan dibatasi ukurannya sebelum dialokasikan
- Error dibungkus dengan `%w` dan kode error wire yang jelas; rahasia tidak pernah masuk log
- Tidak ada primitif kripto buatan sendiri; hanya paket yang disebut di tabel di atas. **[REV]** Konstruksi komposit harus mengikuti standar/draf yang disebut namanya di `docs/spec.md`, dengan test vector dari draf tersebut
- Setiap paket punya `doc.go` yang menyebut requirement (FR/NFR) yang dipenuhinya

**Aturan untuk agent AI** (ringkasan `AGENTS.md`)

- Satu tugas per PR, maksimal ±400 baris di luar uji
- Tidak boleh mengubah uji yang sudah disetujui manusia atau menambah dependensi tanpa menyebutkannya
- Setiap PR menyebut ID requirement dan bagian `docs/spec.md` yang diimplementasikan

## Keamanan dan threat model

Asumsi dasar: jaringan dan relay tidak dipercaya; hanya klien, server, IdP, dan CA yang dipercaya. Threat model lengkap ditulis manusia di M3 dan diperbarui tiap milestone.

| Ancaman | Contoh | Kendali | Requirement |
| --- | --- | --- | --- |
| Simpan sekarang, buka nanti | Lalu lintas direkam untuk dibuka dengan komputer kuantum | KEX hybrid ML-KEM di jalur yang didukung peer; **[REV]** ke peer SSH2 < 9.9 risiko ini diterima secara eksplisit dengan peringatan | FR-201, 208 |
| Pemalsuan identitas server di masa depan | Tanda tangan klasik dipalsukan | Identitas komposit ML-DSA + klasik, **dibuktikan server** lewat `ssh35-host-sig` | FR-202 |
| Downgrade protokol | Penyerang memblokir UDP agar korban turun ke SSH2 | Pin Store, peer ter-pin tidak ikut race, peringatan jelas | FR-601, 602, 608 |
| Downgrade algoritma | Memaksa X25519 saja atau RSA pendek | Registry + profil minimal; pq-strict menolak klasik | FR-203, 204 |
| Relay jahat atau dibobol | Membaca, memalsukan, atau mengalihkan sesi | QUIC/TLS end-to-end di dalam CONNECT-UDP; kunci diverifikasi terhadap hash Device ID | FR-302, 303 |
| Enumerasi Device ID | Memindai ID untuk mencari perangkat | ID adalah hash panjang; ACL dan rate limit di relay; ID bukan izin masuk | FR-303, 309 |
| Token OIDC dicuri | Token dipakai dari mesin lain | **[REV]** Token hanya ke CA dan tidak ada di wire koneksi; sertifikat singkat terikat kunci perangkat; PoP atas exporter | FR-402, 403 |
| **[REV]** CA dibobol atau disalahgunakan | Penerbitan sertifikat palsu | Kunci CA di HSM/KMS, log audit penerbitan, TTL ≤ 12 jam, rotasi | FR-406 |
| Resume token dicuri | Penyerang mengambil alih shell yang ditinggal | Token sekali pakai, terikat identitas dan perangkat, TTL, disimpan terenkripsi; resume butuh PoP; tanpa data 0-RTT | FR-306 |
| Kehabisan sumber daya | Banjir handshake atau stream | QUIC Retry, batas sesi/stream/memori, rate limit | FR-503 |
| Rantai pasok | Dependensi berbahaya ditambahkan agent | Persetujuan manusia untuk `go.mod`, `govulncheck`, SBOM, rilis ditandatangani | NFR-11 |
| Bug parser | Input jaringan yang rusak memicu crash atau kebocoran | Batas ukuran input, fuzzing terus-menerus | NFR-11 |

**Kebijakan default yang tidak boleh dilonggarkan tanpa ADR**

- `ssh-rsa` (SHA-1), DSA, RSA < 2048, dan cipher CBC selalu ditolak
- Login password nonaktif di jalur SSH3.5; di SSH2 Listener nonaktif secara default
- Relay data plane tidak pernah memegang kunci sesi
- Kode di `crypto/`, handshake, auth, dan `ca` wajib direview reviewer keamanan

## Observabilitas

Semua binary mengekspos metrik Prometheus dan log terstruktur (JSON). Isi sesi, kunci, dan token tidak pernah dicatat. **[REV]** Perintah `exec` dan nama subsystem dicatat hanya bila `audit.log_exec_command: true`, dan sebelum dicatat harus dibersihkan dari pola rahasia umum; default mati.

| Metrik | Jenis | Dipakai untuk |
| --- | --- | --- |
| `ssh35_handshake_seconds{protocol,path,profile}` | histogram | NFR-01, NFR-02 |
| `ssh35_connections_total{protocol,path,result}` | counter | Rasio sukses, rasio fallback ke SSH2 |
| `ssh35_fallback_total{reason}` | counter | UDP diblokir vs downgrade terdeteksi vs `peer_no_pq` (FR-208, 608) |
| `ssh35_relay_sessions{relay}` | gauge | Rasio sesi lewat relay vs langsung |
| `ssh35_migrations_total{result}` | counter | NFR-07 |
| `ssh35_resume_total{result}` | counter | NFR-07 (berhasil, kedaluwarsa, ditolak) |
| `ssh35_session_memory_bytes` | histogram | NFR-05 |
| `ssh35_bytes_total{direction,channel_kind}` | counter | Pemakaian bandwidth per layanan |
| `ssh35_auth_total{method,result}` | counter | Kunci, sertifikat, OIDC |
| `ssh35_policy_denied_total{reason}` | counter | Profil, capability, ACL |
| **[REV]** `ssh35_ca_issued_total{result}` | counter | Penerbitan sertifikat (FR-406) |

**Log audit** (server, relay, CA): siapa (principal, Device ID), kapan, dari mana, protokol, profil kripto yang dipakai, channel apa yang dibuka, dan hasilnya. Untuk debugging QUIC, qlog bisa diaktifkan per koneksi dan tidak aktif secara default.

**[REV] Telemetri pilot:** opt-in per pengguna, hanya agregat metrik di atas (tanpa host, user, atau isi sesi), dikirim ke endpoint milik instansi, bukan pihak ketiga. Skema dan retensi ditetapkan sebelum pilot (5 Apr).

**`ssh35 doctor`** di klien merangkum: UDP terbuka atau diblokir, profil yang didukung peer, versi OpenSSH peer, status pin, rute yang dipilih, dan RTT.

## Strategi uji dan kriteria penerimaan

Uji ditulis oleh agent penulis uji dari PRD dan `docs/spec.md`, disetujui manusia, lalu baru implementasi dimulai. Setiap uji menyebut ID requirement di namanya, misalnya `TestFR602_PinBlocksSilentDowngrade`.

| Lapis uji | Isi | Dijalankan |
| --- | --- | --- |
| Unit | Parser frame, registry kripto, profil, Pin Store, resume token | Setiap PR |
| Uji negatif keamanan | Tanda tangan rusak, ID tidak cocok, profil lemah, token dipakai ulang, capability dilanggar, **server tanpa/dengan `host-sig` salah**, refleksi tanda tangan klien↔server | Setiap PR |
| Integrasi | Klien dan server di satu proses; harness RTT dari PoC | Setiap PR |
| Interop | Matriks 5 arah melawan OpenSSH 8.x, 9.x, 10.x di container (**[REV]** termasuk ≥ 9.9 untuk PQ dan RHEL 8/9 untuk fallback); git, rsync, scp, Ansible, VS Code Remote | Harian dan per milestone |
| Jaringan | RTT 1/50/200 ms × loss 0/1/5%; UDP diblokir; ganti alamat; putus total | Per milestone |
| Relay | 1000 sesi idle, relay jahat (mencoba membaca/mengubah), matikan satu relay, banjir handshake | M5 dan M8 |
| Fuzzing | Parser frame dan handshake, `go test -fuzz` | Terus-menerus di runner terpisah |
| Sumber daya | CPU per Gbps, RAM per sesi, overhead keepalive per profil | M6 dan M8 |

**Matriks interop wajib (NFR-10)**

| # | Klien | Server | Jalur |
| --- | --- | --- | --- |
| 1 | ssh35 | OpenSSH sshd | SSH2, TCP/22 |
| 2 | ssh35 | ssh35d | SSH3.5, QUIC |
| 3 | OpenSSH ssh | ssh35d (SSH2 Listener) | SSH2, TCP |
| 4 | OpenSSH ssh + `ssh35 proxy` | ssh35-agent via relay | SSH2 di dalam QUIC/relay |
| 5 | OpenSSH ssh + `ssh35 proxy` | sshd lama via bridge | SSH2 di dalam QUIC |

**Kriteria penerimaan rilis v1.0**

- Semua FR berprioritas Must punya uji otomatis yang lulus
- Semua NFR terukur dan memenuhi target, atau penyimpangannya disetujui lewat ADR
- Matriks interop 5 dari 5 lulus
- **[REV]** Design review protokol oleh kriptografer eksternal selesai tanpa temuan arsitektural terbuka
- Audit eksternal tanpa temuan kritis atau tinggi yang terbuka
- Pilot 4 minggu tanpa insiden P1

## Rilis, milestone, dan ketergantungan

Jadwal rinci ada di Rencana proyek SSH3.5 (perlu disesuaikan dengan perubahan di bawah).

| Milestone | Tanggal (Opsi A) | Requirement yang selesai | Gate |
| --- | --- | --- | --- |
| M0 Fondasi | 4–8 Jan 2027 | Kerangka, CI, aturan agent. **[REV]** Spike: stream hijacking/WebTransport, CONNECT-UDP di H3+H2, `crypto/mldsa`, TLS tanpa ML-DSA; draf `docs/spec.md`; ADR-001..004 | — |
| M1 SSH2 Engine | 11–15 Jan | FR-101, 102, 201 (SSH2), 208, 209. **[REV]** `docs/spec.md` dikunci | Spec terkunci |
| M2 SSH3.5 Engine dan bridge | 18–29 Jan | FR-104, 105 (langsung), 201 (SSH3.5), 305, 306, 308. **[REV]** Handshake sudah memakai bentuk `host-sig`/`pop` final (Ed25519 dulu) | — |
| M3 PQC dan identitas | 1–10 Feb | FR-202–207 | **[REV]** Design review protokol eksternal dimulai |
| M4 Negosiasi dan interop | 11–19 Feb | FR-103 (prototipe), 106, 601–603, 607, 608, 701 | Alpha internal, 22 Feb |
| M5 Router dan relay | 22 Feb–5 Mar | FR-105 (relay), 301–304, 307, 309 | — |
| M6 Layanan, SSH2 Listener, resource | 8–19 Mar | FR-103 (final), 107, 501–506, 604–606 | Beta, 22 Mar. **[REV]** Berisiko: Idulfitri ±9–10 Mar dan cuti bersama |
| M7 OIDC, CA, capability | 22 Mar–2 Apr | FR-401–406. **[REV]** Desain CA dimulai paralel sejak M5 | Pilot mulai 5 Apr |
| M8 Hardening | 5–16 Apr | NFR-04, 05, 11, 12 terukur | — |
| Audit eksternal | 19 Apr–14 Mei | NFR-11 | v1.0 GA, 24 Mei 2027 |

**[REV] Risiko jadwal**

| Risiko | Mitigasi |
| --- | --- |
| Idulfitri dan cuti bersama jatuh di M6; bottleneck adalah review manusia | Pindahkan pekerjaan review berat ke M5; atur jadwal reviewer; gate Beta digeser bila perlu lewat ADR |
| Jumat Agung (26 Mar), Kenaikan (6 Mei), Iduladha (±pertengahan Mei) | Masukkan ke Rencana proyek |
| Audit → GA hanya 10 hari kerja | Design review kripto setelah M3 supaya temuan arsitektural muncul lebih awal; sepakati dengan vendor jendela retest |
| Spesifikasi dan uji harus disetujui sebelum implementasi | Spec dimulai M0, dikunci M1 |
| Bus factor pemilik = 1 | Tunjuk wakil dan minimal dua reviewer keamanan bernama sebelum M0 |

**Ketergantungan eksternal**

- Platform agent AI dan izin mengirim kode ke penyedia model, sebelum 4 Jan
- Vendor audit dikontrak, paling lambat pertengahan Maret; **[REV]** plus kriptografer untuk design review, dikontrak sebelum akhir Januari
- IdP produksi dan klaim yang dipakai untuk pemetaan user, sebelum M7
- **[REV]** Infrastruktur CA (HSM/KMS), sebelum M7
- Unit pilot dan server non-kritis, sebelum April
- quic-go: stream hijacking dan CONNECT-UDP, diverifikasi di spike M0

## Pertanyaan terbuka dan keputusan

Setiap butir perlu pemilik dan tenggat **[REV]**.

| # | Pertanyaan | Keputusan / usulan | Tenggat |
| --- | --- | --- | --- |
| 1 | Platform agent AI dan izin kirim kode ke penyedia model, atau model on-prem | **DIPUTUSKAN:** Claude (Claude Code) yang berjalan di komputer pengembang. Konsekuensi: potongan kode dikirim ke penyedia model; rahasia, kunci, dan data pilot dilarang masuk repo atau konteks agent; aturan `AGENTS.md` dan review manusia tetap berlaku | ~~Sebelum 4 Jan~~ selesai |
| 2 | Go 1.27 atau Go 1.26 + CIRCL untuk ML-DSA | **DIPUTUSKAN:** Go 1.27. Spike M0 tetap memverifikasi `crypto/mldsa`; bila ternyata kurang, ADR-002 memutuskan CIRCL sebagai tambahan, bukan mengganti versi Go | ~~Sebelum 4 Jan~~ selesai |
| 3 | Nama produk dan lisensi | **Nama DIPUTUSKAN:** SSH3.5 (nama binary tetap `ssh35…` tanpa titik). **Lisensi DIPUTUSKAN:** Apache-2.0 (open source); berkas `LICENSE` dan header SPDX di setiap berkas sumber ditambahkan di M0, dan CI memeriksa bahwa lisensi semua dependensi kompatibel dengan Apache-2.0 | ~~M3~~ selesai |
| 4 | Apakah komposit ML-DSA + RSA (FR-205) dibutuhkan | **DIPUTUSKAN:** dibutuhkan; FR-205 naik ke Must (M3) | ~~M3~~ selesai |
| 5 | Lokasi relay produksi | — | M4 |
| 6 | TTL resume default | **DIPUTUSKAN:** 8 jam (hemat memori, lebih aman); 24 jam opsional per kebijakan lewat `session.resume_ttl` | ~~Sebelum M2~~ selesai |
| 7 | Port default SSH3.5 | **DIPUTUSKAN:** UDP/22. Tidak bentrok dengan sshd karena sshd memakai TCP/22 dan SSH3.5 memakai UDP/22 (protokol berbeda). Server cukup membuka port 22 (TCP untuk SSH2, UDP untuk SSH3.5): dengan sshd dipakai mode bridge tanpa SSH2 Listener, tanpa sshd SSH2 Listener memakai TCP/22. Port lain (TCP/2222) hanya bila sshd dan SSH2 Listener ssh35 harus berjalan bersamaan. Port 443 tetap untuk relay dan jaringan terbatas | ~~M2~~ selesai |
| 8 | **[REV]** KEX PQ ke OpenSSH < 9.9: fallback klasik saja, atau tambah sntrup761 (ADR-003) | **DIPUTUSKAN:** fallback klasik + peringatan di v1.0; sntrup761 ditinjau di v1.1 | ~~Sebelum 4 Jan~~ selesai |
| 9 | **[REV]** Bentuk binary dan CA | **DIPUTUSKAN:** satu binary `ssh35` untuk semua peran, CA sebagai peran `ca`. Pilihan penyimpanan kunci (HSM/KMS atau file terenkripsi) mengikuti ketersediaan infrastruktur sebelum M7 | ~~Sebelum M5~~ selesai |
| 10 | **[REV]** Pencabutan sertifikat: hanya TTL pendek, atau daftar pencabutan | **DIPUTUSKAN:** TTL ≤ 12 jam tanpa daftar pencabutan di v1.0 | ~~M7~~ selesai |

## Glosarium

| Istilah | Arti |
| --- | --- |
| SSH2 | Protokol SSH versi 2 (RFC 4251–4254), yang dipakai OpenSSH |
| SSH3.5 | Protokol dan produk ini: SSH di atas QUIC + HTTP/3 dengan post-quantum, kompatibel dengan SSH2 |
| QUIC | Transport terenkripsi di atas UDP dengan stream, datagram, dan migrasi koneksi |
| Extended CONNECT | Cara membuka protokol lain di atas HTTP/3 (RFC 9220) atau HTTP/2 (RFC 8441) |
| CONNECT-UDP | Tunnel UDP lewat proxy HTTP (RFC 9298); dipakai relay untuk membawa QUIC end-to-end |
| ML-KEM | Mekanisme pertukaran kunci post-quantum (FIPS 203) |
| ML-DSA | Tanda tangan digital post-quantum (FIPS 204) |
| Hybrid / komposit | Menggabungkan algoritma post-quantum dan klasik; aman selama salah satunya belum dipecahkan |
| Device ID | `d35-` + hash terpotong dari kunci identitas perangkat, dipakai sebagai alamat di relay |
| Relay buta | Relay yang meneruskan data terenkripsi end-to-end tanpa bisa membacanya |
| Pin Store | Catatan lokal bahwa sebuah peer mendukung SSH3.5, untuk mencegah downgrade |
| Resume token | Token sekali pakai untuk menyambung ulang sesi setelah putus total |
| TLS exporter | Nilai rahasia turunan dari sesi TLS, dipakai untuk mengikat tanda tangan ke satu koneksi |
| Profil | Kumpulan algoritma yang diizinkan: pq-strict, pq-hybrid, compat, compat-rsa |
