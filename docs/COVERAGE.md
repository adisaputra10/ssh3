# Peta bukti: PRD SSH3.5 v1.1 → kode → uji

Dokumen ini jujur tentang apa yang **terbukti**, **sebagian**, dan **belum**. Tidak ada
klaim "semua PRD berjalan": hanya baris berstatus *Terbukti* yang punya uji otomatis yang lulus.

Dijalankan dengan Go 1.27.0 (windows/amd64), `go test ./... -count=1`. Uji interop memakai
sshd OpenSSH asli di Docker (10.0p2 dan 9.1p1) dan klien `ssh` OpenSSH 10.2p1.

Legenda: **T** = terbukti oleh uji otomatis · **S** = sebagian (lihat catatan) · **B** = belum ada.

## Kebutuhan fungsional

| FR | Status | Bukti / catatan |
|---|---|---|
| 101 klien → server SSH2 | S | Biner `ssh3 connect` terhadap sshd OpenSSH asli: private key ed25519/RSA, key ber-passphrase, password, `known_hosts` (`TestBinaryAsSSH2Client_*`). Belum: ssh-agent, sertifikat OpenSSH di klien |
| 102 `ssh_config`/`known_hosts` | S | `known_hosts` dibaca dan ditulis (`--accept-new`; kunci berubah selalu ditolak). `ssh_config` belum |
| 103 SSH2 Listener tanpa sshd | S | `TestFR103_RealOpenSSHClientLogsInToOurListener`, `TestFR103_RealOpenSSHClientOnSharedPort`: klien `ssh` asli login, exec jalan. Belum: shell/PTY, SFTP (kode ada, tidak diuji), `-R`/`-D` |
| 104 bridge ke sshd | B | |
| 105 / 106 ProxyCommand, git/rsync/Ansible/VS Code | B | |
| 107 kebijakan & Service Engine sama | S | Kedua listener memakai `service.Engine` dan `core.Capability` yang sama (`TestFR405_*` di dua listener) |
| 201 KEX hybrid default | T | SSH2: `mlkem768x25519-sha256` dengan sshd 10.0 asli dan klien `ssh` asli. SSH3.5: `TestFR201_TLS13UsesX25519MLKEM768` |
| 202 identitas komposit ML-DSA-65+Ed25519 | T* | `internal/crypto/identity`: dua komponen wajib valid, terikat exporter dan peran, anti-refleksi. **\*Konstruksi komposit ini buatan sendiri (pola draf IETF, bukan implementasi identik); wajib direview kriptografer** |
| 203 profil pq-strict/pq-hybrid/compat/compat-rsa | T | `agility_test.go`, `TestFR203_*` di kedua listener, interop 9.1 |
| 204 kebijakan RSA | S | Tabel RSA, nama terlarang, kunci host RSA lemah ditolak klien SSH2. **Belum**: ukuran kunci RSA *user* di SSH2 Listener tidak diperiksa |
| 205 komposit ML-DSA-65+RSA-3072 | T | `TestFR205_CompositeRSAIdentityEndToEnd` |
| 206 ML-DSA-44+Ed25519 | S | Jenis kunci ada dan lulus round-trip; belum ada uji end-to-end |
| 207 `ssh3 keygen` | T | `keygen` dan `id` di biner; menolak menimpa berkas kunci; format PEM/teks round-trip diuji (`TestBinary_*`, `TestFR207_*`) |
| 208 fallback klasik + peringatan | T | `TestFR208_NFR10_RealOpenSSH91_*` (sshd 9.1 asli): pq-strict menolak, pq-hybrid fallback + peringatan + `ssh35_fallback_total=1` |
| 209 ECDSA | B | |
| 210 RSA murni di SSH3.5 | T | `TestFR210_PureRSA3072IdentityOnlyInCompatProfiles` |
| 301 agent ke ≥ 2 relay | T | Agent mendaftar ke beberapa relay lewat koneksi keluar, menyambung ulang otomatis; klien failover saat relay dimatikan di tengah sesi (`test/teleport` langkah 11–12) |
| 302 akses lewat ID | S | `connect` ke `d35-…` atau nama node; ID server diverifikasi ujung-ke-ujung dan di-pin. Awalan `user@` diurai tetapi tidak dipetakan ke user OS |
| 303 relay CONNECT-UDP, E2E | T | `TestFR303_*`: QUIC bersarang, 2 MiB utuh, relay tidak melihat plaintext, bukan open proxy, allowlist agent. **Hanya di loopback** |
| 304 relay 443/TCP via HTTP/2 | B | Risiko terbesar M0 yang **belum diuji** |
| 305 migrasi QUIC | T | `TestFR305_*`: server melihat alamat peer berubah, sesi sama, data lanjut, `ssh35_migrations_total` naik. Dua soket loopback, bukan jaringan nyata |
| 306 resume + replay + GAP | T | `TestFR306_*` dan **biner**: pemadaman jaringan 35 detik (melewati idle-timeout QUIC) saat `ping` berjalan, 55 dari 55 baris tiba setelah resume otomatis (`TestCriteria_SessionRecovery_NetworkOutage`). Tiket curian tak berguna, `RESUME_EXPIRED`, resume lewat relay. Belum: PTY tetap hidup (tidak ada PTY) |
| 307 pindah langsung↔relay | B | |
| 308 `sessions`/`attach` | B | |
| 309 Device ID | T | Format, 160 bit, checksum, ≤ 63 karakter, routing relay, klien menolak kunci yang bukan pemilik ID |
| 401 `ssh3 login` | T | Device flow dan authorization code + PKCE terhadap **Dex** asli (`TestFR401_LoginAgainstRealDex`) dan IdP tiruan (`TestSSO_*`) |
| 402 CA sertifikat ≤ 12 jam | T | `internal/ca`: sertifikat SSH3.5 (terikat kunci) dan sertifikat OpenSSH; umur dibatasi 12 jam di penerbit **dan** di verifier; diterima listener tanpa daftar kunci statis |
| 403 tanpa token OIDC di wire | T | Token hanya masuk ke `ca.Issue`; listener tidak punya jalur kode untuk token. PoP terikat exporter (`TestFR403_*`, replay ditolak) |
| 404 klaim → principal | S | `ssh3 ca --allow-email/--allow-domain/--allow-group`; email belum terverifikasi ditolak. `user@host` berpindah user OS bila server root di Linux/macOS (`TestUserAtHost_RunsAsThatUser`); sertifikat SSO belum dipetakan (hanya user proses server); tanpa PAM; SFTP ditolak untuk user lain |
| 405 capability per channel | T | `TestFR405_*`: ditegakkan server, dari sertifikat maupun Authorize; ekstensi kosong = tolak semua |
| 406 operasional CA (HSM/rotasi) | B | |
| 501 profil Resource Manager | S | `internal/resource`: probe CPU/RAM/AES, kelas server/laptop/mobile/edge, batas channel/replay/jendela diterapkan ke listener (`--resource`). Heuristik kelas otomatis sederhana, belum divalidasi di perangkat nyata |
| 502 cipher otomatis | S | Urutan cipher SSH2 mengikuti AES-NI (`TestFR502_*`). TLS 1.3 di SSH3.5 dipilih oleh `crypto/tls` Go, tidak diatur di sini |
| 503 batas memori/stream | S | Batas channel, buffer replay, jendela QUIC per profil, frame ≤ 64 KiB. Belum ada pool buffer |
| 504 / 505 / 506 kompresi, window adaptif, header ringkas | B | Header frame saat ini 5 byte tetap, bukan varint |
| 601 race transport | T | `negotiate_test.go` dan `test/e2e`: QUIC dulu, TCP setelah jeda, **satu nomor port untuk TCP dan UDP** |
| 602 Pin Store | T | Pin ssh35 tidak diturunkan (`TestFR602_*`, e2e dengan UDP diblokir). Penyimpanan berkas JSON, **bukan bbolt** seperti PRD |
| 603 Router | T | `internal/router` + `TestCriteria_Router_*` lewat biner: langsung dulu, relay bila gagal, jaringan yang gagal diingat (bertahan antar proses, kedaluwarsa 10 menit). **Relay masih UDP**, jadi jaringan yang memblokir semua UDP belum terlayani (FR-304) |
| 604 Service Engine | S | Terbukti: exec (SSH2+SSH3.5), SFTP put/get dengan klien `sftp` asli, `-W`/direct-tcpip dengan `ssh` asli, forward lewat SSH3.5. **Belum**: shell/PTY, `-R`, `-D` |
| 605 / 606 UDP forward, CONNECT-IP | B | |
| 607 flag | S | `-2`, `-3`, `--relay`, `-v` ada di `connect`. Belum ada `--via` dan berkas konfigurasi |
| 608 pesan kesalahan UDP-diblokir vs downgrade | S | `ErrDowngradeRefused` dibedakan; belum ada teks CLI |
| 701 Windows | B | Semua paket ter-kompilasi untuk windows/amd64; tidak ada uji ConPTY/VT |

## Non-fungsional

| NFR | Status | Catatan |
|---|---|---|
| 01 handshake ≤ 3 RTT | B | Belum diukur dengan emulasi RTT |
| 02 ukuran PQ | T | Tanda tangan komposit 3381 B, kunci publik 2015 B (`TestFR202_SignaturesAreSizeBounded`); sertifikat TLS tetap klasik |
| 03–06 throughput, CPU, RAM, keepalive | S | **RAM terukur** (`TestNFR05_*`): ~290 KiB per sesi idle (klien+server digabung, batas atas) ≤ 2 MiB. Throughput/CPU/keepalive belum dibenchmark; pengirim channel memakai polling 2 ms, ganti sebelum benchmark |
| 15 overhead bandwidth | S | `TestNFR15_*` (loopback): bulk 8 MiB overhead arah data **2,32%** (≤ 3% terpenuhi), tetapi **dengan ACK balik 3,17%**. Handshake PQ ≈ 10 KB per arah. Per ketukan ≈ 65 B kirim + 41 B terima di UDP (framing kita 7 B; sisanya QUIC+ACK) |
| 07 keandalan sesi | S | Skenario tunggal berhasil (pemadaman 35 dtk, migrasi); bukan statistik ≥ 99% |
| 08 fallback/downgrade | S | Fallback < 1 dtk di lokal; downgrade ke peer ter-pin ditolak lewat biner (satu skenario, bukan matriks) |
| 09 beban relay | B | |
| 10 kompatibilitas OpenSSH | S | 2 dari rentang 8.x–10.x (9.1p1, 10.0p2) dan 2 dari 5 arah (klien kita → sshd asli; klien `ssh` asli → listener kita). Belum 8.x |
| 11 keamanan | B | **`govulncheck`, fuzzing, dan audit tidak dijalankan.** Uji `-race` tidak bisa dijalankan (mesin ini tanpa gcc/cgo), padahal kode sangat konkuren |
| 12 satu binary | S | `ssh3` menjalankan keygen, server (SSH3.5 UDP + SSH2 TCP di nomor port sama), relay, agent, connect; diuji sebagai proses nyata (`test/e2e/binary_test.go`). Ter-build untuk 5 target. Belum: peran `ca`, berkas konfigurasi, varian ramping |
| 13 restart/reload | B | |
| 14 cakupan uji | S | Lintas paket: agility 96%, session 98%, negotiate 94%, listener/ssh35 93%, engine/ssh2 95%, identity 84%, engine/ssh35 79% (target ≥ 80%); `service` 46%, `telemetry` 50% |

## Temuan spike M0 (nyata, dari menjalankan kode)

1. **Go 1.27 + `crypto/mldsa`**: ada dan dipakai; CIRCL tidak diperlukan. `x/crypto/ssh` v0.62 mendukung `mlkem768x25519-sha256` bawaan.
2. **QUIC bersarang lewat CONNECT-UDP berfungsi** (paket dalam dibatasi 1200 B, PMTUD dimatikan, paket luar 1350 B). Baru di loopback: **MTU jaringan nyata belum teruji**.
3. **`masque-go` v0.6.0 tidak cocok dengan `quic-go` v0.67**: header respons tidak terkirim karena tidak ada `Flush` setelah `HTTPStream()`. Ditambal dengan pembungkus `flushWriter` di `relay/control`. Perlu dilaporkan ke upstream atau dipin.
4. **quic-go tidak punya hook publik untuk stream bidi non-HTTP** di samping HTTP/3, sehingga **channel dibawa sebagai request stream HTTP/3** (`:protocol=ssh35-chan`), bukan stream QUIC mentah. Ini menyimpang dari PRD ("stream-per-channel") dan menambah header HTTP per channel; dampak ke NFR-15 belum diukur.
5. **Dua bug protokol ketahuan oleh uji**: frame `Close` dipakai ganda (EOF input vs ack), dan nama jenis RSA di `identity` tidak cocok dengan `agility`. Keduanya sudah diperbaiki.
6. **Uji mengungkap perilaku resume yang benar**: bila koneksi putus sebelum frame REQUEST sampai ke server, klien mengirim ulang input dari offset yang diakui server.

## Risiko dan penyimpangan yang harus diputuskan manusia

- **Fallback otomatis** (diputuskan pemilik proyek): `ssh3 HOST` tanpa `-i` turun ke SSH2 dengan peringatan bila UDP tidak menjawab, juga untuk server yang di-pin SSH3.5. Menyimpang dari penolakan downgrade di PRD; pihak yang memblokir UDP bisa memaksa SSH2. Dengan `-i` kunci SSH3.5 atau `-3` tetap ketat.

- **Kripto komposit buatan sendiri** (identity.go): review kriptografer sebelum dipakai nyata.
- `InsecureSkipVerify` pada TLS klien disengaja: identitas dibuktikan di lapisan aplikasi terikat exporter. Ini aman hanya selama bukti aplikasi selalu diperiksa (diuji), tetapi alat/audit yang mengharapkan validasi sertifikat TLS akan menandainya.
- Pin Store memakai JSON, bukan bbolt (PRD).
- Berkas konfigurasi YAML baru untuk `ssh3 login` dan `ssh3 ca` (`docs/examples/`); peran lain masih flag; klien hanya menjalankan satu perintah (tanpa shell/PTY) dan perintah berjalan sebagai user yang diminta atau user proses server (listener sendiri tetap root, tanpa pemisahan hak).
- Interpretasi `pq-strict` di SSH2: menegakkan KEX PQ tetapi menerima kunci host klasik, karena SSH2 tidak punya identitas PQ. PRD perlu menyatakannya eksplisit.
- Relay tidak punya batas laju, kuota, atau TLS terverifikasi di uji (`InsecureSkipVerify` di uji relay).

## Gaya Teleport (`test/teleport`, Docker: relay, agent, client di container dan jaringan terpisah)

Ada dan teruji: agent tanpa port masuk, client tanpa rute ke agent, nama node, `ssh3 ls` (dibatasi
`--clients`), allowlist agent dengan nama terikat ke ID (`--agents`), shell ber-PTY (Linux/macOS),
audit log agent, dua relay dengan failover, sambung ulang agent, resume sesi.

Belum ada dibanding Teleport: RBAC berbasis role,
rekaman sesi, web UI, label node, join token, pemetaan user OS (perintah berjalan sebagai user proses
agent), ubah ukuran jendela PTY, PTY di Windows.

Catatan keamanan: relay **tidak** mengautentikasi klien yang membuka tunnel (hanya `ls`); yang
melindungi node adalah autentikasi ujung-ke-ujung di agent. Tambahkan autentikasi dan batas laju di
relay sebelum dipakai di jaringan publik. Nama node berasal dari relay, jadi klien tetap harus
memverifikasi Device ID saat pertama kali.

## Login password dan private key (diminta di luar PRD awal)

- Klien: `ssh3 connect user@host` memakai kunci `~/.ssh` lalu password; `-i` menerima private key OpenSSH;
  `--password` memaksa password. Password diminta lewat prompt atau `SSH35_ASKPASS`, tidak pernah argumen.
- Server: login password **mati secara bawaan**; `ssh3 passwd FILE USER` lalu `server --password-file FILE`
  (bcrypt, jeda 1 detik saat gagal; tidak ada penguncian akun atau batas laju per IP).
- Hanya jalur SSH2. Lewat relay/SSH3.5 tetap memakai kunci SSH35 atau sertifikat SSO.
- RSA < 3072 ditolak kecuali `--profile compat` (FR-204).

## SSO: batas yang perlu diketahui

- Sertifikat diperiksa saat sesi dibuat **dan** saat resume: sesudah kedaluwarsa, sesi yang putus tidak bisa dilanjutkan.
- Tidak ada daftar pencabutan; umur pendek (maks 12 jam) adalah satu-satunya mekanisme.
- CA menerima ID token apa pun dengan audience yang benar; token curian yang masih berlaku bisa ditukar. Belum ada batas laju.
- Sertifikat SSO hanya untuk SSH3.5; jalur SSH2 belum memakai CA.

