# Benchmark dan perbandingan SSH2 (OpenSSH) vs SSH3

Tanggal uji: 20 Desember 2026. "SSH3" di sini berarti `ssh3` buatan proyek ini (protokol internal `ssh35`: SSH di atas QUIC/HTTP3), bukan standar IETF.

## Ringkasan

| Aspek | Lebih unggul | Catatan |
|---|---|---|
| Waktu buka koneksi | **SSH3**, 2–3× lebih cepat | semua skenario |
| Throughput lewat internet ke VM | **SSH3** | download 1,5×, upload 1,2× |
| Throughput dengan latensi 50 ms | **SSH3**, 1,8× | satu kali pengukuran |
| Throughput di LAN | **SSH2**, 2,7× | SSH3 mentok sekitar 46 MB/s |
| Throughput dengan loss 1% | seimbang | keduanya di bawah 1 MB/s |
| Data saat handshake | **SSH2** | SSH3 2–2,5× lebih boros |
| Memori | **SSH2** | klien SSH3 3–6× lebih besar |
| Post-quantum | **SSH3** | KEX dan identitas; SSH2 hanya KEX, dan tergantung versi |
| Kematangan dan keamanan teruji | **SSH2** | SSH3 belum pernah diaudit |

**Kesimpulan:** SSH3 sudah menjanjikan untuk koneksi lewat internet, tetapi **belum layak menggantikan SSH2 di produksi**. Benchmark ini menemukan bug yang menghilangkan data tanpa pesan galat (lihat di bawah).

## Temuan penting: data download hilang

| Versi `ssh3` | Hasil |
|---|---|
| Sebelum perbaikan, lab | kurang 961 byte dari 200 MB, 16 byte dari 30 MB, 5.125 byte dari 10 MB |
| Sebelum perbaikan, internet | 2 dari 6 download kurang 8.192 byte |
| Sesudah perbaikan, lab | semua jumlah byte tepat, `sha256` 20 MB cocok di tiga skenario |
| SSH2 | selalu utuh |

- **Penyebab:** buffer replay membuang frame yang belum terkirim saat hampir penuh, lalu pengirim melompatinya.
- **Perbaikan:** `internal/session/ring.go` sekarang menahan penulis sebelum batas terlewati. Test regresinya `TestRing_NeverDropsUnsentWhileAttached`.
- **Status pemasangan:** perbaikan sudah terpasang di VM, agent WSL, dan laptop. Benchmark ulang (bagian 0) tidak menemukan data yang hilang.

## 0. Benchmark ulang setelah ada pencatatan sesi

**Apakah hasilnya tetap sama?** Untuk waktu koneksi dan transfer file, ya. Untuk shell dengan output sangat besar, tidak: pencatatan membuatnya jauh lebih lambat.

### Temuan: log kehilangan baris

Shell yang mengeluarkan 100.000 baris hanya tercatat sekitar 8% (277.612 dari 300.000 baris hilang), karena antrean di agent membuang catatan walaupun relay tersambung. Sudah diperbaiki: sekarang sesi menunggu, dan semua 300.000 baris tercatat. Perbaikan ini sudah terpasang di VM, WSL, dan laptop; uji shell 20.000 baris di `wsl` dan `diedit` tercatat lengkap.

### Lab: SSH3 tanpa log, SSH3 dengan log, dan SSH2

SSH3 lewat relay. SSH2 diukur langsung dan lewat jump host (`ssh -J`), yang paling setara dengan relay. Koneksi: median 10 kali. Transfer (30 MB) dan shell: median 3 kali.

| LAN | SSH2 | SSH2 jump | SSH3 tanpa log | SSH3 + log |
|---|---:|---:|---:|---:|
| Koneksi, ms | 145 | 258 | 63 | **56** |
| Download, MB/s | **59,8** | 47,2 | 25,9 | 26,8 |
| Shell 2.000 baris, ms | 164 | 267 | **64** | 70 |
| Shell 100.000 baris, ms | 240 | 335 | **125** | 2.554 |

| RTT 50 ms | SSH2 | SSH2 jump | SSH3 tanpa log | SSH3 + log |
|---|---:|---:|---:|---:|
| Koneksi, ms | 737 | 1.300 | **361** | **361** |
| Download, MB/s | **16,7** | 12,7 | 8,7 | 9,3 |
| Shell 2.000 baris, ms | 865 | 1.345 | **368** | 392 |
| Shell 100.000 baris, ms | 1.084 | 1.547 | **581** | 3.876 |

- **Perintah dan transfer** (`ssh3 host "..."`) hanya menghasilkan dua baris log, jadi tidak terpengaruh.
- **Shell dengan output besar** adalah biayanya: 20 kali lebih lambat di LAN, 7 kali di RTT 50 ms.
- **Ukuran log:** sekitar 38 MB untuk 300.000 baris (kira-kira 130 byte per baris).
- **Download lewat relay** di lab ini lebih lambat daripada SSH2. Ini berbeda dari uji langsung di bagian 1, yang unggul di RTT 50 ms.
- **Variasi antar putaran besar:** pada putaran sebelumnya download SSH3 lewat relay di LAN hanya sekitar 11 MB/s. Bandingkan angka dalam satu putaran saja.

### Internet ke VM (versi tanpa bug kehilangan data)

Jalur relay mencatat sesi. Median 15 koneksi dan 3 transfer 20 MB. Semua transfer utuh.

| Metrik | SSH2 | SSH3 langsung | SSH3 relay + log |
|---|---:|---:|---:|
| Koneksi, ms (p95) | 455 (576) | **181** (202) | 195 (249) |
| Download, MB/s | 5,65 | **8,56** | 8,22 |
| Upload, MB/s | 6,77 | **7,61** | 7,43 |

### Test

`go test ./... -count=1 -v` setelah perbaikan log: **154 lulus, 0 gagal, 0 dilewati**.

## 1. Lab terkendali (Docker)

Dua container Alpine 3.22: OpenSSH 10.0p2 (TCP 22) dan `ssh3` versi **sesudah perbaikan** (UDP 2200). Latensi dan loss dibuat dengan `netem` di kedua arah. Klien SSH2 memakai KEX bawaan OpenSSH 10.0 (ML-KEM hybrid).

Waktu koneksi adalah median (p95) dari menjalankan perintah `true`: 20 kali di LAN, 10 kali di skenario lain. Throughput diukur **satu kali** per skenario.

| Skenario | Metrik | SSH2 | SSH3 |
|---|---|---:|---:|
| LAN | koneksi, ms | 164 (274) | **67** (209) |
| | download 200 MB, MB/s | **122,3** | 46,1 |
| | upload 200 MB, MB/s | **128,2** | 45,7 |
| RTT 50 ms | koneksi, ms | 849 (1117) | **280** (408) |
| | download 30 MB, MB/s | 16,3 | **28,8** |
| | upload 30 MB, MB/s | 14,4 | **25,8** |
| RTT 50 ms + loss 1% | koneksi, ms | 872 (1146) | **288** (800) |
| | download 10 MB, MB/s | 0,44 | **0,65** |
| | upload 10 MB, MB/s | **0,73** | 0,69 |

| Sumber daya | SSH2 | SSH3 |
|---|---:|---:|
| Data di jaringan per koneksi (LAN) | **10 KB** | 25 KB |
| Data di jaringan per koneksi (RTT 50 ms) | **10 KB** | 20 KB |
| Puncak memori klien | **5 MB** | 17–32 MB |
| Memori proses server setelah uji | **3,7 MB** | 23,3 MB |

Angka memori server diambil dari dua putaran berbeda, dan untuk `sshd` hanya proses pendengarnya (tanpa proses per sesi). Perbandingannya kasar.

## 2. Lewat internet: laptop Windows ke VM

Klien SSH2 adalah `ssh.exe` bawaan Windows (OpenSSH 9.5) ke `sshd` 9.6 di port TCP 22. SSH3 memakai UDP 22. Relay berada di VM yang sama (UDP 4433). **Uji ini memakai `ssh3` versi lama** (sebelum perbaikan).

Koneksi: median dari 15 kali. Throughput: median dari 3 kali, data acak 20 MB.

| Metrik | SSH2 | SSH3 langsung | SSH3 lewat relay |
|---|---:|---:|---:|
| Koneksi, ms (p95) | 518 (598) | **235** (285) | 241 (276) |
| Download, MB/s | 5,37 | **8,31** | 7,61 |
| Upload, MB/s | 5,96 | 7,37 | **7,38** |
| Download utuh | 3 dari 3 | 2 dari 3 | 2 dari 3 |
| Pertukaran kunci | curve25519 (**bukan** PQ) | X25519MLKEM768 | X25519MLKEM768 |

Di Windows, `ssh.exe` menegosiasikan `curve25519-sha256` dengan VM ini. Jadi SSH2 bawaan Anda saat ini tidak tahan kuantum.

## 3. Perbandingan fitur

| Fitur | SSH2 (OpenSSH) | SSH3 (proyek ini) |
|---|---|---|
| Transport | TCP | QUIC/UDP, otomatis turun ke SSH2 |
| Identitas post-quantum | tidak | ML-DSA-65 + Ed25519 |
| Sesi bertahan saat jaringan putus | tidak (perlu tmux/mosh) | ya, resume (diuji otomatis) |
| Akses node tanpa port masuk | reverse tunnel / jump host | relay dan agent bawaan |
| Akses lewat nama node | tidak | ya, dengan `ssh3 ls` |
| Login SSO/OIDC | perlu alat tambahan | `ssh3 login` (sertifikat singkat) |
| SFTP, scp, rsync | lengkap | SFTP hanya server, scp/rsync belum |
| `ssh_config`, ssh-agent, ProxyJump | lengkap | sebagian `ssh_config`, sisanya belum |
| Port forwarding `-L`, `-R`, `-D` | lengkap | hanya mesin `-L` di server, tanpa opsi CLI |
| Shell Windows sebagai tujuan | PTY penuh | tanpa PTY |
| Log perintah dan layar shell terpusat | perlu alat tambahan | di relay, per agent, dengan retensi |
| Audit dan pemakaian luas | puluhan tahun | belum pernah diaudit |

## 4. Hasil test fungsional (putaran pertama, sebelum fitur log)

`go test ./... -count=1 -v`: **148 lulus, 1 gagal, 0 dilewati** (149 test).

- Yang gagal: `TestFR101_NFR10_RealOpenSSH10_NegotiatesMLKEM`, karena `sshd` di container tidak siap dalam batas waktu. Diulang sendirian: **lulus**.
- Mencakup: interop dengan OpenSSH asli, login OIDC dengan Dex asli, relay/agent/client di container terpisah, resume setelah jaringan putus, dan pemilihan user OS.
- **Celah yang terbukti:** test fungsional tidak menangkap bug kehilangan data, karena tidak ada test transfer besar yang memeriksa keutuhan.

## 5. Batas benchmark ini

- Throughput lab hanya satu kali pengukuran per skenario, sehingga angkanya indikatif.
- Lab berjalan di satu laptop (Docker Desktop). Angka LAN dibatasi CPU, bukan jaringan.
- Belum diukur: banyak sesi paralel, pemakaian CPU, latensi ketikan interaktif, dan sesi berjam-jam.
- Relay berada di mesin yang sama dengan server, jadi ongkos relay antarwilayah tidak terlihat.

## 6. Saran perbaikan

1. Uji pencatatan log dengan output besar di jaringan lambat dan saat relay terputus.
2. Tambah test transfer besar dengan `sha256`, langsung dan lewat relay.
3. Naikkan throughput LAN. Kandidat penyebabnya pengirim yang polling tiap 2 ms dan buffer replay 1 MiB; belum diprofil.
4. Kurangi memori klien dan server.
5. Minta review keamanan dan kriptografi sebelum dipakai di server penting.

## Cara mengulang

Untuk bagian 0: `sh bench/log.sh` (SSH3 tanpa dan dengan log) lalu `sh bench/ssh2.sh` (pembanding SSH2).

Dari Git Bash di akar repo:

```bash
sh bench/run.sh                                   # lab Docker
bash bench/internet.sh 103.41.206.153 diedit 15 20 3   # ke VM: HOST NODE ITERASI MB ULANGAN
python bench/stats.py berkas-mentah.txt ...          # median, rata-rata, sd, p95 per metrik
```

Hasil terbaru dengan 100 ulangan: [BENCHMARK-100X-2026-12-22.md](BENCHMARK-100X-2026-12-22.md).
