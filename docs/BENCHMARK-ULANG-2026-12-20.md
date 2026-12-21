# Benchmark ulang SSH2 vs SSH3

Tanggal: 20 Desember 2026, sekitar 22.30 WIB. Semua skenario dijalankan berurutan dengan kode yang sama, termasuk perbaikan kehilangan data dan perbaikan baris log. Metode ada di [BENCHMARK-SSH2-vs-SSH3.md](BENCHMARK-SSH2-vs-SSH3.md).

## Ringkasan

- **Test:** 154 lulus, 0 gagal, 0 dilewati.
- **Keutuhan data:** semua transfer utuh, di lab dan lewat internet. Semua 300.000 baris shell tercatat di log, tanpa catatan hilang.
- **Internet ke VM:** SSH3 tetap lebih cepat, koneksi sekitar 2× dan download sekitar 1,5×.
- **Sama seperti sebelumnya:** SSH2 lebih cepat di LAN, dan shell dengan output sangat besar jauh lebih lambat bila dicatat.
- **Berubah:** angka throughput LAN bergeser jauh antar putaran (lihat bagian 4).

## 1. Internet: laptop Windows ke VM

SSH2 memakai `ssh.exe` Windows ke `sshd` (TCP 22, KEX `curve25519`, bukan post-quantum). SSH3 memakai UDP 22 dengan X25519MLKEM768. Relay mencatat sesi. Median 15 koneksi dan 3 transfer 20 MB.

| Metrik | SSH2 | SSH3 langsung | SSH3 relay + log |
|---|---:|---:|---:|
| Koneksi, ms | 491 | **237** | 250 |
| Koneksi p95, ms | 626 | **536** | 799 |
| Download, MB/s | 5,47 | **8,47** | 7,89 |
| Upload, MB/s | 6,78 | **7,71** | 7,67 |

p95 SSH3 kali ini jauh di atas median (sebelumnya 202 dan 249 ms). Ada beberapa koneksi yang lambat, penyebabnya tidak saya selidiki.

## 2. Lab: koneksi langsung

OpenSSH 10.0 (KEX ML-KEM bawaan) melawan `ssh3`. Latensi dan loss dibuat dengan `netem`. Throughput diukur satu kali.

| Skenario | Metrik | SSH2 | SSH3 |
|---|---|---:|---:|
| LAN | koneksi, ms | 155 | **61** |
| | download 200 MB, MB/s | **141,7** | 93,9 |
| | upload 200 MB, MB/s | **122,4** | 87,1 |
| RTT 50 ms | koneksi, ms | 746 | **266** |
| | download 30 MB, MB/s | 16,6 | **30,5** |
| | upload 30 MB, MB/s | 15,6 | **28,5** |
| RTT 50 ms + loss 1% | koneksi, ms | 750 | **250** |
| | download 10 MB, MB/s | 0,44 | **0,58** |
| | upload 10 MB, MB/s | **0,88** | 0,61 |

| Sumber daya | SSH2 | SSH3 |
|---|---:|---:|
| Data per koneksi | **10 KB** | 20–25 KB |
| Puncak memori klien | **5 MB** | 17–31 MB |
| Memori proses server setelah uji | **3,7 MB** | 21,1 MB |

`sha256` 20 MB cocok di semua skenario.

## 3. Lab: lewat relay, tanpa log dan dengan log

SSH2 diukur langsung dan lewat jump host (`ssh -J`), yang setara dengan relay. Median 10 koneksi, 3 transfer 30 MB, dan 3 shell.

| LAN | SSH2 | SSH2 jump | SSH3 tanpa log | SSH3 + log |
|---|---:|---:|---:|---:|
| Koneksi, ms | 139 | 232 | **55** | 58 |
| Download, MB/s | **70,6** | 56,1 | 26,3 | 19,9 |
| Shell 2.000 baris, ms | 140 | 243 | 327 ¹ | **68** |
| Shell 100.000 baris, ms | 208 | 327 | **120** | 3.406 |

| RTT 50 ms | SSH2 | SSH2 jump | SSH3 tanpa log | SSH3 + log |
|---|---:|---:|---:|---:|
| Koneksi, ms | 737 | 1.277 | **358** | 361 |
| Download, MB/s | **16,7** | 12,8 | 9,4 | 9,9 |
| Shell 2.000 baris, ms | 869 | 1.354 | 366 | **365** |
| Shell 100.000 baris, ms | 1.079 | 1.564 | **575** | 2.606 |

¹ Ada satu pencilan (4.238 ms) pada skenario pertama. Nilai terendahnya 142 ms.

Baris log: 6.000 dari 6.000 dan 300.000 dari 300.000, sekitar 130 byte per baris.

## 4. Dibanding putaran sebelumnya

| Metrik | Sebelumnya | Ulang | Kesimpulan |
|---|---:|---:|---|
| Internet, koneksi SSH3 langsung, ms | 181 | 237 | lebih lambat, SSH2 juga (455 → 491) |
| Internet, download SSH3 langsung, MB/s | 8,56 | 8,47 | sama |
| Internet, download SSH3 relay + log, MB/s | 8,22 | 7,89 | sama |
| Lab LAN, download SSH3 langsung, MB/s | 46,1 | 93,9 | naik dua kali lipat |
| Lab LAN, download SSH2, MB/s | 122,3 | 141,7 | naik |
| Lab RTT 50 ms, download SSH3, MB/s | 28,8 | 30,5 | sama |
| Shell 100.000 baris + log, LAN, ms | 2.554 | 3.406 | tetap lambat |
| Shell 100.000 baris + log, RTT 50 ms, ms | 3.876 | 2.606 | tetap lambat |

Angka yang dibatasi jaringan (internet dan RTT 50 ms) stabil. Angka yang dibatasi CPU (LAN) bergeser besar, termasuk SSH2, sehingga kemungkinan besar dipengaruhi beban komputer saat uji. Untuk LAN, percayai arah perbandingannya, bukan angka persisnya.

## 5. Yang belum diukur

Banyak sesi paralel, pemakaian CPU, latensi ketikan interaktif, sesi berjam-jam, dan relay yang berada di wilayah berbeda dari server.
