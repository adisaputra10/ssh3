# Benchmark setelah optimasi CPU dan memori (21 Desember 2026)

Perubahan yang diuji:

- Pengirim di server tidak lagi mengecek data tiap 2 ms; ia menunggu sinyal (`internal/listener/ssh35/server.go`, `internal/session/ring.go`).
- Klien tidak lagi menyalin ulang keluaran ke satu buffer besar (`internal/engine/ssh35/client.go`).

"Lama" adalah commit `8565c55`, "baru" adalah kode kerja dengan perubahan di atas.

## Laptop + WSL lewat relay

Relay dan satu agent di WSL, satu agent di Windows, klien di Windows. Semuanya di satu laptop (18 core), jadi kecepatan dibatasi CPU, bukan jaringan. Satu kali pengukuran. CPU % dihitung terhadap satu core.

Ulangi dengan `python bench/laptop_wsl.py DIR` (DIR berisi `lama/` dan `baru/`, masing-masing `ssh3` dan `ssh3.exe`).

| Ukuran | Lama | Baru |
|---|---:|---:|
| Agent WSL, 10 sesi diam, CPU % | 6,33 | **0,10** |
| Agent laptop, 10 sesi diam, CPU % | 2,22 | **0,00** |
| Relay, 10 sesi diam, CPU % | 0,25–0,29 | 0,25–0,38 |
| Relay diam / 10 sesi, memori MB | 4,9 / 6,8–8,3 | 4,6 / 6,6–7,8 |
| Agent WSL diam / 10 sesi, memori MB | 4,9 / 8,4 | 4,1 / 8,2 |
| Agent laptop diam / 10 sesi, memori MB | 6,9 / 12,1 | 6,8 / 12,2 |
| Klien per sesi, memori MB | 4,4 | 4,4–4,8 |
| Unduh 200 MB dari WSL, MB/s | 30,8 | 30,4 |
| Unduh dari WSL, CPU detik relay / agent / klien | 16,3 / 10,4 / 12,1 | 16,3 / 10,4 / 10,4 |
| Unduh 200 MB dari laptop, MB/s | 16,5 | 17,1 |
| Unduh dari laptop, CPU detik relay / agent / klien | 31,5 / 25,3 / 22,1 | 31,1 / 23,7 / 20,7 |
| Puncak RAM klien saat unduh, MB | 23 | 23 |

Semua unduhan utuh dan tidak ada sesi yang gagal. Memori adalah memori privat.

## Koneksi langsung, dibandingkan OpenSSH

VM Linux 1 vCPU, loopback, `bench/usage.py`. "Lama" di sini ssh3 0.1.1 yang terpasang.

| Ukuran | ssh3 lama | ssh3 baru | OpenSSH |
|---|---:|---:|---:|
| Server CPU %, 10 sesi diam | 3,95 | **0,05** | 0,00 |
| Server diam, PSS MB | 14,3 | 13,9 | 3,8 |
| Server 10 sesi, PSS MB | 9,4 | 9,6 | 9,1 |
| Server diam / 10 sesi, data MB | 2,4 / 8,3 | 2,4 / 8,5 | 1,0 / 14,7 |
| Klien per sesi, PSS MB | 3,6 | 3,3 | 1,6 |
| Perintah `true`, ms | 55 | **50** | 293 |
| Unduh 500 MB, MB/s | 41 | 49 | **132** |
| Unduh, CPU detik server / klien | 5,9 / 5,9 | 5,7 / 4,4 | **2,2 / 1,4** |

PSS server ssh3 dengan sesi tampak kecil karena klien uji memakai berkas program yang sama.

## Kesimpulan

- **CPU saat sesi diam** turun ke hampir nol. Ini perbaikan utama.
- **Memori** praktis tidak berubah.
- **Transfer besar** tidak berubah berarti. ssh3 masih jauh lebih boros CPU daripada OpenSSH.

## Internet: unduh 200 MB dari laptop Windows ke VM

`ssh3 connect -3` (UDP 22, langsung) dibandingkan `ssh.exe` (TCP 22, tanpa kompresi), bergantian, tiga kali. Server di VM masih versi sebelum optimasi.

| Putaran | ssh3, MB/s | SSH2, MB/s | CPU klien ssh3, detik | CPU klien SSH2, detik |
|---|---:|---:|---:|---:|
| 1 | 6,75 | 6,69 | 10,2 | 3,0 |
| 2 | 6,61 | 6,76 | 9,9 | 3,5 |
| 3 | 6,62 | 6,69 | 9,7 | 2,8 |
| Rata-rata | **6,66** | **6,71** | 9,9 | **3,1** |

Semua unduhan utuh. Kecepatan seimbang karena dibatasi jaringan; CPU klien ssh3 sekitar 3 kali lebih besar.
