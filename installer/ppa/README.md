# Menerbitkan ssh3 ke Launchpad PPA

Hasil akhirnya, pengguna Ubuntu cukup menjalankan:

```bash
sudo add-apt-repository ppa:NAMA_LAUNCHPAD/ssh3
sudo apt install ssh3
```

Launchpad membangun paket dari source di server mereka (amd64 dan arm64) tanpa internet. Karena itu
source package berisi `vendor/` (semua dependensi Go), dan Go 1.27 diambil dari PPA lain
(`ppa:longsleep/golang-backports`, paket `golang-1.27-go`).

## Sekali saja (harus Anda lakukan sendiri, butuh akun Anda)

1. Buat akun di https://launchpad.net dan tanda tangani **Ubuntu Code of Conduct** (profil > Code of Conduct).
2. Buat kunci GPG dan unggah ke keyserver Ubuntu:
   ```bash
   gpg --full-generate-key                      # RSA 4096, email = email akun Launchpad
   gpg --list-secret-keys --keyid-format long   # catat ID kunci (16 karakter) dan fingerprint
   gpg --keyserver keyserver.ubuntu.com --send-keys ID_KUNCI
   ```
3. Di Launchpad: profil > OpenPGP keys > masukkan fingerprint. Launchpad mengirim email berisi teks
   terenkripsi; dekripsi dan buka tautannya untuk memverifikasi kunci.
4. Buat PPA: profil > Create a new PPA (nama mis. `ssh3`).
5. Di halaman PPA: **Edit PPA dependencies** > tambahkan `ppa:longsleep/golang-backports` (agar `golang-1.27-go`
   tersedia saat build). Ini wajib; tanpanya build gagal karena Ubuntu 24.04 hanya punya Go 1.26.
6. Di Linux/WSL pasang alat: `sudo apt install devscripts debhelper dput gnupg golang-go`.

## Tiap rilis

```bash
export DEBFULLNAME="Nama Anda"           # harus sama dengan nama di kunci GPG
export DEBEMAIL=anda@contoh.com          # harus sama dengan email di kunci GPG dan akun Launchpad
installer/ppa/build-source.sh 0.1.0 noble ID_KUNCI
dput ppa:NAMA_LAUNCHPAD/ssh3 dist/ppa/ssh3_0.1.0-1~noble1_source.changes
```

Lalu pantau di halaman PPA (Builds): status berubah dari *Needs building* ke *Successfully built*;
paket muncul di apt beberapa menit setelah itu. Email konfirmasi/penolakan dikirim ke `DEBEMAIL`.

Untuk Ubuntu lain, jalankan skrip lagi dengan seri berbeda (mis. `jammy`, `plucky`); satu seri satu unggahan.
Seri harus didukung oleh `longsleep/golang-backports`.

## Memperbarui

PPA menerima versi yang lebih besar dari yang pernah diunggah dan tidak pernah menerima nomor yang sama dua kali.

| Situasi | Perintah |
|---|---|
| Rilis baru | `installer/ppa/build-source.sh 0.1.1 noble ID_KUNCI` (versi `0.1.1-1~noble1`) |
| Perbaikan packaging, versi program sama | `BUILD=2 installer/ppa/build-source.sh 0.1.0 noble ID_KUNCI` (`0.1.0-1~noble2`) |

Pengguna mendapat pembaruan lewat `sudo apt update && sudo apt upgrade`.

## Yang sudah diuji

- Source package lolos `lintian` tanpa peringatan.
- Dari source package itu, `dpkg-buildpackage -b` di container Ubuntu 24.04 bersih (Go dari PPA `longsleep`,
  `GOPROXY=off`, memakai `vendor/`) menghasilkan `ssh3_0.1.0-1~noble1_amd64.deb`; terpasang, `ssh3 version`
  berjalan, dan `dpkg -P` bersih.
- Belum teruji: unggahan sungguhan ke Launchpad (butuh akun dan kunci Anda), build arm64, dan layanan systemd
  di mesin nyata.
