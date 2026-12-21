# Installer ssh3

Hasil build ada di `dist/`.

## Windows: `ssh3-setup-<versi>-windows-amd64.exe`

Tanpa hak admin. Dipasang per pengguna di `%LOCALAPPDATA%\Programs\ssh3`.

```powershell
.\ssh3-setup-0.1.0-windows-amd64.exe                  # interaktif
.\ssh3-setup-0.1.0-windows-amd64.exe --silent         # tanpa pertanyaan
.\ssh3-setup-0.1.0-windows-amd64.exe --daemon yes     # jalankan `ssh3 daemon` otomatis saat login
.\ssh3-setup-0.1.0-windows-amd64.exe --dir D:\alat\ssh3 --no-path
```

Yang dilakukan: menyalin `ssh3.exe` dan `ssh3-uninstall.exe`, menambahkan folder ke PATH pengguna,
mendaftarkan entri di Settings > Apps, dan (bila diminta) membuat tugas terjadwal `ssh3-daemon`
(saat login, tanpa jendela) yang menjalankan `ssh3 daemon` dengan `%APPDATA%\ssh3\daemon.yaml`.
Pasang ulang di atas versi lama aman: berkas yang sedang dipakai diganti lewat rename.

Hapus: Settings > Apps > ssh3, atau `ssh3-uninstall.exe --uninstall`. Config dan kunci di
`%APPDATA%\ssh3` tidak dihapus.

Build: `powershell -File installer\build-windows.ps1 -Version 0.1.0`

## Ubuntu / Debian: `ssh3_<versi>_<amd64|arm64>.deb`

```bash
sudo apt install ./ssh3_0.1.0_amd64.deb      # atau: sudo dpkg -i ...
ssh3 keygen && ssh3 version
```

Isi paket: `/usr/bin/ssh3`, `/usr/lib/systemd/system/ssh3.service`,
`/usr/share/doc/ssh3/config.example.yaml`. Layanan tidak diaktifkan otomatis. Untuk server, relay,
atau agent:

```bash
sudo cp /usr/share/doc/ssh3/config.example.yaml /etc/ssh3/config.yaml   # lalu sesuaikan
sudo systemctl enable --now ssh3
```

Layanan hanya jalan bila `/etc/ssh3/config.yaml` ada. `apt remove` dan `purge` tidak menghapus
`/etc/ssh3` (kunci host, `authorized_keys`, config). Upgrade me-restart layanan bila sedang aktif.

Build (di Linux atau WSL; perlu `dpkg-deb`, `fakeroot`, dan `go` atau `SSH3_BIN`):
`installer/build-deb.sh 0.1.0 amd64`
