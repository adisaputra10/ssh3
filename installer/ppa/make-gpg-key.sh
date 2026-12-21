#!/bin/sh
# Membuat kunci GPG untuk Launchpad PPA (RSA 4096, berlaku 2 tahun) dan mengunggahnya ke keyserver Ubuntu.
# Passphrase diminta oleh gpg di terminal ini; jangan dikosongkan.
# Pemakaian: sh installer/ppa/make-gpg-key.sh "Nama Anda" email@anda
set -e
NAME="${1:?nama}"
EMAIL="${2:?email (sama dengan email akun Launchpad)}"
GPG_TTY="$(tty)"; export GPG_TTY
if gpg --list-secret-keys "$EMAIL" >/dev/null 2>&1; then
	echo "Sudah ada kunci untuk $EMAIL, tidak dibuat ulang."
else
	gpg --quick-generate-key "$NAME <$EMAIL>" rsa4096 sign,cert 2y
fi
FPR="$(gpg --list-secret-keys --with-colons "$EMAIL" | awk -F: '/^fpr:/ {print $10; exit}')"
echo
echo "Fingerprint: $FPR"
echo "ID kunci   : $(echo "$FPR" | tail -c 17)"
gpg --keyserver hkps://keyserver.ubuntu.com --send-keys "$FPR"
echo "Kunci publik terunggah ke keyserver.ubuntu.com"
