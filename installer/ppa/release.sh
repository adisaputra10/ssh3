#!/bin/sh
# Satu perintah rilis: bangun source package bertanda tangan lalu unggah ke PPA.
# Pemakaian: sh installer/ppa/release.sh VERSI SERI      (mis. 0.1.0 noble)
# Variabel bawaan bisa diganti: PPA, KEY, DEBFULLNAME, DEBEMAIL, BUILD.
set -e
VERSION="${1:?versi}"
SERIES="${2:?seri}"
GPG_TTY="$(tty)"; export GPG_TTY
export PATH="/usr/lib/go-1.26/bin:$PATH"   # go 1.26 hanya perantara; toolchain 1.27 diunduh otomatis untuk vendor
export DEBFULLNAME="${DEBFULLNAME:-Adi}"
export DEBEMAIL="${DEBEMAIL:-adisaputra.id@gmail.com}"
KEY="${KEY:-1FBCF8922173FBCC056AA01AA270D125E18BF08C}"
PPA="${PPA:-ppa:adisaputra10/ssh3}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/dist/ppa"
rm -rf "$OUT"
OUT="$OUT" sh "$ROOT/installer/ppa/build-source.sh" "$VERSION" "$SERIES" "$KEY"
CH="$OUT/ssh3_${VERSION}-1~${SERIES}${BUILD:-1}_source.changes"
echo
echo "Mengunggah $CH ke $PPA"
dput "$PPA" "$CH"
echo "Selesai. Pantau build di https://launchpad.net/~adisaputra10/+archive/ubuntu/ssh3/+packages"
