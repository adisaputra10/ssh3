#!/bin/sh
# Menyusun source package untuk Launchpad PPA.
#
# Pemakaian:  DEBFULLNAME="Nama Anda" DEBEMAIL=anda@contoh.com \
#             installer/ppa/build-source.sh VERSI SERI [ID_KUNCI_GPG]
# Contoh:     installer/ppa/build-source.sh 0.1.0 noble ABCD1234
#             -> ssh3_0.1.0-1~noble1_source.changes (siap `dput`)
# Tanpa ID_KUNCI_GPG paket tidak ditandatangani (hanya untuk uji lokal).
# Rilis baru: naikkan VERSI (0.1.1). Unggah ulang versi sama (mis. perbaikan packaging): BUILD=2 -> ssh3_0.1.0-1~noble2.
# Perlu internet (go mod vendor) serta: go, devscripts, debhelper, gnupg.
set -e
VERSION="${1:?versi, mis. 0.1.0}"
SERIES="${2:?seri Ubuntu, mis. noble}"
KEY="$3"
BUILD="${BUILD:-1}"
: "${DEBFULLNAME:?isi DEBFULLNAME}"
: "${DEBEMAIL:?isi DEBEMAIL (harus sama dengan email kunci GPG Anda)}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${OUT:-$ROOT/dist/ppa}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/ssh3-$VERSION"
mkdir -p "$SRC" "$OUT"

# 1. Salin source (tanpa hasil build dan uji berat), lalu vendor dependensi.
( cd "$ROOT" && tar --exclude=./bin --exclude=./dist --exclude=./test --exclude=./.git \
	--exclude=./debian --exclude=./installer --exclude=./bench --exclude='./PRD*' \
	--exclude=./cmd/ssh3-setup -cf - . ) | ( cd "$SRC" && tar xf - )
( cd "$SRC" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go mod vendor )

# 2. Tarball upstream (berisi vendor/).
ORIG="$WORK/ssh3_$VERSION.orig.tar.gz"
( cd "$WORK" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$ORIG" "ssh3-$VERSION" )

# 3. Folder debian/ dengan pemelihara dari DEBFULLNAME/DEBEMAIL.
mkdir -p "$SRC/debian"
cp -r "$ROOT/debian/." "$SRC/debian/"
sed "s|@MAINTAINER@|$DEBFULLNAME <$DEBEMAIL>|" "$ROOT/debian/control.in" > "$SRC/debian/control"
rm -f "$SRC/debian/control.in"
find "$SRC/debian" -type f -exec chmod 644 {} +
chmod 755 "$SRC/debian/rules" "$SRC/debian/ssh3.postinst"
( cd "$SRC" && dch --create --package ssh3 --newversion "$VERSION-1~${SERIES}${BUILD}" \
	--distribution "$SERIES" --urgency medium "Rilis $VERSION." )

# 4. Source package.
if [ -n "$KEY" ]; then
	( cd "$SRC" && debuild -S -d -sa -k"$KEY" )
else
	( cd "$SRC" && debuild -S -d -sa -us -uc )
fi
cp "$WORK"/ssh3_* "$OUT/"
ls -1 "$OUT"/ssh3_*"$VERSION"*
