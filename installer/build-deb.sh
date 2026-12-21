#!/bin/sh
# Menyusun paket Ubuntu/Debian: dist/ssh3_<versi>_<arch>.deb
# Pemakaian (di Linux atau WSL): installer/build-deb.sh [VERSI] [amd64|arm64]
# Perlu: dpkg-deb, fakeroot, dan go (atau isi SSH3_BIN dengan biner linux yang sudah dibuild).
set -e
VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PKG="$TMP/ssh3_${VERSION}_${ARCH}"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/lib/systemd/system" "$PKG/usr/share/doc/ssh3"
cd "$ROOT"
if [ -n "$SSH3_BIN" ]; then
	install -m 755 "$SSH3_BIN" "$PKG/usr/bin/ssh3"
else
	CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "-s -w -X github.com/adisaputra10/ssh3/internal/cli.Version=$VERSION" -o "$PKG/usr/bin/ssh3" ./cmd/ssh3
fi
install -m 644 installer/deb/ssh3.service "$PKG/usr/lib/systemd/system/ssh3.service"
install -m 644 docs/examples/daemon.yaml "$PKG/usr/share/doc/ssh3/config.example.yaml"
install -m 644 LICENSE "$PKG/usr/share/doc/ssh3/copyright"
for s in postinst prerm postrm; do install -m 755 "installer/deb/$s" "$PKG/DEBIAN/$s"; done
SIZE="$(du -sk "$PKG/usr" | awk '{s+=$1} END {print s}')"
cat > "$PKG/DEBIAN/control" <<CTL
Package: ssh3
Version: $VERSION
Architecture: $ARCH
Maintainer: ssh3 <noreply@localhost>
Installed-Size: $SIZE
Section: net
Priority: optional
Homepage: https://github.com/adisaputra10/ssh3
Description: SSH di atas QUIC dengan PQC, relay, dan agent
 Satu biner: klien, server, relay, dan agent. Memakai SSH3 (UDP 22) bila server
 menjawab, otomatis jatuh ke SSH2 (TCP 22) bila tidak. Kunci ML-KEM hybrid.
CTL
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/ssh3_${VERSION}_${ARCH}.deb"
fakeroot dpkg-deb --build -Zgzip "$PKG" "$OUT" >/dev/null
( cd "$ROOT/dist" && sha256sum "ssh3_${VERSION}_${ARCH}.deb" > "ssh3_${VERSION}_${ARCH}.deb.sha256" )
dpkg-deb -I "$OUT" | sed -n 1,12p
echo "$OUT"
