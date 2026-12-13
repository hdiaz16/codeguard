#!/bin/sh
# Construye codeguard-linux-amd64.tar.gz desde el código fuente.
set -eu
cd "$(dirname "$0")/../.."
VERSION="${VERSION:-dev}"
OUT="dist/codeguard-${VERSION}-linux-amd64"
rm -rf "$OUT" && mkdir -p "$OUT"
CGO_ENABLED=0 go build -trimpath -o "$OUT/codeguard" ./cmd/codeguard
cp dist/linux/install.sh dist/linux/uninstall.sh "$OUT/"
cp -R rulepacks "$OUT/" 2>/dev/null || true
tar --owner=0 --group=0 --numeric-owner -czf "$OUT.tar.gz" -C dist "$(basename "$OUT")"
sha256sum "$OUT.tar.gz" > "$OUT.tar.gz.sha256"
echo "$OUT.tar.gz"
