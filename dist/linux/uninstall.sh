#!/bin/sh
# Desinstala CodeGuard usando el manifiesto: borra solo lo instalado.
set -eu
PREFIX="${CODEGUARD_PREFIX:-$HOME/.local}"
MANIFEST="$PREFIX/share/codeguard/manifest.txt"
if [ -f "$MANIFEST" ]; then
  while IFS= read -r f; do [ -n "$f" ] && rm -f "$f"; done < "$MANIFEST"
fi
rm -rf "$PREFIX/share/codeguard"
echo "CodeGuard desinstalado. Sin residuos en $PREFIX."
