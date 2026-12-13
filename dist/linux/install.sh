#!/bin/sh
# CodeGuard para Linux — instalador per-usuario, sin sudo, sin red.
# Instala en ~/.local (o $CODEGUARD_PREFIX): bin/codeguard + manifiesto.
# Idempotente. Desinstalar: uninstall.sh (usa el manifiesto, deja limpio).
set -eu
PREFIX="${CODEGUARD_PREFIX:-$HOME/.local}"
SRC_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BIN_SRC="$SRC_DIR/codeguard"
[ -f "$BIN_SRC" ] || BIN_SRC="$SRC_DIR/../../codeguard"
[ -f "$BIN_SRC" ] || { echo "No se encontró el binario codeguard junto al instalador." >&2; exit 1; }
mkdir -p "$PREFIX/bin" "$PREFIX/share/codeguard"
install -m 0755 "$BIN_SRC" "$PREFIX/bin/codeguard"
# Manifiesto: todo lo que instalamos, para desinstalar sin dejar residuos.
{
  echo "$PREFIX/bin/codeguard"
  echo "$PREFIX/share/codeguard/manifest.txt"
} > "$PREFIX/share/codeguard/manifest.txt"
# Rulepacks si viajan en el tarball
if [ -d "$SRC_DIR/rulepacks" ]; then
  mkdir -p "$PREFIX/share/codeguard/rulepacks"
  cp -R "$SRC_DIR/rulepacks/." "$PREFIX/share/codeguard/rulepacks/"
  find "$PREFIX/share/codeguard/rulepacks" -type f >> "$PREFIX/share/codeguard/manifest.txt"
fi
echo "CodeGuard instalado en $PREFIX/bin/codeguard"
case ":$PATH:" in *":$PREFIX/bin:"*) ;; *) echo "Agrega $PREFIX/bin a tu PATH.";; esac
echo "Siguiente paso, en cada repositorio: codeguard init"
