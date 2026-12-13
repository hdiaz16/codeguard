# CodeGuard en Linux

Versión Linux del agente pre-commit. Mismo código Go, misma arquitectura;
las diferencias de plataforma viven en archivos con build tags
(`*_windows.go` / `*_unix.go` / `*_otros.go`), como ya hacía el proyecto.

## Instalar

```sh
tar -xzf codeguard-<version>-linux-amd64.tar.gz
cd codeguard-<version>-linux-amd64
./install.sh            # per-usuario en ~/.local, sin sudo, sin red
codeguard init          # en cada repositorio
```

Desinstalar limpio (usa el manifiesto de instalación):

```sh
./uninstall.sh
```

## Qué cambia respecto a Windows

- IPC hook↔daemon: socket Unix en `$XDG_RUNTIME_DIR` con permisos 0600
  (equivalente al DACL de solo-usuario del named pipe). `CODEGUARD_PIPE`
  sustituye la ruta entera, igual que en Windows.
- Datos per-usuario: `$XDG_DATA_HOME` o `~/.local/share`; config local del
  LLM en `$XDG_CONFIG_HOME` o `~/.config`. Rutas siempre absolutas o nada
  (misma garantía anti repo-hostil que en Windows).
- DPAPI no existe fuera de Windows: fail-closed, jamás secreto en claro.
  La clave de release sigue viviendo en la máquina Windows de release.
- Hooks instalados invocan `codeguard` (sin `.exe`).
- Daemon GUI (Wails): requiere gtk4 + webkitgtk-6.0 en Linux
  (`libgtk-4-dev libwebkitgtk-6.0-dev` en Debian/Ubuntu). El CLI y el
  análisis no lo necesitan.
- Motores externos (gitleaks, semgrep, trivy, etc.): se resuelven por PATH
  o directorio de motores; `codeguard repair` dice qué falta. Sin gitleaks
  la compuerta de secretos es fail-closed y bloquea, igual que en Windows.

## Construir desde fuente

```sh
go build -o codeguard ./cmd/codeguard
sh dist/linux/build-tarball.sh
```

Validación de instaladores (ambos sistemas) en
`.github/workflows/instaladores.yml`.
