# Estado de CodeGuard

Última actualización: 12 de diciembre de 2026. Versión: 1.0.0-rc4.

## Hecho

- Versión Linux funcionando: socket Unix con permisos 0600 (equivalente al
  named pipe de Windows), datos per-usuario en rutas XDG, normalización de
  rutas para que huellas y baselines coincidan entre sistemas.
- Instalador Linux (tarball + `dist/linux/install.sh` / `uninstall.sh` con
  manifiesto), probado de pies a cabeza en entorno aislado: instalar,
  ejecutar, `init` en repo de prueba, hook pre-commit bloqueando y
  desinstalación limpia sin residuos.
- Windows intacto: compila (`GOOS=windows go build`) y `go vet` limpio en
  ambos sistemas. Instalador Inno Setup revisado; no requirió cambios.
- Workflow `.github/workflows/instaladores.yml` para validar ambos
  instaladores en CI (ubuntu-latest y windows-latest), instalación
  silenciosa y desinstalación limpia.
- Un solo repo y un solo código para Windows y Linux; lo específico de cada
  sistema va aislado con build tags. No separar en repos por plataforma.

## Pendientes

- Subida a GitHub: la rama `linux-port` existe en `hdiaz16/codeguard`, pero
  la app de Muse aún no tiene permiso de escritura sobre ese repositorio
  (403 de integración). Falta agregar el repo a la instalación de la app:
  https://github.com/apps/meta-muse-ai/installations/new
  Con eso se sube el commit y se abre el PR `linux-port` → `master`.
- Suite completa con `-race` en CI (la corrida local es parcial; CI le da
  hasta 60 minutos en Windows).
- Daemon con interfaz gráfica (Wails) en Linux: requiere gtk4/webkitgtk-6.0.
  El CLI funciona sin eso.
- Decisión de Hector: si el repo privado `codeguard-core` recibe lo mismo o
  se fusiona con el público `codeguard` (hoy son casi espejos).
- El `.exe` precompilado no debe vivir en git; va en releases firmados.
- Pendientes de decisión, no ejecutados: congelar orbe y explorador 3D como
  prioridad, sacar `spikes/` y bitácoras del repo, capa LLM solo explicando
  (no bloqueando), detector de dependencias inventadas (slopsquatting) y
  servidor MCP para autoverificación de agentes.
