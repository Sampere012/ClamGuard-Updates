# ClamGuard-Updates

Espejo **publico** de ClamAV para ClamGuard, pensado para redes donde
`database.clamav.net` o `clamav.net` estan bloqueados o limitados.

## Que publica GitHub Actions

Cada 6 horas (y manualmente con `workflow_dispatch`), `.github/workflows/update-clamav.yml`:

1. Descarga `daily.cvd`, `main.cvd` y `bytecode.cvd` desde los servidores oficiales
   `database.clamav.net` / `db.local.clamav.net` con User-Agent compatible con ClamAV.
2. Verifica la integridad interna de cada CVD (MD5 de la cabecera contra el cuerpo).
3. Publica los `.cvd` en `db/` (accesibles por `raw.githubusercontent.com`) y en el release
   `clamav-db` (respaldo).
4. Consulta el release oficial `Cisco-Talos/clamav` y publica en el release
   `clamav-packages` los paquetes correspondientes a **cada arquitectura**:
   - Windows: `clamav-<ver>.win.x64.msi`, `clamav-<ver>.win.win32.msi`, `clamav-<ver>.win.arm64.msi`
   - Linux: `clamav-<ver>.linux.x86_64.deb`, `clamav-<ver>.linux.aarch64.deb`
   - mas sus firmas `.sig` oficiales.
5. Actualiza `manifest.json` con versiones, tamano, SHA-256 y URLs de todo.

La aplicacion ClamGuard lee `manifest.json`, elige el paquete segun su sistema y
arquitectura (MSI en Windows, DEB en Linux) y descarga las firmas desde GitHub.

## Version.json

`version.json` permite la actualizacion automatica de ClamGuard;
`.github/workflows/publish-app.yml` lo actualiza al crear un tag `v*` o al
ejecutarlo manualmente con el instalador en `installer/`.

## Ejecucion manual

```bash
GH_TOKEN=<token> python3 scripts/mirror_clamav.py
```
