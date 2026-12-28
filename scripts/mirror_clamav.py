#!/usr/bin/env python3
"""Sincroniza el espejo publico de ClamAV para ClamGuard (se ejecuta en GitHub Actions).

Fuentes oficiales:
  - Firmas: https://database.clamav.net/{daily,main,bytecode}.cvd
  - Paquetes: https://github.com/Cisco-Talos/clamav/releases/latest

Publica en este repositorio:
  - db/*.cvd         (descarga directa via raw.githubusercontent.com)
  - manifest.json    (indice con versiones, sha256, tamaños y URLs)
  - Release clamav-packages: .msi (Windows x64/x86/arm64) y .deb (Linux x86_64/aarch64) + .sig
  - Release clamav-db: copia de respaldo de los .cvd

La arquitectura de destino NO se adivina: se publican todas y la app elige
la correcta segun su sistema (msi en Windows, deb en Linux).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(ROOT, "db")
MANIFEST_PATH = os.path.join(ROOT, "manifest.json")
REPO = os.environ.get("GITHUB_REPOSITORY", "Sampere012/ClamGuard-Updates")
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}/main"
RELEASE_API = "https://api.github.com/repos/" + REPO + "/releases"
OFFICIAL_RELEASES_API = "https://api.github.com/repos/Cisco-Talos/clamav/releases/latest"
UA = "ClamWin/0.103.0"
TIMEOUT = 60
CHUNK = 1024 * 256

CVD_FILES = ("daily.cvd", "main.cvd", "bytecode.cvd")
GIT_MAX_BYTES = 95 * 1024 * 1024  # raw.githubusercontent.com limita archivos a 100 MB

PACKAGE_ASSETS = [
    ("win_x64_msi", "win.x64.msi"),
    ("win_x86_msi", "win.win32.msi"),
    ("win_arm64_msi", "win.arm64.msi"),
    ("linux_x86_64_deb", "linux.x86_64.deb"),
    ("linux_aarch64_deb", "linux.aarch64.deb"),
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: str, retries: int = 3, ua: str = UA) -> None:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": ua})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp, open(dest, "wb") as fh:
                while True:
                    chunk = resp.read(CHUNK)
                    if not chunk:
                        break
                    fh.write(chunk)
            return
        except Exception as exc:  # noqa: BLE001
            last = exc
            if attempt + 1 < retries:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"No se pudo descargar {url}: {last}")


def verify_cvd(path: str) -> dict:
    """Verifica la integridad interna del CVD (MD5 del cuerpo contra la cabecera)."""
    with open(path, "rb") as fh:
        header = fh.read(512)
        body_hash = hashlib.md5()
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            body_hash.update(chunk)
    fields = header.decode("latin-1", "replace").split("\n", 1)[0].strip().split(":")
    if len(fields) < 6 or fields[0] != "ClamAV-VDB":
        raise ValueError(f"Cabecera CVD invalida en {path}")
    expected = fields[5].strip().lower()
    actual = body_hash.hexdigest()
    if expected != actual:
        raise ValueError(f"MD5 CVD no coincide en {path}: {expected} != {actual}")
    return {"built": fields[1], "version": fields[2], "signatures": fields[3], "md5": expected}


def api_json(url: str, token: str, method: str = "GET", payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "ClamGuard-Mirror/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        raw = resp.read()
    return json.loads(raw) if raw else {}


def gh(*args: str) -> str:
    return subprocess.check_output(["gh", *args], text=True).strip()


def get_or_create_release(tag: str, name: str, token: str) -> dict:
    try:
        return api_json(RELEASE_API + "/tags/" + tag, token)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    return api_json(RELEASE_API, token, "POST", {"tag_name": tag, "name": name, "draft": False, "prerelease": False})


def sync_release_assets(release: dict, wanted: list[str], workdir: str, token: str) -> dict:
    """Sube/borra assets para que el release contenga exactamente `wanted`."""
    existing = {a["name"]: a for a in release.get("assets", [])}
    for name, asset in list(existing.items()):
        if name not in wanted:
            api_json(f"https://api.github.com/repos/{REPO}/releases/assets/{asset['id']}", token, "DELETE")
            existing.pop(name, None)
    to_upload = []
    for name in wanted:
        path = os.path.join(workdir, name)
        if name in existing and int(existing[name]["size"]) == os.path.getsize(path):
            continue
        to_upload.append(path)
    if to_upload:
        tag = release["tag_name"]
        subprocess.check_call(
            ["gh", "release", "upload", tag, "--clobber", "--repo", REPO, *to_upload],
            env={**os.environ, "GH_TOKEN": token},
        )
        for p in to_upload:
            print(f"Publicado en release: {os.path.basename(p)} ({os.path.getsize(p)} bytes)")
    fresh = api_json(RELEASE_API + "/tags/" + release["tag_name"], token)
    return {a["name"]: a["browser_download_url"] for a in fresh.get("assets", [])}


def load_manifest() -> dict:
    if os.path.isfile(MANIFEST_PATH):
        try:
            with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except ValueError:
            pass
    return {"schema": 1, "updated": "", "database": {}, "packages": {}, "official_clamav_version": ""}


def sync_databases(manifest: dict, token: str, tmp: str) -> bool:
    """Descarga los CVD oficiales, verifica MD5 y publica en db/ + release."""
    os.makedirs(DB_DIR, exist_ok=True)
    hosts = ["https://database.clamav.net", "https://db.local.clamav.net"]
    changed = False
    release_tag = "clamav-db"
    release = get_or_create_release(release_tag, "ClamAV database (espejo ClamGuard)", token)
    release_files = []

    for name in CVD_FILES:
        local = os.path.join(DB_DIR, name)
        tmp_file = os.path.join(tmp, name)
        last_err = None
        for host in hosts:
            try:
                download(f"{host}/{name}", tmp_file)
                info = verify_cvd(tmp_file)
                break
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                print(f"Fallo {host}/{name}: {exc}")
        else:
            # conservar la copia local si ya existia
            if os.path.isfile(local):
                print(f"Manteniendo {name} local (no se pudo actualizar: {last_err})")
                info = verify_cvd(local)
                tmp_file = local
            else:
                raise RuntimeError(f"No se pudo obtener {name}: {last_err}")

        old_sha = sha256_file(local) if os.path.isfile(local) else ""
        new_sha = sha256_file(tmp_file)
        size = os.path.getsize(tmp_file)
        if new_sha != old_sha:
            os.replace(tmp_file, local)
            changed = True
            print(f"Actualizado {name}: version {info['version']} ({size} bytes)")

        # raw si cabe en el limite de GitHub; si no, solo release
        use_raw = size <= GIT_MAX_BYTES
        url = f"{RAW_BASE}/db/{name}" if use_raw else ""
        manifest["database"][name] = {
            "version": info["version"],
            "built": info["built"],
            "signatures": info["signatures"],
            "size": size,
            "sha256": new_sha,
            "md5": info["md5"],
            "url": url,
        }
        release_files.append(name)
        # copiar a carpeta del release
        rel_dir = os.path.join(tmp, "reldb")
        os.makedirs(rel_dir, exist_ok=True)
        rel_path = os.path.join(rel_dir, name)
        if not os.path.isfile(rel_path) or sha256_file(rel_path) != new_sha:
            with open(local, "rb") as src, open(rel_path, "wb") as dst:
                dst.write(src.read())

    urls = sync_release_assets(release, release_files, os.path.join(tmp, "reldb"), token)
    for name, url in urls.items():
        if not manifest["database"][name].get("url"):
            manifest["database"][name]["url"] = url
        manifest["database"][name]["release_url"] = url
    return changed


def sync_packages(manifest: dict, token: str, tmp: str) -> bool:
    """Sincroniza los .msi/.deb oficiales segun la arquitectura del release oficial."""
    official = api_json(OFFICIAL_RELEASES_API, token)
    tag = str(official.get("tag_name", ""))
    match = re.search(r"(\d+(?:\.\d+)+)", tag)
    version = match.group(1) if match else ""
    if not version:
        raise RuntimeError("No se pudo leer la ultima version oficial de ClamAV")
    assets = {a["name"]: a for a in official.get("assets", [])}
    prefix = f"clamav-{version}."
    wanted_names = []
    wanted_files = []
    for key, suffix in PACKAGE_ASSETS:
        for base in (prefix + suffix, prefix + suffix + ".sig"):
            if base not in assets:
                print(f"Aviso: el release oficial no incluye {base}")
                continue
            path = os.path.join(tmp, "packages", base)
            if not os.path.isfile(path) or os.path.getsize(path) != int(assets[base]["size"]):
                download(assets[base]["browser_download_url"], path)
            wanted_names.append(base)
            wanted_files.append(base)
            entry = manifest.setdefault("packages", {}).setdefault(key, {})
            if base.endswith(".sig"):
                entry["signature_name"] = base
                entry["signature_url"] = ""
            else:
                entry["official_name"] = base
                entry.update({
                    "version": version,
                    "size": os.path.getsize(path),
                    "sha256": sha256_file(path),
                    "official_url": assets[base]["browser_download_url"],
                })
    release = get_or_create_release("clamav-packages", f"ClamAV {version} - paquetes oficiales (Windows MSI / Linux DEB)", token)
    urls = sync_release_assets(release, wanted_names, os.path.join(tmp, "packages"), token)
    for name, url in urls.items():
        for key in manifest.get("packages", {}).values():
            if key.get("official_name") == name:
                key["url"] = url
            elif key.get("signature_name") == name:
                key["signature_url"] = url
    changed = manifest.get("official_clamav_version") != version
    manifest["official_clamav_version"] = version
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", default=os.environ.get("GH_TOKEN", ""))
    args = ap.parse_args()
    token = args.token
    if not token:
        raise SystemExit("Falta GH_TOKEN")
    tmp = os.path.join(ROOT, ".work")
    os.makedirs(tmp, exist_ok=True)
    manifest = load_manifest()
    db_changed = sync_databases(manifest, token, tmp)
    pkg_changed = sync_packages(manifest, token, tmp)
    manifest["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(MANIFEST_PATH, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"LISTO: db_changed={db_changed} pkg_changed={pkg_changed} clamav={manifest['official_clamav_version']}")


if __name__ == "__main__":
    main()
