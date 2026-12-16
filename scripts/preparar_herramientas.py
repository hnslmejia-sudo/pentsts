#!/usr/bin/env python3
"""Descarga y empaqueta herramientas portables con versiones fijas y SHA256.

Uso:
    python scripts/preparar_herramientas.py --target x86_64-pc-windows-msvc --dest herramientas
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

VERSIONES = {
    "httpx": {
        "version": "1.13.1",
        "tag": "v1.13.1",
        "repo": "projectdiscovery/httpx",
        "formato": "zip",
        "assets": {
            "windows_amd64": ("httpx_1.13.1_windows_amd64.zip", "fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e"),
            "linux_amd64": ("httpx_1.13.1_linux_amd64.zip", "04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866"),
            "linux_arm64": ("httpx_1.13.1_linux_arm64.zip", "b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91"),
            "macos_amd64": ("httpx_1.13.1_macOS_amd64.zip", "bbd19f58af9a77f285a4792a2d45d5931f572616f912b6b213820549f989f337"),
            "macos_arm64": ("httpx_1.13.1_macOS_arm64.zip", "9c4a98da3f6120cd0ad5f996df7830fd3b57378a03c22b718598976b0c88906f"),
        },
    },
    "nuclei": {
        "version": "3.11.1",
        "tag": "v3.11.1",
        "repo": "projectdiscovery/nuclei",
        "formato": "zip",
        "assets": {
            "windows_amd64": ("nuclei_3.11.1_windows_amd64.zip", "bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2"),
            "linux_amd64": ("nuclei_3.11.1_linux_amd64.zip", "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"),
            "linux_arm64": ("nuclei_3.11.1_linux_arm64.zip", "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"),
            "macos_amd64": ("nuclei_3.11.1_macOS_amd64.zip", "75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a"),
            "macos_arm64": ("nuclei_3.11.1_macOS_arm64.zip", "7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0"),
        },
    },
    "katana": {
        "version": "1.9.0",
        "tag": "v1.9.0",
        "repo": "projectdiscovery/katana",
        "formato": "zip",
        "assets": {
            "windows_amd64": ("katana_1.9.0_windows_amd64.zip", "9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd"),
            "linux_amd64": ("katana_1.9.0_linux_amd64.zip", "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"),
            "linux_arm64": ("katana_1.9.0_linux_arm64.zip", "363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db"),
            "macos_amd64": ("katana_1.9.0_macOS_amd64.zip", "a493cdaceb10c4e86a86aec16d74f737ba9c7f8f4a1e67ad86708465c6a3a385"),
            "macos_arm64": ("katana_1.9.0_macOS_arm64.zip", "6e5c8eeb91ae5db71a11f8fb1dac17b3ae08d6b6cbeb1bc90ae014d564f57d3a"),
        },
    },
    "subfinder": {
        "version": "2.17.0",
        "tag": "v2.17.0",
        "repo": "projectdiscovery/subfinder",
        "formato": "zip",
        "assets": {
            "windows_amd64": ("subfinder_2.17.0_windows_amd64.zip", "a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103"),
            "linux_amd64": ("subfinder_2.17.0_linux_amd64.zip", "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37"),
            "linux_arm64": ("subfinder_2.17.0_linux_arm64.zip", "24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190"),
            "macos_amd64": ("subfinder_2.17.0_macOS_amd64.zip", "75bf5990b409c6fd1116c81cd64fbdfd2cfd5bfb1f43542035b42344cb9fdffa"),
            "macos_arm64": ("subfinder_2.17.0_macOS_arm64.zip", "012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b"),
        },
    },
    "ffuf": {
        "version": "2.3.0",
        "tag": "v2.3.0",
        "repo": "ffuf/ffuf",
        "formato": "mixto",
        "assets": {
            "windows_amd64": ("ffuf_2.3.0_windows_amd64.zip", "091c8a22d0c7fbe07d343b3ae2c213dbd37b38a8a2ed40631fcd3128ea1764fb"),
            "linux_amd64": ("ffuf_2.3.0_linux_amd64.tar.gz", "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"),
            "linux_arm64": ("ffuf_2.3.0_linux_arm64.tar.gz", "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8"),
            "macos_amd64": ("ffuf_2.3.0_macOS_amd64.tar.gz", "c1d1a0320b299d2c7f3a62163b336fe861954ea865bab13b9e80f128eb985997"),
            "macos_arm64": ("ffuf_2.3.0_macOS_arm64.tar.gz", "891e6358f7c72c951ce6fcef82a3736e91b34034e95edbd305505c9d31cfff13"),
        },
    },
    "gobuster": {
        "version": "3.8.2",
        "tag": "v3.8.2",
        "repo": "OJ/gobuster",
        "formato": "mixto",
        "assets": {
            "windows_amd64": ("gobuster_Windows_x86_64.zip", "677abe8e56c5455804225ad2264dc6e9981e99673ef3ccd6a2fa2af8a2e92aba"),
            "linux_amd64": ("gobuster_Linux_x86_64.tar.gz", "c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021"),
            "linux_arm64": ("gobuster_Linux_arm64.tar.gz", "84b175ae5ae770efddb3e675b0e24e56ef0f484a0d751beff0b0629e52c7f4da"),
            "macos_amd64": ("gobuster_Darwin_x86_64.tar.gz", "f98ff2425bb1fda031556e1459ee86160a539464274a785cb203524fc8121df3"),
            "macos_arm64": ("gobuster_Darwin_arm64.tar.gz", "dc37fdfcb67db44e90f54db785218e2ed4ba4fe7552979f9032c6cc8df93d94e"),
        },
    },
    "webanalyze": {
        "version": "0.4.6",
        "tag": "v0.4.6",
        "repo": "rverton/webanalyze",
        "formato": "mixto",
        "assets": {
            "windows_amd64": ("webanalyze_Windows_x86_64.zip", "08c4e24636ebcf5a7e7e21af6ab8c1875133a2520f5a987371fafe26bbed1f00"),
            "linux_amd64": ("webanalyze_Linux_x86_64.tar.gz", "edeb0610d4f8045b88391a2ef962968b83657746d36e954dccf70d2734758ed5"),
            "linux_arm64": ("webanalyze_Linux_arm64.tar.gz", "fb480490069bad9fc6f339c731d90ae153c13255a3704aca4aeb3024fac7cb55"),
            "macos_amd64": ("webanalyze_Darwin_x86_64.tar.gz", "7e311e213415c612f3d76d992c3924bd30e0ccfc0d04dae1ce378cc836b2f291"),
            "macos_arm64": ("webanalyze_Darwin_arm64.tar.gz", "e83f9e0dc0af3a5a188a160b5fafca10ffc6489904ce7dab884cde5f52a498fd"),
        },
    },
    "naabu": {
        "version": "2.8.0",
        "tag": "v2.8.0",
        "repo": "projectdiscovery/naabu",
        "formato": "zip",
        "assets": {
            "windows_amd64": ("naabu_2.8.0_windows_amd64.zip", "ac93f42a05882be3c15dd19e367cd0776ca083af5f9ba1777b0b34c225207ef3"),
            "linux_amd64": ("naabu_2.8.0_linux_amd64.zip", "6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7"),
            "linux_arm64": ("naabu_2.8.0_linux_arm64.zip", "855d3d383183ff9d8549f889cfb4c0530882942973d1dfa7a19d34c0345901dc"),
            "macos_amd64": ("naabu_2.8.0_macOS_amd64.zip", "340acac0dfc54e0f6eca9ee371dade2d37bf10c70174807845971081e64f6a1f"),
            "macos_arm64": ("naabu_2.8.0_macOS_arm64.zip", "1dddd4c93416643fcdf7c553cb49bd31c9108d00a391fd2bdfc92e448e081e0e"),
        },
    },
}

TARGETS = {
    "x86_64-pc-windows-msvc": ("windows_amd64", "windows"),
    "x86_64-unknown-linux-gnu": ("linux_amd64", "unix"),
    "x86_64-unknown-linux-musl": ("linux_amd64", "unix"),
    "aarch64-unknown-linux-gnu": ("linux_arm64", "unix"),
    "aarch64-unknown-linux-musl": ("linux_arm64", "unix"),
    "x86_64-apple-darwin": ("macos_amd64", "unix"),
    "aarch64-apple-darwin": ("macos_arm64", "unix"),
}

LISTA_COMUN = """\
admin
administrador
login
logout
dashboard
panel
api
api/v1
api/v2
robots.txt
sitemap.xml
.git/HEAD
.env
env
config
config.json
backup
backups
uploads
upload
images
img
css
js
static
assets
health
healthz
status
metrics
debug
test
tests
dev
staging
old
private
secret
server-status
wp-admin
wp-login.php
phpinfo.php
info.php
readme.txt
README.md
LICENSE
swagger
swagger-ui
swagger.json
openapi.json
graphql
graphiql
actuator
actuator/health
"""


def descargar(url: str, sha256_esperado: str | None) -> bytes:
    print(f"Descargando {url}", flush=True)
    peticion = urllib.request.Request(url, headers={"User-Agent": "pentsts-release-builder"})
    with urllib.request.urlopen(peticion, timeout=180) as respuesta:
        datos = respuesta.read()
    if sha256_esperado:
        real = hashlib.sha256(datos).hexdigest()
        if real.lower() != sha256_esperado.lower():
            raise SystemExit(
                f"SHA256 no coincide para {url}\n  esperado: {sha256_esperado}\n  obtenido: {real}"
            )
    return datos


def extraer_binario(datos: bytes, nombre_archivo: str, herramienta: str, destino: Path) -> None:
    if nombre_archivo.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(datos)) as archivo:
            for miembro in archivo.namelist():
                base = Path(miembro).name.lower()
                if base in (herramienta.lower(), f"{herramienta.lower()}.exe"):
                    contenido = archivo.read(miembro)
                    salida = destino / Path(miembro).name
                    salida.write_bytes(contenido)
                    if os.name != "nt":
                        salida.chmod(salida.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                    return
        raise SystemExit(f"No se encontró el binario {herramienta} dentro de {nombre_archivo}")
    with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as archivo:
        for miembro in archivo.getmembers():
            base = Path(miembro.name).name.lower()
            if miembro.isfile() and base in (herramienta.lower(), f"{herramienta.lower()}.exe"):
                extraido = archivo.extractfile(miembro)
                if extraido is None:
                    continue
                salida = destino / Path(miembro.name).name
                salida.write_bytes(extraido.read())
                if os.name != "nt":
                    salida.chmod(salida.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                return
    raise SystemExit(f"No se encontró el binario {herramienta} dentro de {nombre_archivo}")


def copiar_plantillas(destino: Path) -> None:
    origen = Path(__file__).resolve().parent.parent / "recursos" / "nuclei-templates"
    if not origen.is_dir():
        raise SystemExit(f"No se encontró el directorio de plantillas: {origen}")
    shutil.copytree(origen, destino)


def copiar_tecnologias(destino: Path) -> None:
    origen = Path(__file__).resolve().parent.parent / "recursos" / "technologies.json"
    if not origen.is_file():
        raise SystemExit(f"No se encontró el catálogo de tecnologías: {origen}")
    shutil.copy2(origen, destino)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Triple Rust destino")
    parser.add_argument("--dest", default="herramientas", help="Directorio de salida")
    parser.add_argument(
        "--sin-plantillas",
        action="store_true",
        help="No descarga nuclei-templates (útil para pruebas locales)",
    )
    args = parser.parse_args()

    if args.target not in TARGETS:
        print(f"Target no soportado: {args.target}. Soportados: {', '.join(sorted(TARGETS))}", file=sys.stderr)
        return 2
    plataforma, estilo = TARGETS[args.target]

    destino = Path(args.dest)
    if destino.exists():
        shutil.rmtree(destino)
    bin_dir = destino / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    lineas_version = [f"target={args.target}", f"plataforma={plataforma}"]
    for herramienta, datos_tool in VERSIONES.items():
        nombre_asset, sha = datos_tool["assets"][plataforma]
        url = f"https://github.com/{datos_tool['repo']}/releases/download/{datos_tool['tag']}/{nombre_asset}"
        contenido = descargar(url, sha)
        extraer_binario(contenido, nombre_asset, herramienta, bin_dir)
        lineas_version.append(f"{herramienta}={datos_tool['version']}")
        print(f"  {herramienta} {datos_tool['version']} listo", flush=True)

    if not args.sin_plantillas:
        copiar_plantillas(destino / "nuclei-templates")
        lineas_version.append("nuclei-templates=pentsts-2")
        print("  nuclei-templates curadas listas", flush=True)

    copiar_tecnologias(destino / "technologies.json")
    lineas_version.append("technologies.json=webanalyze-0.4.6")
    print("  technologies.json listo", flush=True)

    wordlists = destino / "wordlists"
    wordlists.mkdir(parents=True, exist_ok=True)
    (wordlists / "common.txt").write_text(LISTA_COMUN, encoding="utf-8")
    (destino / "VERSIONES.txt").write_text("\n".join(lineas_version) + "\n", encoding="utf-8")
    # En Windows el estilo es "windows"; en el resto no se usa, pero se conserva
    # la variable para dejar explícita la plataforma resuelta.
    _ = estilo
    print(f"Herramientas empaquetadas en {destino}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
