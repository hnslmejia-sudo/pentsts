#!/usr/bin/env sh
set -eu

version="${PENTSTS_VERSION:-latest}"
install_dir="${PENTSTS_INSTALL_DIR:-$HOME/.local/share/pentsts/app}"

os="$(uname -s)"
arch="$(uname -m)"
case "$os/$arch" in
  Linux/x86_64) target="x86_64-unknown-linux-gnu" ;;
  Linux/aarch64|Linux/arm64) target="aarch64-unknown-linux-gnu" ;;
  Darwin/x86_64) target="x86_64-apple-darwin" ;;
  Darwin/arm64) target="aarch64-apple-darwin" ;;
  *) echo "Plataforma no soportada: $os/$arch" >&2; exit 2 ;;
esac

if [ "$version" = "latest" ]; then
  base="https://github.com/hnslmejia-sudo/pentsts/releases/latest/download"
else
  base="https://github.com/hnslmejia-sudo/pentsts/releases/download/$version"
fi
asset="pentsts-${target}.tar.xz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Descargando pentsts $version para $target (con herramientas incluidas)..."
curl --proto '=https' --tlsv1.2 -LsSf "$base/$asset" -o "$tmp/$asset"
curl --proto '=https' --tlsv1.2 -LsSf "$base/$asset.sha256" -o "$tmp/$asset.sha256"

expected="$(cut -d' ' -f1 "$tmp/$asset.sha256" | tr 'A-F' 'a-f')"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmp/$asset" | cut -d' ' -f1)"
else
  echo "No se encontro sha256sum ni shasum para verificar la descarga." >&2
  exit 1
fi
if [ "$expected" != "$actual" ]; then
  echo "La verificacion SHA256 del paquete fallo." >&2
  exit 1
fi

mkdir -p "$tmp/extract"
tar -xJf "$tmp/$asset" -C "$tmp/extract"
exe="$(find "$tmp/extract" -type f -name pentsts | head -n 1)"
if [ -z "$exe" ] || [ ! -d "$(dirname "$exe")/herramientas/bin" ]; then
  echo "El paquete no contiene pentsts con su carpeta herramientas/bin." >&2
  exit 1
fi
origen="$(dirname "$exe")"
mkdir -p "$(dirname "$install_dir")"
rm -rf "$install_dir"
cp -R "$origen" "$install_dir"
chmod +x "$install_dir/pentsts"

mkdir -p "$HOME/.local/bin"
ln -sf "$install_dir/pentsts" "$HOME/.local/bin/pentsts"
echo ""
echo "Instalado en: $install_dir"
echo "Enlace: $HOME/.local/bin/pentsts"
echo "Asegurate de tener \$HOME/.local/bin en PATH; luego ejecuta: pentsts --version"
