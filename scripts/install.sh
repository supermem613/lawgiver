#!/usr/bin/env sh
# Install the Lawgiver CLI binary from GitHub Releases (defaults to latest).
# Usage:
#   curl -fsSL https://github.com/supermem613/lawgiver/releases/latest/download/install.sh | sh
#   LAWGIVER_VERSION=v0.1.0 sh install.sh
set -eu

REPO="${LAWGIVER_REPO:-supermem613/lawgiver}"
VERSION="${LAWGIVER_VERSION:-${1:-latest}}"
INSTALL_DIR="${LAWGIVER_INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux)  os="linux" ;;
  darwin) os="darwin" ;;
  *) echo "Unsupported OS: $os" >&2; exit 1 ;;
esac

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)  arch="x86_64" ;;
  aarch64|arm64) arch="aarch64" ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  resolved_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  tag="${resolved_url##*/}"
  if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
    echo "Failed to resolve latest release tag for ${REPO}" >&2
    exit 1
  fi
else
  case "$VERSION" in
    v*) tag="$VERSION" ;;
    *)  tag="v$VERSION" ;;
  esac
fi

asset="lawgiver-${os}-${arch}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${tag}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"

expected="$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1; exit }' "${tmp_dir}/checksums.txt")"
if [ -z "$expected" ]; then
  echo "Checksum for ${asset} not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmp_dir}/${asset}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmp_dir}/${asset}" | awk '{ print $1 }')"
else
  echo "Neither sha256sum nor shasum found on PATH" >&2
  exit 1
fi

if [ "$actual" != "$expected" ]; then
  echo "SHA-256 mismatch for ${asset}: expected ${expected}, got ${actual}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${tmp_dir}/${asset}" -C "$tmp_dir"
mv "${tmp_dir}/lawgiver" "${INSTALL_DIR}/lawgiver"
chmod +x "${INSTALL_DIR}/lawgiver"

echo "Installed lawgiver ${tag} to ${INSTALL_DIR}/lawgiver"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH to run 'lawgiver' directly." ;;
esac
