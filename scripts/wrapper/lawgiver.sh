#!/usr/bin/env sh
# POSIX Lawgiver bootstrap wrapper (Linux/macOS).
# Uses local `lawgiver` on PATH when present; otherwise downloads and caches the GitHub Release binary (defaults to latest).
set -eu

if [ -n "${LAWGIVER_BIN:-}" ]; then
  exec "$LAWGIVER_BIN" "$@"
fi

if [ -z "${LAWGIVER_VERSION:-}" ] && command -v lawgiver >/dev/null 2>&1; then
  exec lawgiver "$@"
fi

REPO="${LAWGIVER_REPO:-supermem613/lawgiver}"
REQUESTED="${LAWGIVER_VERSION:-}"
if [ -z "$REQUESTED" ] && [ -f ".lawgiver/version" ]; then
  REQUESTED="$(tr -d '[:space:]' < .lawgiver/version)"
fi
REQUESTED="${REQUESTED:-latest}"

CACHE_ROOT="${HOME}/.lawgiver/bin"
mkdir -p "$CACHE_ROOT"

if [ "$REQUESTED" = "latest" ]; then
  LATEST_FILE="${CACHE_ROOT}/latest.txt"
  TAG=""
  if [ -f "$LATEST_FILE" ] && [ -n "$(find "$LATEST_FILE" -mmin -1440 2>/dev/null || true)" ]; then
    TAG="$(tr -d '[:space:]' < "$LATEST_FILE")"
  fi
  if [ -z "$TAG" ]; then
    resolved_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    TAG="${resolved_url##*/}"
    printf '%s\n' "$TAG" > "$LATEST_FILE"
  fi
else
  case "$REQUESTED" in
    v*) TAG="$REQUESTED" ;;
    *)  TAG="v$REQUESTED" ;;
  esac
fi

BIN="${CACHE_ROOT}/${TAG}/lawgiver"
if [ ! -x "$BIN" ]; then
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64)  arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
  esac

  asset="lawgiver-${os}-${arch}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${TAG}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT

  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"

  expected="$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1; exit }' "${tmp_dir}/checksums.txt")"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${tmp_dir}/${asset}" | awk '{ print $1 }')"
  else
    actual="$(shasum -a 256 "${tmp_dir}/${asset}" | awk '{ print $1 }')"
  fi
  if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
    echo "SHA-256 verification failed for ${asset}" >&2
    exit 1
  fi

  mkdir -p "${CACHE_ROOT}/${TAG}"
  tar -xzf "${tmp_dir}/${asset}" -C "${CACHE_ROOT}/${TAG}"
  chmod +x "$BIN"
fi

exec "$BIN" "$@"
