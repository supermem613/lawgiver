#!/usr/bin/env bash
set -euo pipefail

export CI=true SOURCE_DATE_EPOCH=0
CARGO_TARGET_DIR=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve())' "${CARGO_TARGET_DIR:-target}")
export CARGO_TARGET_DIR
export RUSTFLAGS="-C debuginfo=0 -C strip=symbols -C link-arg=-Wl,-no_uuid"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"

mkdir -p dist
for arch in aarch64 x86_64; do
  target="$arch-apple-darwin"
  case "$arch" in
    aarch64) export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
    x86_64) export MACOSX_DEPLOYMENT_TARGET=10.12 ;;
  esac

  release="$CARGO_TARGET_DIR/$target/release"
  cargo build --release --locked --target "$target" -p lawgiver-cli -p lawgiver-hook -p lawgiver-mcp
  for bin in lawgiver lawgiver-hook lawgiver-mcp; do
    python3 - "$release/$bin" "dist/$bin-darwin-$arch.tar.gz" "$arch" <<'PY'
import gzip, io, pathlib, struct, sys, tarfile

binary = pathlib.Path(sys.argv[1])
data = binary.read_bytes()
# Require a thin 64-bit Mach-O executable for the requested CPU.
cpu = {"aarch64": 0x0100000C, "x86_64": 0x01000007}[sys.argv[3]]
if struct.unpack_from("<II4xI", data) != (0xFEEDFACF, cpu, 2):
    sys.exit(f"Unexpected Mach-O format or architecture for {sys.argv[3]}")

with open(sys.argv[2], "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|") as archive:
            info = tarfile.TarInfo(name=binary.name)
            info.size = len(data)
            info.mode = 0o755
            archive.addfile(info, io.BytesIO(data))
PY
  done
done
