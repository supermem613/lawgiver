#!/usr/bin/env bash
set -euo pipefail

export CI=true SOURCE_DATE_EPOCH=0
CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-target}")
export CARGO_TARGET_DIR
export RUSTFLAGS="-C debuginfo=0 -C strip=symbols -C linker=rust-lld -C linker-flavor=ld64.lld -C link-arg=-no_uuid"
zig_dir=$(python3 -c 'import pathlib, ziglang; print(pathlib.Path(ziglang.__file__).parent)')
export PATH="$zig_dir:$PATH"

mkdir -p dist
for arch in aarch64 x86_64; do
  target="$arch-apple-darwin"
  case "$arch" in
    aarch64) export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
    x86_64) export MACOSX_DEPLOYMENT_TARGET=10.12 ;;
  esac

  # Zig compiles the C dependencies. Rust's LLD avoids Zig's random Mach-O UUID.
  # Darwin provides libc and libm through libSystem. cargo-zigbuild supplies iconv.
  export SDKROOT="$CARGO_TARGET_DIR/$target/sysroot"
  mkdir -p "$SDKROOT/usr/lib"
  for name in System c m; do
    ln -sf "$zig_dir/lib/libc/darwin/libSystem.tbd" "$SDKROOT/usr/lib/lib$name.tbd"
  done
  release="$CARGO_TARGET_DIR/$target/release"
  for name in iconv charset charset.1; do
    ln -sf "$release/deps/lib$name.tbd" "$SDKROOT/usr/lib/lib$name.tbd"
  done

  cargo zigbuild --release --locked --target "$target" -p lawgiver-cli
  python3 - "$release/lawgiver" "dist/lawgiver-darwin-$arch.tar.gz" <<'PY'
import gzip, io, pathlib, sys, tarfile

data = pathlib.Path(sys.argv[1]).read_bytes()
with open(sys.argv[2], "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|") as archive:
            info = tarfile.TarInfo(name="lawgiver")
            info.size = len(data)
            info.mode = 0o755
            archive.addfile(info, io.BytesIO(data))
PY
done
