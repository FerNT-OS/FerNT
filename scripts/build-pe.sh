#!/bin/bash
# Builds native FerNT PE32+ (.exe) programs on Linux/WSL using rust-lld and
# Rust's raw-dylib imports (no external mingw-w64 or clang required).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
LIBS="$TARGET/pe-libs"
OUT="${1:-$TARGET/pe-native}"

mkdir -p "$LIBS" "$OUT"
for n in mingw32 mingwex msvcrt kernel32 user32 unwind; do
    if [ ! -f "$LIBS/lib${n}.a" ]; then
        ar rcs "$LIBS/lib${n}.a"
    fi
done

RUSTFLAGS="-C panic=abort -C linker=rust-lld -C linker-flavor=ld.lld -L $LIBS -C link-arg=-m -C link-arg=i386pep -C link-arg=--subsystem -C link-arg=console -C link-arg=-e -C link-arg=mainCRTStartup" \
    cargo build --locked --release -p fernt-pe-native --target x86_64-pc-windows-gnullvm --target-dir "$TARGET/pe"

for exe in "$TARGET/pe/x86_64-pc-windows-gnullvm/release/"*.exe; do
    [ -f "$exe" ] || continue
    cp "$exe" "$OUT/"
    echo "==> built $OUT/$(basename "$exe")"
    cargo run -q --locked -p fernt-pe --example pe-dump -- "$OUT/$(basename "$exe")" > /dev/null
done