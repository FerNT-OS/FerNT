#!/bin/bash
# Builds the release artifacts on a Linux host (the release workflow uses
# this): the live ISO, the live USB image and the system tree a live build
# installs, the input of the signed system update. It is the counterpart of
# scripts/build.ps1 -Live -ReleaseTar, which stays the Windows build.
#
#   scripts/build-linux.sh [output dir]      (default: build/release)
#
# FERNT_CHANNEL selects the release channel (canary, dev, beta, preview,
# release; default dev). Output: <out>/fernt-<channel>--live.iso,
# <out>/fernt-<channel>--live-usb.img (release: fernt--live.*), <out>/rootfs.tar.
# Needs: the Rust targets from rust-toolchain.toml, clang (BSD drivers and
# the Windows applications; mingw-w64 import libraries for the latter),
# cpio, zstd, binutils and python3. mkrootfs.sh chowns the tree
# to uid 0, so it runs through sudo unless the script already runs as root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
OUT="${1:-$BUILD/release}"
CARGO="${CARGO:-cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
TARGET="$CARGO_TARGET_DIR"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
cd "$ROOT"

CHANNEL="$(printf '%s' "${FERNT_CHANNEL:-dev}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [ -z "$CHANNEL" ]; then CHANNEL=dev; fi
case "$CHANNEL" in
    canary|dev|beta|preview|release) ;;
    *) echo "unsupported FERNT_CHANNEL '$CHANNEL'; expected canary, dev, beta, preview or release" >&2; exit 2 ;;
esac
export FERNT_CHANNEL="$CHANNEL"
if [ "$CHANNEL" = release ]; then CHANNEL_SUFFIX=""; else CHANNEL_SUFFIX="-$CHANNEL"; fi
iso_name="fernt${CHANNEL_SUFFIX}--live.iso"
usb_name="fernt${CHANNEL_SUFFIX}--live-usb.img"
echo "==> channel: $CHANNEL ($iso_name, $usb_name)"

stage=""
trap 'if [ -n "$stage" ]; then rm -rf "$stage"; fi' EXIT

run() { echo "==> $*"; "$@"; }
as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi }

echo '==> building boot loader (x86_64-unknown-uefi)'
$CARGO build --locked --release -p fernt-uefi-loader --target x86_64-unknown-uefi
echo '==> building kernel (x86_64-unknown-none)'
$CARGO build --locked --release -p fernt-kernel --target x86_64-unknown-none
echo '==> building user programs (x86_64-unknown-none, user code model)'
RUSTFLAGS='-C relocation-model=static -C code-model=small --cfg polyval_force_soft --cfg poly1305_force_soft --cfg aes_force_soft --cfg chacha20_force_soft --cfg curve25519_dalek_backend="serial"' \
    $CARGO build --locked --release --target x86_64-unknown-none --target-dir "$TARGET/user" \
    -p fernt-apps -p fernt-desktop -p fernt-nettools -p fernt-win32 -p fernt-web

install_dirs="init:FerNT/System32 worker:FerNT/System32 probe:FerNT/System32 axis:FerNT/System32 firstboot:FerNT/System32 fetch:FerNT/System32 get:FerNT/System32 fernt-update:FerNT/System32 pkg:FerNT/System32 batteryd:FerNT/System32 i2chidd:FerNT/System32
prism:FerNT/System32 desktop:FerNT/System32 terminal:FerNT/System32 files:FerNT/System32 sysinfo:FerNT/System32
ping:FerNT/System32 net:FerNT/System32 netstat:FerNT/System32 dns:FerNT/System32 nc:FerNT/System32 timesync:FerNT/System32 wifi-watch:FerNT/System32 winrun:FerNT/System32
taskmgr:FerNT/System32 settings:FerNT/System32 setup:FerNT/System32 appstore:FerNT/System32 zen:FerNT/System32 open:FerNT/System32 run-app:FerNT/System32 elevate:FerNT/System32 edit:FerNT/System32"

echo '==> validating user programs'
for entry in $install_dirs; do
    bin="${entry%%:*}"
    $CARGO run -q --locked -p fernt-elf --example inspect -- --user "$TARGET/user/x86_64-unknown-none/release/$bin"
done
kernel="$TARGET/x86_64-unknown-none/release/fernt-kernel"
echo '==> validating kernel image'
$CARGO run -q --locked -p fernt-elf --example inspect -- "$kernel"

esp="$BUILD/esp"
rm -rf "$esp"
mkdir -p "$esp/EFI/BOOT" "$esp/EFI/FERNT" "$esp/EFI/FERNT/BIN"
cp "$TARGET/x86_64-unknown-uefi/release/fernt-uefi-loader.efi" "$esp/EFI/BOOT/BOOTX64.EFI"
cp "$kernel" "$esp/EFI/FERNT/KERNEL.ELF"
cp "$TARGET/user/x86_64-unknown-none/release/init" "$esp/EFI/FERNT/BIN/init"
cp "$TARGET/user/x86_64-unknown-none/release/worker" "$esp/EFI/FERNT/BIN/worker"
cp "$TARGET/user/x86_64-unknown-none/release/probe" "$esp/EFI/FERNT/BIN/probe"
printf 'init.args=desktop live' > "$esp/EFI/FERNT/CMDLINE.TXT"

echo '==> staging the installed system tree'
stage="$(mktemp -d "$BUILD/rootfs-programs.XXXXXX")"
mkdir -p "$stage/FerNT/System32"
python3 scripts/png2osxi.py graphics/assets/wallpaper/fernt-default.png "$BUILD/wallpaper-default.osxi"
mkdir -p "$stage/FerNT/Share/Wallpapers"
cp "$BUILD/wallpaper-default.osxi" "$stage/FerNT/Share/Wallpapers/default.osxi"
mkdir -p "$stage/FerNT/Fonts" "$stage/FerNT/System32" "$stage/ProgramData/FerNT/Registry"
cp graphics/assets/fonts/windows/* "$stage/FerNT/Fonts/"
python3 scripts/gen-system-dlls.py "$stage/FerNT/System32"
python3 scripts/seed-registry.py "$stage/ProgramData/FerNT/Registry/machine.reg"

# Windows applications (PE32+) for /bin/winrun, built with clang + lld and
# the mingw-w64 import libraries; skipped when the toolchain is incomplete.
winapps_libdir=/usr/x86_64-w64-mingw32/lib
if command -v clang >/dev/null && [ -d "$winapps_libdir" ]; then
    echo '==> building Windows applications'
    winapps="$BUILD/winapps"
    mkdir -p "$winapps"
    win_cflags=(--target=x86_64-w64-windows-gnu -fuse-ld=lld -nostdlib -ffreestanding -O2 -Wall -Werror
        -Wl,--dynamicbase -Wl,--high-entropy-va -Wl,--nxcompat -Wl,--no-insert-timestamp -Wl,--build-id=none
        -Wl,--subsystem,windows -Wl,-e,start)
    for spec in textedit:comdlg32,user32,gdi32,kernel32 diskutil:user32,gdi32,kernel32 \
                devmgr:setupapi,user32,gdi32,kernel32 netcenter:iphlpapi,ws2_32,user32,gdi32,kernel32; do
        name="${spec%%:*}"
        source="compatibility/win32/apps/src/$name.c"
        [ -f "$source" ] || continue
        libs=()
        IFS=',' read -r -a lib_names <<< "${spec#*:}"
        for lib in "${lib_names[@]}"; do libs+=("-l$lib"); done
        run clang "${win_cflags[@]}" "$source" "${libs[@]}" -o "$winapps/$name.exe"
    done
    mkdir -p "$stage/Program Files/Apps"
    cp "$winapps"/*.exe "$stage/Program Files/Apps/"
else
    echo '==> clang with mingw-w64 not found: Windows applications not built'
fi

for entry in $install_dirs; do
    bin="${entry%%:*}"
    dir="${entry#*:}"
    cp "$TARGET/user/x86_64-unknown-none/release/$bin" "$stage/$dir/$bin"
done

echo '==> building native PE32+ (.exe) programs'
bash scripts/build-pe.sh "$stage/FerNT/System32"

# The installer's payload: the boot files it writes to the new EFI system
# partition (the kernel is stripped with the tree below).
payload="$stage/FerNT/Share/fernt-setup/esp"
mkdir -p "$payload/EFI/BOOT" "$payload/EFI/FERNT"
cp "$esp/EFI/BOOT/BOOTX64.EFI" "$payload/EFI/BOOT/BOOTX64.EFI"
cp "$esp/EFI/FERNT/KERNEL.ELF" "$payload/EFI/FERNT/KERNEL.ELF"

echo '==> packing the compressed live root, the ISO and the USB image'
live="$BUILD/live"
rm -rf "$live"
mkdir -p "$live/esp/EFI/BOOT" "$live/esp/EFI/FERNT/BIN"
cp "$esp/EFI/BOOT/BOOTX64.EFI" "$live/esp/EFI/BOOT/BOOTX64.EFI"
cp "$esp/EFI/FERNT/CMDLINE.TXT" "$live/esp/EFI/FERNT/CMDLINE.TXT"
cp "$esp/EFI/FERNT/KERNEL.ELF" "$live/esp/EFI/FERNT/KERNEL.ELF"
strip --strip-all "$live/esp/EFI/FERNT/KERNEL.ELF"
as_root env FERNT_CHANNEL="$CHANNEL" bash scripts/mkrootfs.sh "$stage" "$live/esp/EFI/FERNT/BIN/rootfs.z" 0 live
run python3 scripts/mkfat16.py "$live/esp.img" "$live/esp"
run python3 scripts/mkiso.py "$BUILD/$iso_name" "$live/esp.img" "$live/esp"
esp_mib=$(find "$live/esp" -type f -printf '%s\n' |
    python3 -c 'import math, sys; print(max(64, math.ceil(sum(map(int, sys.stdin)) / 1048576 * 1.3) + 16))')
run $CARGO run -q --locked -p fernt-fat --example mkfat32 -- "$live/usb-esp.img" "$esp_mib" FERNT-LIVE "$live/esp"
run $CARGO run -q --locked -p fernt-part --example mkdisk -- "$BUILD/$usb_name" "$((esp_mib + 2))" "esp:$live/usb-esp.img"

echo '==> packing the update tar'
as_root env FERNT_CHANNEL="$CHANNEL" bash scripts/mkrootfs.sh "$stage" "$OUT/rootfs.tar" 0 tar

cp "$BUILD/$iso_name" "$OUT/$iso_name"
cp "$BUILD/$usb_name" "$OUT/$usb_name"
ls -l "$OUT"
