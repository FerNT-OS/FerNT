#!/bin/bash
# Builds the FerNT root file system tree (NT-like layout).
#   mkrootfs.sh <program dir> <output> <size MiB> [archive|live|tar]
# <program dir> holds FerNT/System32/ (user programs installed as
# /FerNT/System32/*, mode 0755).
# /FerNT/Share holds desktop application entries, wallpapers and setup payload;
# /ProgramData/FerNT holds system config, TZ, keyboard layout and registry;
# /Users/user holds the desktop user's documents.
set -euo pipefail
BIN="$1"; OUT="$2"; SIZE="$3"; MODE="${4:-archive}"
HERE="$(cd "$(dirname "$0")" && pwd)"
STAGE="$(mktemp -d /tmp/fernt-rootfs.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
R="$STAGE/root"
mkdir -p "$R/Program Files" "$R"/{Boot,Device,Temp,Volumes,Windows,ProgramData/FerNT/System,ProgramData/FerNT/Logs,ProgramData/FerNT/Run,ProgramData/FerNT/Registry,Users/user,fernt-seed,FerNT/System32,FerNT/Share/Applications,FerNT/Share/Icons,FerNT/Share/Wallpapers}
chmod 1777 "$R/Temp"
chmod 0755 "$R"/{Boot,Device,Volumes,Windows,"Program Files",ProgramData,ProgramData/FerNT,ProgramData/FerNT/System,ProgramData/FerNT/Logs,ProgramData/FerNT/Run,ProgramData/FerNT/Registry,Users,fernt-seed,FerNT,FerNT/System32,FerNT/Share,FerNT/Share/Applications,FerNT/Share/Wallpapers}
# Application icons for .app entries and .lnk shortcuts.
python3 "$HERE/gen-icons.py" "$R/FerNT/Share/Icons" >/dev/null
chmod 0755 "$R/FerNT/Share/Icons"
chmod 0644 "$R/FerNT/Share/Icons/"*.ico
# The system version (VERSION, raised by scripts/release.ps1) and where
# installed systems look for updates.
VERSION="$(tr -d ' \r\n' < "$HERE/../VERSION" 2>/dev/null || true)"
printf 'FerNT %s\n' "${VERSION:-0.1.0}" > "$R/ProgramData/FerNT/System/fernt-release"
if [ -n "${FERNT_CHANNEL:-}" ] && [ "${FERNT_CHANNEL}" != "release" ]; then
    printf 'url=https://github.com/FerNT-OS/FerNT/releases/download/%s-latest\n' "${FERNT_CHANNEL}" > "$R/ProgramData/FerNT/update.conf"
    chmod 0644 "$R/ProgramData/FerNT/update.conf"
elif [ -f "$HERE/update.conf" ]; then
    install -m 0644 "$HERE/update.conf" "$R/ProgramData/FerNT/update.conf"
fi
printf 'fernt\n' > "$R/ProgramData/FerNT/System/hostname"
if [ -d "$BIN/FerNT/System32" ]; then
    find "$BIN/FerNT/System32" -maxdepth 1 -type f -exec install -m 0755 -t "$R/FerNT/System32/" {} +
fi
# Device firmware (iwm Wi-Fi, Intel Bluetooth), with the licences.
mkdir -p "$R/FerNT/Firmware/amdgpu" "$R/FerNT/Firmware/nvidia/tu102/gr"
if [ -d "$HERE/../drivers/bsd/firmware" ]; then
    find "$HERE/../drivers/bsd/firmware" -maxdepth 1 -type f -exec install -m 0644 -t "$R/FerNT/Firmware/" {} +
fi
chmod 0755 "$R/FerNT/Firmware" "$R/FerNT/Firmware/amdgpu" "$R/FerNT/Firmware/nvidia" "$R/FerNT/Firmware/nvidia/tu102" "$R/FerNT/Firmware/nvidia/tu102/gr"
if [ -d "$HERE/../drivers/gpu/firmware" ]; then
    mkdir -p "$R/FerNT/Firmware"
    cp -a "$HERE/../drivers/gpu/firmware/." "$R/FerNT/Firmware/"
    find "$R/FerNT/Firmware" -type d -exec chmod 0755 {} +
    find "$R/FerNT/Firmware" -type f -exec chmod 0644 {} +
fi
if [ -d "$BIN/Program Files/Zen" ]; then
    mkdir -p "$R/Program Files/Zen"
    cp -a "$BIN/Program Files/Zen/." "$R/Program Files/Zen/"
    find "$R/Program Files/Zen" -type d -exec chmod 0755 {} +
    find "$R/Program Files/Zen" -type f -exec chmod 0644 {} +
    chmod 0755 "$R/Program Files/Zen/zen.exe"
fi
# The installer's boot files (live system only).
if [ -d "$BIN/FerNT/Share/fernt-setup" ]; then
    mkdir -p "$R/FerNT/Share/fernt-setup"
    cp -a "$BIN/FerNT/Share/fernt-setup/." "$R/FerNT/Share/fernt-setup/"
    find "$R/FerNT/Share/fernt-setup" -type d -exec chmod 0755 {} +
    find "$R/FerNT/Share/fernt-setup" -type f -exec chmod 0644 {} +
fi
if [ -d "$BIN/Program Files/Apps" ]; then
    mkdir -p "$R/Program Files/Apps"
    find "$BIN/Program Files/Apps" -maxdepth 1 -type f -exec install -m 0755 -t "$R/Program Files/Apps/" {} +
    chmod 0755 "$R/Program Files" "$R/Program Files/Apps"
fi
# Windows programs (PE32+) for /FerNT/System32/winrun: test programs and applications.
if [ -d "$BIN/Program Files/WinTests" ]; then
    mkdir -p "$R/Program Files/WinTests"
    find "$BIN/Program Files/WinTests" -maxdepth 1 -type f -exec install -m 0755 -t "$R/Program Files/WinTests/" {} +
    chmod 0755 "$R/Program Files" "$R/Program Files/WinTests"
fi
# Fonts for Windows programs (C:\FerNT\Fonts), the System32 forwarder
# DLLs and the initial HKLM hive.
if [ -d "$BIN/FerNT/Fonts" ]; then
    mkdir -p "$R/FerNT/Fonts"
    find "$BIN/FerNT/Fonts" -maxdepth 1 -type f -exec install -m 0644 -t "$R/FerNT/Fonts/" {} +
    chmod 0755 "$R/FerNT" "$R/FerNT/Fonts"
fi
if [ -d "$BIN/FerNT/System32" ]; then
    mkdir -p "$R/FerNT/System32"
    find "$BIN/FerNT/System32" -maxdepth 1 -type f \( -name '*.dll' -o -name '*.drv' \) -exec install -m 0644 -t "$R/FerNT/System32/" {} +
    chmod 0755 "$R/FerNT" "$R/FerNT/System32"
fi
if [ -f "$BIN/ProgramData/FerNT/Registry/machine.reg" ]; then
    mkdir -p "$R/ProgramData/FerNT/Registry"
    install -m 0644 "$BIN/ProgramData/FerNT/Registry/machine.reg" "$R/ProgramData/FerNT/Registry/machine.reg"
    chmod 0755 "$R/ProgramData/FerNT/Registry"
fi
if [ -d "$BIN/FerNT/Share/Wallpapers" ]; then
    find "$BIN/FerNT/Share/Wallpapers" -maxdepth 1 -type f -exec install -m 0644 -t "$R/FerNT/Share/Wallpapers/" {} +
fi
chmod 0755 "$R/FerNT/Share/Wallpapers"
# Desktop session configuration: POSIX TZ rules (Europe/Warsaw) and the
# keyboard layout PRISM translates keys with (us or pl).
printf 'CET-1CEST,M3.5.0,M10.5.0/3\n' > "$R/ProgramData/FerNT/System/TZ"
printf 'us\n' > "$R/ProgramData/FerNT/keyboard"
# Applications the launcher offers (only those whose program is installed).
app() { # file name exec icon comment [handles]
    if [ -f "$R$3" ]; then
        printf 'Name=%s\nExec=%s\nIcon=%s\nComment=%s\n' "$2" "$3" "$4" "$5" > "$R/FerNT/Share/Applications/$1.app"
        # Extensions and kinds Files offers this application for.
        if [ -n "${6:-}" ]; then
            printf 'Handles=%s\n' "$6" >> "$R/FerNT/Share/Applications/$1.app"
        fi
    fi
}
app 10-terminal "AXIS Terminal" /FerNT/System32/terminal terminal "Run commands in the AXIS shell"
app 20-files "Files" /FerNT/System32/files files "Browse and manage files on every mounted volume"
app 25-appstore "App Installer" /FerNT/System32/appstore appstore "Download and install applications (Zen Browser)"
app 30-sysinfo "System Information" /FerNT/System32/sysinfo sysinfo "Version, processor, memory, volumes and processes"
app 40-taskmgr "Task Manager" /FerNT/System32/taskmgr taskmgr "Processes, CPU, memory, disk and network performance"
app 50-settings "Settings" /FerNT/System32/settings settings "Configure appearance, keyboard, time and networking"
app 55-edit "Text Editor" /FerNT/System32/edit textedit "Edit text, source files and AXIS scripts" "text,source,ax"
app 60-textedit "Text Editor (Win32)" "/Program Files/Apps/textedit.exe" textedit "Edit UTF-8 text with the Win32 application"
app 70-diskutil "Disk Utility" "/Program Files/Apps/diskutil.exe" diskutil "Mounted volumes and directory usage"
app 80-devmgr "Device Manager" "/Program Files/Apps/devmgr.exe" devmgr "Devices reported by FerNT"
app 90-netcenter "Network Center" "/Program Files/Apps/netcenter.exe" netcenter "Network adapters, traffic, ping and DNS"
app 99-filedialogs "File Dialog Tests" "/Program Files/WinTests/filedialogs.exe" program "Interactive WinAPI dialog regression (test images only)"
if [ -f "$R/Program Files/Zen/zen.exe" ] && [ -f "$R/FerNT/System32/zen" ]; then
    app 95-zen "Zen Browser" /FerNT/System32/zen zen "Browse the web with Zen (default browser)"
    printf '/FerNT/System32/zen\n' > "$R/ProgramData/FerNT/default-browser"
    chmod 0644 "$R/ProgramData/FerNT/default-browser"
fi
chmod 0644 "$R/ProgramData/FerNT/System/TZ" "$R/ProgramData/FerNT/keyboard"
find "$R/FerNT/Share/Applications" -type f -exec chmod 0644 {} +
# The home of the desktop user (uid 1000): a few documents to look at.
mkdir -p "$R/Users/user/Documents" "$R/Users/user/Scripts" "$R/Users/user/Desktop"
if [ "$MODE" = live ]; then
    app 05-setup "Install FerNT" /FerNT/System32/setup setup "Install FerNT on a disk of this computer"
    printf 'fernt-live\n' > "$R/ProgramData/FerNT/System/hostname"
fi
mkdir -p "$R/ProgramData/Microsoft/Windows/Start Menu/Programs"
python3 "$HERE/gen-shortcuts.py" --root "$R" --desktop "$R/Users/user/Desktop" --start-menu "$R/ProgramData/Microsoft/Windows/Start Menu/Programs" >/dev/null
find "$R/Users/user/Desktop" "$R/ProgramData/Microsoft/Windows/Start Menu" -type f -name '*.lnk' -exec chmod 0644 {} +
chmod 0755 "$R/ProgramData/Microsoft" "$R/ProgramData/Microsoft/Windows" "$R/ProgramData/Microsoft/Windows/Start Menu" "$R/ProgramData/Microsoft/Windows/Start Menu/Programs"
cat > "$R/Users/user/Documents/Welcome.txt" <<'EOF'
Welcome to FerNT.

This desktop is drawn by PRISM, a compositor running as an ordinary
ring-3 process. Keyboard and mouse reach it through the kernel's own
xHCI USB host controller driver and USB HID drivers.

Try: open AXIS Terminal from the launcher (or press Super) and type
help, ls -l /, ps or print("Hello", 6 * 7).
EOF
cat > "$R/Users/user/Scripts/hello.ax" <<'EOF'
# An AXIS script: run it with  axis Scripts/hello.ax
name = "FerNT"
answer = 6 * 7
print("Hello from", name, "- the answer is", answer)
uname
EOF
chmod 0644 "$R/Users/user/Documents/Welcome.txt" "$R/Users/user/Scripts/hello.ax"
# Contents init checks (userspace/apps/src/fs_checks.rs); test images only.
if [ "$MODE" = archive ]; then
    printf 'Hello from the FerNT root file system!\n' > "$R/fernt-seed/hello.txt"
    python3 -c "import sys; sys.stdout.buffer.write(bytes((i*11+3)%253 for i in range(300000)))" > "$R/fernt-seed/pattern.bin"
    ln -s hello.txt "$R/fernt-seed/link"
    printf 'end' | dd of="$R/fernt-seed/sparse.bin" bs=1 seek=$((5*1024*1024*1024)) conv=notrunc status=none
    printf 'root only\n' > "$R/fernt-seed/secret"
    chmod 0600 "$R/fernt-seed/secret"
    chmod 0644 "$R"/fernt-seed/{hello.txt,pattern.bin,sparse.bin}
else
    rmdir "$R/fernt-seed"
fi
chown -R 0:0 "$R"
chown -R 1000:1000 "$R/Users/user"
# The Wi-Fi network to join (read by the kernel): owned by the desktop
# user, who sets it with `wifi connect`; private because it holds the key.
: > "$R/ProgramData/FerNT/wifi.conf"
chown 1000:1000 "$R/ProgramData/FerNT/wifi.conf"
chmod 0600 "$R/ProgramData/FerNT/wifi.conf"
# System settings (Settings app): writable by the administrators group
# (gid 27, "sudo"), the desktop user's primary group.
chgrp 27 "$R/ProgramData/FerNT" "$R/ProgramData/FerNT/System/TZ" "$R/ProgramData/FerNT/System/hostname" "$R/ProgramData/FerNT/keyboard"
chmod 0775 "$R/ProgramData/FerNT"
chmod 0664 "$R/ProgramData/FerNT/System/TZ" "$R/ProgramData/FerNT/System/hostname" "$R/ProgramData/FerNT/keyboard"
chmod 0750 "$R/Users/user"
if [ "$MODE" = live ] || [ "$MODE" = tar ]; then
    # Debug symbols only bloat the RAM root; the programs were validated
    # before installation, and strip keeps the loader's PT_LOAD segments.
    while IFS= read -r -d '' f; do
        if [ "$(od -An -N4 -tx1 "$f" | tr -d ' \n')" = 7f454c46 ]; then strip --strip-all "$f"; fi
    done < <(find "$R" -type f -print0)
    rm -f "$OUT"
    if [ "$MODE" = tar ]; then
        tar --format=ustar --numeric-owner -C "$R" -cf "$OUT" .
        echo "$OUT: $(find "$R" -type f | wc -l) files"
    else
        python3 "$HERE/mklivefs.py" "$R" "$OUT"
    fi
else
    rm -f "$OUT"
    python3 "$HERE/mkrootfs-archive.py" "$R" "$OUT"
fi