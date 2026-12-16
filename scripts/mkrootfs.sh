#!/bin/bash
# Builds the FerNT root file system tree.
#   mkrootfs.sh <program dir> <output> <size MiB> [archive|live|tar]
# <program dir> holds bin/, usr/bin/ and system/bin/ (any may be empty): the
# user programs installed as /bin/*, /usr/bin/* and /system/bin/* (mode 0755).
# /system also holds the desktop's application entries; /etc the time zone
# and keyboard layout; /home/user a few documents to look at.
# With "archive" (the default) the staging tree is packed as a
# metadata-preserving FerNT archive (mkrootfs-archive.py); the native NTFS
# builder (storage/ntfs/examples/mkntfs.rs) formats and populates the image.
# With "live" the tree is stripped and packed as the compressed live root
# module (mklivefs.py); the test seed is left out because it does not fit
# (and is not needed) in RAM. With "tar" the stripped tree is written as a
# ustar archive (system updates, scripts/release.ps1).
# Runs as root inside WSL so that files belong to root (uid 0) in the image.
# Only a staging directory under /tmp and the output file are written.
set -euo pipefail
BIN="$1"; OUT="$2"; SIZE="$3"; MODE="${4:-archive}"
HERE="$(cd "$(dirname "$0")" && pwd)"
STAGE="$(mktemp -d /tmp/fernt-rootfs.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
R="$STAGE/root"
mkdir -p "$R"/{boot,dev,tmp,run,mnt,bin,usr/bin,etc/fernt,var/log,home/user,fernt-seed,system/bin,system/share/applications}
chmod 1777 "$R/tmp"
chmod 0755 "$R"/{boot,dev,run,mnt,bin,usr,usr/bin,etc,etc/fernt,var,var/log,home,fernt-seed,system,system/bin,system/share,system/share/applications}
# The system version (VERSION, raised by scripts/release.ps1) and where
# installed systems look for updates.
VERSION="$(tr -d ' \r\n' < "$HERE/../VERSION" 2>/dev/null || true)"
printf 'FerNT %s\n' "${VERSION:-0.1.0}" > "$R/etc/fernt-release"
if [ -f "$HERE/update.conf" ]; then
    install -m 0644 "$HERE/update.conf" "$R/etc/fernt/update.conf"
fi
printf 'fernt\n' > "$R/etc/hostname"
for d in bin usr/bin system/bin; do
    if [ -d "$BIN/$d" ]; then
        find "$BIN/$d" -maxdepth 1 -type f -exec install -m 0755 -t "$R/$d/" {} +
    fi
done
# Device firmware (iwm Wi-Fi, Intel Bluetooth), with the licences.
if [ -d "$HERE/../drivers/bsd/firmware" ]; then
    mkdir -p "$R/etc/firmware"
    find "$HERE/../drivers/bsd/firmware" -maxdepth 1 -type f -exec install -m 0644 -t "$R/etc/firmware/" {} +
    chmod 0755 "$R/etc/firmware"
fi
# Desktop wallpapers (OSXI images converted by build.ps1).
if [ -d "$BIN/opt/zen" ]; then
    mkdir -p "$R/opt/zen"
    cp -a "$BIN/opt/zen/." "$R/opt/zen/"
    find "$R/opt/zen" -type d -exec chmod 0755 {} +
    find "$R/opt/zen" -type f -exec chmod 0644 {} +
    chmod 0755 "$R/opt/zen/zen.exe"
fi
# The installer's boot files (live system only).
if [ -d "$BIN/system/share/fernt-setup" ]; then
    mkdir -p "$R/system/share/fernt-setup"
    cp -a "$BIN/system/share/fernt-setup/." "$R/system/share/fernt-setup/"
    find "$R/system/share/fernt-setup" -type d -exec chmod 0755 {} +
    find "$R/system/share/fernt-setup" -type f -exec chmod 0644 {} +
fi
if [ -d "$BIN/opt/apps" ]; then
    mkdir -p "$R/opt/apps"
    find "$BIN/opt/apps" -maxdepth 1 -type f -exec install -m 0755 -t "$R/opt/apps/" {} +
    chmod 0755 "$R/opt" "$R/opt/apps"
fi
# Windows programs (PE32+) for /bin/winrun: test programs and applications.
if [ -d "$BIN/opt/wintests" ]; then
    mkdir -p "$R/opt/wintests"
    find "$BIN/opt/wintests" -maxdepth 1 -type f -exec install -m 0755 -t "$R/opt/wintests/" {} +
    chmod 0755 "$R/opt" "$R/opt/wintests"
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
    find "$BIN/FerNT/System32" -maxdepth 1 -type f -exec install -m 0644 -t "$R/FerNT/System32/" {} +
    chmod 0755 "$R/FerNT" "$R/FerNT/System32"
fi
if [ -f "$BIN/etc/fernt/registry/machine.reg" ]; then
    mkdir -p "$R/etc/fernt/registry"
    install -m 0644 "$BIN/etc/fernt/registry/machine.reg" "$R/etc/fernt/registry/machine.reg"
    chmod 0755 "$R/etc/fernt/registry"
fi
mkdir -p "$R/system/share/wallpapers"
if [ -d "$BIN/system/share/wallpapers" ]; then
    find "$BIN/system/share/wallpapers" -maxdepth 1 -type f -exec install -m 0644 -t "$R/system/share/wallpapers/" {} +
fi
chmod 0755 "$R/system/share/wallpapers"
# Desktop session configuration: POSIX TZ rules (Europe/Warsaw) and the
# keyboard layout PRISM translates keys with (us or pl).
printf 'CET-1CEST,M3.5.0,M10.5.0/3\n' > "$R/etc/TZ"
printf 'us\n' > "$R/etc/fernt/keyboard"
# Applications the launcher offers (only those whose program is installed).
app() { # file name exec icon comment [handles]
    if [ -f "$R$3" ]; then
        printf 'Name=%s\nExec=%s\nIcon=%s\nComment=%s\n' "$2" "$3" "$4" "$5" > "$R/system/share/applications/$1.app"
        # Extensions and kinds Files offers this application for.
        if [ -n "${6:-}" ]; then
            printf 'Handles=%s\n' "$6" >> "$R/system/share/applications/$1.app"
        fi
    fi
}
app 10-terminal "AXIS Terminal" /system/bin/terminal terminal "Run commands in the AXIS shell"
app 20-files "Files" /system/bin/files files "Browse and manage files on every mounted volume"
app 30-sysinfo "System Information" /system/bin/sysinfo info "Version, processor, memory, volumes and processes"
app 40-taskmgr "Task Manager" /system/bin/taskmgr info "Processes, CPU, memory, disk and network performance"
app 50-settings "Settings" /system/bin/settings info "Configure appearance, keyboard, time and networking"
app 55-edit "Text Editor" /system/bin/edit text "Edit text, source files and AXIS scripts" "text,source,ax"
app 60-textedit "Text Editor (Win32)" /opt/apps/textedit.exe info "Edit UTF-8 text with the Win32 application"
app 70-diskutil "Disk Utility" /opt/apps/diskutil.exe info "Mounted volumes and directory usage"
app 80-devmgr "Device Manager" /opt/apps/devmgr.exe info "Devices reported by FerNT"
app 90-netcenter "Network Center" /opt/apps/netcenter.exe info "Network adapters, traffic, ping and DNS"
app 99-filedialogs "File Dialog Tests" /opt/wintests/filedialogs.exe info "Interactive WinAPI dialog regression (test images only)"
if [ -f "$R/opt/zen/zen.exe" ] && [ -f "$R/system/bin/zen" ]; then
    app 95-zen "Zen Browser" /system/bin/zen zen "Browse the web with Zen (default browser)"
    printf '/system/bin/zen\n' > "$R/etc/fernt/default-browser"
    chmod 0644 "$R/etc/fernt/default-browser"
fi
chmod 0644 "$R"/etc/TZ "$R"/etc/fernt/keyboard
find "$R/system/share/applications" -type f -exec chmod 0644 {} +
# The home of the desktop user (uid 1000): a few documents to look at.
mkdir -p "$R/home/user/Documents" "$R/home/user/Scripts" "$R/home/user/Desktop"
if [ "$MODE" = live ]; then
    app 05-setup "Install FerNT" /system/bin/setup apps "Install FerNT on a disk of this computer"
    printf 'fernt-live\n' > "$R/etc/hostname"
fi
for shortcut in 05-setup 10-terminal 20-files 95-zen; do
    if [ -f "$R/system/share/applications/$shortcut.app" ]; then
        cp "$R/system/share/applications/$shortcut.app" "$R/home/user/Desktop/"
    fi
done
cat > "$R/home/user/Documents/Welcome.txt" <<'EOF'
Welcome to FerNT.

This desktop is drawn by PRISM, a compositor running as an ordinary
ring-3 process. Keyboard and mouse reach it through the kernel's own
xHCI USB host controller driver and USB HID drivers.

Try: open AXIS Terminal from the launcher (or press Super) and type
help, ls -l /, ps or print("Hello", 6 * 7).
EOF
cat > "$R/home/user/Scripts/hello.ax" <<'EOF'
# An AXIS script: run it with  axis Scripts/hello.ax
name = "FerNT"
answer = 6 * 7
print("Hello from", name, "- the answer is", answer)
uname
EOF
chmod 0644 "$R/home/user/Documents/Welcome.txt" "$R/home/user/Scripts/hello.ax"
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
chown -R 1000:1000 "$R/home/user"
# The Wi-Fi network to join (read by the kernel): owned by the desktop
# user, who sets it with `wifi connect`; private because it holds the key.
: > "$R/etc/fernt/wifi.conf"
chown 1000:1000 "$R/etc/fernt/wifi.conf"
chmod 0600 "$R/etc/fernt/wifi.conf"
# System settings (Settings app): writable by the administrators group
# (gid 27, "sudo"), the desktop user's primary group.
chgrp 27 "$R/etc/fernt" "$R/etc/TZ" "$R/etc/hostname" "$R/etc/fernt/keyboard"
chmod 0775 "$R/etc/fernt"
chmod 0664 "$R/etc/TZ" "$R/etc/hostname" "$R/etc/fernt/keyboard"
chmod 0750 "$R/home/user"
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
    exit 0
fi
rm -f "$OUT"
python3 "$HERE/mkrootfs-archive.py" "$R" "$OUT"
chmod 0644 "$OUT"
echo "$OUT: FerNT rootfs archive, $(find "$R" | wc -l) entries"
