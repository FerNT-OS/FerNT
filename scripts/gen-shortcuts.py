#!/usr/bin/env python3
"""Generates standard MS-SHLLINK (.lnk) shortcuts for FerNT images.

Each shortcut is built from an installed .app entry (Name, Exec, Icon,
Comment), points at the FerNT program using the Windows C: path form and
stores the matching .ico as its icon location.
"""
import os
import struct
import sys

DESKTOP_STEMS = ["05-setup", "10-terminal", "20-files", "25-appstore", "95-zen"]


def fernt_to_windows(path: str) -> str:
    if len(path) >= 2 and path[0] in "Cc" and path[1] == ":":
        return path.replace("/", "\\")
    if path.startswith("/"):
        return "C:\\" + path[1:].replace("/", "\\")
    return path


def make_lnk(target: str, args: str = "", workdir: str = "", name: str = "", icon: str = "") -> bytes:
    flags = 0x02 | 0x80 | 0x00100000  # HasLinkInfo | IsUnicode | ForceNoLinkTrack
    if name:
        flags |= 0x04
    if workdir:
        flags |= 0x10
    if args:
        flags |= 0x20
    if icon:
        flags |= 0x40

    # ShellLinkHeader: 76 bytes
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    header = (
        struct.pack("<I", 76)
        + clsid
        + struct.pack("<IIQQQIIIHHII", flags, 0x20, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
    )
    assert len(header) == 76, len(header)

    # LinkInfo: VolumeID + local base path (ANSI + Unicode) + empty suffix.
    target_ansi = target.encode("latin-1", "replace") + b"\x00"
    target_u16 = target.encode("utf-16-le") + b"\x00\x00"
    vol_id = struct.pack("<IIIII", 17, 3, 0x12345678, 16, 0) + b"\x00"
    li_hdr_size = 36
    vol_off = li_hdr_size
    base_off = vol_off + len(vol_id)
    common_off = base_off + len(target_ansi)
    base_u_off = common_off + 1
    common_u_off = base_u_off + len(target_u16)
    li_size = common_u_off + 2
    link_info = (
        struct.pack("<IIIIIIIII", li_size, li_hdr_size, 1, vol_off, base_off, 0, common_off, base_u_off, common_u_off)
        + vol_id
        + target_ansi
        + b"\x00"
        + target_u16
        + b"\x00\x00"
    )

    def str_data(s: str) -> bytes:
        u = s.encode("utf-16-le")
        return struct.pack("<H", len(u) // 2) + u

    extra = b""
    if name:
        extra += str_data(name)
    if workdir:
        extra += str_data(workdir)
    if args:
        extra += str_data(args)
    if icon:
        extra += str_data(icon)

    return header + link_info + extra + struct.pack("<I", 0)


def read_app(path: str):
    fields = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip()
    if not fields.get("Name") or not fields.get("Exec", "").startswith("/"):
        return None
    return fields


def write_app_shortcut(root: str, app_path: str, out_dir: str, stem: str) -> bool:
    fields = read_app(app_path)
    if not fields:
        return False
    exec_path = fields["Exec"]
    if not os.path.isfile(os.path.join(root, exec_path.lstrip("/"))):
        return False
    icon_value = fields.get("Icon", "")
    if icon_value.startswith("/"):
        icon_fernt = icon_value
    elif icon_value:
        icon_fernt = "/FerNT/Share/Icons/" + icon_value + ".ico"
    else:
        icon_fernt = ""
    if icon_fernt and not os.path.isfile(os.path.join(root, icon_fernt.lstrip("/"))):
        icon_fernt = ""
    target = fernt_to_windows(exec_path)
    workdir = target.rsplit("\\", 1)[0] if "\\" in target else ""
    icon = fernt_to_windows(icon_fernt) if icon_fernt else ""
    data = make_lnk(target, "", workdir, fields["Name"], icon)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, stem + ".lnk")
    with open(out, "wb") as f:
        f.write(data)
    return True


def main() -> None:
    args = sys.argv[1:]
    root = ""
    desktop = ""
    start_menu = ""
    i = 0
    while i < len(args):
        if args[i] == "--root" and i + 1 < len(args):
            root = args[i + 1]
            i += 2
        elif args[i] == "--desktop" and i + 1 < len(args):
            desktop = args[i + 1]
            i += 2
        elif args[i] == "--start-menu" and i + 1 < len(args):
            start_menu = args[i + 1]
            i += 2
        else:
            raise SystemExit("usage: gen-shortcuts.py --root ROOT [--desktop DIR] [--start-menu DIR]")
    if not root:
        raise SystemExit("usage: gen-shortcuts.py --root ROOT [--desktop DIR] [--start-menu DIR]")
    apps_dir = os.path.join(root, "FerNT/Share/Applications")
    desktop_count = 0
    if desktop:
        for stem in DESKTOP_STEMS:
            app_path = os.path.join(apps_dir, stem + ".app")
            if os.path.isfile(app_path) and write_app_shortcut(root, app_path, desktop, stem):
                desktop_count += 1
    menu_count = 0
    if start_menu:
        for filename in sorted(os.listdir(apps_dir)):
            if not filename.endswith(".app"):
                continue
            stem = filename[:-4]
            if write_app_shortcut(root, os.path.join(apps_dir, filename), start_menu, stem):
                menu_count += 1
    print("shortcuts: {} desktop, {} start menu".format(desktop_count, menu_count))


if __name__ == "__main__":
    main()
