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

# Shared with the Rust encoder test in userspace/filekit/src/lnk.rs.
COMPAT_CASES = [
    ("AXIS Terminal", "/FerNT/System32/terminal", "-l /FerNT", "/FerNT/System32", "/FerNT/Share/Icons/terminal.ico", 0),
    (
        "PowerShell 7 (LTS)",
        "/Program Files/PowerShell/7/pwsh.exe",
        "-NoLogo",
        "/Program Files/PowerShell/7",
        "/FerNT/Share/Icons/powershell.ico",
        0,
    ),
    (
        "Visual Studio Code",
        "/Program Files/VSCode/Code.exe",
        "",
        "/Program Files/VSCode",
        "/Program Files/VSCode/Code.exe",
        3,
    ),
    (
        "Łódź — notatki",
        "/Users/user/Documents/zażółć.txt",
        "",
        "/Users/user/Documents",
        "/FerNT/Share/Icons/program.ico",
        0,
    ),
]


def compat_links() -> list:
    return [
        make_lnk(
            fernt_to_windows(target),
            args,
            fernt_to_windows(workdir),
            name,
            fernt_to_windows(icon),
            index,
        )
        for name, target, args, workdir, icon, index in COMPAT_CASES
    ]


def fernt_to_windows(path: str) -> str:
    if len(path) >= 2 and path[0] in "Cc" and path[1] == ":":
        return path.replace("/", "\\")
    if path.startswith("/"):
        return "C:\\" + path[1:].replace("/", "\\")
    return path


def make_lnk(
    target: str, args: str = "", workdir: str = "", name: str = "", icon: str = "", icon_index: int = 0
) -> bytes:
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
        + struct.pack(
            "<IIQQQIIIHHII", flags, 0x20, 0, 0, 0, 0, icon_index & 0xFFFFFFFF, 1, 0, 0, 0, 0
        )
    )
    assert len(header) == 76, len(header)

    # LinkInfo: VolumeID + local base path (ANSI + Unicode) + empty suffix.
    # The ANSI name is ASCII-only, matching the Rust encoder.
    target_ansi = bytes(b if b < 0x80 else 0x3F for b in target.encode("utf-8")) + b"\x00"
    target_u16 = target.encode("utf-16-le") + b"\x00\x00"
    vol_id = struct.pack("<IIII", 17, 3, 0x12345678, 16) + b"\x00"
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


def resolve_icon(root: str, fields) -> str:
    icon_value = fields.get("Icon", "")
    candidates = []
    if icon_value.startswith("/"):
        candidates.append(icon_value)
    elif icon_value:
        candidates.append("/FerNT/Share/Icons/" + icon_value + ".ico")
    candidates.append("/FerNT/Share/Icons/program.ico")
    for candidate in candidates:
        if candidate and os.path.isfile(os.path.join(root, candidate.lstrip("/"))):
            return candidate
    raise SystemExit("no .ico for {} (run gen-icons.py first)".format(fields.get("Name", "shortcut")))


def write_app_shortcut(root: str, app_path: str, out_dir: str, stem: str) -> bool:
    fields = read_app(app_path)
    if not fields:
        return False
    exec_path = fields["Exec"]
    if not os.path.isfile(os.path.join(root, exec_path.lstrip("/"))):
        return False
    icon_fernt = resolve_icon(root, fields)
    target = fernt_to_windows(exec_path)
    workdir_path = fields.get("WorkDir", "")
    if workdir_path:
        workdir = fernt_to_windows(workdir_path)
    else:
        workdir = target.rsplit("\\", 1)[0] if "\\" in target else ""
    args = fields.get("Args", "")
    icon = fernt_to_windows(icon_fernt)
    data = make_lnk(target, args, workdir, fields["Name"], icon)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, stem + ".lnk")
    with open(out, "wb") as f:
        f.write(data)
    return True


def main() -> None:
    args = sys.argv[1:]
    if args == ["--compat-hex"]:
        for link in compat_links():
            print(link.hex())
        return
    if args == ["--self-test"]:
        assert fernt_to_windows("/FerNT/System32/terminal") == "C:\\FerNT\\System32\\terminal"
        links = compat_links()
        assert len(links) == len(COMPAT_CASES)
        for link in links:
            assert struct.unpack_from("<I", link, 0)[0] == 0x4C
            assert struct.unpack_from("<I", link, len(link) - 4)[0] == 0
        print("gen-shortcuts self-test ok")
        return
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
    if start_menu and os.path.isdir(apps_dir):
        for filename in sorted(os.listdir(apps_dir)):
            if not filename.endswith(".app"):
                continue
            stem = filename[:-4]
            if write_app_shortcut(root, os.path.join(apps_dir, filename), start_menu, stem):
                menu_count += 1
    print("shortcuts: {} desktop, {} start menu".format(desktop_count, menu_count))


if __name__ == "__main__":
    main()
