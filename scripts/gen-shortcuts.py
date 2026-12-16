#!/usr/bin/env python3
"""Generates standard MS-SHLLINK (.lnk) shortcut files for FerNT images."""
import os
import struct
import sys


def make_lnk(target: str, args: str = "", workdir: str = "", desc: str = "", icon: str = "") -> bytes:
    flags = 0x01 | 0x02 | 0x80  # HasLinkTargetIDList? No: HasLinkInfo (0x02) | IsUnicode (0x80)
    flags = 0x02 | 0x80
    if desc:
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

    # LinkInfo: local base path (ANSI + Unicode)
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
    if desc:
        extra += str_data(desc)
    if workdir:
        extra += str_data(workdir)
    if args:
        extra += str_data(args)
    if icon:
        extra += str_data(icon)

    return header + link_info + extra + struct.pack("<I", 0)


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: gen-shortcuts.py <output dir>...")
    shortcuts = [
        (
            "PowerShell 7 (LTS).lnk",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            "-NoLogo",
            r"C:\Users\Default",
            "PowerShell 7.6.11 LTS",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        ),
        (
            "Task Manager.lnk",
            r"C:\FerNT\System32\taskmgr.exe",
            "",
            r"C:\FerNT\System32",
            "FerNT Task Manager",
            r"C:\FerNT\System32\taskmgr.exe",
        ),
    ]
    for out_dir in sys.argv[1:]:
        os.makedirs(out_dir, exist_ok=True)
        for name, target, args, workdir, desc, icon in shortcuts:
            with open(os.path.join(out_dir, name), "wb") as f:
                f.write(make_lnk(target, args, workdir, desc, icon))


if __name__ == "__main__":
    main()