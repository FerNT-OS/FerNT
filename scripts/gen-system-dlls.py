#!/usr/bin/env python3
"""Generate the System32 forwarder DLLs for FerNT's built-in Win32 surface.

Each built-in DLL becomes a small PE32+ DLL with an export directory whose
names and explicit ordinals forward to the hidden width-agnostic backend
`fernt.backend.<dll>` inside winrun. The export list comes from the same
static scan winparity uses (`scripts/winparity.py`), so the PE files and the
built-in tables cannot drift apart. Output is deterministic.

Usage: gen-system-dlls.py [output directory]
"""
from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import winparity  # noqa: E402

IMAGE_BASE = 0x180000000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
HEADERS_SIZE = 0x400


def align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def build_export_blob(dll: str, names: list[str], ordinals: list[int]) -> tuple[bytes, int]:
    names = sorted(names)
    for name in names:
        if not name or "." in name or any(ord(c) < 0x21 or ord(c) > 0x7E for c in name):
            raise SystemExit(f"{dll}: unsupported export name {name!r}")
    explicit = sorted(set(ordinals))
    for ordinal in explicit:
        if not (1 <= ordinal <= 0xFFFF):
            raise SystemExit(f"{dll}: invalid ordinal {ordinal}")
    functions_count = max(explicit[-1] if explicit else 0, len(explicit) + len(names))
    if functions_count + 1 > 0x10000:
        raise SystemExit(f"{dll}: too many functions {functions_count}")
    targets: list[str | None] = [None] * functions_count
    for ordinal in explicit:
        targets[ordinal - 1] = f"fernt.backend.{dll}.#{ordinal}"
    free = (i for i in range(functions_count) if targets[i] is None)
    name_slots = []
    for name in names:
        index = next(free)
        targets[index] = f"fernt.backend.{dll}.{name}"
        name_slots.append(index)

    tables_size = 40 + 4 * functions_count + 4 * len(names) + 2 * len(names)
    strings = bytearray()

    def add_string(text: str) -> int:
        rva = SECTION_RVA + tables_size + len(strings)
        strings.extend(text.encode("ascii"))
        strings.append(0)
        return rva

    dll_name_rva = add_string(dll)
    function_rvas = [0] * functions_count
    for i, target in enumerate(targets):
        if target is not None:
            function_rvas[i] = add_string(target)
    name_rvas = [add_string(name) for name in names]

    eat_rva = SECTION_RVA + 40
    names_rva = eat_rva + 4 * functions_count
    ordinals_rva = names_rva + 4 * len(names)
    dir = struct.pack(
        "<IIHHIIIIIII",
        0,  # Characteristics
        0,  # TimeDateStamp
        0,  # MajorVersion
        0,  # MinorVersion
        dll_name_rva,
        1,  # Base
        functions_count,
        len(names),
        eat_rva,
        names_rva,
        ordinals_rva,
    )
    blob = bytearray(dir)
    blob.extend(struct.pack(f"<{functions_count}I", *function_rvas))
    blob.extend(struct.pack(f"<{len(names)}I", *name_rvas))
    blob.extend(struct.pack(f"<{len(names)}H", *name_slots))
    blob.extend(strings)
    return bytes(blob), len(blob)


def build_pe(dll: str, names: list[str], ordinals: list[int]) -> bytes:
    blob, dir_size = build_export_blob(dll, names, ordinals)
    raw_size = align(len(blob), FILE_ALIGN)
    image_size = align(SECTION_RVA + max(len(blob), raw_size), SECTION_ALIGN)
    hdr = bytearray(HEADERS_SIZE)
    hdr[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", hdr, 0x3C, pe_off)
    hdr[pe_off : pe_off + 4] = b"PE\0\0"
    opt_size = 240
    # AMD64, 1 section, no timestamp, optional header size, DLL | LARGE_ADDRESS_AWARE | EXECUTABLE_IMAGE
    struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x2022)
    opt = pe_off + 24
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<I", hdr, opt + 4, raw_size)  # SizeOfInitializedData
    struct.pack_into("<Q", hdr, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", hdr, opt + 32, SECTION_ALIGN, FILE_ALIGN)
    struct.pack_into("<HH", hdr, opt + 40, 6, 0)  # OS version
    struct.pack_into("<I", hdr, opt + 56, image_size)
    struct.pack_into("<I", hdr, opt + 60, HEADERS_SIZE)
    struct.pack_into("<H", hdr, opt + 68, 3)  # console subsystem (ignored for DLLs)
    struct.pack_into("<HH", hdr, opt + 70, 0x0140, 0)  # DYNAMIC_BASE | NX_COMPAT
    struct.pack_into("<I", hdr, opt + 108, 16)
    struct.pack_into("<II", hdr, opt + 112, SECTION_RVA, dir_size)
    sec = opt + opt_size
    hdr[sec : sec + 8] = b".edata\0\0"
    struct.pack_into("<IIIIIIHHI", hdr, sec + 8, len(blob), SECTION_RVA, raw_size, HEADERS_SIZE, 0, 0, 0, 0, 0x40000040)
    return bytes(hdr) + blob + bytes(raw_size - len(blob))


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "system-dlls")
    os.makedirs(out_dir, exist_ok=True)
    fernt = winparity.FerNT(ROOT)
    for dll, exports in fernt.dlls.items():
        data = build_pe(dll, list(exports.keys()), fernt.ordinals.get(dll, []))
        with open(os.path.join(out_dir, dll), "wb") as f:
            f.write(data)
    print(f"generated {len(fernt.dlls)} System32 DLLs in {out_dir}")


if __name__ == "__main__":
    main()
