#!/usr/bin/env python3
"""Packs a staged root tree as a metadata-preserving FerNT archive.

The native Rust builder (storage/ntfs/examples/mkntfs.rs) turns the archive
into an NTFS image: paths, types, permission bits, owners, symlink targets and
sparse file extents all survive the trip from WSL or a Linux host.
"""
import os
import stat
import struct
import sys

MAGIC = b"FNTARC1\n"
DIR, FILE, LINK = 0, 1, 2


def walk(root, rel, entries):
    full = os.path.join(root, rel) if rel else root
    for name in sorted(os.listdir(full)):
        child_rel = f"{rel}/{name}" if rel else name
        child_full = os.path.join(full, name)
        st = os.lstat(child_full)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            entries.append((LINK, child_rel, mode, st.st_uid, st.st_gid, 0, os.readlink(child_full)))
        elif stat.S_ISDIR(st.st_mode):
            entries.append((DIR, child_rel, mode, st.st_uid, st.st_gid, 0, ""))
            walk(root, child_rel, entries)
        elif stat.S_ISREG(st.st_mode):
            entries.append((FILE, child_rel, mode, st.st_uid, st.st_gid, st.st_size, ""))
        else:
            raise SystemExit(f"unsupported file type in root tree: {child_full}")


def write_file(out, path, size):
    fd = os.open(path, os.O_RDONLY)
    try:
        pos = 0
        while pos < size:
            try:
                data_start = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError:
                break
            hole_start = os.lseek(fd, data_start, os.SEEK_HOLE)
            end = min(hole_start, size)
            at = data_start
            while at < end:
                want = min(1024 * 1024, end - at)
                buf = os.pread(fd, want, at)
                if not buf:
                    raise SystemExit(f"{path}: unexpected end of file at {at}")
                if any(buf):
                    out.write(struct.pack("<QI", at, len(buf)))
                    out.write(buf)
                at += len(buf)
            pos = end
        out.write(struct.pack("<QI", 0, 0))
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: mkrootfs-archive.py <root dir> <output archive>")
    root, output = sys.argv[1], sys.argv[2]
    entries = []
    walk(root, "", entries)
    tmp = output + ".tmp"
    with open(tmp, "wb") as out:
        out.write(MAGIC)
        out.write(struct.pack("<Q", len(entries)))
        for kind, rel, mode, uid, gid, size, target in entries:
            p = rel.encode("utf-8")
            t = target.encode("utf-8")
            out.write(struct.pack("<B H I I Q I I", kind, mode, uid, gid, size, len(p), len(t)))
            out.write(p)
            out.write(t)
            if kind == FILE and size:
                write_file(out, os.path.join(root, rel), size)
    os.replace(tmp, output)


if __name__ == "__main__":
    main()
