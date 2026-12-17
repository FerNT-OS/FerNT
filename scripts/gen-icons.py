#!/usr/bin/env python3
"""Generates the FerNT application icons (.ico) used by .app entries and .lnk shortcuts."""
import math
import os
import struct
import sys

SS = 4


def clamp(v):
    return 0.0 if v < 0.0 else 1.0 if v > 1.0 else v


def mix(a, b, t):
    t = clamp(t)
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(len(a)))


def over(dst, src):
    sr, sg, sb, sa = src
    if sa <= 0:
        return dst
    a = sa / 255.0
    if a >= 1.0:
        return (sr, sg, sb, 255)
    dr, dg, db, da = dst
    da_f = da / 255.0
    out_a = a + da_f * (1.0 - a)
    if out_a <= 0:
        return (0, 0, 0, 0)
    r = (sr * a + dr * da_f * (1.0 - a)) / out_a
    g = (sg * a + dg * da_f * (1.0 - a)) / out_a
    b = (sb * a + db * da_f * (1.0 - a)) / out_a
    return (r, g, b, out_a * 255.0)


def paint(base, color, inside):
    return over(base, color if inside else (0, 0, 0, 0))


def rrect(x, y, x0, y0, x1, y1, r, soft=0.002):
    cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    hw, hh = (x1 - x0) / 2.0 - r, (y1 - y0) / 2.0 - r
    dx = abs(x - cx) - hw
    dy = abs(y - cy) - hh
    out = math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - r
    return out <= soft


def circle(x, y, cx, cy, r, soft=0.002):
    return math.hypot(x - cx, y - cy) <= r + soft


def segment(x, y, ax, ay, bx, by, width):
    vx, vy = bx - ax, by - ay
    wx, wy = x - ax, y - ay
    l2 = vx * vx + vy * vy
    t = 0.0 if l2 == 0 else clamp((wx * vx + wy * vy) / l2)
    px, py = ax + vx * t, ay + vy * t
    return math.hypot(x - px, y - py) <= width / 2.0


def background(base, top, bottom):
    def draw(x, y):
        col = mix(top, bottom, y)
        if rrect(x, y, 0.04, 0.04, 0.96, 0.96, 0.20):
            col = (col[0], col[1], col[2], 255)
        else:
            col = (col[0], col[1], col[2], 0)
        if rrect(x, y, 0.10, 0.06, 0.90, 0.36, 0.14) and rrect(x, y, 0.04, 0.04, 0.96, 0.96, 0.20):
            col = over(col, (255, 255, 255, 22))
        return col
    return draw


def icon_terminal(x, y):
    c = background("t", (38, 50, 72), (12, 16, 26))(x, y)
    if rrect(x, y, 0.08, 0.08, 0.92, 0.92, 0.16):
        c = over(c, (10, 14, 22, 255))
    c = paint(c, (84, 230, 150, 255), segment(x, y, 0.26, 0.38, 0.43, 0.50, 0.085))
    c = paint(c, (84, 230, 150, 255), segment(x, y, 0.43, 0.50, 0.26, 0.62, 0.085))
    c = paint(c, (230, 240, 255, 255), segment(x, y, 0.50, 0.64, 0.72, 0.64, 0.075))
    return c


def icon_powershell(x, y):
    c = background("p", (52, 118, 224), (20, 56, 132))(x, y)
    if rrect(x, y, 0.10, 0.12, 0.90, 0.88, 0.14):
        c = over(c, (13, 34, 82, 255))
    c = paint(c, (245, 250, 255, 255), segment(x, y, 0.26, 0.38, 0.43, 0.50, 0.085))
    c = paint(c, (245, 250, 255, 255), segment(x, y, 0.43, 0.50, 0.26, 0.62, 0.085))
    c = paint(c, (120, 210, 255, 255), segment(x, y, 0.50, 0.64, 0.72, 0.64, 0.075))
    return c


def icon_files(x, y):
    c = background("f", (86, 150, 244), (40, 90, 184))(x, y)
    c = paint(c, (118, 174, 248, 255), rrect(x, y, 0.14, 0.24, 0.52, 0.40, 0.06))
    c = paint(c, (216, 230, 252, 255), rrect(x, y, 0.14, 0.33, 0.86, 0.78, 0.08))
    c = paint(c, (245, 249, 255, 255), rrect(x, y, 0.17, 0.36, 0.83, 0.74, 0.06))
    return c


def icon_appstore(x, y):
    c = background("a", (54, 198, 184), (20, 112, 118))(x, y)
    c = paint(c, (245, 255, 255, 255), rrect(x, y, 0.24, 0.26, 0.76, 0.78, 0.09))
    c = paint(c, (34, 160, 158, 255), rrect(x, y, 0.30, 0.32, 0.70, 0.72, 0.05))
    c = paint(c, (245, 255, 255, 255), segment(x, y, 0.50, 0.34, 0.50, 0.58, 0.085))
    c = paint(c, (245, 255, 255, 255), segment(x, y, 0.39, 0.49, 0.50, 0.61, 0.085))
    c = paint(c, (245, 255, 255, 255), segment(x, y, 0.61, 0.49, 0.50, 0.61, 0.085))
    return c


def icon_sysinfo(x, y):
    c = background("i", (70, 172, 250), (28, 82, 184))(x, y)
    c = paint(c, (245, 251, 255, 255), circle(x, y, 0.50, 0.30, 0.068))
    c = paint(c, (245, 251, 255, 255), rrect(x, y, 0.43, 0.42, 0.57, 0.76, 0.07))
    return c


def icon_taskmgr(x, y):
    c = background("t", (44, 58, 84), (18, 24, 40))(x, y)
    for i, (h, col) in enumerate([(0.28, (84, 230, 150)), (0.42, (80, 190, 250)), (0.22, (250, 196, 80))]):
        x0 = 0.23 + i * 0.20
        c = paint(c, (*col, 255), rrect(x, y, x0, 0.74 - h, x0 + 0.14, 0.74, 0.03))
    c = paint(c, (230, 240, 255, 255), segment(x, y, 0.18, 0.76, 0.82, 0.76, 0.045))
    return c


def icon_settings(x, y):
    c = background("s", (134, 150, 180), (66, 78, 104))(x, y)
    dx, dy = x - 0.50, y - 0.50
    r = math.hypot(dx, dy)
    ang = math.atan2(dy, dx)
    tooth = 0.5 + 0.5 * math.cos(ang * 8.0 + math.pi)
    outer = 0.27 + 0.075 * (1.0 if tooth > 0.35 else 0.0)
    if 0.14 <= r <= outer:
        c = over(c, (240, 246, 255, 255))
    if r <= 0.13:
        c = over(c, (78, 92, 118, 255))
    if r <= 0.065:
        c = over(c, (240, 246, 255, 255))
    return c


def icon_textedit(x, y):
    c = background("t", (96, 136, 232), (44, 70, 160))(x, y)
    c = paint(c, (246, 249, 255, 255), rrect(x, y, 0.25, 0.15, 0.75, 0.85, 0.04))
    c = paint(c, (154, 174, 210, 255), rrect(x, y, 0.57, 0.15, 0.75, 0.33, 0.03))
    for i, w in enumerate([0.30, 0.36, 0.24, 0.32]):
        yy = 0.42 + i * 0.105
        c = paint(c, (112, 134, 178, 255), rrect(x, y, 0.33, yy, 0.33 + w, yy + 0.045, 0.02))
    return c


def icon_vscode(x, y):
    c = background("v", (48, 122, 224), (12, 44, 122))(x, y)
    col = (245, 251, 255, 255)
    c = paint(c, col, segment(x, y, 0.24, 0.32, 0.76, 0.68, 0.12))
    c = paint(c, col, segment(x, y, 0.24, 0.68, 0.76, 0.32, 0.12))
    c = paint(c, (130, 214, 255, 255), segment(x, y, 0.24, 0.32, 0.24, 0.68, 0.11))
    c = paint(c, (130, 214, 255, 255), segment(x, y, 0.76, 0.32, 0.76, 0.68, 0.11))
    return c


def icon_diskutil(x, y):
    c = background("d", (130, 148, 178), (54, 66, 90))(x, y)
    body = (228, 236, 248, 255)
    c = paint(c, body, rrect(x, y, 0.22, 0.28, 0.78, 0.68, 0.14))
    c = paint(c, (184, 198, 222, 255), rrect(x, y, 0.22, 0.36, 0.78, 0.68, 0.08))
    c = paint(c, body, rrect(x, y, 0.22, 0.54, 0.78, 0.78, 0.16))
    c = paint(c, (50, 62, 84, 255), rrect(x, y, 0.22, 0.58, 0.78, 0.73, 0.10))
    c = paint(c, (76, 232, 150, 255), circle(x, y, 0.66, 0.655, 0.035))
    return c


def icon_devmgr(x, y):
    c = background("d", (150, 112, 240), (66, 42, 152))(x, y)
    chip = (236, 238, 255, 255)
    c = paint(c, chip, rrect(x, y, 0.30, 0.30, 0.70, 0.70, 0.07))
    c = paint(c, (104, 76, 200, 255), rrect(x, y, 0.38, 0.38, 0.62, 0.62, 0.04))
    for off in (0.38, 0.50, 0.62):
        c = paint(c, chip, rrect(x, y, 0.18, off - 0.025, 0.30, off + 0.025, 0.01))
        c = paint(c, chip, rrect(x, y, 0.70, off - 0.025, 0.82, off + 0.025, 0.01))
        c = paint(c, chip, rrect(x, y, off - 0.025, 0.18, off + 0.025, 0.30, 0.01))
        c = paint(c, chip, rrect(x, y, off - 0.025, 0.70, off + 0.025, 0.82, 0.01))
    return c


def icon_netcenter(x, y):
    c = background("n", (64, 166, 242), (18, 72, 152))(x, y)
    line = (240, 249, 255, 255)
    c = paint(c, line, circle(x, y, 0.50, 0.50, 0.30))
    c = paint(c, (54, 140, 222, 255), circle(x, y, 0.50, 0.50, 0.245))
    c = paint(c, (240, 249, 255, 255), circle(x, y, 0.50, 0.50, 0.070))
    c = paint(c, line, segment(x, y, 0.50, 0.29, 0.50, 0.71, 0.04))
    c = paint(c, line, segment(x, y, 0.28, 0.50, 0.72, 0.50, 0.04))
    c = paint(c, line, segment(x, y, 0.35, 0.35, 0.65, 0.65, 0.035))
    c = paint(c, line, segment(x, y, 0.65, 0.35, 0.35, 0.65, 0.035))
    return c


def icon_zen(x, y):
    c = background("z", (60, 52, 46), (22, 18, 16))(x, y)
    ink = (244, 220, 186, 255)
    dx, dy = x - 0.50, y - 0.50
    r = math.hypot(dx, dy)
    if 0.25 <= r <= 0.31:
        c = over(c, ink)
    c = paint(c, ink, segment(x, y, 0.34, 0.32, 0.66, 0.32, 0.085))
    c = paint(c, ink, segment(x, y, 0.66, 0.32, 0.34, 0.68, 0.085))
    c = paint(c, ink, segment(x, y, 0.34, 0.68, 0.66, 0.68, 0.085))
    return c


def icon_setup(x, y):
    c = background("s", (76, 148, 250), (28, 64, 168))(x, y)
    # A disk tray with a downward install arrow.
    c = paint(c, (232, 242, 255, 255), rrect(x, y, 0.22, 0.56, 0.78, 0.80, 0.10))
    c = paint(c, (42, 90, 190, 255), rrect(x, y, 0.29, 0.63, 0.71, 0.73, 0.05))
    c = paint(c, (250, 253, 255, 255), segment(x, y, 0.50, 0.20, 0.50, 0.52, 0.10))
    c = paint(c, (250, 253, 255, 255), segment(x, y, 0.36, 0.40, 0.50, 0.55, 0.10))
    c = paint(c, (250, 253, 255, 255), segment(x, y, 0.64, 0.40, 0.50, 0.55, 0.10))
    return c


def icon_generic(x, y):
    c = background("g", (96, 108, 132), (48, 56, 76))(x, y)
    c = paint(c, (232, 238, 250, 255), rrect(x, y, 0.22, 0.26, 0.78, 0.74, 0.07))
    c = paint(c, (86, 142, 240, 255), rrect(x, y, 0.29, 0.34, 0.71, 0.46, 0.03))
    c = paint(c, (130, 146, 176, 255), rrect(x, y, 0.29, 0.53, 0.58, 0.59, 0.02))
    c = paint(c, (130, 146, 176, 255), rrect(x, y, 0.29, 0.63, 0.66, 0.69, 0.02))
    return c


ICONS = {
    "terminal": icon_terminal,
    "powershell": icon_powershell,
    "files": icon_files,
    "appstore": icon_appstore,
    "sysinfo": icon_sysinfo,
    "taskmgr": icon_taskmgr,
    "settings": icon_settings,
    "textedit": icon_textedit,
    "vscode": icon_vscode,
    "diskutil": icon_diskutil,
    "devmgr": icon_devmgr,
    "netcenter": icon_netcenter,
    "zen": icon_zen,
    "setup": icon_setup,
    "program": icon_generic,
}


def render(fn, size):
    rows = []
    for py in range(size):
        row = []
        for px in range(size):
            pr = pg = pb = pa = 0.0
            for sy in range(SS):
                for sx in range(SS):
                    x = (px + (sx + 0.5) / SS) / size
                    y = (py + (sy + 0.5) / SS) / size
                    r, g, b, a = fn(x, y)
                    af = a / 255.0
                    pr += r * af
                    pg += g * af
                    pb += b * af
                    pa += af
            n = SS * SS
            if pa > 0:
                row.append((int(pr / pa + 0.5), int(pg / pa + 0.5), int(pb / pa + 0.5), int(pa / n * 255 + 0.5)))
            else:
                row.append((0, 0, 0, 0))
        rows.append(row)
    return rows


def dib(rows, w, h):
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
    xor = bytearray()
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r, g, b, a = rows[y][x]
            xor.extend((b, g, r, a))
    mask = bytes(((w + 31) // 32) * 4 * h)
    return header + bytes(xor) + mask


def ico(fn, sizes=(48, 32, 16)):
    images = []
    for size in sizes:
        rows = render(fn, size)
        images.append((size, dib(rows, size, size)))
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    blobs = b""
    for size, blob in images:
        entries += struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(blob), offset)
        blobs += blob
        offset += len(blob)
    return header + entries + blobs


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: gen-icons.py <output dir>")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, fn in ICONS.items():
        with open(os.path.join(out, name + ".ico"), "wb") as f:
            f.write(ico(fn))
    print("icons: {} files in {}".format(len(ICONS), out))


if __name__ == "__main__":
    main()
