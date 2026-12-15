// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Composition kernels: blits of client pixels, premultiplied alpha
//! blending, rounded-corner masks, drop shadows and the pointer.
//!
//! All coordinates are screen pixels; every function takes a clip
//! rectangle and touches nothing outside `clip ∩ target`. Offsets into
//! client pixel data are computed with checked arithmetic from validated
//! dimensions (see [`Pixels`]).

use crate::simd;
use alloc::vec;
use alloc::vec::Vec;
use fernt_gfx::{isqrt, Color, Rect, Surface};

/// Read-only view of client pixels (`0xAARRGGBB`, premultiplied alpha
/// when `alpha` is set).
#[derive(Clone, Copy)]
pub struct Pixels<'a> {
    data: &'a [u32],
    pub width: u32,
    pub height: u32,
    /// In pixels.
    stride: u32,
    pub alpha: bool,
}

impl<'a> Pixels<'a> {
    /// `None` unless `data` holds `stride * height` pixels and `stride >= width`.
    pub fn new(data: &'a [u32], width: u32, height: u32, stride: u32, alpha: bool) -> Option<Pixels<'a>> {
        let needed = (stride as usize).checked_mul(height as usize)?;
        (stride >= width && data.len() >= needed).then_some(Pixels { data, width, height, stride, alpha })
    }

    /// Pixel (`x`, `y`); the caller keeps the coordinates in range.
    pub fn get(&self, x: u32, y: u32) -> u32 {
        self.data[y as usize * self.stride as usize + x as usize]
    }

    fn row(&self, y: u32, x: u32, len: u32) -> &'a [u32] {
        let start = y as usize * self.stride as usize + x as usize;
        &self.data[start..start + len as usize]
    }
}

/// Blends premultiplied `src` (with extra coverage `alpha`, 0..=256) over
/// opaque `dst`.
#[inline]
pub fn over(dst: Color, src: u32, alpha: u32) -> Color {
    let a = ((src >> 24) * alpha) >> 8;
    if a == 0 && alpha == 256 && src & 0x00FF_FFFF == 0 {
        return dst;
    }
    let inv = 255 - a;
    let mix = |shift: u32| {
        let s = (((src >> shift) & 0xFF) * alpha) >> 8;
        let d = (dst >> shift) & 0xFF;
        (s + (d * inv + 127) / 255).min(255)
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

/// Opaque colour `c` with coverage `alpha` (0..=256) over `dst`.
#[inline]
pub fn tint(dst: Color, c: Color, alpha: u32) -> Color {
    if alpha >= 256 {
        return c;
    }
    if alpha == 0 {
        return dst;
    }
    let inv = 256 - alpha;
    let mix = |shift: u32| ((((c >> shift) & 0xFF) * alpha + ((dst >> shift) & 0xFF) * inv) >> 8) & 0xFF;
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

/// Draws `src` with its top-left corner at (`x`, `y`) and global opacity
/// `opacity` (0..=256), clipped to `clip`.
pub fn blit(dst: &mut Surface, x: i32, y: i32, src: &Pixels, opacity: u32, clip: Rect) {
    let area = Rect::new(x, y, src.width, src.height).intersect(&clip).intersect(&dst.bounds());
    if area.is_empty() || opacity == 0 {
        return;
    }
    let sx = (area.x - x) as u32;
    for row in 0..area.h {
        let dy = area.y as u32 + row;
        let sy = (area.y - y) as u32 + row;
        let s = src.row(sy, sx, area.w);
        let d = &mut dst.row_mut(dy)[area.x as usize..area.x as usize + area.w as usize];
        if !src.alpha && opacity >= 256 {
            // Clear the ignored top byte four pixels at a time with the
            // SSE2 kernel (scalar fallback on other hosts).
            simd::mask_xrgb(d, s);
        } else if !src.alpha {
            simd::tint(d, s, opacity);
        } else {
            simd::over(d, s, opacity);
        }
    }
}

/// Corners for [`corner_coverage`].
pub mod corner {
    pub const TOP_LEFT: u8 = 1;
    pub const TOP_RIGHT: u8 = 2;
    pub const BOTTOM_LEFT: u8 = 4;
    pub const BOTTOM_RIGHT: u8 = 8;
    pub const TOP: u8 = TOP_LEFT | TOP_RIGHT;
    pub const BOTTOM: u8 = BOTTOM_LEFT | BOTTOM_RIGHT;
    pub const ALL: u8 = TOP | BOTTOM;
}

const MASK_R: usize = 16;

/// Precomputed quarter-circle coverage for radii up to [`MASK_R`], so the
/// common window corners never call `isqrt` per frame.
const CORNER_MASKS: [[u16; MASK_R * MASK_R]; MASK_R + 1] = build_corner_masks();

const fn build_corner_masks() -> [[u16; MASK_R * MASK_R]; MASK_R + 1] {
    let mut table = [[0u16; MASK_R * MASK_R]; MASK_R + 1];
    let mut r = 1usize;
    while r <= MASK_R {
        let reach = r as i64 * 256 + 128;
        let mut cy = 1usize;
        while cy <= r {
            let dy = ((cy as i64) << 8) - 128;
            let mut cx = 1usize;
            while cx <= r {
                let dx = ((cx as i64) << 8) - 128;
                let dist = isqrt((dx * dx + dy * dy) as u64) as i64;
                let mut cov = reach - dist;
                if cov < 0 {
                    cov = 0;
                }
                if cov > 256 {
                    cov = 256;
                }
                table[r][(cy - 1) * MASK_R + (cx - 1)] = cov as u16;
                cx += 1;
            }
            cy += 1;
        }
        r += 1;
    }
    table
}

/// Coverage (0..=256) of pixel (`lx`, `ly`) of a `w`x`h` rectangle whose
/// `corners` are rounded with radius `r`.
pub fn corner_coverage(lx: i32, ly: i32, w: i32, h: i32, r: i32, corners: u8) -> u32 {
    if r <= 0 || lx < 0 || ly < 0 || lx >= w || ly >= h {
        return if lx >= 0 && ly >= 0 && lx < w && ly < h { 256 } else { 0 };
    }
    let (cx, which_x) = if lx < r {
        (r - lx, 0)
    } else if lx >= w - r {
        (lx - (w - r) + 1, 1)
    } else {
        return 256;
    };
    let (cy, which_y) = if ly < r {
        (r - ly, 0)
    } else if ly >= h - r {
        (ly - (h - r) + 1, 1)
    } else {
        return 256;
    };
    let bit = match (which_x, which_y) {
        (0, 0) => corner::TOP_LEFT,
        (1, 0) => corner::TOP_RIGHT,
        (0, _) => corner::BOTTOM_LEFT,
        _ => corner::BOTTOM_RIGHT,
    };
    if corners & bit == 0 {
        return 256;
    }
    if r <= MASK_R as i32 {
        return CORNER_MASKS[r as usize][(cy as usize - 1) * MASK_R + (cx as usize - 1)] as u32;
    }
    let dx = ((cx as i64) << 8) - 128;
    let dy = ((cy as i64) << 8) - 128;
    let dist = isqrt((dx * dx + dy * dy) as u64) as i64;
    ((r as i64) * 256 + 128 - dist).clamp(0, 256) as u32
}

/// Fills `r` with `c` at coverage `alpha` (0..=256), rounding `corners`.
pub fn fill_rounded(dst: &mut Surface, r: Rect, radius: u32, corners: u8, c: Color, alpha: u32, clip: Rect) {
    let area = r.intersect(&clip).intersect(&dst.bounds());
    if area.is_empty() {
        return;
    }
    let rad = radius.min(r.w / 2).min(r.h / 2) as i32;
    let w = r.w as i32;
    let h = r.h as i32;
    let mid_x0 = r.x + rad;
    let mid_x1 = r.right() as i32 - rad;
    for py in area.y..area.y + area.h as i32 {
        let ly = py - r.y;
        let near_edge = ly < rad || ly >= h - rad;
        let row = dst.row_mut(py as u32);
        let ax0 = area.x;
        let ax1 = area.x + area.w as i32;
        if !near_edge {
            simd::tint_solid(&mut row[ax0 as usize..ax1 as usize], c, alpha);
            continue;
        }
        // Only the corner columns need coverage; the middle span is flat.
        let left_end = ax1.min(mid_x0);
        for px in ax0..left_end {
            let lx = px - r.x;
            let cov = corner_coverage(lx, ly, w, h, rad, corners);
            let a = (alpha * cov) >> 8;
            let p = &mut row[px as usize];
            *p = tint(*p, c, a);
        }
        let m0 = ax0.max(mid_x0);
        let m1 = ax1.min(mid_x1);
        if m0 < m1 {
            simd::tint_solid(&mut row[m0 as usize..m1 as usize], c, alpha);
        }
        let right_start = ax0.max(mid_x1);
        for px in right_start..ax1 {
            let lx = px - r.x;
            let cov = corner_coverage(lx, ly, w, h, rad, corners);
            let a = (alpha * cov) >> 8;
            let p = &mut row[px as usize];
            *p = tint(*p, c, a);
        }
    }
}

/// A one-pixel outline of a rounded rectangle (for window borders).
pub fn outline_rounded(dst: &mut Surface, r: Rect, radius: u32, c: Color, alpha: u32, clip: Rect) {
    let area = r.intersect(&clip).intersect(&dst.bounds());
    if area.is_empty() || r.w < 3 || r.h < 3 {
        return;
    }
    let rad = radius.min(r.w / 2).min(r.h / 2) as i32;
    let inner = Rect::new(r.x + 1, r.y + 1, r.w - 2, r.h - 2);
    let irad = (rad - 1).max(0);
    let h = r.h as i32;
    let mid_x0 = r.x + rad;
    let mid_x1 = r.right() as i32 - rad;
    for py in area.y..area.y + area.h as i32 {
        let ly = py - r.y;
        let edge_row = ly < rad + 1 || ly >= h - rad - 1;
        let row = dst.row_mut(py as u32);
        let ax0 = area.x;
        let ax1 = area.x + area.w as i32;
        if !edge_row {
            for px in [r.x, r.right() as i32 - 1] {
                if px >= ax0 && px < ax1 {
                    outline_px(row, r, inner, rad, irad, c, alpha, px, py);
                }
            }
            continue;
        }
        if ly == 0 || ly == h - 1 {
            // The top and bottom border rows have a flat middle span.
            let m0 = mid_x0.clamp(ax0, ax1);
            let m1 = mid_x1.clamp(ax0, ax1);
            for px in ax0..m0 {
                outline_px(row, r, inner, rad, irad, c, alpha, px, py);
            }
            if m0 < m1 {
                simd::tint_solid(&mut row[m0 as usize..m1 as usize], c, alpha);
            }
            for px in m1..ax1 {
                outline_px(row, r, inner, rad, irad, c, alpha, px, py);
            }
        } else {
            // Other edge rows only differ near the side borders.
            let left_end = ax1.min(mid_x0);
            for px in ax0..left_end {
                outline_px(row, r, inner, rad, irad, c, alpha, px, py);
            }
            let right_start = ax0.max(mid_x1);
            for px in right_start..ax1 {
                outline_px(row, r, inner, rad, irad, c, alpha, px, py);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn outline_px(row: &mut [Color], r: Rect, inner: Rect, rad: i32, irad: i32, c: Color, alpha: u32, px: i32, py: i32) {
    let lx = px - r.x;
    let ly = py - r.y;
    let outer = corner_coverage(lx, ly, r.w as i32, r.h as i32, rad, corner::ALL);
    let inn = corner_coverage(px - inner.x, py - inner.y, inner.w as i32, inner.h as i32, irad, corner::ALL);
    let cov = outer.saturating_sub(inn);
    if cov > 0 {
        let p = &mut row[px as usize];
        *p = tint(*p, c, (alpha * cov) >> 8);
    }
}

/// Precomputed falloff of a soft shadow around rounded rectangles.
pub struct ShadowTables {
    size: u32,
    radius: u32,
    /// Alpha (0..=256) by distance outside the rectangle edge.
    edge: Vec<u16>,
    /// Alpha by (dx, dy) from a corner's arc centre, `n * n` entries.
    corner: Vec<u16>,
    n: u32,
}

impl ShadowTables {
    pub fn new(size: u32, radius: u32) -> ShadowTables {
        let falloff = |d256: i64| -> u16 {
            // d256: distance outside the edge in 1/256 px. A tight contact
            // shadow plus a broad penumbra approximate a two-pass blur.
            if d256 <= 0 {
                return 256;
            }
            let s = size as i64 * 256;
            if d256 >= s {
                return 0;
            }
            let t = 256 - d256 * 256 / s; // 256 .. 0
            let quad = (t * t) >> 8;
            let cubic = (quad * t) >> 8;
            ((quad * 3 + cubic + 2) >> 2).min(256) as u16
        };
        let edge = (0..size).map(|d| falloff(d as i64 * 256 + 128)).collect();
        let n = size + radius;
        let mut corner = vec![0u16; (n * n) as usize];
        for dy in 0..n {
            for dx in 0..n {
                let fx = dx as i64 * 256 + 128;
                let fy = dy as i64 * 256 + 128;
                let dist = isqrt((fx * fx + fy * fy) as u64) as i64 - radius as i64 * 256;
                corner[(dy * n + dx) as usize] = falloff(dist);
            }
        }
        ShadowTables { size, radius, edge, corner, n }
    }

    /// Shadow coverage (0..=256) of a pixel relative to the rounded rect `r`
    /// casting it (256 inside).
    fn alpha(&self, px: i32, py: i32, r: &Rect) -> u32 {
        let rad = self.radius.min(r.w / 2).min(r.h / 2) as i32;
        let (x0, y0, x1, y1) = (r.x, r.y, r.x + r.w as i32, r.y + r.h as i32);
        let qx = if px < x0 + rad {
            x0 + rad - 1 - px
        } else if px >= x1 - rad {
            px - (x1 - rad)
        } else {
            -1
        };
        let qy = if py < y0 + rad {
            y0 + rad - 1 - py
        } else if py >= y1 - rad {
            py - (y1 - rad)
        } else {
            -1
        };
        match (qx >= 0, qy >= 0) {
            (true, true) => {
                // Corner: distance from the arc centre (radius may be clipped).
                let extra = self.radius as i32 - rad;
                let (dx, dy) = ((qx + extra) as u32, (qy + extra) as u32);
                if dx >= self.n || dy >= self.n {
                    0
                } else {
                    self.corner[(dy * self.n + dx) as usize] as u32
                }
            }
            (true, false) if px < x0 || px >= x1 => {
                let d = if px < x0 { x0 - 1 - px } else { px - x1 };
                self.edge.get(d as usize).copied().unwrap_or(0) as u32
            }
            (false, true) if py < y0 || py >= y1 => {
                let d = if py < y0 { y0 - 1 - py } else { py - y1 };
                self.edge.get(d as usize).copied().unwrap_or(0) as u32
            }
            _ => 256,
        }
    }

    /// Draws the shadow cast by rounded rect `r` (black at `strength`
    /// 0..=255), skipping the pixels the window itself (`cover`, a rounded
    /// rect with the same radius) will paint over.
    pub fn draw(&self, dst: &mut Surface, r: Rect, cover: Rect, strength: u32, clip: Rect) {
        let reach = r.inflate(self.size as i32);
        let area = reach.intersect(&clip).intersect(&dst.bounds());
        if area.is_empty() || strength == 0 {
            return;
        }
        let crad = self.radius.min(cover.w / 2).min(cover.h / 2) as i32;
        let (cx0, cx1) = (cover.x, cover.right() as i32);
        for py in area.y..area.y + area.h as i32 {
            let ly = py - cover.y;
            let in_rows = ly >= 0 && ly < cover.h as i32;
            // Rows where the cover is a plain span (no rounded corner).
            let plain = in_rows && ly >= crad && ly < cover.h as i32 - crad;
            let row = dst.row_mut(py as u32);
            let mut px = area.x;
            let end = area.x + area.w as i32;
            while px < end {
                if plain && px >= cx0 && px < cx1 {
                    px = cx1; // jump over the covered span
                    continue;
                }
                if in_rows && px >= cx0 && px < cx1 {
                    let cov = corner_coverage(px - cx0, ly, cover.w as i32, cover.h as i32, crad, corner::ALL);
                    if cov == 256 {
                        px += 1;
                        continue;
                    }
                }
                let a = (self.alpha(px, py, &r) * strength) >> 8;
                if a > 0 {
                    let p = &mut row[px as usize];
                    *p = tint(*p, 0, a);
                }
                px += 1;
            }
        }
    }

    pub fn reach(&self) -> u32 {
        self.size
    }
}

// ---- title bar glyphs ---------------------------------------------------------

/// Precomputed 16x16 coverage masks (0..=255) for vector title bar glyphs,
/// built once at compile time with 4x4 supersampling.
pub type GlyphMask = [[u8; 16]; 16];

const fn build_glyph(kind: u8) -> GlyphMask {
    let mut mask = [[0u8; 16]; 16];
    let mut y = 0usize;
    while y < 16 {
        let mut x = 0usize;
        while x < 16 {
            let mut hits = 0u8;
            let mut sy = 0usize;
            while sy < 4 {
                let py = y as i32 * 8 + sy as i32 * 2 + 1;
                let mut sx = 0usize;
                while sx < 4 {
                    let px = x as i32 * 8 + sx as i32 * 2 + 1;
                    let inside = match kind {
                        0 => px >= 24 && px <= 104 && py >= 60 && py <= 68,
                        1 => {
                            let outer = px >= 24 && px <= 104 && py >= 24 && py <= 104;
                            let inner = px > 36 && px < 92 && py > 36 && py < 92;
                            outer && !inner
                        }
                        2 => {
                            let front_outer = px >= 16 && px <= 88 && py >= 40 && py <= 104;
                            let front_inner = px > 28 && px < 76 && py > 52 && py < 100;
                            if front_outer {
                                !front_inner
                            } else {
                                let back_outer = px >= 40 && px <= 104 && py >= 16 && py <= 80;
                                let back_inner = px > 52 && px < 92 && py > 28 && py < 68;
                                back_outer && !back_inner
                            }
                        }
                        _ => {
                            let d1 = (px - py).abs() <= 9 && px + py >= 64 && px + py <= 192;
                            let d2 = (px + py - 128).abs() <= 9 && (px - py).abs() <= 64;
                            d1 || d2
                        }
                    };
                    if inside {
                        hits += 1;
                    }
                    sx += 1;
                }
                sy += 1;
            }
            mask[y][x] = ((hits as u16 * 255 + 8) / 16) as u8;
            x += 1;
        }
        y += 1;
    }
    mask
}

pub const GLYPH_MINIMIZE: GlyphMask = build_glyph(0);
pub const GLYPH_MAXIMIZE: GlyphMask = build_glyph(1);
pub const GLYPH_RESTORE: GlyphMask = build_glyph(2);
pub const GLYPH_CLOSE: GlyphMask = build_glyph(3);

// ---- pointer ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorShape {
    Arrow,
    /// Left/right edge.
    ResizeH,
    /// Top/bottom edge.
    ResizeV,
    /// Top-left / bottom-right corner.
    ResizeNwse,
    /// Top-right / bottom-left corner.
    ResizeNesw,
    Move,
}

const CURSOR_FILL: Color = 0xF4F6FA;
const CURSOR_EDGE: Color = 0x0B0F18;
const CURSOR_GRID: usize = 40;
const CURSOR_OFF: i32 = 12;
const CURSOR_SUPERSAMPLE: i32 = 4;

impl CursorShape {
    fn polygons(self) -> Vec<Vec<(f32, f32)>> {
        match self {
            CursorShape::Arrow => vec![vec![
                (0.0, 0.0),
                (0.0, 16.4),
                (4.3, 13.0),
                (7.1, 19.4),
                (9.3, 18.5),
                (6.5, 12.2),
                (11.2, 12.2),
                (1.2, 0.0),
            ]],
            CursorShape::ResizeH => centered_arrow(1.0, 0.0),
            CursorShape::ResizeV => centered_arrow(0.0, 1.0),
            CursorShape::ResizeNwse => centered_arrow(0.707_106_8, 0.707_106_8),
            CursorShape::ResizeNesw => centered_arrow(0.707_106_8, -0.707_106_8),
            CursorShape::Move => {
                let mut v = centered_arrow(1.0, 0.0);
                v.extend(centered_arrow(0.0, 1.0));
                v
            }
        }
    }
}

fn centered_arrow(c: f32, s: f32) -> Vec<Vec<(f32, f32)>> {
    let rotate = |poly: Vec<(f32, f32)>| -> Vec<(f32, f32)> {
        poly.into_iter().map(|(x, y)| (x * c - y * s + 0.5, x * s + y * c + 0.5)).collect()
    };
    vec![
        rotate(vec![(-4.8, -1.6), (4.8, -1.6), (4.8, 1.6), (-4.8, 1.6)]),
        rotate(vec![(4.8, -4.0), (8.2, 0.0), (4.8, 4.0)]),
        rotate(vec![(-4.8, -4.0), (-8.2, 0.0), (-4.8, 4.0)]),
    ]
}

fn point_in_polygon(poly: &[(f32, f32)], x: f32, y: f32) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if (yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// A rasterised pointer image.
pub struct Cursor {
    pub shape: CursorShape,
    /// (dx, dy, colour, alpha 0..=256) relative to the hot spot.
    pixels: Vec<(i8, i8, Color, u16)>,
    bounds: Rect,
}

impl Cursor {
    pub fn new(shape: CursorShape) -> Cursor {
        let polys = shape.polygons();
        let mut cov = [[0u8; CURSOR_GRID]; CURSOR_GRID];
        for gy in 0..CURSOR_GRID {
            for gx in 0..CURSOR_GRID {
                let x = gx as i32 - CURSOR_OFF;
                let y = gy as i32 - CURSOR_OFF;
                let mut hits = 0u8;
                for sy in 0..CURSOR_SUPERSAMPLE {
                    for sx in 0..CURSOR_SUPERSAMPLE {
                        let px = x as f32 + (sx as f32 + 0.5) / CURSOR_SUPERSAMPLE as f32;
                        let py = y as f32 + (sy as f32 + 0.5) / CURSOR_SUPERSAMPLE as f32;
                        if polys.iter().any(|poly| point_in_polygon(poly, px, py)) {
                            hits += 1;
                        }
                    }
                }
                cov[gy][gx] = hits;
            }
        }
        let mut pixels = Vec::new();
        // Soft drop shadow shifted down-right first, then the crisp shape.
        for gy in 1..CURSOR_GRID - 1 {
            for gx in 1..CURSOR_GRID - 1 {
                let mut sum = 0u32;
                for ny in gy - 1..=gy + 1 {
                    for nx in gx - 1..=gx + 1 {
                        sum += cov[ny][nx] as u32;
                    }
                }
                let blurred = sum / 9;
                if blurred >= 4 {
                    let x = gx as i32 - CURSOR_OFF + 1;
                    let y = gy as i32 - CURSOR_OFF + 2;
                    pixels.push((x as i8, y as i8, 0, (blurred * 6).min(96) as u16));
                }
            }
        }
        let full = CURSOR_SUPERSAMPLE * CURSOR_SUPERSAMPLE;
        for gy in 0..CURSOR_GRID {
            for gx in 0..CURSOR_GRID {
                let c = cov[gy][gx];
                if c == 0 {
                    continue;
                }
                let interior = c as i32 == full
                    && gx > 0
                    && gy > 0
                    && gx + 1 < CURSOR_GRID
                    && gy + 1 < CURSOR_GRID
                    && cov[gy - 1][gx] as i32 == full
                    && cov[gy + 1][gx] as i32 == full
                    && cov[gy][gx - 1] as i32 == full
                    && cov[gy][gx + 1] as i32 == full;
                let color = if interior { CURSOR_FILL } else { CURSOR_EDGE };
                let x = gx as i32 - CURSOR_OFF;
                let y = gy as i32 - CURSOR_OFF;
                pixels.push((x as i8, y as i8, color, (c as u16 * 16).min(256)));
            }
        }
        let bounds =
            pixels.iter().fold(Rect::EMPTY, |b, &(dx, dy, _, _)| b.union(&Rect::new(dx as i32, dy as i32, 1, 1)));
        Cursor { shape, pixels, bounds }
    }

    /// Screen area the cursor covers with its hot spot at (`x`, `y`).
    pub fn area(&self, x: i32, y: i32) -> Rect {
        Rect::new(self.bounds.x + x, self.bounds.y + y, self.bounds.w, self.bounds.h)
    }

    /// The pointer as a `size` x `size` ARGB image (straight alpha, as a
    /// hardware cursor plane takes it) and the hot spot inside it; `None`
    /// when the shape does not fit.
    pub fn argb_image(&self, size: u32) -> Option<(Vec<u32>, (u32, u32))> {
        let (ox, oy) = (-self.bounds.x, -self.bounds.y);
        if ox < 0 || oy < 0 || self.bounds.w > size || self.bounds.h > size {
            return None;
        }
        let mut image = alloc::vec![0u32; (size * size) as usize];
        // The pixels are listed bottom first (shadow, then shape): each one
        // is composited "over" what is there.
        for &(dx, dy, colour, alpha) in &self.pixels {
            let (x, y) = ((dx as i32 + ox) as u32, (dy as i32 + oy) as u32);
            let p = &mut image[(y * size + x) as usize];
            let src_a = (alpha as u32).min(255);
            let dst_a = *p >> 24;
            let out_a = src_a + dst_a * (255 - src_a) / 255;
            if out_a == 0 {
                continue;
            }
            let channel = |shift: u32| {
                let s = (colour >> shift) & 0xFF;
                let d = (*p >> shift) & 0xFF;
                (s * src_a + d * dst_a * (255 - src_a) / 255) / out_a
            };
            *p = out_a << 24 | channel(16) << 16 | channel(8) << 8 | channel(0);
        }
        Some((image, (ox as u32, oy as u32)))
    }

    pub fn draw(&self, dst: &mut Surface, x: i32, y: i32, clip: Rect) {
        let clip = clip.intersect(&dst.bounds());
        for &(dx, dy, c, a) in &self.pixels {
            let (px, py) = (x + dx as i32, y + dy as i32);
            if px >= clip.x && py >= clip.y && (px as i64) < clip.right() && (py as i64) < clip.bottom() {
                let p = &mut dst.row_mut(py as u32)[px as usize];
                *p = tint(*p, c, a as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface(buf: &mut [u32], w: u32, h: u32) -> Surface<'_> {
        Surface::new(buf, w, h, w).unwrap()
    }

    #[test]
    fn premultiplied_blending() {
        // Opaque source replaces.
        assert_eq!(over(0x112233, 0xFF_AA_BB_CC, 256), 0xAABBCC);
        // Fully transparent source keeps the destination.
        assert_eq!(over(0x112233, 0x00_00_00_00, 256), 0x112233);
        // 50% white (premultiplied 0x80808080) over black: ~0x808080.
        let p = over(0x000000, 0x80_80_80_80, 256);
        assert_eq!(p, 0x808080);
        // 50% white over white stays white (no overflow).
        assert_eq!(over(0xFFFFFF, 0x80_80_80_80, 256), 0xFFFFFF);
        // Extra coverage halves the contribution.
        let q = over(0x000000, 0xFF_FF_FF_FF, 128);
        assert_eq!(q, 0x7F7F7F);
        // A premultiplied value can never exceed 255 per channel even if a
        // client sends invalid data (colour > alpha).
        assert_eq!(over(0xFFFFFF, 0x10_FF_FF_FF, 256), 0xFFFFFF);
        assert_eq!(tint(0x000000, 0xFFFFFF, 128), 0x7F7F7F);
        assert_eq!(tint(0x123456, 0xFFFFFF, 0), 0x123456);
    }

    #[test]
    fn blit_clips_to_clip_and_target() {
        let src: Vec<u32> = (0..16).map(|i| 0xFF00_0000 | i).collect();
        let px = Pixels::new(&src, 4, 4, 4, false).unwrap();
        let mut buf = vec![0xEEEEEEu32; 6 * 6];
        let mut s = surface(&mut buf, 6, 6);
        blit(&mut s, -1, 3, &px, 256, Rect::new(0, 0, 2, 6));
        // Visible: source columns 1..3 at x 0..2, rows 0..3 at y 3..6.
        assert_eq!(s.get(0, 3), Some(1));
        assert_eq!(s.get(1, 3), Some(2));
        assert_eq!(s.get(0, 5), Some(9));
        assert_eq!(s.get(2, 3), Some(0xEEEEEE), "outside the clip");
        assert_eq!(s.get(0, 2), Some(0xEEEEEE), "above the source");
        // Entirely outside: nothing happens, no panic.
        let b = s.bounds();
        blit(&mut s, 100, 100, &px, 256, b);
        blit(&mut s, -100, -100, &px, 256, b);
    }

    #[test]
    fn pixels_view_validates_geometry() {
        let data = [0u32; 10];
        assert!(Pixels::new(&data, 4, 2, 5, false).is_some());
        assert!(Pixels::new(&data, 4, 3, 4, false).is_none());
        assert!(Pixels::new(&data, 5, 1, 4, false).is_none());
        assert!(Pixels::new(&data, 1, u32::MAX, u32::MAX, false).is_none(), "overflow is rejected");
    }

    #[test]
    fn rounded_corners_are_masked_and_smooth() {
        assert_eq!(corner_coverage(0, 0, 20, 20, 8, corner::ALL), 0);
        assert_eq!(corner_coverage(10, 10, 20, 20, 8, corner::ALL), 256);
        assert_eq!(corner_coverage(0, 0, 20, 20, 8, corner::BOTTOM), 256, "top corners not rounded");
        assert_eq!(corner_coverage(19, 19, 20, 20, 8, corner::BOTTOM), 0);
        let edge = corner_coverage(1, 3, 20, 20, 8, corner::ALL);
        assert!(edge > 0 && edge < 256);
        assert_eq!(corner_coverage(-1, 5, 20, 20, 8, corner::ALL), 0);
        let mut buf = vec![0u32; 20 * 20];
        let mut s = surface(&mut buf, 20, 20);
        let b = s.bounds();
        fill_rounded(&mut s, Rect::new(0, 0, 20, 20), 8, corner::TOP, 0xFFFFFF, 256, b);
        assert_eq!(s.get(0, 0), Some(0));
        assert_eq!(s.get(0, 19), Some(0xFFFFFF));
        assert_eq!(s.get(10, 10), Some(0xFFFFFF));
    }

    #[test]
    fn shadow_surrounds_but_never_covers_the_rect() {
        let t = ShadowTables::new(10, 6);
        let mut buf = vec![0xFFFFFFu32; 60 * 60];
        let mut s = surface(&mut buf, 60, 60);
        let r = Rect::new(20, 20, 20, 20);
        let b = s.bounds();
        t.draw(&mut s, r, r, 255, b);
        assert_eq!(s.get(30, 30), Some(0xFFFFFF), "inside untouched");
        let near = s.get(30, 41).unwrap() & 0xFF;
        let far = s.get(30, 48).unwrap() & 0xFF;
        assert!(near < far && far < 0xFF, "darker close to the edge: {near} {far}");
        assert_eq!(s.get(30, 55), Some(0xFFFFFF), "beyond the reach");
        assert_eq!(s.get(5, 5), Some(0xFFFFFF));
        // Symmetric left/right.
        assert_eq!(s.get(18, 30), s.get(41, 30));
        // The rounded corner area outside the arc gets shadow too.
        assert_ne!(s.get(20, 20), Some(0xFFFFFF));
        // A clip limits the work.
        let mut buf = vec![0xFFFFFFu32; 60 * 60];
        let mut s = surface(&mut buf, 60, 60);
        t.draw(&mut s, r, r, 255, Rect::new(0, 0, 25, 60));
        assert_eq!(s.get(41, 30), Some(0xFFFFFF));
        // An offset shadow still darkens the band below the window.
        let mut buf = vec![0xFFFFFFu32; 60 * 60];
        let mut s = surface(&mut buf, 60, 60);
        let b = s.bounds();
        t.draw(&mut s, Rect::new(20, 26, 20, 20), r, 255, b);
        assert_ne!(s.get(30, 41), Some(0xFFFFFF));
        assert_eq!(s.get(30, 30), Some(0xFFFFFF));
    }

    #[test]
    fn cursor_shapes_draw_inside_their_area() {
        for shape in [
            CursorShape::Arrow,
            CursorShape::ResizeH,
            CursorShape::ResizeV,
            CursorShape::ResizeNwse,
            CursorShape::ResizeNesw,
            CursorShape::Move,
        ] {
            let c = Cursor::new(shape);
            let mut buf = vec![0x404040u32; 64 * 64];
            let mut s = surface(&mut buf, 64, 64);
            let b = s.bounds();
            c.draw(&mut s, 30, 30, b);
            let area = c.area(30, 30);
            let mut ink = 0;
            for y in 0..64 {
                for x in 0..64 {
                    if s.get(x, y) != Some(0x404040) {
                        ink += 1;
                        assert!(
                            x >= area.x && (x as i64) < area.right() && y >= area.y && (y as i64) < area.bottom(),
                            "{shape:?}"
                        );
                    }
                }
            }
            assert!(ink > 20, "{shape:?} is visible");
            // Off-screen drawing is clipped without panicking.
            c.draw(&mut s, -5, 62, b);
        }
        let arrow = Cursor::new(CursorShape::Arrow);
        assert_eq!(arrow.area(0, 0).x, 0, "arrow hot spot is its tip");
    }
    #[test]
    fn rounded_fast_paths_match_scalar_reference() {
        fn ref_fill(s: &mut Surface, r: Rect, radius: u32, corners: u8, c: Color, alpha: u32, clip: Rect) {
            let area = r.intersect(&clip).intersect(&s.bounds());
            if area.is_empty() {
                return;
            }
            let rad = radius.min(r.w / 2).min(r.h / 2) as i32;
            for py in area.y..area.y + area.h as i32 {
                let ly = py - r.y;
                let near_edge = ly < rad || ly >= r.h as i32 - rad;
                for px in area.x..area.x + area.w as i32 {
                    let lx = px - r.x;
                    let cov = if near_edge && (lx < rad || lx >= r.w as i32 - rad) {
                        corner_coverage(lx, ly, r.w as i32, r.h as i32, rad, corners)
                    } else {
                        256
                    };
                    let old = s.get(px, py).unwrap();
                    let p = &mut s.row_mut(py as u32)[px as usize];
                    let _ = &old;
                    *p = tint(*p, c, (alpha * cov) >> 8);
                }
            }
        }
        fn ref_outline(s: &mut Surface, r: Rect, radius: u32, c: Color, alpha: u32, clip: Rect) {
            let area = r.intersect(&clip).intersect(&s.bounds());
            if area.is_empty() || r.w < 3 || r.h < 3 {
                return;
            }
            let rad = radius.min(r.w / 2).min(r.h / 2) as i32;
            let inner = Rect::new(r.x + 1, r.y + 1, r.w - 2, r.h - 2);
            let irad = (rad - 1).max(0);
            for py in area.y..area.y + area.h as i32 {
                let ly = py - r.y;
                let edge_row = ly < rad + 1 || ly >= r.h as i32 - rad - 1;
                for px in area.x..area.x + area.w as i32 {
                    let lx = px - r.x;
                    if !edge_row && lx > 0 && lx < r.w as i32 - 1 {
                        continue;
                    }
                    let outer = corner_coverage(lx, ly, r.w as i32, r.h as i32, rad, corner::ALL);
                    let inn =
                        corner_coverage(px - inner.x, py - inner.y, inner.w as i32, inner.h as i32, irad, corner::ALL);
                    let cov = outer.saturating_sub(inn);
                    if cov > 0 {
                        let p = &mut s.row_mut(py as u32)[px as usize];
                        *p = tint(*p, c, (alpha * cov) >> 8);
                    }
                }
            }
        }
        let (w, h) = (26u32, 24u32);
        let mut seed = 0x1234_5678u32;
        let mut base = vec![0u32; (w * h) as usize];
        for p in &mut base {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *p = seed & 0x00FF_FFFF;
        }
        let rects = [
            Rect::new(0, 0, 20, 20),
            Rect::new(3, -2, 11, 7),
            Rect::new(-4, 2, 13, 21),
            Rect::new(5, 5, 3, 3),
            Rect::new(2, 1, 1, 12),
        ];
        let clips =
            [Rect::new(0, 0, w, h), Rect::new(2, 1, 9, 11), Rect::new(-5, -5, 100, 100), Rect::new(21, 17, 5, 7)];
        for r in rects {
            for radius in [0u32, 1, 3, 8, 40] {
                for corners in [0u8, corner::TOP, corner::ALL, 0x0F] {
                    for alpha in [1u32, 77, 128, 255, 256] {
                        for clip in clips {
                            let mut a = base.clone();
                            let mut b = base.clone();
                            let mut sa = surface(&mut a, w, h);
                            let mut sb = surface(&mut b, w, h);
                            fill_rounded(&mut sa, r, radius, corners, 0xAB_CD_EF, alpha, clip);
                            ref_fill(&mut sb, r, radius, corners, 0xAB_CD_EF, alpha, clip);
                            assert_eq!(
                                sa.pixels(),
                                sb.pixels(),
                                "fill r={r:?} rad={radius} c={corners} a={alpha} clip={clip:?}"
                            );
                            let mut a = base.clone();
                            let mut b = base.clone();
                            let mut sa = surface(&mut a, w, h);
                            let mut sb = surface(&mut b, w, h);
                            outline_rounded(&mut sa, r, radius, 0xAB_CD_EF, alpha, clip);
                            ref_outline(&mut sb, r, radius, 0xAB_CD_EF, alpha, clip);
                            assert_eq!(
                                sa.pixels(),
                                sb.pixels(),
                                "outline r={r:?} rad={radius} a={alpha} clip={clip:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
