//! `opengl32.dll`: OpenGL 1.1 in software, for programs that draw 2D
//! interfaces with the fixed-function pipeline.
//!
//! WGL contexts render into a back buffer the size of their window's
//! client area; SwapBuffers copies it into the window and presents it.
//! Implemented: the projection, modelview and texture matrix stacks,
//! immediate mode (points, lines, triangles, quads, strips, fans,
//! polygons) with colour and texture coordinates, 2D textures (RGBA, BGRA,
//! RGB, BGR, alpha, luminance; nearest and linear filtering, repeat and
//! clamp), the texture environment (modulate, replace, decal), blending,
//! the scissor test and glClear. There is no depth buffer: depth-test
//! state is accepted and every fragment passes, which is what 2D drawing
//! sees. Selection and feedback render modes are not offered.
#![allow(non_snake_case)]

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use os_std::sync::Mutex;

type Enum = u32;

const GL_NO_ERROR: Enum = 0;
const GL_INVALID_ENUM: Enum = 0x0500;
const GL_INVALID_VALUE: Enum = 0x0501;
const GL_INVALID_OPERATION: Enum = 0x0502;
const GL_STACK_OVERFLOW: Enum = 0x0503;
const GL_STACK_UNDERFLOW: Enum = 0x0504;

const GL_POINTS: Enum = 0;
const GL_LINES: Enum = 1;
const GL_LINE_LOOP: Enum = 2;
const GL_LINE_STRIP: Enum = 3;
const GL_TRIANGLES: Enum = 4;
const GL_TRIANGLE_STRIP: Enum = 5;
const GL_TRIANGLE_FAN: Enum = 6;
const GL_QUADS: Enum = 7;
const GL_QUAD_STRIP: Enum = 8;
const GL_POLYGON: Enum = 9;

const GL_MODELVIEW: Enum = 0x1700;
const GL_PROJECTION: Enum = 0x1701;
const GL_TEXTURE: Enum = 0x1702;

const GL_BLEND: Enum = 0x0BE2;
const GL_TEXTURE_2D: Enum = 0x0DE1;
const GL_SCISSOR_TEST: Enum = 0x0C11;

const GL_TEXTURE_MAG_FILTER: Enum = 0x2800;
const GL_TEXTURE_MIN_FILTER: Enum = 0x2801;
const GL_TEXTURE_WRAP_S: Enum = 0x2802;
const GL_TEXTURE_WRAP_T: Enum = 0x2803;
const GL_NEAREST: i32 = 0x2600;
const GL_NEAREST_MIPMAP_NEAREST: i32 = 0x2700;
const GL_NEAREST_MIPMAP_LINEAR: i32 = 0x2702;
const GL_REPEAT: i32 = 0x2901;

const GL_TEXTURE_ENV_MODE: Enum = 0x2200;
const GL_MODULATE: i32 = 0x2100;
const GL_DECAL: i32 = 0x2101;
const GL_REPLACE: i32 = 0x1E01;

const GL_UNPACK_ROW_LENGTH: Enum = 0x0CF2;
const GL_UNPACK_SKIP_ROWS: Enum = 0x0CF3;
const GL_UNPACK_SKIP_PIXELS: Enum = 0x0CF4;
const GL_UNPACK_ALIGNMENT: Enum = 0x0CF5;
const GL_PACK_ROW_LENGTH: Enum = 0x0D02;
const GL_PACK_SKIP_ROWS: Enum = 0x0D03;
const GL_PACK_SKIP_PIXELS: Enum = 0x0D04;
const GL_PACK_ALIGNMENT: Enum = 0x0D05;

const GL_VERTEX_ARRAY: Enum = 0x8074;
const GL_NORMAL_ARRAY: Enum = 0x8075;
const GL_COLOR_ARRAY: Enum = 0x8076;
const GL_TEXTURE_COORD_ARRAY: Enum = 0x8078;

const GL_BYTE: Enum = 0x1400;
const GL_UNSIGNED_BYTE: Enum = 0x1401;
const GL_SHORT: Enum = 0x1402;
const GL_UNSIGNED_SHORT: Enum = 0x1403;
const GL_INT: Enum = 0x1404;
const GL_UNSIGNED_INT: Enum = 0x1405;
const GL_FLOAT: Enum = 0x1406;
const GL_DOUBLE: Enum = 0x140A;

const GL_ALPHA_TEST: Enum = 0x0BC0;

const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
const GL_RENDER: Enum = 0x1C00;

const MAX_TEXTURE_SIZE: u32 = 4096;
const STACK_DEPTH: usize = 32;

/// Rounding without std (the values here are pixel coordinates, well
/// inside i64).
trait Round {
    fn floor(self) -> Self;
    fn ceil(self) -> Self;
    fn round(self) -> Self;
}

impl Round for f32 {
    fn floor(self) -> f32 {
        let t = self as i64 as f32;
        if t > self {
            t - 1.
        } else {
            t
        }
    }
    fn ceil(self) -> f32 {
        let t = self as i64 as f32;
        if t < self {
            t + 1.
        } else {
            t
        }
    }
    fn round(self) -> f32 {
        Round::floor(self + 0.5)
    }
}

type Mat = [f32; 16];
const IDENTITY: Mat = [1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1.];

/// Column-major product a * b.
fn mul(a: &Mat, b: &Mat) -> Mat {
    let mut r = [0f32; 16];
    for c in 0..4 {
        for row in 0..4 {
            r[c * 4 + row] = (0..4).map(|k| a[k * 4 + row] * b[c * 4 + k]).sum();
        }
    }
    r
}

fn apply(m: &Mat, v: [f32; 4]) -> [f32; 4] {
    let mut r = [0f32; 4];
    for (row, out) in r.iter_mut().enumerate() {
        *out = (0..4).map(|k| m[k * 4 + row] * v[k]).sum();
    }
    r
}

#[derive(Clone)]
struct Texture {
    w: u32,
    h: u32,
    /// 0xAARRGGBB texels, rows from the bottom (GL order).
    px: Vec<u32>,
    min_linear: bool,
    mag_linear: bool,
    repeat_s: bool,
    repeat_t: bool,
}

impl Texture {
    fn new() -> Texture {
        // Defaults: NEAREST_MIPMAP_LINEAR min (a level-0 texture samples
        // its base level), LINEAR mag, REPEAT wrap.
        Texture { w: 0, h: 0, px: Vec::new(), min_linear: false, mag_linear: true, repeat_s: true, repeat_t: true }
    }

    fn texel(&self, x: i64, y: i64) -> [f32; 4] {
        let wrap = |v: i64, n: u32, repeat: bool| if repeat { v.rem_euclid(n as i64) } else { v.clamp(0, n as i64 - 1) } as u32;
        let c = self.px[(wrap(y, self.h, self.repeat_t) * self.w + wrap(x, self.w, self.repeat_s)) as usize];
        [(c >> 16 & 255) as f32 / 255., (c >> 8 & 255) as f32 / 255., (c & 255) as f32 / 255., (c >> 24) as f32 / 255.]
    }

    fn sample(&self, s: f32, t: f32) -> [f32; 4] {
        let (u, v) = (s * self.w as f32, t * self.h as f32);
        // 2D drawing scales 1:1 or magnifies; the magnification filter
        // decides, the minification one when the texture is shrunk.
        if !self.mag_linear && !self.min_linear {
            return self.texel(u.floor() as i64, v.floor() as i64);
        }
        let (x, y) = (u - 0.5, v - 0.5);
        let (x0, y0) = (x.floor(), y.floor());
        let (fx, fy) = (x - x0, y - y0);
        let (x0, y0) = (x0 as i64, y0 as i64);
        let (a, b, c, d) =
            (self.texel(x0, y0), self.texel(x0 + 1, y0), self.texel(x0, y0 + 1), self.texel(x0 + 1, y0 + 1));
        let mut r = [0f32; 4];
        for k in 0..4 {
            r[k] = (a[k] * (1. - fx) + b[k] * fx) * (1. - fy) + (c[k] * (1. - fx) + d[k] * fx) * fy;
        }
        r
    }
}

#[derive(Default)]
struct Textures {
    next: u32,
    map: BTreeMap<u32, Texture>,
}

#[derive(Clone, Copy, Default)]
struct Vertex {
    /// Window coordinates (y down) and the attributes.
    x: f32,
    y: f32,
    color: [f32; 4],
    tex: [f32; 2],
}

#[derive(Clone, Copy)]
struct ClientArray {
    enabled: bool,
    size: i32,
    kind: Enum,
    stride: i32,
    ptr: usize,
}

impl ClientArray {
    fn new(size: i32, kind: Enum) -> ClientArray {
        ClientArray { enabled: false, size, kind, stride: 0, ptr: 0 }
    }
}

struct AttribSnapshot {
    blend: bool,
    texture_2d: bool,
    scissor_test: bool,
    alpha_test: bool,
    alpha_func: (Enum, f32),
    blend_src: Enum,
    blend_dst: Enum,
    blend_src_a: Enum,
    blend_dst_a: Enum,
    blend_eq: Enum,
    blend_color: [f32; 4],
    clear_color: [f32; 4],
    cur_color: [f32; 4],
    cur_tex: [f32; 2],
    tex_env: i32,
    bound: u32,
    unpack: [i32; 4],
    pack: [i32; 4],
    line_width: f32,
    point_size: f32,
    color_mask: [bool; 4],
    matrix_mode: Enum,
}

struct ClientSnapshot {
    vertex: ClientArray,
    color: ClientArray,
    tex: ClientArray,
    normal: ClientArray,
}

struct Context {
    dc: u64,
    hwnd: u64,
    textures: Arc<Mutex<Textures>>,
    w: u32,
    h: u32,
    /// 0xAARRGGBB, top row first.
    color: Vec<u32>,
    viewport: [i32; 4],
    scissor: [i32; 4],
    matrix_mode: Enum,
    stacks: [Vec<Mat>; 3],
    blend: bool,
    texture_2d: bool,
    scissor_test: bool,
    alpha_test: bool,
    alpha_func: (Enum, f32),
    blend_src: Enum,
    blend_dst: Enum,
    blend_src_a: Enum,
    blend_dst_a: Enum,
    blend_eq: Enum,
    blend_color: [f32; 4],
    clear_color: [f32; 4],
    cur_color: [f32; 4],
    cur_tex: [f32; 2],
    prim: Option<Enum>,
    verts: Vec<Vertex>,
    tex_env: i32,
    bound: u32,
    unpack: [i32; 4],
    pack: [i32; 4],
    line_width: f32,
    point_size: f32,
    color_mask: [bool; 4],
    vertex_array: ClientArray,
    color_array: ClientArray,
    tex_array: ClientArray,
    normal_array: ClientArray,
    attrib_stack: Vec<AttribSnapshot>,
    client_stack: Vec<ClientSnapshot>,
    error: Enum,
}

impl Context {
    fn new(dc: u64, hwnd: u64, textures: Arc<Mutex<Textures>>) -> Context {
        Context {
            dc,
            hwnd,
            textures,
            w: 0,
            h: 0,
            color: Vec::new(),
            viewport: [0; 4],
            scissor: [0; 4],
            matrix_mode: GL_MODELVIEW,
            stacks: [vec![IDENTITY], vec![IDENTITY], vec![IDENTITY]],
            blend: false,
            texture_2d: false,
            scissor_test: false,
            alpha_test: false,
            alpha_func: (0x0204, 0.0), // GL_GREATER, 0
            blend_src: 1,
            blend_dst: 0,
            blend_src_a: 1,
            blend_dst_a: 0,
            blend_eq: 0x8006,
            blend_color: [0.; 4],
            clear_color: [0.; 4],
            cur_color: [1.; 4],
            cur_tex: [0.; 2],
            prim: None,
            verts: Vec::new(),
            tex_env: GL_MODULATE,
            bound: 0,
            unpack: [0, 0, 0, 4],
            pack: [0, 0, 0, 4],
            line_width: 1.,
            point_size: 1.,
            color_mask: [true; 4],
            vertex_array: ClientArray::new(4, GL_FLOAT),
            color_array: ClientArray::new(4, GL_FLOAT),
            tex_array: ClientArray::new(4, GL_FLOAT),
            normal_array: ClientArray::new(3, GL_FLOAT),
            attrib_stack: Vec::new(),
            client_stack: Vec::new(),
            error: GL_NO_ERROR,
        }
    }

    fn set_error(&mut self, e: Enum) {
        if self.error == GL_NO_ERROR {
            self.error = e;
        }
    }

    /// Sizes the back buffer to the window's client area; the first time,
    /// the viewport and scissor box start as the whole window.
    fn fit(&mut self) {
        let (w, h) = crate::user32::client_size(self.hwnd).unwrap_or((self.w, self.h));
        if (w, h) != (self.w, self.h) {
            let first = self.w == 0 && self.h == 0;
            self.w = w;
            self.h = h;
            self.color = vec![0; (w * h) as usize];
            if first {
                self.viewport = [0, 0, w as i32, h as i32];
                self.scissor = [0, 0, w as i32, h as i32];
            }
        }
    }

    fn stack(&mut self) -> &mut Vec<Mat> {
        let i = match self.matrix_mode {
            GL_PROJECTION => 1,
            GL_TEXTURE => 2,
            _ => 0,
        };
        &mut self.stacks[i]
    }

    fn top(&mut self) -> &mut Mat {
        self.stack().last_mut().expect("matrix stacks are never empty")
    }

    fn mult(&mut self, m: &Mat) {
        let t = *self.top();
        *self.top() = mul(&t, m);
    }

    /// The pixels fragments may touch: the window, the scissor box.
    fn bounds(&self) -> (i32, i32, i32, i32) {
        let (mut x0, mut y0, mut x1, mut y1) = (0, 0, self.w as i32, self.h as i32);
        if self.scissor_test {
            let [sx, sy, sw, sh] = self.scissor;
            // GL's box is from the bottom; rows here are from the top.
            let top = self.h as i32 - (sy + sh);
            x0 = x0.max(sx);
            x1 = x1.min(sx + sw);
            y0 = y0.max(top);
            y1 = y1.min(top + sh);
        }
        (x0, y0, x1, y1)
    }

    fn vertex(&mut self, x: f32, y: f32, z: f32) {
        if self.prim.is_none() {
            return; // outside glBegin/glEnd: undefined, ignored
        }
        let mvp = mul(
            &self.stacks[1].last().copied().unwrap_or(IDENTITY),
            &self.stacks[0].last().copied().unwrap_or(IDENTITY),
        );
        let c = apply(&mvp, [x, y, z, 1.]);
        let w = if c[3] == 0. { 1. } else { c[3] };
        let [vx, vy, vw, vh] = self.viewport;
        let wx = vx as f32 + (c[0] / w + 1.) * vw as f32 / 2.;
        let wy = vy as f32 + (c[1] / w + 1.) * vh as f32 / 2.;
        let t = apply(&self.stacks[2].last().copied().unwrap_or(IDENTITY), [self.cur_tex[0], self.cur_tex[1], 0., 1.]);
        self.verts.push(Vertex { x: wx, y: self.h as f32 - wy, color: self.cur_color, tex: [t[0], t[1]] });
    }

    fn blend_factor(f: Enum, src: [f32; 4], dst: [f32; 4]) -> [f32; 4] {
        match f {
            0 => [0.; 4],
            1 => [1.; 4],
            0x0300 => src,                 // SRC_COLOR
            0x0301 => src.map(|v| 1. - v), // ONE_MINUS_SRC_COLOR
            0x0302 => [src[3]; 4],         // SRC_ALPHA
            0x0303 => [1. - src[3]; 4],    // ONE_MINUS_SRC_ALPHA
            0x0304 => [dst[3]; 4],         // DST_ALPHA
            0x0305 => [1. - dst[3]; 4],    // ONE_MINUS_DST_ALPHA
            0x0306 => dst,                 // DST_COLOR
            0x0307 => dst.map(|v| 1. - v), // ONE_MINUS_DST_COLOR
            0x0308 => {
                // SRC_ALPHA_SATURATE
                let f = src[3].min(1. - dst[3]);
                [f, f, f, 1.]
            }
            _ => [1.; 4],
        }
    }

    fn fragment(&mut self, x: i32, y: i32, mut c: [f32; 4], tex: Option<(&Texture, [f32; 2])>) {
        if let Some((t, [s, tt])) = tex {
            let texel = t.sample(s, tt);
            c = match self.tex_env {
                GL_REPLACE => texel,
                GL_DECAL => {
                    let a = texel[3];
                    [
                        c[0] * (1. - a) + texel[0] * a,
                        c[1] * (1. - a) + texel[1] * a,
                        c[2] * (1. - a) + texel[2] * a,
                        c[3],
                    ]
                }
                _ => [c[0] * texel[0], c[1] * texel[1], c[2] * texel[2], c[3] * texel[3]],
            };
        }
        let i = (y as u32 * self.w + x as u32) as usize;
        let d = self.color[i];
        let dst = [
            (d >> 16 & 255) as f32 / 255.,
            (d >> 8 & 255) as f32 / 255.,
            (d & 255) as f32 / 255.,
            (d >> 24) as f32 / 255.,
        ];
        if self.alpha_test {
            let (func, reference) = self.alpha_func;
            let pass = match func {
                0x0200 => false, // NEVER
                0x0201 => c[3] < reference,
                0x0202 => c[3] == reference,
                0x0203 => c[3] <= reference,
                0x0204 => c[3] > reference,
                0x0205 => c[3] != reference,
                0x0206 => c[3] >= reference,
                _ => true, // ALWAYS
            };
            if !pass {
                return;
            }
        }
        if self.blend {
            let sf = Self::blend_factor(self.blend_src, c, dst);
            let df = Self::blend_factor(self.blend_dst, c, dst);
            let sfa = Self::blend_factor(self.blend_src_a, c, dst);
            let dfa = Self::blend_factor(self.blend_dst_a, c, dst);
            let eq = self.blend_eq;
            let combine = |k: usize, s: f32, d: f32, f_s: [f32; 4], f_d: [f32; 4]| -> f32 {
                let (src, dstv) = (s * f_s[k], d * f_d[k]);
                match eq {
                    0x800A => src - dstv,    // FUNC_SUBTRACT
                    0x800B => dstv - src,    // FUNC_REVERSE_SUBTRACT
                    0x8007 => src.min(dstv), // MIN
                    0x8008 => src.max(dstv), // MAX
                    _ => src + dstv,         // FUNC_ADD
                }
            };
            for k in 0..3 {
                c[k] = combine(k, c[k], dst[k], sf, df);
            }
            c[3] = combine(3, c[3], dst[3], sfa, dfa);
        }
        let b = |v: f32| (v.clamp(0., 1.) * 255. + 0.5) as u32;
        let old = self.color[i];
        let channel = |new: u32, shift: u32, mask: bool| {
            if mask {
                new << shift
            } else {
                old & (0xFF << shift)
            }
        };
        self.color[i] = channel(b(c[3]), 24, self.color_mask[3])
            | channel(b(c[0]), 16, self.color_mask[0])
            | channel(b(c[1]), 8, self.color_mask[1])
            | channel(b(c[2]), 0, self.color_mask[2]);
    }

    fn texture(&self) -> Option<Texture> {
        if !self.texture_2d {
            return None;
        }
        self.textures.lock().unwrap().map.get(&self.bound).filter(|t| t.w > 0 && t.h > 0).cloned()
    }

    fn triangle(&mut self, a: Vertex, b: Vertex, c: Vertex, tex: Option<&Texture>) {
        let area = (b.x - a.x) * (c.y - a.y) - (c.x - a.x) * (b.y - a.y);
        if area == 0. {
            return;
        }
        let (bx0, by0, bx1, by1) = self.bounds();
        let x0 = (a.x.min(b.x).min(c.x).floor() as i32).max(bx0);
        let x1 = (a.x.max(b.x).max(c.x).ceil() as i32).min(bx1);
        let y0 = (a.y.min(b.y).min(c.y).floor() as i32).max(by0);
        let y1 = (a.y.max(b.y).max(c.y).ceil() as i32).min(by1);
        for y in y0..y1 {
            for x in x0..x1 {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let wa = ((b.x - px) * (c.y - py) - (c.x - px) * (b.y - py)) / area;
                let wb = ((c.x - px) * (a.y - py) - (a.x - px) * (c.y - py)) / area;
                let wc = 1. - wa - wb;
                // Top-left fill rule approximated: half-open on the far
                // edges so shared edges are not drawn twice.
                if wa < 0. || wb < 0. || wc < 0. || (wa == 0. && a.x > px) || (wb == 0. && b.x > px) {
                    continue;
                }
                let mut col = [0f32; 4];
                for k in 0..4 {
                    col[k] = a.color[k] * wa + b.color[k] * wb + c.color[k] * wc;
                }
                let st = [a.tex[0] * wa + b.tex[0] * wb + c.tex[0] * wc, a.tex[1] * wa + b.tex[1] * wb + c.tex[1] * wc];
                self.fragment(x, y, col, tex.map(|t| (t, st)));
            }
        }
    }

    fn line(&mut self, a: Vertex, b: Vertex, tex: Option<&Texture>) {
        let (dx, dy) = (b.x - a.x, b.y - a.y);
        let steps = dx.abs().max(dy.abs()).ceil().max(1.) as i32;
        let width = self.line_width.round().max(1.) as i32;
        let (bx0, by0, bx1, by1) = self.bounds();
        for i in 0..steps {
            let t = i as f32 / steps as f32;
            let (x, y) = (a.x + dx * t, a.y + dy * t);
            let mut col = [0f32; 4];
            for k in 0..4 {
                col[k] = a.color[k] + (b.color[k] - a.color[k]) * t;
            }
            let st = [a.tex[0] + (b.tex[0] - a.tex[0]) * t, a.tex[1] + (b.tex[1] - a.tex[1]) * t];
            // Wide lines spread across the minor axis.
            for o in 0..width {
                let off = o - width / 2;
                let (px, py) = if dx.abs() >= dy.abs() {
                    (x.floor() as i32, y.floor() as i32 + off)
                } else {
                    (x.floor() as i32 + off, y.floor() as i32)
                };
                if px >= bx0 && px < bx1 && py >= by0 && py < by1 {
                    self.fragment(px, py, col, tex.map(|t| (t, st)));
                }
            }
        }
    }

    fn point(&mut self, v: Vertex, tex: Option<&Texture>) {
        let (bx0, by0, bx1, by1) = self.bounds();
        let (x, y) = (v.x.floor() as i32, v.y.floor() as i32);
        let n = self.point_size.round().max(1.) as i32;
        let lo = -(n / 2);
        for oy in lo..lo + n {
            for ox in lo..lo + n {
                let (px, py) = (x + ox, y + oy);
                if px >= bx0 && px < bx1 && py >= by0 && py < by1 {
                    self.fragment(px, py, v.color, tex.map(|t| (t, v.tex)));
                }
            }
        }
    }

    fn snapshot_attrib(&self) -> AttribSnapshot {
        AttribSnapshot {
            blend: self.blend,
            texture_2d: self.texture_2d,
            scissor_test: self.scissor_test,
            alpha_test: self.alpha_test,
            alpha_func: self.alpha_func,
            blend_src: self.blend_src,
            blend_dst: self.blend_dst,
            blend_src_a: self.blend_src_a,
            blend_dst_a: self.blend_dst_a,
            blend_eq: self.blend_eq,
            blend_color: self.blend_color,
            clear_color: self.clear_color,
            cur_color: self.cur_color,
            cur_tex: self.cur_tex,
            tex_env: self.tex_env,
            bound: self.bound,
            unpack: self.unpack,
            pack: self.pack,
            line_width: self.line_width,
            point_size: self.point_size,
            color_mask: self.color_mask,
            matrix_mode: self.matrix_mode,
        }
    }

    fn end(&mut self) {
        let Some(prim) = self.prim.take() else {
            self.set_error(GL_INVALID_OPERATION);
            return;
        };
        let v = core::mem::take(&mut self.verts);
        let tex = self.texture();
        let t = tex.as_ref();
        match prim {
            GL_POINTS => v.iter().for_each(|&p| self.point(p, t)),
            GL_LINES => v.chunks_exact(2).for_each(|p| self.line(p[0], p[1], t)),
            GL_LINE_STRIP | GL_LINE_LOOP => {
                for p in v.windows(2) {
                    self.line(p[0], p[1], t);
                }
                if prim == GL_LINE_LOOP && v.len() > 2 {
                    self.line(v[v.len() - 1], v[0], t);
                }
            }
            GL_TRIANGLES => v.chunks_exact(3).for_each(|p| self.triangle(p[0], p[1], p[2], t)),
            GL_TRIANGLE_STRIP => {
                for i in 2..v.len() {
                    self.triangle(v[i - 2], v[i - 1], v[i], t);
                }
            }
            GL_TRIANGLE_FAN | GL_POLYGON => {
                for i in 2..v.len() {
                    self.triangle(v[0], v[i - 1], v[i], t);
                }
            }
            GL_QUADS => v.chunks_exact(4).for_each(|q| {
                self.triangle(q[0], q[1], q[2], t);
                self.triangle(q[0], q[2], q[3], t);
            }),
            GL_QUAD_STRIP => {
                let mut i = 3;
                while i < v.len() {
                    self.triangle(v[i - 3], v[i - 2], v[i], t);
                    self.triangle(v[i - 3], v[i], v[i - 1], t);
                    i += 2;
                }
            }
            _ => {}
        }
    }
}

static CONTEXTS: Mutex<BTreeMap<u64, Arc<Mutex<Context>>>> = Mutex::new(BTreeMap::new());
/// The current context of each thread.
static CURRENT: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(0x4c00_0010);

fn current() -> Option<Arc<Mutex<Context>>> {
    let h = *CURRENT.lock().unwrap().get(&os_sys::gettid())?;
    CONTEXTS.lock().unwrap().get(&h).cloned()
}

/// Runs `f` on the current context; without one, GL calls do nothing.
fn with<R: Default>(f: impl FnOnce(&mut Context) -> R) -> R {
    match current() {
        Some(c) => f(&mut c.lock().unwrap()),
        None => R::default(),
    }
}

/// The finished frame of the context drawing into `hwnd`, for
/// SwapBuffers: (width, height, 0xAARRGGBB pixels from the top row).
pub(crate) fn frame(hwnd: u64) -> Option<(u32, u32, Vec<u32>)> {
    let contexts: Vec<_> = CONTEXTS.lock().unwrap().values().cloned().collect();
    contexts.iter().find_map(|c| {
        let c = c.lock().unwrap();
        (c.hwnd == hwnd && c.w > 0).then(|| (c.w, c.h, c.color.clone()))
    })
}

// ---- WGL -----------------------------------------------------------------------------------

extern "win64" fn wglCreateContextAttribsARB(dc: u64, _share: u64, _attribs: *const i32) -> u64 {
    wglCreateContext(dc)
}

extern "win64" fn wglSwapIntervalEXT(_interval: i32) -> i32 {
    1
}

extern "win64" fn wglGetExtensionsStringARB(_dc: u64) -> *const u8 {
    b"WGL_ARB_create_context WGL_ARB_create_context_profile WGL_EXT_swap_control WGL_ARB_extensions_string ".as_ptr()
}

extern "win64" fn wglGetExtensionsStringEXT() -> *const u8 {
    wglGetExtensionsStringARB(0)
}

extern "win64" fn wglCreateContext(dc: u64) -> u64 {
    let Some(hwnd) = crate::user32::dc_window(dc) else {
        return crate::kernel32::fail(crate::error::ERROR_INVALID_HANDLE, 0);
    };
    let h = NEXT.fetch_add(0x10, Ordering::Relaxed);
    let ctx = Context::new(dc, hwnd, Arc::new(Mutex::new(Textures::default())));
    CONTEXTS.lock().unwrap().insert(h, Arc::new(Mutex::new(ctx)));
    h
}

extern "win64" fn wglDeleteContext(h: u64) -> i32 {
    if CONTEXTS.lock().unwrap().remove(&h).is_none() {
        return crate::kernel32::fail(crate::error::ERROR_INVALID_HANDLE, 0);
    }
    CURRENT.lock().unwrap().retain(|_, c| *c != h);
    1
}

extern "win64" fn wglMakeCurrent(dc: u64, h: u64) -> i32 {
    let tid = os_sys::gettid();
    if h == 0 {
        CURRENT.lock().unwrap().remove(&tid);
        return 1;
    }
    let Some(c) = CONTEXTS.lock().unwrap().get(&h).cloned() else {
        return crate::kernel32::fail(crate::error::ERROR_INVALID_HANDLE, 0);
    };
    // A context is current in one thread at a time.
    if CURRENT.lock().unwrap().iter().any(|(t, x)| *x == h && *t != tid) {
        return crate::kernel32::fail(170, 0); // ERROR_BUSY
    }
    {
        let mut c = c.lock().unwrap();
        if dc != 0 {
            if let Some(hwnd) = crate::user32::dc_window(dc) {
                c.dc = dc;
                c.hwnd = hwnd;
            }
        }
        c.fit();
    }
    CURRENT.lock().unwrap().insert(tid, h);
    1
}

extern "win64" fn wglGetCurrentContext() -> u64 {
    CURRENT.lock().unwrap().get(&os_sys::gettid()).copied().unwrap_or(0)
}

extern "win64" fn wglGetCurrentDC() -> u64 {
    current().map_or(0, |c| c.lock().unwrap().dc)
}

/// wglShareLists: the second context uses the first one's texture names.
extern "win64" fn wglShareLists(from: u64, to: u64) -> i32 {
    let contexts = CONTEXTS.lock().unwrap();
    let (Some(a), Some(b)) = (contexts.get(&from), contexts.get(&to)) else {
        return crate::kernel32::fail(crate::error::ERROR_INVALID_HANDLE, 0);
    };
    let shared = a.lock().unwrap().textures.clone();
    let mut b = b.lock().unwrap();
    if !b.textures.lock().unwrap().map.is_empty() {
        return crate::kernel32::fail(crate::error::ERROR_INVALID_PARAMETER, 0); // the target already has objects
    }
    b.textures = shared;
    1
}

/// No extension functions are offered; core 1.1 functions are exports,
/// which wglGetProcAddress does not return on Windows either.
extern "win64" fn wglGetProcAddress(name: *const u8) -> u64 {
    proc_lookup(name)
}

fn proc_lookup(name: *const u8) -> u64 {
    if name.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 256 && unsafe { *name.add(len) } != 0 {
        len += 1;
    }
    let bytes = unsafe { core::slice::from_raw_parts(name, len) };
    if bytes == b"wglGetExtensionsStringEXT" {
        return wglGetExtensionsStringARB as *const () as u64;
    }
    for (n, a) in exports() {
        if n.as_bytes() == bytes {
            return a;
        }
    }
    0
}

// ---- GL ------------------------------------------------------------------------------------

extern "win64" fn glGetError() -> Enum {
    with(|c| core::mem::replace(&mut c.error, GL_NO_ERROR))
}

extern "win64" fn glGetString(name: Enum) -> *const u8 {
    let s: &'static [u8] = match name {
        0x1F00 => b"FerNT\0",
        0x1F01 => b"FerNT software rasterizer\0",
        0x1F02 => b"1.1.0 FerNT\0",
        0x1F03 => b"GL_EXT_bgra\0",
        _ => {
            with(|c| c.set_error(GL_INVALID_ENUM));
            return core::ptr::null();
        }
    };
    if current().is_none() {
        return core::ptr::null();
    }
    s.as_ptr()
}

extern "win64" fn glMatrixMode(mode: Enum) {
    with(|c| {
        if matches!(mode, GL_MODELVIEW | GL_PROJECTION | GL_TEXTURE) {
            c.matrix_mode = mode
        } else {
            c.set_error(GL_INVALID_ENUM)
        }
    })
}

extern "win64" fn glLoadIdentity() {
    with(|c| *c.top() = IDENTITY)
}

extern "win64" fn glPushMatrix() {
    with(|c| {
        let t = *c.top();
        if c.stack().len() >= STACK_DEPTH {
            c.set_error(GL_STACK_OVERFLOW)
        } else {
            c.stack().push(t)
        }
    })
}

extern "win64" fn glPopMatrix() {
    with(|c| {
        if c.stack().len() <= 1 {
            c.set_error(GL_STACK_UNDERFLOW)
        } else {
            c.stack().pop();
        }
    })
}

extern "win64" fn glOrtho(l: f64, r: f64, b: f64, t: f64, n: f64, f: f64) {
    with(|c| {
        if l == r || b == t || n == f {
            return c.set_error(GL_INVALID_VALUE);
        }
        let m: Mat = [
            (2. / (r - l)) as f32,
            0.,
            0.,
            0.,
            0.,
            (2. / (t - b)) as f32,
            0.,
            0.,
            0.,
            0.,
            (-2. / (f - n)) as f32,
            0.,
            (-(r + l) / (r - l)) as f32,
            (-(t + b) / (t - b)) as f32,
            (-(f + n) / (f - n)) as f32,
            1.,
        ];
        c.mult(&m);
    })
}

extern "win64" fn glTranslatef(x: f32, y: f32, z: f32) {
    with(|c| c.mult(&[1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., x, y, z, 1.]))
}

extern "win64" fn glScalef(x: f32, y: f32, z: f32) {
    with(|c| c.mult(&[x, 0., 0., 0., 0., y, 0., 0., 0., 0., z, 0., 0., 0., 0., 1.]))
}

extern "win64" fn glViewport(x: i32, y: i32, w: i32, h: i32) {
    with(|c| if w < 0 || h < 0 { c.set_error(GL_INVALID_VALUE) } else { c.viewport = [x, y, w, h] })
}

extern "win64" fn glScissor(x: i32, y: i32, w: i32, h: i32) {
    with(|c| if w < 0 || h < 0 { c.set_error(GL_INVALID_VALUE) } else { c.scissor = [x, y, w, h] })
}

fn capability(c: &mut Context, cap: Enum, on: bool) {
    match cap {
        GL_BLEND => c.blend = on,
        GL_TEXTURE_2D => c.texture_2d = on,
        GL_SCISSOR_TEST => c.scissor_test = on,
        GL_ALPHA_TEST => c.alpha_test = on,
        // Fixed-function state without visible effect here: depth and
        // stencil tests (no such buffers), dithering, culling of 2D
        // geometry, lighting, fog, smoothing hints.
        0x0B71 | 0x0B90 | 0x0BD0 | 0x0B44 | 0x0B50 | 0x0B60 | 0x0B20 | 0x0B41 | 0x0B10 | 0x0BF2 | 0x0C60 | 0x0C61
        | 0x8037 => {}
        _ => c.set_error(GL_INVALID_ENUM),
    }
}

extern "win64" fn glEnable(cap: Enum) {
    with(|c| capability(c, cap, true))
}

extern "win64" fn glDisable(cap: Enum) {
    with(|c| capability(c, cap, false))
}

extern "win64" fn glEnableClientState(array: Enum) {
    with(|c| client_enable(c, array, true))
}
extern "win64" fn glDisableClientState(array: Enum) {
    with(|c| client_enable(c, array, false))
}

extern "win64" fn glBlendFunc(s: Enum, d: Enum) {
    with(|c| {
        c.blend_src = s;
        c.blend_dst = d;
        c.blend_src_a = s;
        c.blend_dst_a = d;
    })
}

extern "win64" fn glShadeModel(_mode: Enum) {}

extern "win64" fn glHint(_target: Enum, _mode: Enum) {}

extern "win64" fn glLineWidth(w: f32) {
    with(|c| if w <= 0. { c.set_error(GL_INVALID_VALUE) } else { c.line_width = w })
}

extern "win64" fn glClearColor(r: f32, g: f32, b: f32, a: f32) {
    with(|c| c.clear_color = [r, g, b, a].map(|v| v.clamp(0., 1.)))
}

extern "win64" fn glClear(mask: u32) {
    with(|c| {
        if mask & !(GL_COLOR_BUFFER_BIT | 0x0100 | 0x0400 | 0x0200) != 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if mask & GL_COLOR_BUFFER_BIT == 0 {
            return;
        }
        let b = |v: f32| (v * 255. + 0.5) as u32;
        let [r, g, bl, a] = c.clear_color;
        let (x0, y0, x1, y1) = c.bounds();
        for y in y0.max(0)..y1.max(0) {
            for x in x0.max(0)..x1.max(0) {
                let i = (y as u32 * c.w + x as u32) as usize;
                let old = c.color[i];
                let channel = |new: u32, shift: u32, mask: bool| {
                    if mask {
                        new << shift
                    } else {
                        old & (0xFF << shift)
                    }
                };
                c.color[i] = channel(b(a), 24, c.color_mask[3])
                    | channel(b(r), 16, c.color_mask[0])
                    | channel(b(g), 8, c.color_mask[1])
                    | channel(b(bl), 0, c.color_mask[2]);
            }
        }
    })
}

extern "win64" fn glFlush() {}
extern "win64" fn glFinish() {}

extern "win64" fn glBegin(mode: Enum) {
    with(|c| {
        if c.prim.is_some() {
            return c.set_error(GL_INVALID_OPERATION);
        }
        if mode > GL_POLYGON {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.fit();
        c.prim = Some(mode);
    })
}

extern "win64" fn glEnd() {
    with(|c| c.end())
}

extern "win64" fn glVertex2f(x: f32, y: f32) {
    with(|c| c.vertex(x, y, 0.))
}
extern "win64" fn glVertex2i(x: i32, y: i32) {
    with(|c| c.vertex(x as f32, y as f32, 0.))
}
extern "win64" fn glVertex3f(x: f32, y: f32, z: f32) {
    with(|c| c.vertex(x, y, z))
}

extern "win64" fn glColor4ub(r: u8, g: u8, b: u8, a: u8) {
    with(|c| c.cur_color = [r, g, b, a].map(|v| v as f32 / 255.))
}
extern "win64" fn glColor3ub(r: u8, g: u8, b: u8) {
    glColor4ub(r, g, b, 255)
}
extern "win64" fn glColor4f(r: f32, g: f32, b: f32, a: f32) {
    with(|c| c.cur_color = [r, g, b, a])
}
extern "win64" fn glColor3f(r: f32, g: f32, b: f32) {
    glColor4f(r, g, b, 1.)
}
extern "win64" fn glColor4fv(v: *const f32) {
    if !v.is_null() {
        // SAFETY: the caller's four floats.
        let v = unsafe { core::ptr::read_unaligned(v as *const [f32; 4]) };
        glColor4f(v[0], v[1], v[2], v[3]);
    }
}

extern "win64" fn glTexCoord2f(s: f32, t: f32) {
    with(|c| c.cur_tex = [s, t])
}
extern "win64" fn glTexCoord2i(s: i32, t: i32) {
    glTexCoord2f(s as f32, t as f32)
}

/// Only GL_RENDER: selection and feedback are not offered.
extern "win64" fn glRenderMode(mode: Enum) -> i32 {
    with(|c| {
        if c.prim.is_some() {
            c.set_error(GL_INVALID_OPERATION);
        } else if mode != GL_RENDER {
            c.set_error(GL_INVALID_ENUM);
        }
        0
    })
}

extern "win64" fn glPixelStorei(name: Enum, v: i32) {
    with(|c| {
        let (pack, slot) = match name {
            GL_UNPACK_ROW_LENGTH => (false, 0),
            GL_UNPACK_SKIP_ROWS => (false, 1),
            GL_UNPACK_SKIP_PIXELS => (false, 2),
            GL_UNPACK_ALIGNMENT => (false, 3),
            GL_PACK_ROW_LENGTH => (true, 0),
            GL_PACK_SKIP_ROWS => (true, 1),
            GL_PACK_SKIP_PIXELS => (true, 2),
            GL_PACK_ALIGNMENT => (true, 3),
            _ => return c.set_error(GL_INVALID_ENUM),
        };
        if v < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if (slot == 3) && !matches!(v, 1 | 2 | 4 | 8) {
            return c.set_error(GL_INVALID_VALUE);
        }
        if pack {
            c.pack[slot] = v;
        } else {
            c.unpack[slot] = v;
        }
    })
}

extern "win64" fn glTexEnvf(target: Enum, name: Enum, v: f32) {
    glTexEnvi(target, name, v as i32)
}

extern "win64" fn glTexEnvi(target: Enum, name: Enum, v: i32) {
    with(|c| {
        if target != 0x2300 || name != GL_TEXTURE_ENV_MODE {
            return c.set_error(GL_INVALID_ENUM);
        }
        if !matches!(v, GL_MODULATE | GL_DECAL | GL_REPLACE | 0x0BE2) {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.tex_env = v;
    })
}

extern "win64" fn glTexParameteri(target: Enum, name: Enum, v: i32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        let bound = c.bound;
        let mut store = c.textures.lock().unwrap();
        let t = store.map.entry(bound).or_insert_with(Texture::new);
        let linear = !matches!(v, GL_NEAREST | GL_NEAREST_MIPMAP_NEAREST | GL_NEAREST_MIPMAP_LINEAR);
        match name {
            GL_TEXTURE_MIN_FILTER => t.min_linear = linear,
            GL_TEXTURE_MAG_FILTER => t.mag_linear = linear,
            GL_TEXTURE_WRAP_S => t.repeat_s = v == GL_REPEAT,
            GL_TEXTURE_WRAP_T => t.repeat_t = v == GL_REPEAT,
            _ => {
                drop(store);
                c.set_error(GL_INVALID_ENUM);
            }
        }
    })
}

extern "win64" fn glTexParameterf(target: Enum, name: Enum, v: f32) {
    glTexParameteri(target, name, v as i32)
}

extern "win64" fn glGenTextures(n: i32, out: *mut u32) {
    with(|c| {
        if n < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        let mut store = c.textures.lock().unwrap();
        for i in 0..n as usize {
            // Names bound without glGenTextures stay theirs: skip them
            // (and 0, which is no texture).
            let name = loop {
                store.next = store.next.wrapping_add(1);
                if store.next != 0 && !store.map.contains_key(&store.next) {
                    break store.next;
                }
            };
            store.map.insert(name, Texture::new());
            // SAFETY: the caller's array of `n` names.
            unsafe { *out.add(i) = name };
        }
    })
}

extern "win64" fn glDeleteTextures(n: i32, names: *const u32) {
    with(|c| {
        if n < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        for i in 0..n as usize {
            // SAFETY: the caller's array of `n` names.
            let name = unsafe { *names.add(i) };
            if name != 0 {
                c.textures.lock().unwrap().map.remove(&name);
                if c.bound == name {
                    c.bound = 0;
                }
            }
        }
    })
}

extern "win64" fn glIsTexture(name: u32) -> u8 {
    with(|c| (name != 0 && c.textures.lock().unwrap().map.contains_key(&name)) as u8)
}

extern "win64" fn glBindTexture(target: Enum, name: u32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.textures.lock().unwrap().map.entry(name).or_insert_with(Texture::new);
        c.bound = name;
    })
}

/// Texels of a client image as 0xAARRGGBB, honouring the unpack state.
fn unpack(c: &Context, w: u32, h: u32, format: Enum, kind: Enum, data: *const u8) -> Result<Vec<u32>, Enum> {
    if kind != 0x1401 {
        return Err(GL_INVALID_ENUM); // only GL_UNSIGNED_BYTE
    }
    let bpp = match format {
        0x1908 | 0x80E1 => 4, // RGBA, BGRA
        0x1907 | 0x80E0 => 3, // RGB, BGR
        0x190A => 2,          // LUMINANCE_ALPHA
        0x1906 | 0x1909 => 1, // ALPHA, LUMINANCE
        _ => return Err(GL_INVALID_ENUM),
    };
    if data.is_null() {
        return Ok(vec![0; (w * h) as usize]);
    }
    let [row_length, skip_rows, skip_pixels, align] = c.unpack.map(|v| v as usize);
    let row_px = if row_length > 0 { row_length } else { w as usize };
    let stride = (row_px * bpp).next_multiple_of(align);
    let mut out = Vec::with_capacity((w * h) as usize);
    for y in 0..h as usize {
        for x in 0..w as usize {
            // SAFETY: the caller's image of the size the unpack state gives.
            let p = unsafe { data.add((skip_rows + y) * stride + (skip_pixels + x) * bpp) };
            let b = |i: usize| unsafe { *p.add(i) } as u32;
            let (r, g, bl, a) = match format {
                0x1908 => (b(0), b(1), b(2), b(3)),
                0x80E1 => (b(2), b(1), b(0), b(3)),
                0x1907 => (b(0), b(1), b(2), 255),
                0x80E0 => (b(2), b(1), b(0), 255),
                0x190A => (b(0), b(0), b(0), b(1)),
                0x1906 => (0, 0, 0, b(0)),
                _ => (b(0), b(0), b(0), 255),
            };
            out.push(a << 24 | r << 16 | g << 8 | bl);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn glTexImage2D(
    target: Enum,
    level: i32,
    _internal: i32,
    w: i32,
    h: i32,
    border: i32,
    format: Enum,
    kind: Enum,
    data: *const u8,
) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if level < 0 || w < 0 || h < 0 || border != 0 || w as u32 > MAX_TEXTURE_SIZE || h as u32 > MAX_TEXTURE_SIZE {
            return c.set_error(GL_INVALID_VALUE);
        }
        // Mipmap levels beyond the base are kept by nobody: the base
        // level is what this rasterizer samples.
        if level > 0 {
            return;
        }
        let px = match unpack(c, w as u32, h as u32, format, kind, data) {
            Ok(p) => p,
            Err(e) => return c.set_error(e),
        };
        let bound = c.bound;
        let mut store = c.textures.lock().unwrap();
        let t = store.map.entry(bound).or_insert_with(Texture::new);
        t.w = w as u32;
        t.h = h as u32;
        t.px = px;
    })
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn glTexSubImage2D(
    target: Enum,
    level: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    format: Enum,
    kind: Enum,
    data: *const u8,
) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if level > 0 {
            return;
        }
        let bound = c.bound;
        let size = c.textures.lock().unwrap().map.get(&bound).map(|t| (t.w as i32, t.h as i32));
        let Some((tw, th)) = size else { return c.set_error(GL_INVALID_OPERATION) };
        if level < 0 || x < 0 || y < 0 || w < 0 || h < 0 || x + w > tw || y + h > th {
            return c.set_error(GL_INVALID_VALUE);
        }
        let px = match unpack(c, w as u32, h as u32, format, kind, data) {
            Ok(p) => p,
            Err(e) => return c.set_error(e),
        };
        let mut store = c.textures.lock().unwrap();
        let t = store.map.get_mut(&bound).expect("checked above");
        for row in 0..h as usize {
            let at = (y as usize + row) * t.w as usize + x as usize;
            t.px[at..at + w as usize].copy_from_slice(&px[row * w as usize..(row + 1) * w as usize]);
        }
    })
}

extern "win64" fn glGetIntegerv(name: Enum, out: *mut i32) {
    with(|c| {
        let v: Vec<i32> = match name {
            0x0BA2 => c.viewport.to_vec(),                              // GL_VIEWPORT
            0x0C10 => c.scissor.to_vec(),                               // GL_SCISSOR_BOX
            0x0D33 => vec![MAX_TEXTURE_SIZE as i32],                    // GL_MAX_TEXTURE_SIZE
            0x0D3A => vec![4096, 4096],                                 // GL_MAX_VIEWPORT_DIMS
            0x8069 => vec![c.bound as i32],                             // GL_TEXTURE_BINDING_2D
            0x0BA0 => vec![c.matrix_mode as i32],                       // GL_MATRIX_MODE
            0x0C40 => vec![GL_RENDER as i32],                           // GL_RENDER_MODE
            0x0BE1 => vec![c.blend_src as i32],                         // GL_BLEND_SRC
            0x0BE0 => vec![c.blend_dst as i32],                         // GL_BLEND_DST
            0x0BA3 => vec![c.stacks[0].len() as i32],                   // GL_MODELVIEW_STACK_DEPTH
            0x0BA4 => vec![c.stacks[1].len() as i32],                   // GL_PROJECTION_STACK_DEPTH
            0x0BA5 => vec![c.stacks[2].len() as i32],                   // GL_TEXTURE_STACK_DEPTH
            0x0D32 => vec![STACK_DEPTH as i32],                         // GL_MAX_MODELVIEW_STACK_DEPTH
            0x0D36 => vec![STACK_DEPTH as i32],                         // GL_MAX_PROJECTION_STACK_DEPTH
            0x0D50 => vec![4],                                          // GL_SUBPIXEL_BITS
            0x0D52..=0x0D55 => vec![8],                                 // GL_RED/GREEN/BLUE/ALPHA_BITS
            0x0D56 | 0x0D57 => vec![0],                                 // GL_DEPTH_BITS, GL_STENCIL_BITS
            0x0D05 => vec![c.pack[3]],                                  // GL_PACK_ALIGNMENT
            0x0BC0 => vec![c.alpha_test as i32],                        // GL_ALPHA_TEST
            0x0BC1 => vec![c.alpha_func.0 as i32],                      // GL_ALPHA_TEST_FUNC
            0x8009 => vec![c.blend_eq as i32],                          // GL_BLEND_EQUATION_RGB
            0x80CA => vec![c.blend_dst_a as i32],                       // GL_BLEND_DST_ALPHA
            0x80CB => vec![c.blend_src_a as i32],                       // GL_BLEND_SRC_ALPHA
            0x0C23 => c.color_mask.iter().map(|&b| b as i32).collect(), // GL_COLOR_WRITEMASK
            0x0C32 => vec![1],                                          // GL_DOUBLEBUFFER
            0x0C33 => vec![0],                                          // GL_STEREO
            0x84E0 => vec![0],                                          // GL_ACTIVE_TEXTURE
            0x84E2 => vec![1],                                          // GL_MAX_TEXTURE_UNITS
            0x86A2 => vec![0],                                          // GL_NUM_COMPRESSED_TEXTURE_FORMATS
            0x0D31 => vec![0],                                          // GL_MAX_LIGHTS
            _ => {
                if let Some(f) = query_floats(c, name) {
                    f.into_iter().map(|x| x as i32).collect()
                } else {
                    return c.set_error(GL_INVALID_ENUM);
                }
            }
        };
        if !out.is_null() {
            for (i, x) in v.iter().enumerate() {
                // SAFETY: the caller's array for this query.
                unsafe { *out.add(i) = *x };
            }
        }
    })
}

fn elem_size(kind: Enum) -> usize {
    match kind {
        GL_BYTE | GL_UNSIGNED_BYTE => 1,
        GL_SHORT | GL_UNSIGNED_SHORT => 2,
        GL_INT | GL_UNSIGNED_INT | GL_FLOAT => 4,
        GL_DOUBLE => 8,
        _ => 4,
    }
}

fn array_stride(a: &ClientArray) -> usize {
    if a.stride > 0 {
        a.stride as usize
    } else {
        a.size.max(1) as usize * elem_size(a.kind)
    }
}

fn read_num(addr: usize, kind: Enum) -> f32 {
    if addr == 0 {
        return 0.0;
    }
    // SAFETY: the caller's client array holds values of `kind`.
    unsafe {
        match kind {
            GL_BYTE => core::ptr::read_unaligned(addr as *const i8) as f32,
            GL_UNSIGNED_BYTE => core::ptr::read_unaligned(addr as *const u8) as f32,
            GL_SHORT => core::ptr::read_unaligned(addr as *const i16) as f32,
            GL_UNSIGNED_SHORT => core::ptr::read_unaligned(addr as *const u16) as f32,
            GL_INT => core::ptr::read_unaligned(addr as *const i32) as f32,
            GL_UNSIGNED_INT => core::ptr::read_unaligned(addr as *const u32) as f32,
            GL_DOUBLE => core::ptr::read_unaligned(addr as *const f64) as f32,
            _ => core::ptr::read_unaligned(addr as *const f32),
        }
    }
}

fn array_value(a: &ClientArray, index: usize, component: usize) -> f32 {
    if !a.enabled || a.ptr == 0 {
        return 0.0;
    }
    let offset = a.ptr + index * array_stride(a) + component * elem_size(a.kind);
    read_num(offset, a.kind)
}

fn fetch_vertex(c: &Context, index: usize) -> Option<(f32, f32, f32, [f32; 4], [f32; 2])> {
    if !c.vertex_array.enabled || c.vertex_array.ptr == 0 {
        return None;
    }
    let x = array_value(&c.vertex_array, index, 0);
    let y = array_value(&c.vertex_array, index, 1);
    let z = if c.vertex_array.size >= 3 { array_value(&c.vertex_array, index, 2) } else { 0.0 };
    let color = if c.color_array.enabled && c.color_array.ptr != 0 {
        let a = if c.color_array.size >= 4 { array_value(&c.color_array, index, 3) } else { 1.0 };
        [
            array_value(&c.color_array, index, 0),
            array_value(&c.color_array, index, 1),
            array_value(&c.color_array, index, 2),
            a,
        ]
    } else {
        c.cur_color
    };
    let tex = if c.tex_array.enabled && c.tex_array.ptr != 0 {
        let t = if c.tex_array.size >= 2 { array_value(&c.tex_array, index, 1) } else { 0.0 };
        [array_value(&c.tex_array, index, 0), t]
    } else {
        c.cur_tex
    };
    Some((x, y, z, color, tex))
}

fn draw_indexed(c: &mut Context, mode: Enum, indices: &[usize]) {
    if mode > GL_POLYGON {
        c.set_error(GL_INVALID_ENUM);
        return;
    }
    let mut fetched = Vec::with_capacity(indices.len());
    for &i in indices {
        if let Some(v) = fetch_vertex(c, i) {
            fetched.push(v);
        }
    }
    if fetched.is_empty() {
        return;
    }
    c.fit();
    c.prim = Some(mode);
    c.verts.clear();
    for (x, y, z, color, tex) in fetched {
        c.cur_color = color;
        c.cur_tex = tex;
        c.vertex(x, y, z);
    }
    c.end();
}

extern "win64" fn glVertexPointer(size: i32, kind: Enum, stride: i32, ptr: *const u8) {
    with(|c| {
        if !(2..=4).contains(&size) || !matches!(kind, GL_SHORT | GL_INT | GL_FLOAT | GL_DOUBLE) || stride < 0 {
            return c.set_error(if stride < 0 || !(2..=4).contains(&size) {
                GL_INVALID_VALUE
            } else {
                GL_INVALID_ENUM
            });
        }
        c.vertex_array = ClientArray { size, kind, stride, ptr: ptr as usize, enabled: c.vertex_array.enabled };
    })
}

extern "win64" fn glColorPointer(size: i32, kind: Enum, stride: i32, ptr: *const u8) {
    with(|c| {
        if !(3..=4).contains(&size) || stride < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if !matches!(
            kind,
            GL_BYTE | GL_UNSIGNED_BYTE | GL_SHORT | GL_UNSIGNED_SHORT | GL_INT | GL_UNSIGNED_INT | GL_FLOAT | GL_DOUBLE
        ) {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.color_array = ClientArray { size, kind, stride, ptr: ptr as usize, enabled: c.color_array.enabled };
    })
}

extern "win64" fn glTexCoordPointer(size: i32, kind: Enum, stride: i32, ptr: *const u8) {
    with(|c| {
        if !(1..=4).contains(&size) || stride < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if !matches!(
            kind,
            GL_BYTE | GL_UNSIGNED_BYTE | GL_SHORT | GL_UNSIGNED_SHORT | GL_INT | GL_UNSIGNED_INT | GL_FLOAT | GL_DOUBLE
        ) {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.tex_array = ClientArray { size, kind, stride, ptr: ptr as usize, enabled: c.tex_array.enabled };
    })
}

extern "win64" fn glNormalPointer(kind: Enum, stride: i32, ptr: *const u8) {
    with(|c| {
        if stride < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if !matches!(kind, GL_BYTE | GL_SHORT | GL_INT | GL_FLOAT | GL_DOUBLE) {
            return c.set_error(GL_INVALID_ENUM);
        }
        c.normal_array = ClientArray { size: 3, kind, stride, ptr: ptr as usize, enabled: c.normal_array.enabled };
    })
}

fn client_enable(c: &mut Context, array: Enum, on: bool) {
    match array {
        GL_VERTEX_ARRAY => c.vertex_array.enabled = on,
        GL_COLOR_ARRAY => c.color_array.enabled = on,
        GL_TEXTURE_COORD_ARRAY => c.tex_array.enabled = on,
        GL_NORMAL_ARRAY => c.normal_array.enabled = on,
        0x8077 | 0x8079 => {} // index and edge flag arrays have no effect here
        _ => c.set_error(GL_INVALID_ENUM),
    }
}

extern "win64" fn glDrawArrays(mode: Enum, first: i32, count: i32) {
    with(|c| {
        if c.prim.is_some() {
            return c.set_error(GL_INVALID_OPERATION);
        }
        if first < 0 || count < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if !c.vertex_array.enabled {
            return c.set_error(GL_INVALID_OPERATION);
        }
        let indices: Vec<usize> = (0..count as usize).map(|i| first as usize + i).collect();
        draw_indexed(c, mode, &indices);
    })
}

extern "win64" fn glDrawElements(mode: Enum, count: i32, kind: Enum, indices: *const u8) {
    with(|c| {
        if c.prim.is_some() {
            return c.set_error(GL_INVALID_OPERATION);
        }
        if count < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if indices.is_null() && count > 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if !matches!(kind, GL_UNSIGNED_BYTE | GL_UNSIGNED_SHORT | GL_UNSIGNED_INT) {
            return c.set_error(GL_INVALID_ENUM);
        }
        if !c.vertex_array.enabled {
            return c.set_error(GL_INVALID_OPERATION);
        }
        let mut list = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            // SAFETY: the caller's index array of `count` elements of `kind`.
            let idx = unsafe {
                match kind {
                    GL_UNSIGNED_BYTE => *indices.add(i) as usize,
                    GL_UNSIGNED_SHORT => core::ptr::read_unaligned(indices.add(i * 2) as *const u16) as usize,
                    _ => core::ptr::read_unaligned(indices.add(i * 4) as *const u32) as usize,
                }
            };
            list.push(idx);
        }
        draw_indexed(c, mode, &list);
    })
}

extern "win64" fn glArrayElement(index: i32) {
    with(|c| {
        if index < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if c.prim.is_none() {
            return;
        }
        if let Some((x, y, z, color, tex)) = fetch_vertex(c, index as usize) {
            c.cur_color = color;
            c.cur_tex = tex;
            c.vertex(x, y, z);
        }
    })
}

extern "win64" fn glGetPointerv(pname: Enum, out: *mut *mut u8) {
    with(|c| {
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let ptr = match pname {
            0x808E => c.vertex_array.ptr,
            0x808F => c.normal_array.ptr,
            0x8090 => c.color_array.ptr,
            0x8092 => c.tex_array.ptr,
            _ => return c.set_error(GL_INVALID_ENUM),
        };
        unsafe { *out = ptr as *mut u8 };
    })
}

// ---- extra immediate-mode, matrix and state calls --------------------------------------------

const PI_F32: f32 = 3.14159265358979323846;

fn sin_cos_deg(deg: f32) -> (f32, f32) {
    let mut a = deg % 360.0;
    if a > 180.0 {
        a -= 360.0;
    } else if a < -180.0 {
        a += 360.0;
    }
    let rad = a * (PI_F32 / 180.0);
    let x2 = rad * rad;
    let sin = rad * (1.0 - x2 / 6.0 + x2 * x2 / 120.0 - x2 * x2 * x2 / 5040.0 + x2 * x2 * x2 * x2 / 362880.0);
    let cos = 1.0 - x2 / 2.0 + x2 * x2 / 24.0 - x2 * x2 * x2 / 720.0 + x2 * x2 * x2 * x2 / 40320.0;
    (sin, cos)
}

extern "win64" fn glTranslated(x: f64, y: f64, z: f64) {
    glTranslatef(x as f32, y as f32, z as f32)
}
extern "win64" fn glScaled(x: f64, y: f64, z: f64) {
    glScalef(x as f32, y as f32, z as f32)
}
fn sqrt_f32(v: f32) -> f32 {
    if v <= 0.0 {
        return 0.0;
    }
    let mut x = v;
    let mut y = (x + 1.0) * 0.5;
    while y < x {
        x = y;
        y = (x + v / x) * 0.5;
    }
    x
}

extern "win64" fn glRotatef(angle: f32, x: f32, y: f32, z: f32) {
    with(|c| {
        let len = sqrt_f32(x * x + y * y + z * z);
        if len == 0.0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        let (x, y, z) = (x / len, y / len, z / len);
        let (s, co) = sin_cos_deg(angle);
        let t = 1.0 - co;
        let m: Mat = [
            t * x * x + co,
            t * x * y + s * z,
            t * x * z - s * y,
            0.,
            t * x * y - s * z,
            t * y * y + co,
            t * y * z + s * x,
            0.,
            t * x * z + s * y,
            t * y * z - s * x,
            t * z * z + co,
            0.,
            0.,
            0.,
            0.,
            1.,
        ];
        c.mult(&m);
    })
}
extern "win64" fn glRotated(angle: f64, x: f64, y: f64, z: f64) {
    glRotatef(angle as f32, x as f32, y as f32, z as f32)
}

fn load_matrix(c: &mut Context, m: *const f32, count: usize) {
    if m.is_null() {
        return c.set_error(GL_INVALID_VALUE);
    }
    let mut out = IDENTITY;
    for (i, slot) in out.iter_mut().enumerate().take(count.min(16)) {
        // SAFETY: the caller's matrix.
        *slot = unsafe { *m.add(i) };
    }
    *c.top() = out;
}
extern "win64" fn glLoadMatrixf(m: *const f32) {
    with(|c| load_matrix(c, m, 16))
}
extern "win64" fn glLoadMatrixd(m: *const f64) {
    with(|c| {
        if m.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let mut out = IDENTITY;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = unsafe { *m.add(i) } as f32;
        }
        *c.top() = out;
    })
}
extern "win64" fn glMultMatrixf(m: *const f32) {
    with(|c| {
        if m.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let mut out = [0f32; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = unsafe { *m.add(i) };
        }
        c.mult(&out);
    })
}
extern "win64" fn glMultMatrixd(m: *const f64) {
    with(|c| {
        if m.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let mut out = [0f32; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = unsafe { *m.add(i) } as f32;
        }
        c.mult(&out);
    })
}
extern "win64" fn glFrustum(l: f64, r: f64, b: f64, t: f64, n: f64, f: f64) {
    with(|c| {
        if l == r || b == t || n == f || n <= 0.0 || f <= 0.0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        let m: Mat = [
            (2. * n / (r - l)) as f32,
            0.,
            0.,
            0.,
            0.,
            (2. * n / (t - b)) as f32,
            0.,
            0.,
            ((r + l) / (r - l)) as f32,
            ((t + b) / (t - b)) as f32,
            (-(f + n) / (f - n)) as f32,
            -1.,
            0.,
            0.,
            (-2. * f * n / (f - n)) as f32,
            0.,
        ];
        c.mult(&m);
    })
}

extern "win64" fn glRectf(x1: f32, y1: f32, x2: f32, y2: f32) {
    with(|c| {
        if c.prim.is_some() {
            return c.set_error(GL_INVALID_OPERATION);
        }
        c.fit();
        c.prim = Some(GL_QUADS);
        c.verts.clear();
        c.vertex(x1, y1, 0.);
        c.vertex(x2, y1, 0.);
        c.vertex(x2, y2, 0.);
        c.vertex(x1, y2, 0.);
        c.end();
    })
}
extern "win64" fn glRecti(x1: i32, y1: i32, x2: i32, y2: i32) {
    glRectf(x1 as f32, y1 as f32, x2 as f32, y2 as f32)
}
extern "win64" fn glRectd(x1: f64, y1: f64, x2: f64, y2: f64) {
    glRectf(x1 as f32, y1 as f32, x2 as f32, y2 as f32)
}

extern "win64" fn glVertex2d(x: f64, y: f64) {
    glVertex2f(x as f32, y as f32)
}
extern "win64" fn glVertex3d(x: f64, y: f64, z: f64) {
    glVertex3f(x as f32, y as f32, z as f32)
}
extern "win64" fn glVertex4f(x: f32, y: f32, z: f32, w: f32) {
    let d = if w != 0.0 && w != 1.0 { 1.0 / w } else { 1.0 };
    glVertex3f(x * d, y * d, z * d)
}
extern "win64" fn glVertex4d(x: f64, y: f64, z: f64, w: f64) {
    glVertex4f(x as f32, y as f32, z as f32, w as f32)
}
extern "win64" fn glVertex2fv(v: *const f32) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1)] };
        glVertex2f(v[0], v[1]);
    }
}
extern "win64" fn glVertex3fv(v: *const f32) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2)] };
        glVertex3f(v[0], v[1], v[2]);
    }
}
extern "win64" fn glVertex4fv(v: *const f32) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2), *v.add(3)] };
        glVertex4f(v[0], v[1], v[2], v[3]);
    }
}
extern "win64" fn glNormal3f(_x: f32, _y: f32, _z: f32) {}
extern "win64" fn glNormal3d(_x: f64, _y: f64, _z: f64) {}
extern "win64" fn glNormal3fv(_v: *const f32) {}
extern "win64" fn glColor3d(r: f64, g: f64, b: f64) {
    glColor4f(r as f32, g as f32, b as f32, 1.0)
}
extern "win64" fn glColor4d(r: f64, g: f64, b: f64, a: f64) {
    glColor4f(r as f32, g as f32, b as f32, a as f32)
}
extern "win64" fn glColor3ubv(v: *const u8) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2)] };
        glColor3ub(v[0], v[1], v[2]);
    }
}
extern "win64" fn glColor4ubv(v: *const u8) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2), *v.add(3)] };
        glColor4ub(v[0], v[1], v[2], v[3]);
    }
}
extern "win64" fn glColor3fv(v: *const f32) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2)] };
        glColor3f(v[0], v[1], v[2]);
    }
}
extern "win64" fn glColor3bv(v: *const i8) {
    if !v.is_null() {
        let v = unsafe { [*v, *v.add(1), *v.add(2)] };
        glColor3ub(v[0] as u8, v[1] as u8, v[2] as u8);
    }
}
extern "win64" fn glTexCoord1f(s: f32) {
    glTexCoord2f(s, 0.0)
}
extern "win64" fn glTexCoord1d(s: f64) {
    glTexCoord2f(s as f32, 0.0)
}
extern "win64" fn glTexCoord2d(s: f64, t: f64) {
    glTexCoord2f(s as f32, t as f32)
}
extern "win64" fn glTexCoord3f(s: f32, t: f32, _r: f32) {
    glTexCoord2f(s, t)
}
extern "win64" fn glTexCoord3d(s: f64, t: f64, _r: f64) {
    glTexCoord2f(s as f32, t as f32)
}
extern "win64" fn glTexCoord4f(s: f32, t: f32, _r: f32, _q: f32) {
    glTexCoord2f(s, t)
}
extern "win64" fn glTexCoord4d(s: f64, t: f64, _r: f64, _q: f64) {
    glTexCoord2f(s as f32, t as f32)
}
extern "win64" fn glTexCoord2fv(v: *const f32) {
    if !v.is_null() {
        glTexCoord2f(unsafe { *v }, unsafe { *v.add(1) });
    }
}
extern "win64" fn glTexCoord2dv(v: *const f64) {
    if !v.is_null() {
        glTexCoord2f(unsafe { *v } as f32, unsafe { *v.add(1) } as f32);
    }
}
extern "win64" fn glTexCoord3fv(v: *const f32) {
    if !v.is_null() {
        glTexCoord2f(unsafe { *v }, unsafe { *v.add(1) });
    }
}
extern "win64" fn glTexCoord4fv(v: *const f32) {
    if !v.is_null() {
        glTexCoord2f(unsafe { *v }, unsafe { *v.add(1) });
    }
}
// ---- additional state, queries, readback and WGL lookup --------------------------------------

extern "win64" fn glColorMask(r: i32, g: i32, b: i32, a: i32) {
    with(|c| c.color_mask = [r != 0, g != 0, b != 0, a != 0])
}
extern "win64" fn glDepthMask(_flag: i32) {}
extern "win64" fn glDepthFunc(func: Enum) {
    if !(0x0200..=0x0207).contains(&func) {
        with(|c| c.set_error(GL_INVALID_ENUM));
    }
}
extern "win64" fn glDepthRange(_near: f64, _far: f64) {}
extern "win64" fn glClearDepth(_depth: f64) {}
extern "win64" fn glAlphaFunc(func: Enum, reference: f32) {
    with(|c| {
        if !(0x0200..=0x0207).contains(&func) {
            c.set_error(GL_INVALID_ENUM);
        } else {
            c.alpha_func = (func, reference);
        }
    })
}
extern "win64" fn glBlendFuncSeparate(src_rgb: Enum, dst_rgb: Enum, src_a: Enum, dst_a: Enum) {
    with(|c| {
        c.blend_src = src_rgb;
        c.blend_dst = dst_rgb;
        c.blend_src_a = src_a;
        c.blend_dst_a = dst_a;
    })
}
extern "win64" fn glBlendColor(r: f32, g: f32, b: f32, a: f32) {
    with(|c| c.blend_color = [r.clamp(0., 1.), g.clamp(0., 1.), b.clamp(0., 1.), a.clamp(0., 1.)])
}
extern "win64" fn glBlendEquation(mode: Enum) {
    with(|c| {
        if matches!(mode, 0x8006 | 0x8007 | 0x8008 | 0x800A | 0x800B) {
            c.blend_eq = mode;
        } else {
            c.set_error(GL_INVALID_ENUM);
        }
    })
}
extern "win64" fn glCullFace(mode: Enum) {
    if !matches!(mode, 0x0404 | 0x0405 | 0x0406 | 0x0407 | 0x0408) {
        with(|c| c.set_error(GL_INVALID_ENUM));
    }
}
extern "win64" fn glFrontFace(mode: Enum) {
    if !matches!(mode, 0x0900 | 0x0901) {
        with(|c| c.set_error(GL_INVALID_ENUM));
    }
}
extern "win64" fn glPolygonMode(face: Enum, mode: Enum) {
    if !matches!(face, 0x0404 | 0x0405) || !matches!(mode, 0x1B01 | 0x1B02) {
        with(|c| c.set_error(GL_INVALID_ENUM));
    }
}
extern "win64" fn glPointSize(size: f32) {
    with(|c| {
        if size <= 0.0 || !size.is_finite() {
            c.set_error(GL_INVALID_VALUE);
        } else {
            c.point_size = size;
        }
    })
}
extern "win64" fn glLineStipple(_factor: i32, _pattern: u16) {}
extern "win64" fn glDrawBuffer(_mode: Enum) {}
extern "win64" fn glReadBuffer(_mode: Enum) {}

extern "win64" fn glPushAttrib(mask: u32) {
    with(|c| {
        let _ = mask;
        if c.attrib_stack.len() >= 16 {
            return c.set_error(GL_STACK_OVERFLOW);
        }
        let snap = c.snapshot_attrib();
        c.attrib_stack.push(snap);
    })
}
extern "win64" fn glPopAttrib() {
    with(|c| {
        let Some(s) = c.attrib_stack.pop() else {
            return c.set_error(GL_STACK_UNDERFLOW);
        };
        c.blend = s.blend;
        c.texture_2d = s.texture_2d;
        c.scissor_test = s.scissor_test;
        c.alpha_test = s.alpha_test;
        c.alpha_func = s.alpha_func;
        c.blend_src = s.blend_src;
        c.blend_dst = s.blend_dst;
        c.blend_src_a = s.blend_src_a;
        c.blend_dst_a = s.blend_dst_a;
        c.blend_eq = s.blend_eq;
        c.blend_color = s.blend_color;
        c.clear_color = s.clear_color;
        c.cur_color = s.cur_color;
        c.cur_tex = s.cur_tex;
        c.tex_env = s.tex_env;
        c.bound = s.bound;
        c.unpack = s.unpack;
        c.pack = s.pack;
        c.line_width = s.line_width;
        c.point_size = s.point_size;
        c.color_mask = s.color_mask;
        c.matrix_mode = s.matrix_mode;
    })
}

extern "win64" fn glPushClientAttrib(mask: u32) {
    with(|c| {
        let _ = mask;
        if c.client_stack.len() >= 16 {
            return c.set_error(GL_STACK_OVERFLOW);
        }
        c.client_stack.push(ClientSnapshot {
            vertex: c.vertex_array,
            color: c.color_array,
            tex: c.tex_array,
            normal: c.normal_array,
        });
    })
}
extern "win64" fn glPopClientAttrib() {
    with(|c| {
        let Some(s) = c.client_stack.pop() else {
            return c.set_error(GL_STACK_UNDERFLOW);
        };
        c.vertex_array = s.vertex;
        c.color_array = s.color;
        c.tex_array = s.tex;
        c.normal_array = s.normal;
    })
}

extern "win64" fn glIsEnabled(cap: Enum) -> u8 {
    with(|c| match cap {
        GL_BLEND => c.blend as u8,
        GL_TEXTURE_2D => c.texture_2d as u8,
        GL_SCISSOR_TEST => c.scissor_test as u8,
        GL_ALPHA_TEST => c.alpha_test as u8,
        0x0B71 | 0x0B90 | 0x0BD0 | 0x0B44 | 0x0B50 | 0x0B60 | 0x0B20 | 0x0B41 | 0x0B10 | 0x0BF2 | 0x0C60 | 0x0C61
        | 0x8037 => 0,
        _ => {
            c.set_error(GL_INVALID_ENUM);
            0
        }
    })
}

fn query_floats(c: &Context, name: Enum) -> Option<Vec<f32>> {
    match name {
        0x0BA6 => Some(c.stacks[0].last().copied().unwrap_or(IDENTITY).to_vec()),
        0x0BA7 => Some(c.stacks[1].last().copied().unwrap_or(IDENTITY).to_vec()),
        0x0BA8 => Some(c.stacks[2].last().copied().unwrap_or(IDENTITY).to_vec()),
        0x0B00 => Some(c.cur_color.to_vec()),
        0x0C22 => Some(c.clear_color.to_vec()),
        0x8005 => Some(c.blend_color.to_vec()),
        0x0BA2 => Some(c.viewport.iter().map(|&v| v as f32).collect()),
        0x0C10 => Some(c.scissor.iter().map(|&v| v as f32).collect()),
        0x0B21 => Some(vec![c.line_width]),
        0x0B11 => Some(vec![c.point_size]),
        0x0BC2 => Some(vec![c.alpha_func.1]),
        0x0B54 => Some(vec![0.0]),
        _ => None,
    }
}

extern "win64" fn glGetFloatv(name: Enum, out: *mut f32) {
    with(|c| {
        let Some(v) = query_floats(c, name) else {
            return c.set_error(GL_INVALID_ENUM);
        };
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        for (i, x) in v.iter().enumerate() {
            unsafe { *out.add(i) = *x };
        }
    })
}
extern "win64" fn glGetDoublev(name: Enum, out: *mut f64) {
    with(|c| {
        let Some(v) = query_floats(c, name) else {
            return c.set_error(GL_INVALID_ENUM);
        };
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        for (i, x) in v.iter().enumerate() {
            unsafe { *out.add(i) = *x as f64 };
        }
    })
}
extern "win64" fn glGetBooleanv(name: Enum, out: *mut u8) {
    with(|c| {
        let Some(v) = query_floats(c, name) else {
            return c.set_error(GL_INVALID_ENUM);
        };
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        for (i, x) in v.iter().enumerate() {
            unsafe { *out.add(i) = (*x != 0.0) as u8 };
        }
    })
}

fn tex_param_value(min_linear: bool, mag_linear: bool, repeat_s: bool, repeat_t: bool, name: Enum) -> Option<i32> {
    Some(match name {
        GL_TEXTURE_MIN_FILTER => {
            if min_linear {
                0x2601
            } else {
                0x2600
            }
        }
        GL_TEXTURE_MAG_FILTER => {
            if mag_linear {
                0x2601
            } else {
                0x2600
            }
        }
        GL_TEXTURE_WRAP_S => {
            if repeat_s {
                GL_REPEAT
            } else {
                0x812F
            }
        }
        GL_TEXTURE_WRAP_T => {
            if repeat_t {
                GL_REPEAT
            } else {
                0x812F
            }
        }
        _ => return None,
    })
}

extern "win64" fn glGetTexParameteriv(target: Enum, name: Enum, out: *mut i32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let bound = c.bound;
        let flags = {
            let store = c.textures.lock().unwrap();
            store.map.get(&bound).map(|t| (t.min_linear, t.mag_linear, t.repeat_s, t.repeat_t))
        };
        let Some((a, b, d, e)) = flags else { return c.set_error(GL_INVALID_OPERATION) };
        let Some(v) = tex_param_value(a, b, d, e, name) else { return c.set_error(GL_INVALID_ENUM) };
        unsafe { *out = v };
    })
}
extern "win64" fn glGetTexParameterfv(target: Enum, name: Enum, out: *mut f32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let bound = c.bound;
        let flags = {
            let store = c.textures.lock().unwrap();
            store.map.get(&bound).map(|t| (t.min_linear, t.mag_linear, t.repeat_s, t.repeat_t))
        };
        let Some((a, b, d, e)) = flags else { return c.set_error(GL_INVALID_OPERATION) };
        let Some(v) = tex_param_value(a, b, d, e, name) else { return c.set_error(GL_INVALID_ENUM) };
        unsafe { *out = v as f32 };
    })
}
extern "win64" fn glGetTexEnviv(target: Enum, name: Enum, out: *mut i32) {
    with(|c| {
        if target != 0x2300 || name != GL_TEXTURE_ENV_MODE {
            return c.set_error(GL_INVALID_ENUM);
        }
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        unsafe { *out = c.tex_env };
    })
}
extern "win64" fn glGetTexEnvfv(target: Enum, name: Enum, out: *mut f32) {
    with(|c| {
        if target != 0x2300 || name != GL_TEXTURE_ENV_MODE {
            return c.set_error(GL_INVALID_ENUM);
        }
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        unsafe { *out = c.tex_env as f32 };
    })
}

extern "win64" fn glTexParameteriv(target: Enum, name: Enum, params: *const i32) {
    if params.is_null() {
        return with(|c| c.set_error(GL_INVALID_VALUE));
    }
    glTexParameteri(target, name, unsafe { *params });
}
extern "win64" fn glTexParameterfv(target: Enum, name: Enum, params: *const f32) {
    if params.is_null() {
        return with(|c| c.set_error(GL_INVALID_VALUE));
    }
    glTexParameteri(target, name, unsafe { *params } as i32);
}
extern "win64" fn glTexEnviv(target: Enum, name: Enum, params: *const i32) {
    if params.is_null() {
        return with(|c| c.set_error(GL_INVALID_VALUE));
    }
    glTexEnvi(target, name, unsafe { *params });
}
extern "win64" fn glTexEnvfv(target: Enum, name: Enum, params: *const f32) {
    if params.is_null() {
        return with(|c| c.set_error(GL_INVALID_VALUE));
    }
    glTexEnvi(target, name, unsafe { *params } as i32);
}

extern "win64" fn glGetTexLevelParameteriv(target: Enum, level: i32, name: Enum, out: *mut i32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if level != 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if out.is_null() {
            return c.set_error(GL_INVALID_VALUE);
        }
        let bound = c.bound;
        let dims = {
            let store = c.textures.lock().unwrap();
            store.map.get(&bound).map(|t| (t.w, t.h))
        };
        let Some((tw, th)) = dims else { return c.set_error(GL_INVALID_OPERATION) };
        let v = match name {
            0x1000 => tw as i32,  // GL_TEXTURE_WIDTH
            0x1001 => th as i32,  // GL_TEXTURE_HEIGHT
            0x1003 => 0x1908,     // GL_RGBA internal format
            0x1005 => 0,          // GL_TEXTURE_BORDER
            0x1006 => 4,          // GL_TEXTURE_COMPONENTS
            0x805C..=0x805F => 8, // component sizes
            _ => return c.set_error(GL_INVALID_ENUM),
        };
        unsafe { *out = v };
    })
}

/// Reads the current back buffer into `pixels` in GL order (bottom row first).
extern "win64" fn glReadPixels(x: i32, y: i32, w: i32, h: i32, format: Enum, kind: Enum, pixels: *mut u8) {
    with(|c| {
        if w < 0 || h < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if kind != GL_UNSIGNED_BYTE {
            return c.set_error(GL_INVALID_ENUM);
        }
        let bpp = match format {
            0x1908 | 0x80E1 => 4,          // RGBA, BGRA
            0x1907 | 0x80E0 => 3,          // RGB, BGR
            0x1903 | 0x1909 | 0x1906 => 1, // RED, LUMINANCE, ALPHA
            _ => return c.set_error(GL_INVALID_ENUM),
        };
        if pixels.is_null() && w > 0 && h > 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if c.w == 0 || c.h == 0 {
            return;
        }
        let [row_len, skip_rows, skip_pixels, align] = c.pack;
        let row_px = if row_len > 0 { row_len as usize } else { w as usize };
        let stride = (row_px * bpp).next_multiple_of(align.max(1) as usize);
        for row in 0..h as usize {
            let sy = c.h as i32 - 1 - (y + row as i32);
            if sy < 0 || sy >= c.h as i32 {
                continue;
            }
            for col in 0..w as usize {
                let sx = x + col as i32;
                if sx < 0 || sx >= c.w as i32 {
                    continue;
                }
                let p = c.color[sy as usize * c.w as usize + sx as usize];
                let (a, r, g, b) = ((p >> 24) as u8, (p >> 16) as u8, (p >> 8) as u8, p as u8);
                let at =
                    unsafe { pixels.add((skip_rows as usize + row) * stride + (skip_pixels as usize + col) * bpp) };
                let bytes: [u8; 4] = match format {
                    0x1908 => [r, g, b, a],
                    0x80E1 => [b, g, r, a],
                    0x1907 => [r, g, b, 0],
                    0x80E0 => [b, g, r, 0],
                    0x1903 => [r, 0, 0, 0],
                    0x1909 => [r, 0, 0, 0],
                    _ => [a, 0, 0, 0],
                };
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bpp) };
            }
        }
    })
}

extern "win64" fn glCopyTexSubImage2D(target: Enum, level: i32, xoff: i32, yoff: i32, x: i32, y: i32, w: i32, h: i32) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if level != 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if xoff < 0 || yoff < 0 || x < 0 || y < 0 || w < 0 || h < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        c.fit();
        let bound = c.bound;
        let mut store = c.textures.lock().unwrap();
        let Some(t) = store.map.get_mut(&bound) else {
            drop(store);
            return c.set_error(GL_INVALID_OPERATION);
        };
        if xoff + w > t.w as i32 || yoff + h > t.h as i32 {
            drop(store);
            return c.set_error(GL_INVALID_VALUE);
        }
        for row in 0..h as usize {
            let sy = c.h as i32 - 1 - (y + row as i32);
            if sy < 0 || sy >= c.h as i32 {
                continue;
            }
            for col in 0..w as usize {
                let sx = x + col as i32;
                if sx < 0 || sx >= c.w as i32 {
                    continue;
                }
                let p = c.color[sy as usize * c.w as usize + sx as usize];
                let (a, r, g, b) = ((p >> 24) & 255, (p >> 16) & 255, (p >> 8) & 255, p & 255);
                let dst = (yoff as usize + row) * t.w as usize + (xoff as usize + col);
                t.px[dst] = a << 24 | r << 16 | g << 8 | b;
            }
        }
    })
}

extern "win64" fn glCopyTexImage2D(
    target: Enum,
    level: i32,
    _internal: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    _border: i32,
) {
    with(|c| {
        if target != GL_TEXTURE_2D {
            return c.set_error(GL_INVALID_ENUM);
        }
        if level != 0 || w < 0 || h < 0 {
            return c.set_error(GL_INVALID_VALUE);
        }
        if w as u32 > MAX_TEXTURE_SIZE || h as u32 > MAX_TEXTURE_SIZE {
            return c.set_error(GL_INVALID_VALUE);
        }
        c.fit();
        let bound = c.bound;
        let mut store = c.textures.lock().unwrap();
        let t = store.map.entry(bound).or_insert_with(Texture::new);
        t.w = w as u32;
        t.h = h as u32;
        t.px = vec![0; (w * h) as usize];
        for row in 0..h as usize {
            let sy = c.h as i32 - 1 - (y + row as i32);
            if sy < 0 || sy >= c.h as i32 {
                continue;
            }
            for col in 0..w as usize {
                let sx = x + col as i32;
                if sx < 0 || sx >= c.w as i32 {
                    continue;
                }
                let p = c.color[sy as usize * c.w as usize + sx as usize];
                let (a, r, g, b) = ((p >> 24) & 255, (p >> 16) & 255, (p >> 8) & 255, p & 255);
                t.px[row * w as usize + col] = a << 24 | r << 16 | g << 8 | b;
            }
        }
    })
}

extern "win64" fn wglCopyContext(_src: u64, _dst: u64, _mask: u32) -> i32 {
    0
}
extern "win64" fn wglCreateLayerContext(dc: u64, _plane: i32) -> u64 {
    wglCreateContext(dc)
}
extern "win64" fn wglDescribeLayerPlane(_dc: u64, _plane: i32, _format: i32, _size: u32, _data: *mut u8) -> i32 {
    0
}
extern "win64" fn wglSetLayerPaletteEntries(
    _dc: u64,
    _plane: i32,
    _start: i32,
    _count: i32,
    _colors: *const u8,
) -> i32 {
    0
}
extern "win64" fn wglGetLayerPaletteEntries(_dc: u64, _plane: i32, _start: i32, _count: i32, _colors: *mut u8) -> i32 {
    0
}
extern "win64" fn wglRealizeLayerPalette(_dc: u64, _plane: i32, _realize: i32) -> i32 {
    0
}
extern "win64" fn wglSwapLayerBuffers(_dc: u64, _planes: u32) -> i32 {
    1
}
extern "win64" fn wglUseFontBitmapsA(_dc: u64, _first: u32, _count: u32, _base: u32) -> i32 {
    0
}
extern "win64" fn wglUseFontBitmapsW(_dc: u64, _first: u32, _count: u32, _base: u32) -> i32 {
    0
}
extern "win64" fn wglUseFontOutlinesA(
    _dc: u64,
    _first: u32,
    _count: u32,
    _base: u32,
    _deviation_bits: u64,
    _format: u64,
    _metrics: u64,
) -> i32 {
    0
}
extern "win64" fn wglUseFontOutlinesW(
    _dc: u64,
    _first: u32,
    _count: u32,
    _base: u32,
    _deviation_bits: u64,
    _format: u64,
    _metrics: u64,
) -> i32 {
    0
}
extern "win64" fn wglGetDefaultProcAddress(name: *const u8) -> u64 {
    proc_lookup(name)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_identity_and_sine() {
        let m = mul(&IDENTITY, &IDENTITY);
        for (a, b) in m.iter().zip(IDENTITY.iter()) {
            assert_eq!(a, b);
        }
        let v = apply(&IDENTITY, [1.0, 2.0, 3.0, 1.0]);
        assert_eq!(v, [1.0, 2.0, 3.0, 1.0]);
        let (s, c) = sin_cos_deg(90.0);
        assert!(s > 0.9999 && s < 1.0001);
        assert!(c > -0.0001 && c < 0.0001);
    }

    #[test]
    fn texture_sampling_and_half_open_edges() {
        let t = Texture {
            w: 2,
            h: 1,
            px: vec![0xFF00_0000, 0xFFFF_FFFF],
            min_linear: false,
            mag_linear: false,
            repeat_s: true,
            repeat_t: true,
        };
        assert_eq!(t.sample(0.1, 0.5), [0.0, 0.0, 0.0, 1.0]);
        assert_eq!(t.sample(0.6, 0.5), [1.0, 1.0, 1.0, 1.0]);
        assert_eq!(t.sample(1.1, 0.5), [0.0, 0.0, 0.0, 1.0]);
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        wglCreateContext,
        wglCreateContextAttribsARB,
        wglSwapIntervalEXT,
        wglGetExtensionsStringARB,
        wglGetExtensionsStringEXT,
        wglDeleteContext,
        wglMakeCurrent,
        wglGetCurrentContext,
        wglGetCurrentDC,
        wglShareLists,
        wglGetProcAddress,
        wglCopyContext,
        wglCreateLayerContext,
        wglDescribeLayerPlane,
        wglSetLayerPaletteEntries,
        wglGetLayerPaletteEntries,
        wglRealizeLayerPalette,
        wglSwapLayerBuffers,
        wglUseFontBitmapsA,
        wglUseFontBitmapsW,
        wglUseFontOutlinesA,
        wglUseFontOutlinesW,
        wglGetDefaultProcAddress,
        glGetError,
        glGetString,
        glMatrixMode,
        glLoadIdentity,
        glPushMatrix,
        glPopMatrix,
        glOrtho,
        glTranslatef,
        glScalef,
        glViewport,
        glScissor,
        glEnable,
        glDisable,
        glEnableClientState,
        glDisableClientState,
        glBlendFunc,
        glShadeModel,
        glHint,
        glLineWidth,
        glClearColor,
        glClear,
        glFlush,
        glFinish,
        glBegin,
        glEnd,
        glVertex2f,
        glVertex2i,
        glVertex3f,
        glColor4ub,
        glColor3ub,
        glColor4f,
        glColor3f,
        glColor4fv,
        glTexCoord2f,
        glTexCoord2i,
        glRenderMode,
        glPixelStorei,
        glTexEnvf,
        glTexEnvi,
        glTexParameteri,
        glTexParameterf,
        glGenTextures,
        glDeleteTextures,
        glIsTexture,
        glBindTexture,
        glTexImage2D,
        glTexSubImage2D,
        glGetIntegerv,
        glTranslatef,
        glTranslated,
        glScalef,
        glScaled,
        glRotatef,
        glRotated,
        glLoadMatrixf,
        glLoadMatrixd,
        glMultMatrixf,
        glMultMatrixd,
        glFrustum,
        glRectf,
        glRecti,
        glRectd,
        glVertex2d,
        glVertex3d,
        glVertex4f,
        glVertex4d,
        glVertex2fv,
        glVertex3fv,
        glVertex4fv,
        glNormal3f,
        glNormal3d,
        glNormal3fv,
        glColor3d,
        glColor4d,
        glColor3ubv,
        glColor4ubv,
        glColor3fv,
        glColor3bv,
        glTexCoord1f,
        glTexCoord1d,
        glTexCoord2d,
        glTexCoord2fv,
        glTexCoord2dv,
        glTexCoord3f,
        glTexCoord3fv,
        glTexCoord3d,
        glTexCoord4f,
        glTexCoord4fv,
        glTexCoord4d,
        glColorMask,
        glDepthMask,
        glDepthFunc,
        glDepthRange,
        glClearDepth,
        glAlphaFunc,
        glBlendFuncSeparate,
        glBlendColor,
        glBlendEquation,
        glCullFace,
        glFrontFace,
        glPolygonMode,
        glPointSize,
        glLineStipple,
        glDrawBuffer,
        glReadBuffer,
        glPushAttrib,
        glPopAttrib,
        glPushClientAttrib,
        glPopClientAttrib,
        glIsEnabled,
        glGetFloatv,
        glGetDoublev,
        glGetBooleanv,
        glGetPointerv,
        glGetTexParameteriv,
        glGetTexParameterfv,
        glGetTexEnviv,
        glGetTexEnvfv,
        glGetTexLevelParameteriv,
        glTexParameteriv,
        glTexParameterfv,
        glTexEnviv,
        glTexEnvfv,
        glVertexPointer,
        glColorPointer,
        glTexCoordPointer,
        glNormalPointer,
        glDrawArrays,
        glDrawElements,
        glArrayElement,
        glReadPixels,
        glCopyTexSubImage2D,
        glCopyTexImage2D,
    ]
}
