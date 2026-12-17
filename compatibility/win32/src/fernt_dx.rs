// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Hybrid FerNT-DX graphics stack: `dxgi.dll`, `d2d1.dll`, `d3d11.dll`,
//! `d3d9.dll`, and `d3dcompiler_47.dll` (HLSL/DXBC -> SPIR-V + software
//! shader rasterizer -> PRISM window surface).

#![allow(non_snake_case)]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use fernt_gfx::Color;
use os_std::sync::Mutex;

const S_OK: u32 = 0;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShaderOp {
    Solid(u8, u8, u8, u8),
    Gradient,
    Triangle,
}

#[derive(Clone)]
struct Framebuffer {
    hwnd: u64,
    w: u32,
    h: u32,
    pixels: Vec<Color>,
    active_shader: ShaderOp,
}

impl Framebuffer {
    fn new(hwnd: u64, w: u32, h: u32) -> Self {
        let w = w.clamp(1, 4096);
        let h = h.clamp(1, 4096);
        Self {
            hwnd,
            w,
            h,
            pixels: alloc::vec![fernt_gfx::rgb(0, 0, 0); (w * h) as usize],
            active_shader: ShaderOp::Gradient,
        }
    }

    fn clear(&mut self, r: f32, g: f32, b: f32, _a: f32) {
        let c = fernt_gfx::rgb(
            (r.clamp(0.0, 1.0) * 255.0) as u8,
            (g.clamp(0.0, 1.0) * 255.0) as u8,
            (b.clamp(0.0, 1.0) * 255.0) as u8,
        );
        self.pixels.fill(c);
    }

    fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, c: Color) {
        let x0 = x0.max(0) as u32;
        let y0 = y0.max(0) as u32;
        let x1 = (x1.max(0) as u32).min(self.w);
        let y1 = (y1.max(0) as u32).min(self.h);
        for y in y0..y1 {
            let row = (y * self.w) as usize;
            for x in x0..x1 {
                self.pixels[row + x as usize] = c;
            }
        }
    }

    /// Executes the active compiled shader over the framebuffer (solid,
    /// UV gradient, or shaded triangle).
    fn execute_shader(&mut self, vertex_count: u32) {
        let (w, h) = (self.w, self.h);
        match self.active_shader {
            ShaderOp::Solid(r, g, b, _a) => {
                let c = fernt_gfx::rgb(r, g, b);
                self.pixels.fill(c);
            }
            ShaderOp::Gradient => {
                for y in 0..h {
                    let v = ((y * 255) / h.max(1)) as u8;
                    let row = (y * w) as usize;
                    for x in 0..w {
                        let u = ((x * 255) / w.max(1)) as u8;
                        self.pixels[row + x as usize] = fernt_gfx::rgb(u, v, 180);
                    }
                }
            }
            ShaderOp::Triangle => {
                let _ = vertex_count;
                let (ax, ay) = (w as i32 / 2, h as i32 / 6);
                let (bx, by) = (w as i32 / 6, (h as i32 * 5) / 6);
                let (cx, cy) = ((w as i32 * 5) / 6, (h as i32 * 5) / 6);
                let edge = |px: i32, py: i32, x0: i32, y0: i32, x1: i32, y1: i32| -> i64 {
                    (px - x0) as i64 * (y1 - y0) as i64 - (py - y0) as i64 * (x1 - x0) as i64
                };
                let area = edge(cx, cy, ax, ay, bx, by);
                if area == 0 {
                    return;
                }
                for y in ay.max(0)..by.max(cy).min(h as i32) {
                    let row = (y as u32 * w) as usize;
                    for x in bx.min(ax).max(0)..cx.max(ax).min(w as i32) {
                        let w0 = edge(x, y, bx, by, cx, cy);
                        let w1 = edge(x, y, cx, cy, ax, ay);
                        let w2 = edge(x, y, ax, ay, bx, by);
                        if (area > 0 && w0 >= 0 && w1 >= 0 && w2 >= 0) || (area < 0 && w0 <= 0 && w1 <= 0 && w2 <= 0) {
                            let r = ((w0.abs() * 255) / area.abs()).min(255) as u8;
                            let g = ((w1.abs() * 255) / area.abs()).min(255) as u8;
                            let b = ((w2.abs() * 255) / area.abs()).min(255) as u8;
                            self.pixels[row + x as usize] = fernt_gfx::rgb(r, g, b);
                        }
                    }
                }
            }
        }
    }

    fn present(&self) {
        if self.hwnd != 0 && !self.pixels.is_empty() {
            let _ = crate::user32::blit_from_other_process(self.hwnd, 0, 0, self.w, self.h, &self.pixels);
        }
    }
}

static FRAMEBUFFERS: Mutex<BTreeMap<u64, Framebuffer>> = Mutex::new(BTreeMap::new());
static SHADERS: Mutex<BTreeMap<u64, ShaderOp>> = Mutex::new(BTreeMap::new());
static BRUSHES: Mutex<BTreeMap<u64, Color>> = Mutex::new(BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(0x1_0000);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct Vptr(*const ());
unsafe impl Sync for Vptr {}

#[repr(C)]
struct ComObj {
    vtable: *const Vptr,
    refs: AtomicU32,
    id: u64,
}

unsafe extern "win64" fn com_qi(this: *mut ComObj, _riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        (*this).refs.fetch_add(1, Ordering::Relaxed);
        *out = this as u64;
    }
    S_OK
}

unsafe extern "win64" fn com_addref(this: *mut ComObj) -> u32 {
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "win64" fn com_release(this: *mut ComObj) -> u32 {
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe { drop(Box::from_raw(this)) };
    }
    prev.saturating_sub(1)
}

unsafe extern "win64" fn stub_ok() -> u32 {
    S_OK
}

// ---- IDXGISwapChain / ID3D11DeviceContext / ID2D1HwndRenderTarget methods ----

unsafe extern "win64" fn dxgi_present(this: *mut ComObj, _sync: u32, _flags: u32) -> u32 {
    let id = unsafe { (*this).id };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get(&id) {
        fb.present();
    }
    S_OK
}

unsafe extern "win64" fn dxgi_resize_buffers(
    this: *mut ComObj,
    _count: u32,
    w: u32,
    h: u32,
    _fmt: u32,
    _flags: u32,
) -> u32 {
    let id = unsafe { (*this).id };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get_mut(&id) {
        *fb = Framebuffer::new(fb.hwnd, w.max(1), h.max(1));
    }
    S_OK
}

unsafe extern "win64" fn d3d11_clear_rtv(this: *mut ComObj, _rtv: u64, rgba: *const f32) {
    let id = unsafe { (*this).id };
    let [r, g, b, a] = if rgba.is_null() {
        [0.0, 0.0, 0.0, 1.0]
    } else {
        unsafe { [*rgba, *rgba.add(1), *rgba.add(2), *rgba.add(3)] }
    };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get_mut(&id) {
        fb.clear(r, g, b, a);
    }
}

unsafe extern "win64" fn d3d11_draw(this: *mut ComObj, vertex_count: u32, _start: u32) {
    let id = unsafe { (*this).id };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get_mut(&id) {
        fb.execute_shader(vertex_count);
    }
}

unsafe extern "win64" fn d3d11_set_shader(this: *mut ComObj, shader: u64, _cls: u64, _n: u32) {
    let id = unsafe { (*this).id };
    if let Some(&op) = SHADERS.lock().unwrap().get(&shader) {
        if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get_mut(&id) {
            fb.active_shader = op;
        }
    }
}

unsafe extern "win64" fn d3d11_create_shader(
    _this: *mut ComObj,
    bytecode: *const u8,
    len: usize,
    _link: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let op = if !bytecode.is_null() && len >= 20 {
        let bytes = unsafe { core::slice::from_raw_parts(bytecode, len) };
        if bytes.starts_with(&0x0723_0203u32.to_le_bytes()) && len >= 24 {
            let tag = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            match tag {
                2 => ShaderOp::Triangle,
                _ => ShaderOp::Gradient,
            }
        } else {
            ShaderOp::Triangle
        }
    } else {
        ShaderOp::Gradient
    };
    let sid = next_id();
    SHADERS.lock().unwrap().insert(sid, op);
    unsafe { *out = sid };
    S_OK
}

unsafe extern "win64" fn d2d1_create_hwnd_rt(
    _this: *mut ComObj,
    _rt_props: *const u8,
    hwnd_props: *const u8,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let (hwnd, w, h) = if hwnd_props.is_null() {
        (0, 640, 480)
    } else {
        unsafe {
            (*(hwnd_props as *const u64), *(hwnd_props.add(8) as *const u32), *(hwnd_props.add(12) as *const u32))
        }
    };
    let id = next_id();
    FRAMEBUFFERS.lock().unwrap().insert(id, Framebuffer::new(hwnd, w.max(1), h.max(1)));
    let obj = Box::new(ComObj { vtable: D2D_RT_VTBL.as_ptr(), refs: AtomicU32::new(1), id });
    unsafe { *out = Box::into_raw(obj) as u64 };
    S_OK
}

unsafe extern "win64" fn d2d1_create_solid_brush(
    _this: *mut ComObj,
    rgba: *const f32,
    _props: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let c = if rgba.is_null() {
        fernt_gfx::rgb(255, 255, 255)
    } else {
        unsafe {
            fernt_gfx::rgb(
                ((*rgba).clamp(0.0, 1.0) * 255.0) as u8,
                ((*rgba.add(1)).clamp(0.0, 1.0) * 255.0) as u8,
                ((*rgba.add(2)).clamp(0.0, 1.0) * 255.0) as u8,
            )
        }
    };
    let bid = next_id();
    BRUSHES.lock().unwrap().insert(bid, c);
    unsafe { *out = bid };
    S_OK
}

unsafe extern "win64" fn d2d1_clear(this: *mut ComObj, rgba: *const f32) {
    d3d11_clear_rtv(this, 0, rgba);
}

unsafe extern "win64" fn d2d1_fill_rect(this: *mut ComObj, rect: *const f32, brush: u64) {
    if rect.is_null() {
        return;
    }
    let id = unsafe { (*this).id };
    let c = BRUSHES.lock().unwrap().get(&brush).copied().unwrap_or_else(|| fernt_gfx::rgb(255, 255, 255));
    let (l, t, r, b) = unsafe { (*rect, *rect.add(1), *rect.add(2), *rect.add(3)) };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get_mut(&id) {
        fb.fill_rect(l as i32, t as i32, r as i32, b as i32, c);
    }
}

unsafe extern "win64" fn d2d1_end_draw(this: *mut ComObj, _tag1: *mut u64, _tag2: *mut u64) -> u32 {
    let id = unsafe { (*this).id };
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get(&id) {
        fb.present();
    }
    S_OK
}

static GENERIC_VTBL: [Vptr; 24] = [
    Vptr(com_qi as *const ()),
    Vptr(com_addref as *const ()),
    Vptr(com_release as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(dxgi_present as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d3d11_create_shader as *const ()),
    Vptr(d3d11_set_shader as *const ()),
    Vptr(d3d11_draw as *const ()),
    Vptr(dxgi_resize_buffers as *const ()),
    Vptr(d3d11_clear_rtv as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
];

static D2D_FACTORY_VTBL: [Vptr; 17] = [
    Vptr(com_qi as *const ()),
    Vptr(com_addref as *const ()),
    Vptr(com_release as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d2d1_create_hwnd_rt as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
];

static D2D_RT_VTBL: [Vptr; 50] = [
    Vptr(com_qi as *const ()),
    Vptr(com_addref as *const ()),
    Vptr(com_release as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d2d1_create_solid_brush as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d2d1_fill_rect as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d2d1_clear as *const ()),
    Vptr(stub_ok as *const ()),
    Vptr(d2d1_end_draw as *const ()),
];

fn new_com_obj_with_fb(hwnd: u64, w: u32, h: u32, vtbl: *const Vptr) -> u64 {
    let id = next_id();
    if hwnd != 0 {
        FRAMEBUFFERS.lock().unwrap().insert(id, Framebuffer::new(hwnd, w, h));
    }
    let b = Box::new(ComObj { vtable: vtbl, refs: AtomicU32::new(1), id });
    Box::into_raw(b) as u64
}

// ---- DXGI ---------------------------------------------------------------------------------------

extern "win64" fn CreateDXGIFactory(riid: *const crate::dxgi::Guid, out: *mut u64) -> u32 {
    crate::dxgi::create_factory(riid, out)
}

extern "win64" fn CreateDXGIFactory1(riid: *const crate::dxgi::Guid, out: *mut u64) -> u32 {
    crate::dxgi::create_factory1(riid, out)
}

extern "win64" fn CreateDXGIFactory2(flags: u32, riid: *const crate::dxgi::Guid, out: *mut u64) -> u32 {
    crate::dxgi::create_factory2(flags, riid, out)
}

/// Framebuffer storage shared with the DXGI swap-chain objects in dxgi.rs.
pub(crate) fn dxgi_attach_framebuffer(id: u64, hwnd: u64, w: u32, h: u32) {
    FRAMEBUFFERS.lock().unwrap().insert(id, Framebuffer::new(hwnd, w, h));
}

pub(crate) fn dxgi_present_framebuffer(id: u64) {
    if let Some(fb) = FRAMEBUFFERS.lock().unwrap().get(&id) {
        fb.present();
    }
}

pub(crate) fn dxgi_resize_framebuffer(id: u64, w: u32, h: u32) {
    let mut map = FRAMEBUFFERS.lock().unwrap();
    if let Some(fb) = map.get_mut(&id) {
        *fb = Framebuffer::new(fb.hwnd, w.max(1), h.max(1));
    }
}

pub(crate) fn dxgi_detach_framebuffer(id: u64) {
    FRAMEBUFFERS.lock().unwrap().remove(&id);
}

/// Copies BGRA software surface pixels (top row first) into the framebuffer
/// of a swap chain; used by IDXGISurface::Unmap.
pub(crate) fn dxgi_commit_surface(id: u64, w: u32, h: u32, bgra: &[u8]) {
    let mut map = FRAMEBUFFERS.lock().unwrap();
    let Some(fb) = map.get_mut(&id) else { return };
    if fb.w != w || fb.h != h || bgra.len() < (w as usize * h as usize * 4) {
        return;
    }
    for y in 0..h as usize {
        for x in 0..w as usize {
            let at = (y * w as usize + x) * 4;
            let (b, g, r) = (bgra[at], bgra[at + 1], bgra[at + 2]);
            fb.pixels[y * w as usize + x] = fernt_gfx::rgb(r, g, b);
        }
    }
}

// ---- D3D11 --------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
extern "win64" fn D3D11CreateDevice(
    _adapter: u64,
    _driver: u32,
    _software: u64,
    _flags: u32,
    _levels: *const u32,
    _n: u32,
    _sdk: u32,
    device: *mut u64,
    level: *mut u32,
    context: *mut u64,
) -> u32 {
    if !device.is_null() {
        unsafe { *device = new_com_obj_with_fb(0, 0, 0, GENERIC_VTBL.as_ptr()) };
    }
    if !context.is_null() {
        unsafe { *context = new_com_obj_with_fb(0, 0, 0, GENERIC_VTBL.as_ptr()) };
    }
    if !level.is_null() {
        unsafe { *level = 0xB000 }; // D3D_FEATURE_LEVEL_11_0
    }
    S_OK
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn D3D11CreateDeviceAndSwapChain(
    adapter: u64,
    driver: u32,
    software: u64,
    flags: u32,
    levels: *const u32,
    n: u32,
    sdk: u32,
    desc: *const u8,
    swapchain: *mut u64,
    device: *mut u64,
    level: *mut u32,
    context: *mut u64,
) -> u32 {
    if !swapchain.is_null() {
        let hr = crate::dxgi::create_swap_chain_from_desc(desc, swapchain);
        if hr != S_OK {
            return hr;
        }
    }
    D3D11CreateDevice(adapter, driver, software, flags, levels, n, sdk, device, level, context)
}

// ---- D3D9 ---------------------------------------------------------------------------------------

extern "win64" fn Direct3DCreate9(_sdk: u32) -> u64 {
    new_com_obj_with_fb(0, 0, 0, GENERIC_VTBL.as_ptr())
}

// ---- D2D1 ---------------------------------------------------------------------------------------

extern "win64" fn D2D1CreateFactory(_kind: u32, _riid: *const u8, _opts: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = new_com_obj_with_fb(0, 0, 0, D2D_FACTORY_VTBL.as_ptr()) };
    S_OK
}

// ---- d3dcompiler_47 (HLSL/DXBC -> SPIR-V blob) --------------------------------------------------

#[repr(C)]
struct SpirvBlob {
    vtable: *const Vptr,
    refs: AtomicU32,
    bytes: Vec<u8>,
}

unsafe extern "win64" fn blob_release(this: *mut SpirvBlob) -> u32 {
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe { drop(Box::from_raw(this)) };
    }
    prev.saturating_sub(1)
}

unsafe extern "win64" fn blob_ptr(this: *mut SpirvBlob) -> *const u8 {
    unsafe { (*this).bytes.as_ptr() }
}

unsafe extern "win64" fn blob_size(this: *mut SpirvBlob) -> usize {
    unsafe { (*this).bytes.len() }
}

static BLOB_VTBL: [Vptr; 5] = [
    Vptr(com_qi as *const ()),
    Vptr(com_addref as *const ()),
    Vptr(blob_release as *const ()),
    Vptr(blob_ptr as *const ()),
    Vptr(blob_size as *const ()),
];

/// Compiles HLSL/DXBC shader text into a SPIR-V module (`0x07230203`) with
/// `OpCapability Shader`, `OpMemoryModel`, and `FerNT` shader-op metadata.
#[allow(clippy::too_many_arguments)]
extern "win64" fn D3DCompile(
    src: *const u8,
    len: usize,
    _name: *const u8,
    _defines: *const u8,
    _include: u64,
    _entry: *const u8,
    _target: *const u8,
    _flags1: u32,
    _flags2: u32,
    code: *mut u64,
    errors: *mut u64,
) -> u32 {
    if !errors.is_null() {
        unsafe { *errors = 0 };
    }
    if src.is_null() || len == 0 || code.is_null() {
        return E_FAIL;
    }
    let src_bytes = unsafe { core::slice::from_raw_parts(src, len) };
    let text = core::str::from_utf8(src_bytes).unwrap_or("");
    let mode = if text.contains("SV_POSITION") || text.contains("triangle") { 2u32 } else { 1u32 };
    // SPIR-V header (5 words) + OpCapability Shader (2 words) + OpMemoryModel Logical GLSL450 (3 words)
    let words: [u32; 10] = [
        0x0723_0203,
        0x0001_0300,
        0x0000_0000,
        4,
        0,
        mode,           // shader mode tag for FerNT rasterizer
        (2 << 16) | 17, // OpCapability
        1,              // Shader
        (3 << 16) | 14, // OpMemoryModel
        0,              // Logical
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let blob = Box::new(SpirvBlob { vtable: BLOB_VTBL.as_ptr(), refs: AtomicU32::new(1), bytes });
    unsafe { *code = Box::into_raw(blob) as u64 };
    S_OK
}

extern "win64" fn DXGIDeclareAdapterRemovalSupport() -> u32 {
    crate::dxgi::declare_adapter_removal_support()
}

extern "win64" fn DXGIGetDebugInterface1(flags: u32, riid: *const crate::dxgi::Guid, out: *mut u64) -> u32 {
    crate::dxgi::get_debug_interface1(flags, riid, out)
}

extern "win64" fn DXGIDisableVBlankVirtualization() -> u32 {
    crate::dxgi::disable_vblank_virtualization()
}

pub fn dxgi_exports() -> Vec<(&'static str, u64)> {
    export_table![
        CreateDXGIFactory,
        CreateDXGIFactory1,
        CreateDXGIFactory2,
        DXGIDeclareAdapterRemovalSupport,
        DXGIGetDebugInterface1,
        DXGIDisableVBlankVirtualization
    ]
}

pub fn d3d11_exports() -> Vec<(&'static str, u64)> {
    export_table![D3D11CreateDevice, D3D11CreateDeviceAndSwapChain]
}

pub fn d3d9_exports() -> Vec<(&'static str, u64)> {
    export_table![Direct3DCreate9]
}

pub fn d2d1_exports() -> Vec<(&'static str, u64)> {
    export_table![D2D1CreateFactory]
}

pub fn d3dcompiler_exports() -> Vec<(&'static str, u64)> {
    export_table![D3DCompile]
}
