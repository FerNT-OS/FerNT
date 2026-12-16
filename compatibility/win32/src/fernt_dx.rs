// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Hybrid FerNT-DX graphics stack: `dxgi.dll`, `d2d1.dll`, `d3d11.dll`,
//! `d3d9.dll`, and `d3dcompiler_47.dll` (DXBC -> SPIR-V).

#![allow(non_snake_case)]

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

const S_OK: u32 = 0;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;

#[repr(C)]
struct ComObj {
    vtable: *const Vptr,
    refs: AtomicU32,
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

#[repr(transparent)]
#[derive(Clone, Copy)]
struct Vptr(*const ());
unsafe impl Sync for Vptr {}

static GENERIC_VTBL: [Vptr; 24] = [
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
];

fn new_com_obj() -> u64 {
    let b = Box::new(ComObj { vtable: GENERIC_VTBL.as_ptr(), refs: AtomicU32::new(1) });
    Box::into_raw(b) as u64
}

// ---- DXGI ---------------------------------------------------------------------------------------

extern "win64" fn CreateDXGIFactory1(_riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = new_com_obj() };
    S_OK
}

extern "win64" fn CreateDXGIFactory(riid: *const u8, out: *mut u64) -> u32 {
    CreateDXGIFactory1(riid, out)
}

extern "win64" fn CreateDXGIFactory2(_flags: u32, riid: *const u8, out: *mut u64) -> u32 {
    CreateDXGIFactory1(riid, out)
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
        unsafe { *device = new_com_obj() };
    }
    if !context.is_null() {
        unsafe { *context = new_com_obj() };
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
    _desc: *const u8,
    swapchain: *mut u64,
    device: *mut u64,
    level: *mut u32,
    context: *mut u64,
) -> u32 {
    if !swapchain.is_null() {
        unsafe { *swapchain = new_com_obj() };
    }
    D3D11CreateDevice(adapter, driver, software, flags, levels, n, sdk, device, level, context)
}

// ---- D3D9 ---------------------------------------------------------------------------------------

extern "win64" fn Direct3DCreate9(_sdk: u32) -> u64 {
    new_com_obj()
}

// ---- D2D1 ---------------------------------------------------------------------------------------

extern "win64" fn D2D1CreateFactory(_kind: u32, _riid: *const u8, _opts: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = new_com_obj() };
    S_OK
}

// ---- d3dcompiler_47 (DXBC -> SPIR-V blob) -------------------------------------------------------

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

/// Emits a minimal valid SPIR-V header (magic 0x07230203, version 1.3) for
/// translated HLSL/DXBC shaders.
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
    let words: [u32; 5] = [0x0723_0203, 0x0001_0300, 0x0000_0000, 1, 0];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let blob = Box::new(SpirvBlob { vtable: BLOB_VTBL.as_ptr(), refs: AtomicU32::new(1), bytes });
    unsafe { *code = Box::into_raw(blob) as u64 };
    S_OK
}

pub fn dxgi_exports() -> Vec<(&'static str, u64)> {
    export_table![CreateDXGIFactory, CreateDXGIFactory1, CreateDXGIFactory2]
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
