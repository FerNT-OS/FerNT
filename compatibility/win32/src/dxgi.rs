// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! dxgi: the DXGI factory, adapter, output and swap-chain objects of the
//! FerNT-DX stack. The factory exposes one software adapter with one output
//! (the screen PRISM drives); swap chains overlay a FerNT framebuffer that
//! Present copies to their window. QueryInterface grants only the interfaces
//! implemented here (and IUnknown); the factory answers IDXGIFactory and
//! IDXGIFactory1, the adapter IDXGIAdapter and IDXGIAdapter1. Methods a
//! caller cannot use on this stack fail with the matching DXGI error code
//! instead of pretending success.
#![allow(non_snake_case)]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use os_std::sync::Mutex;

use crate::dwrite::guid;
pub use crate::dwrite::Guid;

const S_OK: u32 = 0;
const E_FAIL: u32 = 0x8000_4005;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_INVALIDARG: u32 = 0x8007_0057;
const DXGI_ERROR_INVALID_CALL: u32 = 0x887A_0001;
const DXGI_ERROR_NOT_FOUND: u32 = 0x887A_0002;
const DXGI_ERROR_MORE_DATA: u32 = 0x887A_0003;
const DXGI_ERROR_UNSUPPORTED: u32 = 0x887A_0004;

const DXGI_FORMAT_UNKNOWN: u32 = 0;
const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
const DXGI_USAGE_RENDER_TARGET_OUTPUT: u32 = 0x20;
const DXGI_ENUM_MODES_INTERLACED: u32 = 0x1;
const DXGI_PRESENT_TEST: u32 = 0x1;
const DXGI_MWA_NO_ALT_ENTER: u32 = 0x1;
const DXGI_MWA_NO_WINDOW_CHANGES: u32 = 0x2;
const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
const DXGI_MODE_ROTATION_IDENTITY: u32 = 1;
const DXGI_MODE_SCANLINE_ORDER_PROGRESSIVE: u32 = 1;

const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IDXGIObject: Guid = guid(0xaec22fb8, 0x76f3, 0x4639, [0x9b, 0xe0, 0x28, 0xeb, 0x43, 0xa6, 0x7a, 0x2e]);
const IID_IDXGIFactory: Guid = guid(0x7b7166ec, 0x21c7, 0x44ae, [0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69]);
const IID_IDXGIFactory1: Guid = guid(0x770aae78, 0xf26f, 0x4dba, [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87]);
const IID_IDXGIAdapter: Guid = guid(0x2411e7e1, 0x12ac, 0x4ccf, [0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0]);
const IID_IDXGIAdapter1: Guid = guid(0x29038f61, 0x3839, 0x4626, [0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05]);
const IID_IDXGIOutput: Guid = guid(0xae02eedb, 0xc735, 0x4690, [0x8d, 0x52, 0x5a, 0x8d, 0xc2, 0x02, 0x13, 0xaa]);
const IID_IDXGISwapChain: Guid = guid(0x310d36a0, 0xd2e7, 0x4c0a, [0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a]);

/// The adapter this stack reports to programs: a software rasterizer using
/// Microsoft's Basic Render Driver ids, so applications take their software
/// rendering paths instead of expecting a hardware driver.
const ADAPTER_NAME: &str = "FerNT Software Adapter";
const ADAPTER_VENDOR_ID: u32 = 0x1414;
const ADAPTER_DEVICE_ID: u32 = 0x008C;
const ADAPTER_LUID_LOW: u32 = 1;
const SHARED_SYSTEM_MEMORY: usize = 256 * 1024 * 1024;

// ---- COM objects --------------------------------------------------------------------------

/// Every object starts with its vtable pointer, reference count, interface
/// name, the interfaces QueryInterface grants, the (refcounted) parent and
/// the IDXGIObject private-data store.
#[repr(C)]
struct Header {
    vtbl: *const *const (),
    refs: AtomicU32,
    name: &'static str,
    iids: &'static [Guid],
    parent: AtomicU64,
    private: Mutex<BTreeMap<Guid, Vec<u8>>>,
}

#[repr(C)]
struct Com<T> {
    h: Header,
    data: T,
}

struct Slots<const N: usize>([*const (); N]);
// SAFETY: function pointers only.
unsafe impl<const N: usize> Sync for Slots<N> {}

fn new<T, const N: usize>(
    vtbl: &'static Slots<N>,
    name: &'static str,
    iids: &'static [Guid],
    parent: u64,
    data: T,
) -> u64 {
    if parent != 0 {
        header(parent).refs.fetch_add(1, Ordering::AcqRel);
    }
    let b = Box::new(Com {
        h: Header {
            vtbl: vtbl.0.as_ptr(),
            refs: AtomicU32::new(1),
            name,
            iids,
            parent: AtomicU64::new(parent),
            private: Mutex::new(BTreeMap::new()),
        },
        data,
    });
    Box::into_raw(b) as u64
}

fn header<'a>(this: u64) -> &'a Header {
    // SAFETY: every object this module hands out begins with a Header.
    unsafe { &*(this as *const Header) }
}

fn data<'a, T>(this: u64) -> &'a T {
    // SAFETY: this is a Com<T> created by new with the vtable routing here.
    unsafe { &(*(this as *const Com<T>)).data }
}

fn traced() -> bool {
    crate::VERBOSE.load(Ordering::Relaxed) || crate::kernel32::TRACE.load(Ordering::Relaxed)
}

fn put<T: Copy>(p: *mut T, v: T) {
    if !p.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *p = v };
    }
}

unsafe fn read_u32(p: *const u8, off: usize) -> u32 {
    core::ptr::read_unaligned(p.add(off) as *const u32)
}

unsafe fn read_u64(p: *const u8, off: usize) -> u64 {
    core::ptr::read_unaligned(p.add(off) as *const u64)
}

extern "win64" fn qi(this: u64, riid: *const Guid, out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let h = header(this);
    // SAFETY: the caller's IID and out pointer.
    let supported = unsafe { *riid == IID_IUNKNOWN || h.iids.contains(&*riid) };
    if supported {
        h.refs.fetch_add(1, Ordering::AcqRel);
        put(out, this);
        return S_OK;
    }
    put(out, 0);
    if traced() {
        os_std::eprintln!("winrun: dxgi: QueryInterface on {} has no matching interface", h.name);
    }
    E_NOINTERFACE
}

extern "win64" fn add_ref(this: u64) -> u32 {
    header(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn release<T>(this: u64) -> u32 {
    let h = header(this);
    let left = h.refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let parent = h.parent.load(Ordering::Acquire);
        // SAFETY: the last reference to a Box<Com<T>> made by new.
        unsafe { drop(Box::from_raw(this as *mut Com<T>)) };
        if parent != 0 {
            // SAFETY: the reference taken in new; slot 2 is Release.
            unsafe {
                let release: extern "win64" fn(u64) -> u32 = core::mem::transmute(*header(parent).vtbl.add(2));
                release(parent);
            }
        }
    }
    left
}

extern "win64" fn set_private_data(this: u64, name: *const Guid, size: u32, data: *const u8) -> u32 {
    if name.is_null() || (size > 0 && data.is_null()) {
        return E_INVALIDARG;
    }
    let bytes = if size == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller passes size readable bytes.
        unsafe { core::slice::from_raw_parts(data, size as usize) }.to_vec()
    };
    header(this).private.lock().unwrap().insert(unsafe { *name }, bytes);
    S_OK
}

extern "win64" fn set_private_data_interface(this: u64, name: *const Guid, iface: u64) -> u32 {
    if name.is_null() {
        return E_INVALIDARG;
    }
    if iface == 0 {
        header(this).private.lock().unwrap().remove(unsafe { &*name });
    }
    S_OK
}

extern "win64" fn get_private_data(this: u64, name: *const Guid, size: *mut u32, data: *mut u8) -> u32 {
    if name.is_null() || size.is_null() {
        return E_INVALIDARG;
    }
    let map = header(this).private.lock().unwrap();
    let Some(bytes) = map.get(unsafe { &*name }) else {
        return DXGI_ERROR_NOT_FOUND;
    };
    let capacity = unsafe { *size } as usize;
    put(size, bytes.len() as u32);
    if bytes.len() > capacity || (!bytes.is_empty() && data.is_null()) {
        return DXGI_ERROR_MORE_DATA;
    }
    if !bytes.is_empty() {
        // SAFETY: the caller's buffer holds at least bytes.len() bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len()) };
    }
    S_OK
}

extern "win64" fn get_parent(this: u64, riid: *const Guid, out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let parent = header(this).parent.load(Ordering::Acquire);
    if parent == 0 {
        put(out, 0);
        return E_NOINTERFACE;
    }
    qi(parent, riid, out)
}

// ---- IDXGIFactory / IDXGIFactory1 ---------------------------------------------------------

struct Factory {
    associated_window: AtomicU64,
}

const FACTORY_IIDS: &[Guid] = &[IID_IDXGIObject, IID_IDXGIFactory, IID_IDXGIFactory1];

extern "win64" fn factory_enum_adapters(this: u64, index: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    if index != 0 {
        put(out, 0);
        return DXGI_ERROR_NOT_FOUND;
    }
    put(out, new(&DXGI_ADAPTER_VT, "adapter", ADAPTER_IIDS, this, ()));
    S_OK
}

extern "win64" fn factory_make_window_association(this: u64, window: u64, flags: u32) -> u32 {
    if flags & !(DXGI_MWA_NO_ALT_ENTER | DXGI_MWA_NO_WINDOW_CHANGES) != 0 {
        return DXGI_ERROR_INVALID_CALL;
    }
    data::<Factory>(this).associated_window.store(window, Ordering::Release);
    S_OK
}

extern "win64" fn factory_get_window_association(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, data::<Factory>(this).associated_window.load(Ordering::Acquire));
    S_OK
}

extern "win64" fn factory_create_swap_chain(_this: u64, _device: u64, desc: *const u8, out: *mut u64) -> u32 {
    create_swap_chain_from_desc(desc, out)
}

extern "win64" fn factory_create_software_adapter(this: u64, _module: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, new(&DXGI_ADAPTER_VT, "adapter", ADAPTER_IIDS, this, ()));
    S_OK
}

extern "win64" fn factory_is_current(_this: u64) -> u32 {
    1
}

static DXGI_FACTORY_VT: Slots<14> = Slots([
    qi as *const (),
    add_ref as *const (),
    release::<Factory> as *const (),
    set_private_data as *const (),
    set_private_data_interface as *const (),
    get_private_data as *const (),
    get_parent as *const (),
    factory_enum_adapters as *const (),
    factory_make_window_association as *const (),
    factory_get_window_association as *const (),
    factory_create_swap_chain as *const (),
    factory_create_software_adapter as *const (),
    factory_enum_adapters as *const (),
    factory_is_current as *const (),
]);

// ---- IDXGIAdapter / IDXGIAdapter1 ---------------------------------------------------------

const ADAPTER_IIDS: &[Guid] = &[IID_IDXGIObject, IID_IDXGIAdapter, IID_IDXGIAdapter1];

/// The screen size in pixels, as PRISM reports it.
fn display_pixels() -> (u32, u32) {
    let (w, h) = crate::user32::screen_size();
    (w.max(1) as u32, h.max(1) as u32)
}

unsafe fn write_wide(dst: *mut u8, chars: usize, text: &str) {
    for (i, u) in text.encode_utf16().take(chars.saturating_sub(1)).enumerate() {
        core::ptr::write_unaligned(dst.add(i * 2) as *mut u16, u);
    }
}

/// DXGI_ADAPTER_DESC (304 bytes) and DXGI_ADAPTER_DESC1 (308 bytes: the
/// description, ids, memory sizes, LUID and, for version 1, the flags).
unsafe fn write_adapter_desc(out: *mut u8, flags: Option<u32>) {
    core::ptr::write_bytes(out, 0, if flags.is_some() { 308 } else { 304 });
    write_wide(out, 128, ADAPTER_NAME);
    core::ptr::write_unaligned(out.add(256) as *mut u32, ADAPTER_VENDOR_ID);
    core::ptr::write_unaligned(out.add(260) as *mut u32, ADAPTER_DEVICE_ID);
    core::ptr::write_unaligned(out.add(272) as *mut usize, 0);
    core::ptr::write_unaligned(out.add(280) as *mut usize, 0);
    core::ptr::write_unaligned(out.add(288) as *mut usize, SHARED_SYSTEM_MEMORY);
    core::ptr::write_unaligned(out.add(296) as *mut u32, ADAPTER_LUID_LOW);
    if let Some(f) = flags {
        core::ptr::write_unaligned(out.add(304) as *mut u32, f);
    }
}

extern "win64" fn adapter_enum_outputs(this: u64, index: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    if index != 0 {
        put(out, 0);
        return DXGI_ERROR_NOT_FOUND;
    }
    put(out, new(&DXGI_OUTPUT_VT, "output", OUTPUT_IIDS, this, ()));
    S_OK
}

extern "win64" fn adapter_get_desc(_this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { write_adapter_desc(out, None) };
    S_OK
}

extern "win64" fn adapter_get_desc1(_this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { write_adapter_desc(out, Some(DXGI_ADAPTER_FLAG_SOFTWARE)) };
    S_OK
}

extern "win64" fn adapter_check_interface_support(_this: u64, name: *const Guid, umd: *mut i64) -> u32 {
    if name.is_null() || umd.is_null() {
        return E_INVALIDARG;
    }
    put(umd, 0);
    S_OK
}

static DXGI_ADAPTER_VT: Slots<11> = Slots([
    qi as *const (),
    add_ref as *const (),
    release::<()> as *const (),
    set_private_data as *const (),
    set_private_data_interface as *const (),
    get_private_data as *const (),
    get_parent as *const (),
    adapter_enum_outputs as *const (),
    adapter_get_desc as *const (),
    adapter_check_interface_support as *const (),
    adapter_get_desc1 as *const (),
]);

// ---- IDXGIOutput --------------------------------------------------------------------------

const OUTPUT_IIDS: &[Guid] = &[IID_IDXGIObject, IID_IDXGIOutput];

/// DXGI_OUTPUT_DESC (96 bytes): device name, desktop rect, attachment,
/// rotation and monitor handle.
unsafe fn write_output_desc(out: *mut u8) {
    core::ptr::write_bytes(out, 0, 96);
    write_wide(out, 32, "\\\\.\\DISPLAY1");
    let (w, h) = display_pixels();
    core::ptr::write_unaligned(out.add(64) as *mut i32, 0);
    core::ptr::write_unaligned(out.add(68) as *mut i32, 0);
    core::ptr::write_unaligned(out.add(72) as *mut i32, w as i32);
    core::ptr::write_unaligned(out.add(76) as *mut i32, h as i32);
    core::ptr::write_unaligned(out.add(80) as *mut u32, 1);
    core::ptr::write_unaligned(out.add(84) as *mut u32, DXGI_MODE_ROTATION_IDENTITY);
}

extern "win64" fn output_get_desc(_this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { write_output_desc(out) };
    S_OK
}

/// DXGI_MODE_DESC (28 bytes): width, height, refresh rate (60/1),
/// format, scanline order and scaling.
unsafe fn write_mode_desc(out: *mut u8, w: u32, h: u32, format: u32, scaling: u32) {
    core::ptr::write_bytes(out, 0, 28);
    core::ptr::write_unaligned(out as *mut u32, w);
    core::ptr::write_unaligned(out.add(4) as *mut u32, h);
    core::ptr::write_unaligned(out.add(8) as *mut u32, 60);
    core::ptr::write_unaligned(out.add(12) as *mut u32, 1);
    core::ptr::write_unaligned(out.add(16) as *mut u32, format);
    core::ptr::write_unaligned(out.add(20) as *mut u32, DXGI_MODE_SCANLINE_ORDER_PROGRESSIVE);
    core::ptr::write_unaligned(out.add(24) as *mut u32, scaling);
}

extern "win64" fn output_get_display_mode_list(
    _this: u64,
    enum_format: u32,
    flags: u32,
    num_modes: *mut u32,
    desc: *mut u8,
) -> u32 {
    if num_modes.is_null() {
        return E_INVALIDARG;
    }
    let count = if flags & DXGI_ENUM_MODES_INTERLACED != 0 { 0 } else { 1 };
    if desc.is_null() {
        put(num_modes, count);
        return S_OK;
    }
    let capacity = unsafe { *num_modes };
    if capacity == 0 || count == 0 {
        put(num_modes, 0);
        return S_OK;
    }
    let (w, h) = display_pixels();
    let format = if enum_format == DXGI_FORMAT_UNKNOWN { DXGI_FORMAT_B8G8R8A8_UNORM } else { enum_format };
    unsafe { write_mode_desc(desc, w, h, format, 0) };
    put(num_modes, 1);
    S_OK
}

extern "win64" fn output_find_closest_matching_mode(
    _this: u64,
    mode_in: *const u8,
    mode_out: *mut u8,
    _device: u64,
) -> u32 {
    if mode_in.is_null() || mode_out.is_null() {
        return E_INVALIDARG;
    }
    let format = unsafe { read_u32(mode_in, 16) };
    let scaling = unsafe { read_u32(mode_in, 24) };
    let (w, h) = display_pixels();
    let format = if format == DXGI_FORMAT_UNKNOWN { DXGI_FORMAT_B8G8R8A8_UNORM } else { format };
    unsafe { write_mode_desc(mode_out, w, h, format, scaling) };
    S_OK
}

extern "win64" fn output_wait_for_vblank(_this: u64) -> u32 {
    S_OK
}

extern "win64" fn output_take_ownership(_this: u64, _device: u64, _exclusive: i32) -> u32 {
    S_OK
}

extern "win64" fn output_release_ownership(_this: u64) {}

extern "win64" fn output_get_gamma_control_capabilities(_this: u64, _caps: *mut u8) -> u32 {
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn output_set_gamma_control(_this: u64, _gamma: *const u8) -> u32 {
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn output_get_gamma_control(_this: u64, _gamma: *mut u8) -> u32 {
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn output_set_display_surface(_this: u64, _surface: u64) -> u32 {
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn output_get_display_surface_data(_this: u64, _surface: u64) -> u32 {
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn output_get_frame_statistics(_this: u64, stats: *mut u8) -> u32 {
    if stats.is_null() {
        return E_INVALIDARG;
    }
    unsafe { core::ptr::write_bytes(stats, 0, 32) };
    S_OK
}

static DXGI_OUTPUT_VT: Slots<19> = Slots([
    qi as *const (),
    add_ref as *const (),
    release::<()> as *const (),
    set_private_data as *const (),
    set_private_data_interface as *const (),
    get_private_data as *const (),
    get_parent as *const (),
    output_get_desc as *const (),
    output_get_display_mode_list as *const (),
    output_find_closest_matching_mode as *const (),
    output_wait_for_vblank as *const (),
    output_take_ownership as *const (),
    output_release_ownership as *const (),
    output_get_gamma_control_capabilities as *const (),
    output_set_gamma_control as *const (),
    output_get_gamma_control as *const (),
    output_set_display_surface as *const (),
    output_get_display_surface_data as *const (),
    output_get_frame_statistics as *const (),
]);

// ---- IDXGISwapChain -----------------------------------------------------------------------

const SWAPCHAIN_IIDS: &[Guid] = &[IID_IDXGIObject, IID_IDXGISwapChain];

static NEXT_SWAPCHAIN: AtomicU64 = AtomicU64::new(0x1_0000_0000);

struct SwapState {
    width: u32,
    height: u32,
    format: u32,
    usage: u32,
    buffer_count: u32,
    windowed: bool,
    swap_effect: u32,
    flags: u32,
    fullscreen: bool,
    present_count: u32,
}

struct SwapChainData {
    fb: u64,
    hwnd: u64,
    state: Mutex<SwapState>,
}

impl Drop for SwapChainData {
    fn drop(&mut self) {
        crate::fernt_dx::dxgi_detach_framebuffer(self.fb);
    }
}

fn build_swap_chain(
    hwnd: u64,
    width: u32,
    height: u32,
    format: u32,
    usage: u32,
    buffer_count: u32,
    windowed: bool,
    swap_effect: u32,
    flags: u32,
) -> u64 {
    let (sw, sh) = display_pixels();
    let w = if width == 0 { sw } else { width.clamp(1, 4096) };
    let h = if height == 0 { sh } else { height.clamp(1, 4096) };
    let fb = NEXT_SWAPCHAIN.fetch_add(1, Ordering::Relaxed);
    crate::fernt_dx::dxgi_attach_framebuffer(fb, hwnd, w, h);
    let state = SwapState {
        width: w,
        height: h,
        format: if format == DXGI_FORMAT_UNKNOWN { DXGI_FORMAT_B8G8R8A8_UNORM } else { format },
        usage: if usage == 0 { DXGI_USAGE_RENDER_TARGET_OUTPUT } else { usage },
        buffer_count: buffer_count.max(1),
        windowed,
        swap_effect,
        flags,
        fullscreen: false,
        present_count: 0,
    };
    new(&DXGI_SWAPCHAIN_VT, "swapchain", SWAPCHAIN_IIDS, 0, SwapChainData { fb, hwnd, state: Mutex::new(state) })
}

/// Creates a swap chain from a DXGI_SWAP_CHAIN_DESC. Used by
/// IDXGIFactory::CreateSwapChain and D3D11CreateDeviceAndSwapChain.
pub fn create_swap_chain_from_desc(desc: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    if desc.is_null() {
        put(out, 0);
        return DXGI_ERROR_INVALID_CALL;
    }
    // DXGI_SWAP_CHAIN_DESC (x64): BufferDesc.Width@0, Height@4, Format@16,
    // BufferUsage@36, BufferCount@40, OutputWindow@48 (8 bytes), Windowed@56,
    // SwapEffect@60, Flags@64.
    let (w, h, format, usage, count, hwnd, windowed, effect, flags) = unsafe {
        (
            read_u32(desc, 0),
            read_u32(desc, 4),
            read_u32(desc, 16),
            read_u32(desc, 36),
            read_u32(desc, 40),
            read_u64(desc, 48),
            read_u32(desc, 56) != 0,
            read_u32(desc, 60),
            read_u32(desc, 64),
        )
    };
    put(out, build_swap_chain(hwnd, w, h, format, usage, count, windowed, effect, flags));
    S_OK
}

extern "win64" fn sc_present(this: u64, _sync: u32, flags: u32) -> u32 {
    let d = data::<SwapChainData>(this);
    if flags & DXGI_PRESENT_TEST == 0 {
        if let Ok(mut st) = d.state.lock() {
            st.present_count = st.present_count.wrapping_add(1);
        }
        crate::fernt_dx::dxgi_present_framebuffer(d.fb);
    }
    S_OK
}

extern "win64" fn sc_get_buffer(_this: u64, _index: u32, _riid: *const Guid, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, 0);
    DXGI_ERROR_UNSUPPORTED
}

extern "win64" fn sc_set_fullscreen_state(this: u64, fullscreen: i32, _target: u64) -> u32 {
    if let Ok(mut st) = data::<SwapChainData>(this).state.lock() {
        st.fullscreen = fullscreen != 0;
    }
    S_OK
}

extern "win64" fn sc_get_fullscreen_state(this: u64, fullscreen: *mut i32, target: *mut u64) -> u32 {
    let d = data::<SwapChainData>(this);
    let on = d.state.lock().map(|st| st.fullscreen).unwrap_or(false);
    put(fullscreen, i32::from(on));
    put(target, 0);
    S_OK
}

/// DXGI_SWAP_CHAIN_DESC (72 bytes) from the chain's state.
extern "win64" fn sc_get_desc(this: u64, desc: *mut u8) -> u32 {
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<SwapChainData>(this);
    let Ok(st) = d.state.lock() else { return E_FAIL };
    let (w, h, format, usage, count, windowed, effect, flags) =
        (st.width, st.height, st.format, st.usage, st.buffer_count, st.windowed, st.swap_effect, st.flags);
    drop(st);
    unsafe {
        core::ptr::write_bytes(desc, 0, 72);
        core::ptr::write_unaligned(desc as *mut u32, w);
        core::ptr::write_unaligned(desc.add(4) as *mut u32, h);
        core::ptr::write_unaligned(desc.add(8) as *mut u32, 60);
        core::ptr::write_unaligned(desc.add(12) as *mut u32, 1);
        core::ptr::write_unaligned(desc.add(16) as *mut u32, format);
        core::ptr::write_unaligned(desc.add(20) as *mut u32, DXGI_MODE_SCANLINE_ORDER_PROGRESSIVE);
        core::ptr::write_unaligned(desc.add(28) as *mut u32, 1);
        core::ptr::write_unaligned(desc.add(36) as *mut u32, usage);
        core::ptr::write_unaligned(desc.add(40) as *mut u32, count);
        core::ptr::write_unaligned(desc.add(48) as *mut u64, d.hwnd);
        core::ptr::write_unaligned(desc.add(56) as *mut u32, u32::from(windowed));
        core::ptr::write_unaligned(desc.add(60) as *mut u32, effect);
        core::ptr::write_unaligned(desc.add(64) as *mut u32, flags);
    }
    S_OK
}

extern "win64" fn sc_resize_buffers(
    this: u64,
    buffer_count: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
) -> u32 {
    let d = data::<SwapChainData>(this);
    let Ok(mut st) = d.state.lock() else { return E_FAIL };
    let count = if buffer_count == 0 { st.buffer_count } else { buffer_count };
    let w = if width == 0 { st.width } else { width.clamp(1, 4096) };
    let h = if height == 0 { st.height } else { height.clamp(1, 4096) };
    st.buffer_count = count.max(1);
    st.width = w;
    st.height = h;
    if format != DXGI_FORMAT_UNKNOWN {
        st.format = format;
    }
    st.flags = flags;
    drop(st);
    crate::fernt_dx::dxgi_resize_framebuffer(d.fb, w, h);
    S_OK
}

extern "win64" fn sc_resize_target(this: u64, mode: *const u8) -> u32 {
    if mode.is_null() {
        return E_INVALIDARG;
    }
    let (w, h) = unsafe { (read_u32(mode, 0), read_u32(mode, 4)) };
    if w == 0 && h == 0 {
        return S_OK;
    }
    let d = data::<SwapChainData>(this);
    let Ok(mut st) = d.state.lock() else { return E_FAIL };
    let nw = if w == 0 { st.width } else { w.clamp(1, 4096) };
    let nh = if h == 0 { st.height } else { h.clamp(1, 4096) };
    st.width = nw;
    st.height = nh;
    drop(st);
    crate::fernt_dx::dxgi_resize_framebuffer(d.fb, nw, nh);
    S_OK
}

extern "win64" fn sc_get_containing_output(_this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, new(&DXGI_OUTPUT_VT, "output", OUTPUT_IIDS, 0, ()));
    S_OK
}

extern "win64" fn sc_get_frame_statistics(this: u64, stats: *mut u8) -> u32 {
    if stats.is_null() {
        return E_INVALIDARG;
    }
    let count = data::<SwapChainData>(this).state.lock().map(|st| st.present_count).unwrap_or(0);
    unsafe {
        core::ptr::write_bytes(stats, 0, 32);
        core::ptr::write_unaligned(stats as *mut u32, count);
        core::ptr::write_unaligned(stats.add(4) as *mut u32, count);
        core::ptr::write_unaligned(stats.add(8) as *mut u32, count);
    }
    S_OK
}

extern "win64" fn sc_get_last_present_count(this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let count = data::<SwapChainData>(this).state.lock().map(|st| st.present_count).unwrap_or(0);
    put(out, count);
    S_OK
}

static DXGI_SWAPCHAIN_VT: Slots<17> = Slots([
    qi as *const (),
    add_ref as *const (),
    release::<SwapChainData> as *const (),
    set_private_data as *const (),
    set_private_data_interface as *const (),
    get_private_data as *const (),
    get_parent as *const (),
    sc_present as *const (),
    sc_get_buffer as *const (),
    sc_set_fullscreen_state as *const (),
    sc_get_fullscreen_state as *const (),
    sc_get_desc as *const (),
    sc_resize_buffers as *const (),
    sc_resize_target as *const (),
    sc_get_containing_output as *const (),
    sc_get_frame_statistics as *const (),
    sc_get_last_present_count as *const (),
]);

// ---- factory creation ---------------------------------------------------------------------

pub fn create_factory(riid: *const Guid, out: *mut u64) -> u32 {
    create_factory1(riid, out)
}

pub fn create_factory1(riid: *const Guid, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let wanted = [IID_IUNKNOWN, IID_IDXGIObject, IID_IDXGIFactory, IID_IDXGIFactory1];
    let supported = !riid.is_null() && wanted.contains(unsafe { &*riid });
    if !supported {
        put(out, 0);
        return E_NOINTERFACE;
    }
    put(out, new(&DXGI_FACTORY_VT, "factory", FACTORY_IIDS, 0, Factory { associated_window: AtomicU64::new(0) }));
    S_OK
}

pub fn create_factory2(_flags: u32, riid: *const Guid, out: *mut u64) -> u32 {
    create_factory1(riid, out)
}
