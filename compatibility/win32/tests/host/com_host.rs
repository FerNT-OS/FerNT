//! Host tests for the COM/OLE/controls/property-system modules.
//!
//! fernt-win32 is a freestanding no_std binary, so this test includes
//! ole32.rs, oleaut32.rs, propsys.rs and comctl32.rs with small host side
//! stand-ins for the runtime and user32 calls they make.

#![allow(unused_unsafe, dead_code, unused_imports, non_snake_case, non_camel_case_types)]
extern crate alloc;

macro_rules! export_table {
    ($($f:ident),* $(,)?) => {
        alloc::vec![$((stringify!($f), $f as *const () as usize as u64)),*]
    };
}

use alloc::{string::String, vec::Vec};
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

mod kernel32 {
    use std::alloc::{alloc, alloc_zeroed, dealloc, Layout};
    use std::sync::atomic::{AtomicU32, Ordering};
    pub fn heap_alloc(size: usize, zero: bool) -> Option<u64> {
        let layout = Layout::from_size_align(size.checked_add(32)?, 16).ok()?;
        let raw = unsafe {
            if zero {
                alloc_zeroed(layout)
            } else {
                alloc(layout)
            }
        };
        if raw.is_null() {
            return None;
        }
        unsafe {
            *(raw as *mut usize) = size;
            *(raw.add(8) as *mut usize) = size;
            *(raw.add(16) as *mut u64) = 0;
        }
        Some(raw as u64 + 32)
    }
    pub fn heap_free(p: u64) -> bool {
        if p == 0 {
            return true;
        }
        let raw = (p - 32) as *mut u8;
        let cap = unsafe { *(raw as *const usize) };
        let layout = Layout::from_size_align(cap + 32, 16).unwrap();
        unsafe { dealloc(raw, layout) };
        true
    }
    pub fn heap_size(p: u64) -> usize {
        unsafe { *((p - 24) as *const usize) }
    }
    pub fn global_free(p: u64) {
        heap_free(p);
    }
    pub fn cwd_win() -> String {
        String::from("C:\\")
    }
    pub fn filetime(ns: i64) -> u64 {
        (ns / 100 + 116_444_736_000_000_000) as u64
    }
    pub fn tick_ms() -> u32 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        now.as_millis() as u32
    }
}

mod path {
    use alloc::string::String;
    pub unsafe fn wide_to_string(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut v = alloc::vec::Vec::new();
        let mut i = 0usize;
        loop {
            let u = unsafe { *p.add(i) };
            if u == 0 {
                break;
            }
            v.push(u);
            i += 1;
        }
        Some(String::from_utf16_lossy(&v))
    }
    pub unsafe fn ansi_to_string(p: *const u8) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut v = alloc::vec::Vec::new();
        let mut i = 0usize;
        loop {
            let b = unsafe { *p.add(i) };
            if b == 0 {
                break;
            }
            v.push(b);
            i += 1;
        }
        Some(String::from_utf8_lossy(&v).into_owned())
    }
    pub fn to_windows(s: &str) -> String {
        String::from(s)
    }
    pub fn to_fernt(win: &str, _cwd: &str) -> Result<String, u32> {
        let rest = win.strip_prefix("C:\\").ok_or(3u32)?;
        Ok(alloc::format!("/tmp/opencode/comhost/{}", rest.replace('\\', "/")))
    }
}

mod wow64 {
    pub fn is_active() -> bool {
        false
    }
    pub fn call32(_f: u32, _args: &[u32]) -> u32 {
        0
    }
    pub fn callback(_f: u64, _args: &[u64]) -> u64 {
        0
    }
}

mod user32 {
    use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
    use os_std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0x5000);
    static LISTS: Mutex<BTreeMap<u64, i32>> = Mutex::new(BTreeMap::new());
    static WINDOW_LONGS: Mutex<BTreeMap<u64, i64>> = Mutex::new(BTreeMap::new());
    static LAST_CREATE: Mutex<Option<(String, u32)>> = Mutex::new(None);

    pub extern "win64" fn stub_defproc(_h: u64, _m: u32, _w: u64, _l: i64) -> i64 {
        0
    }
    pub extern "win64" fn stub_register(_wc: *const u8) -> u16 {
        1
    }
    pub extern "win64" fn stub_create(
        _ex: u32,
        class: *const u16,
        _title: *const u16,
        style: u32,
        _x: i32,
        _y: i32,
        _w: i32,
        _h: i32,
        _parent: u64,
        _menu: u64,
        _inst: u64,
        _param: u64,
    ) -> u64 {
        let name = unsafe { crate::path::wide_to_string(class) }.unwrap_or_default();
        *LAST_CREATE.lock().unwrap() = Some((name, style));
        0x7777
    }
    pub extern "win64" fn stub_get_long(hwnd: u64, idx: i32) -> i64 {
        let _ = idx;
        WINDOW_LONGS.lock().unwrap().get(&hwnd).copied().unwrap_or(0)
    }
    pub extern "win64" fn stub_set_long(hwnd: u64, idx: i32, value: i64) -> i64 {
        let _ = idx;
        WINDOW_LONGS.lock().unwrap().insert(hwnd, value).unwrap_or(0)
    }
    pub extern "win64" fn stub_call_proc(proc_: u64, hwnd: u64, msg: u32, w: u64, l: i64) -> i64 {
        if proc_ == 0 {
            return 0;
        }
        let f: extern "win64" fn(u64, u32, u64, i64) -> i64 = unsafe { core::mem::transmute(proc_) };
        f(hwnd, msg, w, l)
    }
    pub extern "win64" fn orig_proc(_h: u64, _m: u32, _w: u64, _l: i64) -> i64 {
        4242
    }
    pub extern "win64" fn stub_peek(_msg: *mut u8, _h: u64, _a: u32, _b: u32, _f: u32) -> i32 {
        0
    }
    pub extern "win64" fn stub_translate(_msg: *const u8) -> i32 {
        0
    }
    pub extern "win64" fn stub_dispatch(_msg: *const u8) -> i64 {
        0
    }
    pub extern "win64" fn stub_track(_tme: u64) -> i32 {
        1
    }

    pub fn exports() -> Vec<(&'static str, u64)> {
        alloc::vec![
            ("DefWindowProcW", stub_defproc as *const () as u64),
            ("RegisterClassW", stub_register as *const () as u64),
            ("CreateWindowExW", stub_create as *const () as u64),
            ("GetWindowLongPtrW", stub_get_long as *const () as u64),
            ("SetWindowLongPtrW", stub_set_long as *const () as u64),
            ("CallWindowProcW", stub_call_proc as *const () as u64),
            ("PeekMessageW", stub_peek as *const () as u64),
            ("TranslateMessage", stub_translate as *const () as u64),
            ("DispatchMessageW", stub_dispatch as *const () as u64),
            ("TrackMouseEvent", stub_track as *const () as u64),
        ]
    }
    pub fn is_window(hwnd: u64) -> bool {
        hwnd != 0 && hwnd != 0xdead
    }
    pub fn register_common_controls() {}
    pub fn image_list_create(_cx: i32, _cy: i32, _initial: i32, _grow: i32) -> u64 {
        let h = NEXT.fetch_add(1, Ordering::Relaxed);
        LISTS.lock().unwrap().insert(h, 0);
        h
    }
    pub fn image_list_add_masked(list: u64, _bitmap: u64, _mask: u32) -> i32 {
        let mut lists = LISTS.lock().unwrap();
        if let Some(count) = lists.get_mut(&list) {
            let old = *count;
            *count += 1;
            old
        } else {
            -1
        }
    }
    pub fn image_list_destroy(list: u64) -> i32 {
        LISTS.lock().unwrap().remove(&list).map_or(0, |_| 1)
    }
    pub fn clipboard_contents() -> Vec<prism_client::proto::ClipEntry> {
        Vec::new()
    }
    pub fn publish_clipboard(_entries: Vec<prism_client::proto::ClipEntry>) {}
    pub fn register_format(_name: &str) -> u32 {
        0xc000
    }
    pub(crate) extern "win64" fn MsgWaitForMultipleObjectsEx(
        n: u32,
        hs: *const u64,
        _ms: u32,
        _mask: u32,
        _flags: u32,
    ) -> u32 {
        if n > 0 && !hs.is_null() && unsafe { *hs } == 1 {
            0
        } else {
            258
        }
    }
    pub fn last_create() -> Option<(String, u32)> {
        LAST_CREATE.lock().unwrap().clone()
    }
    pub fn seed_window_long(hwnd: u64, v: i64) {
        WINDOW_LONGS.lock().unwrap().insert(hwnd, v);
    }
    pub fn window_long(hwnd: u64) -> Option<i64> {
        WINDOW_LONGS.lock().unwrap().get(&hwnd).copied()
    }
}

mod registry {
    pub extern "win64" fn RegOpenKeyExW(_hkey: u64, _sub: *const u16, _options: u32, _sam: u32, out: *mut u64) -> u32 {
        if !out.is_null() {
            unsafe { *out = 0 };
        }
        2
    }
    pub extern "win64" fn RegQueryValueExW(
        _hkey: u64,
        _name: *const u16,
        _reserved: *const u32,
        _kind: *mut u32,
        _buf: *mut u8,
        _size: *mut u32,
    ) -> u32 {
        2
    }
    pub fn close_key(_h: u64) -> bool {
        true
    }
}

mod loader {
    pub fn load_library(_name: &str) -> Result<u64, u32> {
        Err(126)
    }
    pub fn free_library(_h: u64) -> Result<(), u32> {
        Ok(())
    }
}

mod commdlg {
    pub fn create_file_dialog(_save: bool, _out: *mut u64) -> u32 {
        0x8004_0154
    }
}

mod shelllink {
    pub const CLSID_SHELLLINK: [u8; 16] =
        [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
    pub fn create(_iid: *const u8, _out: *mut u64) -> u32 {
        0x8004_0154
    }
}

mod sysext {
    pub fn system_time(_ft: u64) -> [u16; 8] {
        [2024, 1, 1, 15, 12, 0, 0, 0]
    }
}

mod locale {
    pub fn compare_text(a: &[u16], b: &[u16], ignore_case: bool) -> core::cmp::Ordering {
        if ignore_case {
            let lower = |x: &[u16]| -> alloc::vec::Vec<u16> {
                x.iter().map(|c| if (b'A' as u16..=b'Z' as u16).contains(c) { c + 32 } else { *c }).collect()
            };
            lower(a).cmp(&lower(b))
        } else {
            a.cmp(b)
        }
    }
}

mod ucrt {
    pub fn entropy(buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        true
    }
}

mod comctl32;
mod ole32;
mod oleaut32;
mod propsys;

// ---- test helpers -----------------------------------------------------------------------

fn export(exports: &[(&'static str, u64)], name: &str) -> u64 {
    exports.iter().find(|(n, _)| *n == name).map(|(_, p)| *p).unwrap_or_else(|| panic!("missing export {name}"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn read_wide(p: *const u16) -> String {
    unsafe { path::wide_to_string(p) }.unwrap_or_default()
}

fn CoTaskMemFreeForTest(p: u64) {
    let e = ole32::exports();
    let free: extern "win64" fn(u64) = unsafe { core::mem::transmute(export(&e, "CoTaskMemFree")) };
    free(p);
}

// ---- oleaut32 tests ---------------------------------------------------------------------

#[test]
fn bstr_and_variant_conversions() {
    let e = oleaut32::exports();
    let alloc_str: extern "win64" fn(*const u16) -> u64 = unsafe { core::mem::transmute(export(&e, "SysAllocString")) };
    let len: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(export(&e, "SysStringLen")) };
    let free: extern "win64" fn(u64) = unsafe { core::mem::transmute(export(&e, "SysFreeString")) };
    let s = wide("hello");
    let b = alloc_str(s.as_ptr());
    assert_ne!(b, 0);
    assert_eq!(len(b), 5);
    assert_eq!(read_wide(b as *const u16), "hello");
    free(b);

    let i4_from_str: extern "win64" fn(*const u16, u32, u32, u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "VarI4FromStr")) };
    let mut out = 0i32;
    let text = wide("-123");
    assert_eq!(i4_from_str(text.as_ptr(), 0x409, 0, &mut out as *mut i32 as u64), 0);
    assert_eq!(out, -123);

    let bstr_from_i4: extern "win64" fn(i32, u32, u32, u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "VarBstrFromI4")) };
    let mut b2 = 0u64;
    assert_eq!(bstr_from_i4(-42, 0x409, 0, &mut b2 as *mut u64 as u64), 0);
    assert_eq!(read_wide(b2 as *const u16), "-42");
    free(b2);

    let r8_from_i4: extern "win64" fn(i32, u64) -> u32 = unsafe { core::mem::transmute(export(&e, "VarR8FromI4")) };
    let mut d = 0f64;
    assert_eq!(r8_from_i4(7, &mut d as *mut f64 as u64), 0);
    assert_eq!(d, 7.0);

    let cat: extern "win64" fn(u64, u64, *mut u64) -> u32 = unsafe { core::mem::transmute(export(&e, "VarBstrCat")) };
    let a = alloc_str(wide("foo").as_ptr());
    let c = alloc_str(wide("bar").as_ptr());
    let mut joined = 0u64;
    assert_eq!(cat(a, c, &mut joined), 0);
    assert_eq!(read_wide(joined as *const u16), "foobar");
    free(a);
    free(c);
    free(joined);

    // VariantCopyInd dereferences VT_BYREF|VT_I4.
    let vcopyind: extern "win64" fn(*mut u8, *const u8) -> u32 =
        unsafe { core::mem::transmute(export(&e, "VariantCopyInd")) };
    let mut pointed = 99i32;
    let mut src = [0u8; 24];
    src[0..2].copy_from_slice(&(0x4003u16).to_le_bytes());
    src[8..16].copy_from_slice(&(&mut pointed as *mut i32 as u64).to_le_bytes());
    let mut dst = [0u8; 24];
    assert_eq!(vcopyind(dst.as_mut_ptr(), src.as_ptr()), 0);
    assert_eq!(u16::from_le_bytes([dst[0], dst[1]]), 3);
    assert_eq!(i32::from_le_bytes(dst[8..12].try_into().unwrap()), 99);
}

#[test]
fn safearray_multidim_copy_redim_and_bstr() {
    let e = oleaut32::exports();
    let create: extern "win64" fn(u16, u32, *const [i32; 2]) -> u64 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayCreate")) };
    let put: extern "win64" fn(u64, *const i32, *const u8) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayPutElement")) };
    let get: extern "win64" fn(u64, *const i32, *mut u8) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayGetElement")) };
    let lbound: extern "win64" fn(u64, u32, *mut i32) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayGetLBound")) };
    let ubound: extern "win64" fn(u64, u32, *mut i32) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayGetUBound")) };
    let copy: extern "win64" fn(u64, *mut u64) -> u32 = unsafe { core::mem::transmute(export(&e, "SafeArrayCopy")) };
    let redim: extern "win64" fn(u64, *const [i32; 2]) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayRedim")) };
    let destroy: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(export(&e, "SafeArrayDestroy")) };
    let ptr_of: extern "win64" fn(u64, *const i32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SafeArrayPtrOfIndex")) };

    // 2 dimensions: rgsabound[0] is the rightmost dimension (2..4),
    // rgsabound[1] is dimension 1 (1..2). Total = 2 * 3 = 6.
    let bounds: [[i32; 2]; 2] = [[3, 2], [2, 1]];
    let sa = create(3, 2, bounds.as_ptr() as *const [i32; 2]); // VT_I4
    assert_ne!(sa, 0);
    let mut lo = 0;
    let mut hi = 0;
    assert_eq!(lbound(sa, 1, &mut lo), 0);
    assert_eq!(lo, 1);
    assert_eq!(ubound(sa, 1, &mut hi), 0);
    assert_eq!(hi, 2);
    assert_eq!(lbound(sa, 2, &mut lo), 0);
    assert_eq!(lo, 2);
    assert_eq!(ubound(sa, 2, &mut hi), 0);
    assert_eq!(hi, 4);

    let idx = [2i32, 3i32];
    let val = 0x12345678i32;
    assert_eq!(put(sa, idx.as_ptr(), &val as *const i32 as *const u8), 0);
    let mut out = 0i32;
    assert_eq!(get(sa, idx.as_ptr(), &mut out as *mut i32 as *mut u8), 0);
    assert_eq!(out, 0x12345678);
    let mut p = 0u64;
    assert_eq!(ptr_of(sa, idx.as_ptr(), &mut p), 0);
    assert_eq!(unsafe { *(p as *const i32) }, 0x12345678);

    let mut clone = 0u64;
    assert_eq!(copy(sa, &mut clone), 0);
    assert_ne!(clone, 0);
    let mut out2 = 0i32;
    assert_eq!(get(clone, idx.as_ptr(), &mut out2 as *mut i32 as *mut u8), 0);
    assert_eq!(out2, 0x12345678);
    assert_eq!(destroy(clone), 0);

    // Shrink the rightmost dimension from 3 to 2, keeping lower bound 2.
    let new_bound = [2i32, 2];
    assert_eq!(redim(sa, &new_bound), 0);
    // (2,3) remains, (2,4) was trimmed.
    let idx_survive = [2i32, 3i32];
    let mut out3 = 0i32;
    assert_eq!(get(sa, idx_survive.as_ptr(), &mut out3 as *mut i32 as *mut u8), 0);
    assert_eq!(out3, 0x12345678);
    let idx_gone = [2i32, 4i32];
    assert_ne!(get(sa, idx_gone.as_ptr(), &mut out3 as *mut i32 as *mut u8), 0);
    assert_eq!(destroy(sa), 0);

    // BSTR safe array deep copy.
    let svec = create(8, 1, [[1i32, 0]].as_ptr() as *const [i32; 2]);
    assert_ne!(svec, 0);
    let alloc_str: extern "win64" fn(*const u16) -> u64 = unsafe { core::mem::transmute(export(&e, "SysAllocString")) };
    let free: extern "win64" fn(u64) = unsafe { core::mem::transmute(export(&e, "SysFreeString")) };
    let b = alloc_str(wide("deep").as_ptr());
    let zero = [0i32];
    assert_eq!(put(svec, zero.as_ptr(), b as *const u8), 0);
    let mut scopy = 0u64;
    assert_eq!(copy(svec, &mut scopy), 0);
    let mut got = 0u64;
    assert_eq!(get(scopy, zero.as_ptr(), &mut got as *mut u64 as *mut u8), 0);
    assert_ne!(got, b);
    assert_eq!(read_wide(got as *const u16), "deep");
    free(b);
    free(got);
    assert_eq!(destroy(svec), 0);
    assert_eq!(destroy(scopy), 0);
}

#[test]
fn error_info_and_dispatch_helpers() {
    let e = oleaut32::exports();
    let create_error_info: extern "win64" fn(*mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CreateErrorInfo")) };
    let set_error_info: extern "win64" fn(u32, u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "SetErrorInfo")) };
    let get_error_info: extern "win64" fn(u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "GetErrorInfo")) };
    let mut cei = 0u64;
    assert_eq!(create_error_info(&mut cei), 0);
    assert_ne!(cei, 0);
    // ICreateErrorInfo::SetDescription is slot 5.
    let vtable = unsafe { *(cei as *const *const u64) };
    let set_desc: extern "win64" fn(u64, *const u16) -> u32 = unsafe { core::mem::transmute(*vtable.add(5)) };
    let desc = wide("broken");
    assert_eq!(set_desc(cei, desc.as_ptr()), 0);
    // QueryInterface IID_IErrorInfo, then SetErrorInfo and GetErrorInfo.
    let iid_error_info: [u8; 16] =
        [0x20, 0xb1, 0xf2, 0x1c, 0x7d, 0x54, 0x1b, 0x10, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19];
    let qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32 = unsafe { core::mem::transmute(*vtable) };
    let mut ei = 0u64;
    assert_eq!(qi(cei, &iid_error_info, &mut ei), 0);
    assert_ne!(ei, 0);
    // Release the initial ICreateErrorInfo reference via slot 2 on cei.
    let release: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(*vtable.add(2)) };
    assert_eq!(release(cei), 1);
    assert_eq!(set_error_info(0, ei), 0);
    let evtbl = unsafe { *(ei as *const *const u64) };
    let erelease: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(*evtbl.add(2)) };
    // Drop the caller's QueryInterface reference; the thread still holds one.
    assert_eq!(erelease(ei), 1);
    let mut got = 0u64;
    assert_eq!(get_error_info(0, &mut got), 0);
    assert_eq!(got, ei);
    // IErrorInfo::GetDescription is slot 5.
    let get_desc: extern "win64" fn(u64, *mut u64) -> u32 = unsafe { core::mem::transmute(*evtbl.add(5)) };
    let mut dstr = 0u64;
    assert_eq!(get_desc(got, &mut dstr), 0);
    assert_eq!(read_wide(dstr as *const u16), "broken");
    let free: extern "win64" fn(u64) = unsafe { core::mem::transmute(export(&e, "SysFreeString")) };
    free(dstr);
    assert_eq!(erelease(got), 0);

    // DispGetParam with a one-argument DISPPARAMS.
    let get_param: extern "win64" fn(*const u8, u32, u16, *mut u8, *mut u32) -> u32 =
        unsafe { core::mem::transmute(export(&e, "DispGetParam")) };
    let mut arg = [0u8; 24];
    arg[0..2].copy_from_slice(&(3u16).to_le_bytes());
    arg[8..16].copy_from_slice(&(17i32 as i64).to_le_bytes());
    let mut params = [0u8; 24];
    params[0..8].copy_from_slice(&(arg.as_ptr() as u64).to_le_bytes());
    params[16..20].copy_from_slice(&(1u32).to_le_bytes());
    let mut result = [0u8; 24];
    let mut arg_err = 0u32;
    assert_eq!(get_param(params.as_ptr(), 0, 19, result.as_mut_ptr(), &mut arg_err), 0);
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 19);
    assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), 17);

    // CreateStdDispatch forwards to ITypeInfo::GetIDsOfNames (slot 10) and Invoke (slot 11).
    #[repr(C)]
    struct FakeTypeInfo {
        vtbl: &'static FakeTypeInfoVtbl,
        refs: std::sync::atomic::AtomicU32,
    }
    #[repr(C)]
    struct FakeTypeInfoVtbl {
        slots: [u64; 22],
    }
    static FAKE_VTBL: FakeTypeInfoVtbl = FakeTypeInfoVtbl { slots: [0; 22] };
    // Fill through a small runtime-initialized boxed vtable instead of static mutation.
    let mut slots = [0u64; 22];
    extern "win64" fn fake_addref(_this: u64) -> u32 {
        1
    }
    extern "win64" fn fake_release(_this: u64) -> u32 {
        0
    }
    extern "win64" fn fake_qi(_this: u64, _riid: *const [u8; 16], _out: *mut u64) -> u32 {
        0
    }
    extern "win64" fn fake_getids(_this: u64, names: *const u64, count: u32, ids: *mut i32) -> u32 {
        if count >= 1 && !names.is_null() && !ids.is_null() {
            unsafe { *ids = 7 };
        }
        0
    }
    extern "win64" fn fake_invoke(
        _this: u64,
        instance: u64,
        memid: i32,
        flags: u16,
        _params: *mut u8,
        result: *mut u8,
        _excep: *mut u8,
        _arg_err: *mut u32,
    ) -> u32 {
        assert_eq!(instance, 0x1234);
        assert_eq!(memid, 7);
        assert_eq!(flags, 3);
        if !result.is_null() {
            unsafe {
                core::ptr::write_bytes(result, 0, 24);
                *(result as *mut u16) = 3;
                *(result.add(8) as *mut i32) = 55;
            }
        }
        0
    }
    slots[1] = fake_addref as *const () as u64;
    slots[2] = fake_release as *const () as u64;
    slots[10] = fake_getids as *const () as u64;
    slots[11] = fake_invoke as *const () as u64;
    let vtable_box = alloc::boxed::Box::leak(alloc::boxed::Box::new(slots));
    let typeinfo = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(FakeTypeInfo {
        vtbl: unsafe { &*(vtable_box.as_ptr() as *const FakeTypeInfoVtbl) },
        refs: std::sync::atomic::AtomicU32::new(1),
    })) as u64;
    let create_dispatch: extern "win64" fn(u64, u64, u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CreateStdDispatch")) };
    let mut disp = 0u64;
    assert_eq!(create_dispatch(0, 0x1234, typeinfo, &mut disp), 0);
    assert_ne!(disp, 0);
    let dvtbl = unsafe { *(disp as *const *const u64) };
    let get_type_info_count: extern "win64" fn(u64, *mut u32) -> u32 = unsafe { core::mem::transmute(*dvtbl.add(3)) };
    let mut count = 0u32;
    assert_eq!(get_type_info_count(disp, &mut count), 0);
    assert_eq!(count, 1);
    let get_ids: extern "win64" fn(u64, *const [u8; 16], *const u64, u32, u32, *mut i32) -> u32 =
        unsafe { core::mem::transmute(*dvtbl.add(5)) };
    let mut ids = 0i32;
    let fnames = [0u64];
    assert_eq!(get_ids(disp, core::ptr::null(), fnames.as_ptr(), 1, 0, &mut ids), 0);
    assert_eq!(ids, 7);
    let invoke: extern "win64" fn(u64, i32, *const [u8; 16], u32, u16, *mut u8, *mut u8, *mut u8, *mut u32) -> u32 =
        unsafe { core::mem::transmute(*dvtbl.add(6)) };
    let mut out = [0u8; 24];
    assert_eq!(
        invoke(
            disp,
            7,
            core::ptr::null(),
            0,
            3,
            core::ptr::null_mut(),
            out.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut()
        ),
        0
    );
    assert_eq!(i32::from_le_bytes(out[8..12].try_into().unwrap()), 55);
    let d_release: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(*dvtbl.add(2)) };
    assert_eq!(d_release(disp), 0);
    let _ = (&FAKE_VTBL,);
}

#[test]
fn dos_datetime_conversion() {
    let e = oleaut32::exports();
    let to_dos: extern "win64" fn(f64, *mut u16, *mut u16) -> i32 =
        unsafe { core::mem::transmute(export(&e, "VariantTimeToDosDateTime")) };
    let from_dos: extern "win64" fn(u16, u16, *mut f64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "DosDateTimeToVariantTime")) };
    let st = [2024u16, 3, 0, 15, 12, 30, 0, 0];
    let stv: extern "win64" fn(*const [u16; 8], *mut f64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "SystemTimeToVariantTime")) };
    let mut date = 0f64;
    assert_eq!(stv(&st, &mut date), 1);
    let mut dd = 0u16;
    let mut dt = 0u16;
    assert_eq!(to_dos(date, &mut dd, &mut dt), 1);
    let mut date2 = 0f64;
    assert_eq!(from_dos(dd, dt, &mut date2), 1);
    assert!((date - date2).abs() < 1e-6);
}

// ---- ole32 tests ------------------------------------------------------------------------

#[repr(C)]
struct TestFactory {
    vtbl: &'static TestFactoryVtbl,
    refs: std::sync::atomic::AtomicU32,
}
#[repr(C)]
struct TestFactoryVtbl {
    qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    create: extern "win64" fn(u64, u64, *const [u8; 16], *mut u64) -> u32,
    lock: extern "win64" fn(u64, i32) -> u32,
}
#[repr(C)]
struct TestObjectVtbl {
    qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
}

const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const IID_TEST: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

static TEST_OBJECT_VTBL: TestObjectVtbl =
    TestObjectVtbl { qi: test_obj_qi, add_ref: test_obj_addref, release: test_obj_release };
#[repr(C)]
struct TestObject {
    vtbl: &'static TestObjectVtbl,
    refs: std::sync::atomic::AtomicU32,
}
extern "win64" fn test_obj_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_TEST {
            test_obj_addref(this);
            *out = this;
            return 0;
        }
        *out = 0;
    }
    0x8000_4002
}
extern "win64" fn test_obj_addref(this: u64) -> u32 {
    unsafe { (*(this as *const TestObject)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn test_obj_release(this: u64) -> u32 {
    unsafe { (*(this as *const TestObject)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
}

fn make_test_object() -> u64 {
    alloc::boxed::Box::into_raw(alloc::boxed::Box::new(TestObject {
        vtbl: &TEST_OBJECT_VTBL,
        refs: std::sync::atomic::AtomicU32::new(1),
    })) as u64
}

extern "win64" fn test_factory_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    let iid_class_factory: [u8; 16] = [0x01, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == iid_class_factory {
            test_factory_addref(this);
            *out = this;
            return 0;
        }
        *out = 0;
    }
    0x8000_4002
}
extern "win64" fn test_factory_addref(this: u64) -> u32 {
    unsafe { (*(this as *const TestFactory)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn test_factory_release(this: u64) -> u32 {
    unsafe { (*(this as *const TestFactory)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
}
extern "win64" fn test_factory_create(_this: u64, outer: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if outer != 0 {
        return 0x8004_0110;
    }
    let obj = make_test_object();
    let vtable = unsafe { *(obj as *const *const u64) };
    let qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32 = unsafe { core::mem::transmute(*vtable) };
    let hr = qi(obj, riid, out);
    test_obj_release(obj);
    hr
}
extern "win64" fn test_factory_lock(_this: u64, _lock: i32) -> u32 {
    0
}
static TEST_FACTORY_VTBL: TestFactoryVtbl = TestFactoryVtbl {
    qi: test_factory_qi,
    add_ref: test_factory_addref,
    release: test_factory_release,
    create: test_factory_create,
    lock: test_factory_lock,
};

#[test]
fn com_class_factories_and_marshaling() {
    let e = ole32::exports();
    let init: extern "win64" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(export(&e, "CoInitializeEx")) };
    let uninit: extern "win64" fn() = unsafe { core::mem::transmute(export(&e, "CoUninitialize")) };
    assert_eq!(init(0, 2), 0);
    let register: extern "win64" fn(*const [u8; 16], u64, u32, u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoRegisterClassObject")) };
    let revoke: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(export(&e, "CoRevokeClassObject")) };
    let create: extern "win64" fn(*const [u8; 16], u64, u32, *const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoCreateInstance")) };
    let get_class: extern "win64" fn(*const [u8; 16], u32, u64, *const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoGetClassObject")) };
    let get_malloc: extern "win64" fn(u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoGetMalloc")) };

    let factory = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(TestFactory {
        vtbl: &TEST_FACTORY_VTBL,
        refs: std::sync::atomic::AtomicU32::new(1),
    })) as u64;
    let clsid = [0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut cookie = 0u64;
    assert_eq!(register(&clsid, factory, 1, 0, &mut cookie), 0);
    assert_ne!(cookie, 0);
    let mut obj = 0u64;
    assert_eq!(create(&clsid, 0, 0x17f, &IID_TEST, &mut obj), 0);
    assert_ne!(obj, 0);
    test_obj_release(obj);
    let mut f2 = 0u64;
    assert_eq!(get_class(&clsid, 1, 0, &IID_IUNKNOWN, &mut f2), 0);
    assert_ne!(f2, 0);
    test_factory_release(f2);
    assert_eq!(revoke(cookie), 0);
    assert_eq!(create(&clsid, 0, 0x17f, &IID_TEST, &mut obj), 0x8004_0154);
    test_factory_release(factory);

    // In-process marshal stream round trip.
    let marshal: extern "win64" fn(*const [u8; 16], u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoMarshalInterThreadInterfaceInStream")) };
    let unmarshal: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "CoGetInterfaceAndReleaseStream")) };
    let source = make_test_object();
    let mut stm = 0u64;
    assert_eq!(marshal(&IID_TEST, source, &mut stm), 0);
    assert_ne!(stm, 0);
    test_obj_release(source);
    let mut got = 0u64;
    assert_eq!(unmarshal(stm, &IID_TEST, &mut got), 0);
    assert_ne!(got, 0);
    test_obj_release(got);

    // IMalloc.
    let mut malloc = 0u64;
    assert_eq!(get_malloc(1, &mut malloc), 0);
    let mvtbl = unsafe { *(malloc as *const *const u64) };
    let alloc_fn: extern "win64" fn(u64, usize) -> u64 = unsafe { core::mem::transmute(*mvtbl.add(3)) };
    let free_fn: extern "win64" fn(u64, u64) = unsafe { core::mem::transmute(*mvtbl.add(5)) };
    let realloc_fn: extern "win64" fn(u64, u64, usize) -> u64 = unsafe { core::mem::transmute(*mvtbl.add(4)) };
    let p = alloc_fn(malloc, 16);
    assert_ne!(p, 0);
    let p2 = realloc_fn(malloc, p, 32);
    assert_ne!(p2, 0);
    free_fn(malloc, p2);
    let mrel: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(*mvtbl.add(2)) };
    mrel(malloc);

    // CoFileTimeNow and DOS date conversions.
    let now: extern "win64" fn(*mut u64) -> u32 = unsafe { core::mem::transmute(export(&e, "CoFileTimeNow")) };
    let mut ft = 0u64;
    assert_eq!(now(&mut ft), 0);
    assert!(ft > 0);
    let to_ft: extern "win64" fn(u16, u16, *mut u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "CoDosDateTimeToFileTime")) };
    let to_dos: extern "win64" fn(*const u64, *mut u16, *mut u16) -> i32 =
        unsafe { core::mem::transmute(export(&e, "CoFileTimeToDosDateTime")) };
    let mut ft2 = 0u64;
    assert_eq!(to_ft(0x5d2f, 0x6460, &mut ft2), 1);
    let mut dd = 0u16;
    let mut dt = 0u16;
    assert_eq!(to_dos(&ft2, &mut dd, &mut dt), 1);
    assert_eq!((dd, dt), (0x5d2f, 0x6460));
    uninit();
}

#[test]
fn com_storage_docfile_roundtrip() {
    let e = ole32::exports();
    let _ = std::fs::create_dir_all("/tmp/opencode/comhost");
    let _ = std::fs::remove_file("/tmp/opencode/comhost/store.bin");
    let init: extern "win64" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(export(&e, "CoInitializeEx")) };
    let uninit: extern "win64" fn() = unsafe { core::mem::transmute(export(&e, "CoUninitialize")) };
    assert_eq!(init(0, 2), 0);
    let create: extern "win64" fn(*const u16, u32, u32, u32, u64, u64, *const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "StgCreateStorageEx")) };
    let open: extern "win64" fn(*const u16, u32, u32, u32, u64, *const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "StgOpenStorageEx")) };
    let is_storage: extern "win64" fn(*const u16) -> u32 =
        unsafe { core::mem::transmute(export(&e, "StgIsStorageFile")) };
    let iid_storage: [u8; 16] = [0x0b, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
    let path = wide("C:\\store.bin");
    let mut stg = 0u64;
    assert_eq!(create(path.as_ptr(), 0x1012, 5, 0, 0, 0, &iid_storage, &mut stg), 0);
    assert_ne!(stg, 0);
    assert_eq!(is_storage(path.as_ptr()), 0);

    let svtbl = unsafe { *(stg as *const *const u64) };
    // IStorage::CreateStream is slot 3.
    let create_stream: extern "win64" fn(u64, *const u16, u32, u64, u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(*svtbl.add(3)) };
    let sname = wide("hello.txt");
    let mut stm = 0u64;
    assert_eq!(create_stream(stg, sname.as_ptr(), 0x1012, 0, 0, &mut stm), 0);
    assert_ne!(stm, 0);
    let stvtbl = unsafe { *(stm as *const *const u64) };
    let write: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 =
        unsafe { core::mem::transmute(*stvtbl.add(4)) };
    let data = b"FerNT IStorage";
    let mut written = 0u32;
    assert_eq!(write(stm, data.as_ptr(), data.len() as u32, &mut written), 0);
    assert_eq!(written as usize, data.len());
    // Commit is IStorage slot 9.
    let commit: extern "win64" fn(u64, u32) -> u32 = unsafe { std::mem::transmute(*svtbl.add(9)) };
    assert_eq!(commit(stg, 0), 0);
    // Release stream then storage.
    let srel: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*stvtbl.add(2)) };
    assert_eq!(srel(stm), 0);
    let rel: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*svtbl.add(2)) };
    assert_eq!(rel(stg), 0);

    let mut stg2 = 0u64;
    assert_eq!(open(path.as_ptr(), 0x12, 5, 0, 0, &iid_storage, &mut stg2), 0);
    assert_ne!(stg2, 0);
    let svtbl2 = unsafe { *(stg2 as *const *const u64) };
    let open_stream: extern "win64" fn(u64, *const u16, u64, u32, u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(*svtbl2.add(4)) };
    let mut stm2 = 0u64;
    assert_eq!(open_stream(stg2, sname.as_ptr(), 0, 0x12, 0, &mut stm2), 0);
    assert_ne!(stm2, 0);
    let stvtbl2 = unsafe { *(stm2 as *const *const u64) };
    let read: extern "win64" fn(u64, *mut u8, u32, *mut u32) -> u32 = unsafe { std::mem::transmute(*stvtbl2.add(3)) };
    let mut buf = [0u8; 32];
    let mut got = 0u32;
    assert_eq!(read(stm2, buf.as_mut_ptr(), 32, &mut got), 0);
    assert_eq!(&buf[..got as usize], data);
    let srel2: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*stvtbl2.add(2)) };
    srel2(stm2);

    // EnumElements (slot 11) returns one stream.
    let enum_elems: extern "win64" fn(u64, u64, u64, u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(*svtbl2.add(11)) };
    let mut en = 0u64;
    assert_eq!(enum_elems(stg2, 0, 0, 0, &mut en), 0);
    assert_ne!(en, 0);
    let evtbl = unsafe { *(en as *const *const u64) };
    let next: extern "win64" fn(u64, u32, *mut u8, *mut u32) -> u32 = unsafe { std::mem::transmute(*evtbl.add(3)) };
    let mut stat = [0u8; 80];
    let mut n = 0u32;
    assert_eq!(next(en, 1, stat.as_mut_ptr(), &mut n), 0);
    assert_eq!(n, 1);
    let name_ptr = u64::from_le_bytes(stat[0..8].try_into().unwrap());
    assert_eq!(read_wide(name_ptr as *const u16), "hello.txt");
    let erel: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*evtbl.add(2)) };
    erel(en);
    let rel2: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*svtbl2.add(2)) };
    rel2(stg2);
    uninit();
}

// ---- propsys tests ----------------------------------------------------------------------

#[test]
fn property_store_and_conversions() {
    let e = propsys::exports();
    let create: extern "win64" fn(*const [u8; 16], *mut u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "PSCreateMemoryPropertyStore")) };
    let iid_store: [u8; 16] =
        [0xEB, 0x8E, 0x6D, 0x88, 0xF2, 0x8C, 0x46, 0x44, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99];
    let mut store = 0u64;
    assert_eq!(create(&iid_store, &mut store), 0);
    assert_ne!(store, 0);
    let vtbl = unsafe { *(store as *const *const u64) };
    // SetValue slot 6, GetValue slot 5.
    let set_value: extern "win64" fn(u64, *const u8, *const u8) -> u32 = unsafe { core::mem::transmute(*vtbl.add(6)) };
    let get_value: extern "win64" fn(u64, *const u8, *mut u8) -> u32 = unsafe { core::mem::transmute(*vtbl.add(5)) };
    let mut key = [0u8; 20];
    key[16..20].copy_from_slice(&5u32.to_le_bytes());
    let mut pv = [0u8; 24];
    pv[0..2].copy_from_slice(&(31u16).to_le_bytes()); // VT_LPWSTR
    let text = wide("FerNT");
    pv[8..16].copy_from_slice(&(text.as_ptr() as u64).to_le_bytes());
    assert_eq!(set_value(store, key.as_ptr(), pv.as_ptr()), 0);
    let mut out = [0u8; 24];
    assert_eq!(get_value(store, key.as_ptr(), out.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([out[0], out[1]]), 31);
    let sptr = u64::from_le_bytes(out[8..16].try_into().unwrap());
    assert_eq!(read_wide(sptr as *const u16), "FerNT");
    let pvclear: extern "win64" fn(*mut u8) -> u32 = unsafe { core::mem::transmute(export(&e, "PropVariantCopy")) };
    let _ = pvclear;
    let clear: extern "win64" fn(*mut u8) -> u32 = unsafe { core::mem::transmute(export(&e, "PropVariantClear")) };
    assert_eq!(clear(out.as_mut_ptr()), 0);
    let rel: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*vtbl.add(2)) };
    assert_eq!(rel(store), 0);

    // PSGetPropertyValue / PSSetPropertyValue wrappers.
    let mut store2 = 0u64;
    assert_eq!(create(&iid_store, &mut store2), 0);
    let ps_set: extern "win64" fn(u64, *const u8, *const u8) -> u32 =
        unsafe { core::mem::transmute(export(&e, "PSSetPropertyValue")) };
    let ps_get: extern "win64" fn(u64, *const u8, *mut u8) -> u32 =
        unsafe { core::mem::transmute(export(&e, "PSGetPropertyValue")) };
    let mut iv = [0u8; 24];
    iv[0..2].copy_from_slice(&(19u16).to_le_bytes());
    iv[8..12].copy_from_slice(&42u32.to_le_bytes());
    assert_eq!(ps_set(store2, key.as_ptr(), iv.as_ptr()), 0);
    let mut out2 = [0u8; 24];
    assert_eq!(ps_get(store2, key.as_ptr(), out2.as_mut_ptr()), 0);
    let to_i32: extern "win64" fn(*const u8, u64) -> u32 =
        unsafe { core::mem::transmute(export(&e, "VariantToInt32")) };
    let mut n = 0i32;
    assert_eq!(to_i32(out2.as_ptr(), &mut n as *mut i32 as u64), 0);
    assert_eq!(n, 42);
    let with_default: extern "win64" fn(*const u8, i32) -> i32 =
        unsafe { core::mem::transmute(export(&e, "PropVariantToInt32WithDefault")) };
    assert_eq!(with_default(out2.as_ptr(), 7), 42);
    let empty = [0u8; 24];
    assert_eq!(with_default(empty.as_ptr(), 7), 7);
    let vtbl2 = unsafe { *(store2 as *const *const u64) };
    let rel2: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*vtbl2.add(2)) };
    rel2(store2);

    // Vector init and conversion.
    let init_vec: extern "win64" fn(*const i32, u32, *mut u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "InitPropVariantFromInt32Vector")) };
    let src = [10i32, -20, 30];
    let mut vvec = [0u8; 24];
    assert_eq!(init_vec(src.as_ptr(), 3, vvec.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([vvec[0], vvec[1]]), 0x1003);
    let get_count: extern "win64" fn(*const u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PropVariantGetElementCount")) };
    assert_eq!(get_count(vvec.as_ptr()), 3);
    let get_elem: extern "win64" fn(*const u8, u32, u64) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PropVariantGetInt32Elem")) };
    let mut ev = 0i32;
    assert_eq!(get_elem(vvec.as_ptr(), 1, &mut ev as *mut i32 as u64), 0);
    assert_eq!(ev, -20);
    let vec_to: extern "win64" fn(*const u8, u64, u32, *mut u32) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PropVariantToInt32Vector")) };
    let mut outv = [0i32; 4];
    let mut cnt = 0u32;
    assert_eq!(vec_to(vvec.as_ptr(), outv.as_mut_ptr() as u64, 4, &mut cnt), 0);
    assert_eq!(cnt, 3);
    assert_eq!(outv[..3], src);
    assert_eq!(clear(vvec.as_mut_ptr()), 0);

    let init_arr: extern "win64" fn(*const i32, u32, *mut u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "InitVariantFromInt32Array")) };
    let mut varr = [0u8; 24];
    assert_eq!(init_arr(src.as_ptr(), 3, varr.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([varr[0], varr[1]]), 0x2003);
    let arr_to: extern "win64" fn(*const u8, u64, u32, *mut u32) -> u32 =
        unsafe { std::mem::transmute(export(&e, "VariantToInt32Array")) };
    let mut outa = [0i32; 4];
    assert_eq!(arr_to(varr.as_ptr(), outa.as_mut_ptr() as u64, 4, &mut cnt), 0);
    assert_eq!(cnt, 3);
    assert_eq!(outa[..3], src);
    assert_eq!(clear(varr.as_mut_ptr()), 0);

    // Property key parsing by canonical name and schema description.
    let key_from_string: extern "win64" fn(*const u16, *mut u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PSPropertyKeyFromString")) };
    let mut parsed = [0u8; 20];
    assert_eq!(key_from_string(wide("System.Title").as_ptr(), parsed.as_mut_ptr()), 0);
    let want = [0xE0u8, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9];
    assert_eq!(&parsed[..16], &want);
    assert_eq!(u32::from_le_bytes(parsed[16..20].try_into().unwrap()), 2);

    let get_system: extern "win64" fn(*const u8, *mut u64) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PSGetPropertySystem")) };
    let iid_sys: [u8; 16] =
        [0x8A, 0x4E, 0x72, 0xCA, 0xE6, 0xC3, 0x2B, 0x44, 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3];
    let mut system = 0u64;
    assert_eq!(get_system(&iid_sys as *const [u8; 16] as *const u8, &mut system), 0);
    assert_ne!(system, 0);
    let svtbl = unsafe { *(system as *const *const u64) };
    // IPropertySystem::GetPropertyDescription slot 3.
    let get_desc: extern "win64" fn(u64, *const u8, *const [u8; 16], *mut u64) -> u32 =
        unsafe { std::mem::transmute(*svtbl.add(3)) };
    let iid_pd: [u8; 16] =
        [0x58, 0xD5, 0x79, 0x6F, 0x96, 0x3E, 0x49, 0x45, 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14];
    let mut pd = 0u64;
    assert_eq!(get_desc(system, parsed.as_ptr(), &iid_pd, &mut pd), 0);
    assert_ne!(pd, 0);
    let pvtbl = unsafe { *(pd as *const *const u64) };
    let get_canon: extern "win64" fn(u64, *mut u64) -> u32 = unsafe { std::mem::transmute(*pvtbl.add(4)) };
    let mut canon = 0u64;
    assert_eq!(get_canon(pd, &mut canon), 0);
    assert_eq!(read_wide(canon as *const u16), "System.Title");
    let get_display: extern "win64" fn(u64, *mut u64) -> u32 = unsafe { std::mem::transmute(*pvtbl.add(6)) };
    let mut disp = 0u64;
    assert_eq!(get_display(pd, &mut disp), 0);
    assert_eq!(read_wide(disp as *const u16), "Title");
    // CoerceToCanonicalValue slot 21 turns a numeric propvariant into VT_LPWSTR.
    let coerce: extern "win64" fn(u64, *mut u8) -> u32 = unsafe { std::mem::transmute(*pvtbl.add(21)) };
    let mut cval = [0u8; 24];
    cval[0..2].copy_from_slice(&(19u16).to_le_bytes());
    cval[8..12].copy_from_slice(&(123u32).to_le_bytes());
    assert_eq!(coerce(pd, cval.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([cval[0], cval[1]]), 31);
    clear(cval.as_mut_ptr());
    let prec = unsafe { *(pd as *const *const u64) };
    let pr: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*prec.add(2)) };
    assert_eq!(pr(pd), 0);
    let rsys: extern "win64" fn(u64) -> u32 = unsafe { std::mem::transmute(*svtbl.add(2)) };
    assert_eq!(rsys(system), 0);

    // PSFormatForDisplayAlloc on a string propvariant.
    let fmt: extern "win64" fn(*const u8, *const u8, u32, *mut u64) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PSFormatForDisplayAlloc")) };
    let mut fmt_in = [0u8; 24];
    fmt_in[0..2].copy_from_slice(&(31u16).to_le_bytes());
    let ftxt = wide("hello");
    fmt_in[8..16].copy_from_slice(&(ftxt.as_ptr() as u64).to_le_bytes());
    let mut fmt_out = 0u64;
    assert_eq!(fmt(parsed.as_ptr(), fmt_in.as_ptr(), 0, &mut fmt_out), 0);
    assert_eq!(read_wide(fmt_out as *const u16), "hello");

    // InitVariantFromStringArray builds a BSTR safe array.
    let init_strings: extern "win64" fn(*const u64, u32, *mut u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "InitVariantFromStringArray")) };
    let s1 = wide("alpha");
    let s2 = wide("beta");
    let ptrs = [s1.as_ptr() as u64, s2.as_ptr() as u64];
    let mut strvar = [0u8; 24];
    assert_eq!(init_strings(ptrs.as_ptr(), 2, strvar.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([strvar[0], strvar[1]]), 0x2008);
    let str_elem: extern "win64" fn(*const u8, u32, *mut u64) -> u32 =
        unsafe { std::mem::transmute(export(&e, "VariantGetStringElem")) };
    let mut elem_ptr = 0u64;
    assert_eq!(str_elem(strvar.as_ptr(), 1, &mut elem_ptr), 0);
    assert_eq!(read_wide(elem_ptr as *const u16), "beta");
    CoTaskMemFreeForTest(elem_ptr);
    assert_eq!(clear(strvar.as_mut_ptr()), 0);

    // InitVariantFromFileTimeArray builds a FILETIME safe array.
    let init_ft: extern "win64" fn(*const u64, u32, *mut u8) -> u32 =
        unsafe { std::mem::transmute(export(&e, "InitVariantFromFileTimeArray")) };
    let fts = [123_456_789u64];
    let mut ftvar = [0u8; 24];
    assert_eq!(init_ft(fts.as_ptr(), 1, ftvar.as_mut_ptr()), 0);
    assert_eq!(u16::from_le_bytes([ftvar[0], ftvar[1]]), 0x2040);
    let ft_elem: extern "win64" fn(*const u8, u32, u64) -> u32 =
        unsafe { std::mem::transmute(export(&e, "PropVariantGetFileTimeElem")) };
    let mut got_ft = 0u64;
    assert_eq!(ft_elem(ftvar.as_ptr(), 0, &mut got_ft as *mut u64 as u64), 0);
    assert_eq!(got_ft, 123_456_789);
    assert_eq!(clear(ftvar.as_mut_ptr()), 0);
}

// ---- comctl32 tests ---------------------------------------------------------------------

#[test]
fn common_controls_arrays_mru_and_subclass() {
    let e = comctl32::exports();
    let init: extern "win64" fn() = unsafe { core::mem::transmute(export(&e, "InitCommonControls")) };
    init();

    // ImageList metadata wrappers.
    let il_create: extern "win64" fn(i32, i32, u32, i32, i32) -> u64 =
        unsafe { core::mem::transmute(export(&e, "ImageList_Create")) };
    let il_add: extern "win64" fn(u64, u64, u32) -> i32 =
        unsafe { core::mem::transmute(export(&e, "ImageList_AddMasked")) };
    let il_count: extern "win64" fn(u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "ImageList_GetImageCount")) };
    let il_bk: extern "win64" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(export(&e, "ImageList_SetBkColor")) };
    let il_destroy: extern "win64" fn(u64) -> i32 = unsafe { core::mem::transmute(export(&e, "ImageList_Destroy")) };
    let list = il_create(16, 16, 0, 2, 1);
    assert_ne!(list, 0);
    assert_eq!(il_add(list, 0x1234, 0), 0);
    assert_eq!(il_add(list, 0x1234, 0), 1);
    assert_eq!(il_count(list), 2);
    assert_eq!(il_bk(list, 0x112233), 0xffffffff);
    assert_eq!(il_bk(list, 0x445566), 0x112233);
    assert_eq!(il_destroy(list), 1);

    // DPA.
    let dpa_create: extern "win64" fn(i32) -> u64 = unsafe { core::mem::transmute(export(&e, "DPA_Create")) };
    let dpa_insert: extern "win64" fn(u64, i32, u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "DPA_InsertPtr")) };
    let dpa_get: extern "win64" fn(u64, i64) -> u64 = unsafe { core::mem::transmute(export(&e, "DPA_GetPtr")) };
    let dpa_del: extern "win64" fn(u64, i32) -> u64 = unsafe { core::mem::transmute(export(&e, "DPA_DeletePtr")) };
    let dpa_destroy: extern "win64" fn(u64) -> i32 = unsafe { core::mem::transmute(export(&e, "DPA_Destroy")) };
    let dpa = dpa_create(4);
    assert_ne!(dpa, 0);
    assert_eq!(dpa_insert(dpa, 0x7fffffff, 0x111), 0);
    assert_eq!(dpa_insert(dpa, 0x7fffffff, 0x222), 1);
    assert_eq!(dpa_get(dpa, 0), 0x111);
    assert_eq!(dpa_get(dpa, 1), 0x222);
    assert_eq!(unsafe { *(dpa as *const i32) }, 2);
    assert_eq!(dpa_del(dpa, 0), 0x111);
    assert_eq!(dpa_get(dpa, 0), 0x222);
    assert_eq!(dpa_destroy(dpa), 1);

    // DSA.
    let dsa_create: extern "win64" fn(i32, i32) -> u64 = unsafe { core::mem::transmute(export(&e, "DSA_Create")) };
    let dsa_insert: extern "win64" fn(u64, i32, *const u8) -> i32 =
        unsafe { core::mem::transmute(export(&e, "DSA_InsertItem")) };
    let dsa_get: extern "win64" fn(u64, i32, *mut u8) -> i32 =
        unsafe { core::mem::transmute(export(&e, "DSA_GetItem")) };
    let dsa_set: extern "win64" fn(u64, i32, *const u8) -> i32 =
        unsafe { core::mem::transmute(export(&e, "DSA_SetItem")) };
    let dsa_delete: extern "win64" fn(u64, i32) -> i32 = unsafe { std::mem::transmute(export(&e, "DSA_DeleteItem")) };
    let dsa_destroy: extern "win64" fn(u64) -> i32 = unsafe { std::mem::transmute(export(&e, "DSA_Destroy")) };
    let dsa = dsa_create(4, 4);
    assert_ne!(dsa, 0);
    let v1 = 77u32;
    let v2 = 88u32;
    assert_eq!(dsa_insert(dsa, 0x7fffffff, &v1 as *const u32 as *const u8), 0);
    assert_eq!(dsa_insert(dsa, 0x7fffffff, &v2 as *const u32 as *const u8), 1);
    let mut outv = 0u32;
    assert_eq!(dsa_get(dsa, 0, &mut outv as *mut u32 as *mut u8), 1);
    assert_eq!(outv, 77);
    let v3 = 99u32;
    assert_eq!(dsa_set(dsa, 1, &v3 as *const u32 as *const u8), 1);
    assert_eq!(dsa_get(dsa, 1, &mut outv as *mut u32 as *mut u8), 1);
    assert_eq!(outv, 99);
    assert_eq!(unsafe { *(dsa as *const i32) }, 2);
    assert_eq!(dsa_delete(dsa, 0), 1);
    assert_eq!(dsa_get(dsa, 0, &mut outv as *mut u32 as *mut u8), 1);
    assert_eq!(outv, 99);
    assert_eq!(dsa_destroy(dsa), 1);

    // MRU list.
    let mru_create: extern "win64" fn(u64) -> u64 = unsafe { std::mem::transmute(export(&e, "CreateMRUListW")) };
    let mru_add: extern "win64" fn(u64, *const u16) -> i32 =
        unsafe { std::mem::transmute(export(&e, "AddMRUStringW")) };
    let mru_enum: extern "win64" fn(u64, i32, *mut u8, u32) -> i32 =
        unsafe { std::mem::transmute(export(&e, "EnumMRUListW")) };
    let mru_free: extern "win64" fn(u64) = unsafe { std::mem::transmute(export(&e, "FreeMRUList")) };
    let mru = mru_create(0);
    assert_ne!(mru, 0);
    assert_eq!(mru_add(mru, wide("one").as_ptr()), 0);
    assert_eq!(mru_add(mru, wide("two").as_ptr()), 0);
    assert_eq!(mru_enum(mru, -1, core::ptr::null_mut(), 0), 2);
    let mut mbuf = [0u16; 16];
    assert_eq!(mru_enum(mru, 0, mbuf.as_mut_ptr() as *mut u8, 32), 8);
    assert_eq!(read_wide(mbuf.as_ptr()), "two");
    mru_free(mru);

    // Subclassing uses the window proc map and restores the original on removal.
    let hwnd = 0x9999u64;
    user32::seed_window_long(hwnd, user32::orig_proc as *const () as i64);
    let set_sub: extern "win64" fn(u64, u64, u64, u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "SetWindowSubclass")) };
    let remove_sub: extern "win64" fn(u64, u64, u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "RemoveWindowSubclass")) };
    let get_sub: extern "win64" fn(u64, u64, u64, *mut u64) -> i32 =
        unsafe { core::mem::transmute(export(&e, "GetWindowSubclass")) };
    extern "win64" fn test_sub(hwnd: u64, _msg: u32, _w: u64, _l: i64, id: u64, data: u64) -> i64 {
        let _ = (hwnd, id, data);
        9001
    }
    let proc_addr = test_sub as *const () as u64;
    assert_eq!(set_sub(hwnd, proc_addr, 7, 1234), 1);
    let wndproc = user32::window_long(hwnd).unwrap() as u64;
    assert_ne!(wndproc, user32::orig_proc as *const () as u64);
    let mut data = 0u64;
    assert_eq!(get_sub(hwnd, proc_addr, 7, &mut data), 1);
    assert_eq!(data, 1234);
    let call_wnd: extern "win64" fn(u64, u32, u64, i64) -> i64 = unsafe { core::mem::transmute(wndproc) };
    assert_eq!(call_wnd(hwnd, 0x100, 0, 0), 9001);
    assert_eq!(remove_sub(hwnd, proc_addr, 7), 1);
    assert_eq!(user32::window_long(hwnd).unwrap() as u64, user32::orig_proc as *const () as u64);

    // Status window creation uses the registered status bar class.
    let status: extern "win64" fn(u32, *const u16, u64, u32) -> u64 =
        unsafe { std::mem::transmute(export(&e, "CreateStatusWindowW")) };
    assert_ne!(status(0, wide("").as_ptr(), 0x4444, 100), 0);
    let (class, style) = user32::last_create().unwrap();
    assert_eq!(class, "msctls_statusbar32");
    assert_ne!(style & 0x4000_0000, 0);
}
