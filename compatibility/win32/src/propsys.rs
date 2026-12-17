//! propsys: PROPERTYKEY strings, PROPVARIANT/VARIANT helpers, an in-memory
//! IPropertyStore and the window property store. The propvariant helpers
//! follow the Win32 and Wine behaviour for scalars, strings, GUIDs,
//! vectors, blobs and safe arrays, in both 64-bit and 32-bit layouts.
//! Window property stores (SHGetPropertyStoreForWindow) keep each window's
//! values as text, the way Windows hands them back (VT_LPWSTR), shared by
//! every store of that window and dropped with the window. Property
//! descriptions and the property system expose the known schema keys,
//! formatting, list and coercion helpers.
#![allow(non_snake_case)]
use crate::ole32::{CoTaskMemAlloc, CoTaskMemFree};
use crate::oleaut32 as oa;
use crate::path;
use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;

const S_OK: u32 = 0;
const S_FALSE: u32 = 1;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;
const E_UNEXPECTED: u32 = 0x8000_FFFF;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const E_INVALIDARG: u32 = 0x8007_0057;
const STRSAFE_E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
const E_NOT_SUFFICIENT_BUFFER: u32 = 0x8007_007A;
const TYPE_E_TYPEMISMATCH: u32 = 0x8002_8CA0;
const TYPE_E_ELEMENTNOTFOUND: u32 = 0x8002_802B;
const DISP_E_TYPEMISMATCH: u32 = 0x8002_0005;
const DISP_E_BADVARTYPE: u32 = 0x8002_0008;
const DISP_E_BADINDEX: u32 = 0x8002_000B;
const DISP_E_ARRAYISLOCKED: u32 = 0x8002_000D;
const ERROR_ARITHMETIC_OVERFLOW: u32 = 0x8007_0216;
const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;

const VT_EMPTY: u16 = 0;
const VT_NULL: u16 = 1;
const VT_I2: u16 = 2;
const VT_I4: u16 = 3;
const VT_R4: u16 = 4;
const VT_R8: u16 = 5;
const VT_CY: u16 = 6;
const VT_DATE: u16 = 7;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_ERROR: u16 = 10;
const VT_BOOL: u16 = 11;
const VT_VARIANT: u16 = 12;
const VT_UNKNOWN: u16 = 13;
const VT_DECIMAL: u16 = 14;
const VT_I1: u16 = 16;
const VT_UI1: u16 = 17;
const VT_UI2: u16 = 18;
const VT_UI4: u16 = 19;
const VT_I8: u16 = 20;
const VT_UI8: u16 = 21;
const VT_INT: u16 = 22;
const VT_UINT: u16 = 23;
const VT_VOID: u16 = 24;
const VT_LPSTR: u16 = 30;
const VT_LPWSTR: u16 = 31;
const VT_RECORD: u16 = 36;
const VT_FILETIME: u16 = 64;
const VT_BLOB: u16 = 65;
const VT_STREAM: u16 = 66;
const VT_STORAGE: u16 = 67;
const VT_STREAMED_OBJECT: u16 = 68;
const VT_STORED_OBJECT: u16 = 69;
const VT_BLOB_OBJECT: u16 = 70;
const VT_CF: u16 = 71;
const VT_CLSID: u16 = 72;
const VT_VECTOR: u16 = 0x1000;
const VT_ARRAY: u16 = 0x2000;
const VT_BYREF: u16 = 0x4000;
const VT_RESERVED: u16 = 0x8000;
const VT_TYPEMASK: u16 = 0x0FFF;
const VARIANT_TRUE: i16 = -1;

const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}
const IID_IPROPERTYSTORE: [u8; 16] =
    [0xEB, 0x8E, 0x6D, 0x88, 0xF2, 0x8C, 0x46, 0x44, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99];
/// {6F79D558-3E96-4549-A1D1-7D75D2288814}
const IID_IPROPERTYD: [u8; 16] =
    [0x58, 0xD5, 0x79, 0x6F, 0x96, 0x3E, 0x49, 0x45, 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14];
/// {CA724E8A-C3E6-442B-88A4-6FB0DB8035A3}
const IID_IPROPERTYSYSTEM: [u8; 16] =
    [0x8A, 0x4E, 0x72, 0xCA, 0xE6, 0xC3, 0x2B, 0x44, 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3];
/// {3017056D-9A91-4E90-937D-746C72ABBF4F}
const IID_IPROPERTYSTORECACHE: [u8; 16] =
    [0x6D, 0x05, 0x17, 0x30, 0x91, 0x9A, 0x90, 0x4E, 0x93, 0x7D, 0x74, 0x6C, 0x72, 0xAB, 0xBF, 0x4F];
/// {9A02E012-6303-4E1E-B9A1-630F802592C5}
pub(crate) const CLSID_INMEMORYPROPERTYSTORE: [u8; 16] =
    [0x12, 0xE0, 0x02, 0x9A, 0x03, 0x63, 0x1E, 0x4E, 0xB9, 0xA1, 0x63, 0x0F, 0x80, 0x25, 0x92, 0xC5];

type PropVariant = [u8; 24];
type Variant = [u8; 24];

#[derive(Clone, Copy, Default)]
struct Pv {
    vt: u16,
    value: u64,
    count: u32,
    elems: u64,
}

fn is_counted(t: u16) -> bool {
    (t & VT_VECTOR) != 0 || ((t & (VT_BYREF | VT_ARRAY)) == 0 && matches!(t & VT_TYPEMASK, VT_BLOB | VT_BLOB_OBJECT))
}

fn is_pointer_vt(t: u16) -> bool {
    if t & (VT_BYREF | VT_ARRAY) != 0 {
        return true;
    }
    if t & VT_VECTOR != 0 {
        return false;
    }
    matches!(
        t & VT_TYPEMASK,
        VT_BSTR
            | VT_DISPATCH
            | VT_UNKNOWN
            | VT_LPSTR
            | VT_LPWSTR
            | VT_CF
            | VT_CLSID
            | VT_STREAM
            | VT_STORAGE
            | VT_STREAMED_OBJECT
            | VT_STORED_OBJECT
    )
}

fn scalar_mask(t: u16, v: u64) -> u64 {
    if is_pointer_vt(t) || is_counted(t) {
        return v;
    }
    match t & VT_TYPEMASK {
        VT_I1 | VT_UI1 => v & 0xff,
        VT_I2 | VT_UI2 | VT_BOOL => v & 0xffff,
        VT_I4 | VT_UI4 | VT_R4 | VT_INT | VT_UINT | VT_ERROR => v & 0xffff_ffff,
        _ => v,
    }
}

unsafe fn load_pv(p: *const u8) -> Pv {
    if p.is_null() {
        return Pv::default();
    }
    let narrow = crate::wow64::is_active();
    let t = unsafe { core::ptr::read_unaligned(p as *const u16) };
    if is_counted(t) {
        let count = unsafe { core::ptr::read_unaligned(p.add(8) as *const u32) };
        let elems = if narrow {
            unsafe { core::ptr::read_unaligned(p.add(12) as *const u32) as u64 }
        } else {
            unsafe { core::ptr::read_unaligned(p.add(16) as *const u64) }
        };
        Pv { vt: t, value: 0, count, elems }
    } else {
        let mut value = unsafe { core::ptr::read_unaligned(p.add(8) as *const u64) };
        if narrow && is_pointer_vt(t) {
            value &= 0xffff_ffff;
        }
        value = scalar_mask(t, value);
        Pv { vt: t, value, count: 0, elems: 0 }
    }
}

unsafe fn store_pv(p: *mut u8, v: Pv) {
    if p.is_null() {
        return;
    }
    let narrow = crate::wow64::is_active();
    let n = if narrow { 16 } else { 24 };
    unsafe {
        core::ptr::write_bytes(p, 0, n);
        core::ptr::write_unaligned(p as *mut u16, v.vt);
        if is_counted(v.vt) {
            core::ptr::write_unaligned(p.add(8) as *mut u32, v.count);
            if narrow {
                core::ptr::write_unaligned(p.add(12) as *mut u32, v.elems as u32);
            } else {
                core::ptr::write_unaligned(p.add(16) as *mut u64, v.elems);
            }
        } else {
            core::ptr::write_unaligned(p.add(8) as *mut u64, v.value);
        }
    }
}

fn layout_size() -> usize {
    if crate::wow64::is_active() {
        16
    } else {
        24
    }
}

fn alloc_task(size: usize) -> Result<u64, u32> {
    let p = CoTaskMemAlloc(size.max(1));
    if p == 0 {
        Err(E_OUTOFMEMORY)
    } else {
        Ok(p)
    }
}

unsafe fn wide_len(p: *const u16) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

unsafe fn wide_units(p: *const u16) -> Vec<u16> {
    if p.is_null() {
        return Vec::new();
    }
    let n = unsafe { wide_len(p) };
    unsafe { core::slice::from_raw_parts(p, n) }.to_vec()
}

fn dupe_wide_bytes(units: &[u16]) -> Result<u64, u32> {
    let p = alloc_task((units.len() + 1) * 2)?;
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len());
        *((p as *mut u16).add(units.len())) = 0;
    }
    Ok(p)
}

unsafe fn dupe_wide(p: *const u16) -> Result<u64, u32> {
    if p.is_null() {
        return Ok(0);
    }
    let n = unsafe { wide_len(p) };
    let bytes = (n + 1) * 2;
    let d = alloc_task(bytes)?;
    unsafe { core::ptr::copy_nonoverlapping(p as *const u8, d as *mut u8, bytes) };
    Ok(d)
}

unsafe fn ansi_len(p: *const u8) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

unsafe fn dupe_ansi(p: *const u8) -> Result<u64, u32> {
    if p.is_null() {
        return Ok(0);
    }
    let n = unsafe { ansi_len(p) };
    let d = alloc_task(n + 1)?;
    unsafe {
        core::ptr::copy_nonoverlapping(p, d as *mut u8, n);
        *((d as *mut u8).add(n)) = 0;
    }
    Ok(d)
}

fn wide_from_utf8(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn alloc_wide_string(units: &[u16]) -> Result<u64, u32> {
    dupe_wide_bytes(units)
}

unsafe fn com_addref(p: u64) {
    if p == 0 {
        return;
    }
    if crate::wow64::is_active() {
        let vtbl = unsafe { *(p as *const u32) } as u64;
        let f = unsafe { *((vtbl + 4) as *const u32) };
        crate::wow64::callback(f as u64, &[p]);
    } else {
        unsafe {
            let vtbl = *(p as *const *const u64);
            let add_ref: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(1));
            add_ref(p);
        }
    }
}

unsafe fn com_release(p: u64) {
    if p == 0 {
        return;
    }
    if crate::wow64::is_active() {
        let vtbl = unsafe { *(p as *const u32) } as u64;
        let f = unsafe { *((vtbl + 8) as *const u32) };
        crate::wow64::callback(f as u64, &[p]);
    } else {
        unsafe {
            let vtbl = *(p as *const *const u64);
            let release: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
            release(p);
        }
    }
}

fn wide_strings_are_valid(t: u16) -> bool {
    matches!(
        t,
        VT_EMPTY
            | VT_NULL
            | VT_I1
            | VT_I2
            | VT_I4
            | VT_I8
            | VT_UI1
            | VT_UI2
            | VT_UI4
            | VT_UI8
            | VT_INT
            | VT_UINT
            | VT_R4
            | VT_R8
            | VT_CY
            | VT_DATE
            | VT_ERROR
            | VT_BOOL
            | VT_FILETIME
    )
}

fn clear_kind_known(t: u16) -> bool {
    if t == 0xdead || (t & VT_TYPEMASK) > VT_CLSID {
        return false;
    }
    if t == VT_EMPTY || t == VT_NULL {
        return true;
    }
    let flags = t & !VT_TYPEMASK;
    if flags & VT_BYREF != 0 {
        return false;
    }
    let base = t & VT_TYPEMASK;
    if flags & VT_VECTOR != 0 {
        return matches!(
            base,
            VT_I1
                | VT_UI1
                | VT_I2
                | VT_UI2
                | VT_I4
                | VT_UI4
                | VT_I8
                | VT_UI8
                | VT_INT
                | VT_UINT
                | VT_R4
                | VT_R8
                | VT_BOOL
                | VT_LPSTR
                | VT_LPWSTR
                | VT_BSTR
                | VT_VARIANT
                | VT_CLSID
                | VT_FILETIME
                | VT_CY
                | VT_DATE
        );
    }
    if flags & VT_ARRAY != 0 {
        return matches!(
            base,
            VT_I1
                | VT_UI1
                | VT_I2
                | VT_UI2
                | VT_I4
                | VT_UI4
                | VT_I8
                | VT_UI8
                | VT_BSTR
                | VT_VARIANT
                | VT_R4
                | VT_R8
                | VT_BOOL
                | VT_FILETIME
        );
    }
    if flags != 0 {
        return false;
    }
    base <= VT_CLSID || base == VT_RECORD
}

fn clear_pv_value(v: &Pv) -> u32 {
    if v.vt == VT_EMPTY || v.vt == VT_NULL {
        return S_OK;
    }
    let base = v.vt & VT_TYPEMASK;
    if v.vt & VT_BYREF != 0 {
        return S_OK;
    }
    if v.vt & VT_ARRAY != 0 {
        if v.value != 0 {
            let _ = oa::safe_array_destroy(v.value);
        }
        return S_OK;
    }
    if v.vt & VT_VECTOR != 0 {
        if v.elems != 0 {
            match base {
                VT_LPSTR | VT_LPWSTR | VT_CLSID => {
                    for i in 0..v.count as usize {
                        let p = unsafe { vec_ptr(v.elems, i) };
                        if p != 0 {
                            CoTaskMemFree(p);
                        }
                    }
                }
                VT_BSTR => {
                    for i in 0..v.count as usize {
                        let p = unsafe { vec_ptr(v.elems, i) };
                        if p != 0 {
                            oa::sys_free_string(p);
                        }
                    }
                }
                VT_VARIANT => {
                    let stride = if crate::wow64::is_active() { 16 } else { 24 };
                    for i in 0..v.count as usize {
                        let p = v.elems + (i * stride) as u64;
                        let inner = unsafe { load_pv(p as *const u8) };
                        if clear_kind_known(inner.vt) {
                            clear_pv_value(&inner);
                            unsafe { store_pv(p as *mut u8, Pv::default()) };
                        }
                    }
                }
                _ => {}
            }
            CoTaskMemFree(v.elems);
        }
        return S_OK;
    }
    if matches!(v.vt, VT_BLOB | VT_BLOB_OBJECT) {
        if v.elems != 0 {
            CoTaskMemFree(v.elems);
        }
        return S_OK;
    }
    if v.value == 0 {
        return S_OK;
    }
    match v.vt {
        VT_LPSTR | VT_LPWSTR | VT_CLSID | VT_CF => CoTaskMemFree(v.value),
        VT_BSTR => oa::sys_free_string(v.value),
        VT_DISPATCH | VT_UNKNOWN | VT_STREAM | VT_STORAGE | VT_STREAMED_OBJECT | VT_STORED_OBJECT => unsafe {
            com_release(v.value);
        },
        VT_VARIANT => {
            let inner = unsafe { load_pv(v.value as *const u8) };
            if clear_kind_known(inner.vt) {
                clear_pv_value(&inner);
                unsafe { store_pv(v.value as *mut u8, Pv::default()) };
            }
        }
        _ => {}
    }
    S_OK
}

fn clear_supported(t: u16) -> bool {
    clear_kind_known(t)
}

unsafe fn copy_pv_value(src: &Pv) -> Result<Pv, u32> {
    let vt = src.vt;
    if vt == VT_EMPTY || vt == VT_NULL {
        return Ok(Pv { vt, value: 0, count: 0, elems: 0 });
    }
    if wide_strings_are_valid(vt) {
        return Ok(Pv { vt, value: src.value, count: 0, elems: 0 });
    }
    if vt & VT_BYREF != 0 {
        return Err(E_INVALIDARG);
    }
    if vt == VT_LPWSTR {
        return Ok(Pv { vt, value: unsafe { dupe_wide(src.value as *const u16) }?, count: 0, elems: 0 });
    }
    if vt == VT_LPSTR {
        return Ok(Pv { vt, value: unsafe { dupe_ansi(src.value as *const u8) }?, count: 0, elems: 0 });
    }
    if vt == VT_BSTR {
        let b = if src.value == 0 { 0 } else { oa::copy_bstr(src.value) };
        if src.value != 0 && b == 0 {
            return Err(E_OUTOFMEMORY);
        }
        return Ok(Pv { vt, value: b, count: 0, elems: 0 });
    }
    if vt == VT_CLSID {
        if src.value == 0 {
            return Ok(Pv { vt, value: 0, count: 0, elems: 0 });
        }
        let d = unsafe { alloc_task(16)? };
        unsafe { core::ptr::copy_nonoverlapping(src.value as *const u8, d as *mut u8, 16) };
        return Ok(Pv { vt, value: d, count: 0, elems: 0 });
    }
    if matches!(vt, VT_UNKNOWN | VT_DISPATCH) {
        if src.value != 0 {
            unsafe { com_addref(src.value) };
        }
        return Ok(Pv { vt, value: src.value, count: 0, elems: 0 });
    }
    if vt & VT_ARRAY != 0 {
        return Err(E_INVALIDARG);
    }
    if vt & VT_VECTOR != 0 {
        let base = vt & VT_TYPEMASK;
        let elem_size = match base {
            VT_I1 | VT_UI1 => 1,
            VT_I2 | VT_UI2 | VT_BOOL => 2,
            VT_I4 | VT_UI4 | VT_INT | VT_UINT | VT_R4 | VT_ERROR => 4,
            VT_I8 | VT_UI8 | VT_R8 | VT_CY | VT_DATE | VT_FILETIME => 8,
            VT_LPSTR | VT_LPWSTR | VT_BSTR | VT_VARIANT | VT_CLSID => {
                if crate::wow64::is_active() {
                    4
                } else {
                    8
                }
            }
            _ => return Err(E_INVALIDARG),
        };
        let stride = if base == VT_VARIANT {
            if crate::wow64::is_active() {
                16
            } else {
                24
            }
        } else {
            elem_size
        };
        let total = src.count as usize * stride;
        let d = unsafe { alloc_task(total)? };
        unsafe { core::ptr::write_bytes(d as *mut u8, 0, total) };
        let cleanup = |d: u64| {
            let tmp = Pv { vt, value: 0, count: src.count, elems: d };
            clear_pv_value(&tmp);
        };
        match base {
            VT_LPSTR => {
                for i in 0..src.count as usize {
                    let p = unsafe { vec_ptr(src.elems, i) };
                    let c = match unsafe { dupe_ansi(p as *const u8) } {
                        Ok(c) => c,
                        Err(e) => {
                            cleanup(d);
                            return Err(e);
                        }
                    };
                    unsafe { vec_set_ptr(d, i, c) };
                }
            }
            VT_LPWSTR | VT_CLSID => {
                for i in 0..src.count as usize {
                    let p = unsafe { vec_ptr(src.elems, i) };
                    let c = if base == VT_CLSID {
                        if p == 0 {
                            0
                        } else {
                            match unsafe { alloc_task(16) } {
                                Ok(x) => {
                                    unsafe { core::ptr::copy_nonoverlapping(p as *const u8, x as *mut u8, 16) };
                                    x
                                }
                                Err(e) => {
                                    cleanup(d);
                                    return Err(e);
                                }
                            }
                        }
                    } else {
                        match unsafe { dupe_wide(p as *const u16) } {
                            Ok(x) => x,
                            Err(e) => {
                                cleanup(d);
                                return Err(e);
                            }
                        }
                    };
                    unsafe { vec_set_ptr(d, i, c) };
                }
            }
            VT_BSTR => {
                for i in 0..src.count as usize {
                    let p = unsafe { vec_ptr(src.elems, i) };
                    let c = if p == 0 { 0 } else { oa::copy_bstr(p) };
                    if p != 0 && c == 0 {
                        cleanup(d);
                        return Err(E_OUTOFMEMORY);
                    }
                    unsafe { vec_set_ptr(d, i, c) };
                }
            }
            VT_VARIANT => {
                for i in 0..src.count as usize {
                    let sp = src.elems + (i * stride) as u64;
                    let inner = unsafe { load_pv(sp as *const u8) };
                    let copied = match unsafe { copy_pv_value(&inner) } {
                        Ok(c) => c,
                        Err(e) => {
                            cleanup(d);
                            return Err(e);
                        }
                    };
                    unsafe { store_pv((d + (i * stride) as u64) as *mut u8, copied) };
                }
            }
            _ => {
                if total != 0 {
                    unsafe { core::ptr::copy_nonoverlapping(src.elems as *const u8, d as *mut u8, total) };
                }
            }
        }
        return Ok(Pv { vt, value: 0, count: src.count, elems: d });
    }
    if matches!(vt, VT_BLOB | VT_BLOB_OBJECT) {
        let bytes = src.count as usize;
        let d = unsafe { alloc_task(bytes)? };
        if bytes != 0 {
            unsafe { core::ptr::copy_nonoverlapping(src.elems as *const u8, d as *mut u8, bytes) };
        }
        return Ok(Pv { vt, value: 0, count: src.count, elems: d });
    }
    Err(E_INVALIDARG)
}

unsafe fn vec_ptr(base: u64, i: usize) -> u64 {
    if base == 0 {
        0
    } else if crate::wow64::is_active() {
        unsafe { *((base as *const u32).add(i)) as u64 }
    } else {
        unsafe { *((base as *const u64).add(i)) }
    }
}

unsafe fn vec_set_ptr(base: u64, i: usize, v: u64) {
    if crate::wow64::is_active() {
        unsafe { *((base as *mut u32).add(i)) = v as u32 };
    } else {
        unsafe { *((base as *mut u64).add(i)) = v };
    }
}

fn signed_from_value(v: &Pv) -> i64 {
    match v.vt & VT_TYPEMASK {
        VT_I1 => v.value as u8 as i8 as i64,
        VT_I2 => v.value as u16 as i16 as i64,
        VT_I4 | VT_INT => v.value as u32 as i32 as i64,
        VT_I8 => v.value as i64,
        _ => 0,
    }
}

fn unsigned_from_value(v: &Pv) -> u64 {
    match v.vt & VT_TYPEMASK {
        VT_UI1 => v.value & 0xff,
        VT_UI2 => v.value & 0xffff,
        VT_UI4 | VT_UINT => v.value & 0xffff_ffff,
        VT_UI8 => v.value,
        _ => 0,
    }
}

fn from_string_type(t: u16) -> bool {
    matches!(t, VT_LPSTR | VT_LPWSTR | VT_BSTR)
}

fn parse_number_chars(chars: &[u32]) -> Result<i64, u32> {
    let mut i = 0usize;
    while i < chars.len() && matches!(chars[i], 0x20 | 0x09..=0x0d) {
        i += 1;
    }
    let mut negative = false;
    if i < chars.len() && (chars[i] == '+' as u32 || chars[i] == '-' as u32) {
        negative = chars[i] == '-' as u32;
        i += 1;
    }
    let digit = |c: u32| -> Option<u32> {
        if (b'0' as u32..=b'9' as u32).contains(&c) {
            Some(c - b'0' as u32)
        } else if (b'a' as u32..=b'f' as u32).contains(&c) {
            Some(c - b'a' as u32 + 10)
        } else if (b'A' as u32..=b'F' as u32).contains(&c) {
            Some(c - b'A' as u32 + 10)
        } else {
            None
        }
    };
    let mut base = 10u32;
    if i + 1 < chars.len() && chars[i] == b'0' as u32 {
        if (chars[i + 1] == b'x' as u32 || chars[i + 1] == b'X' as u32)
            && i + 2 < chars.len()
            && digit(chars[i + 2]).is_some_and(|d| d < 16)
        {
            base = 16;
            i += 2;
        } else if (b'0' as u32..=b'7' as u32).contains(&chars[i + 1]) {
            base = 8;
        }
    }
    let start = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    while i < chars.len() {
        let Some(d) = digit(chars[i]) else { break };
        if d >= base {
            break;
        }
        match acc.checked_mul(base as u64).and_then(|a| a.checked_add(d as u64)) {
            Some(v) => acc = v,
            None => overflow = true,
        }
        i += 1;
    }
    if i == start {
        return Err(DISP_E_TYPEMISMATCH);
    }
    let value = if negative {
        if acc >= 1u64 << 63 {
            i64::MIN
        } else {
            -(acc as i64)
        }
    } else if acc >= 1u64 << 63 {
        if overflow {
            i64::MAX
        } else {
            acc as i64
        }
    } else {
        acc as i64
    };
    Ok(value)
}

fn parse_number_from_vt(v: &Pv) -> Result<(i64, bool), u32> {
    match v.vt {
        VT_LPSTR => {
            let bytes =
                unsafe { core::slice::from_raw_parts(v.value as *const u8, unsafe { ansi_len(v.value as *const u8) }) };
            let chars: Vec<u32> = bytes.iter().map(|&b| b as u32).collect();
            let n = parse_number_chars(&chars)?;
            Ok((n, n < 0))
        }
        VT_LPWSTR | VT_BSTR => {
            let units = unsafe { wide_units(v.value as *const u16) };
            let chars: Vec<u32> = units.iter().map(|&u| u as u32).collect();
            let n = parse_number_chars(&chars)?;
            Ok((n, n < 0))
        }
        _ => Err(DISP_E_TYPEMISMATCH),
    }
}

fn convert_number(v: &Pv, dest_bits: u32, dest_signed: bool) -> Result<i64, u32> {
    let (mut res, src_signed) = match v.vt {
        VT_I1 => (v.value as u8 as i8 as i64, true),
        VT_UI1 => ((v.value & 0xff) as i64, false),
        VT_I2 => (v.value as u16 as i16 as i64, true),
        VT_UI2 => ((v.value & 0xffff) as i64, false),
        VT_I4 | VT_INT | VT_ERROR => (v.value as u32 as i32 as i64, true),
        VT_UI4 | VT_UINT => ((v.value & 0xffff_ffff) as i64, false),
        VT_I8 => (v.value as i64, true),
        VT_UI8 => (v.value as i64, false),
        VT_EMPTY | VT_NULL => (0, false),
        VT_BOOL => (if v.value as u16 == VARIANT_TRUE as u16 { -1 } else { 0 }, true),
        VT_R4 => (f32::from_bits(v.value as u32) as i64, true),
        VT_R8 => (f64::from_bits(v.value) as i64, true),
        VT_LPSTR | VT_LPWSTR | VT_BSTR => parse_number_from_vt(v)?,
        _ => return Err(E_NOTIMPL),
    };
    if res < 0 && src_signed != dest_signed {
        return Err(ERROR_ARITHMETIC_OVERFLOW);
    }
    if dest_bits < 64 {
        if dest_signed {
            let hi = 1i64 << (dest_bits - 1);
            if res >= hi || res < -hi {
                return Err(ERROR_ARITHMETIC_OVERFLOW);
            }
        } else {
            let hi = 1u64 << dest_bits;
            if (res as u64) >= hi {
                return Err(ERROR_ARITHMETIC_OVERFLOW);
            }
        }
    }
    if res == i64::MIN && dest_signed {
        // keep the exact bit pattern
    }
    Ok(res)
}

fn write_num_ptr(out: u64, bytes: usize, v: i64) -> u32 {
    if out == 0 {
        return E_POINTER;
    }
    unsafe {
        match bytes {
            2 => core::ptr::write_unaligned(out as *mut u16, v as u16),
            4 => core::ptr::write_unaligned(out as *mut u32, v as u32),
            8 => core::ptr::write_unaligned(out as *mut u64, v as u64),
            _ => {}
        }
    }
    S_OK
}

extern "win64" fn PropVariantToInt16(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 16, true) {
        Ok(n) => write_num_ptr(out, 2, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToInt32(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 32, true) {
        Ok(n) => write_num_ptr(out, 4, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToInt64(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 64, true) {
        Ok(n) => write_num_ptr(out, 8, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToUInt16(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 16, false) {
        Ok(n) => write_num_ptr(out, 2, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToUInt32(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 32, false) {
        Ok(n) => write_num_ptr(out, 4, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToUInt32WithDefault(v: *const u8, default: u32) -> u32 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 32, false) {
        Ok(n) => n as u32,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToUInt64(v: *const u8, out: u64) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match convert_number(&pv, 64, false) {
        Ok(n) => write_num_ptr(out, 8, n),
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToDouble(v: *const u8, out: u64) -> u32 {
    if v.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    let d = match pv.vt {
        VT_R8 => f64::from_bits(pv.value),
        VT_R4 => f32::from_bits(pv.value as u32) as f64,
        _ => match convert_number(&pv, 64, true) {
            Ok(n) => n as f64,
            Err(e) => return e,
        },
    };
    unsafe { core::ptr::write_unaligned(out as *mut f64, d) };
    S_OK
}

fn ansi_eq_ignore_case(p: u64, target: &str) -> bool {
    if p == 0 {
        return false;
    }
    let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, unsafe { ansi_len(p as *const u8) }) };
    bytes.len() == target.len()
        && bytes.iter().zip(target.bytes()).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

fn ansi_eq_case(p: u64, target: &str) -> bool {
    if p == 0 {
        return false;
    }
    let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, unsafe { ansi_len(p as *const u8) }) };
    bytes == target.as_bytes()
}

fn wide_eq_ignore_case(p: u64, target: &str) -> bool {
    if p == 0 {
        return false;
    }
    let units = unsafe { wide_units(p as *const u16) };
    let t: Vec<u16> = target.encode_utf16().collect();
    units.len() == t.len()
        && units.iter().zip(t.iter()).all(|(&a, &b)| {
            let la = if (b'A' as u16..=b'Z' as u16).contains(&a) { a + 32 } else { a };
            let lb = if (b'A' as u16..=b'Z' as u16).contains(&b) { b + 32 } else { b };
            la == lb
        })
}

fn wide_eq_case(p: u64, target: &str) -> bool {
    if p == 0 {
        return false;
    }
    let units = unsafe { wide_units(p as *const u16) };
    units == target.encode_utf16().collect::<Vec<u16>>()
}

extern "win64" fn PropVariantToBoolean(v: *const u8, out: u64) -> u32 {
    if out == 0 {
        return E_POINTER;
    }
    unsafe { core::ptr::write_unaligned(out as *mut i32, 0) };
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match pv.vt {
        VT_BOOL => {
            let b = (pv.value as u16) == (VARIANT_TRUE as u16);
            unsafe { core::ptr::write_unaligned(out as *mut i32, b as i32) };
            return S_OK;
        }
        VT_LPWSTR | VT_BSTR => {
            if pv.value == 0 {
                return DISP_E_TYPEMISMATCH;
            }
            if wide_eq_ignore_case(pv.value, "true") || wide_eq_case(pv.value, "#TRUE#") {
                unsafe { core::ptr::write_unaligned(out as *mut i32, 1) };
                return S_OK;
            }
            if wide_eq_ignore_case(pv.value, "false") || wide_eq_case(pv.value, "#FALSE#") {
                unsafe { core::ptr::write_unaligned(out as *mut i32, 0) };
                return S_OK;
            }
        }
        VT_LPSTR => {
            if pv.value == 0 {
                return DISP_E_TYPEMISMATCH;
            }
            if ansi_eq_ignore_case(pv.value, "true") || ansi_eq_case(pv.value, "#TRUE#") {
                unsafe { core::ptr::write_unaligned(out as *mut i32, 1) };
                return S_OK;
            }
            if ansi_eq_ignore_case(pv.value, "false") || ansi_eq_case(pv.value, "#FALSE#") {
                unsafe { core::ptr::write_unaligned(out as *mut i32, 0) };
                return S_OK;
            }
        }
        _ => {}
    }
    match convert_number(&pv, 64, true) {
        Ok(n) => {
            unsafe { core::ptr::write_unaligned(out as *mut i32, (n != 0) as i32) };
            S_OK
        }
        Err(e) => {
            unsafe { core::ptr::write_unaligned(out as *mut i32, 0) };
            e
        }
    }
}

fn date_system_time(date: f64) -> Option<[u16; 8]> {
    if !(-657_434.0..2_958_466.0).contains(&date) {
        return None;
    }
    let mut days = date as i64;
    let mut secs = ((date - days as f64).abs() * 86_400.0 + 0.5) as i64;
    if secs >= 86_400 {
        secs -= 86_400;
        days += if date < 0.0 { -1 } else { 1 };
    }
    let day = fernt_ui::time::days_from_civil(1899, 12, 30) + days;
    let (y, m, d) = fernt_ui::time::civil_from_days(day);
    Some([y as u16, m as u16, 0, d as u16, (secs / 3600) as u16, (secs / 60 % 60) as u16, (secs % 60) as u16, 0])
}

fn date_from_system_time(st: &[u16; 8]) -> Option<f64> {
    let [y, m, _, d, h, min, s, ms] = *st;
    if !(1601..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let day =
        fernt_ui::time::days_from_civil(y as i64, m as u32, d as u32) - fernt_ui::time::days_from_civil(1899, 12, 30);
    let frac = (h as f64 * 3600.0 + min as f64 * 60.0 + s as f64 + ms as f64 / 1000.0) / 86_400.0;
    Some(day as f64 + frac)
}

fn guid_to_units(g: &[u8; 16]) -> Vec<u16> {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    let s = alloc::format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1,
        d2,
        d3,
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    );
    wide_from_utf8(&s)
}

fn hex_val(c: u16) -> Option<u8> {
    match c {
        0x30..=0x39 => Some((c - 0x30) as u8),
        0x41..=0x46 => Some((c - 0x41 + 10) as u8),
        0x61..=0x66 => Some((c - 0x61 + 10) as u8),
        _ => None,
    }
}

fn parse_guid_units(s: &[u16]) -> Option<[u8; 16]> {
    if s.len() != 38 || s[0] != b'{' as u16 || s[37] != b'}' as u16 {
        return None;
    }
    for &i in &[9usize, 14, 19, 24] {
        if s[i] != b'-' as u16 {
            return None;
        }
    }
    let mut out = [0u8; 16];
    let pair = |i: usize| -> Option<u8> { Some((hex_val(s[i])? << 4) | hex_val(s[i + 1])?) };
    let mut d1 = 0u32;
    for i in 0..4 {
        d1 = (d1 << 8) | pair(1 + i * 2)? as u32;
    }
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    let mut d2 = 0u16;
    for i in 0..2 {
        d2 = (d2 << 8) | pair(10 + i * 2)? as u16;
    }
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    let mut d3 = 0u16;
    for i in 0..2 {
        d3 = (d3 << 8) | pair(15 + i * 2)? as u16;
    }
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    let d4_pos = [20usize, 22, 25, 27, 29, 31, 33, 35];
    for (j, &pos) in d4_pos.iter().enumerate() {
        out[8 + j] = pair(pos)?;
    }
    Some(out)
}

fn guid_from_units_guid(s: &[u16]) -> Option<[u8; 16]> {
    parse_guid_units(s)
}

fn text_of(v: &Pv) -> Result<Option<Vec<u16>>, u32> {
    match v.vt {
        VT_EMPTY | VT_NULL => Ok(Some(Vec::new())),
        VT_LPSTR => {
            if v.value == 0 {
                return Ok(None);
            }
            let s = unsafe { path::ansi_to_string(v.value as *const u8) }.unwrap_or_default();
            Ok(Some(wide_from_utf8(&s)))
        }
        VT_LPWSTR | VT_BSTR => {
            if v.value == 0 {
                return Ok(None);
            }
            Ok(Some(unsafe { wide_units(v.value as *const u16) }))
        }
        VT_CLSID => {
            if v.value == 0 {
                return Ok(None);
            }
            let mut g = [0u8; 16];
            unsafe { core::ptr::copy_nonoverlapping(v.value as *const u8, g.as_mut_ptr(), 16) };
            Ok(Some(guid_to_units(&g)))
        }
        VT_I1 => Ok(Some(wide_from_utf8(&alloc::format!("{}", signed_from_value(v))))),
        VT_I2 | VT_I4 | VT_I8 | VT_INT => Ok(Some(wide_from_utf8(&alloc::format!("{}", signed_from_value(v))))),
        VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 | VT_UINT => {
            Ok(Some(wide_from_utf8(&alloc::format!("{}", unsigned_from_value(v)))))
        }
        VT_BOOL => {
            let yes = (v.value as u16) == (VARIANT_TRUE as u16);
            Ok(Some(wide_from_utf8(if yes { "1" } else { "0" })))
        }
        VT_R4 => Ok(Some(wide_from_utf8(&alloc::format!("{}", f32::from_bits(v.value as u32))))),
        VT_R8 => Ok(Some(wide_from_utf8(&alloc::format!("{}", f64::from_bits(v.value))))),
        VT_FILETIME => {
            let st = crate::sysext::system_time(v.value);
            let s = alloc::format!(
                "{:04}/{:02}/{:02}:{:02}:{:02}:{:02}.{:03}",
                st[0],
                st[1],
                st[3],
                st[4],
                st[5],
                st[6],
                st[7]
            );
            Ok(Some(wide_from_utf8(&s)))
        }
        VT_DATE => {
            let d = f64::from_bits(v.value);
            let Some(st) = date_system_time(d) else { return Ok(None) };
            let s = alloc::format!(
                "{:04}/{:02}/{:02}:{:02}:{:02}:{:02}.{:03}",
                st[0],
                st[1],
                st[3],
                st[4],
                st[5],
                st[6],
                st[7]
            );
            Ok(Some(wide_from_utf8(&s)))
        }
        t if (t & VT_VECTOR) != 0
            && matches!(t & VT_TYPEMASK, VT_I1 | VT_UI1 | VT_I2 | VT_UI2 | VT_I4 | VT_UI4 | VT_I8 | VT_UI8) =>
        {
            let base = t & VT_TYPEMASK;
            let mut s = String::new();
            for i in 0..v.count as usize {
                if i != 0 {
                    s.push_str("; ");
                }
                let off = v.elems + (i * elem_size(base) as usize) as u64;
                let item = match base {
                    VT_I1 => unsafe { core::ptr::read_unaligned(off as *const i8) as i64 },
                    VT_UI1 => unsafe { core::ptr::read_unaligned(off as *const u8) as i64 },
                    VT_I2 => unsafe { core::ptr::read_unaligned(off as *const i16) as i64 },
                    VT_UI2 => unsafe { core::ptr::read_unaligned(off as *const u16) as i64 },
                    VT_I4 => unsafe { core::ptr::read_unaligned(off as *const i32) as i64 },
                    VT_UI4 => unsafe { core::ptr::read_unaligned(off as *const u32) as i64 },
                    VT_I8 => unsafe { core::ptr::read_unaligned(off as *const i64) },
                    _ => unsafe { core::ptr::read_unaligned(off as *const u64) as i64 },
                };
                if matches!(base, VT_I1 | VT_I2 | VT_I4 | VT_I8) {
                    s.push_str(&alloc::format!("{}", item));
                } else {
                    s.push_str(&alloc::format!(
                        "{}",
                        item as u64 & if base == VT_UI8 { u64::MAX } else { (1u64 << (elem_size(base) * 8)) - 1 }
                    ));
                }
            }
            Ok(Some(wide_from_utf8(&s)))
        }
        _ => Err(E_FAIL),
    }
}

fn elem_size(base: u16) -> usize {
    match base {
        VT_I1 | VT_UI1 => 1,
        VT_I2 | VT_UI2 | VT_BOOL => 2,
        VT_I4 | VT_UI4 | VT_INT | VT_UINT | VT_R4 | VT_ERROR => 4,
        VT_I8 | VT_UI8 | VT_R8 | VT_CY | VT_DATE | VT_FILETIME => 8,
        _ => 0,
    }
}

extern "win64" fn PropVariantToStringAlloc(v: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = 0 };
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match text_of(&pv) {
        Ok(None) => S_OK,
        Ok(Some(units)) => match alloc_wide_string(&units) {
            Ok(p) => {
                unsafe { *out = p };
                S_OK
            }
            Err(e) => e,
        },
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToString(v: *const u8, out: *mut u16, cch: u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *out = 0 };
    if cch == 0 || v.is_null() {
        return E_INVALIDARG;
    }
    let mut tmp: u64 = 0;
    let hr = PropVariantToStringAlloc(v, &mut tmp);
    if hr != S_OK {
        return hr;
    }
    if tmp == 0 {
        return S_OK;
    }
    let units = unsafe { wide_units(tmp as *const u16) };
    let n = units.len().min(cch as usize - 1);
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    CoTaskMemFree(tmp);
    if units.len() >= cch as usize {
        STRSAFE_E_INSUFFICIENT_BUFFER
    } else {
        S_OK
    }
}

extern "win64" fn PropVariantToBSTR(v: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let mut tmp: u64 = 0;
    let hr = PropVariantToStringAlloc(v, &mut tmp);
    if hr != S_OK {
        return hr;
    }
    let b = oa::sys_alloc_string(tmp as *const u16);
    if tmp != 0 {
        CoTaskMemFree(tmp);
    }
    unsafe { *out = b };
    if b == 0 {
        E_OUTOFMEMORY
    } else {
        S_OK
    }
}

static EMPTY_WIDE: [u16; 1] = [0];

extern "win64" fn InitPropVariantFromGUIDAsString(guid: *const [u8; 16], out: *mut u8) -> u32 {
    if guid.is_null() || out.is_null() {
        return E_FAIL;
    }
    let units = guid_to_units(unsafe { &*guid });
    let p = match alloc_wide_string(&units) {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe { store_pv(out, Pv { vt: VT_LPWSTR, value: p, count: 0, elems: 0 }) };
    S_OK
}

extern "win64" fn InitVariantFromGUIDAsString(guid: *const [u8; 16], out: *mut u8) -> u32 {
    if guid.is_null() || out.is_null() {
        return E_FAIL;
    }
    let units = guid_to_units(unsafe { &*guid });
    let b = oa::sys_alloc_string_len(core::ptr::null(), 38);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), b as *mut u16, 38) };
    unsafe { store_pv(out, Pv { vt: VT_BSTR, value: b, count: 0, elems: 0 }) };
    S_OK
}

extern "win64" fn InitPropVariantFromCLSID(clsid: *const [u8; 16], out: *mut u8) -> u32 {
    if clsid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let d = match alloc_task(16) {
        Ok(d) => d,
        Err(e) => return e,
    };
    unsafe {
        core::ptr::copy_nonoverlapping(clsid as *const u8, d as *mut u8, 16);
        store_pv(out, Pv { vt: VT_CLSID, value: d, count: 0, elems: 0 });
    }
    S_OK
}

extern "win64" fn InitPropVariantFromBuffer(pv: u64, cb: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if cb != 0 && pv == 0 {
        return E_INVALIDARG;
    }
    let d = match alloc_task(cb as usize) {
        Ok(d) => d,
        Err(e) => return e,
    };
    if cb != 0 {
        unsafe { core::ptr::copy_nonoverlapping(pv as *const u8, d as *mut u8, cb as usize) };
    }
    unsafe { store_pv(out, Pv { vt: VT_VECTOR | VT_UI1, value: 0, count: cb, elems: d }) };
    S_OK
}

extern "win64" fn InitVariantFromBuffer(pv: u64, cb: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let arr = oa::safe_array_create_vector(VT_UI1, 0, cb);
    if arr == 0 {
        return E_OUTOFMEMORY;
    }
    let mut data: u64 = 0;
    let hr = oa::safe_array_access_data(arr, &mut data);
    if hr != S_OK {
        let _ = oa::safe_array_destroy(arr);
        return hr;
    }
    if cb != 0 && pv != 0 {
        unsafe { core::ptr::copy_nonoverlapping(pv as *const u8, data as *mut u8, cb as usize) };
    }
    let hr = oa::safe_array_unaccess_data(arr);
    if hr != S_OK {
        let _ = oa::safe_array_destroy(arr);
        return hr;
    }
    unsafe { store_pv(out, Pv { vt: VT_ARRAY | VT_UI1, value: arr, count: 0, elems: 0 }) };
    S_OK
}

extern "win64" fn InitPropVariantFromStringVector(strs: *const u64, count: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let stride = if crate::wow64::is_active() { 4usize } else { 8 };
    let d = match alloc_task(count as usize * stride) {
        Ok(d) => d,
        Err(e) => return e,
    };
    unsafe { core::ptr::write_bytes(d as *mut u8, 0, count as usize * stride) };
    let mut pv = Pv { vt: VT_LPWSTR | VT_VECTOR, value: 0, count: 0, elems: d };
    unsafe { store_pv(out, pv) };
    for i in 0..count as usize {
        let p = unsafe {
            if crate::wow64::is_active() {
                *((strs as *const u32).add(i)) as u64
            } else {
                *strs.add(i)
            }
        };
        if p == 0 {
            unsafe { vec_set_ptr(d, i, 0) };
            pv.count += 1;
            unsafe { store_pv(out, pv) };
            continue;
        }
        match unsafe { dupe_wide(p as *const u16) } {
            Ok(c) => {
                unsafe { vec_set_ptr(d, i, c) };
                pv.count += 1;
                unsafe { store_pv(out, pv) };
            }
            Err(e) => {
                clear_pv_value(&pv);
                unsafe { store_pv(out, Pv::default()) };
                return e;
            }
        }
    }
    S_OK
}

extern "win64" fn InitVariantFromFileTime(ft: *const u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { store_pv(out, Pv::default()) };
    if ft.is_null() {
        return E_INVALIDARG;
    }
    let raw = unsafe { core::ptr::read_unaligned(ft) };
    let st = crate::sysext::system_time(raw);
    let Some(d) = date_from_system_time(&st) else { return E_INVALIDARG };
    unsafe { store_pv(out, Pv { vt: VT_DATE, value: d.to_bits(), count: 0, elems: 0 }) };
    S_OK
}

fn value_to_f64(v: &Pv) -> Result<f64, u32> {
    match v.vt {
        VT_R8 => Ok(f64::from_bits(v.value)),
        VT_R4 => Ok(f32::from_bits(v.value as u32) as f64),
        _ => {
            let n = convert_number(v, 64, true)?;
            Ok(n as f64)
        }
    }
}

fn wide_to_ansi_bytes(units: &[u16]) -> Vec<u8> {
    let s: String = char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    let mut out = s.into_bytes();
    out.push(0);
    out
}

fn change_pv_to(src: &Pv, target: u16) -> Result<Pv, u32> {
    if target == src.vt {
        return unsafe { copy_pv_value(src) };
    }
    let num = |bits: u32, signed: bool| -> Result<i64, u32> {
        match convert_number(src, bits, signed) {
            Err(ERROR_ARITHMETIC_OVERFLOW) if !signed && from_string_type(src.vt) => Err(TYPE_E_TYPEMISMATCH),
            other => other,
        }
    };
    match target {
        VT_EMPTY => Ok(Pv::default()),
        VT_NULL => Ok(Pv { vt: VT_NULL, value: 0, count: 0, elems: 0 }),
        VT_I1 => Ok(Pv { vt: VT_I1, value: num(8, true)? as u8 as u64, count: 0, elems: 0 }),
        VT_UI1 => Ok(Pv { vt: VT_UI1, value: (num(8, false)? as u8) as u64, count: 0, elems: 0 }),
        VT_I2 => Ok(Pv { vt: VT_I2, value: num(16, true)? as u16 as u64, count: 0, elems: 0 }),
        VT_UI2 => Ok(Pv { vt: VT_UI2, value: (num(16, false)? as u16) as u64, count: 0, elems: 0 }),
        VT_I4 | VT_INT => Ok(Pv { vt: target, value: num(32, true)? as u32 as u64, count: 0, elems: 0 }),
        VT_UI4 | VT_UINT => Ok(Pv { vt: target, value: (num(32, false)? as u32) as u64, count: 0, elems: 0 }),
        VT_I8 => Ok(Pv { vt: VT_I8, value: num(64, true)? as u64, count: 0, elems: 0 }),
        VT_UI8 => Ok(Pv { vt: VT_UI8, value: num(64, false)? as u64, count: 0, elems: 0 }),
        VT_R4 => {
            let d = value_to_f64(src)?;
            Ok(Pv { vt: VT_R4, value: (d as f32).to_bits() as u64, count: 0, elems: 0 })
        }
        VT_R8 => {
            let d = value_to_f64(src)?;
            Ok(Pv { vt: VT_R8, value: d.to_bits(), count: 0, elems: 0 })
        }
        VT_BOOL => {
            let b = match src.vt {
                VT_BOOL => (src.value as u16) == (VARIANT_TRUE as u16),
                VT_LPWSTR | VT_BSTR => {
                    if src.value == 0 {
                        return Err(DISP_E_TYPEMISMATCH);
                    }
                    if wide_eq_ignore_case(src.value, "true") || wide_eq_case(src.value, "#TRUE#") {
                        true
                    } else if wide_eq_ignore_case(src.value, "false") || wide_eq_case(src.value, "#FALSE#") {
                        false
                    } else {
                        num(64, true)? != 0
                    }
                }
                VT_LPSTR => {
                    if src.value == 0 {
                        return Err(DISP_E_TYPEMISMATCH);
                    }
                    if ansi_eq_ignore_case(src.value, "true") || ansi_eq_case(src.value, "#TRUE#") {
                        true
                    } else if ansi_eq_ignore_case(src.value, "false") || ansi_eq_case(src.value, "#FALSE#") {
                        false
                    } else {
                        num(64, true)? != 0
                    }
                }
                _ => num(64, true)? != 0,
            };
            Ok(Pv { vt: VT_BOOL, value: if b { VARIANT_TRUE as u16 as u64 } else { 0 }, count: 0, elems: 0 })
        }
        VT_LPWSTR | VT_BSTR => {
            let units = match text_of(src)? {
                Some(u) => u,
                None => Vec::new(),
            };
            let p = alloc_wide_string(&units)?;
            Ok(Pv { vt: VT_LPWSTR, value: p, count: 0, elems: 0 })
        }
        VT_LPSTR => {
            let units = match text_of(src)? {
                Some(u) => u,
                None => Vec::new(),
            };
            let bytes = wide_to_ansi_bytes(&units);
            let p = alloc_task(bytes.len())?;
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len()) };
            Ok(Pv { vt: VT_LPSTR, value: p, count: 0, elems: 0 })
        }
        VT_CLSID => Err(E_FAIL),
        _ => Err(E_FAIL),
    }
}

fn change_pv_to_guid(src: &Pv) -> Result<[u8; 16], u32> {
    let units: Vec<u16> = match src.vt {
        VT_BSTR => {
            if src.value == 0 {
                Vec::new()
            } else {
                let len = oa::sys_string_len(src.value) as usize;
                unsafe { core::slice::from_raw_parts(src.value as *const u16, len) }.to_vec()
            }
        }
        VT_LPWSTR => unsafe { wide_units(src.value as *const u16) },
        VT_CLSID => {
            if src.value == 0 {
                return Err(E_INVALIDARG);
            }
            let mut g = [0u8; 16];
            unsafe { core::ptr::copy_nonoverlapping(src.value as *const u8, g.as_mut_ptr(), 16) };
            return Ok(g);
        }
        _ => return Err(E_NOTIMPL),
    };
    parse_guid_units(&units).ok_or(E_INVALIDARG)
}

fn change_pv(src: &Pv, target: u16) -> Result<Pv, u32> {
    if target == VT_CLSID {
        if src.vt == VT_CLSID {
            return unsafe { copy_pv_value(src) };
        }
        let g = change_pv_to_guid(src)?;
        let d = alloc_task(16)?;
        unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), d as *mut u8, 16) };
        return Ok(Pv { vt: VT_CLSID, value: d, count: 0, elems: 0 });
    }
    if src.vt == VT_FILETIME && (target == VT_LPSTR || target == VT_LPWSTR || target == VT_BSTR) {
        let st = crate::sysext::system_time(src.value);
        let s = alloc::format!(
            "{:04}/{:02}/{:02}:{:02}:{:02}:{:02}.{:03}",
            st[0],
            st[1],
            st[3],
            st[4],
            st[5],
            st[6],
            st[7]
        );
        if target == VT_LPSTR {
            let mut bytes = s.into_bytes();
            bytes.push(0);
            let d = alloc_task(bytes.len())?;
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), d as *mut u8, bytes.len()) };
            return Ok(Pv { vt: VT_LPSTR, value: d, count: 0, elems: 0 });
        }
        let units = wide_from_utf8(&s);
        let d = alloc_wide_string(&units)?;
        return Ok(Pv { vt: VT_LPWSTR, value: d, count: 0, elems: 0 });
    }
    change_pv_to(src, target)
}

extern "win64" fn PropVariantChangeType(dest: *mut u8, src: *const u8, _flags: u32, target: u16) -> u32 {
    if dest.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    let sp = unsafe { load_pv(src) };
    match change_pv(&sp, target) {
        Ok(out) => {
            unsafe { store_pv(dest, out) };
            S_OK
        }
        Err(e) => {
            unsafe { store_pv(dest, Pv::default()) };
            e
        }
    }
}

pub(crate) extern "win64" fn PropVariantClear(v: *mut u8) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    if !clear_kind_known(pv.vt) {
        return DISP_E_BADVARTYPE;
    }
    clear_pv_value(&pv);
    unsafe { store_pv(v, Pv::default()) };
    S_OK
}

pub(crate) extern "win64" fn PropVariantCopy(dst: *mut u8, src: *const u8) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(src) };
    if pv.vt == 0xdead || (pv.vt & VT_TYPEMASK) > VT_CLSID {
        return DISP_E_BADVARTYPE;
    }
    match unsafe { copy_pv_value(&pv) } {
        Ok(out) => {
            unsafe { store_pv(dst, out) };
            S_OK
        }
        Err(e) => e,
    }
}

fn isemptyornull(v: &Pv) -> bool {
    if v.vt == VT_EMPTY || v.vt == VT_NULL {
        return true;
    }
    if v.vt & VT_ARRAY != 0 {
        let psa = v.value;
        if psa == 0 {
            return true;
        }
        let dims = unsafe { *(psa as *const u16) } as usize;
        if dims == 0 {
            return true;
        }
        let mut i = 0usize;
        while i < dims {
            let c = unsafe { *((psa + 24 + 8 * i as u64) as *const u32) };
            if c != 0 {
                break;
            }
            i += 1;
        }
        return i == dims;
    }
    if v.vt == VT_CLSID {
        return v.value == 0;
    }
    if v.vt & VT_VECTOR != 0 {
        return v.count == 0;
    }
    false
}

fn cmp_i32(a: i64, b: i64) -> i32 {
    if a > b {
        1
    } else if a < b {
        -1
    } else {
        0
    }
}

fn cmp_f64(a: f64, b: f64) -> i32 {
    if a > b {
        1
    } else if a < b {
        -1
    } else {
        0
    }
}

fn cmp_wide_strings(a: u64, b: u64, insensitive: bool) -> i32 {
    let av = unsafe { wide_units(a as *const u16) };
    let bv = unsafe { wide_units(b as *const u16) };
    for i in 0..av.len().min(bv.len()) {
        let mut x = av[i];
        let mut y = bv[i];
        if insensitive {
            if (b'A' as u16..=b'Z' as u16).contains(&x) {
                x += 32;
            }
            if (b'A' as u16..=b'Z' as u16).contains(&y) {
                y += 32;
            }
        }
        if x != y {
            return if x > y { 1 } else { -1 };
        }
    }
    if av.len() == bv.len() {
        0
    } else if av.len() > bv.len() {
        1
    } else {
        -1
    }
}

fn cmp_ansi_strings(a: u64, b: u64, insensitive: bool) -> i32 {
    let av = unsafe { core::slice::from_raw_parts(a as *const u8, unsafe { ansi_len(a as *const u8) }) };
    let bv = unsafe { core::slice::from_raw_parts(b as *const u8, unsafe { ansi_len(b as *const u8) }) };
    for i in 0..av.len().min(bv.len()) {
        let x = if insensitive { av[i].to_ascii_lowercase() } else { av[i] };
        let y = if insensitive { bv[i].to_ascii_lowercase() } else { bv[i] };
        if x != y {
            return if x > y { 1 } else { -1 };
        }
    }
    if av.len() == bv.len() {
        0
    } else if av.len() > bv.len() {
        1
    } else {
        -1
    }
}

extern "win64" fn PropVariantCompareEx(a: *const u8, b: *const u8, _unit: u32, flags: u32) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let p1 = unsafe { load_pv(a) };
    let p2 = unsafe { load_pv(b) };
    if isemptyornull(&p1) {
        if isemptyornull(&p2) {
            return 0;
        }
        return if flags & 1 != 0 { 1 } else { -1 };
    }
    if isemptyornull(&p2) {
        return if flags & 1 != 0 { -1 } else { 1 };
    }
    let converted: Option<Pv>;
    let c = if p1.vt != p2.vt {
        match change_pv(&p2, p1.vt) {
            Ok(v) => {
                converted = Some(v);
                converted.as_ref().unwrap()
            }
            Err(_) => return -1,
        }
    } else {
        converted = None;
        &p2
    };
    let insensitive = flags & (8 | 0x10) != 0;
    let res = match p1.vt {
        VT_I1 => cmp_i32(signed_from_value(&p1), signed_from_value(c)),
        VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 | VT_UINT => compare_unsigned(&p1, c),
        VT_I2 | VT_I4 | VT_I8 | VT_INT => cmp_i32(signed_from_value(&p1), signed_from_value(c)),
        VT_R4 => cmp_f64(f32::from_bits(p1.value as u32) as f64, f32::from_bits(c.value as u32) as f64),
        VT_R8 => cmp_f64(f64::from_bits(p1.value), f64::from_bits(c.value)),
        VT_BSTR | VT_LPWSTR => cmp_wide_strings(p1.value, c.value, insensitive),
        VT_LPSTR => cmp_ansi_strings(p1.value, c.value, insensitive),
        VT_CLSID => {
            if p1.value == 0 || c.value == 0 {
                -1
            } else {
                let mut x = [0u8; 16];
                let mut y = [0u8; 16];
                unsafe {
                    core::ptr::copy_nonoverlapping(p1.value as *const u8, x.as_mut_ptr(), 16);
                    core::ptr::copy_nonoverlapping(c.value as *const u8, y.as_mut_ptr(), 16);
                }
                let mut r = 0;
                for i in 0..16 {
                    if x[i] != y[i] {
                        r = if x[i] > y[i] { 1 } else { -1 };
                        break;
                    }
                }
                r
            }
        }
        t if t == (VT_VECTOR | VT_UI1) => {
            let n = p1.count.min(c.count) as usize;
            let mut r = 0;
            if n != 0 && p1.elems != 0 && c.elems != 0 {
                let x = unsafe { core::slice::from_raw_parts(p1.elems as *const u8, n) };
                let y = unsafe { core::slice::from_raw_parts(c.elems as *const u8, n) };
                for i in 0..n {
                    if x[i] != y[i] {
                        r = if x[i] > y[i] { 1 } else { -1 };
                        break;
                    }
                }
            }
            if r == 0 && p1.count != c.count {
                r = if p1.count > c.count { 1 } else { -1 };
            }
            r
        }
        _ => -1,
    };
    if let Some(v) = converted {
        clear_pv_value(&v);
    }
    res
}

fn compare_unsigned(a: &Pv, b: &Pv) -> i32 {
    let x = unsigned_from_value(a);
    let y = unsigned_from_value(b);
    if x > y {
        1
    } else if x < y {
        -1
    } else {
        0
    }
}

fn variant_int_form(v: &Pv) -> Option<Pv> {
    let out = match v.vt & VT_TYPEMASK {
        VT_I1 => Pv { vt: VT_I1, value: signed_from_value(v) as u64, count: 0, elems: 0 },
        VT_I2 | VT_I4 => Pv { vt: VT_I8, value: signed_from_value(v) as u64, count: 0, elems: 0 },
        VT_UI1 | VT_UI2 | VT_UI4 => Pv { vt: VT_UI8, value: unsigned_from_value(v), count: 0, elems: 0 },
        _ => {
            if v.vt == VT_I8 || v.vt == VT_UI8 || v.vt == VT_R8 || v.vt == VT_R4 {
                *v
            } else {
                return None;
            }
        }
    };
    if v.vt == VT_I8 {
        return Some(Pv { vt: VT_I8, value: v.value, count: 0, elems: 0 });
    }
    if v.vt == VT_UI8 {
        return Some(Pv { vt: VT_UI8, value: v.value, count: 0, elems: 0 });
    }
    if v.vt == VT_R8 {
        return Some(Pv { vt: VT_R8, value: v.value, count: 0, elems: 0 });
    }
    if v.vt == VT_R4 {
        return Some(Pv { vt: VT_R8, value: (f32::from_bits(v.value as u32) as f64).to_bits(), count: 0, elems: 0 });
    }
    Some(out)
}

extern "win64" fn VariantCompare(a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let x = unsafe { load_pv(a) };
    let y = unsafe { load_pv(b) };
    let empty = |v: &Pv| v.vt == VT_EMPTY || v.vt == VT_NULL;
    if empty(&x) {
        return if empty(&y) { 0 } else { -1 };
    }
    if empty(&y) {
        return 1;
    }
    let mixed = |t: u16| matches!(t, VT_I1 | VT_UI2 | VT_UI4 | VT_UI8);
    if mixed(x.vt) || mixed(y.vt) {
        let Some(mut v1) = variant_int_form(&x) else { return 0 };
        let Some(mut v2) = variant_int_form(&y) else { return 0 };
        let mut r = 1i32;
        if v1.vt != VT_I1 && v1.vt != VT_UI8 {
            core::mem::swap(&mut v1, &mut v2);
            r = -1;
        }
        if v1.vt == VT_I1 {
            if v2.vt == VT_I1 {
                return r * cmp_i32(signed_from_value(&v1), signed_from_value(&v2));
            }
            return 0;
        }
        match v2.vt {
            VT_I8 => {
                let n = v2.value as i64;
                if n < 0 {
                    return r;
                }
                return r * cmp_i32(v1.value as i64, n);
            }
            VT_UI8 => return r * compare_unsigned(&v1, &v2),
            VT_R8 => {
                let a = v1.value as f64;
                let b = f64::from_bits(v2.value);
                let c = cmp_f64(a, b);
                return r * c;
            }
            _ => {}
        }
        return 0;
    }
    if x.vt != y.vt {
        return 0;
    }
    match x.vt {
        VT_I2 | VT_I4 | VT_I8 | VT_INT => cmp_i32(signed_from_value(&x), signed_from_value(&y)),
        VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 | VT_UINT => compare_unsigned(&x, &y),
        VT_R4 => cmp_f64(f32::from_bits(x.value as u32) as f64, f32::from_bits(y.value as u32) as f64),
        VT_R8 => cmp_f64(f64::from_bits(x.value), f64::from_bits(y.value)),
        VT_BSTR | VT_LPWSTR => cmp_wide_strings(x.value, y.value, false),
        VT_LPSTR => cmp_ansi_strings(x.value, y.value, false),
        VT_CLSID => {
            let mut dx = [0u8; 16];
            let mut dy = [0u8; 16];
            unsafe {
                core::ptr::copy_nonoverlapping(x.value as *const u8, dx.as_mut_ptr(), 16);
                core::ptr::copy_nonoverlapping(y.value as *const u8, dy.as_mut_ptr(), 16);
            }
            for i in 0..16 {
                if dx[i] != dy[i] {
                    return if dx[i] > dy[i] { 1 } else { -1 };
                }
            }
            0
        }
        _ => 0,
    }
}

extern "win64" fn VariantToString(v: *const u8, out: *mut u16, cch: u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *out = 0 };
    if cch == 0 || v.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    let units: Vec<u16> = match pv.vt {
        VT_EMPTY => Vec::new(),
        VT_BSTR => {
            if pv.value == 0 {
                Vec::new()
            } else {
                unsafe { wide_units(pv.value as *const u16) }
            }
        }
        VT_I4 => wide_from_utf8(&alloc::format!("{}", signed_from_value(&pv))),
        _ => return E_NOTIMPL,
    };
    let n = units.len().min(cch as usize - 1);
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    if units.len() > cch as usize - 1 {
        STRSAFE_E_INSUFFICIENT_BUFFER
    } else {
        S_OK
    }
}

extern "win64" fn VariantToStringWithDefault(v: *const u8, default: u64) -> u64 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == (VT_BYREF | VT_VARIANT) {
        if pv.value == 0 {
            return default;
        }
        return VariantToStringWithDefault(pv.value as *const u8, default);
    }
    if pv.vt == (VT_BYREF | VT_BSTR) || pv.vt == VT_BSTR {
        let ret = if pv.vt & VT_BYREF != 0 {
            if pv.value == 0 {
                0
            } else if crate::wow64::is_active() {
                unsafe { core::ptr::read_unaligned(pv.value as *const u32) as u64 }
            } else {
                unsafe { core::ptr::read_unaligned(pv.value as *const u64) }
            }
        } else {
            pv.value
        };
        if ret == 0 {
            return EMPTY_WIDE.as_ptr() as u64;
        }
        return ret;
    }
    default
}

extern "win64" fn PropVariantToStringWithDefault(v: *const u8, default: u64) -> u64 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_BSTR {
        if pv.value == 0 {
            return EMPTY_WIDE.as_ptr() as u64;
        }
        return pv.value;
    }
    if pv.vt == VT_LPWSTR && pv.value != 0 {
        return pv.value;
    }
    default
}

extern "win64" fn PropVariantToVariant(propvar: *const u8, var: *mut u8) -> u32 {
    if propvar.is_null() || var.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    unsafe { store_pv(var, Pv::default()) };
    if pv.vt > VT_CLSID || pv.vt == 0xdead {
        return E_INVALIDARG;
    }
    let out = match pv.vt {
        VT_EMPTY | VT_NULL => Pv { vt: pv.vt, value: 0, count: 0, elems: 0 },
        VT_I1 => Pv { vt: VT_I1, value: pv.value, count: 0, elems: 0 },
        VT_I2 => Pv { vt: VT_I2, value: pv.value, count: 0, elems: 0 },
        VT_I4 => Pv { vt: VT_I4, value: pv.value, count: 0, elems: 0 },
        VT_I8 => Pv { vt: VT_I8, value: pv.value, count: 0, elems: 0 },
        VT_UI1 => Pv { vt: VT_UI1, value: pv.value, count: 0, elems: 0 },
        VT_UI2 => Pv { vt: VT_UI2, value: pv.value, count: 0, elems: 0 },
        VT_UI4 => Pv { vt: VT_UI4, value: pv.value, count: 0, elems: 0 },
        VT_UI8 => Pv { vt: VT_UI8, value: pv.value, count: 0, elems: 0 },
        VT_BOOL => Pv { vt: VT_BOOL, value: pv.value, count: 0, elems: 0 },
        VT_R4 => Pv { vt: VT_R4, value: pv.value, count: 0, elems: 0 },
        VT_R8 => Pv { vt: VT_R8, value: pv.value, count: 0, elems: 0 },
        VT_LPSTR | VT_LPWSTR | VT_BSTR | VT_CLSID => {
            let mut b: u64 = 0;
            let hr = PropVariantToBSTR(propvar, &mut b);
            if hr != S_OK {
                return hr;
            }
            Pv { vt: VT_BSTR, value: b, count: 0, elems: 0 }
        }
        _ => return E_INVALIDARG,
    };
    unsafe { store_pv(var, out) };
    S_OK
}

extern "win64" fn VariantToPropVariant(var: *const u8, propvar: *mut u8) -> u32 {
    if var.is_null() || propvar.is_null() {
        return E_INVALIDARG;
    }
    let v = unsafe { load_pv(var) };
    if v.vt == 0xffff {
        return TYPE_E_TYPEMISMATCH;
    }
    if v.vt == 0xdead || v.vt == VT_CLSID || v.vt > VT_CLSID || (v.vt & !VT_TYPEMASK) != 0 {
        return DISP_E_BADVARTYPE;
    }
    let out = match v.vt {
        VT_EMPTY | VT_NULL => Pv { vt: v.vt, value: 0, count: 0, elems: 0 },
        VT_I1 | VT_I2 | VT_I4 | VT_I8 | VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 | VT_BOOL | VT_R4 | VT_R8 => {
            Pv { vt: v.vt, value: v.value, count: 0, elems: 0 }
        }
        VT_BSTR => {
            let b = if v.value == 0 { 0 } else { oa::copy_bstr(v.value) };
            if v.value != 0 && b == 0 {
                return E_OUTOFMEMORY;
            }
            Pv { vt: VT_BSTR, value: b, count: 0, elems: 0 }
        }
        _ => return E_INVALIDARG,
    };
    unsafe { store_pv(propvar, out) };
    S_OK
}

extern "win64" fn PropVariantGetStringElem(propvar: *const u8, idx: u32, ret: *mut u64) -> u32 {
    if ret.is_null() {
        return E_POINTER;
    }
    unsafe { *ret = 0 };
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let wstr: u64 = match pv.vt {
        VT_BSTR | VT_LPWSTR => {
            if idx != 0 {
                return E_INVALIDARG;
            }
            pv.value
        }
        t if t == (VT_BSTR | VT_VECTOR) || t == (VT_LPWSTR | VT_VECTOR) => {
            if idx >= pv.count {
                return E_INVALIDARG;
            }
            unsafe { vec_ptr(pv.elems, idx as usize) }
        }
        t if t == (VT_BSTR | VT_ARRAY) || t == (VT_LPWSTR | VT_ARRAY) => {
            if pv.value == 0 {
                return E_INVALIDARG;
            }
            if oa::safe_array_get_dim(pv.value) != 1 {
                return E_INVALIDARG;
            }
            let mut lo = 0i32;
            let mut hi = -1i32;
            if oa::safe_array_get_lbound(pv.value, 1, &mut lo) != S_OK
                || oa::safe_array_get_ubound(pv.value, 1, &mut hi) != S_OK
            {
                return E_INVALIDARG;
            }
            let count = (hi - lo + 1).max(0) as u32;
            if idx >= count {
                return E_INVALIDARG;
            }
            let mut elem: u64 = 0;
            let i = idx as i32;
            let hr = oa::safe_array_get_element(pv.value, &i, &mut elem as *mut u64 as *mut u8);
            if hr != S_OK {
                return hr;
            }
            let units = if elem == 0 { Vec::new() } else { unsafe { wide_units(elem as *const u16) } };
            let p = match alloc_wide_string(&units) {
                Ok(p) => p,
                Err(e) => {
                    if elem != 0 {
                        oa::sys_free_string(elem);
                    }
                    return e;
                }
            };
            if elem != 0 {
                oa::sys_free_string(elem);
            }
            unsafe { *ret = p };
            return S_OK;
        }
        _ => return E_INVALIDARG,
    };
    let units = if wstr == 0 { Vec::new() } else { unsafe { wide_units(wstr as *const u16) } };
    match alloc_wide_string(&units) {
        Ok(p) => {
            unsafe { *ret = p };
            S_OK
        }
        Err(e) => e,
    }
}

extern "win64" fn PropVariantToFileTime(propvar: *const u8, _flags: u32, ts: *mut u64) -> u32 {
    if propvar.is_null() || ts.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    match pv.vt {
        VT_EMPTY => E_INVALIDARG,
        VT_FILETIME => {
            unsafe { core::ptr::write_unaligned(ts, pv.value) };
            S_OK
        }
        _ => E_NOTIMPL,
    }
}

extern "win64" fn PropVariantToBuffer(propvar: *const u8, ret: *mut u8, cb: u32) -> u32 {
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    if pv.vt == (VT_VECTOR | VT_UI1) {
        if cb > pv.count {
            return E_FAIL;
        }
        if cb != 0 {
            if ret.is_null() || pv.elems == 0 {
                return E_INVALIDARG;
            }
            unsafe { core::ptr::copy_nonoverlapping(pv.elems as *const u8, ret, cb as usize) };
        }
        return S_OK;
    }
    if pv.vt == (VT_ARRAY | VT_UI1) {
        if pv.value == 0 {
            return E_INVALIDARG;
        }
        let mut data: u64 = 0;
        let hr = oa::safe_array_access_data(pv.value, &mut data);
        if hr != S_OK {
            return hr;
        }
        let mut lo = 0i32;
        let mut hi = -1i32;
        let mut count = 0u64;
        if oa::safe_array_get_lbound(pv.value, 1, &mut lo) == S_OK
            && oa::safe_array_get_ubound(pv.value, 1, &mut hi) == S_OK
        {
            count = (hi - lo + 1).max(0) as u64;
        }
        let result = if cb as u64 > count {
            E_FAIL
        } else {
            if cb != 0 {
                if ret.is_null() || data == 0 {
                    let _ = oa::safe_array_unaccess_data(pv.value);
                    return E_INVALIDARG;
                }
                unsafe { core::ptr::copy_nonoverlapping(data as *const u8, ret, cb as usize) };
            }
            S_OK
        };
        let _ = oa::safe_array_unaccess_data(pv.value);
        return result;
    }
    E_INVALIDARG
}

extern "win64" fn PropVariantToGUID(v: *const u8, guid: *mut u8) -> u32 {
    if v.is_null() || guid.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    let g = match pv.vt {
        VT_BSTR | VT_LPWSTR | VT_CLSID => change_pv_to_guid(&pv),
        VT_ARRAY | VT_UI1 => {
            if pv.value == 0 {
                return E_INVALIDARG;
            }
            let mut data: u64 = 0;
            let hr = oa::safe_array_access_data(pv.value, &mut data);
            if hr != S_OK {
                return hr;
            }
            let mut lo = 0i32;
            let mut hi = -1i32;
            let count = if oa::safe_array_get_lbound(pv.value, 1, &mut lo) == S_OK
                && oa::safe_array_get_ubound(pv.value, 1, &mut hi) == S_OK
            {
                (hi - lo + 1).max(0) as u64
            } else {
                0
            };
            if count != 16 {
                let _ = oa::safe_array_unaccess_data(pv.value);
                return E_INVALIDARG;
            }
            let mut out = [0u8; 16];
            unsafe { core::ptr::copy_nonoverlapping(data as *const u8, out.as_mut_ptr(), 16) };
            let _ = oa::safe_array_unaccess_data(pv.value);
            Ok(out)
        }
        _ => Err(E_NOTIMPL),
    };
    match g {
        Ok(g) => {
            unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), guid, 16) };
            S_OK
        }
        Err(e) => e,
    }
}

extern "win64" fn VariantToGUID(v: *const u8, guid: *mut u8) -> u32 {
    if v.is_null() || guid.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(v) };
    match pv.vt {
        VT_BSTR => match change_pv_to_guid(&pv) {
            Ok(g) => {
                unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), guid, 16) };
                S_OK
            }
            Err(E_INVALIDARG) => E_FAIL,
            Err(e) => e,
        },
        _ => E_NOTIMPL,
    }
}

fn wide_decode_string(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

extern "win64" fn InitPropVariantFromFileTime(ft: *const u64, out: *mut u8) -> u32 {
    if out.is_null() || ft.is_null() {
        return E_INVALIDARG;
    }
    let raw = unsafe { core::ptr::read_unaligned(ft) };
    unsafe { store_pv(out, Pv { vt: VT_FILETIME, value: raw, count: 0, elems: 0 }) };
    S_OK
}

pub(crate) extern "win64" fn ClearPropVariantArray(arr: *mut u8, count: u32) {
    if arr.is_null() {
        return;
    }
    let stride = layout_size();
    for i in 0..count as usize {
        let p = unsafe { arr.add(i * stride) };
        let pv = unsafe { load_pv(p) };
        if clear_kind_known(pv.vt) {
            clear_pv_value(&pv);
            unsafe { store_pv(p, Pv::default()) };
        }
    }
}

extern "win64" fn ClearVariantArray(arr: *mut u8, count: u32) {
    if arr.is_null() {
        return;
    }
    let stride = layout_size();
    for i in 0..count as usize {
        oa::variant_clear(unsafe { arr.add(i * stride) });
    }
}

// ---- memory property store -----------------------------------------------------------------

#[repr(C)]
struct Vtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_count: extern "win64" fn(u64, *mut u32) -> u32,
    get_at: extern "win64" fn(u64, u32, *mut [u8; 20]) -> u32,
    get_value: extern "win64" fn(u64, *const [u8; 20], *mut u8) -> u32,
    set_value: extern "win64" fn(u64, *const [u8; 20], *const u8) -> u32,
    commit: extern "win64" fn(u64) -> u32,
}

#[repr(C)]
struct Store {
    vtbl: &'static Vtbl,
    refs: AtomicU32,
    props: Mutex<Vec<([u8; 20], Pv)>>,
}

static VTBL: Vtbl = Vtbl {
    query_interface: QueryInterface,
    add_ref: AddRef,
    release: Release,
    get_count: GetCount,
    get_at: GetAt,
    get_value: GetValue,
    set_value: SetValue,
    commit: Commit,
};

fn store<'a>(this: u64) -> &'a Store {
    // SAFETY: `this` is a Store made by PSCreateMemoryPropertyStore.
    unsafe { &*(this as *const Store) }
}

extern "win64" fn QueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYSTORE {
            AddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn AddRef(this: u64) -> u32 {
    store(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn Release(this: u64) -> u32 {
    let left = store(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box made in PSCreateMemoryPropertyStore.
        let s = unsafe { Box::from_raw(this as *mut Store) };
        for (_, v) in s.props.lock().unwrap().iter() {
            clear_pv_value(v);
        }
    }
    left
}

extern "win64" fn GetCount(this: u64, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *count = store(this).props.lock().unwrap().len() as u32 };
    S_OK
}

extern "win64" fn GetAt(this: u64, i: u32, key: *mut [u8; 20]) -> u32 {
    if key.is_null() {
        return E_POINTER;
    }
    match store(this).props.lock().unwrap().get(i as usize) {
        Some((k, _)) => {
            // SAFETY: the caller's PROPERTYKEY.
            unsafe { *key = *k };
            S_OK
        }
        None => E_INVALIDARG,
    }
}

/// An absent property reads as VT_EMPTY.
extern "win64" fn GetValue(this: u64, key: *const [u8; 20], out: *mut u8) -> u32 {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let props = store(this).props.lock().unwrap();
    let v = match props.iter().find(|(x, _)| *x == k) {
        Some((_, v)) => match unsafe { copy_pv_value(v) } {
            Ok(c) => c,
            Err(e) => return e,
        },
        None => Pv::default(),
    };
    // SAFETY: the caller's PROPVARIANT.
    unsafe { store_pv(out, v) };
    S_OK
}

extern "win64" fn SetValue(this: u64, key: *const [u8; 20], value: *const u8) -> u32 {
    if key.is_null() || value.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY and PROPVARIANT.
    let k = unsafe { *key };
    let v = unsafe { load_pv(value) };
    let c = match unsafe { copy_pv_value(&v) } {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut props = store(this).props.lock().unwrap();
    match props.iter_mut().find(|(x, _)| *x == k) {
        Some(slot) => {
            clear_pv_value(&slot.1);
            slot.1 = c;
        }
        None => props.push((k, c)),
    }
    S_OK
}

/// Memory is the store: there is nothing to write back.
extern "win64" fn Commit(_this: u64) -> u32 {
    S_OK
}

#[repr(C)]
struct CacheVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_count: extern "win64" fn(u64, *mut u32) -> u32,
    get_at: extern "win64" fn(u64, u32, *mut [u8; 20]) -> u32,
    get_value: extern "win64" fn(u64, *const [u8; 20], *mut u8) -> u32,
    set_value: extern "win64" fn(u64, *const [u8; 20], *const u8) -> u32,
    commit: extern "win64" fn(u64) -> u32,
    get_state: extern "win64" fn(u64, *const [u8; 20], *mut u32) -> u32,
    get_value_and_state: extern "win64" fn(u64, *const [u8; 20], *mut u8, *mut u32) -> u32,
    set_state: extern "win64" fn(u64, *const [u8; 20], u32) -> u32,
    set_value_and_state: extern "win64" fn(u64, *const [u8; 20], *const u8, u32) -> u32,
}

#[derive(Clone, Copy)]
struct CacheEntry {
    key: [u8; 20],
    value: Pv,
    state: u32,
}

#[repr(C)]
struct StoreCache {
    vtbl: &'static CacheVtbl,
    refs: AtomicU32,
    props: Mutex<Vec<CacheEntry>>,
}

static CACHE_VTBL: CacheVtbl = CacheVtbl {
    query_interface: CacheQueryInterface,
    add_ref: CacheAddRef,
    release: CacheRelease,
    get_count: CacheGetCount,
    get_at: CacheGetAt,
    get_value: CacheGetValue,
    set_value: CacheSetValue,
    commit: Commit,
    get_state: CacheGetState,
    get_value_and_state: CacheGetValueAndState,
    set_state: CacheSetState,
    set_value_and_state: CacheSetValueAndState,
};

fn cache<'a>(this: u64) -> &'a StoreCache {
    // SAFETY: `this` is a StoreCache made by create_memory_property_store.
    unsafe { &*(this as *const StoreCache) }
}

extern "win64" fn CacheQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYSTORE || *riid == IID_IPROPERTYSTORECACHE {
            CacheAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn CacheAddRef(this: u64) -> u32 {
    cache(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn CacheRelease(this: u64) -> u32 {
    let left = cache(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box made by create_memory_property_store.
        let s = unsafe { Box::from_raw(this as *mut StoreCache) };
        for e in s.props.lock().unwrap().iter() {
            clear_pv_value(&e.value);
        }
    }
    left
}

extern "win64" fn CacheGetCount(this: u64, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *count = cache(this).props.lock().unwrap().len() as u32 };
    S_OK
}

extern "win64" fn CacheGetAt(this: u64, i: u32, key: *mut [u8; 20]) -> u32 {
    if key.is_null() {
        return E_POINTER;
    }
    match cache(this).props.lock().unwrap().get(i as usize) {
        Some(e) => {
            // SAFETY: the caller's PROPERTYKEY.
            unsafe { *key = e.key };
            S_OK
        }
        None => E_INVALIDARG,
    }
}

extern "win64" fn CacheGetValue(this: u64, key: *const [u8; 20], out: *mut u8) -> u32 {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let props = cache(this).props.lock().unwrap();
    let v = match props.iter().find(|e| e.key == k) {
        Some(e) => match unsafe { copy_pv_value(&e.value) } {
            Ok(c) => c,
            Err(hr) => return hr,
        },
        None => Pv::default(),
    };
    // SAFETY: the caller's PROPVARIANT.
    unsafe { store_pv(out, v) };
    S_OK
}

fn cache_store(this: u64, key: *const [u8; 20], value: *const u8, state: Option<u32>) -> u32 {
    if key.is_null() || value.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY and PROPVARIANT.
    let k = unsafe { *key };
    let v = unsafe { load_pv(value) };
    let copy = match unsafe { copy_pv_value(&v) } {
        Ok(c) => c,
        Err(hr) => return hr,
    };
    let mut props = cache(this).props.lock().unwrap();
    match props.iter_mut().find(|e| e.key == k) {
        Some(e) => {
            clear_pv_value(&e.value);
            e.value = copy;
            if let Some(s) = state {
                e.state = s;
            }
        }
        None => props.push(CacheEntry { key: k, value: copy, state: state.unwrap_or(0) }),
    }
    S_OK
}

extern "win64" fn CacheSetValue(this: u64, key: *const [u8; 20], value: *const u8) -> u32 {
    cache_store(this, key, value, None)
}

extern "win64" fn CacheGetState(this: u64, key: *const [u8; 20], state: *mut u32) -> u32 {
    if key.is_null() || state.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let props = cache(this).props.lock().unwrap();
    match props.iter().find(|e| e.key == k) {
        Some(e) => {
            // SAFETY: the caller's state pointer.
            unsafe { *state = e.state };
            S_OK
        }
        None => {
            // SAFETY: the caller's state pointer.
            unsafe { *state = 0 };
            TYPE_E_ELEMENTNOTFOUND
        }
    }
}

extern "win64" fn CacheGetValueAndState(this: u64, key: *const [u8; 20], out: *mut u8, state: *mut u32) -> u32 {
    if key.is_null() || out.is_null() || state.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let props = cache(this).props.lock().unwrap();
    match props.iter().find(|e| e.key == k) {
        Some(e) => {
            let v = match unsafe { copy_pv_value(&e.value) } {
                Ok(c) => c,
                Err(hr) => return hr,
            };
            // SAFETY: the caller's PROPVARIANT and state pointers.
            unsafe {
                store_pv(out, v);
                *state = e.state;
            }
            S_OK
        }
        None => {
            // SAFETY: the caller's PROPVARIANT and state pointers.
            unsafe {
                store_pv(out, Pv::default());
                *state = 0;
            }
            TYPE_E_ELEMENTNOTFOUND
        }
    }
}

extern "win64" fn CacheSetState(this: u64, key: *const [u8; 20], state: u32) -> u32 {
    if key.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let mut props = cache(this).props.lock().unwrap();
    match props.iter_mut().find(|e| e.key == k) {
        Some(e) => {
            e.state = state;
            S_OK
        }
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

extern "win64" fn CacheSetValueAndState(this: u64, key: *const [u8; 20], value: *const u8, state: u32) -> u32 {
    cache_store(this, key, value, Some(state))
}

pub(crate) fn create_memory_property_store(riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    if riid.is_null() {
        return E_POINTER;
    }
    if unsafe { *riid } == IID_IPROPERTYSTORECACHE {
        let obj = Box::new(StoreCache { vtbl: &CACHE_VTBL, refs: AtomicU32::new(1), props: Mutex::new(Vec::new()) });
        let this = Box::into_raw(obj) as u64;
        let hr = CacheQueryInterface(this, riid, out);
        CacheRelease(this);
        return hr;
    }
    let s = Box::new(Store { vtbl: &VTBL, refs: AtomicU32::new(1), props: Mutex::new(Vec::new()) });
    let this = Box::into_raw(s) as u64;
    let hr = QueryInterface(this, riid, out);
    Release(this);
    hr
}

extern "win64" fn PSCreateMemoryPropertyStore(riid: *const [u8; 16], out: *mut u64) -> u32 {
    create_memory_property_store(riid, out)
}

#[repr(C)]
struct WrapperStore {
    vtbl: &'static Vtbl,
    refs: AtomicU32,
    inner: u64,
}

static WRAPPER_VTBL: Vtbl = Vtbl {
    query_interface: WrapQueryInterface,
    add_ref: WrapAddRef,
    release: WrapRelease,
    get_count: WrapGetCount,
    get_at: WrapGetAt,
    get_value: WrapGetValue,
    set_value: WrapSetValue,
    commit: WrapCommit,
};

fn wrapper<'a>(this: u64) -> &'a WrapperStore {
    // SAFETY: `this` is a WrapperStore made by PSCreatePropertyStoreFromObject.
    unsafe { &*(this as *const WrapperStore) }
}

fn object_vtbl(obj: u64) -> &'static Vtbl {
    // SAFETY: the object starts with a pointer to its Vtbl.
    let p = unsafe { *(obj as *const *const Vtbl) };
    unsafe { &*p }
}

extern "win64" fn WrapQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    if unsafe { *riid } == IID_IUNKNOWN {
        WrapAddRef(this);
        unsafe { *out = this };
        return S_OK;
    }
    let s = wrapper(this);
    (object_vtbl(s.inner).query_interface)(s.inner, riid, out)
}

extern "win64" fn WrapAddRef(this: u64) -> u32 {
    wrapper(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn WrapRelease(this: u64) -> u32 {
    let left = wrapper(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box made by PSCreatePropertyStoreFromObject.
        let s = unsafe { Box::from_raw(this as *mut WrapperStore) };
        let vt = object_vtbl(s.inner);
        (vt.release)(s.inner);
    }
    left
}

extern "win64" fn WrapGetCount(this: u64, count: *mut u32) -> u32 {
    let s = wrapper(this);
    (object_vtbl(s.inner).get_count)(s.inner, count)
}

extern "win64" fn WrapGetAt(this: u64, i: u32, key: *mut [u8; 20]) -> u32 {
    let s = wrapper(this);
    (object_vtbl(s.inner).get_at)(s.inner, i, key)
}

extern "win64" fn WrapGetValue(this: u64, key: *const [u8; 20], out: *mut u8) -> u32 {
    let s = wrapper(this);
    (object_vtbl(s.inner).get_value)(s.inner, key, out)
}

extern "win64" fn WrapSetValue(this: u64, key: *const [u8; 20], value: *const u8) -> u32 {
    let s = wrapper(this);
    (object_vtbl(s.inner).set_value)(s.inner, key, value)
}

extern "win64" fn WrapCommit(this: u64) -> u32 {
    let s = wrapper(this);
    (object_vtbl(s.inner).commit)(s.inner)
}

extern "win64" fn PSCreatePropertyStoreFromObject(
    punk: u64,
    _grf_mode: u32,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    if punk == 0 || riid.is_null() {
        return E_POINTER;
    }
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN {
        (object_vtbl(punk).add_ref)(punk);
        let obj = Box::new(WrapperStore { vtbl: &WRAPPER_VTBL, refs: AtomicU32::new(1), inner: punk });
        // SAFETY: the caller's out pointer.
        unsafe { *out = Box::into_raw(obj) as u64 };
        return S_OK;
    }
    (object_vtbl(punk).query_interface)(punk, riid, out)
}

// ---- window property stores ----------------------------------------------------------------

/// Per window (or per detached store, keyed by its address): PROPERTYKEY and
/// the value's text with its NUL, in insertion order.
type WindowProps = BTreeMap<u64, Vec<([u8; 20], Vec<u16>)>>;
static WINDOW_PROPS: Mutex<WindowProps> = Mutex::new(BTreeMap::new());

#[repr(C)]
struct WindowStore {
    vtbl: &'static Vtbl,
    refs: AtomicU32,
    key: u64,
    detached: bool,
}

static WINDOW_VTBL: Vtbl = Vtbl {
    query_interface: WsQueryInterface,
    add_ref: WsAddRef,
    release: WsRelease,
    get_count: WsGetCount,
    get_at: WsGetAt,
    get_value: WsGetValue,
    set_value: WsSetValue,
    commit: Commit,
};

fn window_store<'a>(this: u64) -> &'a WindowStore {
    // SAFETY: `this` is a WindowStore made by window_property_store.
    unsafe { &*(this as *const WindowStore) }
}

extern "win64" fn WsQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYSTORE {
            WsAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn WsAddRef(this: u64) -> u32 {
    window_store(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn WsRelease(this: u64) -> u32 {
    let left = window_store(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box made in window_property_store.
        let s = unsafe { Box::from_raw(this as *mut WindowStore) };
        if s.detached {
            WINDOW_PROPS.lock().unwrap().remove(&s.key);
        }
    }
    left
}

/// Windows reports an empty window store with E_FAIL and a count of 0.
extern "win64" fn WsGetCount(this: u64, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    let n = WINDOW_PROPS.lock().unwrap().get(&window_store(this).key).map_or(0, |p| p.len());
    // SAFETY: the caller's out pointer.
    unsafe { *count = n as u32 };
    if n == 0 {
        E_FAIL
    } else {
        S_OK
    }
}

extern "win64" fn WsGetAt(this: u64, i: u32, key: *mut [u8; 20]) -> u32 {
    if key.is_null() {
        return E_POINTER;
    }
    let props = WINDOW_PROPS.lock().unwrap();
    match props.get(&window_store(this).key).and_then(|p| p.get(i as usize)) {
        Some((k, _)) => {
            // SAFETY: the caller's PROPERTYKEY.
            unsafe { *key = *k };
            S_OK
        }
        None => E_INVALIDARG,
    }
}

/// A stored value comes back as a fresh VT_LPWSTR with S_FALSE, as on
/// Windows; an absent one as VT_EMPTY with S_OK.
extern "win64" fn WsGetValue(this: u64, key: *const [u8; 20], out: *mut u8) -> u32 {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    let k = unsafe { *key };
    let props = WINDOW_PROPS.lock().unwrap();
    let found = props.get(&window_store(this).key).and_then(|p| p.iter().find(|(x, _)| *x == k));
    let (v, hr) = match found {
        Some((_, text)) => {
            let d = CoTaskMemAlloc(text.len() * 2);
            if d == 0 {
                return E_OUTOFMEMORY;
            }
            // SAFETY: a fresh block of text.len() UTF-16 units.
            unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), d as *mut u16, text.len()) };
            (Pv { vt: VT_LPWSTR, value: d, count: 0, elems: 0 }, S_FALSE)
        }
        None => (Pv::default(), S_OK),
    };
    // SAFETY: the caller's PROPVARIANT.
    unsafe { store_pv(out, v) };
    hr
}

/// VT_EMPTY removes the property; any other value is kept as its text.
extern "win64" fn WsSetValue(this: u64, key: *const [u8; 20], value: *const u8) -> u32 {
    if key.is_null() || value.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY and PROPVARIANT.
    let k = unsafe { *key };
    let v = unsafe { load_pv(value) };
    let mut props = WINDOW_PROPS.lock().unwrap();
    let list = props.entry(window_store(this).key).or_default();
    if v.vt == VT_EMPTY {
        list.retain(|(x, _)| *x != k);
        return S_OK;
    }
    let mut units: Vec<u16> = match text_of(&v) {
        Ok(Some(t)) => t,
        Ok(None) => Vec::new(),
        Err(e) => return e,
    };
    units.push(0);
    match list.iter_mut().find(|(x, _)| *x == k) {
        Some(slot) => slot.1 = units,
        None => list.push((k, units)),
    }
    S_OK
}

/// SHGetPropertyStoreForWindow. A handle that is not a window gets an
/// empty store of its own (Windows does not reject it), and a destroyed
/// window's values are gone.
pub(crate) fn window_property_store(hwnd: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    if hwnd == 0 {
        // SAFETY: the caller's out pointer.
        unsafe { *out = 0 };
        return E_INVALIDARG;
    }
    let live = crate::user32::is_window(hwnd);
    let mut props = WINDOW_PROPS.lock().unwrap();
    props.retain(|&k, _| k & DETACHED != 0 || crate::user32::is_window(k));
    drop(props);
    let s = Box::new(WindowStore { vtbl: &WINDOW_VTBL, refs: AtomicU32::new(1), key: hwnd, detached: !live });
    let this = Box::into_raw(s) as u64;
    if !live {
        // SAFETY: just made; nothing else refers to it yet.
        unsafe { (*(this as *mut WindowStore)).key = this | DETACHED };
    }
    let hr = WsQueryInterface(this, riid, out);
    WsRelease(this);
    hr
}

const DETACHED: u64 = 1 << 63;

// ---- property keys and schema --------------------------------------------------------------

struct KeyName {
    name: &'static str,
    fmtid: [u8; 16],
    pid: u32,
    vtype: u16,
}

/// {F29F85E0-4FF9-1068-AB91-08002B27B3D9}
const FMTID_SUMMARY: [u8; 16] =
    [0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9];
/// {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}
const FMTID_APPUSERMODEL: [u8; 16] =
    [0x55, 0x28, 0x4C, 0x9F, 0x79, 0x9F, 0x39, 0x4B, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3];
/// {B725F130-47EF-101A-A5F1-02608C9EEBAC}
const FMTID_STORAGE: [u8; 16] =
    [0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC];
/// {8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C}
const FMTID_DEVICE_CONTAINER: [u8; 16] =
    [0x06, 0xD2, 0x7E, 0x8C, 0x8A, 0x3F, 0x27, 0x48, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C];
/// {026E516E-B814-414B-83CD-856D6FEF4822}
const FMTID_DEVICE_INTERFACE: [u8; 16] =
    [0x6E, 0x51, 0x6E, 0x02, 0x14, 0xB8, 0x4B, 0x41, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22];
/// {A45C254E-DF1C-4EFD-8020-67D146A850E0}
const FMTID_DEVICES: [u8; 16] =
    [0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0];
/// {656A3BB3-ECC0-43FD-8477-4AE0404A96CD}
const FMTID_DEVICE_MODEL: [u8; 16] =
    [0xB3, 0x3B, 0x6A, 0x65, 0xC0, 0xEC, 0xFD, 0x43, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD];

const KEY_NAMES: [KeyName; 19] = [
    KeyName { name: "System.Title", fmtid: FMTID_SUMMARY, pid: 2, vtype: VT_LPWSTR },
    KeyName { name: "System.Author", fmtid: FMTID_SUMMARY, pid: 4, vtype: VT_LPWSTR },
    KeyName { name: "System.Comment", fmtid: FMTID_SUMMARY, pid: 6, vtype: VT_LPWSTR },
    KeyName { name: "System.AppUserModel.RelaunchCommand", fmtid: FMTID_APPUSERMODEL, pid: 2, vtype: VT_LPWSTR },
    KeyName { name: "System.AppUserModel.RelaunchIconResource", fmtid: FMTID_APPUSERMODEL, pid: 3, vtype: VT_LPWSTR },
    KeyName {
        name: "System.AppUserModel.RelaunchDisplayNameResource",
        fmtid: FMTID_APPUSERMODEL,
        pid: 4,
        vtype: VT_LPWSTR,
    },
    KeyName { name: "System.AppUserModel.ID", fmtid: FMTID_APPUSERMODEL, pid: 5, vtype: VT_LPWSTR },
    KeyName { name: "System.AppUserModel.IsDestListSeparator", fmtid: FMTID_APPUSERMODEL, pid: 6, vtype: VT_BOOL },
    KeyName {
        name: "System.AppUserModel.ExcludeFromShowInNewInstall",
        fmtid: FMTID_APPUSERMODEL,
        pid: 8,
        vtype: VT_BOOL,
    },
    KeyName { name: "System.AppUserModel.PreventPinning", fmtid: FMTID_APPUSERMODEL, pid: 9, vtype: VT_BOOL },
    KeyName { name: "System.AppUserModel.IsDualMode", fmtid: FMTID_APPUSERMODEL, pid: 11, vtype: VT_BOOL },
    KeyName { name: "System.AppUserModel.ToastActivatorCLSID", fmtid: FMTID_APPUSERMODEL, pid: 26, vtype: VT_CLSID },
    KeyName { name: "System.ItemNameDisplay", fmtid: FMTID_STORAGE, pid: 10, vtype: VT_LPWSTR },
    KeyName { name: "System.Devices.ContainerId", fmtid: FMTID_DEVICE_CONTAINER, pid: 2, vtype: VT_CLSID },
    KeyName { name: "System.Devices.InterfaceClassGuid", fmtid: FMTID_DEVICE_INTERFACE, pid: 4, vtype: VT_CLSID },
    KeyName { name: "System.Devices.HardwareIds", fmtid: FMTID_DEVICES, pid: 3, vtype: VT_VECTOR | VT_LPWSTR },
    KeyName { name: "System.Devices.ClassGuid", fmtid: FMTID_DEVICES, pid: 10, vtype: VT_CLSID },
    KeyName { name: "System.Devices.ModelName", fmtid: FMTID_DEVICE_MODEL, pid: 8194, vtype: VT_LPWSTR },
    KeyName { name: "System.Devices.Manufacturer", fmtid: FMTID_DEVICE_MODEL, pid: 8192, vtype: VT_LPWSTR },
];

fn find_key(fmtid: &[u8; 16], pid: u32) -> Option<&'static KeyName> {
    KEY_NAMES.iter().find(|k| k.fmtid == *fmtid && k.pid == pid)
}

fn find_key_name(name: &str) -> Option<&'static KeyName> {
    KEY_NAMES.iter().find(|k| k.name.eq_ignore_ascii_case(name))
}

fn read_property_key(key: *const u8) -> ([u8; 16], u32) {
    let mut fmtid = [0u8; 16];
    // SAFETY: the caller's PROPERTYKEY.
    unsafe {
        core::ptr::copy_nonoverlapping(key, fmtid.as_mut_ptr(), 16);
        (fmtid, core::ptr::read_unaligned(key.add(16) as *const u32))
    }
}

fn write_property_key(key: *mut u8, fmtid: &[u8; 16], pid: u32) {
    // SAFETY: the caller's PROPERTYKEY.
    unsafe {
        core::ptr::copy_nonoverlapping(fmtid.as_ptr(), key, 16);
        core::ptr::write_unaligned(key.add(16) as *mut u32, pid);
    }
}

extern "win64" fn PSGetPropertyKeyFromName(name: *const u16, key: *mut u8) -> u32 {
    if name.is_null() || key.is_null() {
        return E_POINTER;
    }
    // SAFETY: a NUL-terminated name.
    let n = unsafe { path::wide_to_string(name) }.unwrap_or_default();
    match find_key_name(&n) {
        Some(k) => {
            write_property_key(key, &k.fmtid, k.pid);
            S_OK
        }
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

extern "win64" fn PSGetNameFromPropertyKey(key: *const u8, out: *mut u64) -> u32 {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    let (fmtid, pid) = read_property_key(key);
    let Some(k) = find_key(&fmtid, pid) else { return TYPE_E_ELEMENTNOTFOUND };
    let units: Vec<u16> = k.name.encode_utf16().collect();
    match alloc_wide_string(&units) {
        Ok(p) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = p };
            S_OK
        }
        Err(e) => e,
    }
}

extern "win64" fn PSStringFromPropertyKey(pkey: *const u8, psz: *mut u16, cch: u32) -> u32 {
    if psz.is_null() {
        return E_POINTER;
    }
    if cch <= 40 {
        return E_NOT_SUFFICIENT_BUFFER;
    }
    if pkey.is_null() {
        // SAFETY: the caller's buffer holds at least 41 UTF-16 units.
        unsafe { *psz = 0 };
        return E_NOT_SUFFICIENT_BUFFER;
    }
    let (fmtid, pid) = read_property_key(pkey);
    let guid = guid_to_units(&fmtid);
    // SAFETY: the caller's buffer holds at least 41 UTF-16 units.
    unsafe {
        core::ptr::copy_nonoverlapping(guid.as_ptr(), psz, 38);
        *psz.add(38) = b' ' as u16;
    }
    let digits: Vec<u16> = alloc::format!("{}", pid).bytes().map(|b| b as u16).collect();
    let rem = cch - 39;
    if rem >= digits.len() as u32 + 1 {
        // SAFETY: checked against `cch` above.
        unsafe {
            core::ptr::copy_nonoverlapping(digits.as_ptr(), psz.add(39), digits.len());
            *psz.add(39 + digits.len()) = 0;
        }
        return S_OK;
    }
    let limit = (cch - 40) as usize;
    // SAFETY: the caller's buffer holds cch units; limit < digits.len().
    unsafe {
        *psz = 0;
        *psz.add(39) = 0;
        let rev: Vec<u16> = digits.iter().rev().copied().collect();
        for i in 0..limit {
            *psz.add(40 + i) = rev[1 + i];
        }
    }
    E_NOT_SUFFICIENT_BUFFER
}

fn hex_digit(c: u16) -> Option<u8> {
    match c {
        0x30..=0x39 => Some((c - 0x30) as u8),
        0x41..=0x46 => Some((c - 0x41 + 10) as u8),
        0x61..=0x66 => Some((c - 0x61 + 10) as u8),
        _ => None,
    }
}

fn dec_digit(c: u16) -> Option<u32> {
    if (0x30..=0x39).contains(&c) {
        Some((c - 0x30) as u32)
    } else {
        None
    }
}

fn write_guid_byte(pkey: *mut u8, off: usize, val: u8) {
    // SAFETY: the caller's 20-byte PROPERTYKEY; `off` is within 0..16.
    unsafe { *pkey.add(off) = val };
}

extern "win64" fn PSPropertyKeyFromString(s: *const u16, pkey: *mut u8) -> u32 {
    if s.is_null() || pkey.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's PROPERTYKEY.
    unsafe { core::ptr::write_bytes(pkey, 0, 20) };
    let at = |i: usize| -> u16 {
        // SAFETY: parsing stops at the NUL terminator of `s`.
        unsafe { *s.add(i) }
    };
    if at(0) != b'{' as u16 {
        let text = unsafe { path::wide_to_string(s) }.unwrap_or_default();
        if let Some(k) = find_key_name(text.trim()) {
            write_property_key(pkey, &k.fmtid, k.pid);
            return S_OK;
        }
        return E_INVALIDARG;
    }
    let mut pos = 1usize;
    let mut d1 = 0u32;
    for _ in 0..8 {
        let Some(d) = hex_digit(at(pos)) else { return E_INVALIDARG };
        d1 = (d1 << 4) | d as u32;
        pos += 1;
    }
    write_guid_byte(pkey, 0, d1 as u8);
    write_guid_byte(pkey, 1, (d1 >> 8) as u8);
    write_guid_byte(pkey, 2, (d1 >> 16) as u8);
    write_guid_byte(pkey, 3, (d1 >> 24) as u8);
    if at(pos) != b'-' as u16 {
        return E_INVALIDARG;
    }
    pos += 1;
    let mut d2 = 0u32;
    for _ in 0..4 {
        let Some(d) = hex_digit(at(pos)) else { return E_INVALIDARG };
        d2 = (d2 << 4) | d as u32;
        pos += 1;
    }
    write_guid_byte(pkey, 4, d2 as u8);
    write_guid_byte(pkey, 5, (d2 >> 8) as u8);
    if at(pos) != b'-' as u16 {
        return E_INVALIDARG;
    }
    pos += 1;
    let mut d3 = 0u32;
    for _ in 0..4 {
        let Some(d) = hex_digit(at(pos)) else { return E_INVALIDARG };
        d3 = (d3 << 4) | d as u32;
        pos += 1;
    }
    write_guid_byte(pkey, 6, d3 as u8);
    write_guid_byte(pkey, 7, (d3 >> 8) as u8);
    if at(pos) != b'-' as u16 {
        return E_INVALIDARG;
    }
    pos += 1;
    for i in 0..2 {
        let Some(hi) = hex_digit(at(pos)) else { return E_INVALIDARG };
        let Some(lo) = hex_digit(at(pos + 1)) else { return E_INVALIDARG };
        pos += 2;
        write_guid_byte(pkey, 8 + i, (hi << 4) | lo);
    }
    if at(pos) != b'-' as u16 {
        return E_INVALIDARG;
    }
    pos += 1;
    for i in 0..6 {
        let Some(hi) = hex_digit(at(pos)) else { return E_INVALIDARG };
        let Some(lo) = hex_digit(at(pos + 1)) else { return E_INVALIDARG };
        pos += 2;
        write_guid_byte(pkey, 10 + i, (hi << 4) | lo);
    }
    if at(pos) != b'}' as u16 {
        return E_INVALIDARG;
    }
    pos += 1;
    if at(pos) == 0 {
        return E_INVALIDARG;
    }
    while at(pos) == b' ' as u16 {
        pos += 1;
    }
    if at(pos) == 0 {
        return E_INVALIDARG;
    }
    let mut negative = false;
    if at(pos) == b',' as u16 {
        pos += 1;
        while at(pos) == b' ' as u16 {
            pos += 1;
        }
        if at(pos) == b'-' as u16 {
            negative = true;
            pos += 1;
        }
    } else {
        if at(pos) == b'-' as u16 {
            pos += 1;
        }
        while at(pos) == b' ' as u16 {
            pos += 1;
        }
        if at(pos) == b'-' as u16 {
            negative = true;
            pos += 1;
        }
    }
    let mut pid = 0u32;
    while let Some(d) = dec_digit(at(pos)) {
        pid = pid.wrapping_mul(10).wrapping_add(d);
        pos += 1;
    }
    if negative {
        pid = 0u32.wrapping_sub(pid);
    }
    // SAFETY: the caller's 20-byte PROPERTYKEY.
    unsafe { core::ptr::write_unaligned(pkey.add(16) as *mut u32, pid) };
    S_OK
}

fn refresh_schema() -> u32 {
    if crate::ole32::com_initialized() {
        S_OK
    } else {
        CO_E_NOTINITIALIZED
    }
}

static SCHEMA_PATHS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn schema_path(path: *const u16) -> Option<String> {
    if path.is_null() {
        return None;
    }
    let s = unsafe { path::wide_to_string(path) }?;
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

extern "win64" fn PSRefreshPropertySchema() -> u32 {
    refresh_schema()
}

extern "win64" fn PSRegisterPropertySchema(path: *const u16) -> u32 {
    let Some(s) = schema_path(path) else {
        return E_INVALIDARG;
    };
    let mut schemas = SCHEMA_PATHS.lock().unwrap();
    if !schemas.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
        schemas.push(s);
    }
    S_OK
}

extern "win64" fn PSUnregisterPropertySchema(path: *const u16) -> u32 {
    let Some(s) = schema_path(path) else {
        return E_INVALIDARG;
    };
    let mut schemas = SCHEMA_PATHS.lock().unwrap();
    let before = schemas.len();
    schemas.retain(|x| !x.eq_ignore_ascii_case(&s));
    if schemas.len() == before {
        S_FALSE
    } else {
        S_OK
    }
}

// ---- IPropertyDescription and IPropertySystem ----------------------------------------------

#[repr(C)]
struct DescVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_property_key: extern "win64" fn(u64, *mut u8) -> u32,
    get_canonical_name: extern "win64" fn(u64, *mut u64) -> u32,
    get_property_type: extern "win64" fn(u64, *mut u16) -> u32,
    get_display_name: extern "win64" fn(u64, *mut u64) -> u32,
    get_edit_invitation: extern "win64" fn(u64, *mut u64) -> u32,
    get_type_flags: extern "win64" fn(u64, u32, *mut u32) -> u32,
    get_view_flags: extern "win64" fn(u64, *mut u32) -> u32,
    get_default_column_width: extern "win64" fn(u64, *mut u32) -> u32,
    get_display_type: extern "win64" fn(u64, *mut u32) -> u32,
    get_column_state: extern "win64" fn(u64, *mut u32) -> u32,
    get_grouping_range: extern "win64" fn(u64, *mut u32) -> u32,
    get_relative_description_type: extern "win64" fn(u64, *mut u32) -> u32,
    get_relative_description: extern "win64" fn(u64, *const u8, *const u8, *mut u64, *mut u64) -> u32,
    get_sort_description: extern "win64" fn(u64, *mut u32) -> u32,
    get_sort_description_label: extern "win64" fn(u64, i32, *mut u64) -> u32,
    get_aggregation_type: extern "win64" fn(u64, *mut u32) -> u32,
    get_condition_type: extern "win64" fn(u64, *mut u32, *mut u32) -> u32,
    get_enum_type_list: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    coerce_to_canonical_value: extern "win64" fn(u64, *mut u8) -> u32,
    format_for_display: extern "win64" fn(u64, *const u8, u32, *mut u64) -> u32,
    is_value_canonical: extern "win64" fn(u64, *const u8) -> u32,
}

static DESC_VTBL: DescVtbl = DescVtbl {
    query_interface: DescQueryInterface,
    add_ref: DescAddRef,
    release: DescRelease,
    get_property_key: DescGetPropertyKey,
    get_canonical_name: DescGetCanonicalName,
    get_property_type: DescGetPropertyType,
    get_display_name: DescGetDisplayName,
    get_edit_invitation: DescGetEditInvitation,
    get_type_flags: DescGetTypeFlags,
    get_view_flags: DescGetViewFlags,
    get_default_column_width: DescGetDefaultColumnWidth,
    get_display_type: DescGetDisplayType,
    get_column_state: DescGetColumnState,
    get_grouping_range: DescGetGroupingRange,
    get_relative_description_type: DescGetRelativeDescriptionType,
    get_relative_description: DescGetRelativeDescription,
    get_sort_description: DescGetSortDescription,
    get_sort_description_label: DescGetSortDescriptionLabel,
    get_aggregation_type: DescGetAggregationType,
    get_condition_type: DescGetConditionType,
    get_enum_type_list: DescGetEnumTypeList,
    coerce_to_canonical_value: DescCoerceToCanonicalValue,
    format_for_display: DescFormatForDisplay,
    is_value_canonical: DescIsValueCanonical,
};

#[repr(C)]
struct PropDescObj {
    vtbl: &'static DescVtbl,
    refs: AtomicU32,
    key: &'static KeyName,
}

fn desc<'a>(this: u64) -> &'a PropDescObj {
    // SAFETY: `this` is a PropDescObj made by create_description.
    unsafe { &*(this as *const PropDescObj) }
}

extern "win64" fn DescQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYD {
            DescAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn DescAddRef(this: u64) -> u32 {
    desc(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn DescRelease(this: u64) -> u32 {
    let left = desc(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference to the Box made in create_description.
        drop(unsafe { Box::from_raw(this as *mut PropDescObj) });
    }
    left
}

extern "win64" fn DescGetPropertyKey(this: u64, key: *mut u8) -> u32 {
    if key.is_null() {
        return E_POINTER;
    }
    let k = desc(this).key;
    write_property_key(key, &k.fmtid, k.pid);
    S_OK
}

extern "win64" fn DescGetCanonicalName(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    let units: Vec<u16> = desc(this).key.name.encode_utf16().collect();
    match alloc_wide_string(&units) {
        Ok(p) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = p };
            S_OK
        }
        Err(e) => e,
    }
}

extern "win64" fn DescGetPropertyType(this: u64, out: *mut u16) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = desc(this).key.vtype };
    S_OK
}

fn desc_alloc_text(text: &str, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let units: Vec<u16> = text.encode_utf16().collect();
    match alloc_wide_string(&units) {
        Ok(p) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            S_OK
        }
        Err(e) => e,
    }
}

extern "win64" fn DescGetDisplayName(this: u64, out: *mut u64) -> u32 {
    let name = desc(this).key.name;
    let short = name.rsplit('.').next().unwrap_or(name);
    desc_alloc_text(short, out)
}

extern "win64" fn DescGetEditInvitation(_this: u64, out: *mut u64) -> u32 {
    desc_alloc_text("", out)
}

extern "win64" fn DescGetTypeFlags(this: u64, mask: u32, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let k = desc(this).key;
    let mut flags: u32 = 0x2; // PDTF_ISINNATE
    if k.vtype & VT_VECTOR != 0 || k.vtype & VT_ARRAY != 0 {
        flags |= 0x1; // PDTF_MULTIPLEVALUES
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = if mask != 0 { flags & mask } else { flags } };
    S_OK
}

extern "win64" fn DescGetViewFlags(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetDefaultColumnWidth(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 20 };
    S_OK
}

extern "win64" fn DescGetDisplayType(this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let vt = desc(this).key.vtype & VT_TYPEMASK;
    let dt = match vt {
        VT_BOOL => 2,               // PDDT_BOOLEAN
        VT_FILETIME | VT_DATE => 3, // PDDT_DATETIME
        VT_I1 | VT_I2 | VT_I4 | VT_I8 | VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 | VT_INT | VT_UINT | VT_R4 | VT_R8
        | VT_CY => 1, // PDDT_NUMBER
        _ => 0,                     // PDDT_STRING
    };
    // SAFETY: caller's out pointer.
    unsafe { *out = dt };
    S_OK
}

extern "win64" fn DescGetColumnState(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetGroupingRange(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetRelativeDescriptionType(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetRelativeDescription(
    _this: u64,
    _v1: *const u8,
    _v2: *const u8,
    out1: *mut u64,
    out2: *mut u64,
) -> u32 {
    if out1.is_null() || out2.is_null() {
        return E_POINTER;
    }
    let a = desc_alloc_text("", out1);
    if a != S_OK {
        return a;
    }
    desc_alloc_text("", out2)
}

extern "win64" fn DescGetSortDescription(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetSortDescriptionLabel(_this: u64, _descending: i32, out: *mut u64) -> u32 {
    desc_alloc_text("", out)
}

extern "win64" fn DescGetAggregationType(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn DescGetConditionType(_this: u64, cond: *mut u32, op: *mut u32) -> u32 {
    if cond.is_null() || op.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointers.
    unsafe {
        *cond = 0;
        *op = 0;
    }
    S_OK
}

extern "win64" fn DescGetEnumTypeList(_this: u64, _riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    E_NOTIMPL
}

extern "win64" fn DescCoerceToCanonicalValue(this: u64, propvar: *mut u8) -> u32 {
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let k = desc(this).key;
    let mut tmp = [0u8; 24];
    // SAFETY: caller's PROPVARIANT; convert into a local copy first.
    unsafe { core::ptr::copy_nonoverlapping(propvar, tmp.as_mut_ptr(), layout_size()) };
    let hr = PropVariantChangeType(propvar, tmp.as_ptr(), 0, k.vtype);
    if hr != S_OK {
        // Clear the local copy on failure.
        let pv = unsafe { load_pv(tmp.as_ptr()) };
        if clear_kind_known(pv.vt) {
            clear_pv_value(&pv);
        }
    } else {
        let pv = unsafe { load_pv(tmp.as_ptr()) };
        if clear_kind_known(pv.vt) {
            clear_pv_value(&pv);
        }
    }
    hr
}

extern "win64" fn DescFormatForDisplay(this: u64, propvar: *const u8, _flags: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let _ = this;
    PropVariantToStringAlloc(propvar, out)
}

extern "win64" fn DescIsValueCanonical(this: u64, propvar: *const u8) -> u32 {
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let want = desc(this).key.vtype;
    let base = want & VT_TYPEMASK;
    if pv.vt == want
        || (matches!(base, VT_LPWSTR | VT_BSTR | VT_LPSTR) && matches!(pv.vt, VT_LPWSTR | VT_BSTR | VT_LPSTR))
    {
        S_OK
    } else {
        S_FALSE
    }
}

fn create_description(key: &'static KeyName, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let obj = Box::new(PropDescObj { vtbl: &DESC_VTBL, refs: AtomicU32::new(1), key });
    let this = Box::into_raw(obj) as u64;
    let hr = DescQueryInterface(this, riid, out);
    DescRelease(this);
    hr
}

#[repr(C)]
struct SysVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_property_description: extern "win64" fn(u64, *const u8, *const [u8; 16], *mut u64) -> u32,
    get_property_description_by_name: extern "win64" fn(u64, *const u16, *const [u8; 16], *mut u64) -> u32,
    list_from_string: extern "win64" fn(u64, *const u16, *const [u8; 16], *mut u64) -> u32,
    enumerate: extern "win64" fn(u64, u32, *const [u8; 16], *mut u64) -> u32,
    format_for_display: extern "win64" fn(u64, *const u8, *const u8, u32, *mut u16, u32) -> u32,
    format_for_display_alloc: extern "win64" fn(u64, *const u8, *const u8, u32, *mut u64) -> u32,
    register_schema: extern "win64" fn(u64, *const u16) -> u32,
    unregister_schema: extern "win64" fn(u64, *const u16) -> u32,
    refresh_schema: extern "win64" fn(u64) -> u32,
}

static SYS_VTBL: SysVtbl = SysVtbl {
    query_interface: SysQueryInterface,
    add_ref: SysAddRef,
    release: SysRelease,
    get_property_description: SysGetPropertyDescription,
    get_property_description_by_name: SysGetPropertyDescriptionByName,
    list_from_string: SysGetPropertyDescriptionListFromString,
    enumerate: SysEnumeratePropertyDescriptions,
    format_for_display: SysFormatForDisplay,
    format_for_display_alloc: SysFormatForDisplayAlloc,
    register_schema: SysRegisterPropertySchema,
    unregister_schema: SysUnregisterPropertySchema,
    refresh_schema: SysRefreshPropertySchema,
};

const IID_IPROPERTYDESCLIST: [u8; 16] =
    [0xD0, 0xC1, 0x9F, 0x1F, 0x9B, 0xC3, 0x26, 0x4B, 0x81, 0x7F, 0x01, 0x19, 0x67, 0xD3, 0x44, 0x0E];

#[repr(C)]
struct DescListVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_count: extern "win64" fn(u64, *mut u32) -> u32,
    get_at: extern "win64" fn(u64, u32, *const [u8; 16], *mut u64) -> u32,
}

#[repr(C)]
struct DescList {
    vtbl: &'static DescListVtbl,
    refs: AtomicU32,
    keys: Vec<&'static KeyName>,
}

static DESC_LIST_VTBL: DescListVtbl = DescListVtbl {
    query_interface: DescListQI,
    add_ref: DescListAddRef,
    release: DescListRelease,
    get_count: DescListGetCount,
    get_at: DescListGetAt,
};

fn desc_list<'a>(this: u64) -> &'a DescList {
    unsafe { &*(this as *const DescList) }
}

extern "win64" fn DescListQI(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYDESCLIST {
            DescListAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn DescListAddRef(this: u64) -> u32 {
    desc_list(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn DescListRelease(this: u64) -> u32 {
    let left = desc_list(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        drop(unsafe { Box::from_raw(this as *mut DescList) });
    }
    left
}

extern "win64" fn DescListGetCount(this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = desc_list(this).keys.len() as u32 };
    S_OK
}

extern "win64" fn DescListGetAt(this: u64, i: u32, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    unsafe { *out = 0 };
    let list = desc_list(this);
    let Some(k) = list.keys.get(i as usize) else { return E_INVALIDARG };
    create_description(k, riid, out)
}

fn make_desc_list(keys: Vec<&'static KeyName>, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let obj = Box::into_raw(Box::new(DescList { vtbl: &DESC_LIST_VTBL, refs: AtomicU32::new(1), keys })) as u64;
    let hr = DescListQI(obj, riid, out);
    DescListRelease(obj);
    hr
}

extern "win64" fn SysGetPropertyDescriptionListFromString(
    _this: u64,
    list: *const u16,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if list.is_null() || riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = 0 };
    let text = unsafe { path::wide_to_string(list) }.unwrap_or_default();
    let mut keys = Vec::new();
    for part in text.split(',') {
        let name = part.trim();
        if name.is_empty() {
            continue;
        }
        match find_key_name(name) {
            Some(k) => keys.push(k),
            None => return TYPE_E_ELEMENTNOTFOUND,
        }
    }
    make_desc_list(keys, riid, out)
}

extern "win64" fn SysEnumeratePropertyDescriptions(
    _this: u64,
    _filter: u32,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = 0 };
    let keys: Vec<&'static KeyName> = KEY_NAMES.iter().collect();
    make_desc_list(keys, riid, out)
}

extern "win64" fn SysFormatForDisplay(
    _this: u64,
    key: *const u8,
    propvar: *const u8,
    flags: u32,
    text: *mut u16,
    cch: u32,
) -> u32 {
    PSFormatForDisplay(key, propvar, flags, text, cch)
}

extern "win64" fn SysFormatForDisplayAlloc(
    _this: u64,
    key: *const u8,
    propvar: *const u8,
    flags: u32,
    out: *mut u64,
) -> u32 {
    PSFormatForDisplayAlloc(key, propvar, flags, out)
}

#[repr(C)]
struct PropSystemObj {
    vtbl: &'static SysVtbl,
    refs: AtomicU32,
}

fn system<'a>(this: u64) -> &'a PropSystemObj {
    // SAFETY: `this` is a PropSystemObj made by create_property_system.
    unsafe { &*(this as *const PropSystemObj) }
}

extern "win64" fn SysQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IPROPERTYSYSTEM {
            SysAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn SysAddRef(this: u64) -> u32 {
    system(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn SysRelease(this: u64) -> u32 {
    let left = system(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference to the Box made in create_property_system.
        drop(unsafe { Box::from_raw(this as *mut PropSystemObj) });
    }
    left
}

extern "win64" fn SysGetPropertyDescription(_this: u64, key: *const u8, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    if key.is_null() {
        return E_POINTER;
    }
    let (fmtid, pid) = read_property_key(key);
    match find_key(&fmtid, pid) {
        Some(k) => create_description(k, riid, out),
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

extern "win64" fn SysGetPropertyDescriptionByName(
    _this: u64,
    name: *const u16,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if name.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    let n = unsafe { path::wide_to_string(name) }.unwrap_or_default();
    match find_key_name(&n) {
        Some(k) => create_description(k, riid, out),
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

extern "win64" fn SysRegisterPropertySchema(_this: u64, path: *const u16) -> u32 {
    PSRegisterPropertySchema(path)
}

extern "win64" fn SysUnregisterPropertySchema(_this: u64, path: *const u16) -> u32 {
    PSUnregisterPropertySchema(path)
}

extern "win64" fn SysRefreshPropertySchema(_this: u64) -> u32 {
    refresh_schema()
}

pub(crate) const CLSID_PROPERTY_SYSTEM: [u8; 16] =
    [0x85, 0x7F, 0x96, 0xB8, 0xAE, 0x58, 0x46, 0x4F, 0x9F, 0xB2, 0x5D, 0x79, 0x04, 0x79, 0x8F, 0x4B];

pub(crate) fn create_property_system(riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let obj = Box::new(PropSystemObj { vtbl: &SYS_VTBL, refs: AtomicU32::new(1) });
    let this = Box::into_raw(obj) as u64;
    let hr = SysQueryInterface(this, riid as *const [u8; 16], out);
    SysRelease(this);
    hr
}

extern "win64" fn PSGetPropertySystem(riid: *const u8, out: *mut u64) -> u32 {
    create_property_system(riid, out)
}

extern "win64" fn PSGetPropertyDescription(key: *const u8, riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    if key.is_null() {
        return E_POINTER;
    }
    let (fmtid, pid) = read_property_key(key);
    match find_key(&fmtid, pid) {
        Some(k) => create_description(k, riid as *const [u8; 16], out),
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

extern "win64" fn PSGetPropertyDescriptionByName(name: *const u16, riid: *const u8, out: *mut u64) -> u32 {
    if name.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    let n = unsafe { path::wide_to_string(name) }.unwrap_or_default();
    match find_key_name(&n) {
        Some(k) => create_description(k, riid as *const [u8; 16], out),
        None => TYPE_E_ELEMENTNOTFOUND,
    }
}

// ---- additional PROPVARIANT / VARIANT helpers and property system methods -------------------

fn pv_count(pv: &Pv) -> u32 {
    if pv.vt & VT_VECTOR != 0 {
        return pv.count;
    }
    if pv.vt & VT_ARRAY != 0 {
        let sa = pv.value;
        if sa == 0 || oa::safe_array_get_dim(sa) != 1 {
            return 0;
        }
        let mut lo = 0i32;
        let mut hi = -1i32;
        if oa::safe_array_get_lbound(sa, 1, &mut lo) == S_OK && oa::safe_array_get_ubound(sa, 1, &mut hi) == S_OK {
            return (hi - lo + 1).max(0) as u32;
        }
        return 0;
    }
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        0
    } else {
        1
    }
}

fn pv_elem_scalar(pv: &Pv, idx: u32) -> Result<Pv, u32> {
    let n = pv_count(pv);
    if idx >= n {
        return Err(E_INVALIDARG);
    }
    if pv.vt & VT_VECTOR != 0 {
        let base = pv.vt & VT_TYPEMASK;
        if base == VT_VARIANT {
            let stride = if crate::wow64::is_active() { 16usize } else { 24usize };
            let p = pv.elems + (idx as usize * stride) as u64;
            return Ok(unsafe { load_pv(p as *const u8) });
        }
        if base == VT_BSTR || base == VT_LPWSTR {
            let p = unsafe { vec_ptr(pv.elems, idx as usize) };
            return Ok(Pv { vt: base, value: p, count: 0, elems: 0 });
        }
        let sz = elem_size(base);
        if sz == 0 {
            return Err(E_INVALIDARG);
        }
        let addr = pv.elems + (idx as u64) * sz as u64;
        let mut value = 0u64;
        // SAFETY: addr points to one element of sz bytes.
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, &mut value as *mut u64 as *mut u8, sz) };
        return Ok(Pv { vt: base, value: scalar_mask(base, value), count: 0, elems: 0 });
    }
    if pv.vt & VT_ARRAY != 0 {
        let base = pv.vt & VT_TYPEMASK;
        let sa = pv.value;
        if sa == 0 || oa::safe_array_get_dim(sa) != 1 {
            return Err(E_INVALIDARG);
        }
        let sz = elem_size(base);
        if sz == 0 {
            return Err(E_INVALIDARG);
        }
        let mut lo = 0i32;
        if oa::safe_array_get_lbound(sa, 1, &mut lo) != S_OK {
            return Err(E_INVALIDARG);
        }
        let i = lo.wrapping_add(idx as i32);
        let mut tmp = [0u8; 8];
        let hr = oa::safe_array_get_element(sa, &i, tmp.as_mut_ptr());
        if hr != S_OK {
            return Err(hr);
        }
        let mut value = 0u64;
        // SAFETY: tmp holds sz bytes (<= 8) copied by SafeArrayGetElement.
        unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), &mut value as *mut u64 as *mut u8, sz) };
        return Ok(Pv { vt: base, value: scalar_mask(base, value), count: 0, elems: 0 });
    }
    if idx != 0 {
        return Err(E_INVALIDARG);
    }
    Ok(*pv)
}

extern "win64" fn PropVariantToInt16WithDefault(v: *const u8, default: i16) -> i16 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 16, true) {
        Ok(n) => n as i16,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToInt32WithDefault(v: *const u8, default: i32) -> i32 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 32, true) {
        Ok(n) => n as i32,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToInt64WithDefault(v: *const u8, default: i64) -> i64 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 64, true) {
        Ok(n) => n,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToUInt16WithDefault(v: *const u8, default: u16) -> u16 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 16, false) {
        Ok(n) => n as u16,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToUInt64WithDefault(v: *const u8, default: u64) -> u64 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match convert_number(&pv, 64, false) {
        Ok(n) => n as u64,
        Err(_) => default,
    }
}

extern "win64" fn PropVariantToDoubleWithDefault(v: *const u8, default: f64) -> f64 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    match pv.vt {
        VT_R8 => f64::from_bits(pv.value),
        VT_R4 => f32::from_bits(pv.value as u32) as f64,
        _ => match convert_number(&pv, 64, true) {
            Ok(n) => n as f64,
            Err(_) => default,
        },
    }
}

extern "win64" fn PropVariantToBooleanWithDefault(v: *const u8, default: i32) -> i32 {
    if v.is_null() {
        return default;
    }
    let pv = unsafe { load_pv(v) };
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return default;
    }
    let mut out = 0i32;
    if PropVariantToBoolean(v, &mut out as *mut i32 as u64) == S_OK {
        out
    } else {
        default
    }
}

// Variant* wrappers share PROPVARIANT's layout and conversion rules.
extern "win64" fn VariantToInt16(v: *const u8, out: u64) -> u32 {
    PropVariantToInt16(v, out)
}

extern "win64" fn VariantToInt32(v: *const u8, out: u64) -> u32 {
    PropVariantToInt32(v, out)
}

extern "win64" fn VariantToInt64(v: *const u8, out: u64) -> u32 {
    PropVariantToInt64(v, out)
}

extern "win64" fn VariantToUInt16(v: *const u8, out: u64) -> u32 {
    PropVariantToUInt16(v, out)
}

extern "win64" fn VariantToUInt32(v: *const u8, out: u64) -> u32 {
    PropVariantToUInt32(v, out)
}

extern "win64" fn VariantToUInt64(v: *const u8, out: u64) -> u32 {
    PropVariantToUInt64(v, out)
}

extern "win64" fn VariantToDouble(v: *const u8, out: u64) -> u32 {
    PropVariantToDouble(v, out)
}

extern "win64" fn VariantToBoolean(v: *const u8, out: u64) -> u32 {
    PropVariantToBoolean(v, out)
}

extern "win64" fn VariantToStringAlloc(v: *const u8, out: *mut u64) -> u32 {
    PropVariantToStringAlloc(v, out)
}

extern "win64" fn VariantToBuffer(v: *const u8, ret: *mut u8, cb: u32) -> u32 {
    PropVariantToBuffer(v, ret, cb)
}

extern "win64" fn VariantToFileTime(v: *const u8, flags: u32, out: *mut u64) -> u32 {
    PropVariantToFileTime(v, flags, out)
}

extern "win64" fn VariantToInt16WithDefault(v: *const u8, default: i16) -> i16 {
    PropVariantToInt16WithDefault(v, default)
}

extern "win64" fn VariantToInt32WithDefault(v: *const u8, default: i32) -> i32 {
    PropVariantToInt32WithDefault(v, default)
}

extern "win64" fn VariantToInt64WithDefault(v: *const u8, default: i64) -> i64 {
    PropVariantToInt64WithDefault(v, default)
}

extern "win64" fn VariantToUInt16WithDefault(v: *const u8, default: u16) -> u16 {
    PropVariantToUInt16WithDefault(v, default)
}

extern "win64" fn VariantToUInt32WithDefault(v: *const u8, default: u32) -> u32 {
    PropVariantToUInt32WithDefault(v, default)
}

extern "win64" fn VariantToUInt64WithDefault(v: *const u8, default: u64) -> u64 {
    PropVariantToUInt64WithDefault(v, default)
}

extern "win64" fn VariantToDoubleWithDefault(v: *const u8, default: f64) -> f64 {
    PropVariantToDoubleWithDefault(v, default)
}

extern "win64" fn VariantToBooleanWithDefault(v: *const u8, default: i32) -> i32 {
    PropVariantToBooleanWithDefault(v, default)
}

// ---- element extraction -------------------------------------------------------------------

extern "win64" fn PropVariantGetElementCount(propvar: *const u8) -> u32 {
    if propvar.is_null() {
        return 0;
    }
    let pv = unsafe { load_pv(propvar) };
    pv_count(&pv)
}

extern "win64" fn VariantGetElementCount(v: *const u8) -> u32 {
    PropVariantGetElementCount(v)
}

macro_rules! pv_get_elem_int {
    ($name:ident, $bits:expr, $signed:expr, $out_ty:ty) => {
        extern "win64" fn $name(propvar: *const u8, idx: u32, out: u64) -> u32 {
            if out == 0 {
                return E_POINTER;
            }
            if propvar.is_null() {
                return E_INVALIDARG;
            }
            let pv = unsafe { load_pv(propvar) };
            let elem = match pv_elem_scalar(&pv, idx) {
                Ok(e) => e,
                Err(hr) => return hr,
            };
            match convert_number(&elem, $bits, $signed) {
                Ok(v) => {
                    // SAFETY: caller's scalar output pointer.
                    unsafe { core::ptr::write_unaligned(out as *mut $out_ty, v as $out_ty) };
                    S_OK
                }
                Err(hr) => hr,
            }
        }
    };
}

pv_get_elem_int!(PropVariantGetInt16Elem, 16, true, i16);
pv_get_elem_int!(PropVariantGetInt32Elem, 32, true, i32);
pv_get_elem_int!(PropVariantGetInt64Elem, 64, true, i64);
pv_get_elem_int!(PropVariantGetUInt16Elem, 16, false, u16);
pv_get_elem_int!(PropVariantGetUInt32Elem, 32, false, u32);
pv_get_elem_int!(PropVariantGetUInt64Elem, 64, false, u64);

extern "win64" fn PropVariantGetBooleanElem(propvar: *const u8, idx: u32, out: u64) -> u32 {
    if out == 0 {
        return E_POINTER;
    }
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let elem = match pv_elem_scalar(&pv, idx) {
        Ok(e) => e,
        Err(hr) => return hr,
    };
    let b = if elem.vt == VT_BOOL {
        (elem.value as u16) == (VARIANT_TRUE as u16)
    } else {
        match convert_number(&elem, 64, true) {
            Ok(n) => n != 0,
            Err(hr) => return hr,
        }
    };
    // SAFETY: caller's BOOL output pointer.
    unsafe { core::ptr::write_unaligned(out as *mut i32, b as i32) };
    S_OK
}

extern "win64" fn PropVariantGetDoubleElem(propvar: *const u8, idx: u32, out: u64) -> u32 {
    if out == 0 {
        return E_POINTER;
    }
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let elem = match pv_elem_scalar(&pv, idx) {
        Ok(e) => e,
        Err(hr) => return hr,
    };
    let d = match elem.vt {
        VT_R8 => f64::from_bits(elem.value),
        VT_R4 => f32::from_bits(elem.value as u32) as f64,
        _ => match convert_number(&elem, 64, true) {
            Ok(n) => n as f64,
            Err(hr) => return hr,
        },
    };
    // SAFETY: caller's double output pointer.
    unsafe { core::ptr::write_unaligned(out as *mut f64, d) };
    S_OK
}

extern "win64" fn PropVariantGetFileTimeElem(propvar: *const u8, idx: u32, out: u64) -> u32 {
    if out == 0 {
        return E_POINTER;
    }
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let elem = match pv_elem_scalar(&pv, idx) {
        Ok(e) => e,
        Err(hr) => return hr,
    };
    if elem.vt != VT_FILETIME {
        return E_INVALIDARG;
    }
    // SAFETY: caller's FILETIME output pointer.
    unsafe { core::ptr::write_unaligned(out as *mut u64, elem.value) };
    S_OK
}

extern "win64" fn VariantGetInt16Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetInt16Elem(v, idx, out)
}
extern "win64" fn VariantGetInt32Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetInt32Elem(v, idx, out)
}
extern "win64" fn VariantGetInt64Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetInt64Elem(v, idx, out)
}
extern "win64" fn VariantGetUInt16Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetUInt16Elem(v, idx, out)
}
extern "win64" fn VariantGetUInt32Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetUInt32Elem(v, idx, out)
}
extern "win64" fn VariantGetUInt64Elem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetUInt64Elem(v, idx, out)
}
extern "win64" fn VariantGetBooleanElem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetBooleanElem(v, idx, out)
}
extern "win64" fn VariantGetDoubleElem(v: *const u8, idx: u32, out: u64) -> u32 {
    PropVariantGetDoubleElem(v, idx, out)
}
extern "win64" fn VariantGetStringElem(v: *const u8, idx: u32, out: *mut u64) -> u32 {
    PropVariantGetStringElem(v, idx, out)
}

// ---- vector / array conversions -----------------------------------------------------------

fn pv_to_int_vector(
    propvar: *const u8,
    out: u64,
    size: u32,
    count: *mut u32,
    bits: u32,
    signed: bool,
    width: usize,
) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's count output.
    unsafe { *count = 0 };
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let n = pv_count(&pv);
    if n == 0 {
        return S_OK;
    }
    if n > size || out == 0 {
        return E_INVALIDARG;
    }
    for i in 0..n {
        let elem = match pv_elem_scalar(&pv, i) {
            Ok(e) => e,
            Err(hr) => return hr,
        };
        let v = match convert_number(&elem, bits, signed) {
            Ok(v) => v,
            Err(hr) => return hr,
        };
        // SAFETY: caller's output buffer has size elements of width bytes.
        unsafe {
            let at = out + (i as usize * width) as u64;
            match width {
                2 => core::ptr::write_unaligned(at as *mut u16, v as u16),
                4 => core::ptr::write_unaligned(at as *mut u32, v as u32),
                _ => core::ptr::write_unaligned(at as *mut u64, v as u64),
            }
        }
    }
    // SAFETY: caller's count output.
    unsafe { *count = n };
    S_OK
}

fn pv_to_double_vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's count output.
    unsafe { *count = 0 };
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let n = pv_count(&pv);
    if n == 0 {
        return S_OK;
    }
    if n > size || out == 0 {
        return E_INVALIDARG;
    }
    for i in 0..n {
        let elem = match pv_elem_scalar(&pv, i) {
            Ok(e) => e,
            Err(hr) => return hr,
        };
        let d = match elem.vt {
            VT_R8 => f64::from_bits(elem.value),
            VT_R4 => f32::from_bits(elem.value as u32) as f64,
            _ => match convert_number(&elem, 64, true) {
                Ok(v) => v as f64,
                Err(hr) => return hr,
            },
        };
        // SAFETY: caller's output buffer has size doubles.
        unsafe { core::ptr::write_unaligned((out + (i as usize * 8) as u64) as *mut f64, d) };
    }
    // SAFETY: caller's count output.
    unsafe { *count = n };
    S_OK
}

fn pv_to_bool_vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's count output.
    unsafe { *count = 0 };
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let n = pv_count(&pv);
    if n == 0 {
        return S_OK;
    }
    if n > size || out == 0 {
        return E_INVALIDARG;
    }
    for i in 0..n {
        let elem = match pv_elem_scalar(&pv, i) {
            Ok(e) => e,
            Err(hr) => return hr,
        };
        let b = if elem.vt == VT_BOOL {
            (elem.value as u16) == (VARIANT_TRUE as u16)
        } else {
            match convert_number(&elem, 64, true) {
                Ok(v) => v != 0,
                Err(hr) => return hr,
            }
        };
        // SAFETY: caller's BOOL array has size entries.
        unsafe { core::ptr::write_unaligned((out + (i as usize * 4) as u64) as *mut i32, b as i32) };
    }
    // SAFETY: caller's count output.
    unsafe { *count = n };
    S_OK
}

extern "win64" fn PropVariantToInt16Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 16, true, 2)
}
extern "win64" fn PropVariantToInt32Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 32, true, 4)
}
extern "win64" fn PropVariantToInt64Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 64, true, 8)
}
extern "win64" fn PropVariantToUInt16Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 16, false, 2)
}
extern "win64" fn PropVariantToUInt32Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 32, false, 4)
}
extern "win64" fn PropVariantToUInt64Vector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_int_vector(propvar, out, size, count, 64, false, 8)
}
extern "win64" fn PropVariantToDoubleVector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_double_vector(propvar, out, size, count)
}
extern "win64" fn PropVariantToBooleanVector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    pv_to_bool_vector(propvar, out, size, count)
}

macro_rules! pv_vec_alloc {
    ($name:ident, $getter:ident, $width:expr) => {
        extern "win64" fn $name(propvar: *const u8, out: *mut u64, count: *mut u32) -> u32 {
            if out.is_null() || count.is_null() {
                return E_POINTER;
            }
            // SAFETY: caller's outputs.
            unsafe {
                *out = 0;
                *count = 0;
            }
            if propvar.is_null() {
                return E_INVALIDARG;
            }
            let n = PropVariantGetElementCount(propvar);
            if n == 0 {
                return S_OK;
            }
            let Some(bytes) = (n as usize).checked_mul($width) else { return E_OUTOFMEMORY };
            let p = match alloc_task(bytes) {
                Ok(p) => p,
                Err(hr) => return hr,
            };
            let hr = $getter(propvar, p, n, count);
            if hr != S_OK {
                CoTaskMemFree(p);
                // SAFETY: caller's out pointer.
                unsafe { *out = 0 };
                return hr;
            }
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            S_OK
        }
    };
}

pv_vec_alloc!(PropVariantToInt16VectorAlloc, PropVariantToInt16Vector, 2);
pv_vec_alloc!(PropVariantToInt32VectorAlloc, PropVariantToInt32Vector, 4);
pv_vec_alloc!(PropVariantToInt64VectorAlloc, PropVariantToInt64Vector, 8);
pv_vec_alloc!(PropVariantToUInt16VectorAlloc, PropVariantToUInt16Vector, 2);
pv_vec_alloc!(PropVariantToUInt32VectorAlloc, PropVariantToUInt32Vector, 4);
pv_vec_alloc!(PropVariantToUInt64VectorAlloc, PropVariantToUInt64Vector, 8);
pv_vec_alloc!(PropVariantToDoubleVectorAlloc, PropVariantToDoubleVector, 8);
pv_vec_alloc!(PropVariantToBooleanVectorAlloc, PropVariantToBooleanVector, 4);

extern "win64" fn PropVariantToStringVectorAlloc(propvar: *const u8, out: *mut u64, count: *mut u32) -> u32 {
    if out.is_null() || count.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's outputs.
    unsafe {
        *out = 0;
        *count = 0;
    }
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let n = PropVariantGetElementCount(propvar);
    if n == 0 {
        return S_OK;
    }
    let Some(bytes) = (n as usize).checked_mul(if crate::wow64::is_active() { 4 } else { 8 }) else {
        return E_OUTOFMEMORY;
    };
    let arr = match alloc_task(bytes) {
        Ok(p) => p,
        Err(hr) => return hr,
    };
    // SAFETY: fresh zeroed array of n pointers.
    unsafe { core::ptr::write_bytes(arr as *mut u8, 0, bytes) };
    let pv = unsafe { load_pv(propvar) };
    for i in 0..n {
        let elem = match pv_elem_scalar(&pv, i) {
            Ok(e) => e,
            Err(hr) => {
                for j in 0..i as usize {
                    let p = unsafe { vec_ptr(arr, j) };
                    if p != 0 {
                        CoTaskMemFree(p);
                    }
                }
                CoTaskMemFree(arr);
                return hr;
            }
        };
        let mut tmp = [0u8; 24];
        unsafe { store_pv(tmp.as_mut_ptr(), elem) };
        let mut s = 0u64;
        let hr = PropVariantToStringAlloc(tmp.as_ptr(), &mut s);
        if hr != S_OK {
            for j in 0..i as usize {
                let p = unsafe { vec_ptr(arr, j) };
                if p != 0 {
                    CoTaskMemFree(p);
                }
            }
            CoTaskMemFree(arr);
            return hr;
        }
        unsafe { vec_set_ptr(arr, i as usize, s) };
    }
    // SAFETY: caller's outputs.
    unsafe {
        *out = arr;
        *count = n;
    }
    S_OK
}

extern "win64" fn PropVariantToStringVector(propvar: *const u8, out: *mut u64, size: u32, count: *mut u32) -> u32 {
    // Non-alloc form: CoTaskMemAlloc strings written into the caller's pointer array.
    if count.is_null() {
        return E_POINTER;
    }
    unsafe { *count = 0 };
    let mut alloc = 0u64;
    let mut n = 0u32;
    let hr = PropVariantToStringVectorAlloc(propvar, &mut alloc, &mut n);
    if hr != S_OK {
        return hr;
    }
    if n > size || (n != 0 && out.is_null()) {
        // Free the allocated strings and array.
        for j in 0..n as usize {
            let p = unsafe { vec_ptr(alloc, j) };
            if p != 0 {
                CoTaskMemFree(p);
            }
        }
        if alloc != 0 {
            CoTaskMemFree(alloc);
        }
        return E_INVALIDARG;
    }
    for i in 0..n as usize {
        let p = unsafe { vec_ptr(alloc, i) };
        unsafe { vec_set_ptr(out as u64, i, p) };
    }
    if alloc != 0 {
        CoTaskMemFree(alloc);
    }
    unsafe { *count = n };
    S_OK
}

// VariantTo*Array are the VARIANT variants of the vector helpers.
extern "win64" fn VariantToInt16Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToInt16Vector(v, out, size, count)
}
extern "win64" fn VariantToInt32Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToInt32Vector(v, out, size, count)
}
extern "win64" fn VariantToInt64Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToInt64Vector(v, out, size, count)
}
extern "win64" fn VariantToUInt16Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToUInt16Vector(v, out, size, count)
}
extern "win64" fn VariantToUInt32Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToUInt32Vector(v, out, size, count)
}
extern "win64" fn VariantToUInt64Array(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToUInt64Vector(v, out, size, count)
}
extern "win64" fn VariantToDoubleArray(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToDoubleVector(v, out, size, count)
}
extern "win64" fn VariantToBooleanArray(v: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToBooleanVector(v, out, size, count)
}
extern "win64" fn VariantToStringArray(v: *const u8, out: *mut u64, size: u32, count: *mut u32) -> u32 {
    PropVariantToStringVector(v, out, size, count)
}

macro_rules! array_alloc_wrapper {
    ($name:ident, $vec:ident) => {
        extern "win64" fn $name(v: *const u8, out: *mut u64, count: *mut u32) -> u32 {
            $vec(v, out, count)
        }
    };
}
array_alloc_wrapper!(VariantToInt16ArrayAlloc, PropVariantToInt16VectorAlloc);
array_alloc_wrapper!(VariantToInt32ArrayAlloc, PropVariantToInt32VectorAlloc);
array_alloc_wrapper!(VariantToInt64ArrayAlloc, PropVariantToInt64VectorAlloc);
array_alloc_wrapper!(VariantToUInt16ArrayAlloc, PropVariantToUInt16VectorAlloc);
array_alloc_wrapper!(VariantToUInt32ArrayAlloc, PropVariantToUInt32VectorAlloc);
array_alloc_wrapper!(VariantToUInt64ArrayAlloc, PropVariantToUInt64VectorAlloc);
array_alloc_wrapper!(VariantToDoubleArrayAlloc, PropVariantToDoubleVectorAlloc);
array_alloc_wrapper!(VariantToBooleanArrayAlloc, PropVariantToBooleanVectorAlloc);
array_alloc_wrapper!(VariantToStringArrayAlloc, PropVariantToStringVectorAlloc);

// ---- vector / array initialization -------------------------------------------------------

fn init_pv_vector(src: u64, count: u32, out: *mut u8, vt: u16, elem_bytes: usize, bool_input: bool) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if count != 0 && src == 0 {
        return E_INVALIDARG;
    }
    let Some(total) = (count as usize).checked_mul(elem_bytes) else { return E_OUTOFMEMORY };
    let p = match alloc_task(total) {
        Ok(p) => p,
        Err(hr) => return hr,
    };
    if bool_input {
        for i in 0..count as usize {
            let v = unsafe { *(src as *const i32).add(i) };
            unsafe { core::ptr::write_unaligned((p + (i * 2) as u64) as *mut i16, if v != 0 { -1 } else { 0 }) };
        }
    } else if total != 0 {
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, p as *mut u8, total) };
    }
    unsafe { store_pv(out, Pv { vt: vt | VT_VECTOR, value: 0, count, elems: p }) };
    S_OK
}

extern "win64" fn InitPropVariantFromBooleanVector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_BOOL, 2, true)
}
extern "win64" fn InitPropVariantFromInt16Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_I2, 2, false)
}
extern "win64" fn InitPropVariantFromUInt16Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_UI2, 2, false)
}
extern "win64" fn InitPropVariantFromInt32Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_I4, 4, false)
}
extern "win64" fn InitPropVariantFromUInt32Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_UI4, 4, false)
}
extern "win64" fn InitPropVariantFromInt64Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_I8, 8, false)
}
extern "win64" fn InitPropVariantFromUInt64Vector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_UI8, 8, false)
}
extern "win64" fn InitPropVariantFromDoubleVector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_R8, 8, false)
}
extern "win64" fn InitPropVariantFromFileTimeVector(src: u64, count: u32, out: *mut u8) -> u32 {
    init_pv_vector(src, count, out, VT_FILETIME, 8, false)
}

fn init_variant_array(src: u64, count: u32, out: *mut u8, vt: u16, elem_bytes: usize, bool_input: bool) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if count != 0 && src == 0 {
        return E_INVALIDARG;
    }
    let sa = oa::safe_array_create_vector(vt, 0, count);
    if sa == 0 {
        return E_OUTOFMEMORY;
    }
    if count != 0 {
        let mut data = 0u64;
        let hr = oa::safe_array_access_data(sa, &mut data);
        if hr != S_OK {
            oa::safe_array_destroy(sa);
            return hr;
        }
        if bool_input {
            for i in 0..count as usize {
                let v = unsafe { *(src as *const i32).add(i) };
                unsafe { core::ptr::write_unaligned((data + (i * 2) as u64) as *mut i16, if v != 0 { -1 } else { 0 }) };
            }
        } else {
            unsafe { core::ptr::copy_nonoverlapping(src as *const u8, data as *mut u8, count as usize * elem_bytes) };
        }
        let _ = oa::safe_array_unaccess_data(sa);
    }
    unsafe { store_pv(out, Pv { vt: VT_ARRAY | vt, value: sa, count: 0, elems: 0 }) };
    S_OK
}

extern "win64" fn InitVariantFromBooleanArray(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_BOOL, 2, true)
}
extern "win64" fn InitVariantFromInt16Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_I2, 2, false)
}
extern "win64" fn InitVariantFromUInt16Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_UI2, 2, false)
}
extern "win64" fn InitVariantFromInt32Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_I4, 4, false)
}
extern "win64" fn InitVariantFromUInt32Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_UI4, 4, false)
}
extern "win64" fn InitVariantFromInt64Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_I8, 8, false)
}
extern "win64" fn InitVariantFromUInt64Array(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_UI8, 8, false)
}
extern "win64" fn InitVariantFromDoubleArray(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_R8, 8, false)
}
extern "win64" fn InitVariantFromFileTimeArray(src: u64, count: u32, out: *mut u8) -> u32 {
    init_variant_array(src, count, out, VT_FILETIME, 8, false)
}

extern "win64" fn InitVariantFromStringArray(strs: u64, count: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if count != 0 && strs == 0 {
        return E_INVALIDARG;
    }
    let sa = oa::safe_array_create_vector(VT_BSTR, 0, count);
    if sa == 0 {
        return E_OUTOFMEMORY;
    }
    for i in 0..count as usize {
        let p = unsafe { vec_ptr(strs, i) };
        let b = if p == 0 { 0 } else { oa::sys_alloc_string(p as *const u16) };
        if p != 0 && b == 0 {
            oa::safe_array_destroy(sa);
            return E_OUTOFMEMORY;
        }
        let idx = i as i32;
        let hr = oa::safe_array_put_element(sa, &idx, b as *const u8);
        if b != 0 {
            oa::sys_free_string(b);
        }
        if hr != S_OK {
            oa::safe_array_destroy(sa);
            return hr;
        }
    }
    // SAFETY: caller's VARIANT output.
    unsafe { store_pv(out, Pv { vt: VT_ARRAY | VT_BSTR, value: sa, count: 0, elems: 0 }) };
    S_OK
}

extern "win64" fn InitVariantFromVariantArrayElem(var: *const u8, idx: u32, out: *mut u8) -> u32 {
    if var.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(var) };
    let elem = match pv_elem_scalar(&pv, idx) {
        Ok(e) => e,
        Err(hr) => return hr,
    };
    unsafe { store_pv(out, elem) };
    S_OK
}

// ---- property system formatting and store helpers -----------------------------------------

extern "win64" fn PSFormatForDisplay(
    _key: *const u8,
    propvar: *const u8,
    _flags: u32,
    text: *mut u16,
    cch: u32,
) -> u32 {
    if text.is_null() {
        return E_POINTER;
    }
    PropVariantToString(propvar, text, cch)
}

extern "win64" fn PSFormatForDisplayAlloc(_key: *const u8, propvar: *const u8, _flags: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    PropVariantToStringAlloc(propvar, out)
}

extern "win64" fn PSGetPropertyValue(store: u64, key: *const u8, out: *mut u8) -> u32 {
    if store == 0 || key.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: IPropertyStore::GetValue is vtable slot 5.
    unsafe {
        let vtbl = *(store as *const *const u64);
        let f: extern "win64" fn(u64, *const u8, *mut u8) -> u32 = core::mem::transmute(*vtbl.add(5));
        f(store, key, out)
    }
}

extern "win64" fn PSSetPropertyValue(store: u64, key: *const u8, value: *const u8) -> u32 {
    if store == 0 || key.is_null() || value.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: IPropertyStore::SetValue is vtable slot 6.
    unsafe {
        let vtbl = *(store as *const *const u64);
        let f: extern "win64" fn(u64, *const u8, *const u8) -> u32 = core::mem::transmute(*vtbl.add(6));
        f(store, key, value)
    }
}

extern "win64" fn SHGetPropertyStoreForWindow(hwnd: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    window_property_store(hwnd, riid, out)
}

// ---- extra PROPVARIANT vector helpers ------------------------------------------------------

extern "win64" fn InitPropVariantFromStringAsVector(psz: *const u16, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if psz.is_null() {
        unsafe { store_pv(out, Pv::default()) };
        return S_OK;
    }
    let units = unsafe { wide_units(psz) };
    let is_space = |c: u16| c == 0x20 || (0x09..=0x0d).contains(&c);
    let mut parts: Vec<&[u16]> = Vec::new();
    for part in units.split(|&c| c == b';' as u16) {
        let mut a = 0usize;
        let mut b = part.len();
        while a < b && is_space(part[a]) {
            a += 1;
        }
        while b > a && is_space(part[b - 1]) {
            b -= 1;
        }
        if a < b {
            parts.push(&part[a..b]);
        }
    }
    if parts.is_empty() {
        unsafe { store_pv(out, Pv::default()) };
        return S_OK;
    }
    let ptr_size = if crate::wow64::is_active() { 4 } else { 8 };
    let arr = match alloc_task(parts.len() * ptr_size) {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe { core::ptr::write_bytes(arr as *mut u8, 0, parts.len() * ptr_size) };
    for (i, part) in parts.iter().enumerate() {
        let p = match alloc_wide_string(part) {
            Ok(p) => p,
            Err(e) => {
                for j in 0..i {
                    let old = unsafe { vec_ptr(arr, j) };
                    if old != 0 {
                        CoTaskMemFree(old);
                    }
                }
                CoTaskMemFree(arr);
                return e;
            }
        };
        unsafe { vec_set_ptr(arr, i, p) };
    }
    unsafe {
        store_pv(out, Pv { vt: VT_LPWSTR | VT_VECTOR, value: 0, count: parts.len() as u32, elems: arr });
    }
    S_OK
}

extern "win64" fn InitPropVariantFromPropVariantVectorElem(propvar: *const u8, idx: u32, out: *mut u8) -> u32 {
    if propvar.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let elem = match pv_elem_scalar(&pv, idx) {
        Ok(e) => e,
        Err(hr) => return hr,
    };
    let copy = match unsafe { copy_pv_value(&elem) } {
        Ok(v) => v,
        Err(hr) => return hr,
    };
    unsafe { store_pv(out, copy) };
    S_OK
}

extern "win64" fn InitPropVariantVectorFromPropVariant(src: *const u8, out: *mut u8) -> u32 {
    if src.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(src) };
    match pv.vt {
        VT_EMPTY => {
            unsafe { store_pv(out, Pv::default()) };
            S_OK
        }
        VT_NULL => {
            unsafe { store_pv(out, Pv { vt: VT_NULL, value: 0, count: 0, elems: 0 }) };
            S_OK
        }
        VT_LPWSTR | VT_BSTR => {
            let units = match text_of(&pv) {
                Ok(Some(u)) => u,
                Ok(None) => Vec::new(),
                Err(hr) => return hr,
            };
            // A string becomes a semicolon-delimited vector of strings.
            let is_space = |c: u16| c == 0x20 || (0x09..=0x0d).contains(&c);
            let mut parts: Vec<&[u16]> = Vec::new();
            for part in units.split(|&c| c == b';' as u16) {
                let mut a = 0usize;
                let mut b = part.len();
                while a < b && is_space(part[a]) {
                    a += 1;
                }
                while b > a && is_space(part[b - 1]) {
                    b -= 1;
                }
                if a < b {
                    parts.push(&part[a..b]);
                }
            }
            if parts.is_empty() {
                unsafe { store_pv(out, Pv::default()) };
                return S_OK;
            }
            let ptr_size = if crate::wow64::is_active() { 4 } else { 8 };
            let arr = match alloc_task(parts.len() * ptr_size) {
                Ok(p) => p,
                Err(e) => return e,
            };
            unsafe { core::ptr::write_bytes(arr as *mut u8, 0, parts.len() * ptr_size) };
            for (i, part) in parts.iter().enumerate() {
                let p = match alloc_wide_string(part) {
                    Ok(p) => p,
                    Err(e) => {
                        for j in 0..i {
                            let old = unsafe { vec_ptr(arr, j) };
                            if old != 0 {
                                CoTaskMemFree(old);
                            }
                        }
                        CoTaskMemFree(arr);
                        return e;
                    }
                };
                unsafe { vec_set_ptr(arr, i, p) };
            }
            unsafe {
                store_pv(out, Pv { vt: VT_LPWSTR | VT_VECTOR, value: 0, count: parts.len() as u32, elems: arr });
            }
            S_OK
        }
        _ if pv.vt & (VT_VECTOR | VT_ARRAY | VT_BYREF) != 0 => match unsafe { copy_pv_value(&pv) } {
            Ok(v) => {
                unsafe { store_pv(out, v) };
                S_OK
            }
            Err(hr) => hr,
        },
        _ => {
            let base = pv.vt & VT_TYPEMASK;
            if is_counted(pv.vt) {
                return E_INVALIDARG;
            }
            let size = if is_pointer_vt(pv.vt) { 0 } else { elem_size(base) };
            let elem_bytes = if size != 0 {
                size
            } else {
                if crate::wow64::is_active() {
                    4
                } else {
                    8
                }
            };
            let arr = match alloc_task(elem_bytes) {
                Ok(p) => p,
                Err(e) => return e,
            };
            unsafe { core::ptr::write_bytes(arr as *mut u8, 0, elem_bytes) };
            let val = pv.value;
            unsafe {
                if is_pointer_vt(pv.vt) {
                    if crate::wow64::is_active() {
                        core::ptr::write_unaligned(arr as *mut u32, val as u32);
                    } else {
                        core::ptr::write_unaligned(arr as *mut u64, val);
                    }
                } else {
                    let copy_bytes = elem_bytes.min(8);
                    core::ptr::copy_nonoverlapping(&val as *const u64 as *const u8, arr as *mut u8, copy_bytes);
                }
                store_pv(out, Pv { vt: pv.vt | VT_VECTOR, value: 0, count: 1, elems: arr });
            }
            S_OK
        }
    }
}

extern "win64" fn PropVariantToFileTimeVector(propvar: *const u8, out: u64, size: u32, count: *mut u32) -> u32 {
    if count.is_null() {
        return E_POINTER;
    }
    unsafe { *count = 0 };
    if propvar.is_null() {
        return E_INVALIDARG;
    }
    let pv = unsafe { load_pv(propvar) };
    let n = pv_count(&pv);
    if n == 0 {
        return S_OK;
    }
    if n > size || out == 0 {
        return E_INVALIDARG;
    }
    for i in 0..n {
        let elem = match pv_elem_scalar(&pv, i) {
            Ok(e) => e,
            Err(hr) => return hr,
        };
        if elem.vt != VT_FILETIME {
            return E_INVALIDARG;
        }
        unsafe { core::ptr::write_unaligned((out + (i as usize * 8) as u64) as *mut u64, elem.value) };
    }
    unsafe { *count = n };
    S_OK
}

pv_vec_alloc!(PropVariantToFileTimeVectorAlloc, PropVariantToFileTimeVector, 8);

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        PSCreateMemoryPropertyStore,
        PSCreatePropertyStoreFromObject,
        PropVariantToString,
        PropVariantToStringAlloc,
        PropVariantToBSTR,
        PropVariantToStringWithDefault,
        PropVariantCompareEx,
        PropVariantChangeType,
        PropVariantToInt16,
        PropVariantToInt32,
        PropVariantToInt64,
        PropVariantToUInt16,
        PropVariantToUInt32,
        PropVariantToUInt32WithDefault,
        PropVariantToUInt64,
        PropVariantToDouble,
        PropVariantToBoolean,
        PropVariantToBuffer,
        PropVariantToFileTime,
        PropVariantToGUID,
        PropVariantToVariant,
        VariantToPropVariant,
        PropVariantGetStringElem,
        PropVariantToUInt32Vector,
        PropVariantToFileTimeVector,
        PropVariantToFileTimeVectorAlloc,
        InitPropVariantFromStringAsVector,
        InitPropVariantFromPropVariantVectorElem,
        InitPropVariantVectorFromPropVariant,
        PropVariantCopy,
        PropVariantClear,
        InitPropVariantFromGUIDAsString,
        InitPropVariantFromCLSID,
        InitPropVariantFromBuffer,
        InitPropVariantFromStringVector,
        InitPropVariantFromFileTime,
        InitVariantFromGUIDAsString,
        InitVariantFromBuffer,
        InitVariantFromFileTime,
        VariantCompare,
        VariantToString,
        VariantToStringWithDefault,
        VariantToGUID,
        ClearPropVariantArray,
        ClearVariantArray,
        PropVariantToInt16WithDefault,
        PropVariantToInt32WithDefault,
        PropVariantToInt64WithDefault,
        PropVariantToUInt16WithDefault,
        PropVariantToUInt64WithDefault,
        PropVariantToDoubleWithDefault,
        PropVariantToBooleanWithDefault,
        VariantToInt16,
        VariantToInt32,
        VariantToInt64,
        VariantToUInt16,
        VariantToUInt32,
        VariantToUInt64,
        VariantToDouble,
        VariantToBoolean,
        VariantToStringAlloc,
        VariantToBuffer,
        VariantToFileTime,
        VariantToInt16WithDefault,
        VariantToInt32WithDefault,
        VariantToInt64WithDefault,
        VariantToUInt16WithDefault,
        VariantToUInt32WithDefault,
        VariantToUInt64WithDefault,
        VariantToDoubleWithDefault,
        VariantToBooleanWithDefault,
        PropVariantGetElementCount,
        VariantGetElementCount,
        PropVariantGetInt16Elem,
        PropVariantGetInt32Elem,
        PropVariantGetInt64Elem,
        PropVariantGetUInt16Elem,
        PropVariantGetUInt32Elem,
        PropVariantGetUInt64Elem,
        PropVariantGetBooleanElem,
        PropVariantGetDoubleElem,
        PropVariantGetFileTimeElem,
        VariantGetInt16Elem,
        VariantGetInt32Elem,
        VariantGetInt64Elem,
        VariantGetUInt16Elem,
        VariantGetUInt32Elem,
        VariantGetUInt64Elem,
        VariantGetBooleanElem,
        VariantGetDoubleElem,
        VariantGetStringElem,
        PropVariantToInt16Vector,
        PropVariantToInt32Vector,
        PropVariantToInt64Vector,
        PropVariantToUInt16Vector,
        PropVariantToUInt64Vector,
        PropVariantToDoubleVector,
        PropVariantToBooleanVector,
        PropVariantToStringVector,
        PropVariantToStringVectorAlloc,
        PropVariantToInt16VectorAlloc,
        PropVariantToInt32VectorAlloc,
        PropVariantToInt64VectorAlloc,
        PropVariantToUInt16VectorAlloc,
        PropVariantToUInt32VectorAlloc,
        PropVariantToUInt64VectorAlloc,
        PropVariantToDoubleVectorAlloc,
        PropVariantToBooleanVectorAlloc,
        VariantToInt16Array,
        VariantToInt32Array,
        VariantToInt64Array,
        VariantToUInt16Array,
        VariantToUInt32Array,
        VariantToUInt64Array,
        VariantToDoubleArray,
        VariantToBooleanArray,
        VariantToStringArray,
        VariantToInt16ArrayAlloc,
        VariantToInt32ArrayAlloc,
        VariantToInt64ArrayAlloc,
        VariantToUInt16ArrayAlloc,
        VariantToUInt32ArrayAlloc,
        VariantToUInt64ArrayAlloc,
        VariantToDoubleArrayAlloc,
        VariantToBooleanArrayAlloc,
        VariantToStringArrayAlloc,
        InitPropVariantFromBooleanVector,
        InitPropVariantFromInt16Vector,
        InitPropVariantFromUInt16Vector,
        InitPropVariantFromInt32Vector,
        InitPropVariantFromUInt32Vector,
        InitPropVariantFromInt64Vector,
        InitPropVariantFromUInt64Vector,
        InitPropVariantFromDoubleVector,
        InitPropVariantFromFileTimeVector,
        InitVariantFromBooleanArray,
        InitVariantFromInt16Array,
        InitVariantFromUInt16Array,
        InitVariantFromInt32Array,
        InitVariantFromUInt32Array,
        InitVariantFromInt64Array,
        InitVariantFromUInt64Array,
        InitVariantFromDoubleArray,
        InitVariantFromFileTimeArray,
        InitVariantFromStringArray,
        InitVariantFromVariantArrayElem,
        PSFormatForDisplay,
        PSFormatForDisplayAlloc,
        PSGetPropertyValue,
        PSSetPropertyValue,
        SHGetPropertyStoreForWindow,
        PSGetPropertyKeyFromName,
        PSGetNameFromPropertyKey,
        PSStringFromPropertyKey,
        PSPropertyKeyFromString,
        PSGetPropertySystem,
        PSGetPropertyDescription,
        PSGetPropertyDescriptionByName,
        PSRefreshPropertySchema,
        PSRegisterPropertySchema,
        PSUnregisterPropertySchema
    ]
}
